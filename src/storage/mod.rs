//! Three-tier storage engine and `windlord-prob` congestion controller for `cho`:
//! - **Tier 0 ([`wal::RegionWal`])**: Pre-allocated sequential segment files (`28B` magic +
//!   `crc32fast` headers), group-commit `FileExt::write_at` + `sync_data()`, lock-free
//!   `FileExt::read_at`, whole-segment `unlink` snapshot pruning, and crash-tail recovery.
//! - **Tier 1 ([`cache::ShardedS3Fifo`] + [`cache::RangeSingleflight`])**: Scan-resistant
//!   `10% Small / 90% Main + Ghost` compact-slot plaintext arena with explicit `zeroize` on
//!   eviction and Singleflight range-read coalescing.
//! - **Tier 2 ([`mvcc::RedbMvccEngine`])**: Composite `(key, !rev_be)` multi-version B-Tree with
//!   O(log N) historical snapshot pagination, `REV_INDEX` watch catch-up & incremental
//!   `Compact(rev)`, `aws-lc-rs` `AES-256-GCM` envelope encryption (`AAD = key || mod_rev.to_le_bytes()`),
//!   and amortized batch commits.
//! - **Congestion Control ([`congestion::ChoCongestionController`])**: `windlord-prob`
//!   (`104B ProbEngine` + `16B BudgetPacer`) calibrated at `tick_scale = 10` (`100 ns/tick`).

pub mod cache;
pub mod congestion;
pub mod error;
pub mod mvcc;
pub mod wal;

pub use cache::{RangeFlightKey, RangeSingleflight, S3FifoStats, ShardedS3Fifo};
pub use congestion::{
    CHO_NVME_PROB_PARAMS, CHO_TICK_SCALE, ChoCongestionController, CongestionTelemetry, Q_HIGH_U16,
    Q_LOW_U16, WRITE_BACKPRESSURE_CONG_Q, WriteAdmissionPermit, compute_group_commit_delay,
};
pub use error::StorageError;
pub use mvcc::{
    CommittedWatchBatch, EncryptMode, MvccConfig, MvccSnapshotData, RedbMvccEngine,
    SnapshotKeyVersion, StoredLease, ValueCipher, decode_composite_key, encode_composite_key,
};
pub use wal::{
    DEFAULT_WAL_SEGMENT_BYTES, RegionWal, WAL_HEADER_LEN, WAL_MAGIC, WalHardState, WalLogEntry,
};

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::os::unix::fs::FileExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use crate::proto::{
        CompactRequest, CompareOp, DeleteRangeRequest, KeyValue, PutRequest, RangeRequest,
        TxnCompare, TxnOp, TxnRequest, prefix_range_end,
    };
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn wal_crash_tail_recovery_and_whole_segment_unlink() {
        let tmp = tempdir().unwrap();
        let cong = Arc::new(ChoCongestionController::default());
        let wal_dir = tmp.path().join("wal");

        // Small 8 KiB segments so multiple segments are created and unlinked.
        {
            let wal = RegionWal::open(&wal_dir, 8 * 1024, Arc::clone(&cong)).unwrap();
            for i in 1..=30u64 {
                wal.stage(
                    &[WalLogEntry {
                        index: i,
                        term: 2,
                        payload: vec![u8::try_from(i).unwrap(); 512],
                    }],
                    Some(WalHardState {
                        vote: Some(openraft::Vote::new_committed(2, 1)),
                        committed: Some(wal::LogId::new_term_index(2, i - 1)),
                        purged: None,
                    }),
                )
                .unwrap();
            }
            wal.flush_and_sync().unwrap();
            assert!(wal.segment_count() >= 2);

            // Whole-segment unlink after snapshot at index 18.
            let unlinked = wal.purge_segments_up_to(18).unwrap();
            assert!(unlinked >= 1);
            assert!(wal.read_entry(5).unwrap().is_none());
            assert_eq!(wal.read_entry(25).unwrap().unwrap().index, 25);
        }

        // Inject torn crash-tail frame with bad CRC at the end of the highest segment file.
        let mut segs: Vec<_> = std::fs::read_dir(&wal_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        segs.sort();
        let last_seg = segs.last().unwrap();
        {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(last_seg)
                .unwrap();
            // Find the zero-filled tail offset and write a torn CHOW header + corrupt CRC.
            let len = f.metadata().unwrap().len();
            let mut buf = vec![0u8; usize::try_from(len).unwrap()];
            f.read_at(&mut buf, 0).unwrap();
            // Locate last valid region before 32 consecutive zero bytes.
            let mut tail_off = 0usize;
            while tail_off + 28 <= buf.len() && buf[tail_off..tail_off + 4] == WAL_MAGIC {
                let plen = u32::from_le_bytes([
                    buf[tail_off + 12],
                    buf[tail_off + 13],
                    buf[tail_off + 14],
                    buf[tail_off + 15],
                ]) as usize;
                tail_off += 28 + plen;
            }
            let mut corrupt = Vec::new();
            corrupt.extend_from_slice(&WAL_MAGIC);
            corrupt.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // bad CRC32
            corrupt.push(1);
            corrupt.extend_from_slice(&[0, 0, 0]);
            corrupt.extend_from_slice(&32u32.to_le_bytes());
            corrupt.extend_from_slice(&31u64.to_le_bytes());
            corrupt.extend_from_slice(&2u32.to_le_bytes());
            corrupt.extend_from_slice(&[0xAA; 16]); // truncated/corrupt body
            f.write_at(&corrupt, tail_off as u64).unwrap();
            f.sync_all().unwrap();
        }

        // Reopen WAL: must recover entries 19..=30 cleanly, discard torn entry 31, and allow new writes!
        let wal2 = RegionWal::open(&wal_dir, 8 * 1024, Arc::clone(&cong)).unwrap();
        assert_eq!(wal2.last_index_and_term(), (30, 2));
        assert_eq!(wal2.hard_state().commit_index(), 30);
        assert!(wal2.read_entry(31).unwrap().is_none());

        wal2.append_and_sync(
            &[WalLogEntry {
                index: 31,
                term: 3,
                payload: b"clean-after-crash".to_vec(),
            }],
            None,
        )
        .unwrap();
        assert_eq!(
            wal2.read_entry(31).unwrap().unwrap().payload,
            b"clean-after-crash"
        );
    }

    #[test]
    fn cache_admission_invalidates_only_superseded_versions() {
        let cache = ShardedS3Fifo::new(1, 512, 10);
        let mut kv = KeyValue {
            key: vec![1],
            mod_revision: 3,
            value: vec![7; 510],
            ..KeyValue::default()
        };
        cache.put(&kv);
        assert_eq!(cache.stats().bytes_used, 511);
        kv.value.push(9);
        cache.put(&kv);
        assert_eq!(cache.get(&kv.key), Some(kv.clone()));
        let mut large = kv.clone();
        large.value.push(8);
        large.mod_revision = 2;
        cache.put(&large);
        assert_eq!(cache.get(&kv.key), Some(kv));
        large.mod_revision = 4;
        cache.put(&large);
        assert!(cache.get(&large.key).is_none());
        let stats = cache.stats();
        assert_eq!(
            stats.entries + stats.bytes_used + stats.small_entries + stats.main_entries,
            0
        );
        assert_eq!(stats.zeroized_evictions, 2);
    }

    #[test]
    fn cache_late_fill_cannot_resurrect_invalidated_data() {
        use std::sync::Barrier;

        let cache = ShardedS3Fifo::new(1, 512, 10);
        let old = KeyValue {
            key: vec![3],
            mod_revision: 2,
            value: vec![42],
            ..KeyValue::default()
        };
        for action in ["delete", "snapshot", "oversize"] {
            let barrier = Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let (cached, generation) = cache.lookup(&old.key);
                    barrier.wait();
                    barrier.wait();
                    assert!(cached.is_none());
                    cache.fill(&old, generation);
                });
                barrier.wait();
                match action {
                    "delete" => cache.invalidate(&old.key),
                    "snapshot" => cache.clear(),
                    _ => cache.put(&KeyValue {
                        mod_revision: 3,
                        value: vec![1; 512],
                        ..old.clone()
                    }),
                }
                barrier.wait();
            });
            assert!(cache.get(&old.key).is_none());
        }
        let (_, generation) = cache.lookup(&old.key);
        cache.fill(&old, generation);
        assert_eq!(cache.get(&old.key), Some(old));
    }

    #[test]
    fn cache_oversized_overwrites_are_visible_after_put_and_txn() {
        let dir = tempdir().unwrap();
        let mut cfg = MvccConfig::new(dir.path().join("values.redb"), 42);
        cfg.l1_max_bytes = 65536;
        let db = RedbMvccEngine::open(cfg, Arc::default()).unwrap();
        let key = b"/device";
        let get = RangeRequest::point(key.to_vec());
        for txn in [false, true] {
            let small = PutRequest::new(key.to_vec(), b"small".to_vec());
            db.apply_put(0, 1, 1, &small).unwrap();
            assert_eq!(db.range(&get, 1, 1).unwrap().kvs[0].value, small.value);
            let big = PutRequest::new(key.to_vec(), vec![42; 8192]);
            let ack = if txn {
                let req = TxnRequest {
                    success: vec![TxnOp::Put(big.clone())],
                    ..TxnRequest::default()
                };
                db.apply_txn(0, 1, 1, &req).unwrap().0.header
            } else {
                db.apply_put(0, 1, 1, &big).unwrap().0.header
            };
            db.apply_put(0, 1, 1, &PutRequest::new(b"other".to_vec(), vec![9]))
                .unwrap();
            let latest = db.range(&get, 1, 1).unwrap();
            assert_eq!(latest.kvs[0].mod_revision, ack.revision);
            assert_eq!(latest.kvs[0].value, big.value);
            assert!(db.cache().get(key).is_none());
            db.apply_put(0, 1, 1, &small).unwrap();
            assert_eq!(db.range(&get, 1, 1).unwrap().kvs[0].value, small.value);
            db.apply_delete_range(0, 1, 1, &DeleteRangeRequest::point(key.to_vec()))
                .unwrap();
            assert_eq!(db.range(&get, 1, 1).unwrap().count, 0);
        }
    }

    #[test]
    fn s3fifo_resists_full_table_scan_pollution_and_zeroizes_evictions() {
        // Single shard with 20 entry capacity => Small target = 2 entries (10%), Main = 18 entries (90%).
        let cache = ShardedS3Fifo::new(1, 64 * 1024, 20);

        // Insert 15 hot RBAC/Secret keys and access each twice so they promote to Main.
        for i in 0..15u32 {
            let key = format!("/registry/secrets/default/s-{i}").into_bytes();
            let kv = KeyValue {
                key: key.clone(),
                create_revision: 1,
                mod_revision: 1,
                version: 1,
                value: vec![0x42; 64],
                lease: 0,
            };
            cache.put(&kv);
            assert!(cache.get(&key).is_some());
        }

        // Now flood the cache with 200 one-hit-wonder K8s List scan items (10x cache capacity!).
        for s in 0..200u32 {
            let scan_kv = KeyValue {
                key: format!("/registry/events/default/ev-{s}").into_bytes(),
                create_revision: 2,
                mod_revision: 2,
                version: 1,
                value: vec![0x99; 64],
                lease: 0,
            };
            cache.put(&scan_kv);
        }

        // Every single hot Secret key MUST still survive in Main without eviction!
        for i in 0..15u32 {
            let key = format!("/registry/secrets/default/s-{i}").into_bytes();
            assert!(
                cache.get(&key).is_some(),
                "hot key {i} was polluted by one-hit scan"
            );
        }

        let stats = cache.stats();
        assert!(stats.main_entries >= 15);
        assert!(stats.zeroized_evictions >= 180);
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_identical_range_reads() {
        let sf = Arc::new(RangeSingleflight::new());
        let executions = Arc::new(AtomicUsize::new(0));
        let req = RangeRequest::prefix(b"/registry/pods/".to_vec());

        let mut tasks = Vec::new();
        for _ in 0..16 {
            let sf_c = Arc::clone(&sf);
            let exec_c = Arc::clone(&executions);
            let fk = RangeFlightKey::from_request(&req, 10);
            tasks.push(tokio::spawn(async move {
                sf_c.execute(fk, || async move {
                    exec_c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    Ok(crate::proto::RangeResponse {
                        count: 7,
                        ..crate::proto::RangeResponse::default()
                    })
                })
                .await
                .unwrap()
            }));
        }

        for t in tasks {
            assert_eq!(t.await.unwrap().count, 7);
        }
        assert_eq!(executions.load(Ordering::SeqCst), 1);
        assert_eq!(sf.coalesced_followers(), 15);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mvcc_historical_pagination_tombstones_cas_and_aes256gcm_aad_tamper_rejection() {
        let tmp = tempdir().unwrap();
        let cong = Arc::new(ChoCongestionController::default());
        let mut cfg = MvccConfig::new(tmp.path().join("mvcc.redb"), 1001);
        cfg.encrypt_mode = EncryptMode::AllValues;
        cfg.encryption_key = Some([0x77; 32]);
        let engine = RedbMvccEngine::open(cfg, cong).unwrap();
        assert_eq!(engine.current_revision(), 1);

        // Put k1, k2, k3 -> revisions 2, 3, 4.
        engine
            .apply_put(
                1,
                1,
                1,
                &PutRequest::new(b"/app/a".to_vec(), b"v1".to_vec()),
            )
            .unwrap();
        engine
            .apply_put(
                2,
                1,
                1,
                &PutRequest::new(b"/app/b".to_vec(), b"v2".to_vec()),
            )
            .unwrap();
        engine
            .apply_put(
                3,
                1,
                1,
                &PutRequest::new(b"/app/c".to_vec(), b"v3".to_vec()),
            )
            .unwrap();
        assert_eq!(engine.current_revision(), 4);

        // Delete /app/b at revision 5, and create /app/d at revision 6.
        engine
            .apply_delete_range(4, 1, 1, &DeleteRangeRequest::point(b"/app/b".to_vec()))
            .unwrap();
        engine
            .apply_put(
                5,
                1,
                1,
                &PutRequest::new(b"/app/d".to_vec(), b"v4".to_vec()),
            )
            .unwrap();
        assert_eq!(engine.current_revision(), 6);

        // Historical snapshot at revision = 4: /app/b (deleted at 5) MUST still be visible,
        // and /app/d (created at 6) MUST be invisible! Test pagination with limit = 2.
        let page1 = engine
            .range(
                &RangeRequest {
                    key: b"/app/".to_vec(),
                    range_end: prefix_range_end(b"/app/"),
                    limit: 2,
                    revision: 4,
                    ..RangeRequest::default()
                },
                1,
                1,
            )
            .unwrap();
        assert_eq!(page1.count, 3);
        assert!(page1.more);
        assert_eq!(page1.kvs.len(), 2);
        assert_eq!(page1.kvs[0].key, b"/app/a");
        assert_eq!(page1.kvs[1].key, b"/app/b");
        assert_eq!(page1.kvs[1].value, b"v2");

        let mut next_key = page1.kvs[1].key.clone();
        next_key.push(0);
        let page2 = engine
            .range(
                &RangeRequest {
                    key: next_key,
                    range_end: prefix_range_end(b"/app/"),
                    limit: 2,
                    revision: 4,
                    ..RangeRequest::default()
                },
                1,
                1,
            )
            .unwrap();
        assert!(!page2.more);
        assert_eq!(page2.kvs.len(), 1);
        assert_eq!(page2.kvs[0].key, b"/app/c");

        // Failed CAS Txn MUST NOT increment current_revision!
        let rev_before = engine.current_revision();
        let (failed_txn, watch_batch) = engine
            .apply_txn(
                6,
                1,
                1,
                &TxnRequest {
                    compares: vec![TxnCompare::mod_revision(
                        b"/app/a".to_vec(),
                        CompareOp::Equal,
                        999,
                    )],
                    success: vec![TxnOp::Put(PutRequest::new(
                        b"/app/a".to_vec(),
                        b"wrong".to_vec(),
                    ))],
                    failure: vec![TxnOp::Range(RangeRequest::point(b"/app/a".to_vec()))],
                },
            )
            .unwrap();
        assert!(!failed_txn.succeeded);
        assert!(watch_batch.is_none());
        assert_eq!(engine.current_revision(), rev_before);

        // Compact up to revision 5: revision 4 must now return ErrCompacted, revision 5 succeeds!
        engine
            .apply_compact(
                7,
                1,
                1,
                &CompactRequest {
                    revision: 5,
                    physical: true,
                },
            )
            .unwrap();
        assert!(matches!(
            engine.range(
                &RangeRequest {
                    key: b"/app/a".to_vec(),
                    revision: 4,
                    ..RangeRequest::default()
                },
                1,
                1
            ),
            Err(StorageError::Compacted {
                compact_revision: 5
            })
        ));
        assert_eq!(
            engine
                .range(
                    &RangeRequest {
                        key: b"/app/a".to_vec(),
                        revision: 5,
                        ..RangeRequest::default()
                    },
                    1,
                    1
                )
                .unwrap()
                .kvs[0]
                .value,
            b"v1"
        );

        // AES-256-GCM AAD tamper test 1: swap valid ciphertext of (/app/c, rev=4) onto (/app/d, rev=6)
        // WITHOUT flipping any bits -> AAD = key || mod_rev.to_le_bytes() mismatch MUST reject!
        engine.corrupt_raw_version_for_test(b"/app/c", 4, b"/app/d", 6, false);
        assert!(matches!(
            engine.range(&RangeRequest::point(b"/app/d".to_vec()), 1, 1),
            Err(StorageError::Integrity(_))
        ));

        // AES-256-GCM AAD tamper test 2: flip 1 byte in (/app/a, rev=2) ciphertext -> MUST reject!
        engine.corrupt_raw_version_for_test(b"/app/a", 2, b"/app/a", 2, true);
        assert!(matches!(
            engine.range(&RangeRequest::point(b"/app/a".to_vec()), 1, 1),
            Err(StorageError::Integrity(_))
        ));
    }

    #[test]
    fn snapshot_watch_order_and_previous_values_survive_compaction_and_resealing() {
        let dir = tempdir().unwrap();
        let open = |name: &str, key: u8| {
            let mut config = MvccConfig::new(dir.path().join(name), 42);
            config.encrypt_mode = EncryptMode::AllValues;
            config.encryption_key = Some([key; 32]);
            RedbMvccEngine::open(config, Arc::default()).unwrap()
        };
        let source = open("leader", 7);
        let put = |key: u8, value: u8| PutRequest::new(vec![key], vec![value; 80]);
        let mut live = Vec::new();
        for (i, ops) in [
            vec![TxnOp::Put(put(b'z', 1)), TxnOp::Put(put(b'a', 2))],
            vec![
                TxnOp::DeleteRange(DeleteRangeRequest::point(vec![b'z'])),
                TxnOp::Put(put(b'a', 3)),
            ],
            vec![
                TxnOp::Put(put(b'z', 4)),
                TxnOp::DeleteRange(DeleteRangeRequest::point(vec![b'a'])),
            ],
        ]
        .into_iter()
        .enumerate()
        {
            let req = TxnRequest {
                success: ops,
                ..TxnRequest::default()
            };
            let (_, batch) = source.apply_txn(i as u64 + 1, 1, 1, &req).unwrap();
            live.push(batch.unwrap());
        }
        assert_eq!(source.changes_in_revision_range(2, 4).unwrap(), live);
        for floor in 2..=3 {
            source
                .apply_compact(
                    floor + 2,
                    1,
                    1,
                    &CompactRequest {
                        revision: floor,
                        physical: true,
                    },
                )
                .unwrap();
            let image = postcard::to_stdvec(&source.export_snapshot().unwrap()).unwrap();
            let restored = open(&format!("replica-{floor}"), 8);
            restored
                .install_snapshot(&postcard::from_bytes(&image).unwrap())
                .unwrap();
            assert_eq!(
                restored.changes_in_revision_range(floor, 4).unwrap(),
                live[usize::try_from(floor - 2).unwrap()..]
            );
            for revision in floor..=4 {
                let req = RangeRequest {
                    key: vec![0],
                    range_end: vec![0],
                    revision,
                    ..RangeRequest::default()
                };
                assert_eq!(
                    source.range(&req, 1, 1).unwrap(),
                    restored.range(&req, 1, 1).unwrap()
                );
            }
            assert!(matches!(
                restored.changes_in_revision_range(floor - 1, 4),
                Err(StorageError::Compacted { .. })
            ));
            assert_eq!(
                restored.export_snapshot().unwrap(),
                source.export_snapshot().unwrap()
            );
        }
    }

    #[test]
    fn restoring_a_foreign_or_older_snapshot_preserves_committed_state() {
        let tmp = tempdir().unwrap();
        let db = RedbMvccEngine::open(
            MvccConfig::new(tmp.path().join("mvcc.redb"), 42),
            Arc::default(),
        )
        .unwrap();
        let before = db.export_snapshot().unwrap();
        db.apply_put(
            1,
            1,
            7,
            &PutRequest::new(b"key".to_vec(), b"value".to_vec()),
        )
        .unwrap();
        let committed = db.export_snapshot().unwrap();
        let mut foreign = committed.clone();
        foreign.cluster_id = 43;
        foreign.last_included_index = 2;
        for rejected in [before, foreign] {
            assert!(db.install_snapshot(&rejected).is_err());
            assert_eq!(db.export_snapshot().unwrap(), committed);
        }
        db.install_snapshot(&committed).unwrap();
        assert_eq!(db.export_snapshot().unwrap(), committed);
    }

    #[tokio::test]
    async fn windlord_prob_congestion_controller_tick_scale_10_boundaries() {
        let ctrl = Arc::new(ChoCongestionController::new(2, 64));
        assert_eq!(ctrl.params().tick_scale, 10);

        // 1. Low congestion (!is_dec && cong_q <= Q_LOW_U16): 0 µs group-commit delay, compaction active.
        ctrl.set_state_for_testing(Q_LOW_U16, false);
        assert_eq!(ctrl.group_commit_delay(), Duration::ZERO);
        assert!(ctrl.compaction_step_delay(16 * 1024).is_some());
        assert_eq!(ctrl.telemetry().effective_write_limit, 64);

        // 2. Mid congestion (Q_LOW..Q_HIGH, !is_dec): linear 100 µs..1 ms.
        let mid_q = u16::midpoint(Q_LOW_U16, Q_HIGH_U16);
        ctrl.set_state_for_testing(mid_q, false);
        let mid_delay = ctrl.group_commit_delay();
        assert!(mid_delay >= Duration::from_micros(500) && mid_delay <= Duration::from_micros(600));
        ctrl.set_state_for_testing(Q_HIGH_U16, false);
        assert_eq!(ctrl.group_commit_delay(), Duration::from_millis(1));

        // 3. DEC phase: 2..5 ms group-commit delay and background compaction PAUSED!
        ctrl.set_state_for_testing(Q_HIGH_U16, true);
        let dec_delay = ctrl.group_commit_delay();
        assert!(dec_delay >= Duration::from_millis(2) && dec_delay <= Duration::from_millis(5));
        assert!(ctrl.compaction_step_delay(16 * 1024).is_none());
        assert!(ctrl.telemetry().compaction_paused);

        // 4. Heavy congestion (cong_q >= 52428): client write backpressure tightens admission!
        ctrl.set_state_for_testing(65_000, true);
        let tightened = ctrl.telemetry().effective_write_limit;
        assert!((2..64).contains(&tightened));

        let mut permits = Vec::new();
        for _ in 0..tightened {
            permits.push(ctrl.acquire_write_permit().await);
        }
        // Next permit must block while all backpressure slots are held.
        let ctrl_waiter = Arc::clone(&ctrl);
        let blocked = tokio::time::timeout(
            Duration::from_millis(30),
            ctrl_waiter.acquire_write_permit(),
        )
        .await;
        assert!(
            blocked.is_err(),
            "write admission should block under backpressure"
        );
        permits.pop();
        let unblocked =
            tokio::time::timeout(Duration::from_millis(50), ctrl.acquire_write_permit()).await;
        assert!(unblocked.is_ok());

        // 5. Real sample ingestion at 80 µs NVMe baseline escalating to 25 ms overload enters DEC.
        let live = ChoCongestionController::new(2, 64);
        for _ in 0..20 {
            live.observe_io(16 * 1024, Duration::from_micros(80), 16 * 1024, false);
        }
        assert!(!live.telemetry().is_dec);
        for _ in 0..40 {
            live.observe_io(4 * 1024 * 1024, Duration::from_millis(30), 64 * 1024, false);
        }
        assert!(live.telemetry().is_dec);
    }
}
