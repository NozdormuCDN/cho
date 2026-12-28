use super::*;
use std::fs;
use tempfile::tempdir;

#[cfg(feature = "server")]
#[test]
fn bound_snapshots_require_real_members_and_replayable_lease_grants() {
    use crate::storage::wal::LogId;
    use std::collections::BTreeMap;

    let dir = tempdir().unwrap();
    let (db, _wal) = MvccEngine::open_volume(
        MvccConfig::new(dir.path().join("state"), 42),
        Arc::default(),
        1,
        dir.path().join("wal"),
        4096,
    )
    .unwrap();
    let membership = |id| {
        Membership::new(
            Some(LogId::new_term_index(1, 0)),
            ClusterMembership::new(
                vec![BTreeSet::from([1])],
                BTreeMap::from([(
                    1,
                    ClusterMember {
                        id,
                        peer_urls: vec!["quic://127.0.0.1:2380".to_owned()],
                        ..Default::default()
                    },
                )]),
            )
            .unwrap(),
        )
    };
    let original = db.export_snapshot().unwrap();
    let mut image = original.clone();
    image.last_included_index = 2;
    image.last_included_term = 1;
    image.members = membership(1);
    image.leases.push(StoredLease {
        id: 7,
        granted_ttl: 60,
        grant_index: 2,
        attached_keys: BTreeSet::new(),
    });
    let mut invalid = image.clone();
    invalid.leases[0].granted_ttl = i64::MAX;
    assert!(db.install_snapshot(&invalid).is_err());
    invalid = image.clone();
    invalid.leases[0].grant_index = 0;
    assert!(db.install_snapshot(&invalid).is_err());
    for id in [0, 2] {
        invalid = image.clone();
        invalid.members = membership(id);
        assert!(db.install_snapshot(&invalid).is_err());
    }
    assert!(db.apply_lease_grant(1, 1, 1, 5, i64::MAX).is_err());
    assert_eq!(db.export_snapshot().unwrap(), original);
    db.install_snapshot(&image).unwrap();
    assert_eq!(db.export_snapshot().unwrap(), image);
}

#[cfg(feature = "raft")]
#[test]
fn snapshot_view_pins_encrypted_spill_and_preserves_the_portable_format() {
    let dir = tempdir().unwrap();
    let mut cfg = MvccConfig::new(dir.path().join("state"), 88);
    cfg.encrypt_mode = EncryptMode::AllValues;
    cfg.encryption_key = Some([7; 32]);
    cfg.spill_history = true;
    let db = MvccEngine::open(cfg, Arc::default()).unwrap();
    for i in 1_u8..=6 {
        db.apply_put(
            u64::from(i),
            1,
            1,
            &PutRequest::new(vec![3 - i % 3], vec![i; 70_000]),
        )
        .unwrap();
    }
    db.apply_compact(
        7,
        1,
        1,
        &CompactRequest {
            revision: 5,
            physical: true,
        },
    )
    .unwrap();
    db.flush_durable().unwrap();
    let original = db.export_snapshot().unwrap();
    let view = db.snapshot_view().unwrap();
    db.apply_put(8, 1, 1, &PutRequest::new(vec![2], vec![9]))
        .unwrap();
    db.apply_compact(
        9,
        1,
        1,
        &CompactRequest {
            revision: 8,
            physical: true,
        },
    )
    .unwrap();
    db.flush_durable().unwrap();
    assert_eq!(view.current_revision, 7);
    assert_eq!(db.current_revision(), 8);
    let bytes = postcard::to_io(&view, Vec::new()).unwrap();
    assert_eq!(bytes, postcard::to_stdvec(&original).unwrap());
    assert_eq!(
        postcard::experimental::serialized_size(&view).unwrap(),
        bytes.len()
    );
    let corrupt = db.root.read().get(&[2], 0).unwrap();
    let view = db.snapshot_view().unwrap();
    corrupt.envelope.replace(vec![0]);
    assert!(postcard::to_io(&view, std::io::sink()).is_err());
}

#[test]
fn checkpoint_reuses_immutable_segments_and_seals_each_new_value_once() {
    let dir = tempdir().unwrap();
    let mut cfg = MvccConfig::new(dir.path().join("state"), 88);
    cfg.encrypt_mode = EncryptMode::AllValues;
    cfg.encryption_key = Some([7; 32]);
    let db = MvccEngine::open(cfg.clone(), Arc::default()).unwrap();
    let mut saved = Vec::new();
    for index in 1_u64..=3 {
        let value = vec![b'X'; 2048];
        db.apply_put(index, 1, 1, &PutRequest::new(vec![0, 1], value.clone()))
            .unwrap();
        db.flush_durable().unwrap();
        let segments: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|s| s == "segment"))
            .collect();
        assert_eq!(segments.len(), usize::try_from(index).unwrap());
        for (path, bytes) in &saved {
            assert_eq!(&fs::read(path).unwrap(), bytes);
        }
        saved = segments
            .into_iter()
            .map(|path| {
                let bytes = fs::read(&path).unwrap();
                assert!(bytes.len() < 2304);
                assert!(!bytes.windows(value.len()).any(|w| w == value));
                (path, bytes)
            })
            .collect();
    }
    let image = db.export_snapshot().unwrap();
    drop(db);
    let db = MvccEngine::open(cfg.clone(), Arc::default()).unwrap();
    assert_eq!(db.export_snapshot().unwrap(), image);
    drop(db);
    let (path, mut corrupted) = saved.pop().unwrap();
    *corrupted.last_mut().unwrap() ^= 1;
    fs::write(path, corrupted).unwrap();
    assert!(MvccEngine::open(cfg, Arc::default()).is_err());
}

#[test]
fn compaction_releases_only_unpinned_versions_and_restores_the_boundary_event() {
    for spill in [false, true] {
        let dir = tempdir().unwrap();
        let mut cfg = MvccConfig::new(dir.path().join("state"), 42);
        cfg.encrypt_mode = EncryptMode::SecretsOnly;
        cfg.encryption_key = Some([11; 32]);
        cfg.spill_history = spill;
        let db = MvccEngine::open(cfg.clone(), Arc::default()).unwrap();
        assert!(MvccEngine::open(cfg.clone(), Arc::default()).is_err());
        let key = b"/registry/secrets/x\0v2";
        let mut values = Vec::new();
        for i in 1..=12u8 {
            let (_, batch) = db
                .apply_put(
                    u64::from(i),
                    1,
                    1,
                    &PutRequest::new(key.to_vec(), vec![i; 1024]),
                )
                .unwrap();
            let row = batch.unwrap().events[0].current.clone();
            assert!(Arc::ptr_eq(&row, &db.root.read().get(key, 0).unwrap()));
            values.push(Arc::downgrade(&row));
            if i % 3 == 0 {
                db.flush_durable().unwrap();
            }
        }
        let pinned = db.root.read().clone();
        let retained = pinned.batch(2).unwrap();
        let row = pinned.get(key, 2).unwrap();
        assert!(Arc::ptr_eq(&row, &retained.events[0].current));
        assert_eq!(row.envelope.resident(), !spill);
        assert!(pinned.get(key, 13).unwrap().envelope.resident());
        db.apply_compact(
            13,
            1,
            1,
            &CompactRequest {
                revision: 9,
                physical: true,
            },
        )
        .unwrap();
        db.flush_durable().unwrap();
        assert_eq!(
            pinned
                .get(key, 2)
                .unwrap()
                .project(&db.cipher, true)
                .unwrap()
                .value,
            vec![1; 1024]
        );
        drop(pinned);
        drop(row);
        assert!(values[0].upgrade().is_some());
        assert!(values[1].upgrade().is_none());
        drop(retained);
        assert!(values[0].upgrade().is_none());
        let live = db.export_snapshot().unwrap();
        let req = WatchCreateRequest {
            key: key.to_vec(),
            prev_kv: true,
            ..Default::default()
        };
        let history = db
            .root
            .read()
            .batch(9)
            .unwrap()
            .events(&db.cipher, &req)
            .unwrap();
        assert_eq!(history[0].prev_kv.as_ref().unwrap().value, vec![7; 1024]);
        drop(db);
        let db = MvccEngine::open(cfg, Arc::default()).unwrap();
        assert_eq!(live, db.export_snapshot().unwrap());
        assert_eq!(
            db.root
                .read()
                .batch(9)
                .unwrap()
                .events(&db.cipher, &req)
                .unwrap(),
            history
        );
        assert_eq!(
            db.root.read().get(key, 10).unwrap().envelope.resident(),
            !spill
        );
        assert!(db.root.read().get(key, 13).unwrap().envelope.resident());
    }
}

#[test]
fn interrupted_checkpoints_publish_only_complete_images() {
    use super::image::Cut;
    for cut in [
        Cut::SegmentWrite,
        Cut::SegmentSync,
        Cut::SegmentPublish,
        Cut::ManifestWrite,
        Cut::ManifestSync,
        Cut::Rename,
        Cut::DirectorySync,
    ] {
        let dir = tempdir().unwrap();
        let mut cfg = MvccConfig::new(dir.path().join("image"), 88);
        cfg.spill_history = true;
        cfg.encrypt_mode = EncryptMode::AllValues;
        cfg.encryption_key = Some([7; 32]);
        let open = || MvccEngine::open(cfg.clone(), Arc::default()).unwrap();
        let db = open();
        let write = |db: &MvccEngine, n: u8| {
            db.apply_put(u64::from(n), 3, 1, &PutRequest::new(vec![1], vec![n; 100]))
                .unwrap()
        };
        write(&db, 1);
        db.flush_durable().unwrap();
        let stable = db.export_snapshot().unwrap();
        write(&db, 2);
        let newer = db.export_snapshot().unwrap();
        db.images.lock().cut = Some(cut);
        assert!(db.flush_durable().is_err());
        assert!(db.flush_durable().is_err());
        drop(db);
        let db = open();
        let recovered = db.export_snapshot().unwrap();
        let files = fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(
            files,
            3 + usize::from(matches!(cut, Cut::Rename | Cut::DirectorySync)),
            "{cut:?}"
        );
        assert_eq!(
            &recovered,
            if matches!(cut, Cut::Rename | Cut::DirectorySync) {
                &newer
            } else {
                &stable
            },
            "{cut:?}"
        );
        write(&db, 2);
        db.flush_durable().unwrap();
        drop(db);
        assert_eq!(open().export_snapshot().unwrap(), newer);
    }
}

#[cfg(feature = "raft")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_checkpoint_preserves_wal_without_blocking_the_next_commit() {
    use crate::raft::{
        RaftCommand, RaftConfig, RaftNode, bind_tuned_peer_udp_socket, tests::test_tls_material,
    };
    use crate::storage::RegionWal;
    use std::time::Duration;
    use tokio::time::timeout;

    let dir = tempdir().unwrap();
    let config = MvccConfig::new(dir.path().join("state"), 42);
    let congestion = Arc::default();
    let wal =
        Arc::new(RegionWal::open(dir.path().join("wal"), 4096, Arc::clone(&congestion)).unwrap());
    let db = Arc::new(MvccEngine::open(config, Arc::clone(&congestion)).unwrap());
    let node = RaftNode::start(
        RaftConfig {
            cluster_id: 42,
            snapshot_threshold_entries: 4,
            ..RaftConfig::default()
        },
        wal.clone(),
        db.clone(),
        congestion,
        &test_tls_material(),
        bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(),
    )
    .await
    .unwrap();
    let initial = db.applied_position().0;
    let (ready, wait) = tokio::sync::oneshot::channel();
    let (release, hold) = std::sync::mpsc::channel();
    let blocker = tokio::task::spawn_blocking(move || {
        let _guard = db.images.lock();
        ready.send(()).unwrap();
        hold.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    wait.await.unwrap();
    let writes = timeout(Duration::from_secs(2), async {
        for i in 1..=3 {
            node.propose_command(RaftCommand::Put(PutRequest::new(vec![1], vec![i])))
                .await
                .unwrap();
        }
    })
    .await;
    assert_eq!(wal.compacted_floor().0, 0);
    release.send(()).unwrap();
    blocker.await.unwrap();
    writes.unwrap();
    timeout(Duration::from_secs(3), async {
        while wal.compacted_floor().0 < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(node.mvcc().applied_position().0, initial + 3);
    node.shutdown().await.unwrap();
}

#[test]
fn spill_tracks_an_overwrite_after_the_checkpoint_root_is_pinned() {
    let dir = tempdir().unwrap();
    let mut config = MvccConfig::new(dir.path().join("db"), 42);
    config.spill_history = true;
    let db = MvccEngine::open(config, Arc::default()).unwrap();
    let put = |i: u8| {
        db.apply_put(u64::from(i), 1, 1, &PutRequest::new(vec![1], vec![i; 32]))
            .unwrap()
    };
    put(1);
    let pinned = db.root.read().clone();
    put(2);
    db.images.lock().publish(&pinned, false).unwrap();
    let prior = pinned.get(&[1], 0).unwrap();
    assert!(!prior.envelope.resident());
    assert_eq!(prior.project(db.cipher(), true).unwrap().value, vec![1; 32]);
    assert!(db.root.read().get(&[1], 0).unwrap().envelope.resident());
}
