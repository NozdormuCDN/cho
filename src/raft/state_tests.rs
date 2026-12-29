use super::log::{Entry, LogStore, RaftTypes, id};
use super::state::Machine;
use super::{AppliedOutcome, RaftCommand};
use crate::proto::{ChoWireError, PutRequest, PutResponse, ResponseHeader};
use crate::storage::{EncryptMode, MvccConfig, MvccEngine, RegionWal};
use openraft::entry::EntryPayload;
use openraft::testing::log::{ApplicationStoreBuilder, ApplicationSuite, StoreBuilder, Suite};
use std::{io, sync::Arc};
use tempfile::TempDir;

struct Builder;

#[expect(
    clippy::unused_async_trait_impl,
    reason = "OpenRaft v2 defines asynchronous storage and network interfaces"
)]
impl StoreBuilder<RaftTypes, LogStore, Machine, TempDir> for Builder {
    async fn build(
        &self,
    ) -> Result<(TempDir, LogStore, Machine), openraft::StorageError<RaftTypes>> {
        let dir = tempfile::tempdir().unwrap();
        let wal = RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap();
        let mut cfg = MvccConfig::new(dir.path().join("db"), 42);
        cfg.encrypt_mode = EncryptMode::AllValues;
        cfg.encryption_key = Some([9; 32]);
        let db = Arc::new(MvccEngine::open(cfg, Arc::default()).unwrap());
        let sm = Machine::open(1, db, 16).unwrap();
        Ok((dir, LogStore::open(Arc::new(wal)).unwrap(), sm))
    }
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "OpenRaft v2 defines asynchronous storage and network interfaces"
)]
impl ApplicationStoreBuilder<RaftTypes, LogStore, Machine, TempDir> for Builder {
    type State = (u64, Vec<(Vec<u8>, Vec<u8>, u64)>);
    fn entries(&self) -> Vec<Entry> {
        (0..8u8)
            .map(|i| Entry {
                log_id: id(1, i.into()),
                payload: EntryPayload::Normal(if i == 3 {
                    RaftCommand::LeaseRevoke { id: 12 }
                } else {
                    RaftCommand::Put(PutRequest::new(vec![0, i], vec![i; 131_072]))
                }),
            })
            .collect()
    }
    fn expected_responses(&self) -> Vec<Result<AppliedOutcome, ChoWireError>> {
        let mut revision = 1;
        (0..8)
            .map(|i| {
                if i == 3 {
                    return Err(ChoWireError::LeaseNotFound { lease_id: 12 });
                }
                revision += 1;
                Ok(AppliedOutcome::Put(PutResponse {
                    header: ResponseHeader {
                        cluster_id: 42,
                        member_id: 1,
                        revision,
                        raft_term: 1,
                    },
                    prev_kv: None,
                }))
            })
            .collect()
    }
    fn expected_state(&self) -> Self::State {
        (
            8,
            (0..8)
                .filter(|i| *i != 3)
                .enumerate()
                .map(|(seq, i)| (vec![0, i], vec![i; 131_072], seq as u64 + 2))
                .collect(),
        )
    }
    async fn read_state(&self, sm: &mut Machine) -> io::Result<Self::State> {
        let snapshot = sm.mvcc.export_snapshot().unwrap();
        assert_eq!(snapshot.last_included_index, 8);
        assert_eq!(snapshot.compacted_revision, 0);
        assert_eq!(snapshot.leases, []);
        Ok((
            snapshot.current_revision,
            snapshot
                .key_versions
                .into_iter()
                .map(|v| (v.key, v.plaintext_value, v.mod_revision))
                .collect(),
        ))
    }
}

#[tokio::test]
async fn upstream_storage_suite() {
    Suite::test_all(Builder).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_application_suite() {
    ApplicationSuite::test_all(&Builder).await.unwrap();
}

#[tokio::test]
async fn joint_membership_and_lease_grants_survive_a_pinned_image_and_restart() {
    use super::state::Image;
    use crate::proto::ClusterMember;
    use futures_util::stream;
    use openraft::storage::{RaftSnapshotBuilder, RaftStateMachine};
    use std::collections::{BTreeMap, BTreeSet};

    let dir = tempfile::tempdir().unwrap();
    let open = |member: u8| {
        let mut cfg = MvccConfig::new(dir.path().join(member.to_string()), 42);
        cfg.encrypt_mode = EncryptMode::AllValues;
        cfg.encryption_key = Some([member; 32]);
        let db = MvccEngine::open(cfg, Arc::default()).unwrap();
        Machine::open(u64::from(member), Arc::new(db), 2).unwrap()
    };
    let mut leader = open(1);
    let voters = vec![BTreeSet::from([1, 2]), BTreeSet::from([2, 3])];
    let members: BTreeMap<_, _> = (1..=4)
        .map(|id| {
            (
                id,
                ClusterMember {
                    id,
                    ..Default::default()
                },
            )
        })
        .collect();
    let membership = openraft::Membership::new(voters, members).unwrap();
    let entries = [
        EntryPayload::Membership(membership),
        EntryPayload::Normal(RaftCommand::LeaseGrant { id: 8, ttl: 90 }),
        EntryPayload::Normal(RaftCommand::Put(PutRequest {
            lease: 8,
            ..PutRequest::new(vec![1], vec![7])
        })),
    ];
    let input = entries.into_iter().enumerate().map(|(i, payload)| {
        Ok((
            Entry {
                log_id: id(3, i as u64),
                payload,
            },
            None,
        ))
    });
    leader.apply(stream::iter(input)).await.unwrap();
    let expected = leader.applied_state().await.unwrap();
    let image = leader.build_snapshot().await.unwrap();
    leader
        .apply(stream::iter([Ok((
            Entry {
                log_id: id(3, 3),
                payload: EntryPayload::Normal(RaftCommand::LeaseRevoke { id: 8 }),
            },
            None,
        ))]))
        .await
        .unwrap();
    let snapshot = image.snapshot.export().unwrap();
    assert_eq!(snapshot.members, expected.1);
    assert_eq!(snapshot.leases[0].grant_index, 2);
    assert_eq!(snapshot.key_versions[0].plaintext_value, [7]);
    let mut follower = open(4);
    let mut sub = follower.watch_hub.subscribe(
        crate::proto::WatchCreateRequest {
            key: vec![1],
            ..Default::default()
        },
        4,
        Arc::new(|| 3),
    );
    assert!(sub.rx.recv().await.unwrap().created);
    let mut invalid = snapshot.clone();
    invalid.leases[0].grant_index = 4;
    assert!(
        follower
            .install_snapshot(&image.meta, Image::Received(invalid))
            .await
            .is_err()
    );
    assert_eq!(follower.applied_state().await.unwrap().0, None);
    follower
        .install_snapshot(&image.meta, Image::Received(snapshot.clone()))
        .await
        .unwrap();
    let event = tokio::time::timeout(std::time::Duration::from_secs(1), sub.rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.header.revision, 2);
    assert_eq!(event.events[0].kv.value, [7]);
    drop(sub);
    follower.watch_hub.close_all();
    tokio::task::yield_now().await;
    drop(follower);
    let mut recovered = open(4);
    assert_eq!(recovered.applied_state().await.unwrap(), expected);
    assert_eq!(recovered.mvcc.export_snapshot().unwrap(), snapshot);
    assert_eq!(recovered.leases.lock().timers[&8].grant_index, 2);
}

#[tokio::test]
async fn prepared_puts_publish_only_a_contiguous_prefix() {
    let (_dir, _log, sm) = Builder.build().await.unwrap();
    let db = &sm.mvcc;
    let first = PutRequest::new(vec![0, 1], vec![1; 131_072]);
    let second = PutRequest::new(vec![0, 2], vec![2; 131_072]);
    let later = db.prepare_put(&second, 3).unwrap();
    let earlier = db.prepare_put(&first, 2).unwrap();
    assert!(db.apply_prepared_put(2, 1, 1, later).is_err());
    assert_eq!(db.current_revision(), 1);
    assert_eq!(db.flush_durable().unwrap(), 0);
    let later = db.prepare_put(&second, 3).unwrap();
    let (response, change) = db.apply_prepared_put(1, 1, 1, earlier).unwrap();
    assert_eq!(response.header.revision, 2);
    assert_eq!(change.unwrap().revision, 2);
    drop(later);
    let snapshot = db.export_snapshot().unwrap();
    assert_eq!(snapshot.current_revision, 2);
    assert_eq!(snapshot.last_included_index, 1);
    assert_eq!(snapshot.key_versions.len(), 1);
    assert_eq!(snapshot.key_versions[0].key, first.key);
}

#[test]
fn small_apply_completes_without_a_blocking_worker() {
    use futures_util::stream;
    use openraft::storage::RaftStateMachine;
    use std::sync::mpsc;
    use std::time::Duration;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (occupied_tx, occupied_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            occupied_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        occupied_rx.recv().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            MvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap(),
        );
        let mut machine = Machine::open(1, db, 2).unwrap();
        let entry = Entry {
            log_id: id(1, 0),
            payload: EntryPayload::Normal(RaftCommand::Put(PutRequest::new(
                b"k".to_vec(),
                b"v".to_vec(),
            ))),
        };
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            machine.apply(stream::iter([Ok((entry, None))])),
        )
        .await;

        release_tx.send(()).unwrap();
        blocker.await.unwrap();
        result
            .expect("small apply blocked on the blocking pool")
            .unwrap();
        assert_eq!(machine.mvcc.current_revision(), 2);
    });
}

#[tokio::test]
async fn ordered_apply_matches_serial_across_conflicts_and_restart() {
    use crate::proto::{
        CompareOp, DeleteRangeRequest, TxnCompare, TxnOp, TxnRequest, WatchCreateRequest,
    };
    use futures_util::stream;
    use openraft::storage::RaftStateMachine;
    let dir = tempfile::tempdir().unwrap();
    let put = |key: u8, value: u8| PutRequest {
        prev_kv: true,
        ..PutRequest::new(vec![key], vec![value; 131_072])
    };
    let mut commands = vec![
        RaftCommand::LeaseGrant { id: 8, ttl: 90 },
        RaftCommand::Put(PutRequest {
            lease: 8,
            ..put(1, 1)
        }),
    ];
    commands.extend((1..=6).map(|key| RaftCommand::Put(put(key, 2))));
    commands.extend([
        RaftCommand::Put(put(2, 3)),
        RaftCommand::Put(put(3, 4)),
        RaftCommand::Put(PutRequest {
            lease: 7,
            ..put(6, 3)
        }),
        RaftCommand::Txn(TxnRequest {
            compares: vec![TxnCompare::version(vec![2], CompareOp::Equal, 2)],
            success: vec![TxnOp::Txn(TxnRequest {
                success: vec![TxnOp::Put(put(1, 5)), TxnOp::Put(put(2, 6))],
                ..TxnRequest::default()
            })],
            ..TxnRequest::default()
        }),
        RaftCommand::DeleteRange(DeleteRangeRequest {
            key: vec![1],
            range_end: vec![5],
            prev_kv: true,
        }),
        RaftCommand::LeaseRevoke { id: 8 },
        RaftCommand::Put(put(4, 7)),
        RaftCommand::Put(put(1, 8)),
    ]);
    let mut oracle = None;
    for workers in [1, 2, 4] {
        let mut cfg = MvccConfig::new(dir.path().join(workers.to_string()), 42);
        cfg.encrypt_mode = EncryptMode::AllValues;
        cfg.encryption_key = Some([3; 32]);
        let db = MvccEngine::open(cfg.clone(), Arc::default()).unwrap();
        let mut machine = Machine::open(1, Arc::new(db), 2).unwrap();
        machine.workers = workers;
        let entries = commands.iter().enumerate().map(|(i, cmd)| {
            Ok((
                Entry {
                    log_id: id(2, i as u64),
                    payload: EntryPayload::Normal(cmd.clone()),
                },
                None,
            ))
        });
        machine.apply(stream::iter(entries)).await.unwrap();
        let snap = machine.mvcc.export_snapshot().unwrap();
        assert_eq!(snap.last_included_index, commands.len() as u64);
        assert_eq!(snap.current_revision, 14);
        machine.mvcc.flush_durable().unwrap();
        drop(machine);
        let db = MvccEngine::open(cfg, Arc::default()).unwrap();
        assert_eq!(db.export_snapshot().unwrap(), snap);
        let request = WatchCreateRequest {
            key: vec![0],
            range_end: vec![0],
            prev_kv: true,
            ..Default::default()
        };
        let events: Vec<_> = db
            .changes_in_revision_range(2, 14)
            .unwrap()
            .iter()
            .map(|batch| batch.events(db.cipher(), &request).unwrap())
            .collect();
        assert_eq!(events[1][0].prev_kv.as_ref().unwrap().lease, 8);
        assert_eq!(events[9].len(), 2);
        assert_eq!(events[10].len(), 4);
        let observed = (snap, events);
        assert_eq!(&observed, oracle.get_or_insert_with(|| observed.clone()));
    }
}

#[tokio::test]
async fn slow_subscriptions_resume_or_cancel_at_the_compaction_floor() {
    use crate::proto::{CompactRequest, WatchCreateRequest};
    use std::time::Duration;
    use tokio::time::timeout;
    let (_dir, _log, sm) = Builder.build().await.unwrap();
    let subscribe = || {
        sm.watch_hub.subscribe(
            WatchCreateRequest {
                key: vec![1],
                prev_kv: true,
                ..Default::default()
            },
            1,
            Arc::new(|| 1),
        )
    };
    let mut live = subscribe();
    let mut compacted = subscribe();
    let mut paused = subscribe();
    for stream in [&mut live, &mut compacted, &mut paused] {
        assert!(stream.rx.recv().await.unwrap().created);
    }
    for n in 1..=128u8 {
        let req = PutRequest::new(vec![1], vec![n]);
        let (_, change) = sm.mvcc.apply_put(u64::from(n), 1, 1, &req).unwrap();
        sm.watch_hub.publish(change.unwrap());
        if n < 4 {
            tokio::task::yield_now().await;
        }
    }
    for n in 1..=128u8 {
        let update = timeout(Duration::from_secs(1), live.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(update.header.revision, u64::from(n) + 1);
        assert_eq!(update.events[0].kv.value, [n]);
        if n > 1 {
            assert_eq!(update.events[0].prev_kv.as_ref().unwrap().value, [n - 1]);
        }
    }
    sm.mvcc
        .apply_compact(
            129,
            1,
            1,
            &CompactRequest {
                revision: 120,
                physical: true,
            },
        )
        .unwrap();
    let canceled = timeout(Duration::from_secs(1), async {
        loop {
            let item = compacted.rx.recv().await.unwrap();
            if item.canceled {
                return item;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(canceled.compact_revision, 120);
    assert!(compacted.rx.recv().await.is_none());
    assert_eq!(paused.rx.len(), 1);
    sm.watch_hub.close_all();
    timeout(Duration::from_secs(1), async {
        while !paused.rx.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
