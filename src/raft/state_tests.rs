use super::log::{Entry, LogStore, RaftTypes, id};
use super::state::Machine;
use super::{AppliedOutcome, RaftCommand};
use crate::proto::{ChoWireError, PutRequest, PutResponse, ResponseHeader};
use crate::storage::{MvccConfig, MvccEngine, RegionWal};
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
        let db = Arc::new(
            MvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap(),
        );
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
                    RaftCommand::Put(PutRequest::new(vec![0, i], vec![i]))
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
                .map(|(seq, i)| (vec![0, i], vec![i], seq as u64 + 2))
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

#[tokio::test]
async fn upstream_application_suite() {
    ApplicationSuite::test_all(&Builder).await.unwrap();
}

#[tokio::test]
async fn joint_membership_and_lease_grants_survive_a_pinned_image_and_restart() {
    use super::state::Image;
    use crate::proto::ClusterMember;
    use crate::storage::EncryptMode;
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
    drop(follower);
    let mut recovered = open(4);
    assert_eq!(recovered.applied_state().await.unwrap(), expected);
    assert_eq!(recovered.mvcc.export_snapshot().unwrap(), snapshot);
    assert_eq!(recovered.leases.lock().timers[&8].grant_index, 2);
}
