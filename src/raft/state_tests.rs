use super::log::{Entry, LogStore, RaftTypes, id};
use super::state::Machine;
use super::{AppliedOutcome, RaftCommand};
use crate::proto::{ChoWireError, PutRequest, PutResponse, ResponseHeader};
use crate::storage::{MvccConfig, RedbMvccEngine, RegionWal};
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
            RedbMvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default())
                .unwrap(),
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
