use aws_lc_rs::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{ChoDaemonToml, ChoError, config};
use crate::proto::{ClusterMember, KeyValue};
use crate::raft::RaftCommand;
use crate::storage::{StorageError, ValueCipher, mvcc::checkpoint, wal};

#[doc = "A stopped node's durable position and proof of a specific non-leased record."]
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    format: u8,
    cluster_id: u64,
    member_id: u64,
    members: Vec<ClusterMember>,
    commit_index: u64,
    commit_term: u64,
    revision: u64,
    key: String,
    record_sha256: Vec<u8>,
}

fn fingerprint(kv: &KeyValue) -> Result<Vec<u8>, StorageError> {
    let record = Zeroizing::new(postcard::to_stdvec(kv)?);
    Ok(digest(&SHA256, &record).as_ref().to_vec())
}

impl Checkpoint {
    #[doc = "Read the closed volume without starting a server or repairing the WAL."]
    #[doc = "# Errors"]
    #[doc = "Fails on missing or unreadable data, identity mismatch or an incomplete checkpoint."]
    pub fn capture(config: &ChoDaemonToml, key: &str) -> Result<Self, ChoError> {
        let db = redb::ReadOnlyDatabase::open(config.data_dir.join(config::MVCC_FILE))
            .map_err(|err| StorageError::Redb(err.to_string()))?;
        let (mode, kek) = config.encryption(false)?;
        let cipher = ValueCipher::new(mode, kek.as_ref())?;
        let checkpoint::Record {
            format,
            meta,
            mut members,
            kv,
        } = checkpoint::read(&db, &cipher, key.as_bytes())?;
        members.sort_unstable_by_key(|m| m.id);
        if meta.cluster_id != config.cluster_id
            || config.node_id == 0
            || !members.iter().any(|m| m.id == config.node_id)
            || members.windows(2).any(|pair| pair[0].id == pair[1].id)
        {
            return Err(ChoError::Config(
                "cluster or membership mismatch".to_owned(),
            ));
        }
        wal::verify_checkpoint(
            &config.data_dir.join(config::WAL_DIR),
            meta.applied_log_index,
            meta.applied_log_term,
            |bytes| {
                let (_, trailing) = postcard::take_from_bytes::<RaftCommand>(bytes)?;
                if !trailing.is_empty() {
                    return Err(StorageError::Integrity(
                        "unrecognized Raft command data".to_owned(),
                    ));
                }
                Ok(())
            },
        )?;
        Ok(Self {
            format,
            cluster_id: meta.cluster_id,
            member_id: config.node_id,
            members,
            commit_index: meta.applied_log_index,
            commit_term: meta.applied_log_term,
            revision: meta.current_revision,
            key: key.to_owned(),
            record_sha256: fingerprint(&kv)?,
        })
    }

    #[doc = "Verify the exact stopped volume with the current reader."]
    #[doc = "# Errors"]
    #[doc = "Fails when the reader cannot reproduce the complete checkpoint."]
    pub fn verify(&self, config: &ChoDaemonToml) -> Result<(), ChoError> {
        if Self::capture(config, &self.key)? != *self {
            return Err(
                StorageError::Integrity("volume differs from checkpoint".to_owned()).into(),
            );
        }
        Ok(())
    }
}
