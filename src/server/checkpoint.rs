use std::path::Path;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{ChoDaemonToml, ChoError, config};
use crate::client::ChoClient;
use crate::proto::{ClusterMember, KeyValue, MaintenanceStatus, RangeRequest};
use crate::raft::LogPayload;
use crate::storage::mvcc::READABLE_FORMATS;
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

#[doc = "Probe the local Unix socket without a leader or network fallback."]
#[doc = "# Errors"]
#[doc = "Fails on timeout, local RPC failure, or divergence from the supplied checkpoint."]
pub async fn probe_local(
    socket: &Path,
    expected: Option<&Checkpoint>,
) -> Result<MaintenanceStatus, ChoError> {
    tokio::time::timeout(Duration::from_secs(2), async {
        let client = ChoClient::connect_unix(socket).await?;
        let status = client.status().await?;
        if status.db_size_in_use == 0 {
            return Err(StorageError::Integrity("local storage unavailable".to_owned()).into());
        }
        let mut request = RangeRequest::point(
            expected.map_or_else(|| vec![0], |point| point.key.as_bytes().to_vec()),
        );
        request.serializable = true;
        request.count_only = expected.is_none();
        let result = client.range(request).await?;
        let same_node = |header: &crate::proto::ResponseHeader| {
            header.cluster_id == status.header.cluster_id
                && header.member_id == status.header.member_id
                && header.revision >= status.header.revision
        };
        if !same_node(&result.header) {
            return Err(
                StorageError::Integrity("node changed during local probe".to_owned()).into(),
            );
        }
        let Some(point) = expected else {
            return Ok(status);
        };
        if !READABLE_FORMATS.contains(&point.format)
            || status.header.cluster_id != point.cluster_id
            || status.header.member_id != point.member_id
            || status.raft_applied_index < point.commit_index
            || status.raft_term < point.commit_term
            || status.header.revision < point.revision
        {
            return Err(StorageError::Integrity(
                "local identity or position differs from checkpoint".to_owned(),
            )
            .into());
        }
        let members = client.member_list(false).await?;
        if !same_node(&members.header) || members.members != point.members {
            return Err(StorageError::Integrity(
                "local membership differs from checkpoint".to_owned(),
            )
            .into());
        }
        let [record] = result.kvs.as_slice() else {
            return Err(StorageError::Integrity("checkpoint record missing".to_owned()).into());
        };
        if fingerprint(record)? != point.record_sha256 {
            return Err(StorageError::Integrity("checkpoint record changed".to_owned()).into());
        }
        Ok(status)
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "local Cho probe timed out"))?
}

impl Checkpoint {
    #[doc = "Read the closed volume without starting a server or repairing the WAL."]
    #[doc = "# Errors"]
    #[doc = "Fails on missing or unreadable data, identity mismatch or an incomplete checkpoint."]
    pub fn capture(config: &ChoDaemonToml, key: &str) -> Result<Self, ChoError> {
        let manifest = config.data_dir.join(config::MVCC_FILE);
        let (mode, kek) = config.encryption(false)?;
        let cipher = ValueCipher::new(mode, kek.as_ref())?;
        let checkpoint::Record {
            lock: _lock,
            format,
            meta,
            mut members,
            kv,
        } = checkpoint::read(&manifest, &cipher, config.node_id, key.as_bytes())?;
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
            &cipher,
            Some(wal::VolumeId {
                cluster: meta.cluster_id,
                member: config.node_id,
            }),
            |bytes| {
                let (_, trailing) = postcard::take_from_bytes::<LogPayload>(bytes)?;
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
