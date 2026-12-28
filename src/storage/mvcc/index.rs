use super::image::Envelope;
use super::key::{encode_user_key, index_key};
use super::{
    CommittedWatchBatch, KeyValue, Membership, PersistedMeta, PutRequest, StorageError,
    StoredLease, ValueCipher, WatchEventKind,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use vart::{FixedSizeKey, VariableSizeKey, art::Tree};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Identity {
    pub(super) key: Vec<u8>,
    pub(super) create_revision: u64,
    pub(super) mod_revision: u64,
    pub(super) version: u64,
    pub(super) lease: i64,
}

#[derive(Debug)]
pub(super) struct Version {
    pub(super) meta: Identity,
    pub(super) envelope: Envelope,
}

impl Version {
    pub(super) fn kind(&self) -> WatchEventKind {
        if self.meta.version == 0 {
            WatchEventKind::Delete
        } else {
            WatchEventKind::Put
        }
    }

    pub(super) fn project(
        &self,
        cipher: &ValueCipher,
        with_value: bool,
    ) -> Result<KeyValue, StorageError> {
        let meta = &self.meta;
        let value = if with_value && meta.version != 0 {
            self.envelope.read(|bytes| {
                Ok(std::mem::take(&mut *cipher.open(
                    &meta.key,
                    meta.mod_revision,
                    bytes,
                )?))
            })?
        } else {
            Vec::new()
        };
        Ok(KeyValue {
            key: meta.key.clone(),
            create_revision: meta.create_revision,
            mod_revision: meta.mod_revision,
            version: meta.version,
            lease: meta.lease,
            value,
        })
    }
}

#[derive(Debug)]
pub(super) struct Change {
    pub(super) current: Arc<Version>,
    pub(super) previous: Option<Arc<Version>>,
}

impl Change {
    pub(super) fn previous_value(
        &self,
        cipher: &ValueCipher,
        requested: bool,
    ) -> Result<Option<KeyValue>, StorageError> {
        if requested {
            self.previous
                .as_ref()
                .map(|row| row.project(cipher, true))
                .transpose()
        } else {
            Ok(None)
        }
    }

    pub(super) fn delete(previous: Arc<Version>, revision: u64) -> Self {
        let meta = Identity {
            key: previous.meta.key.clone(),
            create_revision: 0,
            mod_revision: revision,
            version: 0,
            lease: 0,
        };
        Self {
            current: Arc::new(Version {
                meta,
                envelope: Envelope::new(Vec::new()),
            }),
            previous: Some(previous),
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct Root {
    pub(super) meta: PersistedMeta,
    pub(super) members: Arc<Membership>,
    pub(super) scans: Arc<super::range::Scans>,
    pub(super) leases: Arc<BTreeMap<i64, Arc<StoredLease>>>,
    pub(super) keys: Tree<VariableSizeKey, Arc<Version>>,
    pub(super) revisions: Tree<FixedSizeKey<8>, CommittedWatchBatch>,
}

impl Root {
    #[cfg(feature = "raft")]
    pub(crate) fn applied_state(&self) -> (Option<crate::storage::wal::LogId>, Membership) {
        let log = self
            .meta
            .applied_log_index
            .checked_sub(1)
            .map(|i| crate::storage::wal::LogId::new_term_index(self.meta.applied_log_term, i));
        (log, self.members.as_ref().clone())
    }

    pub(super) fn get(&self, key: &[u8], revision: u64) -> Option<Arc<Version>> {
        let (row, _, _) = if revision == 0 {
            self.keys.get_by_slice(&encode_user_key(key), 0)
        } else {
            self.keys
                .get_at_ts_by_slice(&encode_user_key(key), revision)
        }?;
        (row.meta.version != 0).then_some(row)
    }

    pub(super) fn prepare_put(
        &self,
        req: &PutRequest,
        revision: u64,
        cipher: &ValueCipher,
    ) -> Result<Change, StorageError> {
        let previous = self.get(&req.key, 0);
        if (req.ignore_value || req.ignore_lease) && previous.is_none() {
            return Err(StorageError::InvalidArgument(
                "etcdserver: key not found for ignore_value/ignore_lease".to_owned(),
            ));
        }
        let old = previous.as_ref().map(|row| &row.meta);
        let lease = if req.ignore_lease {
            old.map_or(0, |v| v.lease)
        } else {
            req.lease
        };
        if lease != 0 && !self.leases.contains_key(&lease) {
            return Err(StorageError::LeaseNotFound(lease));
        }
        let meta = Identity {
            key: req.key.clone(),
            create_revision: old.map_or(revision, |v| v.create_revision),
            mod_revision: revision,
            version: old.map_or(1, |v| v.version + 1),
            lease,
        };
        let sealed = if let Some(row) = &previous
            && req.ignore_value
        {
            row.envelope.read(|bytes| {
                let plain = cipher.open(&req.key, row.meta.mod_revision, bytes)?;
                cipher.seal(&req.key, revision, &plain)
            })?
        } else {
            cipher.seal(&req.key, revision, &req.value)?
        };
        Ok(Change {
            current: Arc::new(Version {
                meta,
                envelope: Envelope::new(sealed),
            }),
            previous,
        })
    }

    pub(super) fn insert(&mut self, row: Arc<Version>) -> Result<(), StorageError> {
        let key = index_key(&row.meta.key);
        let ts = row.meta.mod_revision;
        self.keys.insert(&key, row, 0, ts)?;
        Ok(())
    }

    pub(super) fn apply(&mut self, change: &Change) -> Result<(), StorageError> {
        let key = &change.current.meta.key;
        let before = change.previous.as_ref().map_or(0, |row| row.meta.lease);
        let after = change.current.meta.lease;
        if before != after {
            let leases = Arc::make_mut(&mut self.leases);
            if before != 0 {
                let lease = leases
                    .get_mut(&before)
                    .ok_or_else(|| StorageError::Integrity("missing attached lease".to_owned()))?;
                Arc::make_mut(lease).attached_keys.remove(key);
            }
            if after != 0 {
                let lease = leases
                    .get_mut(&after)
                    .ok_or(StorageError::LeaseNotFound(after))?;
                Arc::make_mut(lease).attached_keys.insert(key.clone());
            }
        }
        self.insert(change.current.clone())
    }

    pub(super) fn record(
        &mut self,
        revision: u64,
        events: Vec<Change>,
    ) -> Result<CommittedWatchBatch, StorageError> {
        let batch = CommittedWatchBatch {
            revision,
            events: events.into(),
        };
        let key = FixedSizeKey::from_slice(&revision.to_be_bytes());
        self.revisions
            .insert(&key, batch.clone(), revision, revision)?;
        Ok(batch)
    }

    pub(super) fn batch(&self, revision: u64) -> Result<CommittedWatchBatch, StorageError> {
        self.revisions
            .get_by_slice(&revision.to_be_bytes(), 0)
            .map(|(batch, _, _)| batch)
            .ok_or_else(|| StorageError::Integrity(format!("missing Watch revision {revision}")))
    }

    pub(super) fn prune(&mut self, limit: usize) -> Result<usize, StorageError> {
        let floor = self.meta.compacted_revision;
        let obsolete: Vec<_> = self
            .revisions
            .iter()
            .map(|(_, batch, _, _)| batch.revision)
            .take_while(|&revision| revision < floor)
            .take(limit)
            .collect();
        for &revision in &obsolete {
            let batch = self.batch(revision)?;
            self.revisions
                .remove(&FixedSizeKey::from_slice(&revision.to_be_bytes()));
            for change in &*batch.events {
                let key = index_key(&change.current.meta.key);
                let Some((last, _, _)) = self.keys.get_at_ts(&key, floor - 1) else {
                    continue;
                };
                if last.meta.mod_revision != revision {
                    continue;
                }

                let versions = self
                    .keys
                    .get_version_history(&key)
                    .ok_or_else(|| StorageError::Integrity("missing key history".to_owned()))?;
                self.keys.remove(&key);
                for (version, _, timestamp) in versions {
                    if timestamp >= floor || (timestamp == revision && version.meta.version != 0) {
                        self.insert(version)?;
                    }
                }
            }
        }
        Ok(obsolete.len())
    }
}
