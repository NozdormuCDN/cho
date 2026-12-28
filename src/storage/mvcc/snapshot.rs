use super::{
    CacheChange, CommittedWatchBatch, KEY_REVS_TABLE, KeyValue, LEASES_TABLE, META_MEMBERS_KEY,
    META_TABLE, Membership, MvccSnapshotData, PersistedMeta, REV_INDEX_TABLE, RedbMvccEngine,
    SnapshotKeyVersion, StorageError, StoredPrevRecord, StoredRevEvent, StoredVersionRecord,
    WatchEvent, WatchEventKind, decode_composite_key, encode_composite_key,
};
use redb::{Durability, ReadTransaction, ReadableDatabase, ReadableTable, WriteTransaction};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

impl From<KeyValue> for SnapshotKeyVersion {
    fn from(kv: KeyValue) -> Self {
        Self {
            key: kv.key,
            create_revision: kv.create_revision,
            mod_revision: kv.mod_revision,
            version: kv.version,
            lease: kv.lease,
            is_tombstone: kv.version == 0,
            plaintext_value: kv.value,
        }
    }
}

impl RedbMvccEngine {
    /// Replays committed watch batches from `REV_INDEX` in `[start_rev_inclusive ..= end_rev_inclusive]`
    /// for `WatchHub` historical catch-up and `RecvError::Lagged` fallback.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Compacted`] if `start_rev_inclusive < compacted_revision`, or
    /// [`StorageError`] on `redb`/AEAD failure.
    pub fn changes_in_revision_range(
        &self,
        start_rev_inclusive: u64,
        end_rev_inclusive: u64,
    ) -> Result<Vec<CommittedWatchBatch>, StorageError> {
        if start_rev_inclusive == 0 || start_rev_inclusive > end_rev_inclusive {
            return Ok(Vec::new());
        }
        let rtxn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let meta_tbl = rtxn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let meta = PersistedMeta::read(&meta_tbl)?;
        if start_rev_inclusive < meta.compacted_revision {
            return Err(StorageError::Compacted {
                compact_revision: meta.compacted_revision,
            });
        }
        let mut batches = Vec::new();
        self.read_history(
            &rtxn,
            start_rev_inclusive,
            end_rev_inclusive.min(meta.current_revision),
            |batch| batches.push(batch),
        )?;
        Ok(batches)
    }

    fn read_history(
        &self,
        rtxn: &ReadTransaction,
        start: u64,
        end: u64,
        mut emit: impl FnMut(CommittedWatchBatch),
    ) -> Result<(), StorageError> {
        let mut expected = start.max(2);
        if expected > end {
            return Ok(());
        }
        let rev_tbl = rtxn
            .open_table(REV_INDEX_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;

        for item in rev_tbl
            .range(expected..=end)
            .map_err(|e| StorageError::Redb(e.to_string()))?
        {
            let (rk, rv) = item.map_err(|e| StorageError::Redb(e.to_string()))?;
            let rev = rk.value();
            let stored_events: Vec<StoredRevEvent> = postcard::from_bytes(rv.value())?;
            if rev != expected
                || stored_events.is_empty()
                || stored_events.iter().any(|event| event.mod_revision != rev)
            {
                return Err(StorageError::Integrity(format!(
                    "invalid watch history at revision {expected}"
                )));
            }
            expected += 1;
            let mut events = Vec::with_capacity(stored_events.len());
            for sev in stored_events {
                let value = if sev.kind == WatchEventKind::Delete {
                    Vec::new()
                } else {
                    (*self
                        .cipher
                        .open(&sev.key, sev.mod_revision, &sev.envelope_value)?)
                    .clone()
                };
                let prev_kv = if let Some(prev) = sev.prev {
                    let pval =
                        (*self
                            .cipher
                            .open(&sev.key, prev.mod_revision, &prev.envelope_value)?)
                        .clone();
                    Some(KeyValue {
                        key: sev.key.clone(),
                        create_revision: prev.create_revision,
                        mod_revision: prev.mod_revision,
                        version: prev.version,
                        value: pval,
                        lease: prev.lease,
                    })
                } else {
                    None
                };
                events.push(WatchEvent {
                    kind: sev.kind,
                    kv: KeyValue {
                        key: sev.key,
                        create_revision: sev.create_revision,
                        mod_revision: sev.mod_revision,
                        version: sev.version,
                        value,
                        lease: sev.lease,
                    },
                    prev_kv,
                });
            }
            emit(CommittedWatchBatch {
                revision: rev,
                events,
            });
        }
        if expected <= end {
            return Err(StorageError::Integrity(format!(
                "watch history ends before revision {expected}"
            )));
        }
        Ok(())
    }

    /// Exports a consistent [`MvccSnapshotData`] snapshot of the entire MVCC state machine.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on `redb` read or decryption error.
    pub fn export_snapshot(&self) -> Result<MvccSnapshotData, StorageError> {
        let (txn, _, _) = self.pin()?;
        self.export_pinned(&txn)
    }

    pub(crate) fn pin(&self) -> Result<(ReadTransaction, PersistedMeta, Membership), StorageError> {
        let rtxn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let (meta, membership) = Self::snapshot_meta(&rtxn)?;
        Ok((rtxn, meta, membership))
    }

    fn snapshot_meta(txn: &ReadTransaction) -> Result<(PersistedMeta, Membership), StorageError> {
        let table = txn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let meta = PersistedMeta::read(&table)?;
        let members = table
            .get(META_MEMBERS_KEY)
            .map_err(|e| StorageError::Redb(e.to_string()))?
            .map(|g| postcard::from_bytes(g.value()))
            .transpose()?
            .unwrap_or_default();
        Ok((meta, members))
    }

    pub(crate) fn export_pinned(
        &self,
        rtxn: &ReadTransaction,
    ) -> Result<MvccSnapshotData, StorageError> {
        let (meta, members) = Self::snapshot_meta(rtxn)?;
        let lease_tbl = rtxn
            .open_table(LEASES_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut leases = Vec::new();
        for item in lease_tbl
            .iter()
            .map_err(|e| StorageError::Redb(e.to_string()))?
        {
            let (_k, v) = item.map_err(|e| StorageError::Redb(e.to_string()))?;
            leases.push(postcard::from_bytes(v.value())?);
        }

        let floor = meta.compacted_revision.max(2);
        let mut anchors = BTreeMap::new();
        if floor > 2 {
            let key_tbl = rtxn
                .open_table(KEY_REVS_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            for item in key_tbl
                .iter()
                .map_err(|e| StorageError::Redb(e.to_string()))?
            {
                let (ck, cv) = item.map_err(|e| StorageError::Redb(e.to_string()))?;
                let (key, mod_revision) = decode_composite_key(ck.value())?;
                if mod_revision >= floor || anchors.contains_key(&key) {
                    continue;
                }
                let rec: StoredVersionRecord = postcard::from_bytes(cv.value())?;
                let anchor = if rec.is_tombstone {
                    None
                } else {
                    Some(SnapshotKeyVersion {
                        plaintext_value: self
                            .cipher
                            .open(&key, mod_revision, &rec.envelope_value)?
                            .to_vec(),
                        key: key.clone(),
                        create_revision: rec.create_revision,
                        mod_revision,
                        version: rec.version,
                        lease: rec.lease,
                        is_tombstone: false,
                    })
                };
                anchors.insert(key, anchor);
            }
        }
        let mut key_versions = Vec::new();
        self.read_history(rtxn, floor, meta.current_revision, |batch| {
            for event in batch.events {
                if let Some(prev) = event.prev_kv
                    && prev.mod_revision < floor
                {
                    anchors.insert(prev.key.clone(), Some(prev.into()));
                }
                key_versions.push(event.kv.into());
            }
        })?;
        key_versions.extend(anchors.into_values().flatten());
        key_versions.sort_by_key(|version| version.mod_revision);
        Ok(MvccSnapshotData {
            cluster_id: meta.cluster_id,
            last_included_index: meta.applied_log_index,
            last_included_term: meta.applied_log_term,
            current_revision: meta.current_revision,
            compacted_revision: meta.compacted_revision,
            members,
            leases,
            key_versions,
        })
    }

    /// Atomically replaces the MVCC state machine with `snap` (re-encrypting values under this
    /// node's local [`ValueCipher`], clearing `ShardedS3Fifo`, and committing durably).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on `redb` transaction or cipher failure.
    pub fn install_snapshot(&self, snap: &MvccSnapshotData) -> Result<(), StorageError> {
        let mut committed = self.write_gate.lock();
        if snap.cluster_id != committed.cluster_id
            || snap.last_included_index < committed.applied_log_index
            || snap.last_included_term < committed.applied_log_term
            || snap.current_revision < committed.current_revision
            || snap.compacted_revision < committed.compacted_revision
            || snap.compacted_revision > snap.current_revision
        {
            return Err(StorageError::Integrity(
                "incompatible or stale MVCC snapshot".to_owned(),
            ));
        }
        if snap.last_included_index == committed.applied_log_index
            && committed.applied_log_index != 0
        {
            if snap.last_included_term != committed.applied_log_term
                || snap.current_revision != committed.current_revision
                || snap.members != self.load_persisted_members()?.unwrap_or_default()
            {
                return Err(StorageError::Integrity(
                    "conflicting snapshot at applied index".to_owned(),
                ));
            }
            return Ok(());
        }
        let mut wtxn = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        wtxn.set_durability(Durability::Immediate)
            .map_err(|e| StorageError::Redb(e.to_string()))?;

        wtxn.delete_table(KEY_REVS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        wtxn.delete_table(REV_INDEX_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        wtxn.delete_table(LEASES_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;

        {
            let mut lease_tbl = wtxn
                .open_table(LEASES_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            for lease in &snap.leases {
                let enc = postcard::to_stdvec(lease)?;
                lease_tbl
                    .insert(lease.id, enc.as_slice())
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
            }
        }

        {
            let mut meta_tbl = wtxn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let enc_members = postcard::to_stdvec(&snap.members)?;
            meta_tbl
                .insert(META_MEMBERS_KEY, enc_members.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }

        self.restore_versions(&wtxn, snap)?;
        let meta = PersistedMeta {
            cluster_id: snap.cluster_id,
            current_revision: snap.current_revision,
            compacted_revision: snap.compacted_revision,
            pruned_up_to_revision: snap.compacted_revision,
            applied_log_index: snap.last_included_index,
            applied_log_term: snap.last_included_term,
        };
        self.save_meta_and_commit(&mut committed, meta, wtxn, CacheChange::Reset)?;
        self.unsynced_commits.store(0, Ordering::Release);
        Ok(())
    }

    fn restore_versions(
        &self,
        wtxn: &WriteTransaction,
        snap: &MvccSnapshotData,
    ) -> Result<(), StorageError> {
        let mut key_tbl = wtxn
            .open_table(KEY_REVS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut rev_tbl = wtxn
            .open_table(REV_INDEX_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut versions: Vec<_> = snap.key_versions.iter().collect();
        versions.sort_by_key(|version| version.mod_revision);
        let mut previous = BTreeMap::<&[u8], &SnapshotKeyVersion>::new();
        let mut expected = snap.compacted_revision.max(2);
        for group in versions.chunk_by(|a, b| a.mod_revision == b.mod_revision) {
            let revision = group[0].mod_revision;
            if revision > snap.current_revision || revision > expected || revision < 2 {
                return Err(StorageError::Integrity(format!(
                    "invalid snapshot revision {revision}, expected {expected}"
                )));
            }
            let mut events = Vec::new();
            for &kv in group {
                let envelope = if kv.is_tombstone {
                    Vec::new()
                } else {
                    self.cipher
                        .seal(&kv.key, kv.mod_revision, &kv.plaintext_value)?
                };
                let rec = StoredVersionRecord {
                    create_revision: kv.create_revision,
                    version: kv.version,
                    lease: kv.lease,
                    is_tombstone: kv.is_tombstone,
                    envelope_value: envelope.clone(),
                };
                let ck = encode_composite_key(&kv.key, kv.mod_revision);
                let rec_bytes = postcard::to_stdvec(&rec)?;
                key_tbl
                    .insert(ck.as_slice(), rec_bytes.as_slice())
                    .map_err(|e| StorageError::Redb(e.to_string()))?;

                let prior = if kv.is_tombstone {
                    previous.remove(kv.key.as_slice())
                } else {
                    previous.insert(&kv.key, kv)
                };
                if revision >= snap.compacted_revision {
                    let prev = if let Some(prior) = prior {
                        Some(StoredPrevRecord {
                            create_revision: prior.create_revision,
                            mod_revision: prior.mod_revision,
                            version: prior.version,
                            lease: prior.lease,
                            envelope_value: self.cipher.seal(
                                &prior.key,
                                prior.mod_revision,
                                &prior.plaintext_value,
                            )?,
                        })
                    } else {
                        None
                    };
                    events.push(StoredRevEvent {
                        kind: if kv.is_tombstone {
                            WatchEventKind::Delete
                        } else {
                            WatchEventKind::Put
                        },
                        key: kv.key.clone(),
                        create_revision: kv.create_revision,
                        mod_revision: kv.mod_revision,
                        version: kv.version,
                        lease: kv.lease,
                        envelope_value: envelope,
                        prev,
                    });
                }
            }
            if !events.is_empty() {
                let encoded = postcard::to_stdvec(&events)?;
                rev_tbl
                    .insert(revision, encoded.as_slice())
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                expected += 1;
            }
        }
        if expected <= snap.current_revision {
            return Err(StorageError::Integrity(format!(
                "missing snapshot revision {expected}"
            )));
        }
        Ok(())
    }
}
