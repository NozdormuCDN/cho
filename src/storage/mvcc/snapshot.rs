use super::image::Envelope;
use super::index::Identity;
use super::key::index_key;
use super::{
    Change, CommittedWatchBatch, Membership, MvccEngine, MvccSnapshotData, PersistedMeta, Root,
    SnapshotKeyVersion, StorageError, StoredLease, ValueCipher, Version,
};
use std::sync::{Arc, atomic::Ordering};

pub(super) struct Restore {
    root: Root,
    expected: u64,
    pending: Vec<Change>,
}

impl Restore {
    pub(super) fn new(
        meta: PersistedMeta,
        members: Membership,
        leases: Vec<StoredLease>,
        bound: bool,
    ) -> Result<Self, StorageError> {
        if meta.current_revision == 0
            || meta.current_revision > i64::MAX.cast_unsigned()
            || meta.compacted_revision > meta.current_revision
        {
            return Err(StorageError::Integrity(
                "invalid snapshot revision".to_owned(),
            ));
        }
        let membership = members.membership();
        let voters = membership.get_joint_config();
        if members.log_id().is_some_and(|log| {
            log.index >= meta.applied_log_index || log.leader_id.term > meta.applied_log_term
        }) || members
            .nodes()
            .any(|(&id, node)| id == 0 || (bound && id != node.id))
            || (bound
                && meta.applied_log_index > 0
                && (members.log_id().is_none() || voters.is_empty()))
            || voters.iter().any(std::collections::BTreeSet::is_empty)
            || members
                .voter_ids()
                .any(|id| membership.get_node(&id).is_none())
        {
            return Err(StorageError::Integrity(
                "invalid snapshot membership".to_owned(),
            ));
        }
        let mut root = Root {
            meta,
            members: Arc::new(members),
            ..Root::default()
        };
        for lease in leases {
            if StoredLease::validate_grant(lease.id, lease.granted_ttl).is_err()
                || lease.granted_ttl <= 0
                || (bound && lease.grant_index == 0)
                || lease.grant_index > meta.applied_log_index
                || Arc::make_mut(&mut root.leases)
                    .insert(lease.id, Arc::new(lease))
                    .is_some()
            {
                return Err(StorageError::Integrity("invalid snapshot lease".to_owned()));
            }
        }
        Ok(Self {
            root,
            expected: meta.compacted_revision.max(2),
            pending: Vec::new(),
        })
    }

    fn finish_revision(&mut self) -> Result<(), StorageError> {
        if !self.pending.is_empty() {
            self.root
                .record(self.expected, std::mem::take(&mut self.pending))?;
            self.expected += 1;
        }
        Ok(())
    }

    pub(super) fn push(&mut self, row: Arc<Version>) -> Result<(), StorageError> {
        let m = &row.meta;
        let rev = m.mod_revision;
        let head = self.root.meta.current_revision;
        if m.key.is_empty()
            || rev < 2
            || rev > head
            || m.create_revision > rev
            || (m.version == 0 && (m.lease != 0 || m.create_revision != 0))
            || (m.version != 0 && m.create_revision < 2)
        {
            return Err(StorageError::Integrity(
                "invalid snapshot record".to_owned(),
            ));
        }
        let prior = self.root.keys.get(&index_key(&m.key), 0);
        if prior.as_ref().is_some_and(|(_, _, ts)| *ts >= rev) {
            return Err(StorageError::Integrity("unordered key versions".to_owned()));
        }
        let previous = prior
            .map(|(row, _, _)| row)
            .filter(|row| row.meta.version != 0);
        let floor = self.root.meta.compacted_revision.max(2);
        if rev < floor {
            if self.expected != floor
                || !self.pending.is_empty()
                || previous.is_some()
                || m.version == 0
            {
                return Err(StorageError::Integrity(
                    "invalid compaction anchor".to_owned(),
                ));
            }
            return self.root.insert(row);
        }
        if rev > self.expected {
            self.finish_revision()?;
        }
        let valid = match &previous {
            Some(last) => {
                m.version == 0
                    || (last.meta.version.checked_add(1) == Some(m.version)
                        && last.meta.create_revision == m.create_revision)
            }
            None => m.version == 1 && m.create_revision == rev,
        };
        if rev != self.expected || !valid {
            return Err(StorageError::Integrity(format!(
                "invalid event at revision {rev}"
            )));
        }
        if let Some(last) = &previous {
            last.envelope.cool();
        }
        self.root.insert(row.clone())?;
        self.pending.push(Change {
            current: row,
            previous,
        });
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<Root, StorageError> {
        self.finish_revision()?;
        if self.expected != self.root.meta.current_revision + 1 {
            return Err(StorageError::Integrity(
                "incomplete snapshot history".to_owned(),
            ));
        }
        let mut attached = 0;
        for (_, row, _, _) in &self.root.keys {
            if row.meta.lease != 0 {
                if !self
                    .root
                    .leases
                    .get(&row.meta.lease)
                    .is_some_and(|l| l.attached_keys.contains(&row.meta.key))
                {
                    return Err(StorageError::Integrity(
                        "missing lease attachment".to_owned(),
                    ));
                }
                attached += 1;
            }
        }
        if self
            .root
            .leases
            .values()
            .map(|l| l.attached_keys.len())
            .sum::<usize>()
            != attached
        {
            return Err(StorageError::Integrity(
                "dangling lease attachment".to_owned(),
            ));
        }
        Ok(self.root)
    }
}

impl Version {
    fn snapshot_record(&self, cipher: &ValueCipher) -> Result<SnapshotKeyVersion, StorageError> {
        let kv = self.project(cipher, true)?;
        Ok(SnapshotKeyVersion {
            key: kv.key,
            create_revision: kv.create_revision,
            mod_revision: kv.mod_revision,
            version: kv.version,
            lease: kv.lease,
            is_tombstone: kv.version == 0,
            plaintext_value: kv.value,
        })
    }
}

#[cfg(feature = "raft")]
pub(crate) struct PinnedRow<'a>(&'a ValueCipher, Arc<Version>);

#[cfg(feature = "raft")]
impl serde::Serialize for PinnedRow<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.1
            .snapshot_record(self.0)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

impl Root {
    pub(super) fn visit_image(
        &self,
        start: u64,
        end: u64,
        mut emit: impl FnMut(&Arc<Version>) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        let floor = self.meta.compacted_revision.max(2);
        if start == floor && floor > 2 {
            for (_, row, _, _) in self.keys.scan_at_ts(.., floor - 1) {
                if row.meta.version != 0 {
                    emit(row)?;
                }
            }
        }
        for revision in start..=end {
            for event in &*self.batch(revision)?.events {
                emit(&event.current)?;
            }
        }
        Ok(())
    }

    pub(crate) fn export(&self, cipher: &ValueCipher) -> Result<MvccSnapshotData, StorageError> {
        self.snapshot_with(|row| row.snapshot_record(cipher))
    }

    #[cfg(feature = "raft")]
    pub(crate) fn snapshot_view<'a>(
        &self,
        cipher: &'a ValueCipher,
    ) -> Result<MvccSnapshotData<PinnedRow<'a>>, StorageError> {
        self.snapshot_with(|row| Ok(PinnedRow(cipher, row)))
    }

    fn snapshot_with<T>(
        &self,
        project: impl Fn(Arc<Version>) -> Result<T, StorageError>,
    ) -> Result<MvccSnapshotData<T>, StorageError> {
        let floor = self.meta.compacted_revision.max(2);
        let mut rows = Vec::new();
        self.visit_image(floor, self.meta.current_revision, |row| {
            rows.push(row.clone());
            Ok(())
        })?;
        let anchors = rows.partition_point(|row| row.meta.mod_revision < floor);
        rows[..anchors].sort_by_key(|row| row.meta.mod_revision);
        let key_versions = rows.into_iter().map(project).collect::<Result<_, _>>()?;
        Ok(MvccSnapshotData {
            cluster_id: self.meta.cluster_id,
            last_included_index: self.meta.applied_log_index,
            last_included_term: self.meta.applied_log_term,
            current_revision: self.meta.current_revision,
            compacted_revision: self.meta.compacted_revision,
            members: self.members.as_ref().clone(),
            leases: self
                .leases
                .values()
                .map(|lease| (**lease).clone())
                .collect(),
            key_versions,
        })
    }
}

impl MvccEngine {
    #[doc = "Pins retained Watch batches through the requested revision."]
    #[doc = "# Errors"]
    #[doc = "Rejects compacted or missing history."]
    pub fn changes_in_revision_range(
        &self,
        start: u64,
        end: u64,
    ) -> Result<Vec<CommittedWatchBatch>, StorageError> {
        if start == 0 || start > end {
            return Ok(Vec::new());
        }
        let root = self.root.read().clone();
        if start < root.meta.compacted_revision {
            return Err(StorageError::Compacted {
                compact_revision: root.meta.compacted_revision,
            });
        }
        (start.max(2)..=end.min(root.meta.current_revision))
            .map(|r| root.batch(r))
            .collect()
    }

    #[cfg(feature = "raft")]
    pub(crate) fn snapshot_view(&self) -> Result<MvccSnapshotData<PinnedRow<'_>>, StorageError> {
        let root = self.root.read().clone();
        root.snapshot_view(&self.cipher)
    }

    #[doc = "Exports a portable snapshot from one pinned root."]
    #[doc = "# Errors"]
    #[doc = "Rejects unreadable or unauthenticated data."]
    pub fn export_snapshot(&self) -> Result<MvccSnapshotData, StorageError> {
        let root = self.root.read().clone();
        root.export(&self.cipher)
    }

    #[doc = "Validates a peer image and publishes it under the receiving member's key."]
    #[doc = "# Errors"]
    #[doc = "Rejects stale and inconsistent images or a failed manifest sync."]
    pub fn install_snapshot(&self, snap: &MvccSnapshotData) -> Result<(), StorageError> {
        let mut images = self.images.lock();
        let mut current = self.root.write();
        let local = current.meta;
        if snap.cluster_id != local.cluster_id
            || snap.last_included_index < local.applied_log_index
            || snap.last_included_term < local.applied_log_term
            || snap.current_revision < local.current_revision
            || snap.compacted_revision < local.compacted_revision
        {
            return Err(StorageError::Integrity(
                "incompatible or stale MVCC snapshot".to_owned(),
            ));
        }
        if snap.last_included_index == local.applied_log_index && local.applied_log_index != 0 {
            if current.export(&self.cipher)? != *snap {
                return Err(StorageError::Integrity(
                    "conflicting snapshot at applied index".to_owned(),
                ));
            }
            return Ok(());
        }
        let meta = PersistedMeta {
            cluster_id: snap.cluster_id,
            applied_log_index: snap.last_included_index,
            applied_log_term: snap.last_included_term,
            current_revision: snap.current_revision,
            compacted_revision: snap.compacted_revision,
        };
        let mut restored = Restore::new(
            meta,
            snap.members.clone(),
            snap.leases.clone(),
            images.member_id.is_some(),
        )?;
        for v in &snap.key_versions {
            if v.is_tombstone != (v.version == 0)
                || (v.is_tombstone && !v.plaintext_value.is_empty())
            {
                return Err(StorageError::Integrity(
                    "invalid snapshot tombstone".to_owned(),
                ));
            }
            let sealed = if v.is_tombstone {
                Vec::new()
            } else {
                self.cipher
                    .seal(&v.key, v.mod_revision, &v.plaintext_value)?
            };
            let meta = Identity {
                key: v.key.clone(),
                create_revision: v.create_revision,
                mod_revision: v.mod_revision,
                version: v.version,
                lease: v.lease,
            };
            restored.push(Arc::new(Version {
                meta,
                envelope: Envelope::new(sealed),
            }))?;
        }
        let root = restored.finish()?;
        images.publish(&root, true)?;
        self.segment_bytes.store(images.bytes(), Ordering::Release);
        if let Some(cache) = self.cache() {
            cache.clear();
        }
        *current = root;
        self.current_revision
            .store(meta.current_revision, Ordering::Release);
        Ok(())
    }
}
