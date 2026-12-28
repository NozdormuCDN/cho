use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::proto::{
    ClusterMember, CompactRequest, CompactResponse, DeleteRangeRequest, DeleteRangeResponse,
    KeyValue, LeaseGrantResponse, LeaseRevokeResponse, PutRequest, PutResponse, ResponseHeader,
    WatchCreateRequest, WatchEvent, WatchEventKind,
};
use crate::storage::{ChoCongestionController, ShardedS3Fifo, StorageError};
use image::Images;
pub(crate) use index::Root;
use index::{Change, Version};

#[cfg(feature = "server")]
pub(crate) mod checkpoint;
mod cipher;
mod image;
#[cfg(test)]
mod image_tests;
mod index;
mod key;
mod range;
mod snapshot;
mod transaction;
#[cfg(test)]
mod transaction_tests;

pub use cipher::{EncryptMode, ValueCipher};
pub use key::{decode_composite_key, encode_composite_key};

pub(crate) type ClusterMembership = openraft::Membership<u64, ClusterMember>;
pub(crate) type Membership = openraft::StoredMembership<super::wal::Term, ClusterMembership>;

#[cfg(feature = "raft")]
pub(crate) fn descriptors(membership: &ClusterMembership) -> Vec<ClusterMember> {
    let voters = membership.voter_ids().collect::<BTreeSet<_>>();
    membership
        .nodes()
        .map(|(&id, member)| ClusterMember {
            id,
            is_learner: !voters.contains(&id),
            ..member.clone()
        })
        .collect()
}

#[doc = "Writer epoch for the WAL, immutable segments and manifest."]
pub const STORAGE_FORMAT: u8 = 5;
#[doc = "Supported storage epochs."]
pub const READABLE_FORMATS: &[u8] = &[STORAGE_FORMAT];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedMeta {
    pub(crate) cluster_id: u64,
    pub(crate) current_revision: u64,
    compacted_revision: u64,
    pub(crate) applied_log_index: u64,
    pub(crate) applied_log_term: u64,
}

impl PersistedMeta {
    fn resolve_revision(self, requested: u64, latest: u64) -> Result<u64, StorageError> {
        if requested == 0 {
            Ok(latest)
        } else if requested < self.compacted_revision {
            Err(StorageError::Compacted {
                compact_revision: self.compacted_revision,
            })
        } else if requested > self.current_revision {
            Err(StorageError::FutureRevision {
                requested,
                current: self.current_revision,
            })
        } else {
            Ok(requested)
        }
    }
}
#[doc = "Persistent lease with its attached keys."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredLease {
    /// Lease identifier.
    pub id: i64,
    /// Original granted TTL in seconds.
    pub granted_ttl: i64,
    #[doc = "Applied log position that created this lease incarnation."]
    pub grant_index: u64,
    /// Keys currently attached to this lease.
    pub attached_keys: BTreeSet<Vec<u8>>,
}

impl StoredLease {
    pub(crate) fn validate_grant(id: i64, ttl: i64) -> Result<(), StorageError> {
        if id <= 0 {
            return Err(StorageError::InvalidArgument(
                "lease ID must be positive".to_owned(),
            ));
        }
        if ttl > 9_000_000_000 {
            return Err(StorageError::InvalidArgument(
                "lease TTL exceeds maximum".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Portable MVCC state machine snapshot image used for Raft `InstallSnapshot` and
/// `Maintenance/Snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MvccSnapshotData<Record = SnapshotKeyVersion> {
    /// Cluster ID.
    pub cluster_id: u64,
    /// Last included Raft log index.
    pub last_included_index: u64,
    /// Last included Raft log term.
    pub last_included_term: u64,
    /// Current MVCC revision.
    pub current_revision: u64,
    /// Compacted MVCC revision floor.
    pub compacted_revision: u64,
    /// Cluster membership table at `last_included_index`.
    pub members: Membership,
    /// All active leases.
    pub leases: Vec<StoredLease>,
    /// Decrypted `(composite_key, create_revision, mod_revision, version, lease, is_tombstone, plaintext)` entries.
    pub key_versions: Vec<Record>,
}

/// Single multi-version record inside [`MvccSnapshotData`] (stored decrypted so replicas with
/// distinct local disk KEKs re-seal under their own `ValueCipher` upon install).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotKeyVersion {
    /// Raw user key.
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    /// Key creation revision.
    pub create_revision: u64,
    /// Revision of this version.
    pub mod_revision: u64,
    /// Key version counter (`0` on tombstones).
    pub version: u64,
    /// Attached lease ID.
    pub lease: i64,
    /// Whether this record is a deletion tombstone.
    pub is_tombstone: bool,
    /// Decrypted value bytes (empty on tombstones).
    #[serde(with = "serde_bytes")]
    pub plaintext_value: Vec<u8>,
}

/// Configuration for [`MvccEngine`].
#[derive(Debug, Clone)]
pub struct MvccConfig {
    /// Path to the state manifest.
    pub db_path: PathBuf,
    /// Deterministic cluster ID.
    pub cluster_id: u64,
    /// At-rest value encryption mode.
    pub encrypt_mode: EncryptMode,
    /// Optional 32-byte `AES-256-GCM` key.
    pub encryption_key: Option<[u8; 32]>,
    /// L1 `S3-FIFO` shard count.
    pub l1_shards: usize,
    /// L1 `S3-FIFO` max byte capacity.
    pub l1_max_bytes: usize,
    /// L1 `S3-FIFO` max entry capacity.
    pub l1_max_entries: usize,
    #[doc = "Evict durable historical values from the resident index."]
    pub spill_history: bool,
}

impl MvccConfig {
    #[doc = "Creates a configuration using a local manifest path."]
    #[must_use]
    pub fn new(db_path: impl Into<PathBuf>, cluster_id: u64) -> Self {
        Self {
            db_path: db_path.into(),
            cluster_id,
            encrypt_mode: EncryptMode::None,
            encryption_key: None,
            l1_shards: 16,
            l1_max_bytes: 0,
            l1_max_entries: 16_384,
            spill_history: false,
        }
    }
}

#[doc = "One immutable revision shared by the indexes, snapshots and Watch subscribers."]
#[derive(Clone, Debug)]
pub struct CommittedWatchBatch {
    #[doc = "Revision shared by all events."]
    pub revision: u64,
    events: Arc<[Change]>,
}

impl CommittedWatchBatch {
    #[doc = "Projects only matching events, opening their requested values on demand."]
    #[doc = "# Errors"]
    #[doc = "Returns an error on missing or unauthenticated data."]
    pub fn events(
        &self,
        cipher: &ValueCipher,
        req: &WatchCreateRequest,
    ) -> Result<Vec<WatchEvent>, StorageError> {
        self.events
            .iter()
            .filter(|event| {
                let excluded = match event.current.kind() {
                    WatchEventKind::Put => req.filters.no_put,
                    WatchEventKind::Delete => req.filters.no_delete,
                };
                !excluded
                    && crate::proto::key_in_range(&event.current.meta.key, &req.key, &req.range_end)
            })
            .map(|event| {
                let prev_kv = event.previous_value(cipher, req.prev_kv)?;
                Ok(WatchEvent {
                    kind: event.current.kind(),
                    kv: event.current.project(cipher, true)?,
                    prev_kv,
                })
            })
            .collect()
    }
}

pub(crate) struct PreparedPut {
    change: Change,
    prev_kv: Option<KeyValue>,
}

impl PreparedPut {
    fn new(
        root: &Root,
        req: &PutRequest,
        revision: u64,
        cipher: &ValueCipher,
    ) -> Result<Self, StorageError> {
        let change = root.prepare_put(req, revision, cipher)?;
        let prev_kv = change.previous_value(cipher, req.prev_kv)?;
        Ok(Self { change, prev_kv })
    }
}

#[doc = "Single-writer MVCC with copy-on-write radix roots and immutable recovery segments."]
pub struct MvccEngine {
    root: RwLock<Root>,
    cluster_id: u64,
    current_revision: AtomicU64,
    cipher: Arc<ValueCipher>,
    cache: Option<Arc<ShardedS3Fifo>>,
    path: PathBuf,
    images: Mutex<Images>,
    segment_bytes: AtomicU64,
}

impl std::fmt::Debug for MvccEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MvccEngine")
            .field("cluster_id", &self.cluster_id)
            .field("revision", &self.current_revision())
            .finish_non_exhaustive()
    }
}

impl MvccEngine {
    #[doc = "Opens the last published recovery image or initializes a fresh volume."]
    #[doc = "# Errors"]
    #[doc = "Rejects conflicting writers, unknown formats, corrupt records and invalid keys."]
    pub fn open(
        cfg: MvccConfig,
        congestion: Arc<ChoCongestionController>,
    ) -> Result<Self, StorageError> {
        let db = Self::load(cfg, congestion, None)?;
        db.images.lock().remove_orphans()?;
        Ok(db)
    }

    #[cfg(feature = "server")]
    pub(crate) fn open_volume(
        cfg: MvccConfig,
        congestion: Arc<ChoCongestionController>,
        member: u64,
        wal_dir: PathBuf,
        segment_bytes: usize,
    ) -> Result<(Self, super::RegionWal), StorageError> {
        if member == 0 {
            return Err(StorageError::InvalidArgument("zero member ID".to_owned()));
        }
        let db = Self::load(cfg, congestion.clone(), Some(member))?;
        let wal = super::RegionWal::open_bound(
            wal_dir,
            segment_bytes,
            congestion,
            db.cipher.clone(),
            Some(super::wal::VolumeId {
                cluster: db.cluster_id,
                member,
            }),
        )?;
        let (applied, term) = db.applied_position();
        let state = wal.hard_state();
        if state.term() < term
            || applied < wal.compacted_floor().0
            || (applied <= state.commit_index() && wal.term_of(applied) != Some(term))
        {
            return Err(StorageError::Integrity(
                "WAL conflicts with recovery image".to_owned(),
            ));
        }
        db.images.lock().remove_orphans()?;
        Ok((db, wal))
    }

    fn load(
        cfg: MvccConfig,
        congestion: Arc<ChoCongestionController>,
        member: Option<u64>,
    ) -> Result<Self, StorageError> {
        let cipher = Arc::new(ValueCipher::new(
            cfg.encrypt_mode,
            cfg.encryption_key.as_ref(),
        )?);
        let (images, root) = Images::open(&cfg, &cipher, congestion, member)?;
        Ok(Self {
            current_revision: AtomicU64::new(root.meta.current_revision),
            cluster_id: cfg.cluster_id,
            root: RwLock::new(root),
            cipher,
            cache: (cfg.l1_max_bytes > 0 && cfg.l1_max_entries > 0).then(|| {
                Arc::new(ShardedS3Fifo::new(
                    cfg.l1_shards,
                    cfg.l1_max_bytes,
                    cfg.l1_max_entries,
                ))
            }),
            path: cfg.db_path,
            segment_bytes: AtomicU64::new(images.bytes()),
            images: Mutex::new(images),
        })
    }

    #[doc = "Returns the optional plaintext point cache."]
    #[must_use]
    pub fn cache(&self) -> Option<&ShardedS3Fifo> {
        self.cache.as_deref()
    }

    #[doc = "Returns the value encryption context."]
    #[must_use]
    pub const fn cipher(&self) -> &Arc<ValueCipher> {
        &self.cipher
    }

    #[doc = "Returns the immutable cluster identity."]
    #[must_use]
    pub const fn cluster_id(&self) -> u64 {
        self.cluster_id
    }

    #[doc = "Returns the published head revision."]
    #[must_use]
    pub fn current_revision(&self) -> u64 {
        self.current_revision.load(Ordering::Acquire)
    }

    #[doc = "Returns the lowest readable historical revision."]
    #[must_use]
    pub fn compacted_revision(&self) -> u64 {
        self.root.read().meta.compacted_revision
    }

    #[doc = "Returns the last published Raft index and term together."]
    #[must_use]
    pub fn applied_position(&self) -> (u64, u64) {
        let meta = self.root.read().meta;
        (meta.applied_log_index, meta.applied_log_term)
    }

    #[doc = "Returns the published manifest and segment size, or zero when the manifest is missing."]
    #[must_use]
    pub fn db_file_size(&self) -> u64 {
        self.path
            .metadata()
            .map_or(0, |m| m.len() + self.segment_bytes.load(Ordering::Acquire))
    }

    #[doc = "Builds a response header for a pinned revision."]
    #[must_use]
    pub fn make_header(&self, member_id: u64, raft_term: u64, revision: u64) -> ResponseHeader {
        ResponseHeader {
            cluster_id: self.cluster_id,
            member_id,
            raft_term,
            revision,
        }
    }

    #[doc = "Pins one root and returns its index only after the manifest directory is synced."]
    #[doc = "# Errors"]
    #[doc = "Reports a failed checkpoint without authorizing WAL reclamation."]
    pub fn flush_durable(&self) -> Result<u64, StorageError> {
        Ok(self.checkpoint()?.meta.applied_log_index)
    }

    pub(crate) fn checkpoint(&self) -> Result<Root, StorageError> {
        let mut images = self.images.lock();
        let root = self.root.read().clone();
        images.publish(&root, false)?;
        self.segment_bytes.store(images.bytes(), Ordering::Release);
        Ok(root)
    }

    fn publish(
        &self,
        root: &mut Root,
        index: u64,
        term: u64,
        events: Vec<Change>,
    ) -> Result<Option<CommittedWatchBatch>, StorageError> {
        let batch = if events.is_empty() {
            None
        } else {
            let revision = root.meta.current_revision + 1;
            let batch = root.record(revision, events)?;
            for event in &*batch.events {
                if let Some(cache) = self.cache() {
                    cache.invalidate(&event.current.meta.key);
                }
                if let Some(row) = &event.previous {
                    row.envelope.cool();
                }
            }
            root.meta.current_revision = revision;
            Some(batch)
        };
        if index > 0 {
            root.meta.applied_log_index = index;
            root.meta.applied_log_term = term;
        }
        self.current_revision
            .store(root.meta.current_revision, Ordering::Release);
        Ok(batch)
    }

    #[doc = "Publishes an applied position and optional membership without a KV revision."]
    #[doc = "# Errors"]
    #[doc = "Reports any publication failure."]
    pub fn apply_meta_only(
        &self,
        index: u64,
        term: u64,
        members: Option<&Membership>,
    ) -> Result<(), StorageError> {
        let mut root = self.root.write();
        if index != 0 && index <= root.meta.applied_log_index {
            return Ok(());
        }
        if let Some(members) = members {
            root.members = Arc::new(members.clone());
        }
        self.publish(&mut root, index, term, Vec::new())?;
        Ok(())
    }

    #[cfg(feature = "raft")]
    pub(crate) fn applied_state(&self) -> (Option<super::wal::LogId>, Membership) {
        self.root.read().applied_state()
    }

    #[cfg(feature = "raft")]
    pub(crate) fn members(&self) -> Vec<ClusterMember> {
        descriptors(self.root.read().members.membership())
    }

    #[doc = "Applies one PUT and publishes its ordered event."]
    #[doc = "# Errors"]
    #[doc = "Reports invalid flags, missing leases and storage errors."]
    pub fn apply_put(
        &self,
        index: u64,
        term: u64,
        member: u64,
        req: &PutRequest,
    ) -> Result<(PutResponse, Option<CommittedWatchBatch>), StorageError> {
        req.validate()?;
        let mut root = self.root.write();
        if index != 0 && index <= root.meta.applied_log_index {
            let header = self.make_header(member, term, root.meta.current_revision);
            return Ok((
                PutResponse {
                    header,
                    prev_kv: None,
                },
                None,
            ));
        }
        let prepared = PreparedPut::new(&root, req, root.meta.current_revision + 1, &self.cipher)?;
        self.publish_put(&mut root, index, term, member, prepared)
    }

    #[cfg(feature = "raft")]
    pub(crate) fn prepare_put(
        &self,
        req: &PutRequest,
        revision: u64,
    ) -> Result<PreparedPut, StorageError> {
        req.validate()?;
        let root = self.root.read().clone();
        PreparedPut::new(&root, req, revision, &self.cipher)
    }

    #[cfg(feature = "raft")]
    pub(crate) fn apply_prepared_put(
        &self,
        index: u64,
        term: u64,
        member: u64,
        prepared: PreparedPut,
    ) -> Result<(PutResponse, Option<CommittedWatchBatch>), StorageError> {
        let mut root = self.root.write();
        if index != root.meta.applied_log_index + 1
            || prepared.change.current.meta.mod_revision != root.meta.current_revision + 1
        {
            return Err(StorageError::Integrity(
                "out-of-order prepared PUT".to_owned(),
            ));
        }
        self.publish_put(&mut root, index, term, member, prepared)
    }

    fn publish_put(
        &self,
        root: &mut Root,
        index: u64,
        term: u64,
        member: u64,
        PreparedPut { change, prev_kv }: PreparedPut,
    ) -> Result<(PutResponse, Option<CommittedWatchBatch>), StorageError> {
        root.apply(&change)?;
        let batch = self.publish(root, index, term, vec![change])?;
        let header = self.make_header(member, term, root.meta.current_revision);
        Ok((PutResponse { header, prev_kv }, batch))
    }

    #[doc = "Deletes the visible keys of a range at one revision."]
    #[doc = "# Errors"]
    #[doc = "Reports invalid bounds, unreadable data and index errors."]
    pub fn apply_delete_range(
        &self,
        index: u64,
        term: u64,
        member: u64,
        req: &DeleteRangeRequest,
    ) -> Result<(DeleteRangeResponse, Option<CommittedWatchBatch>), StorageError> {
        req.validate()?;
        let mut root = self.root.write();
        let mut response = DeleteRangeResponse::default();
        let mut batch = None;
        if index == 0 || index > root.meta.applied_log_index {
            let mut draft = root.clone();
            let mut changes = Vec::new();
            response = draft.delete(req, &self.cipher, &mut changes)?;
            batch = self.publish(&mut draft, index, term, changes)?;
            *root = draft;
        }
        response.header = self.make_header(member, term, root.meta.current_revision);
        Ok((response, batch))
    }

    #[doc = "Advances the compaction floor and optionally prunes all obsolete versions."]
    #[doc = "# Errors"]
    #[doc = "Rejects future and duplicate compaction requests."]
    pub fn apply_compact(
        &self,
        index: u64,
        term: u64,
        member: u64,
        req: &CompactRequest,
    ) -> Result<CompactResponse, StorageError> {
        let mut root = self.root.write();
        let head = root.meta.current_revision;
        let response = CompactResponse {
            header: self.make_header(member, term, head),
        };
        if index != 0 && index <= root.meta.applied_log_index {
            return Ok(response);
        }
        if req.revision <= root.meta.compacted_revision {
            return Err(StorageError::Compacted {
                compact_revision: root.meta.compacted_revision,
            });
        }
        root.meta.resolve_revision(req.revision, head)?;
        root.meta.compacted_revision = req.revision;
        self.publish(&mut root, index, term, Vec::new())?;
        drop(root);
        if req.physical {
            while self.compact_step(256)? > 0 {}
        }
        Ok(response)
    }

    #[doc = "Prunes a bounded number of obsolete revisions while pinned roots remain readable."]
    #[doc = "# Errors"]
    #[doc = "Rejects an inconsistent history."]
    pub fn compact_step(&self, limit: usize) -> Result<usize, StorageError> {
        self.root.write().prune(limit)
    }

    #[doc = "Applies a lease grant without advancing the KV revision."]
    #[doc = "# Errors"]
    #[doc = "Rejects duplicate or invalid lease identifiers."]
    pub fn apply_lease_grant(
        &self,
        index: u64,
        term: u64,
        member: u64,
        id: i64,
        ttl: i64,
    ) -> Result<LeaseGrantResponse, StorageError> {
        StoredLease::validate_grant(id, ttl)?;
        let mut root = self.root.write();
        let ttl = ttl.max(1);
        if index == 0 || index > root.meta.applied_log_index {
            if root.leases.contains_key(&id) {
                return Err(StorageError::LeaseAlreadyExists(id));
            }
            Arc::make_mut(&mut root.leases).insert(
                id,
                Arc::new(StoredLease {
                    id,
                    granted_ttl: ttl,
                    grant_index: index,
                    attached_keys: BTreeSet::new(),
                }),
            );
            self.publish(&mut root, index, term, Vec::new())?;
        }
        Ok(LeaseGrantResponse {
            header: self.make_header(member, term, root.meta.current_revision),
            id,
            ttl,
        })
    }

    #[doc = "Revokes or expires a lease with one deletion batch for its attached keys."]
    #[doc = "# Errors"]
    #[doc = "Reports absent leases for explicit revocation or inconsistent key references."]
    pub fn apply_lease_revoke(
        &self,
        index: u64,
        term: u64,
        member: u64,
        id: i64,
        expired: bool,
    ) -> Result<(LeaseRevokeResponse, Option<CommittedWatchBatch>), StorageError> {
        let mut root = self.root.write();
        let mut batch = None;
        if index == 0 || index > root.meta.applied_log_index {
            let mut draft = root.clone();
            let mut changes = Vec::new();
            if let Some(lease) = root.leases.get(&id) {
                for key in &lease.attached_keys {
                    let previous =
                        root.get(key, 0)
                            .filter(|v| v.meta.lease == id)
                            .ok_or_else(|| {
                                StorageError::Integrity("inconsistent lease attachment".to_owned())
                            })?;
                    let change = Change::delete(previous, root.meta.current_revision + 1);
                    draft.apply(&change)?;
                    changes.push(change);
                }
                Arc::make_mut(&mut draft.leases).remove(&id);
            } else if !expired {
                return Err(StorageError::LeaseNotFound(id));
            }
            batch = self.publish(&mut draft, index, term, changes)?;
            *root = draft;
        }
        Ok((
            LeaseRevokeResponse {
                header: self.make_header(member, term, root.meta.current_revision),
            },
            batch,
        ))
    }

    #[doc = "Returns a grant and its current key references."]
    #[doc = "# Errors"]
    #[doc = "Requires a valid state image."]
    pub fn get_lease(&self, id: i64) -> Result<Option<StoredLease>, StorageError> {
        Ok(self.lease_at_head(id).1.map(|lease| (*lease).clone()))
    }

    pub(crate) fn lease_at_head(&self, id: i64) -> (u64, Option<Arc<StoredLease>>) {
        let root = self.root.read();
        (root.meta.current_revision, root.leases.get(&id).cloned())
    }

    #[doc = "Returns all grants in lease ID order."]
    #[doc = "# Errors"]
    #[doc = "Requires a valid state image."]
    pub fn list_leases(&self) -> Result<Vec<StoredLease>, StorageError> {
        Ok(self
            .root
            .read()
            .leases
            .values()
            .map(|l| (**l).clone())
            .collect())
    }

    #[cfg(test)]
    pub(crate) fn corrupt_raw_version_for_test(
        &self,
        source: &[u8],
        from: u64,
        target: &[u8],
        to: u64,
        flip: bool,
    ) {
        let root = self.root.read();
        let source = root.get(source, from).unwrap();
        let target = root.get(target, to).unwrap();
        let mut raw = source.envelope.read(|bytes| Ok(bytes.to_vec())).unwrap();
        if flip {
            *raw.last_mut().unwrap() ^= 1;
        }
        target.envelope.replace(raw);
        if let Some(cache) = self.cache() {
            cache.clear();
        }
    }
}
