//! Tier 2 `RedbMvccEngine` multi-version key-value state machine with `(key, !rev_be)` composite
//! B-Tree keys, O(log N) historical snapshot pagination, `REV_INDEX` watch catch-up & incremental
//! `Compact(rev)`, `aws-lc-rs` `AES-256-GCM` envelope encryption (`AAD = key || mod_rev.to_le_bytes()`),
//! and amortized `redb` batch commits backed by [`crate::storage::wal::RegionWal`] replay.

use std::collections::BTreeSet;
use std::fs;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::proto::{
    ClusterMember, CompactRequest, CompactResponse, CompareOp, CompareTarget, DeleteRangeRequest,
    DeleteRangeResponse, KeyValue, LeaseGrantResponse, LeaseRevokeResponse, PutRequest,
    PutResponse, RangeRequest, RangeResponse, ResponseHeader, TxnCompare, TxnOp, TxnOpResponse,
    TxnRequest, TxnResponse, WatchEvent, WatchEventKind, key_in_range,
};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::fill as csprng_fill;
use parking_lot::Mutex;
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::storage::cache::{RangeFlightKey, RangeSingleflight, ShardedS3Fifo};
use crate::storage::congestion::ChoCongestionController;
use crate::storage::error::StorageError;

#[cfg(feature = "server")]
pub(crate) mod checkpoint;
mod key;

pub use key::{decode_composite_key, encode_composite_key};

const META_TABLE: TableDefinition<'static, &str, &[u8]> = TableDefinition::new("cho_meta");
const KEY_REVS_TABLE: TableDefinition<'static, &[u8], &[u8]> = TableDefinition::new("cho_key_revs");
const REV_INDEX_TABLE: TableDefinition<'static, u64, &[u8]> = TableDefinition::new("cho_rev_index");
const LEASES_TABLE: TableDefinition<'static, i64, &[u8]> = TableDefinition::new("cho_leases");

const META_STATE_KEY: &str = "state";
const META_MEMBERS_KEY: &str = "members";
const META_FORMAT_KEY: &str = "format";

#[doc = "Writer epoch for the combined WAL, Raft commands, MVCC tables and envelopes."]
pub const STORAGE_FORMAT: u8 = 1;

#[doc = "Persistent epochs this build can read, including unmarked epoch 1 volumes."]
pub const READABLE_FORMATS: &[u8] = &[STORAGE_FORMAT];

fn read_format(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<u8, StorageError> {
    let raw = table
        .get(META_FORMAT_KEY)
        .map_err(|e| StorageError::Redb(e.to_string()))?;
    match raw.as_ref().map_or(&[1][..], redb::AccessGuard::value) {
        [version] if READABLE_FORMATS.contains(version) => Ok(*version),
        _ => Err(StorageError::Integrity(
            "unsupported Cho storage format".to_owned(),
        )),
    }
}

const ENVELOPE_TAG_PLAINTEXT: u8 = 0x00;
const ENVELOPE_TAG_AES256GCM: u8 = 0x01;
const NONCE_LEN: usize = 12;

/// At-rest envelope encryption policy for values persisted in `redb`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptMode {
    /// Store values in plaintext (tag `0x00`).
    #[default]
    None,
    /// Encrypt secret keys (keys starting with `/registry/secrets/`, `/secrets/`, or `secret/`,
    /// or containing `/secrets/`) with `AES-256-GCM`; store non-secret keys in plaintext.
    SecretsOnly,
    /// Encrypt every non-tombstone value in `KEY_REVS` and `REV_INDEX` with `AES-256-GCM`.
    AllValues,
}

impl EncryptMode {
    /// Returns `true` if `key` must be encrypted at rest under this mode.
    #[must_use]
    pub fn should_encrypt(self, key: &[u8]) -> bool {
        match self {
            Self::None => false,
            Self::AllValues => true,
            Self::SecretsOnly => {
                key.starts_with(b"/registry/secrets/")
                    || key.starts_with(b"/secrets/")
                    || key.starts_with(b"secret/")
                    || key.windows(9).any(|w| w == b"/secrets/")
            }
        }
    }
}

/// `aws-lc-rs` `AES-256-GCM` envelope cipher binding ciphertext to `AAD = key || mod_rev.to_le_bytes()`.
pub struct ValueCipher {
    mode: EncryptMode,
    aead_key: Option<LessSafeKey>,
}

impl std::fmt::Debug for ValueCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValueCipher")
            .field("mode", &self.mode)
            .field("has_key", &self.aead_key.is_some())
            .finish()
    }
}

impl ValueCipher {
    /// Constructs a [`ValueCipher`] for `mode` and optional 32-byte KEK/DEK.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Crypto`] if `mode != EncryptMode::None` and `raw_key` is missing.
    pub fn new(mode: EncryptMode, raw_key: Option<&[u8; 32]>) -> Result<Self, StorageError> {
        let aead_key = match (mode, raw_key) {
            (EncryptMode::None, None) => None,
            (_, Some(bytes)) => {
                let unbound = UnboundKey::new(&AES_256_GCM, bytes)
                    .map_err(|_| StorageError::Crypto("invalid 32B AES-256-GCM key".to_owned()))?;
                Some(LessSafeKey::new(unbound))
            }
            (EncryptMode::SecretsOnly | EncryptMode::AllValues, None) => {
                return Err(StorageError::Crypto(
                    "encryption key required when EncryptMode is SecretsOnly or AllValues"
                        .to_owned(),
                ));
            }
        };
        Ok(Self { mode, aead_key })
    }

    /// Returns the configured [`EncryptMode`].
    #[must_use]
    pub const fn mode(&self) -> EncryptMode {
        self.mode
    }

    /// Builds canonical `AAD = key || mod_rev.to_le_bytes()`.
    #[must_use]
    pub fn build_aad(key: &[u8], mod_rev: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(key.len() + 8);
        aad.extend_from_slice(key);
        aad.extend_from_slice(&mod_rev.to_le_bytes());
        aad
    }

    /// Encrypts `plaintext` (or tags it plaintext according to [`EncryptMode`]) bound to `(key, mod_rev)`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Crypto`] if CSPRNG or AEAD sealing fails.
    pub fn seal(
        &self,
        key: &[u8],
        mod_rev: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StorageError> {
        if !self.mode.should_encrypt(key) {
            let mut out = Vec::with_capacity(1 + plaintext.len());
            out.push(ENVELOPE_TAG_PLAINTEXT);
            out.extend_from_slice(plaintext);
            return Ok(out);
        }
        let Some(aead) = &self.aead_key else {
            return Err(StorageError::Crypto(
                "missing AES-256-GCM key during seal".to_owned(),
            ));
        };
        let mut nonce_bytes = [0u8; NONCE_LEN];
        csprng_fill(&mut nonce_bytes)
            .map_err(|_| StorageError::Crypto("CSPRNG failure generating nonce".to_owned()))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let aad_bytes = Self::build_aad(key, mod_rev);

        let mut out = Vec::with_capacity(1 + NONCE_LEN + plaintext.len() + AES_256_GCM.tag_len());
        out.push(ENVELOPE_TAG_AES256GCM);
        out.extend_from_slice(&nonce_bytes);
        let body_start = out.len();
        out.extend_from_slice(plaintext);
        let tag = aead
            .seal_in_place_separate_tag(nonce, Aad::from(&aad_bytes), &mut out[body_start..])
            .map_err(|_| StorageError::Crypto("AES-256-GCM seal failed".to_owned()))?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    /// Decrypts and authenticates `envelope` against `AAD = key || mod_rev.to_le_bytes()`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Integrity`] if the envelope tag is unknown, truncated, or fails
    /// `AES-256-GCM` authentication (detecting ciphertext tampering or key/revision swap).
    pub fn open(
        &self,
        key: &[u8],
        mod_rev: u64,
        envelope: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, StorageError> {
        let Some((&tag, rest)) = envelope.split_first() else {
            return Err(StorageError::Integrity("empty value envelope".to_owned()));
        };
        match tag {
            ENVELOPE_TAG_PLAINTEXT => Ok(Zeroizing::new(rest.to_vec())),
            ENVELOPE_TAG_AES256GCM => {
                let Some(aead) = &self.aead_key else {
                    return Err(StorageError::Crypto(
                        "encountered encrypted value without AES-256-GCM key".to_owned(),
                    ));
                };
                if rest.len() < NONCE_LEN + AES_256_GCM.tag_len() {
                    return Err(StorageError::Integrity(
                        "truncated AES-256-GCM value envelope".to_owned(),
                    ));
                }
                let mut nonce_bytes = [0u8; NONCE_LEN];
                nonce_bytes.copy_from_slice(&rest[..NONCE_LEN]);
                let nonce = Nonce::assume_unique_for_key(nonce_bytes);
                let aad_bytes = Self::build_aad(key, mod_rev);
                let mut buf = Zeroizing::new(rest[NONCE_LEN..].to_vec());
                let plain_len = aead
                    .open_in_place(nonce, Aad::from(&aad_bytes), &mut buf)
                    .map_err(|_| {
                        StorageError::Integrity(
                            "AES-256-GCM authentication failed (tampered ciphertext or AAD mismatch)"
                                .to_owned(),
                        )
                    })?
                    .len();
                buf.truncate(plain_len);
                Ok(buf)
            }
            other => Err(StorageError::Integrity(format!(
                "unknown value envelope tag 0x{other:02x}"
            ))),
        }
    }

    fn lookup_key_at_rev<T>(
        &self,
        tbl: &T,
        key: &[u8],
        target_rev: u64,
        keys_only: bool,
    ) -> Result<Option<KeyValue>, StorageError>
    where
        T: ReadableTable<&'static [u8], &'static [u8]>,
    {
        let start = encode_composite_key(key, target_rev);
        let end = encode_composite_key(key, 0);
        let mut iter = tbl
            .range(start.as_slice()..=end.as_slice())
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let Some(first) = iter.next() else {
            return Ok(None);
        };
        let (ck, cv) = first.map_err(|e| StorageError::Redb(e.to_string()))?;
        let (_, mod_rev) = decode_composite_key(ck.value())?;
        let rec: StoredVersionRecord = postcard::from_bytes(cv.value())?;
        if rec.is_tombstone {
            return Ok(None);
        }
        let value = if keys_only {
            Vec::new()
        } else {
            (*self.open(key, mod_rev, &rec.envelope_value)?).clone()
        };
        Ok(Some(KeyValue {
            key: key.to_vec(),
            create_revision: rec.create_revision,
            mod_revision: mod_rev,
            version: rec.version,
            value,
            lease: rec.lease,
        }))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedMeta {
    pub(crate) cluster_id: u64,
    pub(crate) current_revision: u64,
    compacted_revision: u64,
    pruned_up_to_revision: u64,
    pub(crate) applied_log_index: u64,
    pub(crate) applied_log_term: u64,
}

impl PersistedMeta {
    fn read(table: &impl ReadableTable<&'static str, &'static [u8]>) -> Result<Self, StorageError> {
        let state = table
            .get(META_STATE_KEY)
            .map_err(|e| StorageError::Redb(e.to_string()))?
            .ok_or_else(|| StorageError::Integrity("missing MVCC state".to_owned()))?;
        Ok(postcard::from_bytes(state.value())?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredVersionRecord {
    create_revision: u64,
    version: u64,
    lease: i64,
    is_tombstone: bool,
    envelope_value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredPrevRecord {
    create_revision: u64,
    mod_revision: u64,
    version: u64,
    lease: i64,
    envelope_value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredRevEvent {
    kind: WatchEventKind,
    key: Vec<u8>,
    create_revision: u64,
    mod_revision: u64,
    version: u64,
    lease: i64,
    envelope_value: Vec<u8>,
    prev: Option<StoredPrevRecord>,
}

/// Persistent lease record stored in `redb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredLease {
    /// Lease identifier.
    pub id: i64,
    /// Original granted TTL in seconds.
    pub granted_ttl: i64,
    /// Keys currently attached to this lease.
    pub attached_keys: BTreeSet<Vec<u8>>,
}

/// Decrypted batch of watch events committed at a single MVCC `revision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedWatchBatch {
    /// MVCC revision of this atomic mutation.
    pub revision: u64,
    /// Ordered events produced at `revision` (with `prev_kv` populated when an existing key changed).
    pub events: Vec<WatchEvent>,
}

/// Portable MVCC state machine snapshot image used for Raft `InstallSnapshot` and
/// `Maintenance/Snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MvccSnapshotData {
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
    pub members: Vec<ClusterMember>,
    /// All active leases.
    pub leases: Vec<StoredLease>,
    /// Decrypted `(composite_key, create_revision, mod_revision, version, lease, is_tombstone, plaintext)` entries.
    pub key_versions: Vec<SnapshotKeyVersion>,
}

/// Single multi-version record inside [`MvccSnapshotData`] (stored decrypted so replicas with
/// distinct local disk KEKs re-seal under their own `ValueCipher` upon install).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotKeyVersion {
    /// Raw user key.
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
    pub plaintext_value: Vec<u8>,
}

/// Configuration for [`RedbMvccEngine`].
#[derive(Debug, Clone)]
pub struct MvccConfig {
    /// Path to the `redb` database file.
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
    /// Number of amortized `Durability::None` state-machine commits before forcing an automatic
    /// `Durability::Immediate` checkpoint (`1` forces immediate sync on every apply).
    pub durable_checkpoint_interval: u64,
}

impl MvccConfig {
    /// Creates a default configuration storing `mvcc.redb` at `db_path`.
    #[must_use]
    pub fn new(db_path: impl Into<PathBuf>, cluster_id: u64) -> Self {
        Self {
            db_path: db_path.into(),
            cluster_id,
            encrypt_mode: EncryptMode::None,
            encryption_key: None,
            l1_shards: 16,
            l1_max_bytes: 32 * 1024 * 1024,
            l1_max_entries: 16_384,
            durable_checkpoint_interval: 64,
        }
    }
}

#[derive(Clone, Copy)]
enum CacheChange<'a> {
    None,
    Events(&'a [WatchEvent]),
    Reset,
}

/// Tier 2 `redb` MVCC engine integrated with Tier 1 `ShardedS3Fifo` + `RangeSingleflight`.
#[derive(Debug)]
pub struct RedbMvccEngine {
    db_path: PathBuf,
    db: Database,
    cipher: ValueCipher,
    cache: Arc<ShardedS3Fifo>,
    singleflight: Arc<RangeSingleflight>,
    congestion: Arc<ChoCongestionController>,
    write_gate: Mutex<PersistedMeta>,
    current_revision: AtomicU64,
    compacted_revision: AtomicU64,
    applied_log_index: AtomicU64,
    applied_log_term: AtomicU64,
    cluster_id: u64,
    unsynced_commits: AtomicU64,
    durable_checkpoint_interval: u64,
}

impl RedbMvccEngine {
    /// Opens or creates a [`RedbMvccEngine`] according to `cfg`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `redb` initialization, table creation, or key setup fails.
    pub fn open(
        cfg: MvccConfig,
        congestion: Arc<ChoCongestionController>,
    ) -> Result<Self, StorageError> {
        if let Some(parent) = cfg.db_path.parent() {
            fs::create_dir_all(parent).map_err(|source| StorageError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let cipher = ValueCipher::new(cfg.encrypt_mode, cfg.encryption_key.as_ref())?;
        let existing_db = cfg
            .db_path
            .try_exists()
            .map_err(|source| StorageError::Io {
                path: cfg.db_path.clone(),
                source,
            })?;
        let db = Database::create(&cfg.db_path)
            .map_err(|e| StorageError::Redb(format!("open {}: {e}", cfg.db_path.display())))?;

        let meta = {
            let wtxn = db
                .begin_write()
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let loaded = {
                let mut meta_tbl = wtxn
                    .open_table(META_TABLE)
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                read_format(&meta_tbl)?;
                let _ = wtxn
                    .open_table(KEY_REVS_TABLE)
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                let _ = wtxn
                    .open_table(REV_INDEX_TABLE)
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                let _ = wtxn
                    .open_table(LEASES_TABLE)
                    .map_err(|e| StorageError::Redb(e.to_string()))?;

                let existing = meta_tbl
                    .get(META_STATE_KEY)
                    .map_err(|e| StorageError::Redb(e.to_string()))?
                    .map(|g| postcard::from_bytes::<PersistedMeta>(g.value()))
                    .transpose()?;
                if let Some(m) = existing {
                    if m.cluster_id != cfg.cluster_id {
                        return Err(StorageError::Integrity(
                            "configured cluster differs from stored cluster".to_owned(),
                        ));
                    }
                    m
                } else {
                    if existing_db {
                        return Err(StorageError::Integrity(
                            "missing Cho state metadata".to_owned(),
                        ));
                    }
                    meta_tbl
                        .insert(META_FORMAT_KEY, [STORAGE_FORMAT].as_slice())
                        .map_err(|e| StorageError::Redb(e.to_string()))?;
                    let init = PersistedMeta {
                        cluster_id: cfg.cluster_id,
                        current_revision: 1,
                        compacted_revision: 0,
                        pruned_up_to_revision: 0,
                        applied_log_index: 0,
                        applied_log_term: 0,
                    };
                    let bytes = postcard::to_stdvec(&init)?;
                    meta_tbl
                        .insert(META_STATE_KEY, bytes.as_slice())
                        .map_err(|e| StorageError::Redb(e.to_string()))?;
                    init
                }
            };
            wtxn.commit()
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            loaded
        };

        let cache = Arc::new(ShardedS3Fifo::new(
            cfg.l1_shards,
            cfg.l1_max_bytes,
            cfg.l1_max_entries,
        ));
        Ok(Self {
            db_path: cfg.db_path,
            db,
            cipher,
            cache,
            singleflight: Arc::new(RangeSingleflight::new()),
            congestion,
            write_gate: Mutex::new(meta),
            current_revision: AtomicU64::new(meta.current_revision),
            compacted_revision: AtomicU64::new(meta.compacted_revision),
            applied_log_index: AtomicU64::new(meta.applied_log_index),
            applied_log_term: AtomicU64::new(meta.applied_log_term),
            cluster_id: meta.cluster_id,
            unsynced_commits: AtomicU64::new(0),
            durable_checkpoint_interval: cfg.durable_checkpoint_interval.max(1),
        })
    }

    /// Returns a reference to the L1 [`ShardedS3Fifo`] plaintext cache.
    #[must_use]
    pub fn cache(&self) -> &Arc<ShardedS3Fifo> {
        &self.cache
    }

    /// Returns a reference to the [`RangeSingleflight`] coalescer.
    #[must_use]
    pub fn singleflight(&self) -> &Arc<RangeSingleflight> {
        &self.singleflight
    }

    /// Returns a reference to the [`ValueCipher`].
    #[must_use]
    pub const fn cipher(&self) -> &ValueCipher {
        &self.cipher
    }

    /// Returns the cluster ID persisted in `META`.
    #[must_use]
    pub const fn cluster_id(&self) -> u64 {
        self.cluster_id
    }

    /// Returns the current MVCC store revision (`>= 1`).
    #[must_use]
    pub fn current_revision(&self) -> u64 {
        self.current_revision.load(Ordering::Acquire)
    }

    /// Returns the compacted MVCC revision floor (`0` if never compacted).
    #[must_use]
    pub fn compacted_revision(&self) -> u64 {
        self.compacted_revision.load(Ordering::Acquire)
    }

    /// Returns `(applied_log_index, applied_log_term)`.
    #[must_use]
    pub fn applied_position(&self) -> (u64, u64) {
        (
            self.applied_log_index.load(Ordering::Acquire),
            self.applied_log_term.load(Ordering::Acquire),
        )
    }

    /// Returns the on-disk size of `mvcc.redb` in bytes.
    #[must_use]
    pub fn db_file_size(&self) -> u64 {
        fs::metadata(&self.db_path).map_or(0, |m| m.len())
    }

    /// Builds a [`ResponseHeader`] for `member_id` and `raft_term` at `revision`.
    #[must_use]
    pub fn make_header(&self, member_id: u64, raft_term: u64, revision: u64) -> ResponseHeader {
        ResponseHeader {
            cluster_id: self.cluster_id(),
            member_id,
            revision,
            raft_term,
        }
    }

    /// Forces an immediate `Durability::Immediate` `fsync` checkpoint on `redb`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if committing the durable checkpoint fails.
    pub fn flush_durable(&self) -> Result<(), StorageError> {
        let meta = self.write_gate.lock();
        let mut wtxn = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        wtxn.set_durability(Durability::Immediate)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        {
            let mut tbl = wtxn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let bytes = postcard::to_stdvec(&*meta)?;
            tbl.insert(META_STATE_KEY, bytes.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }
        wtxn.commit()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        self.unsynced_commits.store(0, Ordering::Release);
        Ok(())
    }

    /// Persists the cluster membership table and advances `(applied_log_index, applied_log_term)`
    /// without incrementing `current_revision` (used for `Noop` and membership log entries).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on `redb` commit failure.
    pub fn apply_meta_only(
        &self,
        log_index: u64,
        log_term: u64,
        members: Option<&[ClusterMember]>,
    ) -> Result<(), StorageError> {
        let mut committed = self.write_gate.lock();
        let mut meta = *committed;
        if log_index != 0 && log_index <= meta.applied_log_index {
            return Ok(());
        }
        let wtxn = self.begin_amortized_write()?;
        if let Some(m) = members {
            let mut tbl = wtxn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let encoded = postcard::to_stdvec(m)?;
            tbl.insert(META_MEMBERS_KEY, encoded.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }
        if log_index > 0 {
            meta.applied_log_index = log_index;
            meta.applied_log_term = log_term;
        }
        self.save_meta_and_commit(&mut committed, meta, wtxn, CacheChange::None)
    }

    /// Loads persisted [`ClusterMember`] descriptors from `META`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on `redb` read or decode failure.
    pub fn load_persisted_members(&self) -> Result<Option<Vec<ClusterMember>>, StorageError> {
        let rtxn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let tbl = rtxn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let Some(guard) = tbl
            .get(META_MEMBERS_KEY)
            .map_err(|e| StorageError::Redb(e.to_string()))?
        else {
            return Ok(None);
        };
        Ok(Some(postcard::from_bytes(guard.value())?))
    }

    /// Applies a committed [`PutRequest`] to the state machine, incrementing `current_revision`
    /// by `1`, updating `ShardedS3Fifo`, and returning the [`PutResponse`] + [`CommittedWatchBatch`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if an attached lease does not exist or storage commit fails.
    pub fn apply_put(
        &self,
        log_index: u64,
        log_term: u64,
        member_id: u64,
        req: &PutRequest,
    ) -> Result<(PutResponse, Option<CommittedWatchBatch>), StorageError> {
        let mut committed = self.write_gate.lock();
        let mut meta = *committed;
        if log_index != 0 && log_index <= meta.applied_log_index {
            let hdr = self.make_header(member_id, log_term, meta.current_revision);
            return Ok((
                PutResponse {
                    header: hdr,
                    prev_kv: None,
                },
                None,
            ));
        }

        let wtxn = self.begin_amortized_write()?;
        let new_rev = meta.current_revision + 1;
        let mut rev_events = Vec::with_capacity(1);
        let (prev_kv, new_kv) = self.exec_put_in_txn(&wtxn, new_rev, req, &mut rev_events)?;

        if !rev_events.is_empty() {
            let mut rev_tbl = wtxn
                .open_table(REV_INDEX_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let encoded = postcard::to_stdvec(&rev_events)?;
            rev_tbl
                .insert(new_rev, encoded.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }

        meta.current_revision = new_rev;
        if log_index > 0 {
            meta.applied_log_index = log_index;
            meta.applied_log_term = log_term;
        }
        let watch_ev = WatchEvent {
            kind: WatchEventKind::Put,
            kv: new_kv,
            prev_kv: prev_kv.clone(),
        };
        self.save_meta_and_commit(
            &mut committed,
            meta,
            wtxn,
            CacheChange::Events(std::slice::from_ref(&watch_ev)),
        )?;
        let hdr = self.make_header(member_id, log_term, new_rev);
        Ok((
            PutResponse {
                header: hdr,
                prev_kv: if req.prev_kv { prev_kv } else { None },
            },
            Some(CommittedWatchBatch {
                revision: new_rev,
                events: vec![watch_ev],
            }),
        ))
    }

    /// Applies a committed [`DeleteRangeRequest`] to the state machine.
    ///
    /// Increments `current_revision` by `1` **only** if at least one live key was deleted.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on `redb` or cipher error.
    pub fn apply_delete_range(
        &self,
        log_index: u64,
        log_term: u64,
        member_id: u64,
        req: &DeleteRangeRequest,
    ) -> Result<(DeleteRangeResponse, Option<CommittedWatchBatch>), StorageError> {
        let mut committed = self.write_gate.lock();
        let mut meta = *committed;
        if log_index != 0 && log_index <= meta.applied_log_index {
            let hdr = self.make_header(member_id, log_term, meta.current_revision);
            return Ok((
                DeleteRangeResponse {
                    header: hdr,
                    deleted: 0,
                    prev_kvs: Vec::new(),
                },
                None,
            ));
        }

        let wtxn = self.begin_amortized_write()?;
        let candidate_rev = meta.current_revision + 1;
        let mut rev_events = Vec::new();
        let mut watch_events = Vec::new();
        let deleted_prevs = self.exec_delete_in_txn(
            &wtxn,
            meta.current_revision,
            candidate_rev,
            req,
            &mut rev_events,
            &mut watch_events,
        )?;

        let deleted_count = deleted_prevs.len() as u64;
        if deleted_count > 0 {
            let mut rev_tbl = wtxn
                .open_table(REV_INDEX_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let encoded = postcard::to_stdvec(&rev_events)?;
            rev_tbl
                .insert(candidate_rev, encoded.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            meta.current_revision = candidate_rev;
        }
        if log_index > 0 {
            meta.applied_log_index = log_index;
            meta.applied_log_term = log_term;
        }
        let final_rev = meta.current_revision;
        self.save_meta_and_commit(
            &mut committed,
            meta,
            wtxn,
            CacheChange::Events(&watch_events),
        )?;

        let hdr = self.make_header(member_id, log_term, final_rev);
        let batch = if watch_events.is_empty() {
            None
        } else {
            Some(CommittedWatchBatch {
                revision: final_rev,
                events: watch_events,
            })
        };
        Ok((
            DeleteRangeResponse {
                header: hdr,
                deleted: deleted_count,
                prev_kvs: if req.prev_kv {
                    deleted_prevs
                } else {
                    Vec::new()
                },
            },
            batch,
        ))
    }

    /// Applies an atomic compare-and-swap [`TxnRequest`].
    ///
    /// **Strict MVCC Determinism**: `current_revision` increments by `1` **if and only if** the
    /// executed branch performs at least one actual KV mutation (`Put`, or `DeleteRange` with
    /// `deleted > 0`). Failed CAS transactions that only return `Range` reads do **not** increment
    /// `current_revision`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid lease reference or storage failure.
    pub fn apply_txn(
        &self,
        log_index: u64,
        log_term: u64,
        member_id: u64,
        req: &TxnRequest,
    ) -> Result<(TxnResponse, Option<CommittedWatchBatch>), StorageError> {
        let mut committed = self.write_gate.lock();
        let mut meta = *committed;
        if log_index != 0 && log_index <= meta.applied_log_index {
            let hdr = self.make_header(member_id, log_term, meta.current_revision);
            return Ok((
                TxnResponse {
                    header: hdr,
                    succeeded: false,
                    responses: Vec::new(),
                },
                None,
            ));
        }

        let wtxn = self.begin_amortized_write()?;
        let base_rev = meta.current_revision;
        let candidate_rev = base_rev + 1;
        let mut rev_events = Vec::new();
        let mut watch_events = Vec::new();

        let (succeeded, mut responses) = self.exec_txn_recursive(
            &wtxn,
            base_rev,
            candidate_rev,
            req,
            &mut rev_events,
            &mut watch_events,
            0,
        )?;

        let mutated = !rev_events.is_empty();
        if mutated {
            let mut rev_tbl = wtxn
                .open_table(REV_INDEX_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let encoded = postcard::to_stdvec(&rev_events)?;
            rev_tbl
                .insert(candidate_rev, encoded.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            meta.current_revision = candidate_rev;
        }
        if log_index > 0 {
            meta.applied_log_index = log_index;
            meta.applied_log_term = log_term;
        }
        let final_rev = meta.current_revision;
        self.save_meta_and_commit(
            &mut committed,
            meta,
            wtxn,
            CacheChange::Events(&watch_events),
        )?;

        let hdr = self.make_header(member_id, log_term, final_rev);
        stamp_txn_headers(&mut responses, hdr);

        let batch = if watch_events.is_empty() {
            None
        } else {
            Some(CommittedWatchBatch {
                revision: final_rev,
                events: watch_events,
            })
        };
        Ok((
            TxnResponse {
                header: hdr,
                succeeded,
                responses,
            },
            batch,
        ))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn exec_txn_recursive(
        &self,
        wtxn: &WriteTransaction,
        base_rev: u64,
        candidate_rev: u64,
        req: &TxnRequest,
        rev_events: &mut Vec<StoredRevEvent>,
        watch_events: &mut Vec<WatchEvent>,
        depth: usize,
    ) -> Result<(bool, Vec<TxnOpResponse>), StorageError> {
        if depth > 16 {
            return Err(StorageError::InvalidArgument(
                "nested Txn depth exceeded limit 16".to_owned(),
            ));
        }
        // Visibility inside Txn: any mutation already performed earlier in this Txn lives at `candidate_rev`.
        let visible_rev = if rev_events.is_empty() {
            base_rev
        } else {
            candidate_rev
        };
        let succeeded = self.evaluate_compares_in_wtxn(wtxn, visible_rev, &req.compares)?;
        let ops = if succeeded {
            &req.success
        } else {
            &req.failure
        };

        let mut responses = Vec::with_capacity(ops.len());
        for op in ops {
            let cur_vis = if rev_events.is_empty() {
                base_rev
            } else {
                candidate_rev
            };
            match op {
                TxnOp::Range(r_req) => {
                    let target_rev = if r_req.revision == 0 {
                        cur_vis
                    } else {
                        r_req.revision
                    };
                    let tbl = wtxn
                        .open_table(KEY_REVS_TABLE)
                        .map_err(|e| StorageError::Redb(e.to_string()))?;
                    let resp = self.scan_table_at_revision(
                        &tbl,
                        r_req,
                        target_rev,
                        cur_vis,
                        ResponseHeader::default(),
                    )?;
                    responses.push(TxnOpResponse::Range(resp));
                }
                TxnOp::Put(p_req) => {
                    let (prev_kv, new_kv) =
                        self.exec_put_in_txn(wtxn, candidate_rev, p_req, rev_events)?;
                    watch_events.push(WatchEvent {
                        kind: WatchEventKind::Put,
                        kv: new_kv,
                        prev_kv: prev_kv.clone(),
                    });
                    responses.push(TxnOpResponse::Put(PutResponse {
                        header: ResponseHeader::default(),
                        prev_kv: if p_req.prev_kv { prev_kv } else { None },
                    }));
                }
                TxnOp::DeleteRange(d_req) => {
                    let deleted_prevs = self.exec_delete_in_txn(
                        wtxn,
                        cur_vis,
                        candidate_rev,
                        d_req,
                        rev_events,
                        watch_events,
                    )?;
                    let deleted = deleted_prevs.len() as u64;
                    responses.push(TxnOpResponse::DeleteRange(DeleteRangeResponse {
                        header: ResponseHeader::default(),
                        deleted,
                        prev_kvs: if d_req.prev_kv {
                            deleted_prevs
                        } else {
                            Vec::new()
                        },
                    }));
                }
                TxnOp::Txn(sub_req) => {
                    let (sub_ok, sub_resps) = self.exec_txn_recursive(
                        wtxn,
                        base_rev,
                        candidate_rev,
                        sub_req,
                        rev_events,
                        watch_events,
                        depth + 1,
                    )?;
                    responses.push(TxnOpResponse::Txn(TxnResponse {
                        header: ResponseHeader::default(),
                        succeeded: sub_ok,
                        responses: sub_resps,
                    }));
                }
            }
        }
        Ok((succeeded, responses))
    }

    fn evaluate_compares_in_wtxn(
        &self,
        wtxn: &WriteTransaction,
        visible_rev: u64,
        compares: &[TxnCompare],
    ) -> Result<bool, StorageError> {
        if compares.is_empty() {
            return Ok(true);
        }
        let tbl = wtxn
            .open_table(KEY_REVS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        for cmp in compares {
            if cmp.range_end.is_empty() {
                let kv = self
                    .cipher
                    .lookup_key_at_rev(&tbl, &cmp.key, visible_rev, false)?;
                if !eval_single_compare(cmp, kv.as_ref()) {
                    return Ok(false);
                }
            } else {
                let req = RangeRequest {
                    key: cmp.key.clone(),
                    range_end: cmp.range_end.clone(),
                    limit: 0,
                    revision: visible_rev,
                    serializable: true,
                    keys_only: cmp.target != CompareTarget::Value,
                    count_only: false,
                };
                let range_resp = self.scan_table_at_revision(
                    &tbl,
                    &req,
                    visible_rev,
                    visible_rev,
                    ResponseHeader::default(),
                )?;
                if range_resp.kvs.is_empty() {
                    if !eval_single_compare(cmp, None) {
                        return Ok(false);
                    }
                } else {
                    for kv in &range_resp.kvs {
                        if !eval_single_compare(cmp, Some(kv)) {
                            return Ok(false);
                        }
                    }
                }
            }
        }
        Ok(true)
    }

    #[allow(clippy::too_many_lines)]
    fn exec_put_in_txn(
        &self,
        wtxn: &WriteTransaction,
        new_rev: u64,
        req: &PutRequest,
        rev_events: &mut Vec<StoredRevEvent>,
    ) -> Result<(Option<KeyValue>, KeyValue), StorageError> {
        let mut key_tbl = wtxn
            .open_table(KEY_REVS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut lease_tbl = wtxn
            .open_table(LEASES_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;

        let prev_kv = self
            .cipher
            .lookup_key_at_rev(&key_tbl, &req.key, new_rev, false)?;
        if (req.ignore_value || req.ignore_lease) && prev_kv.is_none() {
            return Err(StorageError::InvalidArgument(
                "etcdserver: key not found for ignore_value/ignore_lease".to_owned(),
            ));
        }

        let effective_value = if req.ignore_value {
            prev_kv.as_ref().map_or_else(Vec::new, |p| p.value.clone())
        } else {
            req.value.clone()
        };
        let effective_lease = if req.ignore_lease {
            prev_kv.as_ref().map_or(0, |p| p.lease)
        } else {
            req.lease
        };

        if effective_lease != 0 {
            let Some(guard) = lease_tbl
                .get(effective_lease)
                .map_err(|e| StorageError::Redb(e.to_string()))?
            else {
                return Err(StorageError::LeaseNotFound(effective_lease));
            };
            let mut lease_rec: StoredLease = postcard::from_bytes(guard.value())?;
            drop(guard);
            lease_rec.attached_keys.insert(req.key.clone());
            let enc = postcard::to_stdvec(&lease_rec)?;
            lease_tbl
                .insert(effective_lease, enc.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }

        if let Some(prev) = &prev_kv
            && prev.lease != 0
            && prev.lease != effective_lease
        {
            let maybe_old = lease_tbl
                .get(prev.lease)
                .map_err(|e| StorageError::Redb(e.to_string()))?
                .map(|g| postcard::from_bytes::<StoredLease>(g.value()))
                .transpose()?;
            if let Some(mut old_lease) = maybe_old {
                old_lease.attached_keys.remove(&req.key);
                let enc = postcard::to_stdvec(&old_lease)?;
                lease_tbl
                    .insert(prev.lease, enc.as_slice())
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
            }
        }

        let (create_rev, version) = match &prev_kv {
            Some(prev) => (prev.create_revision, prev.version + 1),
            None => (new_rev, 1),
        };

        let envelope = self.cipher.seal(&req.key, new_rev, &effective_value)?;
        let stored = StoredVersionRecord {
            create_revision: create_rev,
            version,
            lease: effective_lease,
            is_tombstone: false,
            envelope_value: envelope.clone(),
        };
        let comp_key = encode_composite_key(&req.key, new_rev);
        let stored_bytes = postcard::to_stdvec(&stored)?;
        key_tbl
            .insert(comp_key.as_slice(), stored_bytes.as_slice())
            .map_err(|e| StorageError::Redb(e.to_string()))?;

        let prev_stored = if let Some(prev) = &prev_kv {
            Some(StoredPrevRecord {
                create_revision: prev.create_revision,
                mod_revision: prev.mod_revision,
                version: prev.version,
                lease: prev.lease,
                envelope_value: self
                    .cipher
                    .seal(&prev.key, prev.mod_revision, &prev.value)?,
            })
        } else {
            None
        };

        rev_events.push(StoredRevEvent {
            kind: WatchEventKind::Put,
            key: req.key.clone(),
            create_revision: create_rev,
            mod_revision: new_rev,
            version,
            lease: effective_lease,
            envelope_value: envelope,
            prev: prev_stored,
        });

        let new_kv = KeyValue {
            key: req.key.clone(),
            create_revision: create_rev,
            mod_revision: new_rev,
            version,
            value: effective_value,
            lease: effective_lease,
        };
        Ok((prev_kv, new_kv))
    }

    fn exec_delete_in_txn(
        &self,
        wtxn: &WriteTransaction,
        visible_rev: u64,
        delete_rev: u64,
        req: &DeleteRangeRequest,
        rev_events: &mut Vec<StoredRevEvent>,
        watch_events: &mut Vec<WatchEvent>,
    ) -> Result<Vec<KeyValue>, StorageError> {
        let live_kvs = {
            let key_tbl = wtxn
                .open_table(KEY_REVS_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let scan_req = RangeRequest {
                key: req.key.clone(),
                range_end: req.range_end.clone(),
                limit: 0,
                revision: visible_rev,
                serializable: true,
                keys_only: false,
                count_only: false,
            };
            self.scan_table_at_revision(
                &key_tbl,
                &scan_req,
                visible_rev,
                visible_rev,
                ResponseHeader::default(),
            )?
            .kvs
        };

        if live_kvs.is_empty() {
            return Ok(Vec::new());
        }

        let mut key_tbl = wtxn
            .open_table(KEY_REVS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut lease_tbl = wtxn
            .open_table(LEASES_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;

        for prev in &live_kvs {
            if prev.lease != 0 {
                let maybe_lease = lease_tbl
                    .get(prev.lease)
                    .map_err(|e| StorageError::Redb(e.to_string()))?
                    .map(|g| postcard::from_bytes::<StoredLease>(g.value()))
                    .transpose()?;
                if let Some(mut lease_rec) = maybe_lease {
                    lease_rec.attached_keys.remove(&prev.key);
                    let enc = postcard::to_stdvec(&lease_rec)?;
                    lease_tbl
                        .insert(prev.lease, enc.as_slice())
                        .map_err(|e| StorageError::Redb(e.to_string()))?;
                }
            }

            let tomb = StoredVersionRecord {
                create_revision: 0,
                version: 0,
                lease: 0,
                is_tombstone: true,
                envelope_value: Vec::new(),
            };
            let comp_key = encode_composite_key(&prev.key, delete_rev);
            let tomb_bytes = postcard::to_stdvec(&tomb)?;
            key_tbl
                .insert(comp_key.as_slice(), tomb_bytes.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;

            let prev_env = self
                .cipher
                .seal(&prev.key, prev.mod_revision, &prev.value)?;
            rev_events.push(StoredRevEvent {
                kind: WatchEventKind::Delete,
                key: prev.key.clone(),
                create_revision: 0,
                mod_revision: delete_rev,
                version: 0,
                lease: 0,
                envelope_value: Vec::new(),
                prev: Some(StoredPrevRecord {
                    create_revision: prev.create_revision,
                    mod_revision: prev.mod_revision,
                    version: prev.version,
                    lease: prev.lease,
                    envelope_value: prev_env,
                }),
            });

            watch_events.push(WatchEvent {
                kind: WatchEventKind::Delete,
                kv: KeyValue {
                    key: prev.key.clone(),
                    create_revision: 0,
                    mod_revision: delete_rev,
                    version: 0,
                    value: Vec::new(),
                    lease: 0,
                },
                prev_kv: Some(prev.clone()),
            });
        }

        Ok(live_kvs)
    }

    /// Applies a [`CompactRequest`], updating the fast `AtomicU64` `compacted_revision` gate
    /// immediately and optionally executing physical pruning before returning when `req.physical`
    /// is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::FutureRevision`] if `req.revision > current_revision` or
    /// [`StorageError::Compacted`] if `req.revision < compacted_revision`.
    pub fn apply_compact(
        &self,
        log_index: u64,
        log_term: u64,
        member_id: u64,
        req: &CompactRequest,
    ) -> Result<CompactResponse, StorageError> {
        {
            let mut committed = self.write_gate.lock();
            let mut meta = *committed;
            if log_index != 0 && log_index <= meta.applied_log_index {
                let hdr = self.make_header(member_id, log_term, meta.current_revision);
                return Ok(CompactResponse { header: hdr });
            }
            if req.revision > meta.current_revision {
                return Err(StorageError::FutureRevision {
                    requested: req.revision,
                    current: meta.current_revision,
                });
            }
            if req.revision < meta.compacted_revision {
                return Err(StorageError::Compacted {
                    compact_revision: meta.compacted_revision,
                });
            }

            let wtxn = self.begin_amortized_write()?;
            meta.compacted_revision = req.revision;
            if log_index > 0 {
                meta.applied_log_index = log_index;
                meta.applied_log_term = log_term;
            }
            self.save_meta_and_commit(&mut committed, meta, wtxn, CacheChange::None)?;
        }

        if req.physical {
            while self.compact_step(256)? > 0 {}
        }

        let hdr = self.make_header(member_id, log_term, self.current_revision());
        Ok(CompactResponse { header: hdr })
    }

    /// Executes one incremental physical compaction step pruning up to `max_revisions` from
    /// `REV_INDEX` and obsolete historical versions from `KEY_REVS` strictly older than
    /// `compacted_revision`. Returns the number of revisions pruned in this step.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on `redb` transaction failure.
    pub fn compact_step(&self, max_revisions: usize) -> Result<usize, StorageError> {
        let mut committed = self.write_gate.lock();
        let mut meta = *committed;
        let target_compact = meta.compacted_revision;
        if target_compact == 0 || meta.pruned_up_to_revision >= target_compact {
            return Ok(0);
        }

        let wtxn = self.begin_amortized_write()?;
        let mut touched_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut rev_ids_to_remove: Vec<u64> = Vec::new();
        let mut highest_seen = meta.pruned_up_to_revision;

        {
            let rev_tbl = wtxn
                .open_table(REV_INDEX_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let start = meta.pruned_up_to_revision.saturating_add(1);
            for item in rev_tbl
                .range(start..=target_compact)
                .map_err(|e| StorageError::Redb(e.to_string()))?
                .take(max_revisions.max(1))
            {
                let (rev_k, rev_v) = item.map_err(|e| StorageError::Redb(e.to_string()))?;
                let r = rev_k.value();
                highest_seen = r;
                let events: Vec<StoredRevEvent> = postcard::from_bytes(rev_v.value())?;
                for ev in events {
                    touched_keys.insert(ev.key);
                }
                if r < target_compact {
                    rev_ids_to_remove.push(r);
                }
            }
        }

        if highest_seen == meta.pruned_up_to_revision && touched_keys.is_empty() {
            meta.pruned_up_to_revision = target_compact;
            self.save_meta_and_commit(&mut committed, meta, wtxn, CacheChange::None)?;
            return Ok(0);
        }

        let mut pruned_bytes = 0u32;
        {
            let mut key_tbl = wtxn
                .open_table(KEY_REVS_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            for key in &touched_keys {
                // Inspect all versions of `key` at `<= target_compact` (ordered newest-first).
                let start = encode_composite_key(key, target_compact);
                let end = encode_composite_key(key, 0);
                let mut delete_comp_keys: Vec<Vec<u8>> = Vec::new();
                let mut kept_anchor = false;
                for entry in key_tbl
                    .range(start.as_slice()..=end.as_slice())
                    .map_err(|e| StorageError::Redb(e.to_string()))?
                {
                    let (ck, cv) = entry.map_err(|e| StorageError::Redb(e.to_string()))?;
                    let rec: StoredVersionRecord = postcard::from_bytes(cv.value())?;
                    if kept_anchor {
                        delete_comp_keys.push(ck.value().to_vec());
                    } else {
                        kept_anchor = true;
                        // If the key was already deleted at `<= target_compact`, even the tombstone
                        // at `<= target_compact` can be reclaimed! If live, retain this single
                        // anchor version so `Range(revision = target_compact)` remains accurate.
                        if rec.is_tombstone {
                            delete_comp_keys.push(ck.value().to_vec());
                        }
                    }
                }
                for ck in delete_comp_keys {
                    pruned_bytes =
                        pruned_bytes.saturating_add(u32::try_from(ck.len()).unwrap_or(64));
                    let _ = key_tbl
                        .remove(ck.as_slice())
                        .map_err(|e| StorageError::Redb(e.to_string()))?;
                }
            }
        }

        let removed_revs = rev_ids_to_remove.len();
        {
            let mut rev_tbl = wtxn
                .open_table(REV_INDEX_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            for r in rev_ids_to_remove {
                let _ = rev_tbl
                    .remove(r)
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
            }
        }

        let step_progress = usize::try_from(highest_seen - meta.pruned_up_to_revision)
            .unwrap_or(removed_revs)
            .max(1);
        meta.pruned_up_to_revision = highest_seen;
        let started = Instant::now();
        self.save_meta_and_commit(&mut committed, meta, wtxn, CacheChange::None)?;
        let _ =
            self.congestion
                .observe_io(pruned_bytes, started.elapsed(), pruned_bytes.max(1), false);
        Ok(step_progress)
    }

    /// Grants and persists a new lease (`current_revision` does NOT increment).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::LeaseAlreadyExists`] if `req.id != 0` already exists.
    pub fn apply_lease_grant(
        &self,
        log_index: u64,
        log_term: u64,
        member_id: u64,
        lease_id: i64,
        ttl_secs: i64,
    ) -> Result<LeaseGrantResponse, StorageError> {
        if lease_id <= 0 {
            return Err(StorageError::InvalidArgument(
                "lease ID must be positive".to_owned(),
            ));
        }
        let mut committed = self.write_gate.lock();
        let mut meta = *committed;
        if log_index != 0 && log_index <= meta.applied_log_index {
            let hdr = self.make_header(member_id, log_term, meta.current_revision);
            return Ok(LeaseGrantResponse {
                header: hdr,
                id: lease_id,
                ttl: ttl_secs.max(1),
            });
        }

        let wtxn = self.begin_amortized_write()?;
        {
            let mut lease_tbl = wtxn
                .open_table(LEASES_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            if lease_tbl
                .get(lease_id)
                .map_err(|e| StorageError::Redb(e.to_string()))?
                .is_some()
            {
                return Err(StorageError::LeaseAlreadyExists(lease_id));
            }
            let rec = StoredLease {
                id: lease_id,
                granted_ttl: ttl_secs.max(1),
                attached_keys: BTreeSet::new(),
            };
            let enc = postcard::to_stdvec(&rec)?;
            lease_tbl
                .insert(lease_id, enc.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }

        if log_index > 0 {
            meta.applied_log_index = log_index;
            meta.applied_log_term = log_term;
        }
        let cur_rev = meta.current_revision;
        self.save_meta_and_commit(&mut committed, meta, wtxn, CacheChange::None)?;

        Ok(LeaseGrantResponse {
            header: self.make_header(member_id, log_term, cur_rev),
            id: lease_id,
            ttl: ttl_secs.max(1),
        })
    }

    /// Revokes (or expires via Leader `ExpireLease` proposal) `lease_id`, deleting all attached
    /// live keys at a single new MVCC revision (incrementing `current_revision` only if `>= 1`
    /// live attached key was deleted).
    ///
    /// When `is_expiration == true`, an already-revoked lease returns `Ok` idempotently instead of
    /// [`StorageError::LeaseNotFound`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::LeaseNotFound`] when `is_expiration == false` and the lease is absent.
    #[allow(clippy::too_many_lines)]
    pub fn apply_lease_revoke(
        &self,
        log_index: u64,
        log_term: u64,
        member_id: u64,
        lease_id: i64,
        is_expiration: bool,
    ) -> Result<(LeaseRevokeResponse, Option<CommittedWatchBatch>), StorageError> {
        let mut committed = self.write_gate.lock();
        let mut meta = *committed;
        if log_index != 0 && log_index <= meta.applied_log_index {
            let hdr = self.make_header(member_id, log_term, meta.current_revision);
            return Ok((LeaseRevokeResponse { header: hdr }, None));
        }

        let wtxn = self.begin_amortized_write()?;
        let lease_rec = {
            let mut lease_tbl = wtxn
                .open_table(LEASES_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let removed = lease_tbl
                .remove(lease_id)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            match removed {
                Some(g) => Some(postcard::from_bytes::<StoredLease>(g.value())?),
                None if is_expiration => None,
                None => return Err(StorageError::LeaseNotFound(lease_id)),
            }
        };

        let mut rev_events = Vec::new();
        let mut watch_events = Vec::new();
        let candidate_rev = meta.current_revision + 1;

        if let Some(lease) = lease_rec {
            let mut key_tbl = wtxn
                .open_table(KEY_REVS_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            for key in &lease.attached_keys {
                if let Some(prev) =
                    self.cipher
                        .lookup_key_at_rev(&key_tbl, key, meta.current_revision, false)?
                    && prev.lease == lease_id
                {
                    let tomb = StoredVersionRecord {
                        create_revision: 0,
                        version: 0,
                        lease: 0,
                        is_tombstone: true,
                        envelope_value: Vec::new(),
                    };
                    let comp_key = encode_composite_key(key, candidate_rev);
                    let tomb_bytes = postcard::to_stdvec(&tomb)?;
                    key_tbl
                        .insert(comp_key.as_slice(), tomb_bytes.as_slice())
                        .map_err(|e| StorageError::Redb(e.to_string()))?;

                    let prev_env = self
                        .cipher
                        .seal(&prev.key, prev.mod_revision, &prev.value)?;
                    rev_events.push(StoredRevEvent {
                        kind: WatchEventKind::Delete,
                        key: prev.key.clone(),
                        create_revision: 0,
                        mod_revision: candidate_rev,
                        version: 0,
                        lease: 0,
                        envelope_value: Vec::new(),
                        prev: Some(StoredPrevRecord {
                            create_revision: prev.create_revision,
                            mod_revision: prev.mod_revision,
                            version: prev.version,
                            lease: prev.lease,
                            envelope_value: prev_env,
                        }),
                    });
                    watch_events.push(WatchEvent {
                        kind: WatchEventKind::Delete,
                        kv: KeyValue {
                            key: prev.key.clone(),
                            create_revision: 0,
                            mod_revision: candidate_rev,
                            version: 0,
                            value: Vec::new(),
                            lease: 0,
                        },
                        prev_kv: Some(prev.clone()),
                    });
                }
            }
        }

        if !rev_events.is_empty() {
            let mut rev_tbl = wtxn
                .open_table(REV_INDEX_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let encoded = postcard::to_stdvec(&rev_events)?;
            rev_tbl
                .insert(candidate_rev, encoded.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            meta.current_revision = candidate_rev;
        }
        if log_index > 0 {
            meta.applied_log_index = log_index;
            meta.applied_log_term = log_term;
        }
        let final_rev = meta.current_revision;
        self.save_meta_and_commit(
            &mut committed,
            meta,
            wtxn,
            CacheChange::Events(&watch_events),
        )?;

        let batch = if watch_events.is_empty() {
            None
        } else {
            Some(CommittedWatchBatch {
                revision: final_rev,
                events: watch_events,
            })
        };
        Ok((
            LeaseRevokeResponse {
                header: self.make_header(member_id, log_term, final_rev),
            },
            batch,
        ))
    }

    /// Looks up a single persisted [`StoredLease`] by ID.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on `redb` read or decode error.
    pub fn get_lease(&self, lease_id: i64) -> Result<Option<StoredLease>, StorageError> {
        let rtxn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let tbl = rtxn
            .open_table(LEASES_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let Some(guard) = tbl
            .get(lease_id)
            .map_err(|e| StorageError::Redb(e.to_string()))?
        else {
            return Ok(None);
        };
        Ok(Some(postcard::from_bytes(guard.value())?))
    }

    /// Lists all active [`StoredLease`] records persisted in `redb`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on `redb` read failure.
    pub fn list_leases(&self) -> Result<Vec<StoredLease>, StorageError> {
        let rtxn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let tbl = rtxn
            .open_table(LEASES_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl.iter().map_err(|e| StorageError::Redb(e.to_string()))? {
            let (_k, v) = item.map_err(|e| StorageError::Redb(e.to_string()))?;
            out.push(postcard::from_bytes(v.value())?);
        }
        Ok(out)
    }

    /// Synchronous MVCC `Range` query checking the `compacted_revision` `AtomicU64` fast gate,
    /// consulting Tier 1 `ShardedS3Fifo` on latest point lookups, and falling back to O(log N)
    /// multi-version B-Tree leapfrogging in `redb`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Compacted`] when `0 < req.revision < compacted_revision` or
    /// [`StorageError::FutureRevision`] when `req.revision > current_revision`.
    pub fn range(
        &self,
        req: &RangeRequest,
        member_id: u64,
        raft_term: u64,
    ) -> Result<RangeResponse, StorageError> {
        let mut fill_generation = None;
        if req.range_end.is_empty() && req.revision == 0 {
            let revision = self.current_revision();
            let (hit, generation) = self.cache.lookup(&req.key);
            if let Some(mut kv) = hit
                && kv.mod_revision <= revision
            {
                if req.keys_only {
                    kv.value.clear();
                }
                return Ok(RangeResponse {
                    header: self.make_header(member_id, raft_term, revision),
                    kvs: if req.count_only { Vec::new() } else { vec![kv] },
                    more: false,
                    count: 1,
                });
            }
            if !req.keys_only && !req.count_only {
                fill_generation = Some(generation);
            }
        }

        let rtxn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let metadata = rtxn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let snapshot = PersistedMeta::read(&metadata)?;
        let cur_rev = snapshot.current_revision;
        let comp_rev = snapshot.compacted_revision;
        if req.revision > 0 && req.revision < comp_rev {
            return Err(StorageError::Compacted {
                compact_revision: comp_rev,
            });
        }
        if req.revision > cur_rev {
            return Err(StorageError::FutureRevision {
                requested: req.revision,
                current: cur_rev,
            });
        }

        let header = self.make_header(member_id, raft_term, cur_rev);
        let target_rev = if req.revision == 0 {
            cur_rev
        } else {
            req.revision
        };

        let tbl = rtxn
            .open_table(KEY_REVS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let resp = self.scan_table_at_revision(&tbl, req, target_rev, cur_rev, header)?;

        if let (Some(generation), Some(kv)) = (fill_generation, resp.kvs.first()) {
            self.cache.fill(kv, generation);
        }
        Ok(resp)
    }

    /// Async `Range` query that coalesces concurrent identical multi-key range reads through
    /// [`RangeSingleflight`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on compacted/future revision or storage failure.
    pub async fn range_coalesced(
        &self,
        req: RangeRequest,
        member_id: u64,
        raft_term: u64,
    ) -> Result<RangeResponse, StorageError> {
        if req.range_end.is_empty() {
            return self.range(&req, member_id, raft_term);
        }
        let cur_rev = self.current_revision();
        let comp_rev = self.compacted_revision();
        if req.revision > 0 && req.revision < comp_rev {
            return Err(StorageError::Compacted {
                compact_revision: comp_rev,
            });
        }
        if req.revision > cur_rev {
            return Err(StorageError::FutureRevision {
                requested: req.revision,
                current: cur_rev,
            });
        }
        let eff_rev = if req.revision == 0 {
            cur_rev
        } else {
            req.revision
        };
        let flight_key = RangeFlightKey::from_request(&req, eff_rev);
        let mut pinned_req = req;
        pinned_req.revision = eff_rev;

        let mut resp = self
            .singleflight
            .execute(flight_key, || async {
                self.range(&pinned_req, member_id, raft_term)
            })
            .await?;
        resp.header = self.make_header(member_id, raft_term, self.current_revision());
        Ok(resp)
    }

    #[allow(clippy::too_many_lines)]
    fn scan_table_at_revision<T>(
        &self,
        tbl: &T,
        req: &RangeRequest,
        target_rev: u64,
        _head_rev: u64,
        header: ResponseHeader,
    ) -> Result<RangeResponse, StorageError>
    where
        T: ReadableTable<&'static [u8], &'static [u8]>,
    {
        // Single-key point query: exact O(log N) B-Tree range seek.
        if req.range_end.is_empty() {
            let found = self
                .cipher
                .lookup_key_at_rev(tbl, &req.key, target_rev, req.keys_only)?;
            return match found {
                Some(kv) => Ok(RangeResponse {
                    header,
                    kvs: if req.count_only { Vec::new() } else { vec![kv] },
                    more: false,
                    count: 1,
                }),
                None => Ok(RangeResponse {
                    header,
                    kvs: Vec::new(),
                    more: false,
                    count: 0,
                }),
            };
        }

        // Multi-key range scan `[req.key, req.range_end)` using O(log N) distinct-key leapfrogging.
        let mut lower = Bound::Included(encode_composite_key(&req.key, u64::MAX));
        let upper_vec = if req.range_end == [0] {
            None
        } else {
            Some(encode_composite_key(&req.range_end, u64::MAX))
        };

        let limit = usize::try_from(req.limit).unwrap_or(usize::MAX);
        let has_limit = req.limit > 0;
        let mut kvs = Vec::new();
        let mut total_count = 0u64;
        let mut more = false;

        loop {
            let upper_bound = match &upper_vec {
                Some(u) => Bound::Excluded(u.as_slice()),
                None => Bound::Unbounded,
            };
            let lower_bound = match &lower {
                Bound::Included(v) => Bound::Included(v.as_slice()),
                Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
                Bound::Unbounded => Bound::Unbounded,
            };

            let next_head = {
                let mut iter = tbl
                    .range::<&[u8]>((lower_bound, upper_bound))
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                match iter.next() {
                    Some(res) => {
                        let (ck, cv) = res.map_err(|e| StorageError::Redb(e.to_string()))?;
                        Some((ck.value().to_vec(), cv.value().to_vec()))
                    }
                    None => None,
                }
            };
            let Some((comp_key_bytes, val_bytes)) = next_head else {
                break;
            };
            let (cur_key, head_entry_rev) = decode_composite_key(&comp_key_bytes)?;

            if !key_in_range(&cur_key, &req.key, &req.range_end) {
                break;
            }

            let need_kv = !req.count_only && (!has_limit || kvs.len() < limit);
            if head_entry_rev <= target_rev {
                let rec: StoredVersionRecord = postcard::from_bytes(&val_bytes)?;
                if !rec.is_tombstone {
                    total_count += 1;
                    if need_kv {
                        let value = if req.keys_only {
                            Vec::new()
                        } else {
                            (*self
                                .cipher
                                .open(&cur_key, head_entry_rev, &rec.envelope_value)?)
                            .clone()
                        };
                        kvs.push(KeyValue {
                            key: cur_key.clone(),
                            create_revision: rec.create_revision,
                            mod_revision: head_entry_rev,
                            version: rec.version,
                            value,
                            lease: rec.lease,
                        });
                    } else if has_limit && kvs.len() >= limit {
                        more = true;
                    }
                }
            } else if let Some(hist_kv) = self.cipher.lookup_key_at_rev(
                tbl,
                &cur_key,
                target_rev,
                req.keys_only || !need_kv,
            )? {
                total_count += 1;
                if need_kv {
                    kvs.push(hist_kv);
                } else if has_limit && kvs.len() >= limit {
                    more = true;
                }
            }

            // Leapfrog past all older historical versions of `cur_key` in O(log N)!
            lower = Bound::Excluded(encode_composite_key(&cur_key, 0));
        }

        Ok(RangeResponse {
            header,
            kvs,
            more,
            count: total_count,
        })
    }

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
        let comp_rev = self.compacted_revision();
        if start_rev_inclusive > 0 && start_rev_inclusive < comp_rev {
            return Err(StorageError::Compacted {
                compact_revision: comp_rev,
            });
        }
        if start_rev_inclusive == 0 || start_rev_inclusive > end_rev_inclusive {
            return Ok(Vec::new());
        }

        let rtxn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let rev_tbl = rtxn
            .open_table(REV_INDEX_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut batches = Vec::new();

        for item in rev_tbl
            .range(start_rev_inclusive..=end_rev_inclusive)
            .map_err(|e| StorageError::Redb(e.to_string()))?
        {
            let (rk, rv) = item.map_err(|e| StorageError::Redb(e.to_string()))?;
            let rev = rk.value();
            let stored_events: Vec<StoredRevEvent> = postcard::from_bytes(rv.value())?;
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
            batches.push(CommittedWatchBatch {
                revision: rev,
                events,
            });
        }
        Ok(batches)
    }

    /// Exports a consistent [`MvccSnapshotData`] snapshot of the entire MVCC state machine.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on `redb` read or decryption error.
    pub fn export_snapshot(&self) -> Result<MvccSnapshotData, StorageError> {
        let rtxn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let meta_tbl = rtxn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let meta = PersistedMeta::read(&meta_tbl)?;
        let members: Vec<ClusterMember> = meta_tbl
            .get(META_MEMBERS_KEY)
            .map_err(|e| StorageError::Redb(e.to_string()))?
            .map(|g| postcard::from_bytes(g.value()))
            .transpose()?
            .unwrap_or_default();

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

        let key_tbl = rtxn
            .open_table(KEY_REVS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let mut key_versions = Vec::new();
        for item in key_tbl
            .iter()
            .map_err(|e| StorageError::Redb(e.to_string()))?
        {
            let (ck, cv) = item.map_err(|e| StorageError::Redb(e.to_string()))?;
            let (key, mod_rev) = decode_composite_key(ck.value())?;
            let rec: StoredVersionRecord = postcard::from_bytes(cv.value())?;
            let plaintext_value = if rec.is_tombstone {
                Vec::new()
            } else {
                (*self.cipher.open(&key, mod_rev, &rec.envelope_value)?).clone()
            };
            key_versions.push(SnapshotKeyVersion {
                key,
                create_revision: rec.create_revision,
                mod_revision: mod_rev,
                version: rec.version,
                lease: rec.lease,
                is_tombstone: rec.is_tombstone,
                plaintext_value,
            });
        }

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

        self.replace_snapshot_tables(&wtxn, snap)?;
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

    fn replace_snapshot_tables(
        &self,
        wtxn: &WriteTransaction,
        snap: &MvccSnapshotData,
    ) -> Result<(), StorageError> {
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
            let mut key_tbl = wtxn
                .open_table(KEY_REVS_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let mut rev_map: std::collections::BTreeMap<u64, Vec<StoredRevEvent>> =
                std::collections::BTreeMap::new();
            for kv in &snap.key_versions {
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

                if kv.mod_revision >= snap.compacted_revision.max(1) {
                    rev_map
                        .entry(kv.mod_revision)
                        .or_default()
                        .push(StoredRevEvent {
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
                            prev: None,
                        });
                }
            }

            let mut rev_tbl = wtxn
                .open_table(REV_INDEX_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            for (r, evs) in rev_map {
                let enc = postcard::to_stdvec(&evs)?;
                rev_tbl
                    .insert(r, enc.as_slice())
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

        Ok(())
    }

    fn begin_amortized_write(&self) -> Result<WriteTransaction, StorageError> {
        let mut wtxn = self
            .db
            .begin_write()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let count = self.unsynced_commits.fetch_add(1, Ordering::AcqRel) + 1;
        if count >= self.durable_checkpoint_interval {
            self.unsynced_commits.store(0, Ordering::Release);
            let _ = wtxn.set_durability(Durability::Immediate);
        } else {
            let _ = wtxn.set_durability(Durability::None);
        }
        Ok(wtxn)
    }

    fn save_meta_and_commit(
        &self,
        committed: &mut PersistedMeta,
        meta: PersistedMeta,
        wtxn: WriteTransaction,
        cache_change: CacheChange<'_>,
    ) -> Result<(), StorageError> {
        let meta_bytes = postcard::to_stdvec(&meta)?;
        {
            let mut tbl = wtxn
                .open_table(META_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            tbl.insert(META_STATE_KEY, meta_bytes.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }
        let started = Instant::now();
        wtxn.commit()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        *committed = meta;
        let elapsed = started.elapsed();
        let sz = u32::try_from(meta_bytes.len()).unwrap_or(64);
        let _ = self.congestion.observe_io(sz, elapsed, sz, false);

        match cache_change {
            CacheChange::None => {}
            CacheChange::Events(events) => {
                for event in events {
                    match event.kind {
                        WatchEventKind::Put => self.cache.put(&event.kv),
                        WatchEventKind::Delete => self.cache.invalidate(&event.kv.key),
                    }
                }
            }
            CacheChange::Reset => self.cache.clear(),
        }
        self.current_revision
            .store(meta.current_revision, Ordering::Release);
        self.compacted_revision
            .store(meta.compacted_revision, Ordering::Release);
        self.applied_log_index
            .store(meta.applied_log_index, Ordering::Release);
        self.applied_log_term
            .store(meta.applied_log_term, Ordering::Release);
        Ok(())
    }

    /// Test-only raw table overwriter to verify `AES-256-GCM` AAD tamper detection on disk.
    #[cfg(test)]
    pub(crate) fn corrupt_raw_version_for_test(
        &self,
        src_key: &[u8],
        src_rev: u64,
        dst_key: &[u8],
        dst_rev: u64,
        flip_byte: bool,
    ) {
        let wtxn = self.db.begin_write().unwrap();
        {
            let mut tbl = wtxn.open_table(KEY_REVS_TABLE).unwrap();
            let src_ck = encode_composite_key(src_key, src_rev);
            let mut rec: StoredVersionRecord =
                postcard::from_bytes(tbl.get(src_ck.as_slice()).unwrap().unwrap().value()).unwrap();
            if flip_byte && let Some(last) = rec.envelope_value.last_mut() {
                *last ^= 0x5A;
            }
            let dst_ck = encode_composite_key(dst_key, dst_rev);
            let raw = postcard::to_stdvec(&rec).unwrap();
            tbl.insert(dst_ck.as_slice(), raw.as_slice()).unwrap();
        }
        wtxn.commit().unwrap();
        self.cache.clear();
    }
}

fn eval_single_compare(cmp: &TxnCompare, kv: Option<&KeyValue>) -> bool {
    match cmp.target {
        CompareTarget::Version => {
            let lhs = kv.map_or(0, |k| k.version);
            compare_ord(&lhs, &cmp.int_value, cmp.op)
        }
        CompareTarget::Create => {
            let lhs = kv.map_or(0, |k| k.create_revision);
            compare_ord(&lhs, &cmp.int_value, cmp.op)
        }
        CompareTarget::Mod => {
            let lhs = kv.map_or(0, |k| k.mod_revision);
            compare_ord(&lhs, &cmp.int_value, cmp.op)
        }
        CompareTarget::Value => {
            let Some(k) = kv else {
                return false;
            };
            compare_ord(k.value.as_slice(), cmp.byte_value.as_slice(), cmp.op)
        }
    }
}

fn compare_ord<T: Ord + ?Sized>(lhs: &T, rhs: &T, op: CompareOp) -> bool {
    match op {
        CompareOp::Equal => lhs == rhs,
        CompareOp::Greater => lhs > rhs,
        CompareOp::Less => lhs < rhs,
        CompareOp::NotEqual => lhs != rhs,
    }
}

fn stamp_txn_headers(responses: &mut [TxnOpResponse], header: ResponseHeader) {
    for r in responses {
        match r {
            TxnOpResponse::Range(x) => x.header = header,
            TxnOpResponse::Put(x) => x.header = header,
            TxnOpResponse::DeleteRange(x) => x.header = header,
            TxnOpResponse::Txn(x) => {
                x.header = header;
                stamp_txn_headers(&mut x.responses, header);
            }
        }
    }
}
