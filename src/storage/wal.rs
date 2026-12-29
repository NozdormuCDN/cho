//! Tier 0 sequential Region Raft WAL (`RegionWal`) with pre-allocated segment files, `28B` magic +
//! `crc32fast` frame headers, group-commit `FileExt::write_at` + `sync_data()`, lock-free
//! `FileExt::read_at`, whole-segment `unlink` snapshot pruning, and crash-tail recovery.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use crc32fast::Hasher as Crc32;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::storage::congestion::ChoCongestionController;
use crate::storage::{EncryptMode, StorageError, ValueCipher};
use zeroize::Zeroizing;

/// 4-byte magic prefix on every 28-byte WAL frame header.
pub const WAL_MAGIC: [u8; 4] = [b'C', b'H', b'O', b'0' + super::mvcc::STORAGE_FORMAT];

/// Exact byte size of every WAL record header (`28 B`).
pub const WAL_HEADER_LEN: usize = 28;

/// Default WAL pre-allocated segment size (`32 MiB`).
pub const DEFAULT_WAL_SEGMENT_BYTES: usize = 32 * 1024 * 1024;

const RECORD_LOG_ENTRY: u8 = 1;
const RECORD_HARD_STATE: u8 = 2;
const RECORD_TRUNCATE_FROM: u8 = 3;
const RECORD_SEALED_ENTRY: u8 = 4;
const INITIALIZE_BYTES: u64 = 1 << 20;

#[cfg(test)]
#[derive(Debug)]
pub(crate) enum IoFault {
    Write,
    Short(usize),
    Sync,
    Pause(Arc<std::sync::Barrier>),
}

#[cfg(test)]
impl IoFault {
    fn write(self, file: &File, bytes: &[u8], offset: u64) -> std::io::Result<()> {
        match self {
            Self::Write => return Err(std::io::Error::other("injected write failure")),
            Self::Short(length) => {
                file.write_all_at(&bytes[..length.min(bytes.len())], offset)?;
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            Self::Sync => {
                file.write_all_at(bytes, offset)?;
                return Err(std::io::Error::other("injected sync failure"));
            }
            Self::Pause(barrier) => {
                file.write_all_at(bytes, offset)?;
                barrier.wait();
                barrier.wait();
            }
        }
        file.sync_data()
    }
}

pub(crate) type LeaderId = openraft::impls::leader_id_std::LeaderId<u64, u64>;
pub(crate) type Term = <LeaderId as openraft::vote::RaftLeaderId>::Committed;
pub(crate) type LogId = openraft::LogId<Term>;

#[doc = "Durable progress of a single Raft group."]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalHardState {
    #[doc = "Latest accepted vote, including quorum confirmation."]
    pub vote: Option<openraft::Vote<LeaderId>>,
    #[doc = "Last quorum-committed entry."]
    pub committed: Option<LogId>,
    #[doc = "Last entry covered by a durable snapshot and removed from the log."]
    pub purged: Option<LogId>,
}

impl WalHardState {
    pub(crate) fn term(self) -> u64 {
        self.vote.map_or(0, |v| v.leader_id.term)
    }

    pub(crate) fn durable_position(self) -> (u64, u64) {
        self.committed
            .into_iter()
            .chain(self.purged)
            .max_by_key(|log| log.index)
            .map_or((0, 0), |log| (log.index + 1, log.leader_id.term))
    }

    fn compacted_floor(self) -> (u64, u64) {
        self.purged
            .map_or((0, 0), |log| (log.index + 1, log.leader_id.term))
    }

    pub(crate) fn commit_index(self) -> u64 {
        self.committed.map_or(0, |id| id.index + 1)
    }
}

/// Persistent Raft log entry stored inside [`RegionWal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalLogEntry {
    /// 1-based Raft log index.
    pub index: u64,
    /// Raft term when the entry was proposed.
    pub term: u64,
    /// Serialized `RaftCommand` payload bytes.
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

impl WalLogEntry {
    fn decode(
        cipher: &ValueCipher,
        kind: u8,
        index: u64,
        bytes: &[u8],
    ) -> Result<Self, StorageError> {
        let decoded: Self = match (kind, cipher.mode()) {
            (RECORD_LOG_ENTRY, EncryptMode::None) => postcard::from_bytes(bytes)?,
            (RECORD_SEALED_ENTRY, EncryptMode::SecretsOnly | EncryptMode::AllValues) => {
                postcard::from_bytes(&cipher.open_bound(&index.to_le_bytes(), bytes)?)?
            }
            _ => {
                return Err(StorageError::Integrity(
                    "WAL encryption policy mismatch".to_owned(),
                ));
            }
        };
        if decoded.index != index {
            return Err(StorageError::Integrity(
                "WAL entry index mismatch".to_owned(),
            ));
        }
        Ok(decoded)
    }
}

#[derive(Debug, Clone)]
struct EntryLocation {
    segment_id: u64,
    file: Arc<File>,
    offset: u64,
    total_len: u32,
    term: u64,
}

#[derive(Debug)]
struct SegmentMeta {
    file: Arc<File>,
    path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VolumeId {
    pub(crate) cluster: u64,
    pub(crate) member: u64,
}

#[derive(Debug, Default)]
struct WalIndex {
    owner: Option<VolumeId>,
    entries: BTreeMap<u64, EntryLocation>,
    hard_state: WalHardState,
}

impl WalIndex {
    fn recover(&mut self) -> Result<(), StorageError> {
        let state = self.hard_state;
        if [state.purged, state.committed]
            .into_iter()
            .flatten()
            .any(|log| log.index == u64::MAX)
        {
            return Err(StorageError::Integrity("invalid WAL position".to_owned()));
        }
        self.discard_purged();
        let floor = state.compacted_floor();
        let mut last = floor;
        for (&index, entry) in &self.entries {
            if last.0.checked_add(1) != Some(index) || entry.term < last.1 {
                return Err(StorageError::Integrity(
                    "nonconsecutive WAL history".to_owned(),
                ));
            }
            last = (index, entry.term);
        }
        let (index, term) = state.durable_position();
        let stored_term = if index == floor.0 {
            Some(floor.1)
        } else {
            self.entries.get(&index).map(|entry| entry.term)
        };
        if stored_term != Some(term) {
            return Err(StorageError::Integrity(
                "missing or conflicting committed log".to_owned(),
            ));
        }
        Ok(())
    }

    fn discard_purged(&mut self) {
        if let Some(log) = self.hard_state.purged {
            self.entries = self.entries.split_off(&log.index.saturating_add(2));
        }
    }
}

#[derive(Debug)]
struct StagedEntryMeta {
    index: u64,
    term: u64,
    rel_offset: u64,
    total_len: u32,
}

#[derive(Debug)]
struct WalWriterState {
    failed: bool,
    segments: BTreeMap<u64, SegmentMeta>,
    active_segment_id: u64,
    active_offset: u64,
    write_buf: Vec<u8>,
    staged_entries: Vec<StagedEntryMeta>,
    staged_hard_state: Option<WalHardState>,
}

/// Sequential Region Raft WAL supporting micro-batched group commit and lock-free `read_at`.
#[derive(Debug)]
pub struct RegionWal {
    dir: PathBuf,
    segment_size_bytes: u64,
    congestion: Arc<ChoCongestionController>,
    cipher: Arc<ValueCipher>,
    index: RwLock<WalIndex>,
    writer: Mutex<WalWriterState>,
    #[cfg(test)]
    pub(crate) next_io: Mutex<Option<IoFault>>,
}

impl RegionWal {
    /// Opens or initializes a [`RegionWal`] inside `dir`, replaying all existing segments and
    /// recovering cleanly from any torn or zero-padded crash tail.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if creating `dir` or opening segment files fails.
    pub fn open(
        dir: impl AsRef<Path>,
        segment_size_bytes: usize,
        congestion: Arc<ChoCongestionController>,
    ) -> Result<Self, StorageError> {
        Self::open_with_cipher(dir, segment_size_bytes, congestion, Arc::default())
    }

    #[doc = "Opens a WAL with the local value key and a distinct log authentication domain."]
    #[doc = "# Errors"]
    #[doc = "Rejects unreadable segments and mismatched encryption policies or keys."]
    pub fn open_with_cipher(
        dir: impl AsRef<Path>,
        segment_size_bytes: usize,
        congestion: Arc<ChoCongestionController>,
        cipher: Arc<ValueCipher>,
    ) -> Result<Self, StorageError> {
        Self::open_bound(
            dir.as_ref().to_path_buf(),
            segment_size_bytes,
            congestion,
            cipher,
            None,
        )
    }

    pub(super) fn open_bound(
        dir: PathBuf,
        segment_size_bytes: usize,
        congestion: Arc<ChoCongestionController>,
        cipher: Arc<ValueCipher>,
        owner: Option<VolumeId>,
    ) -> Result<Self, StorageError> {
        fs::create_dir_all(&dir).map_err(|source| StorageError::Io {
            path: dir.clone(),
            source,
        })?;
        let seg_size = u64::try_from(segment_size_bytes.max(4096)).unwrap_or(32 * 1024 * 1024);

        let mut seg_ids = list_segment_ids(&dir)?;
        seg_ids.sort_unstable();

        let mut index = WalIndex {
            owner,
            ..WalIndex::default()
        };
        let mut segments = BTreeMap::new();
        let mut active_segment_id = 0u64;
        let mut active_offset = 0u64;

        for &seg_id in &seg_ids {
            let path = segment_path(&dir, seg_id);
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|source| StorageError::Io {
                    path: path.clone(),
                    source,
                })?;
            let file_arc = Arc::new(file);
            let mode = if Some(&seg_id) == seg_ids.last() {
                Recovery::RepairTail
            } else {
                Recovery::Closed
            };
            let valid_end = recover_segment(seg_id, &file_arc, &path, &mut index, mode, &cipher)?;
            if matches!(mode, Recovery::RepairTail) {
                file_arc.sync_data().map_err(|source| StorageError::Io {
                    path: path.clone(),
                    source,
                })?;
            }
            segments.insert(
                seg_id,
                SegmentMeta {
                    file: file_arc,
                    path,
                },
            );
            active_segment_id = seg_id;
            active_offset = valid_end;
        }

        index.recover()?;
        let wal = Self {
            dir,
            segment_size_bytes: seg_size,
            congestion,
            cipher,
            index: RwLock::new(index),
            #[cfg(test)]
            next_io: Mutex::default(),
            writer: Mutex::new(WalWriterState {
                failed: false,
                segments,
                active_segment_id,
                active_offset,
                write_buf: Vec::with_capacity(64 * 1024),
                staged_entries: Vec::new(),
                staged_hard_state: None,
            }),
        };

        if active_segment_id == 0 {
            let mut w = wal.writer.lock();
            wal.rotate_segment_locked(&mut w)?;
        }

        Ok(wal)
    }

    /// Returns the WAL directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the current [`WalHardState`].
    #[must_use]
    pub fn hard_state(&self) -> WalHardState {
        self.index.read().hard_state
    }

    #[cfg(feature = "raft")]
    pub(crate) fn first_index(&self) -> Option<u64> {
        self.index.read().entries.first_key_value().map(|(i, _)| *i)
    }

    #[cfg(feature = "raft")]
    pub(crate) fn stored_bytes(&self, start_index: u64, max_entries: usize) -> Option<usize> {
        let idx = self.index.read();
        let mut bytes = 0usize;
        let mut found = 0usize;
        for (&index, location) in idx.entries.range(start_index..).take(max_entries) {
            if index != start_index.checked_add(found as u64)? {
                return None;
            }
            bytes = bytes.checked_add(usize::try_from(location.total_len).ok()?)?;
            found += 1;
        }
        (found == max_entries).then_some(bytes)
    }

    /// Returns `(compacted_index, compacted_term)`.
    #[must_use]
    pub fn compacted_floor(&self) -> (u64, u64) {
        self.hard_state().compacted_floor()
    }

    /// Returns `(last_log_index, last_log_term)` across WAL entries and the compacted floor.
    #[must_use]
    pub fn last_index_and_term(&self) -> (u64, u64) {
        let idx = self.index.read();
        if let Some((&last_i, loc)) = idx.entries.iter().next_back() {
            (last_i, loc.term)
        } else {
            idx.hard_state.compacted_floor()
        }
    }

    /// Looks up the Raft term of `log_index` in O(log N) without disk I/O.
    #[must_use]
    pub fn term_of(&self, log_index: u64) -> Option<u64> {
        if log_index == 0 {
            return Some(0);
        }
        let idx = self.index.read();
        let floor = idx.hard_state.compacted_floor();
        if log_index == floor.0 {
            return Some(floor.1);
        }
        idx.entries.get(&log_index).map(|loc| loc.term)
    }

    /// Stages log entries and/or a [`WalHardState`] update into `write_buf` without immediately
    /// calling `sync_data()` (allowing micro-batch group commits).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if serialization fails or an intermediate buffer flush fails.
    pub fn stage(
        &self,
        entries: &[WalLogEntry],
        hard_state: Option<WalHardState>,
    ) -> Result<(), StorageError> {
        self.with_writer(|w| self.stage_locked(w, entries, hard_state))
    }

    fn with_writer<T>(
        &self,
        operation: impl FnOnce(&mut WalWriterState) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        let mut w = self.writer.lock();
        if w.failed {
            return Err(StorageError::Integrity(
                "WAL requires recovery after a write failure".to_owned(),
            ));
        }
        let result = operation(&mut w);
        w.failed = matches!(
            &result,
            Err(StorageError::Io { .. }
                | StorageError::Integrity(_)
                | StorageError::Postcard(_)
                | StorageError::Crypto(_))
        );
        result
    }

    fn stage_locked(
        &self,
        w: &mut WalWriterState,
        entries: &[WalLogEntry],
        hard_state: Option<WalHardState>,
    ) -> Result<(), StorageError> {
        if let Some(next) = hard_state {
            let prev = w.staged_hard_state.unwrap_or_else(|| self.hard_state());
            let advances = |before: Option<LogId>, after: Option<LogId>| {
                after.is_none_or(|id| id.index < u64::MAX)
                    && (before == after
                        || (after > before && after.map(|id| id.index) > before.map(|id| id.index)))
            };
            if !matches!(
                next.vote.partial_cmp(&prev.vote),
                Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
            ) || !advances(prev.committed, next.committed)
                || !advances(prev.purged, next.purged)
            {
                return Err(StorageError::InvalidArgument(
                    "conflicting WAL hard state".to_owned(),
                ));
            }
        }
        for entry in entries {
            let plain = postcard::to_stdvec(entry)?;
            let (kind, encoded_payload) = if self.cipher.mode() == EncryptMode::None {
                (RECORD_LOG_ENTRY, plain)
            } else {
                (
                    RECORD_SEALED_ENTRY,
                    self.cipher
                        .seal_bound(&entry.index.to_le_bytes(), &Zeroizing::new(plain))?,
                )
            };
            let (rel_offset, total_len) =
                self.stage_frame(w, kind, entry.index, entry.term, &encoded_payload)?;
            w.staged_entries.push(StagedEntryMeta {
                index: entry.index,
                term: entry.term,
                rel_offset,
                total_len,
            });
        }

        if let Some(hs) = hard_state {
            let encoded_hs = postcard::to_stdvec(&(self.index.read().owner, hs))?;
            self.stage_frame(
                w,
                RECORD_HARD_STATE,
                hs.term(),
                hs.commit_index(),
                &encoded_hs,
            )?;
            w.staged_hard_state = Some(hs);
        }
        Ok(())
    }

    /// Flushes any staged `write_buf` records via `FileExt::write_at` + `sync_data()`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on disk write or `fdatasync` failure.
    pub fn flush_and_sync(&self) -> Result<(), StorageError> {
        self.with_writer(|w| self.flush_locked(w))
    }

    /// Appends `entries` and optional `hard_state` and flushes them in a single `write_at` +
    /// `sync_data()` call.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on serialization or I/O failure.
    pub fn append_and_sync(
        &self,
        entries: &[WalLogEntry],
        hard_state: Option<WalHardState>,
    ) -> Result<(), StorageError> {
        self.with_writer(|w| {
            self.stage_locked(w, entries, hard_state)?;
            self.flush_locked(w)
        })
    }

    #[cfg(feature = "raft")]
    pub(crate) fn stage_committed(&self, committed: Option<LogId>) -> Result<(), StorageError> {
        self.with_writer(|w| {
            let mut state = w.staged_hard_state.unwrap_or_else(|| self.hard_state());
            let Some(log) = committed else {
                if state.committed.is_some() {
                    return Err(StorageError::InvalidArgument(
                        "conflicting WAL hard state".to_owned(),
                    ));
                }
                return Ok(());
            };
            if let Some(previous) = state.committed {
                if log == previous {
                    return Ok(());
                }
                if log.index <= previous.index {
                    return Err(StorageError::InvalidArgument(
                        "conflicting WAL hard state".to_owned(),
                    ));
                }
            }
            let index = log
                .index
                .checked_add(1)
                .ok_or_else(|| StorageError::Integrity("invalid commit index".to_owned()))?;
            let term = w
                .staged_entries
                .iter()
                .rev()
                .find(|entry| entry.index == index)
                .map(|entry| entry.term)
                .or_else(|| self.term_of(index));
            if term != Some(log.leader_id.term) {
                return Err(StorageError::Integrity(
                    "commit does not match the log".to_owned(),
                ));
            }
            state.committed = Some(log);
            self.stage_locked(w, &[], Some(state))
        })
    }

    #[cfg(feature = "raft")]
    pub(crate) fn persist_vote(&self, vote: openraft::Vote<LeaderId>) -> Result<(), StorageError> {
        self.with_writer(|w| {
            let mut state = w.staged_hard_state.unwrap_or_else(|| self.hard_state());
            if state.vote == Some(vote) {
                return Ok(());
            }
            state.vote = Some(vote);
            self.stage_locked(w, &[], Some(state))?;
            self.flush_locked(w)
        })
    }

    /// Persists a suffix truncation removing all uncommitted log entries at `>= from_index`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on disk write or `fdatasync` failure.
    pub fn truncate_from(&self, from_index: u64) -> Result<(), StorageError> {
        self.with_writer(|w| {
            self.flush_locked(w)?;
            if from_index
                <= self
                    .hard_state()
                    .commit_index()
                    .max(self.compacted_floor().0)
            {
                return Err(StorageError::InvalidArgument(
                    "cannot truncate a committed WAL entry".to_owned(),
                ));
            }
            self.stage_frame(w, RECORD_TRUNCATE_FROM, from_index, 0, &[])?;
            self.flush_locked(w)?;
            let _ = self.index.write().entries.split_off(&from_index);
            Ok(())
        })
    }

    /// Reads a single [`WalLogEntry`] at `log_index` via lock-free `FileExt::read_at` and verifies
    /// its `28B` magic + `crc32fast` checksum.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on disk read or CRC mismatch.
    pub fn read_entry(&self, log_index: u64) -> Result<Option<WalLogEntry>, StorageError> {
        let loc = {
            let idx = self.index.read();
            idx.entries.get(&log_index).cloned()
        };
        let Some(loc) = loc else {
            return Ok(None);
        };
        let entry = read_and_verify_entry(&loc, &self.dir, &self.cipher)?;
        Ok(Some(entry))
    }

    /// Reads up to `max_entries` contiguous entries starting at `start_index` (capped at
    /// `max_bytes` total payload) using lock-free `FileExt::read_at` for Follower replication.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on disk read or CRC mismatch.
    pub fn read_range(
        &self,
        start_index: u64,
        max_entries: usize,
        max_bytes: usize,
    ) -> Result<Vec<WalLogEntry>, StorageError> {
        let locs: Vec<EntryLocation> = {
            let idx = self.index.read();
            idx.entries
                .range(start_index..)
                .take(max_entries.max(1))
                .map(|(_, loc)| loc.clone())
                .collect()
        };

        let mut out = Vec::with_capacity(locs.len());
        let mut bytes_acc = 0usize;
        for (expected_idx, loc) in (start_index..).zip(locs) {
            let entry = read_and_verify_entry(&loc, &self.dir, &self.cipher)?;
            if entry.index != expected_idx {
                return Err(StorageError::Integrity("gap in WAL".to_owned()));
            }
            bytes_acc = bytes_acc.saturating_add(entry.payload.len());
            out.push(entry);
            if bytes_acc >= max_bytes && !out.is_empty() {
                break;
            }
        }
        Ok(out)
    }

    #[doc = "Persists `OpenRaft`'s snapshot boundary before reclaiming closed segments."]
    #[doc = "# Errors"]
    #[doc = "Rejects regressing boundaries and reports failed sync or unlink operations."]
    pub fn purge_through(&self, log: LogId) -> Result<usize, StorageError> {
        self.with_writer(|w| {
            let mut state = w.staged_hard_state.unwrap_or_else(|| self.hard_state());
            state.purged = Some(log);
            self.stage_locked(w, &[], Some(state))?;
            self.flush_locked(w)?;
            let retain_from = self
                .index
                .read()
                .entries
                .values()
                .map(|loc| loc.segment_id)
                .min()
                .unwrap_or(w.active_segment_id);
            let mut unlinked = 0;
            while let Some(first) = w.segments.first_entry() {
                if *first.key() >= retain_from {
                    break;
                }
                let segment = first.remove();
                fs::remove_file(&segment.path).map_err(|source| StorageError::Io {
                    path: segment.path,
                    source,
                })?;
                unlinked += 1;
            }
            if unlinked != 0 {
                self.sync_directory()?;
            }
            Ok(unlinked)
        })
    }

    /// Returns the number of segment files currently present in the WAL.
    #[must_use]
    pub fn segment_count(&self) -> usize {
        self.writer.lock().segments.len()
    }

    /// Returns total logical bytes written across active and closed segments.
    #[must_use]
    pub fn approx_disk_bytes(&self) -> u64 {
        let w = self.writer.lock();
        u64::try_from(w.segments.len())
            .unwrap_or(0)
            .saturating_mul(self.segment_size_bytes)
    }

    fn stage_frame(
        &self,
        w: &mut WalWriterState,
        kind: u8,
        index_or_term: u64,
        aux: u64,
        payload: &[u8],
    ) -> Result<(u64, u32), StorageError> {
        let size = WAL_HEADER_LEN + payload.len();
        let total_len = u32::try_from(size)
            .map_err(|_| StorageError::InvalidArgument("WAL frame exceeds u32".to_owned()))?;
        let end = w
            .active_offset
            .saturating_add(w.write_buf.len() as u64)
            .saturating_add(size as u64);
        if end > self.segment_size_bytes {
            self.flush_locked(w)?;
            if w.active_offset > 0 {
                self.rotate_segment_locked(w)?;
            }
        }
        let out = &mut w.write_buf;
        let offset = out.len();
        out.reserve(size);
        out.extend_from_slice(&WAL_MAGIC);
        out.extend_from_slice(&[0; 4]);
        out.push(kind);
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&payload.len().to_le_bytes()[..4]);
        out.extend_from_slice(&index_or_term.to_le_bytes());
        out.extend_from_slice(&aux.to_le_bytes()[..4]);
        debug_assert_eq!(out.len() - offset, WAL_HEADER_LEN);
        out.extend_from_slice(payload);
        let crc = crc32fast::hash(&out[offset + 8..]);
        out[offset + 4..offset + 8].copy_from_slice(&crc.to_le_bytes());
        Ok((offset as u64, total_len))
    }

    fn sync_directory(&self) -> Result<(), StorageError> {
        File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|source| StorageError::Io {
                path: self.dir.clone(),
                source,
            })
    }

    fn rotate_segment_locked(&self, w: &mut WalWriterState) -> Result<(), StorageError> {
        let next_id = w.active_segment_id.saturating_add(1).max(1);
        let path = segment_path(&self.dir, next_id);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|source| StorageError::Io {
                path: path.clone(),
                source,
            })?;
        file.set_len(self.segment_size_bytes)
            .map_err(|source| StorageError::Io {
                path: path.clone(),
                source,
            })?;
        file.sync_all().map_err(|source| StorageError::Io {
            path: path.clone(),
            source,
        })?;
        self.sync_directory()?;
        w.segments.insert(
            next_id,
            SegmentMeta {
                file: Arc::new(file),
                path,
            },
        );
        w.active_segment_id = next_id;
        w.active_offset = 0;
        Ok(())
    }

    fn flush_locked(&self, w: &mut WalWriterState) -> Result<(), StorageError> {
        if w.write_buf.is_empty() {
            return Ok(());
        }
        let buf_len = w.write_buf.len() as u64;
        let seg_id = w.active_segment_id;
        let Some(seg) = w.segments.get(&seg_id) else {
            return Err(StorageError::Integrity(
                "missing active WAL segment".to_owned(),
            ));
        };
        let file = Arc::clone(&seg.file);
        let path = seg.path.clone();
        let base_offset = w.active_offset;
        let log_end = base_offset + buf_len;
        let started = Instant::now();
        if log_end > base_offset.next_multiple_of(INITIALIZE_BYTES) {
            let extent = log_end
                .next_multiple_of(INITIALIZE_BYTES)
                .min(self.segment_size_bytes);
            let padding = usize::try_from(extent.saturating_sub(log_end)).unwrap_or(0);
            w.write_buf.resize(w.write_buf.len() + padding, 0);
        }
        let bytes_u32 = u32::try_from(w.write_buf.len()).unwrap_or(u32::MAX);
        let write = || {
            file.write_all_at(&w.write_buf, base_offset)
                .and_then(|()| file.sync_data())
        };
        #[cfg(test)]
        let fault = self.next_io.lock().take();
        #[cfg(test)]
        let io_res = match fault {
            Some(fault) => fault.write(&file, &w.write_buf, base_offset),
            None => write(),
        };
        #[cfg(not(test))]
        let io_res = write();
        let elapsed = started.elapsed();
        let _ = self
            .congestion
            .observe_io(bytes_u32, elapsed, bytes_u32, io_res.is_err());

        io_res.map_err(|source| StorageError::Io { path, source })?;

        {
            let mut idx = self.index.write();
            for staged in w.staged_entries.drain(..) {
                idx.entries.insert(
                    staged.index,
                    EntryLocation {
                        segment_id: seg_id,
                        file: Arc::clone(&file),
                        offset: base_offset + staged.rel_offset,
                        total_len: staged.total_len,
                        term: staged.term,
                    },
                );
            }
            if let Some(hs) = w.staged_hard_state.take() {
                let advanced = idx.hard_state.purged != hs.purged;
                idx.hard_state = hs;
                if advanced {
                    idx.discard_purged();
                }
            }
        }

        w.active_offset = log_end;
        w.write_buf.clear();
        Ok(())
    }
}

fn segment_path(dir: &Path, seg_id: u64) -> PathBuf {
    dir.join(format!("wal_seg_{seg_id:08}.dat"))
}

pub(crate) fn list_segment_ids(dir: &Path) -> Result<Vec<u64>, StorageError> {
    let mut ids = Vec::new();
    let rd = fs::read_dir(dir).map_err(|source| StorageError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for item in rd {
        let entry = item.map_err(|source| StorageError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if let Some(mid) = s
            .strip_prefix("wal_seg_")
            .and_then(|r| r.strip_suffix(".dat"))
            && let Ok(id) = mid.parse::<u64>()
        {
            ids.push(id);
        }
    }
    Ok(ids)
}

fn position(header: &[u8]) -> u64 {
    u64::from_le_bytes([
        header[16], header[17], header[18], header[19], header[20], header[21], header[22],
        header[23],
    ])
}

fn payload_size(header: &[u8]) -> usize {
    u32::from_le_bytes([header[12], header[13], header[14], header[15]]) as usize
}

fn checksum_matches(header: &[u8], payload: &[u8]) -> bool {
    let mut hasher = Crc32::new();
    hasher.update(&header[8..WAL_HEADER_LEN]);
    hasher.update(payload);
    hasher.finalize().to_le_bytes() == header[4..8]
}

fn read_and_verify_entry(
    loc: &EntryLocation,
    dir: &Path,
    cipher: &ValueCipher,
) -> Result<WalLogEntry, StorageError> {
    let total = loc.total_len as usize;
    if total < WAL_HEADER_LEN {
        return Err(StorageError::Integrity(
            "WAL frame shorter than 28B".to_owned(),
        ));
    }
    let mut raw = vec![0u8; total];
    loc.file
        .read_exact_at(&mut raw, loc.offset)
        .map_err(|source| StorageError::Io {
            path: segment_path(dir, loc.segment_id),
            source,
        })?;
    if raw[..4] != WAL_MAGIC {
        return Err(StorageError::Integrity(
            "WAL frame magic mismatch".to_owned(),
        ));
    }
    if !checksum_matches(&raw, &raw[WAL_HEADER_LEN..]) {
        return Err(StorageError::Integrity(format!(
            "WAL CRC32 mismatch in segment {} at offset {}",
            loc.segment_id, loc.offset
        )));
    }
    let payload_len = payload_size(&raw);
    if WAL_HEADER_LEN + payload_len != total {
        return Err(StorageError::Integrity(
            "WAL payload length mismatch".to_owned(),
        ));
    }
    let index = position(&raw);
    WalLogEntry::decode(cipher, raw[8], index, &raw[WAL_HEADER_LEN..])
}

#[derive(Clone, Copy)]
enum Recovery {
    RepairTail,
    Closed,
    #[cfg(feature = "server")]
    Verify(fn(&[u8]) -> Result<(), StorageError>),
}

#[cfg(feature = "server")]
pub(crate) fn verify_checkpoint(
    dir: &Path,
    index: u64,
    term: u64,
    cipher: &ValueCipher,
    owner: Option<VolumeId>,
    check_command: fn(&[u8]) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    let mut segments = list_segment_ids(dir)?;
    segments.sort_unstable();
    let mut wal = WalIndex {
        owner,
        ..WalIndex::default()
    };
    for id in segments {
        let path = segment_path(dir, id);
        let file = File::open(&path).map_err(|source| StorageError::Io {
            path: path.clone(),
            source,
        })?;
        recover_segment(
            id,
            &Arc::new(file),
            &path,
            &mut wal,
            Recovery::Verify(check_command),
            cipher,
        )?;
    }
    wal.recover()?;
    let state = wal.hard_state;
    if index == 0 || state.durable_position() != (index, term) || state.term() < term {
        return Err(StorageError::Integrity(format!(
            "WAL position {:?} does not match MVCC position {index} in term {term}",
            state.durable_position()
        )));
    }
    Ok(())
}

fn check_padding(file: &File, path: &Path, mut start: u64, end: u64) -> Result<(), StorageError> {
    const EMPTY: &[u8] = &[0; 64 * 1024];
    let mut block = vec![0; EMPTY.len()];
    while start < end {
        let n = usize::try_from(end - start)
            .unwrap_or(usize::MAX)
            .min(EMPTY.len());
        file.read_exact_at(&mut block[..n], start)
            .map_err(|source| StorageError::Io {
                path: path.to_owned(),
                source,
            })?;
        if block[..n] != EMPTY[..n] {
            return Err(StorageError::Integrity(format!(
                "unexpected data in WAL padding at {}:{start}",
                path.display()
            )));
        }
        start += n as u64;
    }
    Ok(())
}

fn recover_segment(
    seg_id: u64,
    file: &Arc<File>,
    path: &Path,
    wal: &mut WalIndex,
    mode: Recovery,
    cipher: &ValueCipher,
) -> Result<u64, StorageError> {
    let io_error = |source| StorageError::Io {
        path: path.to_owned(),
        source,
    };
    let file_len = file.metadata().map_err(io_error)?.len();
    let mut offset = 0u64;
    let mut hdr = [0u8; WAL_HEADER_LEN];

    while offset.saturating_add(WAL_HEADER_LEN as u64) <= file_len {
        file.read_exact_at(&mut hdr, offset).map_err(io_error)?;
        if hdr == [0; WAL_HEADER_LEN] {
            break;
        }
        let kind = hdr[8];
        let payload_len = payload_size(&hdr);
        let index_or_term = position(&hdr);
        let total_len = WAL_HEADER_LEN as u64 + payload_len as u64;
        let next = offset.saturating_add(total_len);
        if hdr[..4] != WAL_MAGIC {
            let written = hdr.iter().position(|byte| *byte == 0).unwrap_or(hdr.len());
            if written >= 4
                || hdr[..written] != WAL_MAGIC[..written]
                || hdr[written..].iter().any(|&b| b != 0)
            {
                return Err(StorageError::Integrity("unsupported WAL epoch".to_owned()));
            }
        }
        let available =
            usize::try_from(file_len - offset - WAL_HEADER_LEN as u64).unwrap_or(usize::MAX);
        let mut payload = vec![0; available.min(payload_len)];
        file.read_exact_at(&mut payload, offset + WAL_HEADER_LEN as u64)
            .map_err(io_error)?;
        if hdr[..4] != WAL_MAGIC || next > file_len || !checksum_matches(&hdr, &payload) {
            if !matches!(mode, Recovery::RepairTail)
                || payload
                    .windows(WAL_HEADER_LEN)
                    .enumerate()
                    .any(|(i, header)| {
                        header[..4] == WAL_MAGIC
                            && payload[i + WAL_HEADER_LEN..]
                                .get(..payload_size(header))
                                .is_some_and(|body| checksum_matches(header, body))
                    })
            {
                return Err(StorageError::Integrity(format!(
                    "invalid WAL frame at {}:{offset}",
                    path.display()
                )));
            }
            check_padding(file, path, next, file_len)?;
            wal.recover()?;
            file.set_len(offset)
                .and_then(|()| file.set_len(file_len))
                .and_then(|()| file.sync_data())
                .map_err(io_error)?;
            return Ok(offset);
        }

        match kind {
            RECORD_LOG_ENTRY | RECORD_SEALED_ENTRY => {
                let decoded = WalLogEntry::decode(cipher, kind, index_or_term, &payload)?;
                #[cfg(feature = "server")]
                if let Recovery::Verify(check_command) = mode {
                    check_command(&decoded.payload)?;
                }
                wal.entries.insert(
                    decoded.index,
                    EntryLocation {
                        segment_id: seg_id,
                        file: Arc::clone(file),
                        offset,
                        total_len: u32::try_from(total_len).unwrap_or(u32::MAX),
                        term: decoded.term,
                    },
                );
            }
            RECORD_HARD_STATE => {
                let ((owner, state), trailing) =
                    postcard::take_from_bytes::<(Option<VolumeId>, WalHardState)>(&payload)?;
                if owner != wal.owner || !trailing.is_empty() || state.term() != index_or_term {
                    return Err(StorageError::Integrity(
                        "WAL identity or state mismatch".to_owned(),
                    ));
                }
                wal.hard_state = state;
            }
            RECORD_TRUNCATE_FROM => {
                let _ = wal.entries.split_off(&index_or_term);
            }
            _ => {
                return Err(StorageError::Integrity(format!(
                    "unsupported WAL record kind {kind}"
                )));
            }
        }

        offset += total_len;
    }
    check_padding(file, path, offset, file_len)?;
    Ok(offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(index: u64) -> WalLogEntry {
        WalLogEntry {
            index,
            term: 3,
            payload: vec![9; 2400],
        }
    }

    fn state(commit_index: u64) -> WalHardState {
        WalHardState {
            vote: Some(openraft::Vote::new_committed(3, 7)),
            committed: commit_index
                .checked_sub(1)
                .map(|i| LogId::new_term_index(3, i)),
            purged: None,
        }
    }

    #[test]
    fn wal_initializes_bounded_extents_without_advancing_the_append_offset() {
        let dir = tempfile::tempdir().unwrap();
        let window = 1 << 20;
        let size = window + 8192;
        let open = || RegionWal::open(dir.path(), size, Arc::default()).unwrap();
        let wal = open();
        let path = segment_path(dir.path(), 1);
        let file = File::options().write(true).open(&path).unwrap();
        for end in [window, size] {
            file.write_all_at(&[1], end as u64 - 1).unwrap();
        }
        wal.append_and_sync(&[entry(1)], Some(state(1))).unwrap();
        let first = fs::read(&path).unwrap();
        assert_eq!((first[window - 1], first[size - 1]), (0, 1));
        assert!(wal.writer.lock().active_offset < 4096);
        let mut second = entry(2);
        second.payload.resize(window, 7);
        wal.append_and_sync(std::slice::from_ref(&second), Some(state(2)))
            .unwrap();
        assert_eq!(fs::read(&path).unwrap()[size - 1], 0);
        let end = wal.writer.lock().active_offset;
        drop(wal);
        let wal = open();
        assert_eq!(wal.writer.lock().active_offset, end);
        wal.append_and_sync(&[entry(3), entry(4), entry(5)], Some(state(5)))
            .unwrap();
        drop(wal);
        let wal = open();
        assert_eq!(
            wal.read_range(1, 5, size * 2).unwrap(),
            [entry(1), second, entry(3), entry(4), entry(5)]
        );
        assert_eq!(wal.hard_state(), state(5));
    }

    #[test]
    fn wal_recovery_and_replication_open_only_local_envelopes() {
        let dir = tempfile::tempdir().unwrap();
        let open = |key| {
            let cipher = ValueCipher::new(EncryptMode::SecretsOnly, Some(&[key; 32])).unwrap();
            RegionWal::open_with_cipher(dir.path(), 4096, Arc::default(), Arc::new(cipher))
        };
        let wal = open(8).unwrap();
        wal.append_and_sync(&[entry(1), entry(2)], Some(state(2)))
            .unwrap();
        assert_eq!(
            wal.read_range(1, 2, 8192).unwrap(),
            vec![entry(1), entry(2)]
        );
        drop(wal);
        assert!(open(9).is_err());
        assert!(RegionWal::open(dir.path(), 4096, Arc::default()).is_err());
        let recovered = open(8).unwrap();
        assert_eq!(recovered.read_entry(1).unwrap(), Some(entry(1)));
        assert_eq!(recovered.hard_state(), state(2));
    }

    #[test]
    fn wal_epoch_mismatch_on_last_segment_keeps_its_bytes_intact() {
        for magic in [b"CHOW", b"CHO2", b"CHO3", b"CHO9"] {
            let dir = tempfile::tempdir().unwrap();
            let open = || RegionWal::open(dir.path(), 4096, Arc::default());
            let wal = open().unwrap();
            wal.append_and_sync(&[entry(1)], None).unwrap();
            drop(wal);
            let path = segment_path(dir.path(), list_segment_ids(dir.path()).unwrap()[0]);
            let mut bytes = fs::read(&path).unwrap();
            bytes[..4].copy_from_slice(magic);
            fs::write(&path, &bytes).unwrap();
            assert!(open().is_err());
            assert_eq!(fs::read(path).unwrap(), bytes);
        }
    }

    #[test]
    fn recovery_requires_a_contiguous_log_and_the_committed_term() {
        for entries in [vec![entry(1), entry(3)], vec![entry(1), entry(2), entry(3)]] {
            let dir = tempfile::tempdir().unwrap();
            let open = || RegionWal::open(dir.path(), 4096, Arc::default());
            let wal = open().unwrap();
            let mut progress = state(3);
            if entries.len() == 3 {
                progress.committed = Some(LogId::new_term_index(2, 2));
            }
            wal.append_and_sync(&entries, Some(progress)).unwrap();
            drop(wal);
            assert!(matches!(open(), Err(StorageError::Integrity(_))));
        }
    }

    #[cfg(feature = "server")]
    #[test]
    fn checkpoint_accepts_a_committed_snapshot_ahead_of_local_logs() {
        let dir = tempfile::tempdir().unwrap();
        let wal = RegionWal::open(dir.path(), 4096, Arc::default()).unwrap();
        let progress = WalHardState {
            purged: Some(LogId::new_term_index(3, 8)),
            ..state(1)
        };
        wal.append_and_sync(&[entry(1)], Some(progress)).unwrap();
        drop(wal);
        verify_checkpoint(dir.path(), 9, 3, &ValueCipher::default(), None, |_| Ok(())).unwrap();
        assert!(
            verify_checkpoint(dir.path(), 9, 2, &ValueCipher::default(), None, |_| Ok(())).is_err()
        );
        assert!(
            verify_checkpoint(dir.path(), 1, 3, &ValueCipher::default(), None, |_| Ok(())).is_err()
        );
    }

    #[test]
    fn wal_fault_does_not_publish_or_retry_an_uncertain_tail() {
        for fault in [IoFault::Write, IoFault::Short(19), IoFault::Sync] {
            let dir = tempfile::tempdir().unwrap();
            let open = || RegionWal::open(dir.path(), 4096, Arc::default()).unwrap();
            let wal = open();
            wal.append_and_sync(&[entry(1)], Some(state(1))).unwrap();
            let uncertain = matches!(fault, IoFault::Sync);
            *wal.next_io.lock() = Some(fault);
            assert!(wal.append_and_sync(&[entry(2)], Some(state(2))).is_err());
            assert_eq!(wal.last_index_and_term(), (1, 3));
            assert_eq!(wal.hard_state(), state(1));
            assert!(wal.flush_and_sync().is_err());
            assert!(wal.append_and_sync(&[entry(3)], None).is_err());
            assert_eq!(wal.hard_state(), state(1));
            drop(wal);
            let recovered = open();
            assert_eq!(recovered.read_entry(1).unwrap(), Some(entry(1)));
            if uncertain {
                assert!(matches!(recovered.hard_state().commit_index(), 1 | 2));
            } else {
                assert_eq!(recovered.hard_state(), state(1));
            }
            assert!(recovered.read_entry(3).unwrap().is_none());
        }
    }

    #[test]
    fn wal_fault_delayed_sync_never_exposes_unflushed_progress() {
        let dir = tempfile::tempdir().unwrap();
        let wal = RegionWal::open(dir.path(), 4096, Arc::default()).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        *wal.next_io.lock() = Some(IoFault::Pause(barrier.clone()));
        let (tip, progress) = std::thread::scope(|scope| {
            scope.spawn(|| wal.append_and_sync(&[entry(1)], Some(state(1))).unwrap());
            barrier.wait();
            let tip = wal.last_index_and_term();
            let progress = wal.hard_state();
            barrier.wait();
            (tip, progress)
        });
        assert_eq!(tip, (0, 0));
        assert_eq!(progress, WalHardState::default());
        assert_eq!(wal.hard_state(), state(1));
    }

    #[test]
    fn missing_or_misframed_records_cannot_hide_a_durable_suffix() {
        for damage in [None, Some(8_u32), Some(6_000), Some(u32::MAX)] {
            let dir = tempfile::tempdir().unwrap();
            let open = || RegionWal::open(dir.path(), 8192, Arc::default());
            let wal = open().unwrap();
            wal.append_and_sync(&[entry(1), entry(2)], Some(state(2)))
                .unwrap();
            drop(wal);
            let path = segment_path(dir.path(), 1);
            let mut bytes = fs::read(&path).unwrap();
            if let Some(len) = damage {
                bytes[12..16].copy_from_slice(&len.to_le_bytes());
            } else {
                bytes[..WAL_HEADER_LEN].fill(0);
            }
            fs::write(&path, &bytes).unwrap();
            assert!(
                matches!(open(), Err(StorageError::Integrity(_))),
                "{damage:?}"
            );
            assert_eq!(fs::read(path).unwrap(), bytes);
        }
    }

    #[test]
    fn incomplete_oversized_tail_with_embedded_magic_is_recoverable() {
        let dir = tempfile::tempdir().unwrap();
        let open = || RegionWal::open(dir.path(), 4096, Arc::default()).unwrap();
        let wal = open();
        wal.append_and_sync(&[entry(1)], Some(state(1))).unwrap();
        let mut large = entry(2);
        large.payload = WAL_MAGIC.repeat(3000);
        *wal.next_io.lock() = Some(IoFault::Short(2048));
        assert!(wal.append_and_sync(&[large], None).is_err());
        drop(wal);
        let wal = open();
        assert_eq!(wal.last_index_and_term(), (1, 3));
        wal.append_and_sync(&[entry(2)], Some(state(2))).unwrap();
        drop(wal);
        assert_eq!(open().hard_state(), state(2));
    }

    #[test]
    fn wal_fault_rejects_corruption_before_a_complete_frame() {
        let dir = tempfile::tempdir().unwrap();
        let open = || RegionWal::open(dir.path(), 4096, Arc::default());
        let wal = open().unwrap();
        wal.append_and_sync(&[entry(1)], Some(state(1))).unwrap();
        drop(wal);
        let file = OpenOptions::new()
            .write(true)
            .open(segment_path(dir.path(), 1))
            .unwrap();
        file.write_all_at(&[0xAA; 4], 4).unwrap();
        assert!(matches!(open(), Err(StorageError::Integrity(_))));
    }

    #[test]
    fn wal_fault_rejects_damaged_closed_segment() {
        let dir = tempfile::tempdir().unwrap();
        let open = || RegionWal::open(dir.path(), 4096, Arc::default());
        let wal = open().unwrap();
        wal.append_and_sync(&[entry(1), entry(2)], Some(state(2)))
            .unwrap();
        drop(wal);
        let file = OpenOptions::new()
            .write(true)
            .open(segment_path(dir.path(), 1))
            .unwrap();
        file.write_all_at(&[0xAA; 4], 4).unwrap();
        assert!(matches!(open(), Err(StorageError::Integrity(_))));
    }

    #[test]
    fn wal_fault_rotation_retains_vote_across_purge_and_protects_committed_entries() {
        let dir = tempfile::tempdir().unwrap();
        let open = || RegionWal::open(dir.path(), 4096, Arc::default()).unwrap();
        let wal = open();
        wal.append_and_sync(&[entry(1)], Some(state(1))).unwrap();
        wal.append_and_sync(&[entry(2)], None).unwrap();
        let first = LogId::new_term_index(3, 0);
        wal.purge_through(first).unwrap();
        let durable = WalHardState {
            purged: Some(first),
            ..state(1)
        };
        drop(wal);
        let wal = open();
        assert_eq!(wal.hard_state(), durable);
        assert!(wal.truncate_from(1).is_err());
        assert!(
            wal.append_and_sync(
                &[],
                Some(WalHardState {
                    vote: Some(openraft::Vote::new(3, 9)),
                    ..durable
                })
            )
            .is_err()
        );
        assert!(wal.append_and_sync(&[], Some(state(0))).is_err());
        assert_eq!(wal.hard_state(), durable);
    }
}
