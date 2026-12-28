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
use crate::storage::error::StorageError;

/// 4-byte magic prefix on every 28-byte WAL frame header.
pub const WAL_MAGIC: [u8; 4] = *b"CHOW";

/// Exact byte size of every WAL record header (`28 B`).
pub const WAL_HEADER_LEN: usize = 28;

/// Default WAL pre-allocated segment size (`32 MiB`).
pub const DEFAULT_WAL_SEGMENT_BYTES: usize = 32 * 1024 * 1024;

const RECORD_LOG_ENTRY: u8 = 1;
const RECORD_HARD_STATE: u8 = 2;
const RECORD_TRUNCATE_FROM: u8 = 3;

/// Persistent Raft hard state stored inside [`RegionWal`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalHardState {
    /// Current Raft election term.
    pub term: u64,
    /// Candidate voted for in `term`, if any.
    pub voted_for: Option<u64>,
    /// Highest known committed log index.
    pub commit_index: u64,
}

/// Persistent Raft log entry stored inside [`RegionWal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalLogEntry {
    /// 1-based Raft log index.
    pub index: u64,
    /// Raft term when the entry was proposed.
    pub term: u64,
    /// Serialized `RaftCommand` payload bytes.
    pub payload: Vec<u8>,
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
    min_index: u64,
    max_index: u64,
}

#[derive(Debug)]
struct WalIndex {
    entries: BTreeMap<u64, EntryLocation>,
    hard_state: WalHardState,
    compacted_index: u64,
    compacted_term: u64,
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
    index: RwLock<WalIndex>,
    writer: Mutex<WalWriterState>,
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
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|source| StorageError::Io {
            path: dir.clone(),
            source,
        })?;
        let seg_size = u64::try_from(segment_size_bytes.max(4096)).unwrap_or(32 * 1024 * 1024);

        let mut seg_ids = list_segment_ids(&dir)?;
        seg_ids.sort_unstable();

        let mut entries = BTreeMap::new();
        let mut hard_state = WalHardState::default();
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
            let (valid_end, min_idx, max_idx) = recover_segment(
                seg_id,
                &file_arc,
                &path,
                &mut entries,
                &mut hard_state,
                Recovery::RepairTail,
            )?;
            segments.insert(
                seg_id,
                SegmentMeta {
                    file: file_arc,
                    path,
                    min_index: min_idx,
                    max_index: max_idx,
                },
            );
            active_segment_id = seg_id;
            active_offset = valid_end;
        }

        let wal = Self {
            dir,
            segment_size_bytes: seg_size,
            congestion,
            index: RwLock::new(WalIndex {
                entries,
                hard_state,
                compacted_index: 0,
                compacted_term: 0,
            }),
            writer: Mutex::new(WalWriterState {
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

    /// Sets the compacted snapshot floor `(index, term)` for log queries after snapshot install.
    pub fn set_compacted_floor(&self, compacted_index: u64, compacted_term: u64) {
        let mut idx = self.index.write();
        if compacted_index >= idx.compacted_index {
            idx.compacted_index = compacted_index;
            idx.compacted_term = compacted_term;
            let split_key = compacted_index.saturating_add(1);
            let kept = idx.entries.split_off(&split_key);
            idx.entries = kept;
        }
    }

    /// Returns `(compacted_index, compacted_term)`.
    #[must_use]
    pub fn compacted_floor(&self) -> (u64, u64) {
        let idx = self.index.read();
        (idx.compacted_index, idx.compacted_term)
    }

    /// Returns `(last_log_index, last_log_term)` across WAL entries and the compacted floor.
    #[must_use]
    pub fn last_index_and_term(&self) -> (u64, u64) {
        let idx = self.index.read();
        if let Some((&last_i, loc)) = idx.entries.iter().next_back() {
            (last_i, loc.term)
        } else {
            (idx.compacted_index, idx.compacted_term)
        }
    }

    /// Looks up the Raft term of `log_index` in O(log N) without disk I/O.
    #[must_use]
    pub fn term_of(&self, log_index: u64) -> Option<u64> {
        if log_index == 0 {
            return Some(0);
        }
        let idx = self.index.read();
        if log_index == idx.compacted_index {
            return Some(idx.compacted_term);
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
        let mut w = self.writer.lock();
        for entry in entries {
            let encoded_payload = postcard::to_stdvec(entry)?;
            let frame = encode_frame(
                RECORD_LOG_ENTRY,
                entry.index,
                u32::try_from(entry.term & 0xFFFF_FFFF).unwrap_or(0),
                &encoded_payload,
            )?;
            let frame_len = u64::try_from(frame.len()).unwrap_or(u64::MAX);
            if !w.write_buf.is_empty()
                && w.active_offset
                    .saturating_add(u64::try_from(w.write_buf.len()).unwrap_or(0))
                    .saturating_add(frame_len)
                    > self.segment_size_bytes
            {
                self.flush_locked(&mut w, true)?;
            }
            if w.active_offset.saturating_add(frame_len) > self.segment_size_bytes
                && w.active_offset > 0
            {
                self.rotate_segment_locked(&mut w)?;
            }
            let rel_offset = u64::try_from(w.write_buf.len()).unwrap_or(0);
            let total_len = u32::try_from(frame.len())
                .map_err(|_| StorageError::InvalidArgument("WAL entry exceeds u32".to_owned()))?;
            w.write_buf.extend_from_slice(&frame);
            w.staged_entries.push(StagedEntryMeta {
                index: entry.index,
                term: entry.term,
                rel_offset,
                total_len,
            });
        }

        if let Some(hs) = hard_state {
            let encoded_hs = postcard::to_stdvec(&hs)?;
            let frame = encode_frame(
                RECORD_HARD_STATE,
                hs.term,
                u32::try_from(hs.commit_index & 0xFFFF_FFFF).unwrap_or(0),
                &encoded_hs,
            )?;
            let frame_len = u64::try_from(frame.len()).unwrap_or(u64::MAX);
            if !w.write_buf.is_empty()
                && w.active_offset
                    .saturating_add(u64::try_from(w.write_buf.len()).unwrap_or(0))
                    .saturating_add(frame_len)
                    > self.segment_size_bytes
            {
                self.flush_locked(&mut w, true)?;
            }
            if w.active_offset.saturating_add(frame_len) > self.segment_size_bytes
                && w.active_offset > 0
            {
                self.rotate_segment_locked(&mut w)?;
            }
            w.write_buf.extend_from_slice(&frame);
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
        let mut w = self.writer.lock();
        self.flush_locked(&mut w, true)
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
        self.stage(entries, hard_state)?;
        self.flush_and_sync()
    }

    /// Persists a suffix truncation removing all uncommitted log entries at `>= from_index`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on disk write or `fdatasync` failure.
    pub fn truncate_from(&self, from_index: u64) -> Result<(), StorageError> {
        let mut w = self.writer.lock();
        self.flush_locked(&mut w, false)?;
        let frame = encode_frame(RECORD_TRUNCATE_FROM, from_index, 0, &[])?;
        let frame_len = u64::try_from(frame.len()).unwrap_or(u64::MAX);
        if w.active_offset.saturating_add(frame_len) > self.segment_size_bytes
            && w.active_offset > 0
        {
            self.rotate_segment_locked(&mut w)?;
        }
        w.write_buf.extend_from_slice(&frame);
        self.flush_locked(&mut w, true)?;
        let mut idx = self.index.write();
        let _ = idx.entries.split_off(&from_index);
        Ok(())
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
        let entry = read_and_verify_entry(&loc, &self.dir)?;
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
            let entry = read_and_verify_entry(&loc, &self.dir)?;
            if entry.index != expected_idx {
                break;
            }
            bytes_acc = bytes_acc.saturating_add(entry.payload.len());
            out.push(entry);
            if bytes_acc >= max_bytes && !out.is_empty() {
                break;
            }
        }
        Ok(out)
    }

    /// Unlinks whole closed segment files whose `max_index <= compacted_log_index` after a Raft
    /// snapshot, avoiding B-Tree page fragmentation.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if unlinking an obsolete segment file fails.
    pub fn purge_segments_up_to(&self, compacted_log_index: u64) -> Result<usize, StorageError> {
        self.set_compacted_floor_keep_term(compacted_log_index);
        let mut w = self.writer.lock();
        let active_id = w.active_segment_id;
        let purge_ids: Vec<u64> = w
            .segments
            .iter()
            .filter(|(seg_id, meta)| {
                **seg_id != active_id && meta.max_index > 0 && meta.max_index <= compacted_log_index
            })
            .map(|(seg_id, _)| *seg_id)
            .collect();

        let mut unlinked = 0usize;
        for seg_id in purge_ids {
            if let Some(meta) = w.segments.remove(&seg_id) {
                drop(meta.file);
                if meta.path.exists() {
                    fs::remove_file(&meta.path).map_err(|source| StorageError::Io {
                        path: meta.path,
                        source,
                    })?;
                }
                unlinked += 1;
            }
        }
        Ok(unlinked)
    }

    fn set_compacted_floor_keep_term(&self, compacted_log_index: u64) {
        let mut idx = self.index.write();
        if compacted_log_index > idx.compacted_index {
            if let Some(loc) = idx.entries.get(&compacted_log_index) {
                idx.compacted_term = loc.term;
            }
            idx.compacted_index = compacted_log_index;
            let split_key = compacted_log_index.saturating_add(1);
            let kept = idx.entries.split_off(&split_key);
            idx.entries = kept;
        }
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

    fn rotate_segment_locked(&self, w: &mut WalWriterState) -> Result<(), StorageError> {
        let next_id = w.active_segment_id.saturating_add(1).max(1);
        let path = segment_path(&self.dir, next_id);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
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
        File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|source| StorageError::Io {
                path: self.dir.clone(),
                source,
            })?;
        w.segments.insert(
            next_id,
            SegmentMeta {
                file: Arc::new(file),
                path,
                min_index: 0,
                max_index: 0,
            },
        );
        w.active_segment_id = next_id;
        w.active_offset = 0;
        Ok(())
    }

    fn flush_locked(&self, w: &mut WalWriterState, sync_data: bool) -> Result<(), StorageError> {
        if w.write_buf.is_empty() {
            return Ok(());
        }
        if w.active_segment_id == 0 {
            self.rotate_segment_locked(w)?;
        }
        let buf_len = u64::try_from(w.write_buf.len()).unwrap_or(u64::MAX);
        if w.active_offset > 0 && w.active_offset.saturating_add(buf_len) > self.segment_size_bytes
        {
            self.rotate_segment_locked(w)?;
        }

        let seg_id = w.active_segment_id;
        let Some(seg) = w.segments.get(&seg_id) else {
            return Err(StorageError::Integrity(
                "missing active WAL segment".to_owned(),
            ));
        };
        let file = Arc::clone(&seg.file);
        let path = seg.path.clone();
        let base_offset = w.active_offset;
        let bytes_u32 = u32::try_from(buf_len).unwrap_or(u32::MAX);

        let started = Instant::now();
        let io_res = write_all_at(&file, &w.write_buf, base_offset)
            .and_then(|()| if sync_data { file.sync_data() } else { Ok(()) });
        let elapsed = started.elapsed();
        let _ = self
            .congestion
            .observe_io(bytes_u32, elapsed, bytes_u32, io_res.is_err());

        io_res.map_err(|source| StorageError::Io { path, source })?;

        {
            let mut idx = self.index.write();
            for staged in w.staged_entries.drain(..) {
                if let Some(seg_mut) = w.segments.get_mut(&seg_id) {
                    if seg_mut.min_index == 0 || staged.index < seg_mut.min_index {
                        seg_mut.min_index = staged.index;
                    }
                    if staged.index > seg_mut.max_index {
                        seg_mut.max_index = staged.index;
                    }
                }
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
                idx.hard_state = hs;
            }
        }

        w.active_offset = base_offset + buf_len;
        w.write_buf.clear();
        Ok(())
    }
}

fn segment_path(dir: &Path, seg_id: u64) -> PathBuf {
    dir.join(format!("wal_seg_{seg_id:08}.dat"))
}

fn list_segment_ids(dir: &Path) -> Result<Vec<u64>, StorageError> {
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

fn encode_frame(
    kind: u8,
    index_or_term: u64,
    aux_u32: u32,
    payload: &[u8],
) -> Result<Vec<u8>, StorageError> {
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| StorageError::InvalidArgument("WAL payload exceeds u32".to_owned()))?;
    let mut out = Vec::with_capacity(WAL_HEADER_LEN + payload.len());
    out.extend_from_slice(&WAL_MAGIC);
    out.extend_from_slice(&[0u8; 4]); // CRC32 placeholder
    out.push(kind);
    out.extend_from_slice(&[0u8; 3]); // reserved
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&index_or_term.to_le_bytes());
    out.extend_from_slice(&aux_u32.to_le_bytes());
    debug_assert_eq!(out.len(), WAL_HEADER_LEN);
    out.extend_from_slice(payload);

    let mut hasher = Crc32::new();
    hasher.update(&out[8..]);
    let crc = hasher.finalize();
    out[4..8].copy_from_slice(&crc.to_le_bytes());
    Ok(out)
}

fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    while !buf.is_empty() {
        let written = file.write_at(buf, offset)?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "FileExt::write_at wrote 0 bytes",
            ));
        }
        buf = &buf[written..];
        offset += u64::try_from(written).unwrap_or(0);
    }
    Ok(())
}

fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    while !buf.is_empty() {
        let n = file.read_at(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "FileExt::read_at hit unexpected EOF",
            ));
        }
        buf = &mut buf[n..];
        offset += u64::try_from(n).unwrap_or(0);
    }
    Ok(())
}

fn read_and_verify_entry(loc: &EntryLocation, dir: &Path) -> Result<WalLogEntry, StorageError> {
    let total = loc.total_len as usize;
    if total < WAL_HEADER_LEN {
        return Err(StorageError::Integrity(
            "WAL frame shorter than 28B".to_owned(),
        ));
    }
    let mut raw = vec![0u8; total];
    read_exact_at(&loc.file, &mut raw, loc.offset).map_err(|source| StorageError::Io {
        path: segment_path(dir, loc.segment_id),
        source,
    })?;
    if raw[..4] != WAL_MAGIC {
        return Err(StorageError::Integrity(
            "WAL frame magic mismatch".to_owned(),
        ));
    }
    let expected_crc = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let mut hasher = Crc32::new();
    hasher.update(&raw[8..]);
    if hasher.finalize() != expected_crc {
        return Err(StorageError::Integrity(format!(
            "WAL CRC32 mismatch in segment {} at offset {}",
            loc.segment_id, loc.offset
        )));
    }
    let payload_len = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
    if WAL_HEADER_LEN + payload_len != total {
        return Err(StorageError::Integrity(
            "WAL payload length mismatch".to_owned(),
        ));
    }
    Ok(postcard::from_bytes(&raw[WAL_HEADER_LEN..])?)
}

#[derive(Clone, Copy)]
enum Recovery {
    RepairTail,
    #[cfg(feature = "server")]
    Verify {
        index: u64,
        check_command: fn(&[u8]) -> Result<(), StorageError>,
    },
}

#[cfg(feature = "server")]
pub(crate) fn verify_checkpoint(
    dir: &Path,
    index: u64,
    term: u64,
    check_command: fn(&[u8]) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    let mut segments = list_segment_ids(dir)?;
    segments.sort_unstable();
    let mut entries = BTreeMap::new();
    let mut state = WalHardState::default();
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
            &mut entries,
            &mut state,
            Recovery::Verify {
                index,
                check_command,
            },
        )?;
    }
    if index == 0
        || state.commit_index != index
        || state.term < term
        || entries.get(&index).is_some_and(|entry| entry.term != term)
    {
        return Err(StorageError::Integrity(format!(
            "WAL commit {} does not match MVCC position {index} in term {term}",
            state.commit_index
        )));
    }
    Ok(())
}

fn recover_segment(
    seg_id: u64,
    file: &Arc<File>,
    path: &Path,
    entries: &mut BTreeMap<u64, EntryLocation>,
    hard_state: &mut WalHardState,
    mode: Recovery,
) -> Result<(u64, u64, u64), StorageError> {
    let io_error = |source| StorageError::Io {
        path: path.to_owned(),
        source,
    };
    let torn_tail = |offset| match mode {
        Recovery::RepairTail => write_all_at(file, &[0u8; WAL_HEADER_LEN], offset)
            .and_then(|()| file.sync_data())
            .map_err(io_error),
        #[cfg(feature = "server")]
        Recovery::Verify { .. } => Err(StorageError::Integrity(format!(
            "invalid WAL frame at {}:{offset}",
            path.display()
        ))),
    };
    let file_len = file.metadata().map_err(io_error)?.len();

    let mut offset = 0u64;
    let mut min_idx = 0u64;
    let mut max_idx = 0u64;
    let mut hdr = [0u8; WAL_HEADER_LEN];

    while offset.saturating_add(WAL_HEADER_LEN as u64) <= file_len {
        read_exact_at(file, &mut hdr, offset).map_err(io_error)?;
        // Pre-allocated unused tail begins with four zero bytes.
        if hdr[..4] == [0, 0, 0, 0] {
            break;
        }
        if hdr[..4] != WAL_MAGIC {
            // Torn crash-tail header: stop at last clean frame boundary and zero out torn header.
            torn_tail(offset)?;
            break;
        }
        let expected_crc = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let kind = hdr[8];
        let payload_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
        let index_or_term = u64::from_le_bytes([
            hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
        ]);
        let total_len = (WAL_HEADER_LEN as u64).saturating_add(u64::from(payload_len));
        if offset.saturating_add(total_len) > file_len {
            torn_tail(offset)?;
            break;
        }
        let mut payload = vec![0u8; payload_len as usize];
        read_exact_at(file, &mut payload, offset + WAL_HEADER_LEN as u64).map_err(io_error)?;
        let mut hasher = Crc32::new();
        hasher.update(&hdr[8..]);
        hasher.update(&payload);
        if hasher.finalize() != expected_crc {
            // Torn/partial crash-tail write: rewind to `offset` and zero the corrupt magic so
            // subsequent writes append cleanly from `offset`.
            torn_tail(offset)?;
            break;
        }

        match kind {
            RECORD_LOG_ENTRY => {
                let decoded = postcard::from_bytes::<WalLogEntry>(&payload)?;
                #[cfg(feature = "server")]
                if let Recovery::Verify {
                    index,
                    check_command,
                } = mode
                {
                    check_command(&decoded.payload)?;
                    if decoded.index != index {
                        offset += total_len;
                        continue;
                    }
                }
                if min_idx == 0 || decoded.index < min_idx {
                    min_idx = decoded.index;
                }
                if decoded.index > max_idx {
                    max_idx = decoded.index;
                }
                entries.insert(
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
                *hard_state = postcard::from_bytes(&payload)?;
            }
            RECORD_TRUNCATE_FROM => {
                let _ = entries.split_off(&index_or_term);
            }
            _ => {
                return Err(StorageError::Integrity(format!(
                    "unsupported WAL record kind {kind}"
                )));
            }
        }

        offset += total_len;
    }

    Ok((offset, min_idx, max_idx))
}
