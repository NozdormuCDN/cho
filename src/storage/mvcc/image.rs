use super::index::Identity;
use super::snapshot::Restore;
use super::{
    ChoCongestionController, Membership, MvccConfig, PersistedMeta, READABLE_FORMATS, Root,
    STORAGE_FORMAT, StorageError, StoredLease, ValueCipher, Version,
};
use crate::proto::fast_rpc::DEFAULT_MAX_FAST_FRAME_BYTES;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use zeroize::Zeroizing;

fn io_error(path: &Path) -> impl Fn(io::Error) -> StorageError + '_ {
    |source| StorageError::Io {
        path: path.to_owned(),
        source,
    }
}

#[derive(Debug)]
struct Slice {
    file: Arc<File>,
    offset: u64,
    len: usize,
    checksum: u32,
}

#[derive(Debug)]
enum Body {
    Memory {
        bytes: Zeroizing<Vec<u8>>,
        historical: bool,
    },
    Segment(Slice, Option<Zeroizing<Vec<u8>>>),
}

#[derive(Debug)]
pub(super) struct Envelope(RwLock<Body>);

impl Envelope {
    pub(super) fn new(bytes: Vec<u8>) -> Self {
        Self(RwLock::new(Body::Memory {
            bytes: Zeroizing::new(bytes),
            historical: false,
        }))
    }

    pub(super) fn read<T>(
        &self,
        project: impl FnOnce(&[u8]) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        let body = self.0.read();
        match &*body {
            Body::Memory { bytes, .. } | Body::Segment(_, Some(bytes)) => project(bytes),
            Body::Segment(slot, None) => {
                let mut bytes = Zeroizing::new(vec![0; slot.len]);
                slot.file
                    .read_exact_at(&mut bytes, slot.offset)
                    .map_err(|e| {
                        StorageError::Integrity(format!("cold segment read failed: {e}"))
                    })?;
                if crc32fast::hash(&bytes) != slot.checksum {
                    return Err(StorageError::Integrity("corrupt cold value".to_owned()));
                }
                project(&bytes)
            }
        }
    }

    fn locate(&self, slot: Slice) {
        let mut body = self.0.write();
        let old = std::mem::replace(&mut *body, Body::Segment(slot, None));
        let memory = match old {
            Body::Memory { bytes, historical } => (!historical).then_some(bytes),
            Body::Segment(_, cached) => cached,
        };
        if let Body::Segment(_, cached) = &mut *body {
            *cached = memory;
        }
    }

    pub(super) fn cool(&self) {
        match &mut *self.0.write() {
            Body::Segment(_, cached) => *cached = None,
            Body::Memory { historical, .. } => *historical = true,
        }
    }

    #[cfg(test)]
    pub(super) fn resident(&self) -> bool {
        !matches!(*self.0.read(), Body::Segment(_, None))
    }

    #[cfg(test)]
    pub(super) fn replace(&self, bytes: Vec<u8>) {
        *self.0.write() = Body::Memory {
            bytes: Zeroizing::new(bytes),
            historical: false,
        };
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Segment {
    generation: u64,
    first: u64,
    last: u64,
    bytes: u64,
    checksum: u32,
}

impl Segment {
    fn path(&self, path: &Path) -> PathBuf {
        path.with_added_extension(format!("{}-{}.segment", self.generation, self.first))
    }

    fn restore(
        &self,
        path: &Path,
        cipher: &ValueCipher,
        spill: bool,
        builder: &mut Restore,
    ) -> Result<(), StorageError> {
        let file_path = self.path(path);
        let error = io_error(&file_path);
        let file = Arc::new(File::open(&file_path).map_err(&error)?);
        if file.metadata().map_err(&error)?.len() != self.bytes {
            return Err(StorageError::Integrity("invalid segment size".to_owned()));
        }
        let mut input = BufReader::with_capacity(128 * 1024, &*file);
        let mut hash = crc32fast::Hasher::new();
        let mut position = 0;
        while position < self.bytes {
            let mut key_bytes = [0; 4];
            let mut value_bytes = [0; 4];
            input.read_exact(&mut key_bytes).map_err(&error)?;
            input.read_exact(&mut value_bytes).map_err(&error)?;
            let key_len = u32::from_le_bytes(key_bytes);
            let value_len = u32::from_le_bytes(value_bytes);
            let end = position + 8 + u64::from(key_len) + u64::from(value_len);
            if end > self.bytes
                || (key_len as usize).saturating_add(value_len as usize)
                    > DEFAULT_MAX_FAST_FRAME_BYTES + 1024
            {
                return Err(StorageError::Integrity(
                    "invalid segment record length".to_owned(),
                ));
            }
            let mut key = vec![0; key_len as usize];
            let mut bytes = vec![0; value_len as usize];
            input.read_exact(&mut key).map_err(&error)?;
            input.read_exact(&mut bytes).map_err(&error)?;
            hash.update(&key_bytes);
            hash.update(&value_bytes);
            hash.update(&key);
            hash.update(&bytes);
            let meta: Identity = postcard::from_bytes(&key)?;
            if meta.mod_revision > self.last || (meta.version == 0 && !bytes.is_empty()) {
                return Err(StorageError::Integrity("invalid segment record".to_owned()));
            }
            if meta.version != 0 {
                cipher.open(&meta.key, meta.mod_revision, &bytes)?;
            }
            let envelope = if spill && !bytes.is_empty() {
                let slot = Slice {
                    file: file.clone(),
                    offset: end - u64::from(value_len),
                    len: bytes.len(),
                    checksum: crc32fast::hash(&bytes),
                };
                Envelope(RwLock::new(Body::Segment(
                    slot,
                    Some(Zeroizing::new(bytes)),
                )))
            } else {
                Envelope::new(bytes)
            };
            builder.push(Arc::new(Version { meta, envelope }))?;
            position = end;
        }
        if hash.finalize() != self.checksum {
            return Err(StorageError::Integrity(
                "corrupt segment checksum".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    format: u8,
    member_id: Option<u64>,
    generation: u64,
    meta: PersistedMeta,
    members: Membership,
    leases: Vec<StoredLease>,
    segments: Vec<Segment>,
}

impl Manifest {
    fn load(path: &Path, cipher: &ValueCipher, spill: bool) -> Result<(Self, Root), StorageError> {
        let data = fs::read(path).map_err(io_error(path))?;
        let (checksum, body) = data
            .split_first_chunk::<4>()
            .ok_or_else(|| StorageError::Integrity("missing manifest header".to_owned()))?;
        if crc32fast::hash(body).to_le_bytes() != *checksum {
            return Err(StorageError::Integrity("corrupt manifest".to_owned()));
        }
        if body
            .first()
            .is_none_or(|format| !READABLE_FORMATS.contains(format))
        {
            return Err(StorageError::Integrity(
                "unsupported manifest format".to_owned(),
            ));
        }
        let (manifest, remaining) = postcard::take_from_bytes::<Self>(body)?;
        if !remaining.is_empty() {
            return Err(StorageError::Integrity(
                "unsupported manifest format".to_owned(),
            ));
        }
        let mut builder = Restore::new(
            manifest.meta,
            manifest.members.clone(),
            manifest.leases.clone(),
            manifest.member_id.is_some(),
        )?;
        let mut next = manifest.meta.compacted_revision.max(2);
        for segment in &manifest.segments {
            if segment.generation > manifest.generation
                || segment.first != next
                || segment.last < next
                || segment.last > manifest.meta.current_revision
            {
                return Err(StorageError::Integrity(
                    "invalid segment sequence".to_owned(),
                ));
            }
            segment.restore(path, cipher, spill, &mut builder)?;
            next = segment.last + 1;
        }
        if next != manifest.meta.current_revision + 1 {
            return Err(StorageError::Integrity("missing manifest tail".to_owned()));
        }
        Ok((manifest, builder.finish()?))
    }
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Cut {
    SegmentWrite,
    SegmentSync,
    SegmentPublish,
    ManifestWrite,
    ManifestSync,
    Rename,
    DirectorySync,
}

pub(super) struct Images {
    pub(super) member_id: Option<u64>,
    path: PathBuf,
    _lock: File,
    directory: File,
    active: Option<Manifest>,
    spill: bool,
    congestion: Arc<ChoCongestionController>,
    failed: bool,
    #[cfg(test)]
    pub(super) cut: Option<Cut>,
}

impl Images {
    pub(super) fn open(
        cfg: &MvccConfig,
        cipher: &ValueCipher,
        congestion: Arc<ChoCongestionController>,
        member_id: Option<u64>,
    ) -> Result<(Self, Root), StorageError> {
        let path = &cfg.db_path;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let error = io_error(path);
        fs::create_dir_all(parent).map_err(&error)?;
        let existing = path.try_exists().map_err(&error)?;
        let lock = File::options()
            .create(!existing)
            .truncate(false)
            .write(true)
            .open(path.with_added_extension("lock"))
            .map_err(&error)?;
        lock.try_lock()
            .map_err(|e| StorageError::Integrity(format!("MVCC writer unavailable: {e}")))?;
        let mut store = Self {
            member_id,
            path: path.clone(),
            _lock: lock,
            directory: File::open(parent).map_err(&error)?,
            active: None,
            spill: cfg.spill_history,
            congestion,
            failed: false,
            #[cfg(test)]
            cut: None,
        };
        if path.try_exists().map_err(&error)? {
            let (manifest, root) = Manifest::load(path, cipher, cfg.spill_history)?;
            if root.meta.cluster_id != cfg.cluster_id || manifest.member_id != member_id {
                return Err(StorageError::Integrity(
                    "manifest belongs to another cluster or member".to_owned(),
                ));
            }
            store.active = Some(manifest);
            Ok((store, root))
        } else {
            let root = Root {
                meta: PersistedMeta {
                    cluster_id: cfg.cluster_id,
                    current_revision: 1,
                    ..Default::default()
                },
                ..Root::default()
            };
            store.publish(&root, false)?;
            Ok((store, root))
        }
    }

    pub(super) fn remove_orphans(&self) -> Result<(), StorageError> {
        let path = &self.path;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let error = io_error(path);
        let Some(manifest) = &self.active else {
            return Ok(());
        };
        let retained: std::collections::HashSet<_> = manifest
            .segments
            .iter()
            .map(|segment| (segment.generation, segment.first))
            .collect();
        let file = path
            .file_name()
            .ok_or_else(|| StorageError::Integrity("missing manifest name".to_owned()))?;
        for entry in fs::read_dir(parent).map_err(&error)? {
            let entry = entry.map_err(&error)?;
            let name = entry.file_name();
            let Some(suffix) = name
                .as_encoded_bytes()
                .strip_prefix(file.as_encoded_bytes())
            else {
                continue;
            };
            let remove = match suffix {
                b".tmp" | b".segment.tmp" => true,
                _ => {
                    let Some((generation, first)) = std::str::from_utf8(suffix)
                        .ok()
                        .and_then(|s| s.strip_prefix('.'))
                        .and_then(|s| s.strip_suffix(".segment"))
                        .and_then(|s| s.split_once('-'))
                    else {
                        continue;
                    };
                    let (Ok(generation), Ok(first)) =
                        (generation.parse::<u64>(), first.parse::<u64>())
                    else {
                        continue;
                    };
                    !retained.contains(&(generation, first))
                }
            };
            if remove {
                fs::remove_file(entry.path()).map_err(&error)?;
            }
        }
        self.directory.sync_all().map_err(&error)?;
        Ok(())
    }

    #[cfg(feature = "server")]
    pub(super) fn verify(
        path: &Path,
        cipher: &ValueCipher,
        member: u64,
    ) -> Result<(File, Root), StorageError> {
        let lock = File::open(path.with_added_extension("lock")).map_err(io_error(path))?;
        lock.try_lock_shared()
            .map_err(|e| StorageError::Integrity(format!("MVCC writer active: {e}")))?;
        let (manifest, root) = Manifest::load(path, cipher, true)?;
        if manifest.member_id != Some(member) {
            return Err(StorageError::Integrity(
                "manifest belongs to another member".to_owned(),
            ));
        }
        Ok((lock, root))
    }

    pub(super) fn bytes(&self) -> u64 {
        self.active
            .iter()
            .flat_map(|m| &m.segments)
            .map(|s| s.bytes)
            .sum()
    }

    #[cfg(test)]
    fn interrupt(&self, cut: Cut) -> Result<(), StorageError> {
        if self.cut == Some(cut) {
            return Err(StorageError::Integrity(format!("interrupted at {cut:?}")));
        }
        Ok(())
    }

    fn write_segment(
        &self,
        root: &Root,
        generation: u64,
        first: u64,
        last: u64,
    ) -> Result<Segment, StorageError> {
        let mut segment = Segment {
            generation,
            first,
            last,
            bytes: 0,
            checksum: 0,
        };
        let target = segment.path(&self.path);
        let pending = self.path.with_added_extension("segment.tmp");
        let error = io_error(&pending);
        let file = Arc::new(
            File::options()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&pending)
                .map_err(&error)?,
        );
        let mut output = BufWriter::with_capacity(128 * 1024, &*file);
        let mut hash = crc32fast::Hasher::new();
        let mut slots: Vec<(Arc<Version>, Slice)> = Vec::new();
        root.visit_image(first, last, |row| {
            if slots.len() == 1024 {
                output.flush().map_err(&error)?;
                for (written, slot) in slots.drain(..) {
                    written.envelope.locate(slot);
                }
            }
            let header = postcard::to_stdvec(&row.meta)?;
            let length = |n: usize| {
                u32::try_from(n)
                    .map(u32::to_le_bytes)
                    .map_err(|_| StorageError::Integrity("oversized segment record".to_owned()))
            };
            row.envelope.read(|body| {
                let offset = segment.bytes + 8 + header.len() as u64;
                for part in [
                    &length(header.len())?,
                    &length(body.len())?,
                    header.as_slice(),
                    body,
                ] {
                    output.write_all(part).map_err(&error)?;
                    hash.update(part);
                }
                segment.bytes = offset + body.len() as u64;
                if self.spill && !body.is_empty() {
                    slots.push((
                        row.clone(),
                        Slice {
                            file: file.clone(),
                            offset,
                            len: body.len(),
                            checksum: crc32fast::hash(body),
                        },
                    ));
                }
                Ok(())
            })
        })?;
        segment.checksum = hash.finalize();
        output.flush().map_err(&error)?;
        #[cfg(test)]
        self.interrupt(Cut::SegmentWrite)?;
        file.sync_all().map_err(&error)?;
        #[cfg(test)]
        self.interrupt(Cut::SegmentSync)?;
        fs::rename(&pending, &target).map_err(&error)?;
        self.directory.sync_all().map_err(&error)?;
        #[cfg(test)]
        self.interrupt(Cut::SegmentPublish)?;
        for (row, slot) in slots {
            row.envelope.locate(slot);
        }
        Ok(segment)
    }

    pub(super) fn publish(&mut self, root: &Root, replace: bool) -> Result<(), StorageError> {
        if self.failed {
            return Err(StorageError::Integrity(
                "snapshot writer stopped".to_owned(),
            ));
        }
        self.failed = true;
        let start = Instant::now();
        let error = io_error(&self.path);
        let generation = self.active.as_ref().map_or(1, |m| m.generation + 1);
        let floor = root.meta.compacted_revision.max(2);
        let head = root.meta.current_revision;
        let mut segments = Vec::new();
        if !replace && let Some(old) = &self.active {
            let same_floor = old.meta.compacted_revision.max(2) == floor;
            segments.extend(
                old.segments
                    .iter()
                    .filter(|s| same_floor || s.first > floor)
                    .cloned(),
            );
        }
        if let Some(first) = segments.first()
            && first.first > floor
        {
            let prefix = self.write_segment(root, generation, floor, first.first - 1)?;
            segments.insert(0, prefix);
        }
        let next = segments.last().map_or(floor, |s| s.last + 1);
        if next <= head {
            segments.push(self.write_segment(root, generation, next, head)?);
        }
        let manifest = Manifest {
            format: STORAGE_FORMAT,
            member_id: self.member_id,
            generation,
            meta: root.meta,
            members: root.members.as_ref().clone(),
            leases: root
                .leases
                .values()
                .map(|lease| (**lease).clone())
                .collect(),
            segments,
        };
        let pending = self.path.with_added_extension("tmp");
        let bytes = postcard::to_stdvec(&manifest)?;
        let mut out = File::create(&pending).map_err(&error)?;
        out.write_all(&crc32fast::hash(&bytes).to_le_bytes())
            .map_err(&error)?;
        out.write_all(&bytes).map_err(&error)?;
        #[cfg(test)]
        self.interrupt(Cut::ManifestWrite)?;
        out.sync_all().map_err(&error)?;
        #[cfg(test)]
        self.interrupt(Cut::ManifestSync)?;
        fs::rename(&pending, &self.path).map_err(&error)?;
        #[cfg(test)]
        self.interrupt(Cut::Rename)?;
        self.directory.sync_all().map_err(&error)?;
        #[cfg(test)]
        self.interrupt(Cut::DirectorySync)?;
        let written = manifest
            .segments
            .iter()
            .filter(|s| s.generation == generation)
            .map(|s| s.bytes)
            .sum::<u64>()
            + bytes.len() as u64
            + 4;
        let amount = u32::try_from(written).unwrap_or(u32::MAX);
        let _ = self
            .congestion
            .observe_io(amount, start.elapsed(), amount, false);
        let old = self.active.replace(manifest);
        if let Some(previous) = old
            && (replace || previous.meta.compacted_revision != root.meta.compacted_revision)
        {
            for segment in previous.segments {
                if replace
                    || segment.first <= floor && previous.meta.compacted_revision.max(2) != floor
                {
                    let path = segment.path(&self.path);
                    fs::remove_file(&path).map_err(io_error(&path))?;
                }
            }
            self.directory.sync_all().map_err(&error)?;
        }
        self.failed = false;
        Ok(())
    }
}
