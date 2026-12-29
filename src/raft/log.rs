use std::collections::VecDeque;
use std::fmt::Debug;
use std::io;
use std::ops::{Bound, RangeBounds};
use std::sync::Arc;

use openraft::storage::{IOFlushed, LogState, RaftLogStorage};
use openraft::type_config::alias::{EntryOf, VoteOf};
use openraft::{OptionalSend, RaftLogReader};
use parking_lot::RwLock;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};

use super::{AppliedOutcome, RaftCommand};
use crate::proto::{ChoWireError, ClusterMember};
use crate::storage::wal::{LeaderId, LogId};
use crate::storage::{RegionWal, WalLogEntry};

openraft::declare_raft_types!(pub(crate) RaftTypes:
    D = RaftCommand,
    R = Result<AppliedOutcome, ChoWireError>,
    LeaderId = LeaderId,
    Node = ClusterMember,
);

pub(super) type Entry = EntryOf<RaftTypes>;
pub(super) type Vote = VoteOf<RaftTypes>;

const QUEUED_BYTES: usize = 32 << 20;
const QUEUE_DEPTH: usize = 64;
const SMALL_READ_ENTRIES: u64 = 4;
const SMALL_READ_BYTES: usize = 64 << 10;
const REPLICATION_READ_LIMIT: usize = 2 << 20;

pub(super) fn id(term: u64, index: u64) -> LogId {
    LogId::new_term_index(term, index)
}

#[derive(Default)]
struct Progress {
    accepted: Option<LogId>,
    submitted: Option<LogId>,
    flushed: Option<LogId>,
    committed: Option<LogId>,
    pending: VecDeque<Arc<[WalLogEntry]>>,
    failed: bool,
}

impl Progress {
    fn check(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("Raft log writer stopped"));
        }
        Ok(())
    }
}

struct Shared {
    wal: Arc<RegionWal>,
    progress: RwLock<Progress>,
    flushed: watch::Sender<Flushed>,
}

#[derive(Clone, Copy)]
struct Flushed {
    log: Option<LogId>,
    failed: bool,
}

#[derive(Clone)]
pub(super) struct Reader(Arc<Shared>);

pub(super) struct LogStore {
    shared: Arc<Shared>,
    writes: mpsc::Sender<Write>,
    bytes: Arc<Semaphore>,
    pub(super) drained: watch::Receiver<bool>,
}

enum Write {
    Append(
        Arc<[WalLogEntry]>,
        IOFlushed<RaftTypes>,
        OwnedSemaphorePermit,
    ),
    Fence(Fence, oneshot::Sender<io::Result<()>>),
}

#[derive(Clone, Copy)]
enum Fence {
    Vote(Vote),
    Truncate(Option<LogId>),
    Purge(LogId),
}

impl LogStore {
    pub(super) fn open(wal: Arc<RegionWal>) -> io::Result<Self> {
        let (index, term) = wal.last_index_and_term();
        let last = index.checked_sub(1).map(|i| id(term, i));
        if wal.hard_state().commit_index() > index {
            return Err(io::Error::other("committed prefix is missing from WAL"));
        }
        let committed = wal.hard_state().committed;
        let (flushed, _) = watch::channel(Flushed {
            log: last,
            failed: false,
        });
        let shared = Arc::new(Shared {
            wal,
            progress: RwLock::new(Progress {
                accepted: last,
                submitted: last,
                flushed: last,
                committed,
                ..Progress::default()
            }),
            flushed,
        });
        let (writes, rx) = mpsc::channel(QUEUE_DEPTH);
        let (done, drained) = watch::channel(false);
        let worker = shared.clone();
        std::thread::Builder::new()
            .name("cho-wal".into())
            .spawn(move || {
                worker.write_loop(rx);
                done.send_replace(!worker.progress.read().failed);
            })?;
        Ok(Self {
            shared,
            writes,
            drained,
            bytes: Arc::new(Semaphore::new(QUEUED_BYTES)),
        })
    }

    async fn fence(&self, op: Fence) -> io::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.writes
            .send(Write::Fence(op, tx))
            .await
            .map_err(|_| io::Error::other("Raft log closed"))?;
        rx.await.map_err(io::Error::other)?
    }

    #[cfg(test)]
    pub(super) fn progress(&self) -> (Option<LogId>, Option<LogId>, Option<LogId>) {
        let p = self.shared.progress.read();
        (p.accepted, p.submitted, p.flushed)
    }
}

impl Shared {
    fn publish_flushed(&self, progress: &Progress) {
        self.flushed.send_replace(Flushed {
            log: progress.flushed,
            failed: progress.failed,
        });
    }

    async fn wait_flushed(&self, target: LogId) -> io::Result<()> {
        let mut rx = self.flushed.subscribe();
        loop {
            let state = *rx.borrow_and_update();
            if state.failed {
                return Err(io::Error::other("Raft log writer stopped"));
            }
            if state.log.is_some_and(|log| log >= target) {
                return Ok(());
            }
            rx.changed()
                .await
                .map_err(|_| io::Error::other("Raft log writer stopped"))?;
        }
    }

    fn write_loop(&self, mut rx: mpsc::Receiver<Write>) {
        let mut deferred = None;
        let mut callbacks = Vec::with_capacity(QUEUE_DEPTH);
        while let Some(mut job) = deferred.take().or_else(|| rx.blocking_recv()) {
            let mut fence = None;
            let mut appended = false;
            let mut staged_last = None;
            let result = loop {
                match job {
                    Write::Append(batch, callback, permit) => {
                        appended = true;
                        callbacks.push((callback, permit));
                        match self.stage(&batch) {
                            Ok(last) => staged_last = last.or(staged_last),
                            Err(err) => break Err(err),
                        }
                    }
                    Write::Fence(op, reply) if callbacks.is_empty() => {
                        fence = Some(reply);
                        break self.persist(op);
                    }
                    other @ Write::Fence(..) => {
                        deferred = Some(other);
                        break self.wal.flush_and_sync().map_err(io::Error::other);
                    }
                }
                if callbacks.len() < QUEUE_DEPTH
                    && let Ok(next) = rx.try_recv()
                {
                    job = next;
                } else {
                    break self.wal.flush_and_sync().map_err(io::Error::other);
                }
            };
            let flushed = {
                let mut p = self.progress.write();
                p.pending.drain(..callbacks.len());
                if result.is_ok() {
                    if let Some(last) = staged_last {
                        p.flushed = Some(last);
                    }
                } else if result
                    .as_ref()
                    .is_err_and(|error| appended || error.kind() != io::ErrorKind::InvalidInput)
                {
                    p.failed = true;
                }
                Flushed {
                    log: p.flushed,
                    failed: p.failed,
                }
            };
            self.flushed.send_replace(flushed);
            for (callback, _permit) in callbacks.drain(..) {
                callback.io_completed(
                    result
                        .as_ref()
                        .copied()
                        .map_err(|e| io::Error::other(e.to_string())),
                );
            }
            if let Some(reply) = fence {
                let _ = reply.send(result);
            }
        }
    }

    fn stage(&self, batch: &[WalLogEntry]) -> io::Result<Option<LogId>> {
        let mut p = self.progress.write();
        p.check()?;
        let last = batch.last().map(|entry| id(entry.term, entry.index - 1));
        p.submitted = last.or(p.submitted);
        drop(p);
        self.wal.stage(batch, None).map_err(io::Error::other)?;
        Ok(last)
    }

    fn persist(&self, op: Fence) -> io::Result<()> {
        self.progress.read().check()?;
        match op {
            Fence::Vote(vote) => self.wal.persist_vote(vote).map_err(io::Error::other)?,
            Fence::Truncate(last) => {
                let mut p = self.progress.write();
                let start = last.map_or(0, |log| log.index + 1);
                if p.committed
                    .is_some_and(|committed| committed.index >= start)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot truncate a committed Raft log",
                    ));
                }
                if p.flushed.is_none_or(|log| log.index < start) {
                    return Ok(());
                }
                self.wal
                    .truncate_from(start + 1)
                    .map_err(|error| match error {
                        crate::storage::StorageError::InvalidArgument(message) => {
                            io::Error::new(io::ErrorKind::InvalidInput, message)
                        }
                        error => io::Error::other(error),
                    })?;
                let (index, term) = self.wal.last_index_and_term();
                p.flushed = index.checked_sub(1).map(|i| id(term, i));
                p.submitted = p.flushed;
                p.accepted = p.flushed;
            }
            Fence::Purge(log) => {
                let mut p = self.progress.write();
                self.wal.purge_through(log).map_err(io::Error::other)?;
                if p.flushed.is_none_or(|last| last.index < log.index) {
                    p.flushed = Some(log);
                    p.submitted = p.flushed;
                    p.accepted = p.flushed;
                }
            }
        }
        Ok(())
    }

    fn read(&self, start: u64, end: u64, limit: usize) -> io::Result<Vec<Entry>> {
        let p = self.progress.read();
        p.check()?;
        let Some(first) = self.wal.first_index().or_else(|| {
            p.pending
                .iter()
                .find_map(|batch| batch.first())
                .map(|e| e.index)
        }) else {
            return Ok(Vec::new());
        };
        let start = start.max(first - 1);
        let end = end.min(p.accepted.map_or(0, |i| i.index + 1));
        if start >= end {
            return Ok(Vec::new());
        }
        let disk_end = end.min(p.flushed.map_or(0, |i| i.index + 1));
        let disk = if disk_end > start {
            let len = usize::try_from(disk_end - start).map_err(io::Error::other)?;
            self.wal
                .read_range(start + 1, len, limit)
                .map_err(io::Error::other)?
        } else {
            Vec::new()
        };
        decode_entries(
            disk.iter().chain(
                p.pending
                    .iter()
                    .flat_map(|batch| batch.iter())
                    .filter(|e| e.index > start && e.index <= end),
            ),
            start,
            end,
            limit,
        )
    }

    fn try_read_bounded(
        &self,
        start: u64,
        end: u64,
        limit: usize,
    ) -> io::Result<Option<Vec<Entry>>> {
        if end.saturating_sub(start) > SMALL_READ_ENTRIES {
            return Ok(None);
        }
        let p = self.progress.read();
        p.check()?;
        let Some(first) = self.wal.first_index().or_else(|| {
            p.pending
                .iter()
                .find_map(|batch| batch.first())
                .map(|e| e.index)
        }) else {
            return Ok(Some(Vec::new()));
        };
        let start = start.max(first - 1);
        let end = end.min(p.accepted.map_or(0, |i| i.index + 1));
        if start >= end {
            return Ok(Some(Vec::new()));
        }
        let disk_end = end.min(p.flushed.map_or(0, |i| i.index + 1));
        let pending = || {
            p.pending
                .iter()
                .flat_map(|batch| batch.iter())
                .filter(|e| e.index > start && e.index <= end)
        };
        let mut stored = 0usize;
        for entry in pending() {
            stored = stored.saturating_add(entry.payload.len());
            if stored > SMALL_READ_BYTES {
                return Ok(None);
            }
        }
        let disk = if disk_end > start {
            let len = usize::try_from(disk_end - start).map_err(io::Error::other)?;
            let Some(disk_bytes) = self.wal.stored_bytes(start + 1, len) else {
                return Ok(None);
            };
            stored = stored.saturating_add(disk_bytes);
            if stored > SMALL_READ_BYTES {
                return Ok(None);
            }
            self.wal
                .read_range(start + 1, len, limit)
                .map_err(io::Error::other)?
        } else {
            Vec::new()
        };
        decode_entries(disk.iter().chain(pending()), start, end, limit).map(Some)
    }
}

fn decode_entries<'a>(
    entries: impl IntoIterator<Item = &'a WalLogEntry>,
    start: u64,
    end: u64,
    limit: usize,
) -> io::Result<Vec<Entry>> {
    let mut result = Vec::new();
    let mut bytes = 0usize;
    for e in entries {
        bytes = bytes.saturating_add(e.payload.len());
        if !result.is_empty() && bytes > limit {
            return Ok(result);
        }
        if e.index != start + result.len() as u64 + 1 {
            return Err(io::Error::other("missing log entry"));
        }
        result.push(Entry {
            log_id: id(e.term, e.index - 1),
            payload: postcard::from_bytes(&e.payload).map_err(io::Error::other)?,
        });
        if bytes >= limit {
            return Ok(result);
        }
    }
    if result.len() as u64 != end - start {
        return Err(io::Error::other("incomplete log read"));
    }
    Ok(result)
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "OpenRaft v2 defines asynchronous storage and network interfaces"
)]
impl RaftLogReader<RaftTypes> for Reader {
    async fn try_get_log_entries<R>(&mut self, range: R) -> io::Result<Vec<Entry>>
    where
        R: RangeBounds<u64> + Clone + Debug + OptionalSend,
    {
        let start = match range.start_bound() {
            Bound::Included(i) => *i,
            Bound::Excluded(i) => i.saturating_add(1),
            Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            Bound::Included(i) => i.saturating_add(1),
            Bound::Excluded(i) => *i,
            Bound::Unbounded => u64::MAX,
        };
        let shared = self.0.clone();
        tokio::task::spawn_blocking(move || shared.read(start, end, usize::MAX))
            .await
            .map_err(io::Error::other)?
    }

    async fn limited_get_log_entries(&mut self, start: u64, end: u64) -> io::Result<Vec<Entry>> {
        if let Some(entries) = self
            .0
            .try_read_bounded(start, end, REPLICATION_READ_LIMIT)?
        {
            return Ok(entries);
        }
        let shared = self.0.clone();
        tokio::task::spawn_blocking(move || shared.read(start, end, REPLICATION_READ_LIMIT))
            .await
            .map_err(io::Error::other)?
    }

    async fn read_vote(&mut self) -> io::Result<Option<Vote>> {
        self.0.progress.read().check()?;
        Ok(self.0.wal.hard_state().vote)
    }
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "OpenRaft v2 defines asynchronous storage and network interfaces"
)]
impl RaftLogStorage<RaftTypes> for LogStore {
    type LogReader = Reader;

    async fn get_log_state(&mut self) -> io::Result<LogState<RaftTypes>> {
        let p = self.shared.progress.read();
        p.check()?;
        Ok(LogState {
            last_purged_log_id: self.shared.wal.hard_state().purged,
            last_log_id: p.accepted,
        })
    }

    async fn get_log_reader(&mut self) -> Reader {
        Reader(self.shared.clone())
    }

    async fn save_vote(&mut self, vote: &Vote) -> io::Result<()> {
        self.fence(Fence::Vote(*vote)).await
    }

    async fn save_committed(&mut self, committed: Option<LogId>) -> io::Result<()> {
        let Some(committed) = committed else {
            let p = self.shared.progress.read();
            p.check()?;
            if p.committed.is_some() {
                return Err(io::Error::other("committed Raft log regressed"));
            }
            return Ok(());
        };
        let index = committed
            .index
            .checked_add(1)
            .ok_or_else(|| io::Error::other("invalid Raft commit index"))?;
        {
            let p = self.shared.progress.read();
            p.check()?;
            if let Some(previous) = p.committed {
                if committed == previous {
                    return Ok(());
                }
                if committed.index <= previous.index {
                    return Err(io::Error::other("committed Raft log regressed"));
                }
            }
            if p.accepted.is_none_or(|last| committed.index > last.index) {
                return Err(io::Error::other("commit exceeds the accepted Raft log"));
            }
            let term = p
                .pending
                .iter()
                .rev()
                .flat_map(|batch| batch.iter())
                .find(|entry| entry.index == index)
                .map(|entry| entry.term)
                .or_else(|| self.shared.wal.term_of(index));
            if term != Some(committed.leader_id.term) {
                return Err(io::Error::other(
                    "commit does not match the accepted Raft log",
                ));
            }
        }
        self.shared.wait_flushed(committed).await?;
        let mut p = self.shared.progress.write();
        p.check()?;
        if let Some(previous) = p.committed {
            if committed == previous {
                return Ok(());
            }
            if committed.index <= previous.index {
                return Err(io::Error::other("committed Raft log regressed"));
            }
        }
        if p.accepted.is_none_or(|last| committed.index > last.index) {
            return Err(io::Error::other("commit exceeds the accepted Raft log"));
        }
        if self.shared.wal.term_of(index) != Some(committed.leader_id.term) {
            return Err(io::Error::other(
                "commit does not match the accepted Raft log",
            ));
        }
        if let Err(error) = self.shared.wal.stage_committed(Some(committed)) {
            p.failed = true;
            self.shared.publish_flushed(&p);
            return Err(io::Error::other(error));
        }
        p.committed = Some(committed);
        Ok(())
    }

    async fn read_committed(&mut self) -> io::Result<Option<LogId>> {
        let p = self.shared.progress.read();
        p.check()?;
        Ok(p.committed)
    }

    async fn append<I>(&mut self, entries: I, callback: IOFlushed<RaftTypes>) -> io::Result<()>
    where
        I: IntoIterator<Item = Entry> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut batch = Vec::new();
        let mut last = self.shared.progress.read().accepted;
        let mut bytes = 0usize;
        for entry in entries {
            let log = entry.log_id;
            if log.index == u64::MAX
                || last.is_some_and(|prev| log.index != prev.index + 1 || log < prev)
            {
                return Err(io::Error::other("non-consecutive Raft log"));
            }
            last = Some(log);
            let payload = postcard::to_stdvec(&entry.payload).map_err(io::Error::other)?;
            bytes = bytes.saturating_add(payload.len() + std::mem::size_of::<WalLogEntry>());
            batch.push(WalLogEntry {
                index: log.index + 1,
                term: log.leader_id.term,
                payload,
            });
        }
        if bytes > QUEUED_BYTES {
            return Err(io::Error::other("Raft append exceeds WAL queue budget"));
        }
        let permit = self
            .bytes
            .clone()
            .acquire_many_owned(u32::try_from(bytes).map_err(io::Error::other)?)
            .await
            .map_err(io::Error::other)?;
        let slot = self
            .writes
            .reserve()
            .await
            .map_err(|_| io::Error::other("Raft log closed"))?;
        let batch: Arc<[WalLogEntry]> = batch.into();
        let mut p = self.shared.progress.write();
        p.check()?;
        p.pending.push_back(batch.clone());
        p.accepted = last;
        slot.send(Write::Append(batch, callback, permit));
        Ok(())
    }

    async fn truncate_after(&mut self, last: Option<LogId>) -> io::Result<()> {
        self.fence(Fence::Truncate(last)).await
    }

    async fn purge(&mut self, log: LogId) -> io::Result<()> {
        self.fence(Fence::Purge(log)).await
    }
}
