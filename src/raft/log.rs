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

pub(super) fn id(term: u64, index: u64) -> LogId {
    LogId::new_term_index(term, index)
}

#[derive(Default)]
struct Progress {
    accepted: Option<LogId>,
    submitted: Option<LogId>,
    flushed: Option<LogId>,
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
    Commit(Option<LogId>),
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
        let shared = Arc::new(Shared {
            wal,
            progress: RwLock::new(Progress {
                accepted: last,
                submitted: last,
                flushed: last,
                ..Progress::default()
            }),
        });
        let (writes, rx) = mpsc::channel(64);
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
    fn write_loop(&self, mut rx: mpsc::Receiver<Write>) {
        let mut deferred = None;
        while let Some(job) = deferred.take().or_else(|| rx.blocking_recv()) {
            match job {
                Write::Fence(op, tx) => {
                    let result = self.persist(op);
                    if result.is_err() {
                        self.progress.write().failed = true;
                    }
                    let _ = tx.send(result);
                }
                Write::Append(batch, callback, permit) => {
                    let mut callbacks = vec![(callback, permit)];
                    let mut result = self.stage(&batch);
                    while result.is_ok() && callbacks.len() < 64 {
                        match rx.try_recv() {
                            Ok(Write::Append(batch, callback, permit)) => {
                                callbacks.push((callback, permit));
                                result = self.stage(&batch);
                            }
                            Ok(fence) => {
                                deferred = Some(fence);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    let result =
                        result.and_then(|()| self.wal.flush_and_sync().map_err(io::Error::other));
                    {
                        let mut p = self.progress.write();
                        p.pending.drain(..callbacks.len());
                        if result.is_ok() {
                            p.flushed = p.submitted;
                        } else {
                            p.failed = true;
                        }
                    }
                    for (callback, _permit) in callbacks {
                        callback.io_completed(
                            result
                                .as_ref()
                                .copied()
                                .map_err(|e| io::Error::other(e.to_string())),
                        );
                    }
                }
            }
        }
    }

    fn stage(&self, batch: &[WalLogEntry]) -> io::Result<()> {
        let mut p = self.progress.write();
        p.check()?;
        if let Some(entry) = batch.last() {
            p.submitted = Some(id(entry.term, entry.index - 1));
        }
        drop(p);
        self.wal.stage(batch, None).map_err(io::Error::other)
    }

    fn persist(&self, op: Fence) -> io::Result<()> {
        self.progress.read().check()?;
        let mut state = self.wal.hard_state();
        match op {
            Fence::Vote(v) => state.vote = Some(v),
            Fence::Commit(committed) => {
                if let Some(log) = committed
                    && self.wal.term_of(log.index + 1) != Some(log.leader_id.term)
                {
                    return Err(io::Error::other(
                        "commit does not match a durable log entry",
                    ));
                }
                state.committed = committed;
            }
            Fence::Truncate(last) => {
                let mut p = self.progress.write();
                let start = last.map_or(0, |log| log.index + 1);
                if p.flushed.is_none_or(|log| log.index < start) {
                    return Ok(());
                }
                self.wal
                    .truncate_from(start + 1)
                    .map_err(io::Error::other)?;
                let (index, term) = self.wal.last_index_and_term();
                p.flushed = index.checked_sub(1).map(|i| id(term, i));
                p.submitted = p.flushed;
                p.accepted = p.flushed;
                return Ok(());
            }
            Fence::Purge(log) => {
                let mut p = self.progress.write();
                state.purged = Some(log);
                self.wal
                    .append_and_sync(&[], Some(state))
                    .map_err(io::Error::other)?;
                self.wal
                    .set_compacted_floor(log.index + 1, log.leader_id.term);
                self.wal
                    .purge_segments_up_to(log.index + 1)
                    .map_err(io::Error::other)?;
                if p.flushed.is_none_or(|last| last.index < log.index) {
                    p.flushed = Some(log);
                    p.submitted = p.flushed;
                    p.accepted = p.flushed;
                }
                return Ok(());
            }
        }
        if state != self.wal.hard_state() {
            self.wal
                .append_and_sync(&[], Some(state))
                .map_err(io::Error::other)?;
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
        let pending = p
            .pending
            .iter()
            .flat_map(|batch| batch.iter())
            .filter(|e| e.index > start && e.index <= end);
        let mut result = Vec::new();
        let mut bytes = 0usize;
        for e in disk.iter().chain(pending) {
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
        let shared = self.0.clone();
        tokio::task::spawn_blocking(move || shared.read(start, end, 2 << 20))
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
        self.fence(Fence::Commit(committed)).await
    }

    async fn read_committed(&mut self) -> io::Result<Option<LogId>> {
        self.shared.progress.read().check()?;
        Ok(self.shared.wal.hard_state().committed)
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
