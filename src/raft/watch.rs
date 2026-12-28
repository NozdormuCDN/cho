use futures_util::{Stream, StreamExt, stream};
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use crate::proto::{WatchCreateRequest, WatchRequest, WatchStreamItem};
use crate::storage::{CommittedWatchBatch, MvccEngine, StorageError};
use tokio::sync::{broadcast, mpsc, watch};

/// Handle to an active [`WatchHub`] subscription stream.
#[derive(Debug)]
pub struct WatchSubscription {
    /// Assigned positive watcher ID.
    pub watch_id: i64,
    /// Ordered stream of [`WatchStreamItem`] frames (starting with `created: true`).
    pub rx: mpsc::Receiver<WatchStreamItem>,
}

/// Zero-gap MVCC watch multiplexer.
#[derive(Debug)]
pub struct WatchHub {
    mvcc: Arc<MvccEngine>,
    tx: broadcast::Sender<Option<CommittedWatchBatch>>,
    next_watch_id: AtomicI64,
    shutdown_tx: watch::Sender<bool>,
}

impl WatchHub {
    /// Creates a new [`WatchHub`] backed by `mvcc` with in-memory broadcast capacity `capacity`.
    #[must_use]
    pub fn new(mvcc: Arc<MvccEngine>, capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(2));
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            mvcc,
            tx,
            next_watch_id: AtomicI64::new(1),
            shutdown_tx,
        }
    }

    /// Signals all active watcher background tasks to terminate immediately on node shutdown.
    pub fn close_all(&self) {
        self.shutdown_tx.send_replace(true);
    }

    /// Publishes a newly applied [`CommittedWatchBatch`] to all live watchers.
    pub fn publish(&self, batch: CommittedWatchBatch) {
        let _ = self.tx.send(Some(batch));
    }

    pub(super) fn snapshot_installed(&self) {
        let _ = self.tx.send(None);
    }

    /// Allocates a unique positive `watch_id` (or honors `requested_id` when `> 0`).
    #[must_use]
    pub fn allocate_watch_id(&self, requested_id: i64) -> i64 {
        if requested_id > 0 {
            self.next_watch_id
                .fetch_max(requested_id.saturating_add(1), Ordering::Relaxed);
            return requested_id;
        }
        self.next_watch_id
            .update(Ordering::Relaxed, Ordering::Relaxed, |id| {
                id.checked_add(1).unwrap_or(1)
            })
    }

    /// Subscribes a new watcher with atomic history-to-live handoff and lag recovery.
    #[must_use]
    pub fn subscribe(
        self: &Arc<Self>,
        mut req: WatchCreateRequest,
        member_id: u64,
        term_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> WatchSubscription {
        let watch_id = self.allocate_watch_id(req.watch_id);
        req.watch_id = watch_id;
        let (tx, rx) = mpsc::channel(1);
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            let input = stream::iter([Ok::<_, Infallible>(WatchRequest::Create(req))])
                .chain(stream::pending());
            let output = &tx;
            let serve = hub.serve(
                member_id,
                || term_fn(),
                input,
                |item| async move {
                    let canceled = item.canceled;
                    output.send(item).await.is_ok() && !canceled
                },
            );
            tokio::select! {
                () = tx.closed() => {},
                _ = serve => {},
            }
        });
        WatchSubscription { watch_id, rx }
    }

    pub(crate) async fn serve<E, F: Future<Output = bool>>(
        &self,
        member: u64,
        term: impl Fn() -> u64,
        requests: impl Stream<Item = Result<WatchRequest, E>>,
        send: impl Fn(WatchStreamItem) -> F,
    ) -> Result<(), E> {
        let mut shutdown = self.shutdown_tx.subscribe();
        if *shutdown.borrow() {
            return Ok(());
        }
        let mut live = self.tx.subscribe();
        let mut cursors = Vec::<Cursor>::new();
        let mut requests = std::pin::pin!(requests);
        let mut ticker = tokio::time::interval(Duration::from_secs(600));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.reset();
        let frame = |watch_id, revision| WatchStreamItem {
            header: self.mvcc.make_header(member, term(), revision),
            watch_id,
            ..WatchStreamItem::default()
        };
        let run = async {
            loop {
                let wake = tokio::select! {
                    request = requests.next() => {
                        let Some(request) = request else { return Ok(()) };
                        Wake::Request(request?)
                    }
                    notice = live.recv() => match notice {
                        Ok(item) => Wake::Change(item),
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            live = self.tx.subscribe();
                            Wake::Change(None)
                        }
                        Err(broadcast::error::RecvError::Closed) => return Ok(()),
                    },
                    _ = ticker.tick() => Wake::Periodic,
                };
                let explicit = matches!(wake, Wake::Request(WatchRequest::Progress));
                let periodic = matches!(wake, Wake::Periodic);
                let head = self.mvcc.current_revision();
                let mut batch = None;
                match wake {
                    Wake::Request(WatchRequest::Create(mut req)) => {
                        req.watch_id = self.allocate_watch_id(req.watch_id);
                        let mut item = frame(req.watch_id, head);
                        item.created = true;
                        if cursors.iter().any(|c| c.req.watch_id == req.watch_id) {
                            item.canceled = true;
                            "etcdserver: duplicate watch ID".clone_into(&mut item.cancel_reason);
                        } else {
                            let after = req.start_revision.checked_sub(1).unwrap_or(head);
                            cursors.push(Cursor { req, after });
                        }
                        if !send(item).await {
                            return Ok(());
                        }
                    }
                    Wake::Request(WatchRequest::Cancel { watch_id }) => {
                        cursors.retain(|c| c.req.watch_id != watch_id);
                        let mut item = frame(watch_id, head);
                        item.canceled = true;
                        if !send(item).await {
                            return Ok(());
                        }
                    }
                    Wake::Change(notice) => batch = notice,
                    Wake::Request(WatchRequest::Progress) | Wake::Periodic => {}
                }
                let target = batch.as_ref().map_or(head, |b| b.revision);
                let mut i = 0;
                while i < cursors.len() {
                    let cursor = &mut cursors[i];
                    let delivered = cursor
                        .advance(&self.mvcc, target, batch.as_ref(), periodic, &frame, &send)
                        .await;
                    match delivered {
                        Ok(true) => i += 1,
                        Ok(false) => return Ok(()),
                        Err(error) => {
                            let mut item = frame(cursor.req.watch_id, self.mvcc.current_revision());
                            item.canceled = true;
                            if let StorageError::Compacted { compact_revision } = error {
                                item.compact_revision = compact_revision;
                            }
                            item.cancel_reason = error.to_wire_error().to_string();
                            if !send(item).await {
                                return Ok(());
                            }
                            cursors.remove(i);
                        }
                    }
                }
                if explicit && !send(frame(-1, target)).await {
                    return Ok(());
                }
            }
        };
        tokio::select! {
            _ = shutdown.changed() => Ok(()),
            result = run => result,
        }
    }
}

enum Wake {
    Request(WatchRequest),
    Change(Option<CommittedWatchBatch>),
    Periodic,
}

struct Cursor {
    req: WatchCreateRequest,
    after: u64,
}

impl Cursor {
    async fn advance<F: Future<Output = bool>>(
        &mut self,
        mvcc: &MvccEngine,
        target: u64,
        live: Option<&CommittedWatchBatch>,
        periodic: bool,
        frame: &impl Fn(i64, u64) -> WatchStreamItem,
        send: &impl Fn(WatchStreamItem) -> F,
    ) -> Result<bool, StorageError> {
        while self.after < target {
            let start = self.after + 1;
            let end = target.min(start.saturating_add(31));
            let page;
            let batches = if let Some(batch) = live.filter(|b| b.revision == start) {
                std::slice::from_ref(batch)
            } else {
                page = mvcc.changes_in_revision_range(start, end)?;
                &page
            };
            for batch in batches {
                let events = batch.events(mvcc.cipher(), &self.req)?;
                if !events.is_empty() {
                    let mut item = frame(self.req.watch_id, batch.revision);
                    item.events = events;
                    if !send(item).await {
                        return Ok(false);
                    }
                }
            }
            self.after = end;
            if end < target {
                tokio::task::yield_now().await;
            }
        }
        if periodic && self.req.progress_notify {
            return Ok(send(frame(self.req.watch_id, target)).await);
        }
        Ok(true)
    }
}
