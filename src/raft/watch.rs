//! Zero-gap `WatchHub` combining retained revision replay with in-memory `broadcast`
//! live streaming, `mod_rev > last_sent_rev` deduplication, and retained history fallback
//! on `RecvError::Lagged` (emitting standard `compact_revision` cancellation if compacted).

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use crate::proto::{ResponseHeader, WatchCreateRequest, WatchStreamItem};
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
    tx: broadcast::Sender<CommittedWatchBatch>,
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
        let _ = self.tx.send(batch);
    }

    /// Allocates a unique positive `watch_id` (or honors `requested_id` when `> 0`).
    #[must_use]
    pub fn allocate_watch_id(&self, requested_id: i64) -> i64 {
        if requested_id > 0 {
            let mut cur = self.next_watch_id.load(Ordering::Relaxed);
            while cur <= requested_id {
                match self.next_watch_id.compare_exchange_weak(
                    cur,
                    requested_id + 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
            requested_id
        } else {
            self.next_watch_id.fetch_add(1, Ordering::Relaxed)
        }
    }

    /// Subscribes a new watcher with atomic history-to-live handoff and lag recovery.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn subscribe(
        self: &Arc<Self>,
        req: WatchCreateRequest,
        member_id: u64,
        term_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> WatchSubscription {
        let watch_id = self.allocate_watch_id(req.watch_id);
        let (out_tx, out_rx) = mpsc::channel(1);

        let mut live_rx = self.tx.subscribe();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let hub = Arc::clone(self);

        tokio::spawn(async move {
            if *shutdown_rx.borrow() {
                return;
            }
            let make_hdr = |rev: u64| ResponseHeader {
                cluster_id: hub.mvcc.cluster_id(),
                member_id,
                revision: rev,
                raft_term: term_fn(),
            };

            let initial_rev = hub.mvcc.current_revision();
            let created_item = WatchStreamItem {
                header: make_hdr(initial_rev),
                watch_id,
                created: true,
                canceled: false,
                compact_revision: 0,
                cancel_reason: String::new(),
                events: Vec::new(),
            };
            if out_tx.send(created_item).await.is_err() {
                return;
            }

            let mut last_sent_rev = if req.start_revision == 0 {
                initial_rev
            } else {
                let comp = hub.mvcc.compacted_revision();
                if req.start_revision < comp {
                    let _ = out_tx
                        .send(make_compacted_cancel(
                            make_hdr(hub.mvcc.current_revision()),
                            watch_id,
                            comp,
                        ))
                        .await;
                    return;
                }
                req.start_revision.saturating_sub(1)
            };

            let catchup_target = hub.mvcc.current_revision();
            if !catch_up(
                &hub.mvcc,
                &req,
                watch_id,
                &mut last_sent_rev,
                catchup_target,
                &make_hdr,
                &out_tx,
            )
            .await
            {
                return;
            }

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    () = out_tx.closed() => break,
                    recv_res = live_rx.recv() => {
                        match recv_res {
                            Ok(batch) => {
                                if batch.revision <= last_sent_rev {
                                    continue;
                                }
                                if batch.revision > last_sent_rev + 1 {
                                    let head = hub.mvcc.current_revision();
                                    if !catch_up(
                                        &hub.mvcc,
                                        &req,
                                        watch_id,
                                        &mut last_sent_rev,
                                        head,
                                        &make_hdr,
                                        &out_tx,
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                    continue;
                                }

                                let Ok(filtered) = batch.events(hub.mvcc.cipher(), &req) else { break; };
                                last_sent_rev = batch.revision;
                                if !filtered.is_empty() {
                                    let item = WatchStreamItem {
                                        header: make_hdr(batch.revision),
                                        watch_id,
                                        created: false,
                                        canceled: false,
                                        compact_revision: 0,
                                        cancel_reason: String::new(),
                                        events: filtered,
                                    };
                                    if out_tx.send(item).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                live_rx = hub.tx.subscribe();
                                let head = hub.mvcc.current_revision();
                                if !catch_up(
                                    &hub.mvcc,
                                    &req,
                                    watch_id,
                                    &mut last_sent_rev,
                                    head,
                                    &make_hdr,
                                    &out_tx,
                                )
                                .await
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });

        WatchSubscription {
            watch_id,
            rx: out_rx,
        }
    }
}

async fn catch_up<F>(
    mvcc: &MvccEngine,
    req: &WatchCreateRequest,
    watch_id: i64,
    last_sent_rev: &mut u64,
    target_rev: u64,
    make_hdr: &F,
    out_tx: &mpsc::Sender<WatchStreamItem>,
) -> bool
where
    F: Fn(u64) -> ResponseHeader,
{
    while *last_sent_rev < target_rev {
        let start = last_sent_rev.saturating_add(1);
        let end = target_rev.min(start.saturating_add(31));
        match mvcc.changes_in_revision_range(start, end) {
            Ok(batches) => {
                for batch in batches {
                    let Ok(events) = batch.events(mvcc.cipher(), req) else {
                        return false;
                    };
                    if !events.is_empty() {
                        let item = WatchStreamItem {
                            header: make_hdr(batch.revision),
                            watch_id,
                            created: false,
                            canceled: false,
                            compact_revision: 0,
                            cancel_reason: String::new(),
                            events,
                        };
                        if out_tx.send(item).await.is_err() {
                            return false;
                        }
                    }
                }
                *last_sent_rev = end;
            }
            Err(StorageError::Compacted { compact_revision }) => {
                let _ = out_tx
                    .send(make_compacted_cancel(
                        make_hdr(mvcc.current_revision()),
                        watch_id,
                        compact_revision,
                    ))
                    .await;
                return false;
            }
            Err(_) => return false,
        }
    }
    true
}

fn make_compacted_cancel(
    header: ResponseHeader,
    watch_id: i64,
    compact_revision: u64,
) -> WatchStreamItem {
    WatchStreamItem {
        header,
        watch_id,
        created: false,
        canceled: true,
        compact_revision,
        cancel_reason: "etcdserver: mvcc: required revision has been compacted".to_owned(),
        events: Vec::new(),
    }
}
