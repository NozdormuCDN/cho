//! Zero-gap `WatchHub` combining historical `REV_INDEX` disk replay with in-memory `broadcast`
//! live streaming, `mod_rev > last_sent_rev` deduplication, and automatic disk catch-up fallback
//! on `RecvError::Lagged` (emitting standard `compact_revision` cancellation if compacted).

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use crate::proto::{
    ResponseHeader, WatchCreateRequest, WatchEvent, WatchEventKind, WatchStreamItem, key_in_range,
};
use crate::storage::{CommittedWatchBatch, RedbMvccEngine, StorageError};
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
    mvcc: Arc<RedbMvccEngine>,
    tx: broadcast::Sender<Arc<CommittedWatchBatch>>,
    next_watch_id: AtomicI64,
    shutdown_tx: watch::Sender<bool>,
}

impl WatchHub {
    /// Creates a new [`WatchHub`] backed by `mvcc` with in-memory broadcast capacity `capacity`.
    #[must_use]
    pub fn new(mvcc: Arc<RedbMvccEngine>, capacity: usize) -> Self {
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
        let _ = self.tx.send(Arc::new(batch));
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

    /// Subscribes a new watcher with atomic disk-to-live handoff and lag recovery.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn subscribe(
        self: &Arc<Self>,
        req: WatchCreateRequest,
        member_id: u64,
        term_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> WatchSubscription {
        let watch_id = self.allocate_watch_id(req.watch_id);
        let (out_tx, out_rx) = mpsc::channel(256);

        // Subscribe to the live broadcast channel BEFORE reading `current_revision()` so zero
        // commits between disk catch-up and live streaming can slip into a gap!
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

            // Initial disk catch-up from `REV_INDEX` up to `current_revision()`.
            let catchup_target = hub.mvcc.current_revision();
            if !catch_up_from_disk(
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
                                // Idempotent deduplication across the disk -> broadcast handoff!
                                if batch.revision <= last_sent_rev {
                                    continue;
                                }
                                // If any intermediate revision was missed, catch up via `REV_INDEX`.
                                if batch.revision > last_sent_rev + 1 {
                                    let head = hub.mvcc.current_revision();
                                    if !catch_up_from_disk(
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

                                let filtered = filter_events(&batch.events, &req);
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
                                // Re-subscribe BEFORE reading `current_revision()` so no new gap
                                // can open while we replay from `REV_INDEX` on disk!
                                live_rx = hub.tx.subscribe();
                                let head = hub.mvcc.current_revision();
                                if !catch_up_from_disk(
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

async fn catch_up_from_disk<F>(
    mvcc: &RedbMvccEngine,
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
    if *last_sent_rev >= target_rev {
        return true;
    }
    let start = last_sent_rev.saturating_add(1);
    match mvcc.changes_in_revision_range(start, target_rev) {
        Ok(batches) => {
            for batch in batches {
                if batch.revision <= *last_sent_rev {
                    continue;
                }
                let filtered = filter_events(&batch.events, req);
                *last_sent_rev = batch.revision;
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
                        return false;
                    }
                }
            }
            if *last_sent_rev < target_rev {
                *last_sent_rev = target_rev;
            }
            true
        }
        Err(StorageError::Compacted { compact_revision }) => {
            let _ = out_tx
                .send(make_compacted_cancel(
                    make_hdr(mvcc.current_revision()),
                    watch_id,
                    compact_revision,
                ))
                .await;
            false
        }
        Err(_) => false,
    }
}

fn filter_events(events: &[WatchEvent], req: &WatchCreateRequest) -> Vec<WatchEvent> {
    events
        .iter()
        .filter(|event| {
            let excluded = match event.kind {
                WatchEventKind::Put => req.filters.no_put,
                WatchEventKind::Delete => req.filters.no_delete,
            };
            !excluded && key_in_range(&event.kv.key, &req.key, &req.range_end)
        })
        .map(|event| WatchEvent {
            kind: event.kind,
            kv: event.kv.clone(),
            prev_kv: if req.prev_kv {
                event.prev_kv.clone()
            } else {
                None
            },
        })
        .collect()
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
