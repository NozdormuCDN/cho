use super::RaftCommand;
use super::log::{Entry, LogStore, RaftTypes, Vote, id};
use crate::proto::PutRequest;
use crate::storage::{RegionWal, wal::IoFault};
use openraft::RaftLogReader;
use openraft::entry::EntryPayload;
use openraft::entry::RaftEntry;
use openraft::storage::{IOFlushed, RaftLogStorage};
use openraft::type_config::TypeConfigExt;
use std::sync::{Arc, Barrier};

#[tokio::test]
async fn shutdown_waits_for_pending_wal_callbacks() {
    let dir = tempfile::tempdir().unwrap();
    let wal = Arc::new(RegionWal::open(dir.path(), 4096, Arc::default()).unwrap());
    let mut store = LogStore::open(wal.clone()).unwrap();
    let mut drained = store.drained.clone();
    let barrier = Arc::new(Barrier::new(2));
    *wal.next_io.lock() = Some(IoFault::Pause(barrier.clone()));
    let (tx, rx) = RaftTypes::oneshot();
    store
        .append([Entry::new_blank(id(1, 0))], IOFlushed::signal(tx))
        .await
        .unwrap();
    barrier.wait();
    drop(store);
    let pending = !*drained.borrow();
    barrier.wait();
    assert!(pending);
    drained.wait_for(|&done| done).await.unwrap();
    rx.await.unwrap().unwrap();
    assert_eq!(wal.last_index_and_term(), (1, 1));
}

#[tokio::test]
async fn replication_limits_large_entries_without_shortening_application_reads() {
    let dir = tempfile::tempdir().unwrap();
    let mut log = LogStore::open(Arc::new(
        RegionWal::open(dir.path(), 1 << 23, Arc::default()).unwrap(),
    ))
    .unwrap();
    let mut reader = log.get_log_reader().await;
    let entries = (0..3).map(|index| Entry {
        log_id: id(1, index),
        payload: EntryPayload::Normal(RaftCommand::Put(PutRequest::new(
            vec![0],
            vec![7; 1_200_000],
        ))),
    });
    log.append(entries, IOFlushed::noop()).await.unwrap();
    assert_eq!(reader.limited_get_log_entries(0, 3).await.unwrap().len(), 1);
    log.save_committed(Some(id(1, 2))).await.unwrap();
    assert_eq!(reader.limited_get_log_entries(1, 3).await.unwrap().len(), 1);
    assert_eq!(reader.try_get_log_entries(..).await.unwrap().len(), 3);
}

#[test]
fn small_replication_read_completes_without_a_blocking_worker() {
    use std::sync::mpsc;
    use std::time::Duration;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let mut store = LogStore::open(Arc::new(
            RegionWal::open(dir.path(), 4096, Arc::default()).unwrap(),
        ))
        .unwrap();
        let (tx, rx) = RaftTypes::oneshot();
        store
            .append(
                [Entry {
                    log_id: id(1, 0),
                    payload: EntryPayload::Normal(RaftCommand::Put(PutRequest::new(
                        b"key".to_vec(),
                        vec![7; 256],
                    ))),
                }],
                IOFlushed::signal(tx),
            )
            .await
            .unwrap();
        rx.await.unwrap().unwrap();
        let mut reader = store.get_log_reader().await;

        let (occupied_tx, occupied_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            occupied_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        occupied_rx.recv().unwrap();

        let result =
            tokio::time::timeout(Duration::from_secs(1), reader.limited_get_log_entries(0, 1))
                .await;

        release_tx.send(()).unwrap();
        blocker.await.unwrap();
        let entries = result
            .expect("small replication read blocked on the blocking pool")
            .unwrap();
        assert_eq!(entries.len(), 1);
    });
}

#[tokio::test]
async fn commit_watermark_reuses_the_next_wal_sync() {
    use crate::storage::ChoCongestionController;
    let dir = tempfile::tempdir().unwrap();
    let congestion = Arc::new(ChoCongestionController::default());
    let wal = Arc::new(RegionWal::open(dir.path(), 4096, congestion.clone()).unwrap());
    let mut store = LogStore::open(wal.clone()).unwrap();
    let start = congestion.io_samples();
    let (tx, rx) = RaftTypes::oneshot();
    store
        .append([Entry::new_blank(id(1, 0))], IOFlushed::signal(tx))
        .await
        .unwrap();
    rx.await.unwrap().unwrap();
    assert_eq!(congestion.io_samples(), start + 1);
    store.save_committed(Some(id(1, 0))).await.unwrap();
    assert_eq!(congestion.io_samples(), start + 1);
    assert_eq!(store.read_committed().await.unwrap(), Some(id(1, 0)));
    assert_eq!(wal.hard_state().committed, None);
    let (tx, rx) = RaftTypes::oneshot();
    store
        .append([Entry::new_blank(id(1, 1))], IOFlushed::signal(tx))
        .await
        .unwrap();
    rx.await.unwrap().unwrap();
    assert_eq!(congestion.io_samples(), start + 2);
    assert_eq!(wal.hard_state().committed, Some(id(1, 0)));
    store.save_committed(Some(id(1, 1))).await.unwrap();
    assert_eq!(congestion.io_samples(), start + 2);
    assert_eq!(store.read_committed().await.unwrap(), Some(id(1, 1)));
    assert_eq!(wal.hard_state().committed, Some(id(1, 0)));
    wal.flush_and_sync().unwrap();
    assert_eq!(congestion.io_samples(), start + 3);
    assert_eq!(wal.hard_state().committed, Some(id(1, 1)));
    drop(store);
    drop(wal);
    let mut recovered = LogStore::open(Arc::new(
        RegionWal::open(dir.path(), 4096, Arc::default()).unwrap(),
    ))
    .unwrap();
    assert_eq!(recovered.read_committed().await.unwrap(), Some(id(1, 1)));
}

#[tokio::test]
async fn commit_waits_for_existing_log_flush_and_blocks_truncation() {
    use futures_util::FutureExt;
    let dir = tempfile::tempdir().unwrap();
    let wal = Arc::new(RegionWal::open(dir.path(), 4096, Arc::default()).unwrap());
    let mut store = LogStore::open(wal.clone()).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    *wal.next_io.lock() = Some(IoFault::Pause(barrier.clone()));
    let (tx, rx) = RaftTypes::oneshot();
    store
        .append(
            [Entry::new_blank(id(1, 0)), Entry::new_blank(id(1, 1))],
            IOFlushed::signal(tx),
        )
        .await
        .unwrap();
    barrier.wait();
    let mut committed = Box::pin(store.save_committed(Some(id(1, 1))));
    assert!(committed.as_mut().now_or_never().is_none());
    barrier.wait();
    rx.await.unwrap().unwrap();
    committed.await.unwrap();
    assert_eq!(store.read_committed().await.unwrap(), Some(id(1, 1)));
    assert_eq!(wal.hard_state().committed, None);
    assert!(store.truncate_after(Some(id(1, 0))).await.is_err());
    assert_eq!(wal.hard_state().committed, None);
    let (tx, rx) = RaftTypes::oneshot();
    store
        .append([Entry::new_blank(id(1, 2))], IOFlushed::signal(tx))
        .await
        .unwrap();
    rx.await.unwrap().unwrap();
    assert_eq!(wal.hard_state().committed, Some(id(1, 1)));
    assert!(store.truncate_after(Some(id(1, 1))).await.is_ok());
    assert_eq!(wal.last_index_and_term(), (2, 1));
}

#[tokio::test]
async fn commit_validation_and_purge_respect_the_log_watermarks() {
    let dir = tempfile::tempdir().unwrap();
    let wal = Arc::new(RegionWal::open(dir.path(), 4096, Arc::default()).unwrap());
    let mut store = LogStore::open(wal.clone()).unwrap();
    let (tx, rx) = RaftTypes::oneshot();
    store
        .append(
            [Entry::new_blank(id(1, 0)), Entry::new_blank(id(1, 1))],
            IOFlushed::signal(tx),
        )
        .await
        .unwrap();
    rx.await.unwrap().unwrap();
    assert!(store.save_committed(Some(id(1, 2))).await.is_err());
    assert!(store.save_committed(Some(id(2, 1))).await.is_err());
    store.save_committed(Some(id(1, 0))).await.unwrap();
    assert!(store.truncate_after(None).await.is_err());
    assert!(store.truncate_after(Some(id(1, 0))).await.is_ok());
    store.purge(id(1, 0)).await.unwrap();
    assert_eq!(wal.hard_state().committed, Some(id(1, 0)));
    assert_eq!(wal.hard_state().purged, Some(id(1, 0)));
    assert_eq!(wal.last_index_and_term(), (1, 1));
}

#[tokio::test]
async fn installed_snapshot_authorizes_purge_ahead_of_saved_commit() {
    let dir = tempfile::tempdir().unwrap();
    let wal = Arc::new(RegionWal::open(dir.path(), 4096, Arc::default()).unwrap());
    let mut store = LogStore::open(wal.clone()).unwrap();
    let (tx, rx) = RaftTypes::oneshot();
    store
        .append(
            [Entry::new_blank(id(1, 0)), Entry::new_blank(id(1, 1))],
            IOFlushed::signal(tx),
        )
        .await
        .unwrap();
    rx.await.unwrap().unwrap();
    store.save_committed(Some(id(1, 0))).await.unwrap();
    store.purge(id(1, 1)).await.unwrap();
    assert_eq!(wal.hard_state().committed, Some(id(1, 0)));
    assert_eq!(wal.hard_state().purged, Some(id(1, 1)));
    assert_eq!(wal.last_index_and_term(), (2, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flush_completion_only_marks_the_batch_it_synced() {
    let dir = tempfile::tempdir().unwrap();
    let wal = Arc::new(RegionWal::open(dir.path(), 4096, Arc::default()).unwrap());
    let mut store = LogStore::open(wal.clone()).unwrap();
    let first = Arc::new(Barrier::new(2));
    let second = Arc::new(Barrier::new(2));
    *wal.next_io.lock() = Some(IoFault::Pause(first.clone()));
    let (tx1, rx1) = RaftTypes::oneshot();
    store
        .append([Entry::new_blank(id(1, 0))], IOFlushed::signal(tx1))
        .await
        .unwrap();
    first.wait();
    *wal.next_io.lock() = Some(IoFault::Pause(second.clone()));
    let (tx2, rx2) = RaftTypes::oneshot();
    store
        .append([Entry::new_blank(id(1, 1))], IOFlushed::signal(tx2))
        .await
        .unwrap();
    first.wait();
    rx1.await.unwrap().unwrap();
    second.wait();
    assert_eq!(
        store.progress(),
        (Some(id(1, 1)), Some(id(1, 1)), Some(id(1, 0)))
    );
    second.wait();
    rx2.await.unwrap().unwrap();
    assert_eq!(
        store.progress(),
        (Some(id(1, 1)), Some(id(1, 1)), Some(id(1, 1)))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_entries_are_readable_before_their_durable_callback() {
    let dir = tempfile::tempdir().unwrap();
    let wal = Arc::new(RegionWal::open(dir.path(), 4096, Arc::default()).unwrap());
    let mut store = LogStore::open(wal.clone()).unwrap();
    let mut reader = store.get_log_reader().await;
    let barrier = Arc::new(Barrier::new(2));
    *wal.next_io.lock() = Some(IoFault::Pause(barrier.clone()));
    let (tx, rx) = RaftTypes::oneshot();
    let entries = [Entry::new_blank(id(1, 0)), Entry::new_blank(id(1, 1))];
    store
        .append(entries.clone(), IOFlushed::signal(tx))
        .await
        .unwrap();
    barrier.wait();
    let visible = reader.try_get_log_entries(..).await;
    let progress = store.progress();
    let persisted = wal.last_index_and_term();
    barrier.wait();
    assert_eq!(visible.unwrap(), entries);
    assert_eq!(progress, (Some(id(1, 1)), Some(id(1, 1)), None));
    assert_eq!(persisted, (0, 0));
    rx.await.unwrap().unwrap();
    assert_eq!(store.progress().2, Some(id(1, 1)));
    assert!(
        store
            .append([Entry::new_blank(id(2, 3))], IOFlushed::noop())
            .await
            .is_err()
    );
    assert_eq!(reader.try_get_log_entries(..).await.unwrap(), entries);
}

#[tokio::test]
async fn votes_commit_and_purge_survive_rotation_and_suffix_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let open = || {
        LogStore::open(Arc::new(
            RegionWal::open(dir.path(), 4096, Arc::default()).unwrap(),
        ))
        .unwrap()
    };
    let mut store = open();
    let vote = Vote::new_committed(1, 7);
    store.save_vote(&vote).await.unwrap();
    store
        .append(
            (0..300).map(|i| Entry::new_blank(id(1, i))),
            IOFlushed::noop(),
        )
        .await
        .unwrap();
    store.save_committed(Some(id(1, 297))).await.unwrap();
    store.purge(id(1, 296)).await.unwrap();
    store.truncate_after(Some(id(1, 297))).await.unwrap();
    store.save_vote(&Vote::new(2, 3)).await.unwrap();
    store
        .append([Entry::new_blank(id(2, 298))], IOFlushed::noop())
        .await
        .unwrap();
    store.save_vote(&Vote::new_committed(2, 3)).await.unwrap();
    drop(store);
    let mut store = open();
    assert_eq!(
        store.get_log_state().await.unwrap().last_purged_log_id,
        Some(id(1, 296))
    );
    assert_eq!(store.read_committed().await.unwrap(), Some(id(1, 297)));
    let mut reader = store.get_log_reader().await;
    assert_eq!(
        reader.read_vote().await.unwrap(),
        Some(Vote::new_committed(2, 3))
    );
    assert_eq!(
        reader.try_get_log_entries(..).await.unwrap(),
        [Entry::new_blank(id(1, 297)), Entry::new_blank(id(2, 298))]
    );
    assert!(store.truncate_after(Some(id(1, 296))).await.is_err());
}

#[tokio::test]
async fn failed_writes_fence_the_log_and_all_later_decisions() {
    for cut in ["vote", "leader", "append", "truncate", "purge"] {
        for fault in [IoFault::Write, IoFault::Short(19), IoFault::Sync] {
            let dir = tempfile::tempdir().unwrap();
            let open = || Arc::new(RegionWal::open(dir.path(), 4096, Arc::default()).unwrap());
            let wal = open();
            let mut store = LogStore::open(wal.clone()).unwrap();
            let vote = Vote::new_committed(3, 7);
            store.save_vote(&vote).await.unwrap();
            store
                .append(
                    (0..2).map(|i| Entry::new_blank(id(3, i))),
                    IOFlushed::noop(),
                )
                .await
                .unwrap();
            store.save_committed(Some(id(3, 0))).await.unwrap();
            wal.flush_and_sync().unwrap();
            if cut == "leader" {
                store.save_vote(&Vote::new(4, 8)).await.unwrap();
            }
            let prior = wal.hard_state();
            let uncertain = matches!(fault, IoFault::Sync);
            *wal.next_io.lock() = Some(fault);
            let result = match cut {
                "vote" => store.save_vote(&Vote::new(4, 8)).await,
                "leader" => store.save_vote(&Vote::new_committed(4, 8)).await,
                "append" => {
                    let (tx, rx) = RaftTypes::oneshot();
                    store
                        .append([Entry::new_blank(id(3, 2))], IOFlushed::signal(tx))
                        .await
                        .unwrap();
                    rx.await.unwrap()
                }
                "truncate" => store.truncate_after(Some(id(3, 0))).await,
                "purge" => store.purge(id(3, 0)).await,
                _ => unreachable!(),
            };
            assert!(result.is_err(), "{cut}");
            assert_eq!(wal.hard_state(), prior);
            assert!(store.save_vote(&Vote::new(5, 8)).await.is_err());
            drop(store);
            drop(wal);
            let mut store = LogStore::open(open()).unwrap();
            let committed = store.read_committed().await.unwrap().unwrap();
            assert_eq!(committed, id(3, 0));
            let mut reader = store.get_log_reader().await;
            let saved = reader.read_vote().await.unwrap();
            assert!(
                saved == prior.vote
                    || uncertain
                        && match cut {
                            "vote" => saved == Some(Vote::new(4, 8)),
                            "leader" => saved == Some(Vote::new_committed(4, 8)),
                            _ => false,
                        }
            );
            let first = reader.try_get_log_entries(0..=0).await.unwrap();
            assert!(!first.is_empty() || uncertain && cut == "purge");
        }
    }
}

#[tokio::test]
async fn queued_commit_and_append_share_one_sync_and_one_failure_boundary() {
    use crate::storage::ChoCongestionController;
    use futures_util::FutureExt;
    for cut in [
        None,
        Some(IoFault::Write),
        Some(IoFault::Short(19)),
        Some(IoFault::Sync),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let congestion = Arc::new(ChoCongestionController::default());
        let wal = Arc::new(RegionWal::open(dir.path(), 4096, congestion.clone()).unwrap());
        let mut store = LogStore::open(wal.clone()).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        *wal.next_io.lock() = Some(IoFault::Pause(barrier.clone()));
        let (first, done) = RaftTypes::oneshot();
        store
            .append([Entry::new_blank(id(1, 0))], IOFlushed::signal(first))
            .await
            .unwrap();
        barrier.wait();
        let fail = cut.is_some();
        let fully_written = matches!(cut, None | Some(IoFault::Sync));
        *wal.next_io.lock() = cut;
        let (second, appended) = RaftTypes::oneshot();
        store
            .append([Entry::new_blank(id(1, 1))], IOFlushed::signal(second))
            .await
            .unwrap();
        let mut committed = Box::pin(store.save_committed(Some(id(1, 1))));
        let early = committed.as_mut().now_or_never();
        barrier.wait();
        assert!(early.is_none());
        done.await.unwrap().unwrap();
        assert_eq!(appended.await.unwrap().is_err(), fail);
        assert_eq!(committed.await.is_err(), fail);
        assert_eq!(congestion.io_samples(), 2);
        assert_eq!(wal.hard_state().committed, None);
        assert_eq!(wal.last_index_and_term().0, if fail { 1 } else { 2 });
        if !fail {
            let (third, done) = RaftTypes::oneshot();
            store
                .append([Entry::new_blank(id(1, 2))], IOFlushed::signal(third))
                .await
                .unwrap();
            done.await.unwrap().unwrap();
            assert_eq!(congestion.io_samples(), 3);
            assert_eq!(wal.hard_state().committed, Some(id(1, 1)));
        }
        drop(store);
        drop(wal);
        let recovered = RegionWal::open(dir.path(), 4096, Arc::default()).unwrap();
        assert_eq!(
            recovered.hard_state().committed,
            (!fail).then_some(id(1, 1))
        );
        assert!(recovered.read_entry(1).unwrap().is_some());
        assert_eq!(recovered.read_entry(2).unwrap().is_some(), fully_written);
    }
}
