use super::*;
use crate::proto::PutRequest;
use crate::raft::tests::single_node;
use crate::storage::wal::IoFault;

async fn enqueue(
    node: &Arc<RaftNode>,
    count: usize,
) -> Vec<tokio::task::JoinHandle<Result<AppliedOutcome, ChoWireError>>> {
    let tasks: Vec<_> = (0..count)
        .map(|i| {
            let node = node.clone();
            tokio::spawn(async move {
                let put = PutRequest::new(i.to_be_bytes().to_vec(), vec![1]);
                node.propose_command(RaftCommand::Put(put)).await
            })
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(1), async {
        while node.proposal_queue.lock().items.len() < count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tasks
}

#[tokio::test]
async fn proposal_owner_skips_canceled_queue_entries_and_does_not_need_a_producer_to_flush() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir);
    let lock = node.proposal_flush_lock.lock().await;
    let mut tasks = enqueue(&node, 64).await;
    for task in tasks.drain(..32) {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    drop(lock);
    let mut revisions = Vec::new();
    for task in tasks {
        let AppliedOutcome::Put(result) = task.await.unwrap().unwrap() else {
            panic!()
        };
        revisions.push(result.header.revision);
    }
    revisions.sort_unstable();
    assert_eq!(revisions, (2..=33).collect::<Vec<_>>());
    assert_eq!(node.wal.hard_state().commit_index, 32);
    assert!(node.core.lock().waiters.is_empty());
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn proposal_stop_resolves_pending_requests_before_the_drain_lock_is_available() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir);
    let lock = node.proposal_flush_lock.lock().await;
    let tasks = enqueue(&node, 24).await;
    node.request_stop();
    for task in tasks {
        let result = tokio::time::timeout(Duration::from_millis(200), task)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err());
    }
    drop(lock);
    assert_eq!(node.wal.hard_state().commit_index, 0);
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn proposal_persistence_precedes_a_concurrent_higher_term() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir);
    let barrier = Arc::new(std::sync::Barrier::new(2));
    *node.wal.next_io.lock() = Some(IoFault::Pause(barrier.clone()));
    let other = node.clone();
    let change = std::thread::spawn(move || {
        barrier.wait();
        let before = other
            .core
            .try_lock()
            .map(|core| (core.commit_index, core.match_index.get(&1).copied()));
        let leader = other.clone();
        let vote = std::thread::spawn(move || leader.step_down_if_higher_term(7));
        barrier.wait();
        vote.join().unwrap();
        before
    });
    let result = node
        .propose_command(RaftCommand::Put(PutRequest::new(vec![5], vec![6])))
        .await;
    assert_eq!(change.join().unwrap(), Some((0, Some(0))));
    assert!(matches!(
        result,
        Ok(AppliedOutcome::Put(_)) | Err(ChoWireError::Unavailable(_))
    ));
    assert_eq!(
        node.wal.hard_state(),
        WalHardState {
            term: 7,
            voted_for: None,
            commit_index: 1
        }
    );
    node.shutdown().await.unwrap();
    drop(node);
    let node = single_node(&dir);
    assert_eq!(node.mvcc.current_revision(), 2);
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn proposal_queue_caps_count_and_admitted_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir);
    let lock = node.proposal_flush_lock.lock().await;
    let tasks = enqueue(&node, MAX_GROUP_COMMIT_BATCH).await;
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_millis(100),
            node.propose_command(RaftCommand::Noop)
        )
        .await,
        Ok(Err(ChoWireError::Unavailable(_)))
    ));
    node.request_stop();
    drop(lock);
    for task in tasks {
        assert!(task.await.unwrap().is_err());
    }
    node.shutdown().await.unwrap();
    let other = tempfile::tempdir().unwrap();
    let node = single_node(&other);
    let request = RaftCommand::Put(PutRequest::new(
        vec![3],
        vec![4; crate::proto::fast_rpc::DEFAULT_MAX_FAST_FRAME_BYTES],
    ));
    assert!(matches!(
        node.propose_command(request).await,
        Err(ChoWireError::InvalidArgument(_))
    ));
    node.shutdown().await.unwrap();
}
