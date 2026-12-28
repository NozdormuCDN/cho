use super::*;
use crate::proto::PutRequest;
use crate::raft::tests::single_node;
use crate::storage::wal::IoFault;

#[tokio::test]
async fn follower_persistence_failures_cannot_acknowledge_votes_or_appends() {
    use crate::raft::log::{Entry, Vote, id};
    use crate::raft::{bind_tuned_peer_udp_socket, tests::test_tls_material};
    use crate::storage::MvccConfig;
    use openraft::entry::RaftEntry;
    use openraft::raft::{AppendEntriesRequest, VoteRequest};

    for cut in ["vote", "append", "commit"] {
        for fault in [IoFault::Write, IoFault::Short(19), IoFault::Sync] {
            let dir = tempfile::tempdir().unwrap();
            let wal =
                Arc::new(RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap());
            let db = Arc::new(
                MvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default())
                    .unwrap(),
            );
            let node = RaftNode::start(
                RaftConfig {
                    join_as_learner: true,
                    cluster_id: 42,
                    ..RaftConfig::default()
                },
                wal.clone(),
                db.clone(),
                Arc::default(),
                &test_tls_material(),
                bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(),
            )
            .await
            .unwrap();
            let req = |length: usize, commit: bool| AppendEntriesRequest {
                vote: Vote::new_committed(2, 5),
                prev_log_id: commit.then(|| id(2, 0)),
                entries: vec![Entry::new_blank(id(2, 0)); length],
                leader_commit: commit.then(|| id(2, 0)),
            };
            if cut != "vote" {
                node.consensus
                    .append_entries(req(usize::from(cut == "commit"), false))
                    .await
                    .unwrap()
                    .unwrap();
            }
            let prior = wal.hard_state();
            *wal.next_io.lock() = Some(fault);
            match cut {
                "vote" => assert!(
                    node.consensus
                        .vote(VoteRequest::new(Vote::new(2, 5), None))
                        .await
                        .is_err()
                ),
                "append" => assert!(node.consensus.append_entries(req(1, false)).await.is_err()),
                "commit" => {
                    let _ = node.consensus.append_entries(req(0, true)).await;
                }
                _ => unreachable!(),
            }
            tokio::time::timeout(Duration::from_secs(2), node.stopping())
                .await
                .unwrap();
            assert_eq!(wal.hard_state(), prior);
            assert_eq!(db.applied_position(), (0, 0));
            assert!(node.shutdown().await.is_err());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn proposal_acknowledgement_requires_a_durable_log_and_application() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir).await;
    let barrier = Arc::new(std::sync::Barrier::new(2));
    *node.wal.next_io.lock() = Some(IoFault::Pause(barrier.clone()));
    let worker = node.clone();
    let request = tokio::spawn(async move {
        worker
            .propose_command(RaftCommand::Put(PutRequest::new(b"a".to_vec(), vec![1])))
            .await
    });
    let before = node.wal.hard_state();
    barrier.wait();
    let observed = (
        request.is_finished(),
        node.wal.hard_state(),
        node.mvcc().current_revision(),
    );
    barrier.wait();
    assert_eq!(observed, (false, before, 1));
    assert!(matches!(request.await.unwrap(), Ok(AppliedOutcome::Put(_))));
    assert_eq!(node.mvcc().applied_position().0, before.commit_index() + 1);
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn persistence_failure_aborts_waiters_and_prevents_later_writes() {
    for fault in [IoFault::Write, IoFault::Short(19), IoFault::Sync] {
        let dir = tempfile::tempdir().unwrap();
        let node = single_node(&dir).await;
        *node.wal.next_io.lock() = Some(fault);
        let mut waiters = tokio::task::JoinSet::new();
        for n in 0..32 {
            let worker = node.clone();
            waiters.spawn(async move {
                worker
                    .propose_command(RaftCommand::Put(PutRequest::new(vec![n], vec![1])))
                    .await
            });
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(result) = waiters.join_next().await {
                assert!(result.unwrap().is_err());
            }
            node.stopping().await;
        })
        .await
        .unwrap();
        assert_eq!(node.mvcc().current_revision(), 1);
        assert!(
            node.propose_command(RaftCommand::Put(PutRequest::new(vec![1], vec![2])))
                .await
                .is_err()
        );
        assert!(node.shutdown().await.is_err());
    }
}

#[tokio::test]
async fn a_delayed_read_barrier_cannot_survive_a_term_change() {
    use crate::raft::log::Vote;
    use futures_util::FutureExt;
    use openraft::raft::AppendEntriesRequest;
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir).await;
    let term = node.current_term();
    let mut delayed = std::pin::pin!(node.confirm_read_index());
    assert!(delayed.as_mut().now_or_never().is_none());
    node.confirm_read_index().await.unwrap();
    let last = node.wal.hard_state().committed;
    node.consensus
        .append_entries(AppendEntriesRequest {
            vote: Vote::new_committed(term + 1, 2),
            prev_log_id: last,
            entries: vec![],
            leader_commit: last,
        })
        .await
        .unwrap()
        .unwrap();
    assert!(node.current_term() > term);
    assert!(delayed.await.is_err());
    node.shutdown().await.unwrap();
}
