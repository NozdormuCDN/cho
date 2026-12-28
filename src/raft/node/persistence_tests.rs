use super::*;
use crate::proto::PutRequest;
use crate::raft::tests::single_node;
use crate::storage::wal::IoFault;

fn put() -> RaftCommand {
    RaftCommand::Put(PutRequest::new(vec![1], vec![2]))
}

fn append(indices: &[u64], commit: u64) -> AppendEntriesReq {
    AppendEntriesReq {
        term: 2,
        leader_id: 2,
        leader_client_urls: Vec::new(),
        prev_log_index: 0,
        prev_log_term: 0,
        entries: indices
            .iter()
            .map(|&index| ReplicatedEntry {
                index,
                term: 2,
                payload: postcard::to_stdvec(&put()).unwrap(),
            })
            .collect(),
        leader_commit: commit,
    }
}

#[derive(Clone, Copy, Debug)]
enum Cut {
    Vote,
    SelfVote,
    StepDown,
    ReadPing,
    LogConflict,
    Snapshot,
    Noop,
    Proposal,
    Follower,
    Commit,
}

const CUTS: [Cut; 10] = [
    Cut::Vote,
    Cut::SelfVote,
    Cut::StepDown,
    Cut::ReadPing,
    Cut::LogConflict,
    Cut::Snapshot,
    Cut::Noop,
    Cut::Proposal,
    Cut::Follower,
    Cut::Commit,
];

impl Cut {
    fn prepare(self, node: &RaftNode) {
        match self {
            Self::Noop => node.core.lock().role = RaftRole::Candidate,
            Self::SelfVote => {
                let mut core = node.core.lock();
                core.role = RaftRole::Follower;
                core.election_deadline = Instant::now();
            }
            Self::Follower => node.step_down_if_higher_term(2),
            Self::Commit => {
                let entry = WalLogEntry {
                    index: 1,
                    term: 1,
                    payload: postcard::to_stdvec(&put()).unwrap(),
                };
                node.wal.append_and_sync(&[entry], None).unwrap();
                node.core.lock().match_index.insert(1, 1);
            }
            _ => {}
        }
    }

    async fn acknowledged(self, node: &Arc<RaftNode>) -> bool {
        match self {
            Self::Vote => {
                node.on_vote_req(VoteReq {
                    term: 2,
                    candidate_id: 2,
                    last_log_index: 0,
                    last_log_term: 0,
                    pre_vote: false,
                })
                .vote_granted
            }
            Self::SelfVote => {
                node.run_election().await;
                node.is_leader()
            }
            Self::StepDown => {
                node.step_down_if_higher_term(2);
                node.current_term() == 2
            }
            Self::ReadPing => matches!(
                node.on_read_quorum_ping(2, 2, 9, 0),
                PeerRpcResponse::ReadQuorumAck { ok: true, .. }
            ),
            Self::LogConflict => {
                node.on_append_entries(&AppendEntriesReq {
                    prev_log_index: 8,
                    prev_log_term: 1,
                    ..append(&[], 0)
                })
                .success
            }
            Self::Snapshot => {
                node.on_install_snapshot_chunk(&SnapshotChunkReq {
                    term: 2,
                    leader_id: 2,
                    last_included_index: 1,
                    last_included_term: 1,
                    offset: 0,
                    data: vec![1],
                    done: false,
                })
                .accepted
            }
            Self::Noop => {
                node.become_leader(1, &[]);
                node.is_leader()
            }
            Self::Proposal => node.propose_command(put()).await.is_ok(),
            Self::Follower => node.on_append_entries(&append(&[1], 1)).success,
            Self::Commit => {
                node.advance_leader_commit_index();
                node.core.lock().commit_index != 0
            }
        }
    }
}

#[tokio::test]
async fn persistence_fault_matrix_rejects_progress_and_preserves_durable_prefix() {
    for cut in CUTS {
        for fault in [IoFault::Write, IoFault::Short(19), IoFault::Sync] {
            let dir = tempfile::tempdir().unwrap();
            let node = single_node(&dir);
            cut.prepare(&node);
            let state = node.wal.hard_state();
            let uncertain = matches!(fault, IoFault::Sync);
            let context = format!("{cut:?} {fault:?} after {state:?}");
            let (tx, rx) = oneshot::channel();
            node.core.lock().waiters.insert(9, tx);
            *node.wal.next_io.lock() = Some(fault);
            assert!(!cut.acknowledged(&node).await, "{context}");
            assert_eq!(node.wal.hard_state(), state, "{context}");
            assert_eq!(node.core.lock().commit_index, 0, "{context}");
            assert_eq!(node.mvcc.current_revision(), 1, "{context}");
            assert!(*node.shutdown_tx.borrow(), "{context}");
            assert!(rx.await.unwrap().is_err(), "{context}");
            assert!(node.propose_command(put()).await.is_err());
            let mut get = RangeRequest::point(vec![1]);
            get.serializable = true;
            assert!(node.linearizable_or_serializable_range(get).await.is_err());
            assert!(node.shutdown().await.is_err(), "{context}");
            drop(node);
            let wal = RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap();
            let recovered = wal.hard_state();
            if !uncertain {
                assert_eq!(recovered, state, "{context}");
            }
            if recovered.term == state.term {
                assert_eq!(recovered.voted_for, state.voted_for);
            }
            assert!(recovered.term >= state.term);
            assert!(recovered.commit_index <= wal.last_index_and_term().0);
            let changed = recovered.commit_index == 1 && !matches!(cut, Cut::Noop);
            drop(wal);
            let node = single_node(&dir);
            assert_eq!(
                node.mvcc.current_revision(),
                if changed { 2 } else { 1 },
                "{context}"
            );
            assert_eq!(
                node.mvcc.applied_position().0,
                recovered.commit_index,
                "{context}"
            );
            node.shutdown().await.unwrap();
        }
    }
}

#[tokio::test]
async fn persistence_append_commits_only_the_matching_prefix_and_rejects_gaps() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir);
    assert!(node.on_append_entries(&append(&[1, 2, 3], 0)).success);
    assert!(node.on_append_entries(&append(&[1], 3)).success);
    assert_eq!(node.wal.hard_state().commit_index, 1);
    assert!(!node.on_append_entries(&append(&[1, 3], 3)).success);
    let mut conflict = append(&[1, 2, 3], 3);
    conflict.term = 3;
    conflict.entries[1].term = 3;
    conflict.entries[2].term = 3;
    assert!(node.on_append_entries(&conflict).success);
    assert_eq!(node.wal.term_of(2), Some(3));
    conflict.entries[0].term = 3;
    assert!(!node.on_append_entries(&conflict).success);
    assert_eq!(node.wal.term_of(1), Some(2));
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn persistence_delayed_updates_remain_private_until_sync() {
    for cut in CUTS {
        let dir = tempfile::tempdir().unwrap();
        let node = single_node(&dir);
        cut.prepare(&node);
        let before = node.wal.hard_state();
        let tip = node.wal.last_index_and_term();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        *node.wal.next_io.lock() = Some(IoFault::Pause(barrier.clone()));
        let other = node.clone();
        let observer = std::thread::spawn(move || {
            barrier.wait();
            let state = (
                other.current_term(),
                other.wal.hard_state(),
                other.wal.last_index_and_term(),
                other.mvcc.current_revision(),
            );
            barrier.wait();
            state
        });
        let granted = cut.acknowledged(&node).await;
        assert_eq!(
            observer.join().unwrap(),
            (before.term, before, tip, 1),
            "{cut:?}"
        );
        assert_eq!(granted, !matches!(cut, Cut::LogConflict), "{cut:?}");
        node.shutdown().await.unwrap();
        let final_state = node.wal.hard_state();
        assert_eq!(node.mvcc.applied_position().0, final_state.commit_index);
        drop(node);
        let wal = RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap();
        assert_eq!(wal.hard_state(), final_state);
    }
}

#[tokio::test]
async fn persistence_fatal_apply_failure_fails_later_waiters() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir);
    let mut request = append(&[1, 2], 2);
    request.entries[0].payload.clear();
    assert!(node.on_append_entries(&request).success);
    let (tx, rx) = oneshot::channel();
    node.core.lock().waiters.insert(2, tx);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), rx)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert_eq!(node.mvcc.applied_position().0, 0);
    assert!(node.shutdown().await.is_err());
}
