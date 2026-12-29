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

    for cut in ["vote", "append"] {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follower_commit_waits_for_pending_log_flush_before_apply() {
    use crate::raft::log::{Entry, Vote, id};
    use crate::raft::{bind_tuned_peer_udp_socket, tests::test_tls_material};
    use crate::storage::MvccConfig;
    use openraft::entry::RaftEntry;
    use openraft::raft::AppendEntriesRequest;

    let dir = tempfile::tempdir().unwrap();
    let wal = Arc::new(RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap());
    let db = Arc::new(
        MvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap(),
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
    let barrier = Arc::new(std::sync::Barrier::new(2));
    *wal.next_io.lock() = Some(IoFault::Pause(barrier.clone()));
    let consensus = node.consensus.clone();
    let append = tokio::spawn(async move {
        consensus
            .append_entries(AppendEntriesRequest {
                vote: Vote::new_committed(2, 5),
                prev_log_id: None,
                entries: vec![Entry::new_blank(id(2, 0))],
                leader_commit: None,
            })
            .await
    });
    barrier.wait();
    let consensus = node.consensus.clone();
    let commit = tokio::spawn(async move {
        consensus
            .append_entries(AppendEntriesRequest {
                vote: Vote::new_committed(2, 5),
                prev_log_id: Some(id(2, 0)),
                entries: vec![],
                leader_commit: Some(id(2, 0)),
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(db.applied_position(), (0, 0));
    barrier.wait();
    assert!(append.await.unwrap().unwrap().is_ok());
    assert!(commit.await.unwrap().unwrap().is_ok());
    tokio::time::timeout(Duration::from_secs(2), async {
        while db.applied_position().0 == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(db.applied_position().0, 1);
    node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn proposal_acknowledgement_requires_a_durable_log_and_application() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir).await;
    let barrier = Arc::new(std::sync::Barrier::new(2));
    *node.wal.next_io.lock() = Some(IoFault::Pause(barrier.clone()));
    let worker = node.clone();
    let applied_before = node.mvcc().applied_position().0;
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
    assert_eq!(node.mvcc().applied_position().0, applied_before + 1);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_confirmation_cannot_survive_a_term_change() {
    use crate::raft::log::Vote;
    use crate::raft::tests::{test_tls_material, two_node_cluster};
    use futures_util::FutureExt;
    use openraft::raft::AppendEntriesRequest;

    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let tls = test_tls_material();
    let [node1, node2] = two_node_cluster(&dirs, &tls).await;
    let (leader, follower) = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if node1.is_leader() {
                break (node1.clone(), node2.clone());
            }
            if node2.is_leader() {
                break (node2.clone(), node1.clone());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    follower.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(leader.is_leader());
    let term = leader.current_term();
    let mut delayed = std::pin::pin!(leader.confirm_read_index());
    assert!(delayed.as_mut().now_or_never().is_none());
    tokio::time::sleep(Duration::from_millis(20)).await;
    let last = leader.mvcc().applied_state().0;
    leader
        .consensus
        .append_entries(AppendEntriesRequest {
            vote: Vote::new_committed(term + 1, 2),
            prev_log_id: last,
            entries: vec![],
            leader_commit: last,
        })
        .await
        .unwrap()
        .unwrap();
    assert!(leader.current_term() > term);
    assert!(delayed.await.is_err());
    assert!(leader.confirm_read_index().await.is_err());
    leader.shutdown().await.unwrap();
}

#[tokio::test]
async fn uncommitted_durable_tail_quarantines_local_reads_until_recovery() {
    use crate::raft::log::{Entry, id};
    use crate::raft::{bind_tuned_peer_udp_socket, tests::test_tls_material};
    use crate::storage::{MvccConfig, WalLogEntry};
    use openraft::entry::RaftEntry;

    let dir = tempfile::tempdir().unwrap();
    let wal = Arc::new(RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap());
    let entry = Entry::new_blank(id(1, 0));
    let payload = postcard::to_stdvec(&entry.payload).unwrap();
    wal.append_and_sync(
        &[WalLogEntry {
            index: 1,
            term: 1,
            payload,
        }],
        None,
    )
    .unwrap();
    let db = Arc::new(
        MvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap(),
    );
    let node = RaftNode::start(
        RaftConfig {
            join_as_learner: true,
            cluster_id: 42,
            ..RaftConfig::default()
        },
        wal,
        db,
        Arc::default(),
        &test_tls_material(),
        bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(),
    )
    .await
    .unwrap();
    let read = node
        .execute_fast(
            ChoFastRequest::Range(RangeRequest {
                serializable: true,
                ..RangeRequest::point(b"k".to_vec())
            }),
            false,
        )
        .await;
    assert!(matches!(
        read,
        ChoFastResponse::Error(ChoWireError::Unavailable(_))
    ));
    assert!(matches!(
        node.linearizable_or_serializable_range(RangeRequest {
            serializable: true,
            ..RangeRequest::point(b"k".to_vec())
        })
        .await,
        Err(ChoWireError::Unavailable(_))
    ));
    assert!(matches!(
        node.subscribe_watch(WatchCreateRequest::default()),
        Err(ChoWireError::Unavailable(_))
    ));
    assert!(matches!(
        node.export_snapshot_bytes(),
        Err(ChoWireError::Unavailable(_))
    ));
    assert!(matches!(
        node.execute_fast(ChoFastRequest::Snapshot, false).await,
        ChoFastResponse::Error(ChoWireError::Unavailable(_))
    ));
    assert!(matches!(
        node.execute_fast(ChoFastRequest::Status, false).await,
        ChoFastResponse::Status(_)
    ));
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn clean_shutdown_restarts_ready_without_quorum() {
    let dir = tempfile::tempdir().unwrap();
    {
        let node = single_node(&dir).await;
        let _ = node
            .execute_fast(
                ChoFastRequest::Put(PutRequest::new(b"k".to_vec(), b"v".to_vec())),
                false,
            )
            .await;
        node.shutdown().await.unwrap();
    }
    let node = single_node(&dir).await;
    let response = node
        .execute_fast(
            ChoFastRequest::Range(RangeRequest {
                serializable: true,
                ..RangeRequest::point(b"k".to_vec())
            }),
            false,
        )
        .await;
    assert!(
        matches!(response, ChoFastResponse::Range(resp) if resp.count == 1 && resp.kvs[0].value == b"v")
    );
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn durable_log_tail_beyond_commit_recovers_before_serving_reads() {
    use crate::raft::log::{Entry, id};
    use crate::raft::{bind_tuned_peer_udp_socket, tests::test_tls_material};
    use crate::storage::{MvccConfig, WalLogEntry};
    use openraft::entry::EntryPayload;

    let dir = tempfile::tempdir().unwrap();
    let (term, next) = {
        let node = single_node(&dir).await;
        let _ = node
            .execute_fast(
                ChoFastRequest::Put(PutRequest::new(b"a".to_vec(), b"1".to_vec())),
                false,
            )
            .await;
        let term = node.current_term();
        let (last_index, _) = node.wal.last_index_and_term();
        node.shutdown().await.unwrap();
        (term, last_index)
    };
    {
        let wal = RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap();
        let entry = Entry {
            log_id: id(term, next),
            payload: EntryPayload::Normal(RaftCommand::Put(PutRequest::new(
                b"b".to_vec(),
                b"2".to_vec(),
            ))),
        };
        wal.append_and_sync(
            &[WalLogEntry {
                index: next + 1,
                term,
                payload: postcard::to_stdvec(&entry.payload).unwrap(),
            }],
            None,
        )
        .unwrap();
    }
    let node = RaftNode::start(
        RaftConfig {
            cluster_id: 42,
            ..RaftConfig::default()
        },
        Arc::new(RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap()),
        Arc::new(
            MvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap(),
        ),
        Arc::default(),
        &test_tls_material(),
        bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(),
    )
    .await
    .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let ChoFastResponse::Range(response) = node
                .execute_fast(
                    ChoFastRequest::Range(RangeRequest {
                        serializable: true,
                        ..RangeRequest::point(b"b".to_vec())
                    }),
                    false,
                )
                .await
            {
                break response;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(response.count == 1 && response.kvs[0].value == b"2");
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn durable_commit_replays_before_local_reads_without_quorum() {
    use crate::proto::ClusterMember;
    use crate::raft::log::{Entry, Vote, id};
    use crate::raft::{bind_tuned_peer_udp_socket, tests::test_tls_material};
    use crate::storage::wal::WalHardState;
    use crate::storage::{MvccConfig, MvccEngine, RegionWal, WalLogEntry};
    use openraft::entry::EntryPayload;
    use std::collections::{BTreeMap, BTreeSet};

    let dir = tempfile::tempdir().unwrap();
    let members = (1..=3)
        .map(|id| {
            (
                id,
                ClusterMember {
                    id,
                    name: format!("n{id}"),
                    peer_urls: vec![format!("quic://127.0.0.1:{}", 24000 + id)],
                    client_urls: Vec::new(),
                    is_learner: false,
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    let membership = openraft::Membership::new(vec![BTreeSet::from([1, 2, 3])], members).unwrap();
    let entries = [
        EntryPayload::Membership(membership),
        EntryPayload::Normal(RaftCommand::Put(PutRequest::new(
            b"a".to_vec(),
            b"1".to_vec(),
        ))),
        EntryPayload::Normal(RaftCommand::Put(PutRequest::new(
            b"b".to_vec(),
            b"2".to_vec(),
        ))),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, payload)| Entry {
        log_id: id(1, index as u64),
        payload,
    })
    .map(|entry| WalLogEntry {
        index: entry.log_id.index + 1,
        term: entry.log_id.leader_id.term,
        payload: postcard::to_stdvec(&entry.payload).unwrap(),
    })
    .collect::<Vec<_>>();
    {
        let wal = RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap();
        wal.append_and_sync(
            &entries,
            Some(WalHardState {
                vote: Some(Vote::new_committed(1, 1)),
                committed: Some(id(1, 2)),
                purged: None,
            }),
        )
        .unwrap();
    }
    let node = RaftNode::start(
        RaftConfig {
            cluster_id: 42,
            election_timeout_min: Duration::from_secs(60),
            election_timeout_max: Duration::from_secs(120),
            ..RaftConfig::default()
        },
        Arc::new(RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap()),
        Arc::new(
            MvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap(),
        ),
        Arc::default(),
        &test_tls_material(),
        bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(),
    )
    .await
    .unwrap();
    let response = node
        .execute_fast(
            ChoFastRequest::Range(RangeRequest {
                serializable: true,
                ..RangeRequest::point(b"b".to_vec())
            }),
            false,
        )
        .await;
    assert!(
        matches!(response, ChoFastResponse::Range(resp) if resp.count == 1 && resp.kvs[0].value == b"2")
    );
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn applied_image_at_uncommitted_tail_still_quarantines_startup() {
    use crate::raft::log::{Entry, Vote, id};
    use crate::raft::{bind_tuned_peer_udp_socket, tests::test_tls_material};
    use crate::storage::wal::WalHardState;
    use crate::storage::{MvccConfig, MvccEngine, RegionWal, WalLogEntry};
    use openraft::entry::RaftEntry;

    let dir = tempfile::tempdir().unwrap();
    {
        let wal = RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap();
        let entries =
            [Entry::new_blank(id(1, 0)), Entry::new_blank(id(1, 1))].map(|entry| WalLogEntry {
                index: entry.log_id.index + 1,
                term: entry.log_id.leader_id.term,
                payload: postcard::to_stdvec(&entry.payload).unwrap(),
            });
        wal.append_and_sync(
            &entries,
            Some(WalHardState {
                vote: Some(Vote::new_committed(1, 1)),
                committed: Some(id(1, 0)),
                purged: None,
            }),
        )
        .unwrap();
    }
    {
        let db =
            MvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap();
        db.apply_meta_only(2, 1, None).unwrap();
        assert_eq!(db.flush_durable().unwrap(), 2);
    }

    let wal = Arc::new(RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap());
    let db = Arc::new(
        MvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap(),
    );
    assert_eq!(db.applied_position(), (2, 1));
    assert_eq!(wal.last_index_and_term(), (2, 1));
    assert_eq!(wal.hard_state().durable_position(), (1, 1));
    let node = RaftNode::start(
        RaftConfig {
            join_as_learner: true,
            cluster_id: 42,
            ..RaftConfig::default()
        },
        wal,
        db,
        Arc::default(),
        &test_tls_material(),
        bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(),
    )
    .await
    .unwrap();
    assert!(matches!(
        node.execute_fast(
            ChoFastRequest::Range(RangeRequest {
                serializable: true,
                ..RangeRequest::point(b"k".to_vec())
            }),
            false,
        )
        .await,
        ChoFastResponse::Error(ChoWireError::Unavailable(_))
    ));
    assert!(matches!(
        node.execute_fast(ChoFastRequest::Status, false).await,
        ChoFastResponse::Status(_)
    ));
    assert!(node.shutdown().await.is_err());
}
