use super::*;
use crate::proto::PutRequest;
use crate::raft::tests::single_node;
use std::time::Instant;

async fn grant(node: &RaftNode, ttl: i64) {
    node.propose_command(RaftCommand::LeaseGrant { id: 71, ttl })
        .await
        .unwrap();
}

async fn renew(node: &Arc<RaftNode>) -> ChoFastResponse {
    node.execute_fast(
        ChoFastRequest::LeaseKeepAlive(LeaseKeepAliveRequest { id: 71 }),
        false,
    )
    .await
}

#[tokio::test]
async fn lease_pending_expiry_cannot_be_renewed() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir).await;
    grant(&node, 30).await;
    assert!(matches!(
        renew(&node).await,
        ChoFastResponse::LeaseKeepAlive(_)
    ));
    node.machine
        .leases
        .lock()
        .timers
        .get_mut(&71)
        .unwrap()
        .closing = true;
    let response = renew(&node).await;
    assert!(matches!(
        response,
        ChoFastResponse::Error(ChoWireError::Unavailable(_))
    ));
    assert!(node.machine.leases.lock().timers[&71].closing);
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn lease_expiry_cannot_cross_an_id_regrant_or_successful_renewal() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir).await;
    grant(&node, 10).await;
    let grant_index = node.machine.leases.lock().timers[&71].grant_index;
    node.propose_command(RaftCommand::LeaseRevoke { id: 71 })
        .await
        .unwrap();
    grant(&node, 60).await;
    node.propose_command(RaftCommand::Put(PutRequest {
        key: b"attached".to_vec(),
        value: vec![3],
        lease: 71,
        ..PutRequest::default()
    }))
    .await
    .unwrap();
    let tip = node.wal.last_index_and_term();
    assert!(matches!(
        renew(&node).await,
        ChoFastResponse::LeaseKeepAlive(resp) if resp.ttl == 60
    ));
    assert!(
        node.propose_command(RaftCommand::ExpireLease {
            id: 71,
            grant_index
        })
        .await
        .is_err()
    );
    node.machine
        .leases
        .lock()
        .timers
        .get_mut(&71)
        .unwrap()
        .expires_at = Instant::now();
    assert!(
        node.propose_command(RaftCommand::ExpireLease {
            id: 71,
            grant_index
        })
        .await
        .is_err()
    );
    assert!(matches!(
        renew(&node).await,
        ChoFastResponse::LeaseKeepAlive(resp) if resp.ttl == 60
    ));
    assert_eq!(node.wal.last_index_and_term(), tip);
    assert_eq!(
        node.mvcc()
            .get_lease(71)
            .unwrap()
            .unwrap()
            .attached_keys
            .len(),
        1
    );
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn stale_confirmation_cannot_target_a_reused_lease_id() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir).await;
    grant(&node, 10).await;
    let term = node.current_term();
    let before = node.machine.leases.lock().timers[&71].grant_index;
    node.confirm_read_index().await.unwrap();
    node.propose_command(RaftCommand::LeaseRevoke { id: 71 })
        .await
        .unwrap();
    grant(&node, 60).await;
    let new_deadline = node.machine.leases.lock().timers[&71].expires_at;
    assert!(matches!(
        node.validate_lease_confirmation(term, Some(71), Some(before)),
        Err(ChoWireError::Unavailable(_))
    ));
    assert_eq!(
        node.machine.leases.lock().timers[&71].expires_at,
        new_deadline
    );
    let tip = node.wal.last_index_and_term();
    assert!(matches!(renew(&node).await, ChoFastResponse::LeaseKeepAlive(resp) if resp.ttl == 60));
    assert_eq!(node.wal.last_index_and_term(), tip);
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn old_leader_lease_cannot_survive_a_term_change() {
    use crate::raft::log::Vote;
    use openraft::raft::AppendEntriesRequest;

    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir).await;
    grant(&node, 60).await;
    let term = node.current_term();
    let before = node.machine.leases.lock().timers[&71].grant_index;
    node.confirm_read_index().await.unwrap();
    let last = node.mvcc().applied_state().0;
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
    assert!(matches!(
        node.validate_lease_confirmation(term, Some(71), Some(before)),
        Err(ChoWireError::NotLeader { .. })
    ));
    assert!(node.confirm_read_index().await.is_err());
    tokio::time::timeout(Duration::from_secs(2), async {
        while !node.is_leader() || node.current_term() <= term {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        renew(&node).await,
        ChoFastResponse::LeaseKeepAlive(resp) if resp.ttl == 60
    ));
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn largest_explicit_lease_does_not_wrap_automatic_ids() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir).await;
    node.propose_command(RaftCommand::LeaseGrant {
        id: i64::MAX,
        ttl: 60,
    })
    .await
    .unwrap();
    let response = node
        .execute_fast(
            ChoFastRequest::LeaseGrant(LeaseGrantRequest { id: 0, ttl: 60 }),
            false,
        )
        .await;
    assert!(
        matches!(response, ChoFastResponse::LeaseGrant(grant) if grant.id > 0 && grant.id < i64::MAX)
    );
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn local_lease_keepalive_keeps_raft_log_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir).await;
    assert_eq!(node.consensus.config().enable_local_lease_read, Some(true));
    grant(&node, 60).await;
    let before = node.wal.last_index_and_term();
    for _ in 0..256 {
        assert!(matches!(
            renew(&node).await,
            ChoFastResponse::LeaseKeepAlive(resp) if resp.ttl == 60
        ));
    }
    assert_eq!(node.wal.last_index_and_term(), before);
    node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leader_transfer_invalidates_local_lease_confirmation() {
    use crate::raft::tests::{test_tls_material, two_node_cluster};

    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let nodes = two_node_cluster(&dirs, &test_tls_material()).await;
    let (leader, follower) = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if nodes[0].is_leader() {
                break (nodes[0].clone(), nodes[1].clone());
            }
            if nodes[1].is_leader() {
                break (nodes[1].clone(), nodes[0].clone());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    leader
        .propose_command(RaftCommand::LeaseGrant { id: 71, ttl: 60 })
        .await
        .unwrap();
    assert!(matches!(
        leader.handle_lease_keep_alive(LeaseKeepAliveRequest { id: 71 }).await,
        Ok(ChoFastResponse::LeaseKeepAlive(resp)) if resp.ttl == 60
    ));
    let old_term = leader.current_term();
    let grant = leader.machine.leases.lock().timers[&71].grant_index;
    leader
        .consensus
        .trigger()
        .transfer_leader(follower.node_id())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        while !follower.is_leader() || leader.is_leader() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        leader.confirm_read_index().await,
        Err(ChoWireError::NotLeader { .. })
    ));
    assert!(matches!(
        leader.validate_lease_confirmation(old_term, Some(71), Some(grant)),
        Err(ChoWireError::NotLeader { .. })
    ));
    assert!(matches!(
        follower
            .handle_lease_keep_alive(LeaseKeepAliveRequest { id: 71 })
            .await,
        Ok(ChoFastResponse::LeaseKeepAlive(resp)) if resp.ttl == 60
    ));
    leader.shutdown().await.unwrap();
    follower.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_leader_lease_falls_back_to_quorum_confirmation() {
    use crate::raft::tests::{test_tls_material, two_node_cluster};

    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let nodes = two_node_cluster(&dirs, &test_tls_material()).await;
    let (leader, follower) = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if nodes[0].is_leader() {
                break (nodes[0].clone(), nodes[1].clone());
            }
            if nodes[1].is_leader() {
                break (nodes[1].clone(), nodes[0].clone());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    follower.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let started = Instant::now();
    let confirmation = leader.confirm_read_index().await;
    assert!(matches!(confirmation, Err(ChoWireError::Unavailable(_))));
    assert!(started.elapsed() >= Duration::from_millis(250));
    assert!(started.elapsed() < Duration::from_secs(2));
    leader.shutdown().await.unwrap();
}
