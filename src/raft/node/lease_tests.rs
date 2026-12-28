use super::*;
use crate::proto::PutRequest;
use crate::raft::tests::single_node;
use futures_util::FutureExt;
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
async fn late_keepalive_and_revoke_cannot_target_a_reused_id() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir).await;
    grant(&node, 10).await;
    let mut keepalive = std::pin::pin!(renew(&node));
    let mut revoke = std::pin::pin!(node.propose_command(RaftCommand::LeaseRevoke { id: 71 }));
    assert!(keepalive.as_mut().now_or_never().is_none());
    assert!(revoke.as_mut().now_or_never().is_none());
    node.propose_command(RaftCommand::LeaseRevoke { id: 71 })
        .await
        .unwrap();
    grant(&node, 60).await;
    let new_deadline = node.machine.leases.lock().timers[&71].expires_at;
    assert!(matches!(
        keepalive.await,
        ChoFastResponse::Error(ChoWireError::Unavailable(_))
    ));
    assert!(matches!(revoke.await, Err(ChoWireError::Unavailable(_))));
    assert_eq!(
        node.machine.leases.lock().timers[&71].expires_at,
        new_deadline
    );
    assert!(matches!(renew(&node).await, ChoFastResponse::LeaseKeepAlive(resp) if resp.ttl == 60));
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
