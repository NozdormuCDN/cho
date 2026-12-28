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
