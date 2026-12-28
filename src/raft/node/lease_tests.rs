use super::*;
use crate::proto::PutRequest;
use crate::raft::{bind_tuned_peer_udp_socket, tests::test_tls_material};
use crate::storage::MvccConfig;

fn single_node(dir: &tempfile::TempDir) -> Arc<RaftNode> {
    let congestion = Arc::new(ChoCongestionController::default());
    let wal = Arc::new(RegionWal::open(dir.path().join("wal"), 4096, congestion.clone()).unwrap());
    let db = Arc::new(
        RedbMvccEngine::open(
            MvccConfig::new(dir.path().join("db"), 42),
            congestion.clone(),
        )
        .unwrap(),
    );
    RaftNode::start(
        RaftConfig {
            cluster_id: 42,
            ..RaftConfig::default()
        },
        wal,
        db,
        congestion,
        &test_tls_material(),
        bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(),
    )
    .unwrap()
}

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
    let node = single_node(&dir);
    grant(&node, 30).await;
    node.core.lock().leases.get_mut(&71).unwrap().closing = true;
    let response = renew(&node).await;
    assert!(matches!(
        response,
        ChoFastResponse::Error(ChoWireError::Unavailable(_))
    ));
    assert!(node.core.lock().leases[&71].closing);
    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn lease_expiry_cannot_cross_an_id_regrant_or_successful_renewal() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir);
    grant(&node, 10).await;
    let grant_index = node.core.lock().leases[&71].grant_index;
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
        node.propose_command(RaftCommand::ExpireLease { id: 71 })
            .await
            .is_err()
    );
    node.core.lock().leases.get_mut(&71).unwrap().expires_at = Instant::now();
    assert!(
        node.propose_lease_end(71, node.current_term(), Some(grant_index))
            .await
            .is_err()
    );
    assert!(matches!(
        renew(&node).await,
        ChoFastResponse::LeaseKeepAlive(resp) if resp.ttl == 60
    ));
    assert_eq!(node.wal.last_index_and_term(), tip);
    assert_eq!(
        node.mvcc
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
async fn lease_isolated_leader_cannot_renew() {
    let dir = tempfile::tempdir().unwrap();
    let node = single_node(&dir);
    grant(&node, 30).await;
    node.core.lock().voters.insert(
        2,
        ClusterMember {
            id: 2,
            ..ClusterMember::default()
        },
    );
    assert!(matches!(renew(&node).await, ChoFastResponse::Error(_)));
    node.shutdown().await.unwrap();
}
