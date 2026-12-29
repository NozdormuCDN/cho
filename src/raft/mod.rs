mod log;
#[cfg(test)]
mod log_tests;
mod network;
#[doc = "Client-facing requests and membership management."]
pub mod node;
mod state;
#[cfg(test)]
mod state_tests;
pub mod tls;
#[doc = "Windlord QUIC transport for `OpenRaft` peers."]
pub mod transport;
pub mod types;
#[doc = "Ordered Watch streams over live batches and retained MVCC history."]
pub mod watch;

pub use node::RaftNode;
pub use tls::{
    PEER_QUIC_ALPN, PEER_UDP_SOCKET_BUFFER_BYTES, bind_tuned_peer_udp_socket,
    build_mtls_client_config, build_mtls_server_config, build_quic_mtls_client_config,
    build_quic_mtls_server_config, parse_cert_chain, parse_private_key,
};
pub use transport::{PeerClient, spawn_peer_server};
pub use types::{AppliedOutcome, RaftCommand, RaftConfig, RaftError, RaftRole, RaftTlsMaterial};
#[cfg(feature = "server")]
pub(crate) type LogPayload = openraft::type_config::alias::PayloadOf<log::RaftTypes>;
pub use watch::{WatchHub, WatchSubscription};

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    use super::*;
    use crate::proto::{
        ChoFastRequest, ChoFastResponse, ClusterMember, PutRequest, RangeRequest,
        WatchCreateRequest, prefix_range_end,
    };
    use crate::storage::{ChoCongestionController, MvccConfig, MvccEngine, RegionWal};

    pub(crate) fn test_tls_material() -> RaftTlsMaterial {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(vec!["cho-raft-ca".to_owned()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();

        RaftTlsMaterial {
            ca_pem: ca_cert.pem().into_bytes(),
            cert_pem: leaf_cert.pem().into_bytes(),
            key_pem: Zeroizing::new(leaf_key.serialize_pem().into_bytes()),
        }
    }

    pub(super) async fn single_node(dir: &tempfile::TempDir) -> Arc<RaftNode> {
        single_node_with_tls(dir, &test_tls_material()).await
    }

    pub(super) async fn single_node_with_tls(
        dir: &tempfile::TempDir,
        tls: &RaftTlsMaterial,
    ) -> Arc<RaftNode> {
        let congestion = Arc::new(ChoCongestionController::default());
        let wal =
            Arc::new(RegionWal::open(dir.path().join("wal"), 4096, congestion.clone()).unwrap());
        let db = Arc::new(
            MvccEngine::open(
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
            tls,
            bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(),
        )
        .await
        .unwrap()
    }

    pub(super) async fn two_node_cluster(
        dirs: &[tempfile::TempDir; 2],
        tls: &RaftTlsMaterial,
    ) -> [Arc<RaftNode>; 2] {
        let udp: [std::net::UdpSocket; 2] = std::array::from_fn(|_| {
            bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap()
        });
        let addrs = udp.each_ref().map(|s| s.local_addr().unwrap());
        let members = (0usize..2)
            .map(|i| ClusterMember {
                id: i as u64 + 1,
                name: format!("cho-{}", i + 1),
                peer_urls: vec![format!("quic://{}", addrs[i])],
                client_urls: vec![format!("https://127.0.0.1:{}", 2379 + i)],
                is_learner: false,
            })
            .collect::<Vec<_>>();
        let config = |i: usize| RaftConfig {
            node_id: i as u64 + 1,
            node_name: format!("cho-{}", i + 1),
            cluster_id: 42,
            advertise_peer_urls: vec![format!("quic://{}", addrs[i])],
            advertise_client_urls: vec![format!("https://127.0.0.1:{}", 2379 + i)],
            initial_members: members.clone(),
            election_timeout_min: Duration::from_millis(200),
            election_timeout_max: Duration::from_millis(300),
            heartbeat_interval: Duration::from_millis(40),
            ..RaftConfig::default()
        };
        let open = |dir: &tempfile::TempDir| {
            (
                Arc::new(RegionWal::open(dir.path().join("wal"), 4096, Arc::default()).unwrap()),
                Arc::new(
                    MvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default())
                        .unwrap(),
                ),
            )
        };
        let [udp1, udp2] = udp;
        let (wal1, db1) = open(&dirs[0]);
        let node1 = RaftNode::start(config(0), wal1, db1, Arc::default(), tls, udp1)
            .await
            .unwrap();
        let (wal2, db2) = open(&dirs[1]);
        let node2 = RaftNode::start(config(1), wal2, db2, Arc::default(), tls, udp2)
            .await
            .unwrap();
        [node1, node2]
    }

    #[tokio::test]
    async fn transaction_rejections_preserve_the_applied_prefix_after_restart() {
        use crate::proto::{ChoWireError, TxnOp, TxnRequest};
        let tmp = tempdir().unwrap();
        let node = single_node(&tmp).await;
        let put = TxnOp::Put(PutRequest::new(b"marker".to_vec(), vec![1]));
        let request = |success| {
            RaftCommand::Txn(TxnRequest {
                success,
                ..TxnRequest::default()
            })
        };
        let before = node.mvcc().applied_position().0;
        assert!(matches!(
            node.propose_command(request(vec![put.clone(), put.clone()]))
                .await,
            Err(ChoWireError::InvalidArgument(_))
        ));
        assert_eq!(node.wal().last_index_and_term().0, before);
        let future = TxnOp::Range(RangeRequest {
            revision: 10,
            ..RangeRequest::point(b"marker".to_vec())
        });
        assert!(matches!(
            node.propose_command(request(vec![put, future])).await,
            Err(ChoWireError::FutureRevision { .. })
        ));
        assert_eq!(node.mvcc().applied_position().0, before + 1);
        assert_eq!(node.mvcc().current_revision(), 1);
        node.shutdown().await.unwrap();
        drop(node);
        let node = single_node(&tmp).await;
        assert_eq!(node.mvcc().current_revision(), 1);
        assert!(
            node.mvcc()
                .changes_in_revision_range(2, 3)
                .unwrap()
                .is_empty()
        );
        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn single_node_instant_quorum_read_index_and_watch_hub_dedup() {
        let tmp = tempdir().unwrap();
        let cong = Arc::new(ChoCongestionController::default());
        let wal = Arc::new(
            RegionWal::open(tmp.path().join("wal"), 64 * 1024, Arc::clone(&cong)).unwrap(),
        );
        let mvcc = Arc::new(
            MvccEngine::open(
                MvccConfig::new(tmp.path().join("mvcc.manifest"), 42),
                Arc::clone(&cong),
            )
            .unwrap(),
        );
        let peer_udp = bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer_addr = peer_udp.local_addr().unwrap();
        let tls = test_tls_material();

        let cfg = RaftConfig {
            node_id: 1,
            node_name: "cho-single".to_owned(),
            cluster_id: 42,
            advertise_peer_urls: vec![format!("quic://{peer_addr}")],
            advertise_client_urls: vec!["https://127.0.0.1:2379".to_owned()],
            watch_broadcast_capacity: 4,
            ..RaftConfig::default()
        };

        let node = RaftNode::start(cfg, wal, mvcc, cong, &tls, peer_udp)
            .await
            .unwrap();
        assert_eq!(node.role(), openraft::ServerState::Leader);

        for i in 1..=3u64 {
            let resp = node
                .execute_fast(
                    ChoFastRequest::Put(PutRequest::new(
                        format!("/k/{i}").into_bytes(),
                        format!("v-{i}").into_bytes(),
                    )),
                    false,
                )
                .await;
            assert!(matches!(resp, ChoFastResponse::Put(_)));
        }

        // Subscribe Watch starting from historical revision 2 while writing revision 5 concurrently.
        let mut sub = node
            .subscribe_watch_live(WatchCreateRequest {
                key: b"/k/".to_vec(),
                range_end: prefix_range_end(b"/k/"),
                start_revision: 2,
                progress_notify: false,
                filters: crate::proto::WatchFilters::default(),
                prev_kv: true,
                watch_id: 7,
            })
            .unwrap();
        let created = tokio::time::timeout(Duration::from_secs(1), sub.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(created.created);

        let _ = node
            .execute_fast(
                ChoFastRequest::Put(PutRequest::new(b"/k/4".to_vec(), b"v-4".to_vec())),
                false,
            )
            .await;

        let mut revs = Vec::new();
        while revs.len() < 4 {
            let item = tokio::time::timeout(Duration::from_secs(1), sub.rx.recv())
                .await
                .unwrap()
                .unwrap();
            for ev in item.events {
                revs.push(ev.kv.mod_revision);
            }
        }
        assert_eq!(revs, vec![2, 3, 4, 5]);

        // Verify linearizable ReadIndex (`serializable: false`) returns all 4 keys.
        let range = node
            .linearizable_or_serializable_range(RangeRequest::prefix(b"/k/".to_vec()))
            .await
            .unwrap();
        assert_eq!(range.count, 4);

        let rejected = node
            .propose_command(RaftCommand::LeaseRevoke { id: 1234 })
            .await;
        assert!(matches!(
            rejected,
            Err(crate::proto::ChoWireError::LeaseNotFound { .. })
        ));
        node.shutdown().await.unwrap();
        assert_eq!(node.role(), openraft::ServerState::Shutdown);
        let stopped = node.wal().hard_state();
        assert_eq!(node.mvcc().applied_position().0, stopped.commit_index());
        let rejected = node
            .propose_command(RaftCommand::Put(PutRequest::new(vec![1], vec![2])))
            .await;
        assert_eq!(node.wal().hard_state(), stopped);
        assert!(matches!(
            rejected,
            Err(crate::proto::ChoWireError::Unavailable(_))
        ));
    }
}
