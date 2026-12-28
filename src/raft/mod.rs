//! Pure-Rust Raft consensus engine, linearizable `ReadIndex`, zero-gap `WatchHub`, and `:2380`
//! native QUIC mTLS peer transport powered by `windlord::quinn` (`SSCP-PROB`, high-BDP `32 MiB`
//! window, pipelined `AppendEntries`, and `BudgetPacer`-paced `InstallSnapshot`).

pub mod node;
pub mod tls;
pub mod transport;
pub mod types;
pub mod watch;

pub use node::RaftNode;
pub use tls::{
    PEER_QUIC_ALPN, PEER_TCP_NOTSENT_LOWAT_BYTES, PEER_UDP_SOCKET_BUFFER_BYTES,
    bind_tuned_peer_udp_socket, build_mtls_client_config, build_mtls_server_config,
    build_quic_mtls_client_config, build_quic_mtls_server_config, configure_peer_tcp_socket,
    parse_cert_chain, parse_private_key,
};
pub use transport::{PEER_RPC_PATH, PeerClient, spawn_peer_server};
pub use types::{
    AppendEntriesReq, AppendEntriesResp, AppliedOutcome, PeerRpcRequest, PeerRpcResponse,
    RaftCommand, RaftConfig, RaftError, RaftRole, RaftTlsMaterial, ReplicatedEntry,
    SnapshotChunkReq, SnapshotChunkResp, VoteReq, VoteResp,
};
pub use watch::{WatchHub, WatchSubscription};

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    use super::*;
    use crate::proto::{
        ChoFastRequest, ChoFastResponse, PutRequest, RangeRequest, WatchCreateRequest,
        prefix_range_end,
    };
    use crate::storage::{ChoCongestionController, MvccConfig, RedbMvccEngine, RegionWal};

    pub(super) fn test_tls_material() -> RaftTlsMaterial {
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

    pub(super) fn single_node(dir: &tempfile::TempDir) -> Arc<RaftNode> {
        single_node_with_tls(dir, &test_tls_material())
    }

    pub(super) fn single_node_with_tls(
        dir: &tempfile::TempDir,
        tls: &RaftTlsMaterial,
    ) -> Arc<RaftNode> {
        let congestion = Arc::new(ChoCongestionController::default());
        let wal =
            Arc::new(RegionWal::open(dir.path().join("wal"), 4096, congestion.clone()).unwrap());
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
            tls,
            bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn transaction_rejections_preserve_the_applied_prefix_and_epoch_one_replay() {
        use crate::proto::{ChoWireError, TxnOp, TxnRequest};
        use crate::storage::{WalHardState, WalLogEntry};

        let tmp = tempdir().unwrap();
        let congestion = Arc::new(ChoCongestionController::default());
        let wal =
            Arc::new(RegionWal::open(tmp.path().join("wal"), 4096, congestion.clone()).unwrap());
        let mvcc = Arc::new(
            RedbMvccEngine::open(
                MvccConfig::new(tmp.path().join("db"), 42),
                congestion.clone(),
            )
            .unwrap(),
        );
        let put = TxnOp::Put(PutRequest::new(b"marker".to_vec(), vec![1]));
        let future = TxnOp::Range(RangeRequest {
            revision: 10,
            ..RangeRequest::point(b"marker".to_vec())
        });
        let request = |ops| {
            RaftCommand::Txn(TxnRequest {
                success: ops,
                ..TxnRequest::default()
            })
        };
        let legacy = request(vec![put.clone(), future.clone()]);
        wal.append_and_sync(
            &[WalLogEntry {
                index: 1,
                term: 1,
                payload: postcard::to_stdvec(&legacy).unwrap(),
            }],
            Some(WalHardState {
                term: 1,
                voted_for: Some(1),
                commit_index: 1,
            }),
        )
        .unwrap();
        let node = RaftNode::start(
            RaftConfig {
                cluster_id: 42,
                ..RaftConfig::default()
            },
            wal,
            mvcc,
            congestion,
            &test_tls_material(),
            bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(node.mvcc().current_revision(), 2);
        let invalid = node
            .propose_command(request(vec![put.clone(), put.clone()]))
            .await;
        assert!(matches!(invalid, Err(ChoWireError::InvalidArgument(_))));
        assert_eq!(node.wal().last_index_and_term().0, 1);
        let result = node.propose_command(legacy).await;
        assert!(matches!(result, Err(ChoWireError::FutureRevision { .. })));
        assert_eq!(node.mvcc().applied_position().0, 2);
        assert_eq!(node.mvcc().current_revision(), 2);
        assert_eq!(
            node.mvcc().changes_in_revision_range(2, 3).unwrap().len(),
            1
        );
        let valid = TxnOp::Range(RangeRequest {
            revision: 2,
            ..RangeRequest::point(b"marker".to_vec())
        });
        let result = node
            .propose_command(request(vec![put.clone(), valid]))
            .await
            .unwrap();
        assert!(
            matches!(result,AppliedOutcome::Txn(resp) if resp.responses.len()==2 && resp.header.revision==3)
        );
        let persisted = node.wal().read_entry(3).unwrap().unwrap();
        let cmd: RaftCommand = postcard::from_bytes(&persisted.payload).unwrap();
        assert_eq!(cmd, request(vec![put]));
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
            RedbMvccEngine::open(
                MvccConfig::new(tmp.path().join("mvcc.redb"), 42),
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

        let node = RaftNode::start(cfg, wal, mvcc, cong, &tls, peer_udp).unwrap();
        assert_eq!(node.role(), RaftRole::Leader);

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
        let mut sub = node.subscribe_watch_live(WatchCreateRequest {
            key: b"/k/".to_vec(),
            range_end: prefix_range_end(b"/k/"),
            start_revision: 2,
            progress_notify: false,
            filters: crate::proto::WatchFilters::default(),
            prev_kv: true,
            watch_id: 7,
        });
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
        let stopped = node.wal().hard_state();
        assert_eq!(node.mvcc().applied_position().0, stopped.commit_index);
        let rejected = node.propose_command(RaftCommand::Noop).await;
        assert_eq!(node.wal().hard_state(), stopped);
        assert!(matches!(
            rejected,
            Err(crate::proto::ChoWireError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn shutdown_seals_the_last_committed_entry_and_replay_rejects_a_gap() {
        use crate::storage::{WalHardState, WalLogEntry};

        let tmp = tempdir().unwrap();
        let congestion = Arc::new(ChoCongestionController::default());
        let wal =
            Arc::new(RegionWal::open(tmp.path().join("wal"), 4096, congestion.clone()).unwrap());
        let mvcc = Arc::new(
            RedbMvccEngine::open(
                MvccConfig::new(tmp.path().join("mvcc.redb"), 42),
                congestion.clone(),
            )
            .unwrap(),
        );
        let start = || {
            RaftNode::start(
                RaftConfig {
                    cluster_id: 42,
                    ..RaftConfig::default()
                },
                wal.clone(),
                mvcc.clone(),
                congestion.clone(),
                &test_tls_material(),
                bind_tuned_peer_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(),
            )
        };
        let node = start().unwrap();
        let response = node
            .handle_peer_rpc(PeerRpcRequest::InstallSnapshotChunk(SnapshotChunkReq {
                term: 1,
                leader_id: 2,
                last_included_index: 5,
                last_included_term: 1,
                offset: 0,
                data: node.export_snapshot_bytes().unwrap(),
                done: true,
            }))
            .await;
        assert!(matches!(
            response,
            PeerRpcResponse::InstallSnapshotChunk(SnapshotChunkResp {
                accepted: false,
                ..
            })
        ));
        assert_eq!(wal.hard_state().commit_index, 0);
        wal.append_and_sync(
            &[WalLogEntry {
                index: 1,
                term: 1,
                payload: postcard::to_stdvec(&RaftCommand::Put(PutRequest::new(
                    b"probe".to_vec(),
                    b"v".to_vec(),
                )))
                .unwrap(),
            }],
            None,
        )
        .unwrap();
        node.handle_peer_rpc(PeerRpcRequest::ReadQuorumPing {
            term: 2,
            leader_id: 2,
            read_seq: 1,
            commit_index: 1,
        })
        .await;
        assert_eq!(node.maintenance_status().raft_applied_index, 0);
        assert_eq!(wal.hard_state().commit_index, 0);
        let response = node
            .handle_peer_rpc(PeerRpcRequest::AppendEntries(AppendEntriesReq {
                term: 2,
                leader_id: 2,
                leader_client_urls: Vec::new(),
                prev_log_index: 1,
                prev_log_term: 1,
                entries: Vec::new(),
                leader_commit: 1,
            }))
            .await;
        assert!(matches!(
            response,
            PeerRpcResponse::AppendEntries(AppendEntriesResp { success: true, .. })
        ));
        node.shutdown().await.unwrap();
        assert_eq!(wal.hard_state().commit_index, 1);
        assert_eq!(mvcc.applied_position(), (1, 1));
        assert_eq!(mvcc.current_revision(), 2);
        wal.append_and_sync(
            &[],
            Some(WalHardState {
                commit_index: 2,
                ..wal.hard_state()
            }),
        )
        .unwrap();
        assert!(start().is_err());
        assert_eq!(wal.hard_state().commit_index, 2);
    }
}
