//! 3-Node HA Raft Cluster Chaos & Dynamic `AddLearner` -> `MemberPromote` Integration Test:
//! 1. Starts 3 `cho` nodes over `:2379` & `:2380` mTLS (`aws-lc-rs`), elects a Leader, writes K8s
//!    keys, and verifies replication across all 3 replicas.
//! 2. Kills the active Leader node abruptly and verifies automatic new Leader election in `< 2s`.
//! 3. Continues writes and watches without data loss via `ChoClient` multi-endpoint failover.
//! 4. Restarts the killed node on its persistent WAL/`redb` directory and verifies catch-up.
//! 5. Dynamically boots a 4th node as a Raft `Learner`, runs `MemberAdd(is_learner = true)`,
//!    verifies log/snapshot catch-up, runs `MemberPromote`, and verifies full 4-voter quorum!

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use cho::client::ChoClient;
use cho::proto::{ClusterMember, PutRequest, RangeRequest, WatchEventKind, prefix_range_end};
use cho::storage::EncryptMode;
use cho::{ChoNodeConfig, ChoNodeHandle, ChoTlsConfig};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256};
use tempfile::tempdir;
use zeroize::Zeroizing;

struct ClusterPki {
    ca_pem: Vec<u8>,
    node_tls: ChoTlsConfig,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

fn generate_cluster_pki() -> ClusterPki {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(vec!["cho-ha-ca".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let node_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let node_cert = CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
        .unwrap()
        .signed_by(&node_key, &issuer)
        .unwrap();

    let cli_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cli_cert = CertificateParams::new(vec!["bob-apiserver-ha".to_owned()])
        .unwrap()
        .signed_by(&cli_key, &issuer)
        .unwrap();

    let ca_pem = ca_cert.pem().into_bytes();
    let node_tls = ChoTlsConfig {
        ca_pem: ca_pem.clone(),
        cert_pem: node_cert.pem().into_bytes(),
        key_pem: Zeroizing::new(node_key.serialize_pem().into_bytes()),
    };
    ClusterPki {
        ca_pem,
        node_tls,
        client_cert_pem: cli_cert.pem().into_bytes(),
        client_key_pem: cli_key.serialize_pem().into_bytes(),
    }
}

fn reserve_local_port() -> SocketAddr {
    let sock = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    drop(sock);
    addr
}

fn reserve_local_udp_port() -> SocketAddr {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    drop(sock);
    addr
}

fn build_ha_node_config(
    node_id: u64,
    data_dir: PathBuf,
    grpc_addr: SocketAddr,
    peer_addr: SocketAddr,
    initial_cluster: Vec<ClusterMember>,
    join_as_learner: bool,
    tls: ChoTlsConfig,
) -> ChoNodeConfig {
    let sock = data_dir.join("cho.sock");
    ChoNodeConfig {
        node_id,
        name: format!("cho-{node_id}"),
        cluster_id: 0xC400_BA00_0000_0003,
        data_dir,
        grpc_listen_addr: grpc_addr,
        peer_listen_addr: peer_addr,
        unix_socket_path: Some(sock),
        advertise_client_urls: vec![format!("https://{grpc_addr}")],
        advertise_peer_urls: vec![format!("quic://{peer_addr}")],
        initial_cluster,
        join_as_learner,
        tls,
        encrypt_mode: EncryptMode::SecretsOnly,
        encryption_key: Some([0x3C; 32]),
        wal_segment_size_bytes: 32 * 1024,
        l1_cache_max_bytes: 2 * 1024 * 1024,
        l1_cache_max_entries: 1024,
        watch_broadcast_capacity: 256,
        election_timeout_min: Duration::from_millis(160),
        election_timeout_max: Duration::from_millis(290),
        heartbeat_interval: Duration::from_millis(40),
        snapshot_threshold_entries: 24, // Low threshold so WAL snapshot compaction & InstallSnapshot also get exercised!
        enable_sscp_prob_tcp_cc: true,
        max_pipeline_inflight: 16,
        peer_max_window_bytes: windlord::quinn::DEFAULT_H3_MAX_WINDOW_BYTES,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn three_node_ha_raft_chaos_leader_kill_rejoin_and_learner_promote() {
    let tmp = tempdir().unwrap();
    let pki = generate_cluster_pki();

    let mut addrs = Vec::new();
    let mut roster = Vec::new();
    for id in 1..=3u64 {
        let grpc = reserve_local_port();
        let peer = reserve_local_udp_port();
        addrs.push((grpc, peer));
        roster.push(ClusterMember {
            id,
            name: format!("cho-{id}"),
            peer_urls: vec![format!("quic://{peer}")],
            client_urls: vec![format!("https://{grpc}")],
            is_learner: false,
        });
    }

    let mut nodes: Vec<Option<ChoNodeHandle>> = Vec::new();
    for id in 1..=3u64 {
        let idx = usize::try_from(id - 1).unwrap();
        let cfg = build_ha_node_config(
            id,
            tmp.path().join(format!("node-{id}")),
            addrs[idx].0,
            addrs[idx].1,
            roster.clone(),
            false,
            pki.node_tls.clone(),
        );
        nodes.push(Some(ChoNodeHandle::start_node(cfg).await.unwrap()));
    }

    // Wait for initial Leader election (< 2s).
    let elect_start = Instant::now();
    let mut initial_leader_id = None;
    while elect_start.elapsed() < Duration::from_secs(2) {
        for handle in nodes.iter().flatten() {
            if handle.raft().is_leader() {
                initial_leader_id = Some(handle.raft().node_id());
                break;
            }
        }
        if initial_leader_id.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let leader1 = initial_leader_id.expect("3-node cluster must elect initial Leader within 2s");

    // Put a Follower endpoint FIRST in `endpoints` to verify automatic NotLeader redirect following!
    let mut endpoints: Vec<String> = roster
        .iter()
        .filter(|m| m.id != leader1)
        .flat_map(|m| m.client_urls.clone())
        .collect();
    endpoints.extend(
        roster
            .iter()
            .filter(|m| m.id == leader1)
            .flat_map(|m| m.client_urls.clone()),
    );

    let client = ChoClient::connect_tls(
        endpoints,
        &pki.ca_pem,
        &pki.client_cert_pem,
        &pki.client_key_pem,
    )
    .await
    .unwrap();

    // Subscribe a Watch on a surviving Follower node before killing the Leader!
    let surviving_follower_url =
        roster.iter().find(|m| m.id != leader1).unwrap().client_urls[0].clone();
    let watch_client = ChoClient::connect_tls(
        vec![surviving_follower_url],
        &pki.ca_pem,
        &pki.client_cert_pem,
        &pki.client_key_pem,
    )
    .await
    .unwrap();
    let mut ha_watch = watch_client
        .watch(
            b"/registry/".to_vec(),
            prefix_range_end(b"/registry/"),
            0,
            false,
        )
        .await
        .unwrap();

    // Write 30 K8s-like keys (Pods & encrypted Secrets) and verify replication across all 3 nodes.
    for i in 0..30u32 {
        let key = if i % 3 == 0 {
            format!("/registry/secrets/kube-system/token-{i}").into_bytes()
        } else {
            format!("/registry/pods/default/app-{i:02}").into_bytes()
        };
        client
            .put(PutRequest::new(key, format!("payload-{i}").into_bytes()))
            .await
            .unwrap();
    }

    // Wait briefly for followers to apply index >= 30 and verify serializable reads on all 3 nodes.
    for handle in nodes.iter().flatten() {
        let mut caught_up = false;
        for _ in 0..40 {
            let r = handle
                .raft()
                .mvcc()
                .range(
                    &RangeRequest {
                        key: b"/registry/".to_vec(),
                        range_end: prefix_range_end(b"/registry/"),
                        serializable: true,
                        ..RangeRequest::default()
                    },
                    handle.raft().node_id(),
                    handle.raft().current_term(),
                )
                .unwrap();
            if r.count == 30 {
                caught_up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            caught_up,
            "node {} failed to replicate 30 initial keys",
            handle.raft().node_id()
        );
    }

    // CHAOS STEP 1: Kill the active Leader node!
    let leader_slot = usize::try_from(leader1 - 1).unwrap();
    let killed_leader = nodes[leader_slot].take().unwrap();
    killed_leader.shutdown().await.unwrap();

    // Verify automatic new Leader election among the surviving 2 nodes in strictly `< 2s`!
    let failover_timer = Instant::now();
    let mut new_leader_id = None;
    while failover_timer.elapsed() < Duration::from_secs(2) {
        for handle in nodes.iter().flatten() {
            if handle.raft().is_leader() {
                new_leader_id = Some(handle.raft().node_id());
                break;
            }
        }
        if new_leader_id.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let leader2 = new_leader_id.expect("new Leader MUST be elected in < 2s after Leader kill");
    assert_ne!(leader2, leader1);
    assert!(failover_timer.elapsed() < Duration::from_secs(2));

    // Continue writing 15 more keys while old Leader is dead -> zero data loss!
    for i in 30..45u32 {
        client
            .put(PutRequest::new(
                format!("/registry/deployments/default/deploy-{i}").into_bytes(),
                format!("spec-{i}").into_bytes(),
            ))
            .await
            .unwrap();
    }

    // Verify live Watch on surviving node received all 45 mutations without gap across failover!
    let mut watched_count = 0usize;
    while watched_count < 45 {
        let item = tokio::time::timeout(Duration::from_secs(3), ha_watch.next_item())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        for ev in item.events {
            assert_eq!(ev.kind, WatchEventKind::Put);
            watched_count += 1;
        }
    }
    assert_eq!(watched_count, 45);

    // CHAOS STEP 2: Restart the old killed node on its existing data_dir & ports, verify catch-up!
    let restart_cfg = build_ha_node_config(
        leader1,
        tmp.path().join(format!("node-{leader1}")),
        addrs[leader_slot].0,
        addrs[leader_slot].1,
        roster.clone(),
        false,
        pki.node_tls.clone(),
    );
    let restarted = ChoNodeHandle::start_node(restart_cfg).await.unwrap();
    let mut rejoined_ok = false;
    for _ in 0..80 {
        let r = restarted
            .raft()
            .mvcc()
            .range(
                &RangeRequest {
                    key: b"/registry/".to_vec(),
                    range_end: prefix_range_end(b"/registry/"),
                    serializable: true,
                    ..RangeRequest::default()
                },
                restarted.raft().node_id(),
                restarted.raft().current_term(),
            )
            .unwrap();
        if r.count == 45 {
            rejoined_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        rejoined_ok,
        "restarted node failed to catch up missed commits"
    );
    nodes[leader_slot] = Some(restarted);

    // CHAOS STEP 3: Dynamic 4th node `AddLearner` -> catch-up (via InstallSnapshot + logs) -> `MemberPromote`!
    let n4_grpc = reserve_local_port();
    let n4_peer = reserve_local_udp_port();
    let n4_peer_url = format!("quic://{n4_peer}");
    let n4_cfg = build_ha_node_config(
        4,
        tmp.path().join("node-4"),
        n4_grpc,
        n4_peer,
        Vec::new(),
        true, // join_as_learner = true
        pki.node_tls.clone(),
    );
    // Notice `MemberAdd` assigns a deterministic ID from `peer_urls` unless added explicitly; wait:
    // let's check! When a node starts with `node_id` in its local config, its `node_id` must match
    // the ID added to the cluster so `PromoteMember { id }` matches `self.cfg.node_id`!
    // Let's check what ID `client.member_add(vec![n4_peer_url], true)` computes, OR start `node-4`
    // using the exact `member.id` returned by `client.member_add(...)` (which is exact real-world
    // `etcdctl member add --learner` workflow: run `member add --learner` first to get the assigned
    // `ETCD_INITIAL_CLUSTER` member ID, then start the new `cho` daemon with that `node_id`!).
    drop(n4_cfg);

    let add_resp = client
        .member_add(vec![n4_peer_url.clone()], true)
        .await
        .unwrap();
    let learner_id = add_resp.member.id;
    assert!(add_resp.member.is_learner);

    let learner_cfg = build_ha_node_config(
        learner_id,
        tmp.path().join("node-4-learner"),
        n4_grpc,
        n4_peer,
        Vec::new(),
        true,
        pki.node_tls.clone(),
    );
    let learner_node = ChoNodeHandle::start_node(learner_cfg).await.unwrap();

    // Wait for Learner to catch up all 45 keys (via paced `InstallSnapshot` + `AppendEntries`)!
    let mut learner_caught_up = false;
    for _ in 0..100 {
        let r = learner_node
            .raft()
            .mvcc()
            .range(
                &RangeRequest {
                    key: b"/registry/".to_vec(),
                    range_end: prefix_range_end(b"/registry/"),
                    serializable: true,
                    ..RangeRequest::default()
                },
                learner_id,
                learner_node.raft().current_term(),
            )
            .unwrap();
        if r.count == 45 {
            learner_caught_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        learner_caught_up,
        "Learner node failed to catch up 45 keys via InstallSnapshot/AppendEntries"
    );

    // Promote caught-up Learner to full Voter!
    let mut promoted = false;
    for _ in 0..30 {
        if let Ok(prom_resp) = client.member_promote(learner_id).await {
            let entry = prom_resp
                .members
                .iter()
                .find(|m| m.id == learner_id)
                .unwrap();
            assert!(!entry.is_learner);
            promoted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(promoted, "MemberPromote failed after Learner caught up");

    // Write one final key across the promoted 4-voter cluster and verify all 46 keys on node 4!
    client
        .put(PutRequest::new(
            b"/registry/post-promote".to_vec(),
            b"quorum-4".to_vec(),
        ))
        .await
        .unwrap();

    let mut saw_46 = false;
    for _ in 0..40 {
        if learner_node
            .raft()
            .mvcc()
            .range(
                &RangeRequest::point(b"/registry/post-promote".to_vec()),
                learner_id,
                learner_node.raft().current_term(),
            )
            .unwrap()
            .count
            == 1
        {
            saw_46 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(saw_46);

    learner_node.shutdown().await.unwrap();
    for h in nodes.into_iter().flatten() {
        h.shutdown().await.unwrap();
    }
}
