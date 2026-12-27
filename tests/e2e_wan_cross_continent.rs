//! Cross-Continent WAN 3-Node Raft Replication Test (`80 ms` one-way / `160 ms` RTT + `2%` packet
//! loss UDP impairment proxy):
//! 1. Starts 3 `cho` nodes with `ChoNodeConfig::with_wan_profile()` connected exclusively through
//!    an ordered FIFO UDP impairment proxy injecting `80 ms` one-way delay (`160 ms` RTT) and
//!    deterministic `2%` packet loss on `:2380` QUIC (`windlord::quinn` `SSCP-PROB`) links.
//! 2. Verifies stable Leader election with zero churn.
//! 3. Fires **160 concurrent `Put` writes** (coalesced via concurrent WAL group-commit and
//!    replicated via per-peer pipelined `AppendEntries` over QUIC) and asserts all commit in
//!    `< 3.5 s`.
//! 4. Executes concurrent linearizable `ReadIndex` queries alongside writes with zero `HoL` timeout.
//! 5. Asserts non-zero `windlord::quinn` `ProbTelemetryCollector` evaluations and full convergence
//!    of all 160 keys across all 3 nodes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cho::client::ChoClient;
use cho::proto::{ClusterMember, PutRequest, RangeRequest, prefix_range_end};
use cho::storage::EncryptMode;
use cho::{ChoNodeConfig, ChoNodeHandle, ChoTlsConfig};
use parking_lot::Mutex;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256};
use tempfile::tempdir;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

struct WanPki {
    ca_pem: Vec<u8>,
    node_tls: ChoTlsConfig,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

fn generate_wan_pki() -> WanPki {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(vec!["cho-wan-ca".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let node_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let node_cert = CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
        .unwrap()
        .signed_by(&node_key, &issuer)
        .unwrap();

    let cli_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cli_cert = CertificateParams::new(vec!["cho-wan-client".to_owned()])
        .unwrap()
        .signed_by(&cli_key, &issuer)
        .unwrap();

    let ca_pem = ca_cert.pem().into_bytes();
    let node_tls = ChoTlsConfig {
        ca_pem: ca_pem.clone(),
        cert_pem: node_cert.pem().into_bytes(),
        key_pem: Zeroizing::new(node_key.serialize_pem().into_bytes()),
    };
    WanPki {
        ca_pem,
        node_tls,
        client_cert_pem: cli_cert.pem().into_bytes(),
        client_key_pem: cli_key.serialize_pem().into_bytes(),
    }
}

fn reserve_tcp_port() -> SocketAddr {
    let sock = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    drop(sock);
    addr
}

fn reserve_udp_port() -> SocketAddr {
    let sock = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    drop(sock);
    addr
}

struct DetPrng(u64);

impl DetPrng {
    fn should_drop(&mut self, drop_pct: u64) -> bool {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 32) % 100) < drop_pct
    }
}

struct DelayedPacket {
    deliver_at: Instant,
    payload: Vec<u8>,
    target: SocketAddr,
}

fn spawn_fifo_delay_sender(
    sock: Arc<UdpSocket>,
    shutdown: Arc<AtomicBool>,
) -> mpsc::UnboundedSender<DelayedPacket> {
    let (tx, mut rx) = mpsc::unbounded_channel::<DelayedPacket>();
    tokio::spawn(async move {
        while let Some(pkt) = rx.recv().await {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            let now = Instant::now();
            if pkt.deliver_at > now {
                tokio::time::sleep(pkt.deliver_at - now).await;
            }
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            let _ = sock.send_to(&pkt.payload, pkt.target).await;
        }
    });
    tx
}

/// NAT-style UDP impairment proxy fronting `real_dst` with FIFO `one_way_delay` and deterministic
/// `loss_pct` packet drop in both directions.
async fn spawn_udp_wan_proxy(
    real_dst: SocketAddr,
    one_way_delay: Duration,
    loss_pct: u64,
    seed: u64,
    shutdown: Arc<AtomicBool>,
) -> SocketAddr {
    let frontend = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let listen_addr = frontend.local_addr().unwrap();

    let fwd_tx_map: Arc<Mutex<HashMap<SocketAddr, mpsc::UnboundedSender<DelayedPacket>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let return_tx = spawn_fifo_delay_sender(Arc::clone(&frontend), Arc::clone(&shutdown));

    let frontend_rx = Arc::clone(&frontend);
    let shutdown_c = Arc::clone(&shutdown);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let mut rng = DetPrng(seed);
        loop {
            if shutdown_c.load(Ordering::Relaxed) {
                break;
            }
            let Ok(Ok((n, src_addr))) =
                tokio::time::timeout(Duration::from_millis(100), frontend_rx.recv_from(&mut buf))
                    .await
            else {
                continue;
            };
            let payload = buf[..n].to_vec();

            let tx = {
                let mut map = fwd_tx_map.lock();
                if let Some(existing) = map.get(&src_addr) {
                    existing.clone()
                } else {
                    let std_back = StdUdpSocket::bind("127.0.0.1:0").unwrap();
                    std_back.set_nonblocking(true).unwrap();
                    let back = Arc::new(UdpSocket::from_std(std_back).unwrap());
                    let b_tx = spawn_fifo_delay_sender(Arc::clone(&back), Arc::clone(&shutdown_c));

                    // Reverse path pump: `real_dst -> src_addr` with same delay & loss.
                    let back_rx = Arc::clone(&back);
                    let ret_tx = return_tx.clone();
                    let sh_rev = Arc::clone(&shutdown_c);
                    let mut rev_rng = DetPrng(seed ^ u64::from(src_addr.port()) ^ 0xA5A5_5A5A);
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65_535];
                        loop {
                            if sh_rev.load(Ordering::Relaxed) {
                                break;
                            }
                            let Ok(Ok((rn, _))) = tokio::time::timeout(
                                Duration::from_millis(100),
                                back_rx.recv_from(&mut rbuf),
                            )
                            .await
                            else {
                                continue;
                            };
                            if rev_rng.should_drop(loss_pct) {
                                continue;
                            }
                            let _ = ret_tx.send(DelayedPacket {
                                deliver_at: Instant::now() + one_way_delay,
                                payload: rbuf[..rn].to_vec(),
                                target: src_addr,
                            });
                        }
                    });

                    map.insert(src_addr, b_tx.clone());
                    b_tx
                }
            };

            if rng.should_drop(loss_pct) {
                continue;
            }
            let _ = tx.send(DelayedPacket {
                deliver_at: Instant::now() + one_way_delay,
                payload,
                target: real_dst,
            });
        }
    });

    listen_addr
}

fn build_wan_node_config(
    node_id: u64,
    data_dir: PathBuf,
    grpc_addr: SocketAddr,
    real_peer_addr: SocketAddr,
    advertised_peer_addr: SocketAddr,
    initial_cluster: Vec<ClusterMember>,
    tls: ChoTlsConfig,
) -> ChoNodeConfig {
    let mut cfg = ChoNodeConfig::single_node(data_dir, tls).with_wan_profile();
    cfg.node_id = node_id;
    cfg.name = format!("cho-wan-{node_id}");
    cfg.cluster_id = 0xC400_5A4E_0000_0003;
    cfg.grpc_listen_addr = grpc_addr;
    cfg.peer_listen_addr = real_peer_addr;
    cfg.unix_socket_path = None;
    cfg.advertise_client_urls = vec![format!("https://{grpc_addr}")];
    cfg.advertise_peer_urls = vec![format!("quic://{advertised_peer_addr}")];
    cfg.initial_cluster = initial_cluster;
    cfg.encrypt_mode = EncryptMode::None;
    cfg.wal_segment_size_bytes = 2 * 1024 * 1024;
    cfg.l1_cache_max_bytes = 4 * 1024 * 1024;
    cfg.l1_cache_max_entries = 4_096;
    cfg.watch_broadcast_capacity = 512;
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn cross_continent_wan_160ms_rtt_2pct_loss_pipelined_writes_and_reads() {
    let tmp = tempdir().unwrap();
    let pki = generate_wan_pki();
    let proxy_shutdown = Arc::new(AtomicBool::new(false));
    let one_way_delay = Duration::from_millis(80); // 160 ms RTT
    let loss_pct = 2u64;

    let mut grpc_addrs = Vec::new();
    let mut real_peer_addrs = Vec::new();
    let mut proxy_peer_addrs = Vec::new();
    let mut roster = Vec::new();

    for id in 1..=3u64 {
        let grpc = reserve_tcp_port();
        let real_peer = reserve_udp_port();
        let proxy_peer = spawn_udp_wan_proxy(
            real_peer,
            one_way_delay,
            loss_pct,
            0x5EED_0000_0000_0000 + id * 97,
            Arc::clone(&proxy_shutdown),
        )
        .await;
        grpc_addrs.push(grpc);
        real_peer_addrs.push(real_peer);
        proxy_peer_addrs.push(proxy_peer);
        roster.push(ClusterMember {
            id,
            name: format!("cho-wan-{id}"),
            peer_urls: vec![format!("quic://{proxy_peer}")],
            client_urls: vec![format!("https://{grpc}")],
            is_learner: false,
        });
    }

    let mut nodes = Vec::new();
    for id in 1..=3u64 {
        let idx = usize::try_from(id - 1).unwrap();
        let cfg = build_wan_node_config(
            id,
            tmp.path().join(format!("wan-node-{id}")),
            grpc_addrs[idx],
            real_peer_addrs[idx],
            proxy_peer_addrs[idx],
            roster.clone(),
            pki.node_tls.clone(),
        );
        nodes.push(ChoNodeHandle::start_node(cfg).await.unwrap());
    }

    // 1. Wait for initial Leader election across 160 ms RTT + 2% packet loss.
    let elect_start = Instant::now();
    let mut leader_id = None;
    while elect_start.elapsed() < Duration::from_secs(10) {
        for h in &nodes {
            if h.raft().is_leader() {
                leader_id = Some(h.raft().node_id());
                break;
            }
        }
        if leader_id.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let leader_id = leader_id.expect("3-node WAN cluster must elect a Leader within 10s");
    let leader_idx = usize::try_from(leader_id - 1).unwrap();
    let leader_url = roster[leader_idx].client_urls[0].clone();
    let initial_term = nodes[leader_idx].raft().current_term();

    // Seed one key so QUIC peer connections & RTT estimates are warm before measuring burst writes.
    let client = Arc::new(
        ChoClient::connect_tls(
            vec![leader_url.clone()],
            &pki.ca_pem,
            &pki.client_cert_pem,
            &pki.client_key_pem,
        )
        .await
        .unwrap(),
    );
    client
        .put(PutRequest::new(b"/wan/warmup".to_vec(), b"ready".to_vec()))
        .await
        .unwrap();

    // 2. Fire 160 concurrent Put writes + 16 concurrent linearizable ReadIndex queries!
    let burst_start = Instant::now();
    let mut write_tasks = tokio::task::JoinSet::new();
    for i in 0..160u32 {
        let cli = Arc::clone(&client);
        write_tasks.spawn(async move {
            cli.put(PutRequest::new(
                format!("/wan/k/{i:03}").into_bytes(),
                format!("payload-{i:03}").into_bytes(),
            ))
            .await
        });
    }

    let mut read_tasks = tokio::task::JoinSet::new();
    for _ in 0..16u32 {
        let cli = Arc::clone(&client);
        read_tasks.spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            cli.range(RangeRequest::point(b"/wan/warmup".to_vec()))
                .await
        });
    }

    let mut write_ok = 0usize;
    while let Some(res) = write_tasks.join_next().await {
        let put_res = res.unwrap();
        assert!(put_res.is_ok(), "WAN Put failed: {put_res:?}");
        write_ok += 1;
    }
    let write_elapsed = burst_start.elapsed();
    assert_eq!(write_ok, 160);
    assert!(
        write_elapsed < Duration::from_millis(3_500),
        "160 concurrent WAN Puts at 160 ms RTT + 2% loss took {write_elapsed:?} (limit: 3.5s)"
    );

    let mut read_ok = 0usize;
    while let Some(res) = read_tasks.join_next().await {
        let rr = res.unwrap();
        assert!(
            rr.is_ok(),
            "concurrent WAN ReadIndex timed out or failed: {rr:?}"
        );
        assert_eq!(rr.unwrap().kvs[0].value, b"ready");
        read_ok += 1;
    }
    assert_eq!(read_ok, 16);

    // 3. Leader term stability: no spurious split-vote / churn during the burst.
    assert_eq!(
        nodes[leader_idx].raft().current_term(),
        initial_term,
        "Leader term churned during 160 ms RTT + 2% loss WAN burst"
    );

    // 4. Verify windlord::quinn SSCP-PROB telemetry recorded non-zero evaluations.
    let total_evals: u64 = nodes
        .iter()
        .map(|h| h.raft().wan_telemetry().snapshot().eval_total)
        .sum();
    assert!(
        total_evals > 0,
        "expected non-zero windlord::quinn ProbTelemetryCollector eval_total across WAN cluster"
    );

    // 5. Verify all 3 nodes converge on all 160 keys.
    for h in &nodes {
        let mut converged = false;
        for _ in 0..80 {
            let r = h
                .raft()
                .mvcc()
                .range(
                    &RangeRequest {
                        key: b"/wan/k/".to_vec(),
                        range_end: prefix_range_end(b"/wan/k/"),
                        serializable: true,
                        ..RangeRequest::default()
                    },
                    h.raft().node_id(),
                    h.raft().current_term(),
                )
                .unwrap();
            if r.count == 160 {
                converged = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            converged,
            "WAN node {} did not converge on all 160 keys",
            h.raft().node_id()
        );
    }

    proxy_shutdown.store(true, Ordering::Relaxed);
    for h in nodes {
        h.shutdown().await.unwrap();
    }
}
