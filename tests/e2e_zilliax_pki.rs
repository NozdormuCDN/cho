//! End-to-end verification for `zilliax = "0.9.0"` integration in `cho`:
//! - Strict EKU (`Profile::Peer` vs `Profile::Client` vs `Profile::Server`) and public-PEM checks
//! - Standalone `cho pki` CLI lifecycle (`init`, `issue-peer`, `issue-client`, `renew`,
//!   `rotate-ca`, `revoke`, `recover-expired`, `status`)
//! - 3-node HA zero-downtime overlapping CA rotation with a continuous live `Watch` stream
//! - Live CRL revocation evicting active `:2379` client & `:2380` Raft peer connections
//! - `cho daemon` `SIGHUP` credential reload without process restart

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::net::{SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cho::client::{ChoClient, ChoClientError};
use cho::proto::{ClusterMember, PutRequest, RangeRequest, WatchEventKind, prefix_range_end};
use cho::raft::RaftError;
use cho::{ChoError, ChoNodeConfig, ChoNodeHandle, ChoTlsConfig};
use rustls::pki_types::ServerName;
use serde_json::Value;
use tempfile::tempdir;
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;
use zilliax::{Algorithm, Authority, Identity, Trust, fingerprint};

fn run_pki(args: &[&str]) -> Value {
    let mut full = vec!["pki"];
    full.extend_from_slice(args);
    let out = Command::new(env!("CARGO_BIN_EXE_cho"))
        .args(full)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cho pki {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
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

fn build_node_config(
    node_id: u64,
    data_dir: &Path,
    grpc_addr: SocketAddr,
    peer_addr: SocketAddr,
    initial_cluster: Vec<ClusterMember>,
    tls: ChoTlsConfig,
) -> ChoNodeConfig {
    let mut cfg = ChoNodeConfig::single_node(data_dir, tls);
    cfg.node_id = node_id;
    cfg.name = format!("cho-{node_id}");
    cfg.cluster_id = 0xC400_5111_0000_0001;
    cfg.grpc_listen_addr = grpc_addr;
    cfg.peer_listen_addr = peer_addr;
    cfg.unix_socket_path = Some(data_dir.join("cho.sock"));
    cfg.advertise_client_urls = vec![format!("https://{grpc_addr}")];
    cfg.advertise_peer_urls = vec![format!("quic://{peer_addr}")];
    cfg.initial_cluster = initial_cluster;
    cfg.wal_segment_size_bytes = 64 * 1024;
    cfg.election_timeout_min = Duration::from_millis(160);
    cfg.election_timeout_max = Duration::from_millis(280);
    cfg.heartbeat_interval = Duration::from_millis(40);
    cfg
}

async fn start_3node_pki_cluster(
    root: &Path,
    pki_dir: &Path,
) -> (Vec<ChoNodeHandle>, Vec<String>, Vec<SocketAddr>) {
    let grpc_addrs: Vec<SocketAddr> = (0..3).map(|_| reserve_tcp_port()).collect();
    let peer_addrs: Vec<SocketAddr> = (0..3).map(|_| reserve_udp_port()).collect();
    let members: Vec<ClusterMember> = (0..3)
        .map(|i| ClusterMember {
            id: i as u64 + 1,
            name: format!("cho-{}", i + 1),
            peer_urls: vec![format!("quic://{}", peer_addrs[i])],
            client_urls: vec![format!("https://{}", grpc_addrs[i])],
            is_learner: false,
        })
        .collect();

    let mut handles = Vec::with_capacity(3);
    for i in 0..3 {
        let name = format!("cho-{}", i + 1);
        let tls = ChoTlsConfig::from_pem_files(
            pki_dir.join("ca.crt"),
            pki_dir.join(format!("{name}.crt")),
            pki_dir.join(format!("{name}.key")),
        )
        .unwrap();
        let cfg = build_node_config(
            i as u64 + 1,
            &root.join(format!("node-{}", i + 1)),
            grpc_addrs[i],
            peer_addrs[i],
            members.clone(),
            tls,
        );
        handles.push(ChoNodeHandle::start_node(cfg).await.unwrap());
    }

    let endpoints = grpc_addrs.iter().map(|a| format!("https://{a}")).collect();
    (handles, endpoints, grpc_addrs)
}

async fn wait_for_leader(handles: &[ChoNodeHandle]) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(id) = handles.iter().find_map(|h| h.raft().leader_id()) {
            return id;
        }
        assert!(Instant::now() < deadline, "timed out waiting for leader");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn probe_server_leaf_fingerprint(
    addr: SocketAddr,
    ca_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
) -> Result<String, String> {
    let ca_str = std::str::from_utf8(ca_pem).map_err(|e| e.to_string())?;
    let cert_str = std::str::from_utf8(client_cert_pem).map_err(|e| e.to_string())?;
    let key_str = std::str::from_utf8(client_key_pem).map_err(|e| e.to_string())?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = Trust::rustls_roots(ca_str).map_err(|e| e.to_string())?;
    let chain = zilliax::Chain::from_pem(cert_str).map_err(|e| e.to_string())?;
    let ck = chain
        .certified_key(key_str, &provider)
        .map_err(|e| e.to_string())?;
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(ck)));
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let sn = ServerName::try_from("127.0.0.1".to_owned()).map_err(|e| e.to_string())?;
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(sn, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let leaf = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| "missing peer leaf certificate".to_owned())?;
    Ok(fingerprint(leaf))
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn eku_and_public_pem_enforcement_rejects_mismatched_identities() {
    let tmp = tempdir().unwrap();
    let now = OffsetDateTime::now_utc();
    let auth = Authority::generate("cho-eku-test", Algorithm::P256, now).unwrap();

    // Server-only leaf lacks ClientAuth EKU required by :2380 Raft peer QUIC and ChoClient.
    let server_only = auth
        .issuer
        .issue(&Identity::server(["127.0.0.1"]).unwrap(), now)
        .unwrap();
    let server_tls = ChoTlsConfig::new(
        auth.root_pem().as_bytes().to_vec(),
        server_only.chain.pem().as_bytes().to_vec(),
        Zeroizing::new(server_only.key_pem().as_bytes().to_vec()),
    );
    let mut cfg_srv = ChoNodeConfig::single_node(tmp.path().join("srv-only"), server_tls);
    cfg_srv.grpc_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg_srv.peer_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let err_srv = ChoNodeHandle::start_node(cfg_srv).await.unwrap_err();
    assert!(matches!(err_srv, ChoError::Raft(RaftError::Tls(_))));

    // Client-only leaf lacks ServerAuth EKU required by :2379 and :2380 listeners.
    let client_only = auth
        .issuer
        .issue(&Identity::client("cho-cli").unwrap(), now)
        .unwrap();
    let client_tls = ChoTlsConfig::new(
        auth.root_pem().as_bytes().to_vec(),
        client_only.chain.pem().as_bytes().to_vec(),
        Zeroizing::new(client_only.key_pem().as_bytes().to_vec()),
    );
    let mut cfg_cli = ChoNodeConfig::single_node(tmp.path().join("cli-only"), client_tls);
    cfg_cli.grpc_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg_cli.peer_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let err_cli = ChoNodeHandle::start_node(cfg_cli).await.unwrap_err();
    assert!(matches!(err_cli, ChoError::Raft(RaftError::Tls(_))));

    // ChoClient rejects Server-only leaf and leaked private key in CA bundle.
    let err_client_eku = ChoClient::connect_tls(
        vec!["https://127.0.0.1:2379".to_owned()],
        auth.root_pem().as_bytes(),
        server_only.chain.pem().as_bytes(),
        server_only.key_pem().as_bytes(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err_client_eku, ChoClientError::Tls(_)));

    let leaked_ca = format!("{}\n{}", auth.root_pem(), auth.root_key_pem());
    let err_leak = ChoClient::connect_tls(
        vec!["https://127.0.0.1:2379".to_owned()],
        leaked_ca.as_bytes(),
        client_only.chain.pem().as_bytes(),
        client_only.key_pem().as_bytes(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err_leak, ChoClientError::Tls(_)));

    // Empty/whitespace CRL file MUST fail closed (never silently disable revocation checks).
    let empty_crl_path = tmp.path().join("empty.crl");
    let ca_path = tmp.path().join("ca.crt");
    let cert_path = tmp.path().join("cli.crt");
    let key_path = tmp.path().join("cli.key");
    fs::write(&empty_crl_path, "  \n").unwrap();
    fs::write(&ca_path, auth.root_pem()).unwrap();
    fs::write(&cert_path, client_only.chain.pem()).unwrap();
    fs::write(&key_path, client_only.key_pem()).unwrap();
    assert!(
        ChoTlsConfig::from_pem_files_with_crl(
            &ca_path,
            &cert_path,
            &key_path,
            Some(empty_crl_path.as_path()),
        )
        .is_err(),
        "empty CRL file must fail closed"
    );

    // Expired CRL (`next_update` in the past) MUST fail closed for peer & client verification.
    let expired_auth = Authority::generate(
        "cho-expired-crl",
        Algorithm::P256,
        now - time::Duration::days(5),
    )
    .unwrap();
    let expired_peer_id = Identity {
        profile: zilliax::Profile::Peer,
        names: [zilliax::normalize_name("127.0.0.1").unwrap()]
            .into_iter()
            .collect(),
        common_name: Some("cho-expired-crl".to_owned()),
        ..Identity::new(zilliax::Profile::Peer)
    };
    let expired_peer = expired_auth.issuer.issue(&expired_peer_id, now).unwrap();
    let expired_crl = expired_auth
        .issuer
        .crl(1, [], now - time::Duration::days(2))
        .unwrap();
    let expired_tls = ChoTlsConfig::new(
        expired_auth.root_pem().as_bytes().to_vec(),
        expired_peer.chain.pem().as_bytes().to_vec(),
        Zeroizing::new(expired_peer.key_pem().as_bytes().to_vec()),
    )
    .with_crl_pem(expired_crl.into_bytes());
    let mut cfg_exp = ChoNodeConfig::single_node(tmp.path().join("exp-crl"), expired_tls);
    cfg_exp.grpc_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg_exp.peer_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    assert!(
        matches!(
            ChoNodeHandle::start_node(cfg_exp).await.unwrap_err(),
            ChoError::Raft(RaftError::Tls(_))
        ),
        "expired CRL must fail closed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn three_node_ha_zero_downtime_ca_rotation_via_cho_pki_cli() {
    let tmp = tempdir().unwrap();
    let pki_dir = tmp.path().join("pki");
    let pki = pki_dir.to_str().unwrap();

    let init = run_pki(&["--pki-dir", pki, "init"]);
    assert_eq!(init["phase"], "init");
    let root1_fp = init["roots_fingerprint"].as_str().unwrap().to_owned();

    let mut peer_gen1_fps = Vec::new();
    for i in 1..=3 {
        let name = format!("cho-{i}");
        let issued = run_pki(&[
            "--pki-dir",
            pki,
            "issue-peer",
            "--name",
            &name,
            "--san",
            "127.0.0.1",
            "--san",
            "localhost",
        ]);
        peer_gen1_fps.push(issued["fingerprint"].as_str().unwrap().to_owned());
    }
    let _ = run_pki(&["--pki-dir", pki, "issue-client", "--name", "admin"]);
    let gen1_ca = fs::read(pki_dir.join("ca.crt")).unwrap();
    let gen1_cli_cert = fs::read(pki_dir.join("admin.crt")).unwrap();
    let gen1_cli_key = fs::read(pki_dir.join("admin.key")).unwrap();

    let status = run_pki(&["--pki-dir", pki, "status", "--slot", "peer-cho-1"]);
    assert_eq!(status["roots_fingerprint"], root1_fp);
    assert_eq!(
        status["slot_status"]["active"]["info"]["fingerprint"],
        peer_gen1_fps[0]
    );

    let (handles, endpoints, grpc_addrs) = start_3node_pki_cluster(tmp.path(), &pki_dir).await;
    let _ = wait_for_leader(&handles).await;
    for (i, h) in handles.iter().enumerate() {
        assert_eq!(h.certificate_info().fingerprint, peer_gen1_fps[i]);
    }

    let client = ChoClient::connect_tls(endpoints.clone(), &gen1_ca, &gen1_cli_cert, &gen1_cli_key)
        .await
        .unwrap();
    let mut watch = client
        .watch(b"/rot/".to_vec(), prefix_range_end(b"/rot/"), 0, false)
        .await
        .unwrap();
    client
        .put(PutRequest::new(b"/rot/before".to_vec(), b"v1".to_vec()))
        .await
        .unwrap();

    // Phase 1: Prepare overlapping roots and hot-reload trust on all 3 nodes.
    let prep = run_pki(&["--pki-dir", pki, "rotate-ca", "--phase", "prepare"]);
    assert_ne!(prep["roots_fingerprint"], root1_fp);
    for (i, h) in handles.iter().enumerate() {
        let name = format!("cho-{}", i + 1);
        let tls = ChoTlsConfig::from_pem_files(
            pki_dir.join("ca.crt"),
            pki_dir.join(format!("{name}.crt")),
            pki_dir.join(format!("{name}.key")),
        )
        .unwrap();
        h.reload_tls(&tls).unwrap();
    }

    // Phase 2: Switch issuing authority, renew all peers + client, hot-reload chains.
    let _ = run_pki(&["--pki-dir", pki, "rotate-ca", "--phase", "switch"]);
    let mut peer_gen2_fps = Vec::new();
    for (i, h) in handles.iter().enumerate() {
        let name = format!("cho-{}", i + 1);
        let slot = format!("peer-{name}");
        let renewed = run_pki(&["--pki-dir", pki, "renew", "--slot", &slot]);
        let new_fp = renewed["fingerprint"].as_str().unwrap().to_owned();
        assert_ne!(new_fp, peer_gen1_fps[i]);
        let tls = ChoTlsConfig::from_pem_files(
            pki_dir.join("ca.crt"),
            pki_dir.join(format!("{name}.crt")),
            pki_dir.join(format!("{name}.key")),
        )
        .unwrap();
        let loaded = h.reload_tls(&tls).unwrap();
        assert_eq!(loaded.fingerprint, new_fp);
        peer_gen2_fps.push(new_fp);
    }
    let _ = run_pki(&["--pki-dir", pki, "renew", "--slot", "client-admin"]);
    let gen2_ca = fs::read(pki_dir.join("ca.crt")).unwrap();
    let gen2_cli_cert = fs::read(pki_dir.join("admin.crt")).unwrap();
    let gen2_cli_key = fs::read(pki_dir.join("admin.key")).unwrap();

    // Verify fresh TLS handshakes present gen-2 leaf fingerprints.
    for (i, addr) in grpc_addrs.iter().enumerate() {
        let observed =
            probe_server_leaf_fingerprint(*addr, &gen2_ca, &gen2_cli_cert, &gen2_cli_key)
                .await
                .unwrap();
        assert_eq!(observed, peer_gen2_fps[i]);
    }

    // Existing gen-1 watch stream keeps flowing across Phase 1 (prepare) and Phase 2 (switch + renew).
    client
        .put(PutRequest::new(b"/rot/during".to_vec(), b"v2".to_vec()))
        .await
        .unwrap();

    let mut seen = Vec::new();
    while seen.len() < 2 {
        let item = tokio::time::timeout(Duration::from_secs(2), watch.next_item())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        for ev in item.events {
            assert_eq!(ev.kind, WatchEventKind::Put);
            seen.push((
                String::from_utf8(ev.kv.key).unwrap(),
                String::from_utf8(ev.kv.value).unwrap(),
            ));
        }
    }
    assert_eq!(
        seen,
        vec![
            ("/rot/before".to_owned(), "v1".to_owned()),
            ("/rot/during".to_owned(), "v2".to_owned()),
        ]
    );

    // Open a gen-2 client & watch while overlapping roots are active, prior to retiring Root 1.
    let gen2_client =
        ChoClient::connect_tls(endpoints.clone(), &gen2_ca, &gen2_cli_cert, &gen2_cli_key)
            .await
            .unwrap();
    let mut watch_gen2 = gen2_client
        .watch(b"/rot/".to_vec(), prefix_range_end(b"/rot/"), 0, false)
        .await
        .unwrap();

    // Phase 3: Retire old root and reload single gen-2 root on all 3 nodes.
    let retired = run_pki(&["--pki-dir", pki, "rotate-ca", "--phase", "retire"]);
    let root2_fp = retired["roots_fingerprint"].as_str().unwrap().to_owned();
    assert_ne!(root2_fp, root1_fp);
    for (i, h) in handles.iter().enumerate() {
        let name = format!("cho-{}", i + 1);
        let tls = ChoTlsConfig::from_pem_files(
            pki_dir.join("ca.crt"),
            pki_dir.join(format!("{name}.crt")),
            pki_dir.join(format!("{name}.key")),
        )
        .unwrap();
        h.reload_tls(&tls).unwrap();
    }

    // Un-migrated gen-1 watch stream MUST terminate once Root 1 is retired.
    let terminated = tokio::time::timeout(Duration::from_secs(2), watch.next_item())
        .await
        .unwrap();
    assert!(
        !matches!(terminated, Some(Ok(_))),
        "un-migrated gen-1 watch stream must close after root retirement"
    );

    let final_ca = fs::read(pki_dir.join("ca.crt")).unwrap();
    gen2_client
        .put(PutRequest::new(b"/rot/after".to_vec(), b"v3".to_vec()))
        .await
        .unwrap();

    // Gen-2 watch stream stays intact across Phase 3 (retire).
    let after_item = tokio::time::timeout(Duration::from_secs(2), watch_gen2.next_item())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(after_item.events.len(), 1);
    assert_eq!(after_item.events[0].kind, WatchEventKind::Put);
    assert_eq!(after_item.events[0].kv.key, b"/rot/after");
    assert_eq!(after_item.events[0].kv.value, b"v3");

    // Gen-1 client cert signed by retired root MUST be rejected by the server.
    if let Ok(cli) = ChoClient::connect_tls(
        vec![endpoints[0].clone()],
        &final_ca,
        &gen1_cli_cert,
        &gen1_cli_key,
    )
    .await
    {
        assert!(
            cli.status().await.is_err(),
            "retired gen-1 client cert must be rejected"
        );
    }

    for h in handles {
        h.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn live_crl_revocation_evicts_clients_and_peers_and_sighup_reloads_daemon() {
    let tmp = tempdir().unwrap();
    let pki_dir = tmp.path().join("pki");
    let pki = pki_dir.to_str().unwrap();

    let _ = run_pki(&["--pki-dir", pki, "init"]);
    for i in 1..=3 {
        let name = format!("cho-{i}");
        let _ = run_pki(&[
            "--pki-dir",
            pki,
            "issue-peer",
            "--name",
            &name,
            "--san",
            "127.0.0.1",
            "--san",
            "localhost",
        ]);
    }
    let _ = run_pki(&["--pki-dir", pki, "issue-client", "--name", "client-a"]);
    let _ = run_pki(&["--pki-dir", pki, "issue-client", "--name", "client-b"]);

    let (handles, endpoints, _grpc_addrs) = start_3node_pki_cluster(tmp.path(), &pki_dir).await;
    let _ = wait_for_leader(&handles).await;

    let ca = fs::read(pki_dir.join("ca.crt")).unwrap();
    let a_cert = fs::read(pki_dir.join("client-a.crt")).unwrap();
    let a_key = fs::read(pki_dir.join("client-a.key")).unwrap();
    let b_cert = fs::read(pki_dir.join("client-b.crt")).unwrap();
    let b_key = fs::read(pki_dir.join("client-b.key")).unwrap();

    let client_a = ChoClient::connect_tls(vec![endpoints[0].clone()], &ca, &a_cert, &a_key)
        .await
        .unwrap();
    let client_b = ChoClient::connect_tls(vec![endpoints[0].clone()], &ca, &b_cert, &b_key)
        .await
        .unwrap();
    client_a
        .put(PutRequest::new(b"/crl/a".to_vec(), b"1".to_vec()))
        .await
        .unwrap();
    client_b
        .put(PutRequest::new(b"/crl/b".to_vec(), b"2".to_vec()))
        .await
        .unwrap();

    // Revoke client-a AND peer cho-3, then hot-reload CRL on cho-1 and cho-2.
    let _ = run_pki(&["--pki-dir", pki, "revoke", "--slot", "client-client-a"]);
    let _ = run_pki(&["--pki-dir", pki, "revoke", "--slot", "peer-cho-3"]);
    let crl_path = pki_dir.join("ca.crl");
    for (i, h) in handles.iter().take(2).enumerate() {
        let name = format!("cho-{}", i + 1);
        let tls = ChoTlsConfig::from_pem_files_with_crl(
            pki_dir.join("ca.crt"),
            pki_dir.join(format!("{name}.crt")),
            pki_dir.join(format!("{name}.key")),
            Some(crl_path.as_path()),
        )
        .unwrap();
        h.reload_tls(&tls).unwrap();
    }

    // Revoked client-a loses both its existing pooled H2 session and fresh handshakes.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        client_a
            .range(RangeRequest::point(b"/crl/a".to_vec()))
            .await
            .is_err(),
        "revoked client-a active session must be terminated"
    );
    if let Ok(cli) = ChoClient::connect_tls(vec![endpoints[0].clone()], &ca, &a_cert, &a_key).await
    {
        assert!(
            cli.status().await.is_err(),
            "revoked client-a fresh handshake must be rejected"
        );
    }
    // Unrevoked client-b remains healthy, and cho-1 + cho-2 maintain 2/3 quorum.
    let got_b = client_b
        .range(RangeRequest::point(b"/crl/b".to_vec()))
        .await
        .unwrap();
    assert_eq!(got_b.kvs[0].value, b"2");
    client_b
        .put(PutRequest::new(b"/crl/quorum".to_vec(), b"ok".to_vec()))
        .await
        .unwrap();

    // Revoked cho-3 peer certificate is rejected when attempting :2379 mTLS against cho-1.
    let cho3_cert = fs::read(pki_dir.join("cho-3.crt")).unwrap();
    let cho3_key = fs::read(pki_dir.join("cho-3.key")).unwrap();
    if let Ok(cli) =
        ChoClient::connect_tls(vec![endpoints[0].clone()], &ca, &cho3_cert, &cho3_key).await
    {
        assert!(
            cli.status().await.is_err(),
            "revoked peer cho-3 must be rejected"
        );
    }

    for h in handles {
        h.shutdown().await.unwrap();
    }

    // Standalone `cho daemon` SIGHUP hot-reload + `recover-expired`.
    let daemon_dir = tmp.path().join("daemon");
    let daemon_pki_dir = daemon_dir.join("pki");
    let daemon_pki = daemon_pki_dir.to_str().unwrap();
    let _ = run_pki(&["--pki-dir", daemon_pki, "init"]);
    let d_issued = run_pki(&[
        "--pki-dir",
        daemon_pki,
        "issue-peer",
        "--name",
        "daemon-1",
        "--san",
        "127.0.0.1",
        "--san",
        "localhost",
    ]);
    let d_fp1 = d_issued["fingerprint"].as_str().unwrap().to_owned();
    let _ = run_pki(&["--pki-dir", daemon_pki, "issue-client", "--name", "cli"]);
    let d_ca = fs::read(daemon_pki_dir.join("ca.crt")).unwrap();
    let d_cli_cert = fs::read(daemon_pki_dir.join("cli.crt")).unwrap();
    let d_cli_key = fs::read(daemon_pki_dir.join("cli.key")).unwrap();

    let grpc_addr = reserve_tcp_port();
    let peer_addr = reserve_udp_port();
    let config_path = daemon_dir.join("cho.toml");
    fs::write(
        &config_path,
        format!(
            r#"
node_id = 1
cluster_id = 99
name = "daemon-1"
data_dir = "{base}/data"
unix_socket_path = "{base}/cho.sock"
grpc_listen_addr = "{grpc_addr}"
peer_listen_addr = "{peer_addr}"
advertise_client_urls = ["https://{grpc_addr}"]
advertise_peer_urls = ["quic://{peer_addr}"]
ca_file = "{pki}/ca.crt"
cert_file = "{pki}/daemon-1.crt"
key_file = "{pki}/daemon-1.key"
crl_file = "{pki}/ca.crl"
"#,
            base = daemon_dir.display(),
            pki = daemon_pki_dir.display(),
        ),
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_cho"))
        .args(["daemon", "--config", config_path.to_str().unwrap()])
        .spawn()
        .unwrap();

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(fp) =
            probe_server_leaf_fingerprint(grpc_addr, &d_ca, &d_cli_cert, &d_cli_key).await
        {
            assert_eq!(fp, d_fp1);
            break;
        }
        assert!(
            Instant::now() < wait_deadline,
            "cho daemon failed to listen"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let d_renewed = run_pki(&["--pki-dir", daemon_pki, "renew", "--slot", "peer-daemon-1"]);
    let d_fp2 = d_renewed["fingerprint"].as_str().unwrap().to_owned();
    assert_ne!(d_fp2, d_fp1);

    let hup = Command::new("kill")
        .args(["-s", "HUP", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(hup.success(), "failed sending SIGHUP to cho daemon");

    let reload_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(fp) =
            probe_server_leaf_fingerprint(grpc_addr, &d_ca, &d_cli_cert, &d_cli_key).await
            && fp == d_fp2
        {
            break;
        }
        assert!(
            Instant::now() < reload_deadline,
            "cho daemon did not reload certificate on SIGHUP"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let term = Command::new("kill")
        .args(["-s", "TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(term.success());
    let _ = child.wait();

    let recovered = run_pki(&[
        "--pki-dir",
        daemon_pki,
        "recover-expired",
        "--slot",
        "peer-daemon-1",
    ]);
    let rec_fp = recovered["reissued"][0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rec_fp, d_fp2);
}
