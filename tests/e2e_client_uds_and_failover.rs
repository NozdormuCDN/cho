//! `ChoClient` Unix Domain Socket (`/run/cho/cho.sock`) fast-path, hybrid UDS -> mTLS H2 failover,
//! and crash recovery from a stale manifest and WAL tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::net::SocketAddr;
use std::time::Duration;

use cho::client::ChoClient;
use cho::proto::{
    CompareOp, DeleteRangeRequest, LeaseGrantRequest, LeaseRevokeRequest, PutRequest, RangeRequest,
    TxnCompare, TxnOp, TxnRequest, WatchEventKind, prefix_range_end,
};
use cho::storage::EncryptMode;
use cho::{ChoNodeConfig, ChoNodeHandle, ChoTlsConfig};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256};
use tempfile::tempdir;
use zeroize::Zeroizing;

#[path = "e2e_client_uds_and_failover/lifecycle.rs"]
mod lifecycle;

fn make_tls_bundle() -> (ChoTlsConfig, Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(vec!["cho-ca".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let srv_cert = CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
        .unwrap()
        .signed_by(&srv_key, &issuer)
        .unwrap();

    let cli_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cli_cert = CertificateParams::new(vec!["bob-server".to_owned()])
        .unwrap()
        .signed_by(&cli_key, &issuer)
        .unwrap();

    let ca_pem = ca_cert.pem().into_bytes();
    let tls = ChoTlsConfig {
        ca_pem: ca_pem.clone(),
        cert_pem: srv_cert.pem().into_bytes(),
        key_pem: Zeroizing::new(srv_key.serialize_pem().into_bytes()),
    };
    (
        tls,
        ca_pem,
        cli_cert.pem().into_bytes(),
        cli_key.serialize_pem().into_bytes(),
    )
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cho_client_unix_socket_and_tls_failover() {
    let tmp = tempdir().unwrap();
    let (tls, ca_pem, cli_cert, cli_key) = make_tls_bundle();

    let sock_path = tmp.path().join("run").join("cho.sock");
    let mut cfg = ChoNodeConfig::single_node(tmp.path().join("data"), tls);
    cfg.grpc_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.peer_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.unix_socket_path = Some(sock_path.clone());

    let node = ChoNodeHandle::start_node(cfg).await.unwrap();
    let remote_url = format!("https://{}", node.local_grpc_addr());

    // 1. Pure Unix Domain Socket fast-path client
    let uds_client = ChoClient::connect_unix(&sock_path).await.unwrap();
    let mut watch = uds_client
        .watch(
            b"/registry/services/".to_vec(),
            prefix_range_end(b"/registry/services/"),
            0,
            true,
        )
        .await
        .unwrap();

    let put_r = uds_client
        .put(PutRequest::new(
            b"/registry/services/default/kubernetes".to_vec(),
            b"10.43.0.1".to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(put_r.header.revision, 2);

    let item = tokio::time::timeout(Duration::from_secs(2), watch.next_item())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(item.events.len(), 1);
    assert_eq!(item.events[0].kind, WatchEventKind::Put);
    assert_eq!(item.events[0].kv.value, b"10.43.0.1");

    let lease = uds_client
        .lease_grant(LeaseGrantRequest { ttl: 30, id: 9001 })
        .await
        .unwrap();
    assert_eq!(lease.id, 9001);
    uds_client
        .put(PutRequest {
            key: b"/registry/leases/node-1".to_vec(),
            value: b"ready".to_vec(),
            lease: 9001,
            ..PutRequest::default()
        })
        .await
        .unwrap();
    uds_client
        .lease_revoke(LeaseRevokeRequest { id: 9001 })
        .await
        .unwrap();
    assert_eq!(
        uds_client
            .range(RangeRequest::point(b"/registry/leases/node-1".to_vec()))
            .await
            .unwrap()
            .kvs
            .len(),
        0
    );

    // 2. Hybrid `connect_unix_with_tls_failover`: works over local UDS, and when local UDS socket
    // disappears (simulating local proxy/socket outage), seamlessly fails over to mTLS HTTP/2!
    let hybrid = ChoClient::connect_unix_with_tls_failover(
        &sock_path,
        vec![
            "https://127.0.0.1:1".to_owned(), // unreachable dead endpoint tested first in failover list
            remote_url,
        ],
        &ca_pem,
        &cli_cert,
        &cli_key,
    )
    .await
    .unwrap();

    let r1 = hybrid
        .range(RangeRequest::point(
            b"/registry/services/default/kubernetes".to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(r1.kvs[0].value, b"10.43.0.1");

    // Remove the Unix socket file so UDS connection fails -> hybrid MUST transparently fail over to mTLS H2!
    fs::remove_file(&sock_path).unwrap();

    let txn_res = hybrid
        .txn(TxnRequest {
            compares: vec![TxnCompare::value(
                b"/registry/services/default/kubernetes".to_vec(),
                CompareOp::Equal,
                b"10.43.0.1".to_vec(),
            )],
            success: vec![TxnOp::Put(PutRequest::new(
                b"/registry/services/default/kubernetes".to_vec(),
                b"10.43.0.2".to_vec(),
            ))],
            failure: Vec::new(),
        })
        .await
        .unwrap();
    assert!(txn_res.succeeded);

    let r2 = hybrid
        .range(RangeRequest::point(
            b"/registry/services/default/kubernetes".to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(r2.kvs[0].value, b"10.43.0.2");

    let del_res = hybrid
        .delete_range(DeleteRangeRequest::point(
            b"/registry/services/default/kubernetes".to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(del_res.deleted, 1);

    let snap = hybrid.snapshot().await.unwrap();
    assert!(!snap.is_empty(), "snapshot bytes must be non-empty");

    node.shutdown().await.unwrap();
}

#[tokio::test]
async fn crash_recovery_replays_wal_over_stale_manifest_with_secrets_encryption() {
    let tmp = tempdir().unwrap();
    let (tls, _ca, _cert, _key) = make_tls_bundle();
    let data_dir = tmp.path().join("crash_node");
    let sock_path = tmp.path().join("crash.sock");
    let kek = [0xA5u8; 32];

    let make_cfg = |tls_c: ChoTlsConfig| {
        let mut cfg = ChoNodeConfig::single_node(&data_dir, tls_c);
        cfg.grpc_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        cfg.peer_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        cfg.unix_socket_path = Some(sock_path.clone());
        cfg.encrypt_mode = EncryptMode::SecretsOnly;
        cfg.encryption_key = Some(kek);
        cfg.wal_segment_size_bytes = 16 * 1024;
        cfg
    };

    let stale_manifest = tmp.path().join("stale_mvcc.manifest");
    {
        let node = ChoNodeHandle::start_node(make_cfg(tls.clone()))
            .await
            .unwrap();
        let client = ChoClient::connect_unix(&sock_path).await.unwrap();
        for i in 0..10u32 {
            client
                .put(PutRequest::new(
                    format!("/registry/pods/default/p-{i}").into_bytes(),
                    format!("pod-spec-{i}").into_bytes(),
                ))
                .await
                .unwrap();
        }
        node.raft().mvcc().flush_durable().unwrap();
        fs::copy(data_dir.join("mvcc.manifest"), &stale_manifest).unwrap();

        for i in 10..35u32 {
            client
                .put(PutRequest::new(
                    format!("/registry/secrets/default/sec-{i}").into_bytes(),
                    format!("top-secret-token-{i}").into_bytes(),
                ))
                .await
                .unwrap();
        }
        node.shutdown().await.unwrap();
    }

    let secret = b"top-secret-token-";
    for entry in fs::read_dir(data_dir.join("wal")).unwrap() {
        let contents = fs::read(entry.unwrap().path()).unwrap();
        assert!(!contents.windows(secret.len()).any(|bytes| bytes == secret));
    }
    fs::copy(&stale_manifest, data_dir.join("mvcc.manifest")).unwrap();

    let recovered = ChoNodeHandle::start_node(make_cfg(tls)).await.unwrap();
    let client = ChoClient::connect_unix(&sock_path).await.unwrap();

    let st = client.status().await.unwrap();
    assert_eq!(st.header.revision, 36);
    assert_eq!(st.raft_applied_index, 38);
    assert_eq!(st.raft_index, st.raft_applied_index);

    let secrets = client
        .range(RangeRequest::prefix(b"/registry/secrets/default/".to_vec()))
        .await
        .unwrap();
    assert_eq!(secrets.count, 25);
    assert_eq!(secrets.kvs[0].value, b"top-secret-token-10");

    recovered.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cho_ctl_cli_subcommands_end_to_end() {
    let tmp = tempdir().unwrap();
    let (tls, _ca, _cert, _key) = make_tls_bundle();
    let sock_path = tmp.path().join("ctl.sock");
    let snap_out = tmp.path().join("backup.snap");

    let mut cfg = ChoNodeConfig::single_node(tmp.path().join("ctl_data"), tls);
    cfg.grpc_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.peer_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.unix_socket_path = Some(sock_path.clone());

    let node = ChoNodeHandle::start_node(cfg).await.unwrap();
    let sock_c = sock_path.clone();
    let snap_c = snap_out.clone();

    tokio::task::spawn_blocking(move || {
        let bin = env!("CARGO_BIN_EXE_cho");

        let put_out = std::process::Command::new(bin)
            .args(["ctl", "--socket"])
            .arg(&sock_c)
            .args(["put", "/cli/greeting", "hello-cho"])
            .output()
            .unwrap();
        assert!(put_out.status.success());

        let get_out = std::process::Command::new(bin)
            .args(["ctl", "--socket"])
            .arg(&sock_c)
            .args(["get", "/cli/", "--prefix"])
            .output()
            .unwrap();
        assert!(get_out.status.success());
        let stdout_str = String::from_utf8(get_out.stdout).unwrap();
        assert!(stdout_str.contains("/cli/greeting") && stdout_str.contains("hello-cho"));

        let status_out = std::process::Command::new(bin)
            .args(["ctl", "--socket"])
            .arg(&sock_c)
            .arg("status")
            .output()
            .unwrap();
        assert!(status_out.status.success());

        let members_out = std::process::Command::new(bin)
            .args(["ctl", "--socket"])
            .arg(&sock_c)
            .arg("member-list")
            .output()
            .unwrap();
        assert!(members_out.status.success());

        let snap_cmd = std::process::Command::new(bin)
            .args(["ctl", "--socket"])
            .arg(&sock_c)
            .arg("snapshot")
            .arg(&snap_c)
            .output()
            .unwrap();
        assert!(snap_cmd.status.success());
        assert!(fs::metadata(&snap_c).unwrap().len() > 0);

        let del_out = std::process::Command::new(bin)
            .args(["ctl", "--socket"])
            .arg(&sock_c)
            .args(["del", "/cli/greeting"])
            .output()
            .unwrap();
        assert!(del_out.status.success());
    })
    .await
    .unwrap();

    node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cho_daemon_hearthstone_toml_auto_kek_uds_perms_and_sigterm_graceful_flush() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempdir().unwrap();
    let (tls, _ca, _cert, _key) = make_tls_bundle();
    let pki_dir = tmp.path().join("hearth-state-pki");
    fs::create_dir_all(&pki_dir).unwrap();
    let ca_path = pki_dir.join("cluster-ca.crt");
    let cert_path = pki_dir.join("cho-server.crt");
    let key_path = pki_dir.join("cho-server.key");
    let kek_path = pki_dir.join("cho.kek");
    fs::write(&ca_path, &tls.ca_pem).unwrap();
    fs::write(&cert_path, &tls.cert_pem).unwrap();
    fs::write(&key_path, &*tls.key_pem).unwrap();

    let run_sock = tmp.path().join("ephem-run").join("cho").join("cho.sock");
    let data_dir = tmp.path().join("hearth-data-cho");
    let toml_path = tmp.path().join("cho.toml");

    // Exact Hearthstone-style `cho.toml` (`ca_cert_path`, `kek_path`, `advertise_ip`, no `name`, no pre-existing `cho.kek`)!
    let toml_body = format!(
        "node_id = 1\n\
         data_dir = \"{}\"\n\
         kek_path = \"{}\"\n\
         grpc_listen_addr = \"127.0.0.1:0\"\n\
         peer_listen_addr = \"127.0.0.1:0\"\n\
         unix_socket_path = \"{}\"\n\
         advertise_ip = \"127.0.0.1\"\n\
         ca_cert_path = \"{}\"\n\
         tls_cert_path = \"{}\"\n\
         tls_key_path = \"{}\"\n\
         wal_region_bytes = 2097152\n\
         l1_cache_max_bytes = 16777216\n\
         peer_profile = \"lan\"\n",
        data_dir.display(),
        kek_path.display(),
        run_sock.display(),
        ca_path.display(),
        cert_path.display(),
        key_path.display(),
    );
    fs::write(&toml_path, toml_body).unwrap();

    let bin = env!("CARGO_BIN_EXE_cho");
    let mut command = std::process::Command::new(bin);
    #[cfg(target_os = "linux")]
    let receive = notifications(&mut command);
    let mut child = command
        .args(["daemon", "--config"])
        .arg(&toml_path)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();

    for _ in 0..80 {
        if run_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(run_sock.exists(), "cho.sock must come online");

    // Verify Day-0 auto-generated 32-byte `cho.kek` (`0o600`), `/run/cho` (`0o750`), and `cho.sock` (`0o600`)!
    let kek_meta = fs::metadata(&kek_path).unwrap();
    assert_eq!(kek_meta.len(), 32);
    assert_eq!(kek_meta.permissions().mode() & 0o777, 0o600);
    let sock_parent_meta = fs::metadata(run_sock.parent().unwrap()).unwrap();
    assert_eq!(sock_parent_meta.permissions().mode() & 0o777, 0o750);
    let sock_meta = fs::metadata(&run_sock).unwrap();
    assert_eq!(sock_meta.permissions().mode() & 0o777, 0o600);

    // Write a K8s Secret through UDS (encrypted at rest under `SecretsOnly` with the auto-generated KEK),
    // then send `SIGTERM` (`hearthd` PID 1 supervisor stop signal) and verify clean exit `0` + `cho.sock` unlink!
    let client = ChoClient::connect_unix(&run_sock).await.unwrap();
    let members = client.member_list(true).await.unwrap().members;
    assert_eq!(members.len(), 1);
    for url in [&members[0].peer_urls[0], &members[0].client_urls[0]] {
        let advertised = url::Url::parse(url).unwrap();
        assert_eq!(advertised.host_str(), Some("127.0.0.1"));
        assert!(advertised.port().is_some_and(|port| port > 0));
    }
    client
        .put(PutRequest::new(
            b"/registry/secrets/default/tpm-sealed".to_vec(),
            b"hearthstone-luks2-secret".to_vec(),
        ))
        .await
        .unwrap();
    drop(client);

    #[cfg(target_os = "linux")]
    let first = [receive(), receive()];

    let pid_s = child.id().to_string();
    let kill_st = std::process::Command::new("kill")
        .args(["-TERM", &pid_s])
        .status()
        .unwrap();
    assert!(kill_st.success());

    let exit_status = tokio::task::spawn_blocking(move || child.wait().unwrap())
        .await
        .unwrap();
    assert!(exit_status.success(), "cho daemon must exit 0 on SIGTERM");
    #[cfg(target_os = "linux")]
    {
        assert_eq!(first[0], b"READY=1");
        assert_eq!(first[1], b"WATCHDOG=1");
        assert!((0..12).any(|_| receive() == b"STOPPING=1"));
    }
    assert!(
        !run_sock.exists(),
        "cho.sock must be unlinked on SIGTERM shutdown"
    );
}

#[cfg(target_os = "linux")]
fn notifications(command: &mut std::process::Command) -> impl Fn() -> Vec<u8> + use<> {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let name = format!("cho-test-{}", std::process::id());
    let receiver =
        UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(&name).unwrap()).unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    command
        .env("NOTIFY_SOCKET", format!("@{name}"))
        .env("WATCHDOG_USEC", "200000");
    move || {
        let mut buf = [0; 128];
        let n = receiver.recv(&mut buf).unwrap_or(0);
        buf[..n].to_vec()
    }
}
