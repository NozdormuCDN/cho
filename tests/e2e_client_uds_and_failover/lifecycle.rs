use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use cho::client::ChoClient;
use cho::proto::PutRequest;
use cho::{ChoDaemonToml, ChoNodeConfig, ChoNodeHandle};
use serde_json::{Value, json};
use tempfile::tempdir;

use super::make_tls_bundle;

const KEY: &str = "/registry/secrets/default/rollback";

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cho"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn success(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn daemon_wan_profile_leaves_time_for_a_peer_round_trip() {
    use cho::raft::RaftConfig;
    use openraft::network::RPCOption;

    let dir = tempdir().unwrap();
    let config = fs::read_to_string(write_config(dir.path())).unwrap();
    let defaults = RaftConfig::default();
    for (profile, expected) in [
        ("lan", defaults.clone()),
        ("wan", defaults.with_wan_profile()),
    ] {
        let parsed = ChoDaemonToml::from_toml_str(&format!(
            "peer_profile = \"{profile}\"\nmax_pipeline_inflight = 4\n{config}"
        ))
        .unwrap()
        .into_node_config()
        .unwrap();
        assert_eq!(parsed.heartbeat_interval, expected.heartbeat_interval);
        assert_eq!(parsed.election_timeout_min, expected.election_timeout_min);
        assert_eq!(parsed.election_timeout_max, expected.election_timeout_max);
        assert_eq!(parsed.max_pipeline_inflight, 4);
        if profile == "wan" {
            assert!(
                RPCOption::new(parsed.heartbeat_interval)
                    .soft_ttl()
                    .as_millis()
                    > 250
            );
            assert!(parsed.election_timeout_min >= parsed.heartbeat_interval * 3);
        }
    }
}

#[test]
fn reader_contract_requires_both_directions() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let manifest = run(dir, &["storage", "manifest"]);
    let current = success(&manifest);
    assert_eq!(current["writer"], 5);
    let check = |candidate: &Value| {
        fs::write(dir.join("candidate"), candidate.to_string()).unwrap();
        run(dir, &["storage", "manifest", "--check", "candidate"])
    };
    assert_eq!(success(&check(&current)), current);
    for (field, value) in [
        ("schema", json!(2)),
        ("writer", json!(1)),
        ("readers", json!([1])),
    ] {
        let mut other = current.clone();
        other[field] = value;
        assert!(!check(&other).status.success());
    }
}

fn write_config(dir: &Path) -> std::path::PathBuf {
    let (tls, ..) = make_tls_bundle();
    fs::write(dir.join("ca"), &tls.ca_pem).unwrap();
    fs::write(dir.join("cert"), &tls.cert_pem).unwrap();
    fs::write(dir.join("key"), &*tls.key_pem).unwrap();
    let config = dir.join("cho.toml");
    fs::write(
        &config,
        format!(
            r#"
node_id = 7
cluster_id = 42
name = "server"
data_dir = "{base}/data"
unix_socket_path = "{base}/run/cho.sock"
grpc_listen_addr = "127.0.0.1:0"
peer_listen_addr = "127.0.0.1:0"
advertise_client_urls = ["https://127.0.0.1:2379"]
advertise_peer_urls = ["quic://127.0.0.1:2380"]
ca_file = "{base}/ca"
cert_file = "{base}/cert"
key_file = "{base}/key"
encrypt_mode = "SecretsOnly"
kek_file = "{base}/kek"
"#,
            base = dir.display()
        ),
    )
    .unwrap();
    config
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_checkpoint_checks_the_stopped_volume_without_repair_or_creation() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let config = write_config(dir);
    let capture = || {
        run(
            dir,
            &[
                "storage",
                "checkpoint",
                "--config",
                "cho.toml",
                "--key",
                KEY,
            ],
        )
    };
    let verify = || {
        run(
            dir,
            &[
                "storage",
                "verify",
                "--config",
                "cho.toml",
                "--checkpoint",
                "point",
            ],
        )
    };
    assert!(!capture().status.success());
    let kek = dir.join("kek");
    assert!(!kek.exists() && !dir.join("data").exists());
    let load = || {
        ChoDaemonToml::from_toml_path(&config)
            .unwrap()
            .into_node_config()
    };
    let node = ChoNodeHandle::start_node(load().unwrap()).await.unwrap();
    let client = ChoClient::connect_unix(dir.join("run/cho.sock"))
        .await
        .unwrap();
    let record = client
        .put(PutRequest::new(
            KEY.as_bytes().to_vec(),
            b"private-value".to_vec(),
        ))
        .await
        .unwrap();
    assert!(!capture().status.success());
    node.shutdown().await.unwrap();
    let captured = capture();
    let point = success(&captured);
    assert_eq!(point["revision"], record.header.revision);
    assert_eq!(point["cluster_id"], 42);
    assert_eq!(point["member_id"], 7);
    assert_eq!(point["commit_index"], 3);
    assert!(!point.to_string().contains("private-value"));
    let path = dir.join("point");
    fs::write(&path, &captured.stdout).unwrap();
    assert_eq!(success(&verify()), point);
    for (field, value) in [
        ("cluster_id", json!(43)),
        ("member_id", json!(8)),
        ("members", json!([])),
        ("revision", json!(3)),
        ("commit_index", json!(2)),
    ] {
        let mut other = point.clone();
        other[field] = value;
        fs::write(&path, other.to_string()).unwrap();
        assert!(!verify().status.success());
    }
    fs::write(&path, &captured.stdout).unwrap();
    let original = fs::read(&kek).unwrap();
    fs::write(&kek, [8; 32]).unwrap();
    assert!(!verify().status.success());
    fs::remove_file(&kek).unwrap();
    assert!(!verify().status.success() && load().is_err());
    assert!(!kek.exists());
    fs::write(&kek, original).unwrap();
    let wal = dir.join("data/wal/wal_seg_00000001.dat");
    let mut damaged = fs::read(&wal).unwrap();
    damaged[5] ^= 1;
    fs::write(&wal, &damaged).unwrap();
    assert!(!verify().status.success());
    assert_eq!(fs::read(&wal).unwrap(), damaged);
}

#[tokio::test]
async fn unsupported_volumes_remain_untouched_before_key_generation() {
    for leftover in ["mvcc.redb", "mvcc.manifest.5-2.segment", "mvcc.manifest"] {
        let tmp = tempdir().unwrap();
        let dir = tmp.path();
        let config = write_config(dir);
        let volume = dir.join("data");
        fs::create_dir(&volume).unwrap();
        fs::write(volume.join(leftover), b"preserve me").unwrap();
        let daemon = ChoDaemonToml::from_toml_path(&config).unwrap();
        assert!(daemon.into_node_config().is_err(), "{leftover}");
        let mut node = ChoNodeConfig::single_node(&volume, make_tls_bundle().0);
        node.grpc_listen_addr.set_port(0);
        node.peer_listen_addr.set_port(0);
        node.unix_socket_path = None;
        assert!(ChoNodeHandle::start_node(node).await.is_err());
        assert_eq!(fs::read_dir(&volume).unwrap().count(), 1);
        assert_eq!(fs::read(volume.join(leftover)).unwrap(), b"preserve me");
        assert!(!dir.join("kek").exists());
    }
}

#[tokio::test]
async fn only_the_openraft_epoch_can_be_opened() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let path = write_config(dir);
    let load = || {
        ChoDaemonToml::from_toml_path(&path)
            .unwrap()
            .into_node_config()
            .unwrap()
    };
    let start = || ChoNodeHandle::start_node(load());
    let node = start().await.unwrap();
    ChoClient::connect_unix(dir.join("run/cho.sock"))
        .await
        .unwrap()
        .put(PutRequest::new(KEY.as_bytes().to_vec(), vec![7]))
        .await
        .unwrap();
    node.shutdown().await.unwrap();
    let manifest = dir.join("data/mvcc.manifest");
    let config = ChoDaemonToml::from_toml_path(&path).unwrap();
    let proof = cho::server::Checkpoint::capture(&config, KEY).unwrap();
    proof.verify(&config).unwrap();
    let mut bytes = fs::read(&manifest).unwrap();
    for epoch in [1, 2, 3, 4, 99] {
        bytes[4] = epoch;
        let checksum = crc32fast::hash(&bytes[4..]);
        bytes[..4].copy_from_slice(&checksum.to_le_bytes());
        fs::write(&manifest, &bytes).unwrap();
        assert!(proof.verify(&config).is_err());
        assert!(start().await.is_err());
        assert_eq!(fs::read(&manifest).unwrap(), bytes);
    }
    assert!(!dir.join("run/cho.sock").exists());
}

#[test]
fn readiness_rejects_stale_and_unresponsive_local_sockets() {
    use std::os::unix::net::UnixListener;
    let tmp = tempdir().unwrap();
    let path = tmp.path().join("stale.sock");
    let probe = || run(tmp.path(), &["ctl", "--socket", "stale.sock", "ready"]);
    let listener = UnixListener::bind(&path).unwrap();
    let stalled = probe();
    assert!(String::from_utf8_lossy(&stalled.stderr).contains("timed out"));
    drop(listener);
    assert!(!probe().status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_readiness_survives_missing_quorum_and_checks_restored_records() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let config = ChoDaemonToml::from_toml_path(&write_config(dir)).unwrap();
    let mut cfg = config.clone().into_node_config().unwrap();
    let ready = || run(dir, &["ctl", "--socket", "run/cho.sock", "ready"]);
    let check = || {
        run(
            dir,
            &[
                "ctl",
                "--socket",
                "run/cho.sock",
                "ready",
                "--checkpoint",
                "point",
            ],
        )
    };
    let node = ChoNodeHandle::start_node(cfg.clone()).await.unwrap();
    let client = ChoClient::connect_unix(dir.join("run/cho.sock"))
        .await
        .unwrap();
    let record = PutRequest::new(KEY.as_bytes().to_vec(), b"witness".to_vec());
    client.put(record.clone()).await.unwrap();
    node.shutdown().await.unwrap();
    let proof = cho::server::Checkpoint::capture(&config, KEY).unwrap();
    fs::write(dir.join("point"), serde_json::to_vec(&proof).unwrap()).unwrap();
    let node = ChoNodeHandle::start_node(cfg.clone()).await.unwrap();
    client
        .put(PutRequest::new(b"unrelated".to_vec(), vec![1]))
        .await
        .unwrap();
    assert_eq!(success(&check())["header"]["revision"], 3);
    client.put(record).await.unwrap();
    assert!(!check().status.success());
    node.shutdown().await.unwrap();
    cfg.data_dir = dir.join("isolated");
    cfg.initial_cluster = [7, 8, 9]
        .map(|id| cho::proto::ClusterMember {
            id,
            peer_urls: vec![format!("quic://127.0.0.1:{id}")],
            ..Default::default()
        })
        .into();
    let isolated = ChoNodeHandle::start_node(cfg).await.unwrap();
    assert_eq!(success(&ready())["leader"], 0);
    assert!(!check().status.success());
    let volume = dir.join("isolated/mvcc.manifest");
    fs::rename(&volume, dir.join("detached")).unwrap();
    let missing = ready();
    fs::rename(dir.join("detached"), volume).unwrap();
    isolated.shutdown().await.unwrap();
    assert!(!missing.status.success());
}

#[tokio::test]
async fn a_stopped_volume_cannot_silently_change_its_raft_identity() {
    let dir = tempdir().unwrap();
    let path = write_config(dir.path());
    let mut cfg = ChoDaemonToml::from_toml_path(&path)
        .unwrap()
        .into_node_config()
        .unwrap();
    let node = ChoNodeHandle::start_node(cfg.clone()).await.unwrap();
    node.shutdown().await.unwrap();
    cfg.node_id += 1;
    let result = ChoNodeHandle::start_node(cfg).await;
    if let Ok(node) = result {
        node.shutdown().await.unwrap();
        panic!("volume accepted another member ID");
    }
}

#[tokio::test]
async fn missing_wal_or_lock_cannot_be_recreated_under_an_applied_image() {
    for missing in [
        "mvcc.manifest.lock",
        "wal/wal_seg_00000001.dat",
        "zero-vote",
    ] {
        let tmp = tempdir().unwrap();
        let path = write_config(tmp.path());
        let cfg = ChoDaemonToml::from_toml_path(&path)
            .unwrap()
            .into_node_config()
            .unwrap();
        let node = ChoNodeHandle::start_node(cfg.clone()).await.unwrap();
        node.shutdown().await.unwrap();
        let volume = &cfg.data_dir;
        let manifest = fs::read(volume.join("mvcc.manifest")).unwrap();
        let orphan = volume.join("mvcc.manifest.tmp");
        fs::write(&orphan, b"preserve").unwrap();
        if missing == "zero-vote" {
            fs::write(volume.join("wal/wal_seg_00000001.dat"), [0; 4096]).unwrap();
        } else {
            fs::remove_file(volume.join(missing)).unwrap();
        }
        assert!(
            ChoNodeHandle::start_node(cfg.clone()).await.is_err(),
            "{missing}"
        );
        assert!(!volume.join(missing).exists());
        assert_eq!(fs::read(orphan).unwrap(), b"preserve");
        assert_eq!(fs::read(volume.join("mvcc.manifest")).unwrap(), manifest);
    }
}

#[tokio::test]
async fn a_foreign_wal_with_the_same_commit_index_cannot_be_paired_with_a_manifest() {
    let dir = tempdir().unwrap();
    let config = ChoDaemonToml::from_toml_path(&write_config(dir.path())).unwrap();
    let first = config.clone().into_node_config().unwrap();
    let mut other = first.clone();
    other.data_dir = dir.path().join("other");
    other.cluster_id += 1;
    for cfg in [&first, &other] {
        let node = ChoNodeHandle::start_node(cfg.clone()).await.unwrap();
        let client = ChoClient::connect_unix(cfg.unix_socket_path.as_ref().unwrap())
            .await
            .unwrap();
        client
            .put(PutRequest::new(
                KEY.as_bytes().to_vec(),
                cfg.cluster_id.to_le_bytes().to_vec(),
            ))
            .await
            .unwrap();
        node.shutdown().await.unwrap();
    }
    fs::rename(first.data_dir.join("wal"), dir.path().join("own")).unwrap();
    fs::rename(other.data_dir.join("wal"), first.data_dir.join("wal")).unwrap();
    assert!(cho::server::Checkpoint::capture(&config, KEY).is_err());
    assert!(ChoNodeHandle::start_node(first).await.is_err());
}
