//! Node configuration (`ChoNodeConfig`, `ChoTlsConfig`) and error definitions for `cho`.

use std::fs;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::proto::ClusterMember;
use crate::raft::{RaftConfig, RaftTlsMaterial};
use crate::storage::{DEFAULT_WAL_SEGMENT_BYTES, EncryptMode};
use aws_lc_rs::rand::fill as rand_fill;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub(super) const MVCC_FILE: &str = "mvcc.manifest";
pub(super) const WAL_DIR: &str = "wal";

pub(super) fn is_fresh_volume(dir: &Path) -> Result<bool, ChoError> {
    if !dir.try_exists()? {
        return Ok(true);
    }
    let manifest = dir.join(MVCC_FILE).try_exists()?;
    let wal = dir.join(WAL_DIR).try_exists()?;
    if manifest != wal
        || dir.join("mvcc.redb").try_exists()?
        || (wal && crate::storage::wal::list_segment_ids(&dir.join(WAL_DIR))?.is_empty())
    {
        return Err(ChoError::Config(
            "incompatible or incomplete Cho volume".to_owned(),
        ));
    }
    if !manifest {
        for entry in fs::read_dir(dir)? {
            if entry?
                .file_name()
                .as_encoded_bytes()
                .starts_with(MVCC_FILE.as_bytes())
            {
                return Err(ChoError::Config("missing Cho manifest".to_owned()));
            }
        }
    }
    Ok(!manifest)
}

/// Top-level error returned by `cho` node lifecycle and CLI operations.
#[derive(Debug, thiserror::Error)]
pub enum ChoError {
    /// Storage initialization or I/O error.
    #[error("storage error: {0}")]
    Storage(#[from] crate::storage::StorageError),
    /// Raft consensus or peer transport error.
    #[error("raft error: {0}")]
    Raft(#[from] crate::raft::RaftError),
    /// Client error.
    #[error("client error: {0}")]
    Client(#[from] crate::client::ChoClientError),
    /// OS / socket binding error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Configuration validation or TOML parsing error.
    #[error("configuration error: {0}")]
    Config(String),
}

/// mTLS certificate authority, server/peer leaf certificate, zeroized private key, and optional CRL PEM material.
#[derive(Clone)]
pub struct ChoTlsConfig {
    /// PEM-encoded cluster CA root certificate(s) used to verify both peers and `:2379` clients.
    pub ca_pem: Vec<u8>,
    /// PEM-encoded node certificate chain presented on `:2379` and `:2380`.
    pub cert_pem: Vec<u8>,
    /// PEM-encoded node private key (zeroized on drop).
    pub key_pem: Zeroizing<Vec<u8>>,
    /// Optional PEM-encoded CRL bundle used to enforce end-entity revocation.
    pub crl_pem: Option<Vec<u8>>,
}

impl std::fmt::Debug for ChoTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChoTlsConfig")
            .field("ca_pem_len", &self.ca_pem.len())
            .field("cert_pem_len", &self.cert_pem.len())
            .field("has_crl", &self.crl_pem.is_some())
            .finish_non_exhaustive()
    }
}

impl ChoTlsConfig {
    /// Constructs [`ChoTlsConfig`] with no CRL bundle configured.
    #[must_use]
    pub const fn new(ca_pem: Vec<u8>, cert_pem: Vec<u8>, key_pem: Zeroizing<Vec<u8>>) -> Self {
        Self {
            ca_pem,
            cert_pem,
            key_pem,
            crl_pem: None,
        }
    }

    /// Attaches a PEM-encoded CRL bundle for end-entity revocation checks.
    #[must_use]
    pub fn with_crl_pem(mut self, crl_pem: Vec<u8>) -> Self {
        self.crl_pem = Some(crl_pem);
        self
    }

    /// Loads PEM-encoded CA, certificate, and private key files from disk.
    ///
    /// # Errors
    ///
    /// Returns [`ChoError::Io`] if any file cannot be read.
    pub fn from_pem_files(
        ca_path: impl AsRef<Path>,
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> Result<Self, ChoError> {
        Self::from_pem_files_with_crl(ca_path, cert_path, key_path, None)
    }

    /// Loads PEM-encoded CA, certificate, private key, and optional CRL files from disk.
    ///
    /// # Errors
    ///
    /// Returns [`ChoError::Io`] if any configured file cannot be read.
    pub fn from_pem_files_with_crl(
        ca_path: impl AsRef<Path>,
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
        crl_path: Option<&Path>,
    ) -> Result<Self, ChoError> {
        let ca_pem = fs::read(ca_path)?;
        let cert_pem = fs::read(cert_path)?;
        let key_pem = Zeroizing::new(fs::read(key_path)?);
        let crl_pem = match crl_path {
            Some(path) => {
                let bytes = fs::read(path)?;
                if bytes.iter().all(u8::is_ascii_whitespace) {
                    return Err(ChoError::Config(format!(
                        "configured CRL file {} is empty",
                        path.display()
                    )));
                }
                Some(bytes)
            }
            None => None,
        };
        Ok(Self {
            ca_pem,
            cert_pem,
            key_pem,
            crl_pem,
        })
    }

    pub(crate) fn to_raft_material(&self) -> RaftTlsMaterial {
        RaftTlsMaterial {
            ca_pem: self.ca_pem.clone(),
            cert_pem: self.cert_pem.clone(),
            key_pem: self.key_pem.clone(),
            crl_pem: self.crl_pem.clone(),
        }
    }
}

/// Complete runtime configuration for a standalone or clustered `cho` node.
#[derive(Debug, Clone)]
pub struct ChoNodeConfig {
    /// Unique positive Raft member ID (`>= 1`).
    pub node_id: u64,
    /// Human-readable member name.
    pub name: String,
    /// Deterministic cluster ID.
    pub cluster_id: u64,
    /// Data directory containing `wal/` segments and `mvcc.manifest`.
    pub data_dir: PathBuf,
    /// Bind address for `:2379` `etcd v3` mTLS gRPC and `/cho.v1.Fast/*` mTLS H2 fast-path.
    pub grpc_listen_addr: SocketAddr,
    /// Bind address for `:2380` `OpenRaft` peer mTLS QUIC replication.
    pub peer_listen_addr: SocketAddr,
    /// Optional Unix Domain Socket path (e.g. `/run/cho/cho.sock`) for local `postcard` fast-path.
    pub unix_socket_path: Option<PathBuf>,
    /// Advertised client mTLS URLs (auto-derived from bound `grpc_listen_addr` when empty).
    pub advertise_client_urls: Vec<String>,
    /// Advertised peer mTLS URLs (auto-derived from bound `peer_listen_addr` when empty).
    pub advertise_peer_urls: Vec<String>,
    /// Initial static cluster members (empty bootstraps a 1-node cluster unless `join_as_learner`).
    pub initial_cluster: Vec<ClusterMember>,
    /// Start uninitialized as a passive Learner awaiting `MemberAdd` from an existing cluster.
    pub join_as_learner: bool,
    /// Mandatory mTLS credentials for `:2379` client verification and `:2380` peer transport.
    pub tls: ChoTlsConfig,
    /// At-rest `AES-256-GCM` envelope encryption policy for the state image and command log.
    pub encrypt_mode: EncryptMode,
    /// Optional 32-byte `AES-256-GCM` encryption key (required unless `encrypt_mode == EncryptMode::None`).
    pub encryption_key: Option<[u8; 32]>,
    /// Pre-allocated sequential WAL segment size in bytes (default `32 MiB`).
    pub wal_segment_size_bytes: usize,
    /// L1 `S3-FIFO` plaintext cache maximum byte capacity.
    pub l1_cache_max_bytes: usize,
    #[doc = "Page durable historical values in from immutable segments."]
    pub spill_history: bool,
    /// L1 `S3-FIFO` plaintext cache maximum entry count.
    pub l1_cache_max_entries: usize,
    /// `WatchHub` in-memory broadcast capacity before falling back to retained history replay.
    pub watch_broadcast_capacity: usize,
    /// Minimum randomized Raft election timeout.
    pub election_timeout_min: Duration,
    /// Maximum randomized Raft election timeout.
    pub election_timeout_max: Duration,
    /// Raft Leader heartbeat interval.
    pub heartbeat_interval: Duration,
    /// Applied log entry count between automatic WAL segment compaction checkpoints.
    pub snapshot_threshold_entries: u64,
    /// Maximum number of `AppendEntries` batches concurrently pipelined per peer QUIC stream.
    pub max_pipeline_inflight: usize,
    /// High-BDP QUIC maximum congestion / flow-control window in bytes (`32 MiB` default).
    pub peer_max_window_bytes: u64,
}

impl ChoNodeConfig {
    /// Creates a baseline single-node configuration rooted at `data_dir` with `tls`.
    #[must_use]
    pub fn single_node(data_dir: impl Into<PathBuf>, tls: ChoTlsConfig) -> Self {
        let data_dir = data_dir.into();
        let sock = data_dir.join("cho.sock");
        let raft = RaftConfig::default();
        Self {
            node_id: raft.node_id,
            name: raft.node_name,
            cluster_id: raft.cluster_id,
            data_dir,
            grpc_listen_addr: SocketAddr::from(([127, 0, 0, 1], 2379)),
            peer_listen_addr: SocketAddr::from(([127, 0, 0, 1], 2380)),
            unix_socket_path: Some(sock),
            advertise_client_urls: Vec::new(),
            advertise_peer_urls: Vec::new(),
            initial_cluster: Vec::new(),
            join_as_learner: false,
            tls,
            encrypt_mode: EncryptMode::None,
            encryption_key: None,
            wal_segment_size_bytes: DEFAULT_WAL_SEGMENT_BYTES,
            l1_cache_max_bytes: 0,
            spill_history: false,
            l1_cache_max_entries: 16_384,
            watch_broadcast_capacity: raft.watch_broadcast_capacity,
            election_timeout_min: raft.election_timeout_min,
            election_timeout_max: raft.election_timeout_max,
            heartbeat_interval: raft.heartbeat_interval,
            snapshot_threshold_entries: raft.snapshot_threshold_entries,
            max_pipeline_inflight: raft.max_pipeline_inflight,
            peer_max_window_bytes: raft.peer_max_window_bytes,
        }
    }

    /// Tunes Raft election/heartbeat timers and QUIC `SSCP-PROB` pipelining defaults for
    /// cross-continent WAN deployments (`100–250 ms` RTT with packet loss).
    #[must_use]
    pub fn with_wan_profile(mut self) -> Self {
        let wan = RaftConfig::default().with_wan_profile();
        self.heartbeat_interval = wan.heartbeat_interval;
        self.election_timeout_min = wan.election_timeout_min;
        self.election_timeout_max = wan.election_timeout_max;
        self.max_pipeline_inflight = wan.max_pipeline_inflight;
        self.peer_max_window_bytes = wan.peer_max_window_bytes;
        self
    }
}

#[doc = "Expected peer network for `OpenRaft` RPC and election timing."]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerProfile {
    #[doc = "Low-latency cluster network."]
    #[default]
    Lan,
    #[doc = "Long-haul links with 100 to 250 ms round trips."]
    Wan,
}

/// Declarative TOML schema (`/etc/cho/cho.toml`) parsed by `cho daemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChoDaemonToml {
    /// Positive Raft member ID (`>= 1`).
    #[serde(default = "default_node_id")]
    pub node_id: u64,
    /// Optional human-readable member name (falls back to `/etc/hostname` or `"cho-<node_id>"`).
    #[serde(default)]
    pub name: Option<String>,
    /// Deterministic cluster ID.
    #[serde(default = "default_cluster_id")]
    pub cluster_id: u64,
    /// Persistent volume directory (defaults to `/var/lib/cho`).
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// `:2379` `etcd v3` mTLS gRPC & fast-path listen address.
    #[serde(default = "default_grpc_addr")]
    pub grpc_listen_addr: SocketAddr,
    /// `:2380` Raft peer native QUIC mTLS listen address.
    #[serde(default = "default_peer_addr")]
    pub peer_listen_addr: SocketAddr,
    /// Local Unix Domain Socket fast-path (`/run/cho/cho.sock`).
    #[serde(default = "default_unix_sock")]
    pub unix_socket_path: Option<PathBuf>,
    /// Optional advertised IP address used to derive `:2379` client & `:2380` peer URLs automatically.
    #[serde(default)]
    pub advertise_ip: Option<IpAddr>,
    /// Explicit advertised client URLs.
    #[serde(default)]
    pub advertise_client_urls: Vec<String>,
    /// Explicit advertised peer URLs.
    #[serde(default)]
    pub advertise_peer_urls: Vec<String>,
    /// Static initial cluster membership list.
    #[serde(default)]
    pub initial_cluster: Vec<ClusterMember>,
    /// Start as passive Raft Learner awaiting `MemberAdd`.
    #[serde(default)]
    pub join_as_learner: bool,
    /// Cluster CA PEM file.
    #[serde(alias = "ca_cert_path")]
    pub ca_file: PathBuf,
    /// Server/peer certificate PEM file.
    #[serde(alias = "tls_cert_path")]
    pub cert_file: PathBuf,
    /// Server/peer private key PEM file.
    #[serde(alias = "tls_key_path")]
    pub key_file: PathBuf,
    /// Optional PEM-encoded CRL file for peer and client revocation checks.
    #[serde(default, alias = "crl_path")]
    pub crl_file: Option<PathBuf>,
    /// Optional at-rest `AES-256-GCM` encryption mode (auto-selects `SecretsOnly` when `kek_file` is set).
    #[serde(default)]
    pub encrypt_mode: Option<EncryptMode>,
    /// Optional 32-byte KEK file path.
    #[serde(default, alias = "kek_path")]
    pub kek_file: Option<PathBuf>,
    /// Atomically generate a 32-byte CSPRNG `0o600` KEK on Day-0 boot if `kek_file` does not exist yet.
    #[serde(default = "default_true")]
    pub auto_generate_kek: bool,
    /// Pre-allocated WAL region size in bytes (`32 MiB` default).
    #[serde(default = "default_wal_region_bytes", alias = "wal_region_bytes")]
    pub wal_segment_size_bytes: usize,
    #[doc = "Optional L1 plaintext cache capacity in bytes."]
    #[serde(default)]
    pub l1_cache_max_bytes: usize,
    #[doc = "Page durable historical values in from immutable segments."]
    #[serde(default)]
    pub spill_history: bool,
    #[doc = "Peer network profile for elections and replication."]
    #[serde(default)]
    pub peer_profile: PeerProfile,
    /// Maximum pipelined `AppendEntries` batches per peer QUIC stream (`16` default).
    #[serde(default = "default_max_pipeline_inflight")]
    pub max_pipeline_inflight: usize,
    /// High-BDP QUIC maximum congestion / flow-control window in bytes (`32 MiB` default).
    #[serde(default = "default_peer_max_window_bytes")]
    pub peer_max_window_bytes: u64,
}

const fn default_node_id() -> u64 {
    1
}
const fn default_cluster_id() -> u64 {
    0xC400_0000_0000_0001
}
fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/cho")
}
fn default_grpc_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2379)
}
fn default_peer_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2380)
}
#[allow(clippy::unnecessary_wraps)]
fn default_unix_sock() -> Option<PathBuf> {
    Some(PathBuf::from("/run/cho/cho.sock"))
}
const fn default_true() -> bool {
    true
}
const fn default_wal_region_bytes() -> usize {
    DEFAULT_WAL_SEGMENT_BYTES
}
const fn default_max_pipeline_inflight() -> usize {
    RaftConfig::DEFAULT_MAX_PIPELINE_INFLIGHT
}
const fn default_peer_max_window_bytes() -> u64 {
    windlord::quinn::DEFAULT_H3_MAX_WINDOW_BYTES
}

impl ChoDaemonToml {
    /// Parses [`ChoDaemonToml`] from a file on disk.
    ///
    /// # Errors
    ///
    /// Returns [`ChoError`] if reading or parsing TOML fails.
    pub fn from_toml_path(path: &Path) -> Result<Self, ChoError> {
        let raw = fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Parses [`ChoDaemonToml`] from a TOML string.
    ///
    /// # Errors
    ///
    /// Returns [`ChoError::Config`] on TOML syntax or schema errors.
    pub fn from_toml_str(raw: &str) -> Result<Self, ChoError> {
        toml::from_str(raw).map_err(|e| ChoError::Config(format!("TOML parse error: {e}")))
    }

    /// Loads the configured CA, certificate, private key, and optional CRL PEM files.
    ///
    /// # Errors
    ///
    /// Returns [`ChoError::Io`] if any configured file cannot be read.
    pub fn load_tls_config(&self) -> Result<ChoTlsConfig, ChoError> {
        ChoTlsConfig::from_pem_files_with_crl(
            &self.ca_file,
            &self.cert_file,
            &self.key_file,
            self.crl_file.as_deref(),
        )
    }

    /// Resolves TLS credentials, Day-0 CSPRNG KEK material, hostname, and advertised URLs into a
    /// ready-to-boot [`ChoNodeConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ChoError`] if TLS files cannot be read or KEK loading/generation fails.
    pub fn into_node_config(self) -> Result<ChoNodeConfig, ChoError> {
        let tls = self.load_tls_config()?;
        let fresh = is_fresh_volume(&self.data_dir)?;
        let (encrypt_mode, encryption_key) = self.encryption(fresh && self.auto_generate_kek)?;

        let resolved_name = self
            .name
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                fs::read_to_string("/etc/hostname")
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| format!("cho-{}", self.node_id));

        let mut client_urls = self.advertise_client_urls;
        let mut peer_urls = self.advertise_peer_urls;
        if let Some(ip) = self.advertise_ip {
            if client_urls.is_empty() {
                client_urls.push(format!(
                    "https://{}",
                    SocketAddr::new(ip, self.grpc_listen_addr.port())
                ));
            }
            if peer_urls.is_empty() {
                peer_urls.push(format!(
                    "quic://{}",
                    SocketAddr::new(ip, self.peer_listen_addr.port())
                ));
            }
        }

        let mut cfg = ChoNodeConfig::single_node(self.data_dir, tls);
        if self.peer_profile == PeerProfile::Wan {
            cfg = cfg.with_wan_profile();
        }
        cfg.node_id = self.node_id;
        cfg.name = resolved_name;
        cfg.cluster_id = self.cluster_id;
        cfg.grpc_listen_addr = self.grpc_listen_addr;
        cfg.peer_listen_addr = self.peer_listen_addr;
        cfg.unix_socket_path = self.unix_socket_path;
        cfg.advertise_client_urls = client_urls;
        cfg.advertise_peer_urls = peer_urls;
        cfg.initial_cluster = self.initial_cluster;
        cfg.join_as_learner = self.join_as_learner;
        cfg.encrypt_mode = encrypt_mode;
        cfg.encryption_key = encryption_key;
        cfg.wal_segment_size_bytes = self.wal_segment_size_bytes;
        cfg.l1_cache_max_bytes = self.l1_cache_max_bytes;
        cfg.spill_history = self.spill_history;
        cfg.max_pipeline_inflight = self.max_pipeline_inflight;
        cfg.peer_max_window_bytes = self.peer_max_window_bytes;
        Ok(cfg)
    }

    pub(super) fn encryption(
        &self,
        generate: bool,
    ) -> Result<(EncryptMode, Option<[u8; 32]>), ChoError> {
        let key = self
            .kek_file
            .as_deref()
            .map(|path| load_or_generate_kek(path, generate))
            .transpose()?;
        let mode = self.encrypt_mode.unwrap_or(if key.is_some() {
            EncryptMode::SecretsOnly
        } else {
            EncryptMode::None
        });
        Ok((mode, key))
    }
}

fn load_or_generate_kek(path: &Path, auto_generate: bool) -> Result<[u8; 32], ChoError> {
    if path.exists() {
        let bytes = fs::read(path)?;
        return bytes
            .try_into()
            .map_err(|_| ChoError::Config(format!("{} must be exactly 32 bytes", path.display())));
    }
    if !auto_generate {
        return Err(ChoError::Config(format!(
            "missing KEK at {} (generation requires a new volume and auto_generate_kek)",
            path.display()
        )));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    rand_fill(&mut *key)
        .map_err(|_| ChoError::Config("aws-lc-rs CSPRNG failed generating cho.kek".to_owned()))?;

    let tmp = path.with_extension(format!("kek.tmp.{}", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(&*key)?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(*key)
}
