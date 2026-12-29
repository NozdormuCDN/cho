//! `cho` library entry point exposing [`ChoNodeConfig`], [`ChoTlsConfig`], [`ChoNodeHandle`],
//! and [`start_node`] to run `:2379` `etcd v3` mTLS gRPC, `:2380` `OpenRaft` peer mTLS QUIC, and
//! `/run/cho/cho.sock` Unix Domain Socket `postcard` fast-path servers simultaneously.

mod checkpoint;
pub mod config;
mod grpc_server;
mod uds_server;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::raft::{RaftConfig, RaftNode};
use crate::storage::{ChoCongestionController, MvccConfig, MvccEngine};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zilliax::CertificateInfo;

pub use checkpoint::{Checkpoint, probe_local};
pub use config::{ChoDaemonToml, ChoError, ChoNodeConfig, ChoTlsConfig, PeerProfile};

/// Running `cho` consensus node handle owning the `:2379` mTLS gRPC/fast-path listener, `:2380`
/// `OpenRaft` peer mTLS QUIC listener, optional Unix Domain Socket server, and storage engine.
pub struct ChoNodeHandle {
    local_grpc_addr: SocketAddr,
    local_peer_addr: SocketAddr,
    unix_socket_path: Option<PathBuf>,
    raft: Arc<RaftNode>,
    grpc_tls_tx: watch::Sender<Arc<grpc_server::GrpcTlsState>>,
    tls_reload_lock: parking_lot::Mutex<()>,
    server_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for ChoNodeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChoNodeHandle")
            .field("local_grpc_addr", &self.local_grpc_addr)
            .field("local_peer_addr", &self.local_peer_addr)
            .field("unix_socket_path", &self.unix_socket_path)
            .finish_non_exhaustive()
    }
}

impl ChoNodeHandle {
    /// Starts a complete `cho` node according to `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ChoError`] if binding `:2379` / `:2380` / UDS, opening `RegionWal` or
    /// `MvccEngine`, or configuring `aws-lc-rs` mTLS fails.
    pub async fn start_node(mut config: ChoNodeConfig) -> Result<Self, ChoError> {
        config::is_fresh_volume(&config.data_dir)?;
        fs::create_dir_all(&config.data_dir)?;

        let grpc_listener = TcpListener::bind(config.grpc_listen_addr).await?;
        let peer_udp = crate::raft::bind_tuned_peer_udp_socket(config.peer_listen_addr)?;
        let local_grpc_addr = grpc_listener.local_addr()?;
        let local_peer_addr = peer_udp.local_addr()?;
        resolve_advertised_urls(&mut config, local_grpc_addr, local_peer_addr)?;

        let congestion = Arc::new(ChoCongestionController::default());
        let db_path = config.data_dir.join(config::MVCC_FILE);
        let wal_dir = config.data_dir.join(config::WAL_DIR);
        let mut mvcc_cfg = MvccConfig::new(db_path, config.cluster_id);
        mvcc_cfg.encrypt_mode = config.encrypt_mode;
        mvcc_cfg.encryption_key = config.encryption_key;
        mvcc_cfg.l1_max_bytes = config.l1_cache_max_bytes;
        mvcc_cfg.spill_history = config.spill_history;
        mvcc_cfg.l1_max_entries = config.l1_cache_max_entries;
        let (mvcc, wal) = MvccEngine::open_volume(
            mvcc_cfg,
            Arc::clone(&congestion),
            config.node_id,
            wal_dir,
            config.wal_segment_size_bytes,
        )?;
        fs::File::open(&config.data_dir)?.sync_all()?;

        let raft_tls = config.tls.to_raft_material();
        let raft_cfg = RaftConfig {
            node_id: config.node_id,
            node_name: config.name.clone(),
            cluster_id: config.cluster_id,
            advertise_peer_urls: config.advertise_peer_urls.clone(),
            advertise_client_urls: config.advertise_client_urls.clone(),
            initial_members: config.initial_cluster.clone(),
            join_as_learner: config.join_as_learner,
            election_timeout_min: config.election_timeout_min,
            election_timeout_max: config.election_timeout_max,
            heartbeat_interval: config.heartbeat_interval,
            snapshot_threshold_entries: config.snapshot_threshold_entries,
            watch_broadcast_capacity: config.watch_broadcast_capacity,
            max_pipeline_inflight: config.max_pipeline_inflight,
            peer_max_window_bytes: config.peer_max_window_bytes,
        };

        let raft = RaftNode::start(
            raft_cfg,
            Arc::new(wal),
            Arc::new(mvcc),
            congestion,
            &raft_tls,
            peer_udp,
        )
        .await?;

        let shutdown_rx = raft.shutdown_tx.subscribe();
        let mut server_tasks = Vec::with_capacity(2);

        let (grpc_tls_tx, grpc_task) = grpc_server::spawn_client_mtls_server(
            grpc_listener,
            &raft_tls,
            Arc::clone(&raft),
            shutdown_rx.clone(),
        )?;
        server_tasks.push(grpc_task);

        if let Some(ref sock_path) = config.unix_socket_path {
            let uds_task =
                uds_server::spawn_unix_socket_server(sock_path, Arc::clone(&raft), shutdown_rx)?;
            server_tasks.push(uds_task);
        }

        Ok(Self {
            local_grpc_addr,
            local_peer_addr,
            unix_socket_path: config.unix_socket_path,
            raft,
            grpc_tls_tx,
            tls_reload_lock: parking_lot::Mutex::new(()),
            server_tasks,
        })
    }

    /// Returns the active `:2379` leaf certificate metadata.
    #[must_use]
    pub fn certificate_info(&self) -> CertificateInfo {
        self.grpc_tls_tx.borrow().info.clone()
    }

    /// Validates all `:2379` and `:2380` TLS/CRL inputs and atomically hot-reloads active
    /// listeners and outbound peer configs without disrupting valid sessions or Raft quorum.
    ///
    /// # Errors
    ///
    /// Returns [`ChoError`] without modifying active credentials if `tls` is invalid.
    pub fn reload_tls(&self, tls: &ChoTlsConfig) -> Result<CertificateInfo, ChoError> {
        let _guard = self.tls_reload_lock.lock();
        let raft_tls = tls.to_raft_material();
        let next_grpc = grpc_server::build_grpc_tls_state(&raft_tls)?;
        let next_raft = self.raft.prepare_tls_reload(&raft_tls)?;
        let info = self.raft.apply_tls_reload(next_raft);
        self.grpc_tls_tx.send_replace(next_grpc);
        Ok(info)
    }

    /// Returns the bound `:2379` `etcd v3` mTLS gRPC & fast-path socket address.
    #[must_use]
    pub const fn local_grpc_addr(&self) -> SocketAddr {
        self.local_grpc_addr
    }

    /// Returns the bound `:2380` Raft peer native QUIC socket address.
    #[must_use]
    pub const fn local_peer_addr(&self) -> SocketAddr {
        self.local_peer_addr
    }

    /// Returns the bound Unix Domain Socket path, if configured.
    #[must_use]
    pub fn unix_socket_path(&self) -> Option<&Path> {
        self.unix_socket_path.as_deref()
    }

    /// Returns a reference to the underlying [`RaftNode`].
    #[must_use]
    pub const fn raft(&self) -> &Arc<RaftNode> {
        &self.raft
    }

    /// Gracefully shuts down all listeners, Raft tasks, and storage engines.
    ///
    /// # Errors
    ///
    /// Returns [`ChoError`] if flushing WAL or the state image fails.
    pub async fn shutdown(self) -> Result<(), ChoError> {
        self.raft.request_stop();
        for task in self.server_tasks {
            let _ = task.await;
        }
        if let Some(ref sock) = self.unix_socket_path
            && sock.exists()
        {
            let _ = fs::remove_file(sock);
        }
        self.raft.shutdown().await?;
        Ok(())
    }
}

fn resolve_advertised_urls(
    config: &mut ChoNodeConfig,
    local_grpc_addr: SocketAddr,
    local_peer_addr: SocketAddr,
) -> Result<(), ChoError> {
    for (urls, scheme, bound) in [
        (&mut config.advertise_client_urls, "https", local_grpc_addr),
        (&mut config.advertise_peer_urls, "quic", local_peer_addr),
    ] {
        if urls.is_empty() {
            urls.push(format!("{scheme}://{bound}"));
        }
        for url in urls {
            let mut parsed = url::Url::parse(url).map_err(|e| ChoError::Config(e.to_string()))?;
            if parsed.port() == Some(0) {
                parsed
                    .set_port(Some(bound.port()))
                    .map_err(|()| ChoError::Config(format!("invalid advertised address {url}")))?;
                *url = parsed.into();
            }
        }
    }

    for member in &mut config.initial_cluster {
        if member.id == config.node_id {
            if member.peer_urls.is_empty() {
                member.peer_urls.clone_from(&config.advertise_peer_urls);
            }
            if member.client_urls.is_empty() {
                member.client_urls.clone_from(&config.advertise_client_urls);
            }
        }
    }
    Ok(())
}

/// Convenience wrapper for [`ChoNodeHandle::start_node`].
///
/// # Errors
///
/// Returns [`ChoError`] if starting the node fails.
pub async fn start_node(config: ChoNodeConfig) -> Result<ChoNodeHandle, ChoError> {
    ChoNodeHandle::start_node(config).await
}
