//! `cho` library entry point exposing [`ChoNodeConfig`], [`ChoTlsConfig`], [`ChoNodeHandle`],
//! and [`start_node`] to run `:2379` `etcd v3` mTLS gRPC, `:2380` Raft peer mTLS H2, and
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
use crate::storage::{ChoCongestionController, MvccConfig, RedbMvccEngine, RegionWal};
use tokio::net::TcpListener;
use tokio::sync::watch;

pub use checkpoint::{Checkpoint, probe_local};
pub use config::{ChoDaemonToml, ChoError, ChoNodeConfig, ChoTlsConfig};

/// Running `cho` consensus node handle owning the `:2379` mTLS gRPC/fast-path listener, `:2380`
/// Raft peer mTLS H2 listener, optional Unix Domain Socket server, and storage engine.
#[derive(Debug)]
pub struct ChoNodeHandle {
    local_grpc_addr: SocketAddr,
    local_peer_addr: SocketAddr,
    unix_socket_path: Option<PathBuf>,
    raft: Arc<RaftNode>,
    shutdown_tx: watch::Sender<bool>,
    server_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ChoNodeHandle {
    /// Starts a complete `cho` node according to `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ChoError`] if binding `:2379` / `:2380` / UDS, opening `RegionWal` or
    /// `RedbMvccEngine`, or configuring `aws-lc-rs` mTLS fails.
    pub async fn start_node(mut config: ChoNodeConfig) -> Result<Self, ChoError> {
        fs::create_dir_all(&config.data_dir)?;

        let grpc_listener = TcpListener::bind(config.grpc_listen_addr).await?;
        let peer_udp = crate::raft::bind_tuned_peer_udp_socket(config.peer_listen_addr)?;
        let local_grpc_addr = grpc_listener.local_addr()?;
        let local_peer_addr = peer_udp.local_addr()?;

        if config.advertise_client_urls.is_empty() {
            config
                .advertise_client_urls
                .push(format!("https://{local_grpc_addr}"));
        }
        if config.advertise_peer_urls.is_empty() {
            config
                .advertise_peer_urls
                .push(format!("quic://{local_peer_addr}"));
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

        let congestion = Arc::new(ChoCongestionController::default());
        let db_path = config.data_dir.join(config::MVCC_FILE);
        let wal_dir = config.data_dir.join(config::WAL_DIR);
        if db_path.try_exists()? != wal_dir.try_exists()? {
            return Err(ChoError::Config(
                "incomplete Cho volume: expected mvcc.redb and wal together".to_owned(),
            ));
        }
        let mut mvcc_cfg = MvccConfig::new(db_path, config.cluster_id);
        mvcc_cfg.encrypt_mode = config.encrypt_mode;
        mvcc_cfg.encryption_key = config.encryption_key;
        mvcc_cfg.l1_max_bytes = config.l1_cache_max_bytes;
        mvcc_cfg.l1_max_entries = config.l1_cache_max_entries;
        let mvcc = Arc::new(RedbMvccEngine::open(mvcc_cfg, Arc::clone(&congestion))?);
        let wal = Arc::new(RegionWal::open(
            wal_dir,
            config.wal_segment_size_bytes,
            Arc::clone(&congestion),
        )?);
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
            snapshot_chunk_bytes: 64 * 1024,
            watch_broadcast_capacity: config.watch_broadcast_capacity,
            enable_sscp_prob_tcp_cc: config.enable_sscp_prob_tcp_cc,
            max_pipeline_inflight: config.max_pipeline_inflight,
            peer_max_window_bytes: config.peer_max_window_bytes,
        };

        let raft = RaftNode::start(raft_cfg, wal, mvcc, congestion, &raft_tls, peer_udp)?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut server_tasks = Vec::with_capacity(2);

        let grpc_task = grpc_server::spawn_client_mtls_server(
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
            shutdown_tx,
            server_tasks,
        })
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
    /// Returns [`ChoError`] if flushing WAL or `redb` fails.
    pub async fn shutdown(self) -> Result<(), ChoError> {
        let _ = self.shutdown_tx.send(true);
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

/// Convenience wrapper for [`ChoNodeHandle::start_node`].
///
/// # Errors
///
/// Returns [`ChoError`] if starting the node fails.
pub async fn start_node(config: ChoNodeConfig) -> Result<ChoNodeHandle, ChoError> {
    ChoNodeHandle::start_node(config).await
}
