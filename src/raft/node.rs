pub(super) mod lease;
#[cfg(test)]
mod lease_tests;
mod membership;
mod proposal;
#[cfg(test)]
mod proposal_tests;

use std::sync::Arc;
use std::time::Duration;

use super::log::{LogStore, RaftTypes};
use super::network::Network;
use super::state::Machine;
use openraft::network::RaftNetworkFactory;
use openraft::type_config::async_runtime::WatchReceiver;
use openraft::{Config, Raft, ReadPolicy, SnapshotPolicy};
use parking_lot::{Mutex, RwLock};
use proposal::Proposal;
use rustls::server::danger::ClientCertVerifier;
use tokio::sync::{Semaphore, mpsc, watch};
use windlord::quinn::ProbTelemetryCollector;
use zilliax::CertificateInfo;

use crate::proto::{
    ChoFastRequest, ChoFastResponse, ChoWireError, ClusterMember, LeaseGrantRequest,
    LeaseKeepAliveRequest, LeaseKeepAliveResponse, LeaseTimeToLiveRequest, LeaseTimeToLiveResponse,
    MaintenanceStatus, RangeRequest, RangeResponse, WatchCreateRequest,
};
use crate::storage::{ChoCongestionController, MvccEngine, RegionWal, StorageError};

use crate::raft::transport::{
    PeerClient, PeerClientTlsState, build_peer_server_tls_state, spawn_peer_server_with_reload,
};
use crate::raft::types::{
    AppliedOutcome, RaftCommand, RaftConfig, RaftError, RaftRole, RaftTlsMaterial,
};
use crate::raft::watch::{WatchHub, WatchSubscription};

const MIN_COMMIT_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct PreparedRaftTlsReload {
    server_cfg: quinn::ServerConfig,
    client_verifier: Arc<dyn ClientCertVerifier>,
    client_state: PeerClientTlsState,
    info: CertificateInfo,
}

type PeerReloadHandle = (quinn::Endpoint, watch::Sender<Arc<dyn ClientCertVerifier>>);

#[doc = "The client-facing handle for one `OpenRaft` group."]
pub struct RaftNode {
    cfg: RaftConfig,
    wal: Arc<RegionWal>,
    drained: watch::Receiver<bool>,
    machine: Machine,
    network: Network,
    pub(super) consensus: Raft<RaftTypes, Machine>,
    pub(super) receiving: tokio::sync::Mutex<()>,
    congestion: Arc<ChoCongestionController>,
    proposals: mpsc::Sender<Proposal>,
    queued_bytes: Arc<Semaphore>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    ready: watch::Sender<bool>,
    wan_telemetry: Arc<ProbTelemetryCollector>,
    peer_reload: Mutex<Option<PeerReloadHandle>>,
    peer_cert_info: RwLock<Option<CertificateInfo>>,
    bg_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    failure: Mutex<Option<String>>,
}

fn unavailable(error: impl std::fmt::Display) -> ChoWireError {
    ChoWireError::Unavailable(error.to_string())
}

impl std::fmt::Debug for RaftNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftNode")
            .field("node_id", &self.cfg.node_id)
            .field("node_name", &self.cfg.node_name)
            .finish_non_exhaustive()
    }
}

impl RaftNode {
    #[doc = "Starts the node and restores only the committed prefix before serving clients."]
    #[doc = ""]
    #[doc = "# Errors"]
    #[doc = "Rejects invalid configuration, failed recovery and unavailable peer listeners."]
    pub async fn start(
        cfg: RaftConfig,
        wal: Arc<RegionWal>,
        mvcc: Arc<MvccEngine>,
        congestion: Arc<ChoCongestionController>,
        tls: &RaftTlsMaterial,
        peer_udp_socket: std::net::UdpSocket,
    ) -> Result<Arc<Self>, RaftError> {
        let wan_telemetry = Arc::new(ProbTelemetryCollector::new());
        let peer_client = Arc::new(PeerClient::with_options(
            tls,
            cfg.peer_max_window_bytes,
            Arc::clone(&wan_telemetry),
        )?);
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let config = Config {
            cluster_name: format!("cho-{}", cfg.cluster_id),
            election_timeout_min: ms(cfg.election_timeout_min),
            election_timeout_max: ms(cfg.election_timeout_max),
            heartbeat_interval: ms(cfg.heartbeat_interval),
            enable_pre_vote: Some(true),
            enable_leader_restore: Some(false),
            broadcast_submitted_on_append: Some(true),
            enable_unbounded_state_machine_buffer: Some(false),
            enable_local_lease_read: Some(true),
            install_snapshot_timeout: 30_000,
            snapshot_policy: SnapshotPolicy::LogsSinceLast(cfg.snapshot_threshold_entries),
            max_in_snapshot_log_to_keep: cfg.snapshot_threshold_entries / 2,
            max_payload_entries: 256,
            max_append_entries: Some(512),
            ..Config::default()
        }
        .validate()
        .map_err(unavailable)?;
        let network = Network {
            cluster: cfg.cluster_id,
            inflight: cfg.max_pipeline_inflight.clamp(1, 64),
            progress_timeout: MIN_COMMIT_TIMEOUT.max(cfg.election_timeout_max),
            client: peer_client,
        };
        let machine = Machine::open(cfg.node_id, mvcc, cfg.watch_broadcast_capacity)?;
        let store = LogStore::open(wal.clone())?;
        let drained = store.drained.clone();
        let recovery_required = {
            let (tail, _) = wal.last_index_and_term();
            tail > wal.hard_state().durable_position().0
        };
        let consensus = Raft::new(
            cfg.node_id,
            Arc::new(config),
            network.clone(),
            store,
            machine.clone(),
        )
        .await
        .map_err(unavailable)?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready, _) = watch::channel(false);
        let (proposals, receiver) = mpsc::channel(512);
        let node = Arc::new(Self {
            cfg,
            wal,
            drained,
            machine,
            network,
            consensus,
            congestion,
            proposals,
            shutdown_tx,
            ready,
            wan_telemetry: Arc::clone(&wan_telemetry),
            peer_reload: Mutex::new(None),
            peer_cert_info: RwLock::new(None),
            failure: Mutex::default(),
            receiving: tokio::sync::Mutex::default(),
            queued_bytes: Arc::new(Semaphore::new(proposal::QUEUE_BYTES)),
            bg_tasks: Mutex::default(),
        });
        if let Err(error) = node.bootstrap().await {
            let _ = node.consensus.shutdown().await;
            return Err(error);
        }
        let peer_ctrl = spawn_peer_server_with_reload(
            peer_udp_socket,
            tls,
            node.cfg.peer_max_window_bytes,
            wan_telemetry,
            node.clone(),
            shutdown_rx.clone(),
        )?;
        *node.peer_cert_info.write() = Some(peer_ctrl.info);
        *node.peer_reload.lock() = Some((peer_ctrl.endpoint, peer_ctrl.verifier_tx));
        *node.bg_tasks.lock() = vec![
            peer_ctrl.task,
            tokio::spawn(node.clone().run_proposals(receiver)),
            tokio::spawn(node.clone().run_lease_and_compaction_loop(shutdown_rx)),
            tokio::spawn(node.clone().monitor()),
        ];
        if recovery_required {
            node.bg_tasks
                .lock()
                .push(tokio::spawn(node.clone().recover_committed_tail()));
        } else {
            node.ready.send_replace(true);
        }
        Ok(node)
    }

    async fn recover_committed_tail(self: Arc<Self>) {
        let recovered = tokio::select! {
            () = self.stopping() => return,
            result = self.consensus.wait_for_recovery(None) => result,
        };
        if *self.shutdown_tx.borrow() {
            return;
        }
        match recovered {
            Ok(_) => {
                self.ready.send_replace(true);
            }
            Err(error) => self.halt(format!("Raft recovery stopped: {error}")),
        }
    }

    async fn monitor(self: Arc<Self>) {
        let mut metrics = self.consensus.metrics();
        loop {
            if let Err(error) = &metrics.borrow_watched().running_state {
                self.halt(error);
                return;
            }
            tokio::select! {
                () = self.stopping() => return,
                changed = metrics.changed() => {
                    if changed.is_err() {
                        self.halt("Raft metrics channel closed");
                        return;
                    }
                }
            }
        }
    }

    fn halt(&self, failure: impl std::fmt::Display) {
        self.failure
            .lock()
            .get_or_insert_with(|| failure.to_string());
        self.request_stop();
    }

    pub(crate) fn request_stop(&self) {
        self.shutdown_tx.send_replace(true);
        self.machine.watch_hub.close_all();
    }

    #[doc = "Waits for Raft to stop accepting work, including after a fatal storage failure."]
    pub async fn stopping(&self) {
        let _ = self
            .shutdown_tx
            .subscribe()
            .wait_for(|&closed| closed)
            .await;
    }

    fn ensure_running(&self) -> Result<(), ChoWireError> {
        if *self.shutdown_tx.borrow() {
            return Err(ChoWireError::Unavailable("node stopping".to_owned()));
        }
        Ok(())
    }

    pub(crate) fn ensure_ready(&self) -> Result<(), ChoWireError> {
        self.ensure_running()?;
        if !*self.ready.borrow() {
            return Err(unavailable("node recovering committed state"));
        }
        Ok(())
    }

    /// Gracefully stops background Raft loops and flushes the WAL and state image.
    ///
    /// # Errors
    ///
    /// Returns [`RaftError`] if final storage flush fails.
    pub async fn shutdown(&self) -> Result<(), RaftError> {
        self.request_stop();
        *self.peer_reload.lock() = None;
        self.network.client.close_all();
        let tasks = std::mem::take(&mut *self.bg_tasks.lock());
        for task in tasks {
            task.await.map_err(unavailable)?;
        }
        let shutdown = self.consensus.try_shutdown().await;
        self.drained
            .clone()
            .wait_for(|&done| done)
            .await
            .map_err(unavailable)?;
        shutdown.map_err(unavailable)?;
        if let Some(error) = self.failure.lock().as_ref() {
            return Err(StorageError::Integrity(error.clone()).into());
        }
        self.wal.flush_and_sync()?;
        let position = self.machine.mvcc.applied_position();
        if position != self.wal.hard_state().durable_position() {
            return Err(StorageError::Integrity("incomplete Raft checkpoint".to_owned()).into());
        }
        self.machine.mvcc.flush_durable()?;
        Ok(())
    }

    /// Returns this node's Raft member ID.
    #[must_use]
    pub const fn node_id(&self) -> u64 {
        self.cfg.node_id
    }

    /// Returns the underlying [`MvccEngine`].
    #[must_use]
    pub fn mvcc(&self) -> &Arc<MvccEngine> {
        &self.machine.mvcc
    }

    /// Returns the underlying [`RegionWal`].
    #[must_use]
    pub fn wal(&self) -> &Arc<RegionWal> {
        &self.wal
    }

    /// Returns the underlying [`ChoCongestionController`].
    #[must_use]
    pub fn congestion(&self) -> &Arc<ChoCongestionController> {
        &self.congestion
    }

    /// Returns the zero-gap [`WatchHub`].
    #[must_use]
    pub fn watch_hub(&self) -> &Arc<WatchHub> {
        &self.machine.watch_hub
    }

    /// Returns the lock-free `windlord::quinn` `SSCP-PROB` WAN telemetry collector for `:2380`.
    #[must_use]
    pub fn wan_telemetry(&self) -> &Arc<ProbTelemetryCollector> {
        &self.wan_telemetry
    }

    /// Returns the active `:2380` peer leaf certificate metadata, if started.
    #[must_use]
    pub fn peer_certificate_info(&self) -> Option<CertificateInfo> {
        self.peer_cert_info.read().clone()
    }

    pub(crate) fn prepare_tls_reload(
        &self,
        tls: &RaftTlsMaterial,
    ) -> Result<PreparedRaftTlsReload, RaftError> {
        let (server_cfg, client_verifier, info) = build_peer_server_tls_state(
            tls,
            self.cfg.peer_max_window_bytes,
            Arc::clone(&self.wan_telemetry),
        )?;
        let client_state = self.network.client.prepare_reload(tls)?;
        Ok(PreparedRaftTlsReload {
            server_cfg,
            client_verifier,
            client_state,
            info,
        })
    }

    pub(crate) fn apply_tls_reload(&self, prepared: PreparedRaftTlsReload) -> CertificateInfo {
        let guard = self.peer_reload.lock();
        if let Some((endpoint, verifier_tx)) = guard.as_ref() {
            endpoint.set_server_config(Some(prepared.server_cfg));
            verifier_tx.send_replace(prepared.client_verifier);
        }
        let _ = self.network.client.apply_reload(prepared.client_state);
        *self.peer_cert_info.write() = Some(prepared.info.clone());
        prepared.info
    }

    /// Validates and atomically replaces `:2380` QUIC peer server/client mTLS credentials and CRL
    /// verifier without interrupting valid connections.
    ///
    /// # Errors
    ///
    /// Returns [`RaftError::Tls`] without modifying active credentials if `tls` is invalid.
    pub fn reload_tls(&self, tls: &RaftTlsMaterial) -> Result<CertificateInfo, RaftError> {
        let prepared = self.prepare_tls_reload(tls)?;
        Ok(self.apply_tls_reload(prepared))
    }

    /// Returns the live QUIC smoothed RTT observed to any active peer matching `peer_urls`.
    #[must_use]
    pub fn peer_rtt(&self, peer_urls: &[String]) -> Option<Duration> {
        self.network.client.observed_rtt(peer_urls)
    }

    #[doc = "Returns observed replication traffic for diagnostics on the current connection."]
    #[must_use]
    pub fn peer_acknowledgement(&self, peer_urls: &[String]) -> Option<super::transport::PeerAck> {
        self.network.client.observed_ack(peer_urls)
    }

    async fn admit_write(&self) -> Result<crate::storage::WriteAdmissionPermit, ChoWireError> {
        tokio::time::timeout(
            self.commit_timeout(),
            self.congestion.acquire_write_permit(),
        )
        .await
        .map_err(|_| ChoWireError::Unavailable("write admission timeout".to_owned()))
    }

    fn commit_timeout(&self) -> Duration {
        let max_rtt = self
            .consensus
            .metrics()
            .borrow_watched()
            .membership_config
            .nodes()
            .filter(|(id, _)| **id != self.cfg.node_id)
            .filter_map(|(_, m)| self.network.client.observed_rtt(&m.peer_urls))
            .max();
        match max_rtt {
            Some(rtt) => MIN_COMMIT_TIMEOUT
                .max(rtt.saturating_mul(12))
                .min(Duration::from_secs(30)),
            None => MIN_COMMIT_TIMEOUT,
        }
    }

    /// Returns the current [`RaftRole`] of this node.
    #[must_use]
    pub fn role(&self) -> RaftRole {
        self.consensus.metrics().borrow_watched().state
    }

    /// Returns `true` if this node is currently the Raft Leader.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.consensus.is_leader()
    }

    /// Returns the known Raft Leader ID, if any.
    #[must_use]
    pub fn leader_id(&self) -> Option<u64> {
        self.consensus.as_leader().map_or_else(
            |hint| hint.leader_node.map(|node| node.id),
            |_| Some(self.node_id()),
        )
    }

    /// Returns the current Raft election term.
    #[must_use]
    pub fn current_term(&self) -> u64 {
        self.consensus.metrics().borrow_watched().current_term
    }

    /// Subscribes a zero-gap watcher on this node's [`WatchHub`].
    ///
    /// # Errors
    ///
    /// Returns a wire error while the node is stopping or recovering committed state.
    pub fn subscribe_watch(
        &self,
        req: WatchCreateRequest,
    ) -> Result<WatchSubscription, ChoWireError> {
        self.subscribe_watch_with_arc(req, None)
    }

    /// Subscribes a zero-gap watcher reading live `current_term` dynamically from `self_arc`.
    ///
    /// # Errors
    ///
    /// Returns a wire error while the node is stopping or recovering committed state.
    pub fn subscribe_watch_live(
        self: &Arc<Self>,
        req: WatchCreateRequest,
    ) -> Result<WatchSubscription, ChoWireError> {
        self.subscribe_watch_with_arc(req, Some(Arc::clone(self)))
    }

    fn subscribe_watch_with_arc(
        &self,
        req: WatchCreateRequest,
        live_node: Option<Arc<Self>>,
    ) -> Result<WatchSubscription, ChoWireError> {
        self.ensure_ready()?;
        let fallback_term = self.current_term();
        let term_fn: Arc<dyn Fn() -> u64 + Send + Sync> = match live_node {
            Some(n) => Arc::new(move || n.current_term()),
            None => Arc::new(move || fallback_term),
        };
        Ok(self
            .machine
            .watch_hub
            .subscribe(req, self.cfg.node_id, term_fn))
    }

    /// Executes a [`ChoFastRequest`] against this node.
    ///
    /// - When `forward_if_follower == false` (used by `/cho.v1.Fast/Call` for `ChoClient`),
    ///   Followers return `ChoFastResponse::Error(ChoWireError::NotLeader { .. })` so `ChoClient`
    ///   follows the leader redirect directly.
    /// - When `forward_if_follower == true` (used by `:2379` `etcd v3` gRPC and local UDS),
    ///   Followers transparently forward non-serializable requests to the active Leader over `:2380`.
    pub async fn execute_fast(
        self: &Arc<Self>,
        req: ChoFastRequest,
        forward_if_follower: bool,
    ) -> ChoFastResponse {
        match self.execute_fast_inner(req, forward_if_follower).await {
            Ok(resp) => resp,
            Err(err) => ChoFastResponse::Error(err),
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_fast_inner(
        self: &Arc<Self>,
        req: ChoFastRequest,
        forward_if_follower: bool,
    ) -> Result<ChoFastResponse, ChoWireError> {
        self.ensure_running()?;
        if !matches!(&req, ChoFastRequest::Status) {
            self.ensure_ready()?;
        }
        match req {
            ChoFastRequest::Range(r) => {
                if !r.serializable && !self.is_leader() {
                    return self
                        .forward_or_redirect(ChoFastRequest::Range(r), forward_if_follower)
                        .await;
                }
                let resp = self.linearizable_or_serializable_range(r).await?;
                Ok(ChoFastResponse::Range(resp))
            }
            ChoFastRequest::Put(p) => {
                if !self.is_leader() {
                    return self
                        .forward_or_redirect(ChoFastRequest::Put(p), forward_if_follower)
                        .await;
                }
                let _permit = self.admit_write().await?;
                match self.propose_command(RaftCommand::Put(p)).await? {
                    AppliedOutcome::Put(resp) => Ok(ChoFastResponse::Put(resp)),
                    _ => Err(ChoWireError::Internal("unexpected Put outcome".to_owned())),
                }
            }
            ChoFastRequest::DeleteRange(d) => {
                if !self.is_leader() {
                    return self
                        .forward_or_redirect(ChoFastRequest::DeleteRange(d), forward_if_follower)
                        .await;
                }
                let _permit = self.admit_write().await?;
                match self.propose_command(RaftCommand::DeleteRange(d)).await? {
                    AppliedOutcome::DeleteRange(resp) => Ok(ChoFastResponse::DeleteRange(resp)),
                    _ => Err(ChoWireError::Internal(
                        "unexpected DeleteRange outcome".to_owned(),
                    )),
                }
            }
            ChoFastRequest::Txn(t) => {
                if !self.is_leader() {
                    return self
                        .forward_or_redirect(ChoFastRequest::Txn(t), forward_if_follower)
                        .await;
                }
                let _permit = self.admit_write().await?;
                match self.propose_command(RaftCommand::Txn(t)).await? {
                    AppliedOutcome::Txn(resp) => Ok(ChoFastResponse::Txn(resp)),
                    _ => Err(ChoWireError::Internal("unexpected Txn outcome".to_owned())),
                }
            }
            ChoFastRequest::Compact(c) => {
                if !self.is_leader() {
                    return self
                        .forward_or_redirect(ChoFastRequest::Compact(c), forward_if_follower)
                        .await;
                }
                match self.propose_command(RaftCommand::Compact(c)).await? {
                    AppliedOutcome::Compact(resp) => Ok(ChoFastResponse::Compact(resp)),
                    _ => Err(ChoWireError::Internal(
                        "unexpected Compact outcome".to_owned(),
                    )),
                }
            }
            ChoFastRequest::LeaseGrant(lg) => {
                if !self.is_leader() {
                    return self
                        .forward_or_redirect(ChoFastRequest::LeaseGrant(lg), forward_if_follower)
                        .await;
                }
                self.handle_lease_grant(lg).await
            }
            ChoFastRequest::LeaseRevoke(lr) => {
                if !self.is_leader() {
                    return self
                        .forward_or_redirect(ChoFastRequest::LeaseRevoke(lr), forward_if_follower)
                        .await;
                }
                match self
                    .propose_command(RaftCommand::LeaseRevoke { id: lr.id })
                    .await?
                {
                    AppliedOutcome::LeaseRevoke(resp) => Ok(ChoFastResponse::LeaseRevoke(resp)),
                    _ => Err(ChoWireError::Internal(
                        "unexpected LeaseRevoke outcome".to_owned(),
                    )),
                }
            }
            ChoFastRequest::LeaseKeepAlive(lk) => {
                if !self.is_leader() {
                    return self
                        .forward_or_redirect(
                            ChoFastRequest::LeaseKeepAlive(lk),
                            forward_if_follower,
                        )
                        .await;
                }
                self.handle_lease_keep_alive(lk).await
            }
            ChoFastRequest::LeaseTimeToLive(lt) => {
                if !self.is_leader() {
                    return self
                        .forward_or_redirect(
                            ChoFastRequest::LeaseTimeToLive(lt),
                            forward_if_follower,
                        )
                        .await;
                }
                self.handle_lease_ttl(lt).await
            }
            ChoFastRequest::MemberList(ml) => {
                if ml.linearizable && !self.is_leader() {
                    return self
                        .forward_or_redirect(ChoFastRequest::MemberList(ml), forward_if_follower)
                        .await;
                }
                self.handle_member_list(ml).await
            }
            ChoFastRequest::MemberAdd(ma) => {
                if !self.is_leader() {
                    return self
                        .forward_or_redirect(ChoFastRequest::MemberAdd(ma), forward_if_follower)
                        .await;
                }
                self.handle_member_add(ma).await
            }
            ChoFastRequest::MemberRemove(mr) => {
                if !self.is_leader() {
                    return self
                        .forward_or_redirect(ChoFastRequest::MemberRemove(mr), forward_if_follower)
                        .await;
                }
                self.handle_member_remove(mr).await
            }
            ChoFastRequest::MemberPromote(mp) => {
                if !self.is_leader() {
                    return self
                        .forward_or_redirect(ChoFastRequest::MemberPromote(mp), forward_if_follower)
                        .await;
                }
                self.handle_member_promote(mp).await
            }
            ChoFastRequest::Status => Ok(ChoFastResponse::Status(self.maintenance_status())),
            ChoFastRequest::Snapshot => {
                let node = self.clone();
                let blob = tokio::task::spawn_blocking(move || node.export_snapshot_bytes())
                    .await
                    .map_err(unavailable)??;
                Ok(ChoFastResponse::Snapshot(blob))
            }
            ChoFastRequest::Watch(_) => Err(ChoWireError::InvalidArgument(
                "Watch must use streaming Watch endpoint".to_owned(),
            )),
        }
    }

    async fn forward_or_redirect(
        &self,
        req: ChoFastRequest,
        forward_if_follower: bool,
    ) -> Result<ChoFastResponse, ChoWireError> {
        if !forward_if_follower {
            return Err(self.not_leader_error());
        }
        let leader = self.leader_hint().ok_or_else(|| self.not_leader_error())?;
        let client = self.network.clone().new_client(leader.id, &leader).await;
        match client.forward(req).await.map_err(unavailable)? {
            ChoFastResponse::Error(e) => Err(e),
            other => Ok(other),
        }
    }

    fn leader_hint(&self) -> Option<ClusterMember> {
        self.consensus.as_leader().err()?.leader_node
    }

    fn not_leader_error(&self) -> ChoWireError {
        let leader = self.leader_hint();
        ChoWireError::NotLeader {
            leader_id: leader.as_ref().map(|m| m.id),
            leader_client_urls: leader.map(|m| m.client_urls).unwrap_or_default(),
        }
    }

    /// Performs a linearizable (`serializable == false`) or local (`serializable == true`) MVCC
    /// `Range` query.
    ///
    /// # Errors
    ///
    /// Returns [`ChoWireError`] if not Leader, quorum cannot be confirmed, or revision is compacted.
    pub async fn linearizable_or_serializable_range(
        self: &Arc<Self>,
        req: RangeRequest,
    ) -> Result<RangeResponse, ChoWireError> {
        self.ensure_ready()?;
        req.validate().map_err(|err| err.to_wire_error())?;
        if !req.serializable {
            self.confirm_read_index().await?;
        }
        self.machine
            .mvcc
            .range_coalesced(req, self.cfg.node_id, self.current_term())
            .await
            .map_err(|e| e.to_wire_error())
    }

    /// Confirms active leadership through the local leader lease or a `ReadIndex` fallback and
    /// returns the linearizable `read_index`.
    ///
    /// # Errors
    ///
    /// Returns [`ChoWireError::NotLeader`] or [`ChoWireError::Unavailable`] if leadership cannot
    /// be confirmed.
    pub async fn confirm_read_index(&self) -> Result<u64, ChoWireError> {
        self.ensure_ready()?;
        let term = self.current_term();
        let timeout = self.commit_timeout();
        let barrier = tokio::time::timeout(timeout, self.acquire_read_barrier())
            .await
            .map_err(unavailable)??;
        self.ensure_running()?;
        if barrier.committed_leader_id().term != term
            || !self
                .consensus
                .as_leader()
                .is_ok_and(|leader| leader.to_committed_leader_id().term == term)
        {
            return Err(self.not_leader_error());
        }
        Ok(barrier.index() + 1)
    }

    async fn acquire_read_barrier(
        &self,
    ) -> Result<openraft::raft::linearizable_read::ReadLogId<RaftTypes>, ChoWireError> {
        match self
            .consensus
            .get_local_read_linearizer(ReadPolicy::LeaseRead)
            .await
        {
            Ok(linearizer) => {
                let state = linearizer
                    .await_ready(&self.consensus)
                    .await
                    .map_err(unavailable)?;
                return Ok(state.read_log_id());
            }
            Err(openraft::errors::RaftError::APIError(
                openraft::errors::LinearizableReadError::QuorumNotEnough(_),
            )) => {}
            Err(openraft::errors::RaftError::APIError(
                openraft::errors::LinearizableReadError::ForwardToLeader(_),
            )) => {
                return Err(self.not_leader_error());
            }
            Err(error) => return Err(unavailable(error)),
        }
        let linearizer = match self
            .consensus
            .get_read_linearizer(ReadPolicy::ReadIndex)
            .await
        {
            Ok(linearizer) => linearizer,
            Err(openraft::errors::RaftError::APIError(
                openraft::errors::LinearizableReadError::ForwardToLeader(_),
            )) => return Err(self.not_leader_error()),
            Err(error) => return Err(unavailable(error)),
        };
        let state = linearizer
            .await_ready(&self.consensus)
            .await
            .map_err(unavailable)?;
        Ok(state.read_log_id())
    }

    /// Returns a point-in-time [`MaintenanceStatus`] snapshot for this node.
    #[must_use]
    pub fn maintenance_status(&self) -> MaintenanceStatus {
        let (last_idx, _) = self.wal.last_index_and_term();
        let leader = self.leader_id().unwrap_or(0);
        let term = self.current_term();
        let applied = self.machine.mvcc.applied_position().0;
        let is_learner = self.role() == RaftRole::Learner;
        let image_bytes = self.machine.mvcc.db_file_size();
        let wal_bytes = self.wal.approx_disk_bytes();
        let tel = self.congestion.telemetry();
        let mut errors = Vec::new();
        if tel.is_dec {
            errors.push(format!(
                "windlord-prob DEC active (cong_q={}, cong_q_ema={})",
                tel.cong_q, tel.cong_q_ema
            ));
        }

        MaintenanceStatus {
            header: self.machine.mvcc.make_header(
                self.cfg.node_id,
                term,
                self.machine.mvcc.current_revision(),
            ),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            db_size: i64::try_from(image_bytes.saturating_add(wal_bytes)).unwrap_or(i64::MAX),
            leader,
            raft_index: last_idx,
            raft_term: term,
            raft_applied_index: applied,
            errors,
            db_size_in_use: i64::try_from(image_bytes).unwrap_or(i64::MAX),
            is_learner,
        }
    }

    /// Exports a full `postcard`-encoded [`crate::storage::MvccSnapshotData`] image.
    ///
    /// # Errors
    ///
    /// Returns [`ChoWireError`] on storage or serialization failure.
    pub fn export_snapshot_bytes(&self) -> Result<Vec<u8>, ChoWireError> {
        self.ensure_ready()?;
        let snap = self
            .machine
            .mvcc
            .snapshot_view()
            .map_err(|e| e.to_wire_error())?;
        postcard::to_stdvec(&snap).map_err(|e| ChoWireError::Internal(e.to_string()))
    }
}
