//! Pure-Rust Raft consensus coordinator (`RaftNode`) supporting 1-node instant-quorum and
//! 3/5-node HA (`Follower`, `PreCandidate` with `PreVote`, `Candidate`, `Leader`, `Learner`
//! catch-up + `MemberPromote`), linearizable `ReadIndex`, deterministic Leader-proposed
//! `ExpireLease`, and `BudgetPacer`-paced background compaction.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::{Notify, oneshot, watch};
use windlord::quinn::ProbTelemetryCollector;

use crate::proto::fast_rpc::{DEFAULT_MAX_FAST_FRAME_BYTES, FastFrameDecoder, encode_fast_frame};
use crate::proto::{
    ChoFastRequest, ChoFastResponse, ChoWireError, ClusterMember, LeaseGrantRequest,
    LeaseKeepAliveRequest, LeaseKeepAliveResponse, LeaseTimeToLiveRequest, LeaseTimeToLiveResponse,
    MaintenanceStatus, MemberAddRequest, MemberAddResponse, MemberListRequest, MemberListResponse,
    MemberPromoteRequest, MemberPromoteResponse, MemberRemoveRequest, MemberRemoveResponse,
    RangeRequest, RangeResponse, WatchCreateRequest,
};
use crate::storage::{
    ChoCongestionController, MvccSnapshotData, RedbMvccEngine, RegionWal, StorageError,
    WalHardState, WalLogEntry,
};

use crate::raft::transport::{PeerClient, spawn_peer_server};
use crate::raft::types::{
    AppendEntriesReq, AppendEntriesResp, AppliedOutcome, PeerRpcRequest, PeerRpcResponse,
    RaftCommand, RaftConfig, RaftError, RaftRole, RaftTlsMaterial, ReplicatedEntry,
    SnapshotChunkReq, SnapshotChunkResp, VoteReq, VoteResp,
};
use crate::raft::watch::{WatchHub, WatchSubscription};

#[derive(Debug)]
struct IncomingSnapshot {
    term: u64,
    last_included_index: u64,
    last_included_term: u64,
    buf: Vec<u8>,
}

#[derive(Debug)]
struct LeaseTimerEntry {
    expires_at: Instant,
    granted_ttl: i64,
    expire_proposed: bool,
}

#[derive(Debug)]
struct RaftCore {
    role: RaftRole,
    current_term: u64,
    voted_for: Option<u64>,
    leader_id: Option<u64>,
    leader_client_urls: Vec<String>,
    commit_index: u64,
    applied_index: u64,
    voters: BTreeMap<u64, ClusterMember>,
    learners: BTreeMap<u64, ClusterMember>,
    next_index: HashMap<u64, u64>,
    match_index: HashMap<u64, u64>,
    snapshot_inflight: HashSet<u64>,
    incoming_snapshot: Option<IncomingSnapshot>,
    last_leader_contact: Option<Instant>,
    election_deadline: Instant,
    waiters: BTreeMap<u64, oneshot::Sender<Result<AppliedOutcome, ChoWireError>>>,
    leases: HashMap<i64, LeaseTimerEntry>,
    next_lease_seq: u64,
    rng_state: u64,
}

impl RaftCore {
    fn all_members_sorted(&self) -> Vec<ClusterMember> {
        let mut map = BTreeMap::new();
        for (id, m) in &self.voters {
            let mut c = m.clone();
            c.is_learner = false;
            map.insert(*id, c);
        }
        for (id, m) in &self.learners {
            let mut c = m.clone();
            c.is_learner = true;
            map.insert(*id, c);
        }
        map.into_values().collect()
    }

    fn quorum_size(&self) -> usize {
        (self.voters.len() / 2) + 1
    }

    fn next_election_timeout(&mut self, min_d: Duration, max_d: Duration) -> Duration {
        self.rng_state = self
            .rng_state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let min_ms = u64::try_from(min_d.as_millis()).unwrap_or(200);
        let max_ms = u64::try_from(max_d.as_millis())
            .unwrap_or(400)
            .max(min_ms + 1);
        let span = max_ms - min_ms;
        Duration::from_millis(min_ms + (self.rng_state % span))
    }

    fn reset_election_deadline(&mut self, min_d: Duration, max_d: Duration) {
        let timeout = self.next_election_timeout(min_d, max_d);
        self.election_deadline = Instant::now() + timeout;
    }

    fn fail_all_waiters(&mut self, err: &ChoWireError) {
        let drained = std::mem::take(&mut self.waiters);
        for (_idx, tx) in drained {
            let _ = tx.send(Err(err.clone()));
        }
    }
}

struct QueuedProposal {
    payload: Vec<u8>,
    tx: oneshot::Sender<Result<AppliedOutcome, ChoWireError>>,
}

const MAX_GROUP_COMMIT_BATCH: usize = 512;
const PIPELINE_BATCH_MAX_ENTRIES: usize = 256;
const PIPELINE_BATCH_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Shared Raft consensus engine driving [`RegionWal`], [`RedbMvccEngine`], and [`WatchHub`].
pub struct RaftNode {
    cfg: RaftConfig,
    wal: Arc<RegionWal>,
    mvcc: Arc<RedbMvccEngine>,
    congestion: Arc<ChoCongestionController>,
    watch_hub: Arc<WatchHub>,
    peer_client: Arc<PeerClient>,
    core: Mutex<RaftCore>,
    proposal_queue: Mutex<VecDeque<QueuedProposal>>,
    proposal_flush_lock: tokio::sync::Mutex<()>,
    replicating_peers: Mutex<HashSet<u64>>,
    election_lock: tokio::sync::Mutex<()>,
    read_seq: AtomicU64,
    term_atomic: AtomicU64,
    replicate_notify: Notify,
    apply_notify: Notify,
    applied_tx: watch::Sender<u64>,
    applied_rx: watch::Receiver<u64>,
    shutdown_tx: watch::Sender<bool>,
    bg_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    subtasks: Mutex<tokio::task::JoinSet<()>>,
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
    /// Starts a [`RaftNode`], replaying any uncommitted [`RegionWal`] entries into [`RedbMvccEngine`],
    /// binding the `:2380` native QUIC mTLS peer server (`windlord::quinn` `SSCP-PROB`) on
    /// `peer_udp_socket`, and launching consensus tasks.
    ///
    /// # Errors
    ///
    /// Returns [`RaftError`] if WAL replay, `redb` durable flush, or mTLS/QUIC initialization fails.
    #[allow(clippy::too_many_lines)]
    pub fn start(
        cfg: RaftConfig,
        wal: Arc<RegionWal>,
        mvcc: Arc<RedbMvccEngine>,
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
        let watch_hub = Arc::new(WatchHub::new(
            Arc::clone(&mvcc),
            cfg.watch_broadcast_capacity,
        ));

        let hard_state = wal.hard_state();
        let (persisted_applied, applied_term) = mvcc.applied_position();
        if persisted_applied > 0 && wal.term_of(persisted_applied).is_none() {
            wal.set_compacted_floor(persisted_applied, applied_term);
        }
        let mut voters = BTreeMap::new();
        let mut learners = BTreeMap::new();

        let self_member = ClusterMember {
            id: cfg.node_id,
            name: cfg.node_name.clone(),
            peer_urls: cfg.advertise_peer_urls.clone(),
            client_urls: cfg.advertise_client_urls.clone(),
            is_learner: cfg.join_as_learner,
        };

        if let Some(saved) = mvcc.load_persisted_members()?
            && !saved.is_empty()
        {
            for mut m in saved {
                if m.id == cfg.node_id {
                    if !cfg.advertise_peer_urls.is_empty() {
                        m.peer_urls.clone_from(&cfg.advertise_peer_urls);
                    }
                    if !cfg.advertise_client_urls.is_empty() {
                        m.client_urls.clone_from(&cfg.advertise_client_urls);
                    }
                }
                if m.is_learner {
                    learners.insert(m.id, m);
                } else {
                    voters.insert(m.id, m);
                }
            }
        } else if !cfg.initial_members.is_empty() {
            for m in &cfg.initial_members {
                if m.is_learner {
                    learners.insert(m.id, m.clone());
                } else {
                    voters.insert(m.id, m.clone());
                }
            }
            let all: Vec<_> = voters.values().chain(learners.values()).cloned().collect();
            mvcc.apply_meta_only(0, 0, Some(&all))?;
        } else if !cfg.join_as_learner {
            voters.insert(cfg.node_id, self_member);
            let all: Vec<_> = voters.values().cloned().collect();
            mvcc.apply_meta_only(0, 0, Some(&all))?;
        }

        let initial_role = if learners.contains_key(&cfg.node_id)
            || (cfg.join_as_learner && !voters.contains_key(&cfg.node_id))
        {
            RaftRole::Learner
        } else {
            RaftRole::Follower
        };

        let rng_seed = cfg
            .node_id
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(
                u64::try_from(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos()
                        & 0xFFFF_FFFF,
                )
                .unwrap_or(1),
            );

        let mut core = RaftCore {
            role: initial_role,
            current_term: hard_state.term,
            voted_for: hard_state.voted_for,
            leader_id: None,
            leader_client_urls: Vec::new(),
            commit_index: hard_state.commit_index.max(persisted_applied),
            applied_index: persisted_applied,
            voters,
            learners,
            next_index: HashMap::new(),
            match_index: HashMap::new(),
            snapshot_inflight: HashSet::new(),
            incoming_snapshot: None,
            last_leader_contact: None,
            election_deadline: Instant::now() + cfg.election_timeout_min,
            waiters: BTreeMap::new(),
            leases: HashMap::new(),
            next_lease_seq: (cfg.node_id << 40) | 1,
            rng_state: rng_seed.max(1),
        };
        core.reset_election_deadline(cfg.election_timeout_min, cfg.election_timeout_max);

        for lease in mvcc.list_leases()? {
            let ttl_u64 = u64::try_from(lease.granted_ttl.max(1)).unwrap_or(1);
            core.leases.insert(
                lease.id,
                LeaseTimerEntry {
                    expires_at: Instant::now() + Duration::from_secs(ttl_u64),
                    granted_ttl: lease.granted_ttl.max(1),
                    expire_proposed: false,
                },
            );
            let id_u64 = u64::try_from(lease.id).unwrap_or(0);
            if id_u64 >= core.next_lease_seq {
                core.next_lease_seq = id_u64 + 1;
            }
        }

        let (applied_tx, applied_rx) = watch::channel(persisted_applied);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let node = Arc::new(Self {
            term_atomic: AtomicU64::new(core.current_term),
            cfg,
            wal,
            mvcc,
            congestion,
            watch_hub,
            peer_client,
            core: Mutex::new(core),
            proposal_queue: Mutex::new(VecDeque::new()),
            proposal_flush_lock: tokio::sync::Mutex::new(()),
            replicating_peers: Mutex::new(HashSet::new()),
            election_lock: tokio::sync::Mutex::new(()),
            read_seq: AtomicU64::new(1),
            replicate_notify: Notify::new(),
            apply_notify: Notify::new(),
            applied_tx,
            applied_rx,
            shutdown_tx,
            bg_tasks: Mutex::new(Vec::new()),
            subtasks: Mutex::new(tokio::task::JoinSet::new()),
        });

        // Replay any committed WAL tail beyond `redb`'s last durable checkpoint before serving!
        node.apply_committed_entries_once()?;
        node.mvcc.flush_durable()?;

        // Single-node instant-quorum fast boot: become Leader immediately with 0 election delay!
        node.try_fast_boot_single_node()?;

        let peer_srv_task = spawn_peer_server(
            peer_udp_socket,
            tls,
            node.cfg.peer_max_window_bytes,
            wan_telemetry,
            Arc::clone(&node),
            shutdown_rx.clone(),
        )?;

        let applier_task = tokio::spawn(Arc::clone(&node).run_applier_loop(shutdown_rx.clone()));
        let ticker_task = tokio::spawn(Arc::clone(&node).run_ticker_loop(shutdown_rx.clone()));
        let repl_task = tokio::spawn(Arc::clone(&node).run_replication_loop(shutdown_rx.clone()));
        let maint_task = tokio::spawn(Arc::clone(&node).run_lease_and_compaction_loop(shutdown_rx));

        *node.bg_tasks.lock() = vec![
            peer_srv_task,
            applier_task,
            ticker_task,
            repl_task,
            maint_task,
        ];

        Ok(node)
    }

    /// Gracefully stops background Raft loops and flushes WAL + `redb` durable state.
    ///
    /// # Errors
    ///
    /// Returns [`RaftError`] if final storage flush fails.
    pub async fn shutdown(&self) -> Result<(), RaftError> {
        self.shutdown_tx.send_replace(true);
        self.watch_hub.close_all();
        self.apply_notify.notify_waiters();
        self.replicate_notify.notify_waiters();
        self.peer_client.close_all();
        let handles = {
            let mut g = self.bg_tasks.lock();
            std::mem::take(&mut *g)
        };
        for h in handles {
            let _ = h.await;
        }
        let mut sub = {
            let mut g = self.subtasks.lock();
            std::mem::replace(&mut *g, tokio::task::JoinSet::new())
        };
        sub.abort_all();
        while sub.join_next().await.is_some() {}
        let _flush = self.proposal_flush_lock.lock().await;
        self.proposal_queue.lock().clear();
        let state = {
            let mut core = self.core.lock();
            core.fail_all_waiters(&ChoWireError::Unavailable("node stopping".to_owned()));
            WalHardState {
                term: core.current_term,
                voted_for: core.voted_for,
                commit_index: core.commit_index,
            }
        };
        self.wal.append_and_sync(&[], Some(state))?;
        self.apply_committed_entries_once()?;
        if self.mvcc.applied_position().0 != state.commit_index {
            return Err(StorageError::Integrity("incomplete Raft checkpoint".to_owned()).into());
        }
        self.mvcc.flush_durable()?;
        Ok(())
    }

    /// Returns this node's Raft member ID.
    #[must_use]
    pub const fn node_id(&self) -> u64 {
        self.cfg.node_id
    }

    /// Returns the underlying [`RedbMvccEngine`].
    #[must_use]
    pub fn mvcc(&self) -> &Arc<RedbMvccEngine> {
        &self.mvcc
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
        &self.watch_hub
    }

    /// Returns the lock-free `windlord::quinn` `SSCP-PROB` WAN telemetry collector for `:2380`.
    #[must_use]
    pub fn wan_telemetry(&self) -> &Arc<ProbTelemetryCollector> {
        self.peer_client.wan_telemetry()
    }

    /// Returns the live QUIC smoothed RTT observed to any active peer matching `peer_urls`.
    #[must_use]
    pub fn peer_rtt(&self, peer_urls: &[String]) -> Option<Duration> {
        self.peer_client.observed_rtt(peer_urls)
    }

    fn peer_rpc_timeout(&self, peer_urls: &[String], floor: Duration) -> Duration {
        let Some(rtt) = self.peer_client.observed_rtt(peer_urls) else {
            return floor;
        };
        floor
            .max(rtt.saturating_mul(4))
            .min(Duration::from_secs(10))
    }

    fn commit_timeout(&self) -> Duration {
        let max_rtt = {
            let c = self.core.lock();
            c.voters
                .keys()
                .filter(|id| **id != self.cfg.node_id)
                .filter_map(|id| c.voters.get(id))
                .filter_map(|m| self.peer_client.observed_rtt(&m.peer_urls))
                .max()
        };
        let floor = Duration::from_secs(5);
        match max_rtt {
            Some(rtt) => floor
                .max(rtt.saturating_mul(12))
                .min(Duration::from_secs(30)),
            None => floor,
        }
    }

    /// Returns the current [`RaftRole`] of this node.
    #[must_use]
    pub fn role(&self) -> RaftRole {
        self.core.lock().role
    }

    /// Returns `true` if this node is currently the Raft Leader.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.core.lock().role == RaftRole::Leader
    }

    /// Returns the known Raft Leader ID, if any.
    #[must_use]
    pub fn leader_id(&self) -> Option<u64> {
        self.core.lock().leader_id
    }

    /// Returns the current Raft election term.
    #[must_use]
    pub fn current_term(&self) -> u64 {
        self.term_atomic.load(Ordering::Acquire)
    }

    /// Subscribes a zero-gap watcher on this node's [`WatchHub`].
    #[must_use]
    pub fn subscribe_watch(&self, req: WatchCreateRequest) -> WatchSubscription {
        self.subscribe_watch_with_arc(req, None)
    }

    /// Subscribes a zero-gap watcher reading live `current_term` dynamically from `self_arc`.
    #[must_use]
    pub fn subscribe_watch_live(self: &Arc<Self>, req: WatchCreateRequest) -> WatchSubscription {
        self.subscribe_watch_with_arc(req, Some(Arc::clone(self)))
    }

    fn subscribe_watch_with_arc(
        &self,
        req: WatchCreateRequest,
        live_node: Option<Arc<Self>>,
    ) -> WatchSubscription {
        let fallback_term = self.current_term();
        let term_fn: Arc<dyn Fn() -> u64 + Send + Sync> = match live_node {
            Some(n) => Arc::new(move || n.current_term()),
            None => Arc::new(move || fallback_term),
        };
        self.watch_hub.subscribe(req, self.cfg.node_id, term_fn)
    }

    fn try_fast_boot_single_node(&self) -> Result<(), RaftError> {
        let is_single_voter = {
            let c = self.core.lock();
            c.voters.len() == 1 && c.voters.contains_key(&self.cfg.node_id) && c.learners.is_empty()
        };
        if !is_single_voter {
            return Ok(());
        }

        let (last_idx, _) = self.wal.last_index_and_term();
        let new_term = {
            let mut c = self.core.lock();
            let t = c.current_term.max(1);
            c.current_term = t;
            c.voted_for = Some(self.cfg.node_id);
            c.role = RaftRole::Leader;
            c.leader_id = Some(self.cfg.node_id);
            c.leader_client_urls
                .clone_from(&self.cfg.advertise_client_urls);
            c.commit_index = last_idx;
            self.term_atomic.store(t, Ordering::Release);
            t
        };
        self.wal.append_and_sync(
            &[],
            Some(WalHardState {
                term: new_term,
                voted_for: Some(self.cfg.node_id),
                commit_index: last_idx,
            }),
        )?;
        self.apply_committed_entries_once()?;
        Ok(())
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
                let _permit = self.congestion.acquire_write_permit().await;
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
                let _permit = self.congestion.acquire_write_permit().await;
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
                let _permit = self.congestion.acquire_write_permit().await;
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
                self.handle_lease_keep_alive(lk)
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
                let blob = self.export_snapshot_bytes()?;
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
        let leader_peers = {
            let c = self.core.lock();
            c.leader_id
                .filter(|&id| id != self.cfg.node_id)
                .and_then(|id| c.voters.get(&id).map(|m| m.peer_urls.clone()))
        };
        let Some(peer_urls) = leader_peers else {
            return Err(self.not_leader_error());
        };
        let rpc = PeerRpcRequest::ForwardGrpcAsFast(req);
        match self
            .peer_client
            .send_rpc(&peer_urls, &rpc, Duration::from_secs(3))
            .await
        {
            Ok(PeerRpcResponse::ForwardGrpcAsFast(resp)) => match resp {
                ChoFastResponse::Error(e) => Err(e),
                other => Ok(other),
            },
            Ok(_) => Err(ChoWireError::Internal(
                "unexpected peer forward response".to_owned(),
            )),
            Err(_) => Err(self.not_leader_error()),
        }
    }

    fn not_leader_error(&self) -> ChoWireError {
        let c = self.core.lock();
        let urls = if !c.leader_client_urls.is_empty() {
            c.leader_client_urls.clone()
        } else if let Some(lid) = c.leader_id
            && let Some(m) = c.voters.get(&lid)
        {
            m.client_urls.clone()
        } else {
            Vec::new()
        };
        ChoWireError::NotLeader {
            leader_id: c.leader_id,
            leader_client_urls: urls,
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
        if !req.serializable {
            let read_idx = self.confirm_read_index().await?;
            self.wait_applied(read_idx).await?;
        }
        self.mvcc
            .range_coalesced(req, self.cfg.node_id, self.current_term())
            .await
            .map_err(|e| e.to_wire_error())
    }

    /// Confirms active leadership via quorum heartbeat (`0` RTT on 1-node clusters) and returns
    /// the linearizable `read_index`.
    ///
    /// # Errors
    ///
    /// Returns [`ChoWireError::NotLeader`] or [`ChoWireError::Unavailable`] if leadership cannot
    /// be confirmed.
    pub async fn confirm_read_index(self: &Arc<Self>) -> Result<u64, ChoWireError> {
        // Ensure at least one entry in our current term is committed (Raft §5.4.2 ReadIndex rule).
        let (term, read_idx, peers, quorum) = {
            let c = self.core.lock();
            if c.role != RaftRole::Leader {
                return Err(self.not_leader_error());
            }
            let peers: Vec<(u64, Vec<String>)> = c
                .voters
                .iter()
                .filter(|(id, _)| **id != self.cfg.node_id)
                .map(|(id, m)| (*id, m.peer_urls.clone()))
                .collect();
            (c.current_term, c.commit_index, peers, c.quorum_size())
        };

        // If `commit_index` belongs to an earlier term (freshly elected leader before Noop commits),
        // propose/wait for a Noop barrier first.
        if read_idx == 0 || self.wal.term_of(read_idx).unwrap_or(term) < term {
            let _ = self.propose_command(RaftCommand::Noop).await?;
        }

        let (confirmed_term, confirmed_idx) = {
            let c = self.core.lock();
            if c.role != RaftRole::Leader || c.current_term != term {
                return Err(self.not_leader_error());
            }
            (c.current_term, c.commit_index)
        };

        if peers.is_empty() || quorum <= 1 {
            return Ok(confirmed_idx);
        }

        let seq = self.read_seq.fetch_add(1, Ordering::Relaxed);
        let ping = PeerRpcRequest::ReadQuorumPing {
            term: confirmed_term,
            leader_id: self.cfg.node_id,
            read_seq: seq,
            commit_index: confirmed_idx,
        };

        let mut tasks = tokio::task::JoinSet::new();
        for (_pid, urls) in peers {
            let client = Arc::clone(&self.peer_client);
            let req_c = ping.clone();
            let timeout = self.peer_rpc_timeout(&urls, Duration::from_millis(500));
            tasks.spawn(async move { client.send_rpc(&urls, &req_c, timeout).await });
        }

        let mut acks = 1usize; // self vote
        while let Some(joined) = tasks.join_next().await {
            if let Ok(Ok(PeerRpcResponse::ReadQuorumAck {
                term: peer_term,
                read_seq: ack_seq,
                ok,
                ..
            })) = joined
            {
                if peer_term > confirmed_term {
                    self.step_down_if_higher_term(peer_term);
                    return Err(self.not_leader_error());
                }
                if ok && ack_seq == seq {
                    acks += 1;
                    if acks >= quorum {
                        return Ok(confirmed_idx);
                    }
                }
            }
        }

        Err(ChoWireError::Unavailable(
            "failed to confirm ReadIndex quorum".to_owned(),
        ))
    }

    async fn wait_applied(&self, target_index: u64) -> Result<(), ChoWireError> {
        if target_index == 0 {
            return Ok(());
        }
        let mut rx = self.applied_rx.clone();
        if *rx.borrow_and_update() >= target_index {
            return Ok(());
        }
        let wait_fut = async {
            while rx.changed().await.is_ok() {
                if *rx.borrow() >= target_index {
                    return Ok(());
                }
            }
            Err(ChoWireError::Unavailable("node shutting down".to_owned()))
        };
        tokio::time::timeout(Duration::from_secs(5), wait_fut)
            .await
            .map_err(|_| {
                ChoWireError::Unavailable("timeout waiting for state machine apply".to_owned())
            })?
    }

    async fn handle_lease_grant(
        &self,
        req: LeaseGrantRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let ttl = req.ttl.max(1);
        let id = if req.id != 0 {
            req.id
        } else {
            let mut c = self.core.lock();
            let allocated = i64::try_from(c.next_lease_seq & 0x7FFF_FFFF_FFFF_FFFF).unwrap_or(1);
            c.next_lease_seq = c.next_lease_seq.saturating_add(1);
            allocated
        };
        match self
            .propose_command(RaftCommand::LeaseGrant { id, ttl })
            .await?
        {
            AppliedOutcome::LeaseGrant(resp) => Ok(ChoFastResponse::LeaseGrant(resp)),
            _ => Err(ChoWireError::Internal(
                "unexpected LeaseGrant outcome".to_owned(),
            )),
        }
    }

    fn handle_lease_keep_alive(
        &self,
        req: LeaseKeepAliveRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let stored = self.mvcc.get_lease(req.id).map_err(|e| e.to_wire_error())?;
        let ttl = if let Some(lease) = stored {
            let mut c = self.core.lock();
            let ttl_secs = lease.granted_ttl.max(1);
            c.leases.insert(
                req.id,
                LeaseTimerEntry {
                    expires_at: Instant::now()
                        + Duration::from_secs(u64::try_from(ttl_secs).unwrap_or(1)),
                    granted_ttl: ttl_secs,
                    expire_proposed: false,
                },
            );
            ttl_secs
        } else {
            0
        };
        Ok(ChoFastResponse::LeaseKeepAlive(LeaseKeepAliveResponse {
            header: self.mvcc.make_header(
                self.cfg.node_id,
                self.current_term(),
                self.mvcc.current_revision(),
            ),
            id: req.id,
            ttl,
        }))
    }

    async fn handle_lease_ttl(
        self: &Arc<Self>,
        req: LeaseTimeToLiveRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let idx = self.confirm_read_index().await?;
        self.wait_applied(idx).await?;

        let stored = self.mvcc.get_lease(req.id).map_err(|e| e.to_wire_error())?;
        let header = self.mvcc.make_header(
            self.cfg.node_id,
            self.current_term(),
            self.mvcc.current_revision(),
        );

        let Some(lease) = stored else {
            return Ok(ChoFastResponse::LeaseTimeToLive(LeaseTimeToLiveResponse {
                header,
                id: req.id,
                ttl: -1,
                granted_ttl: 0,
                keys: Vec::new(),
            }));
        };

        let rem_ttl = {
            let c = self.core.lock();
            c.leases.get(&req.id).map_or(lease.granted_ttl, |t| {
                let now = Instant::now();
                if t.expires_at <= now {
                    0
                } else {
                    i64::try_from(t.expires_at.duration_since(now).as_secs().max(1)).unwrap_or(1)
                }
            })
        };
        let keys = if req.keys {
            lease.attached_keys.into_iter().collect()
        } else {
            Vec::new()
        };
        Ok(ChoFastResponse::LeaseTimeToLive(LeaseTimeToLiveResponse {
            header,
            id: req.id,
            ttl: rem_ttl,
            granted_ttl: lease.granted_ttl,
            keys,
        }))
    }

    async fn handle_member_list(
        self: &Arc<Self>,
        req: MemberListRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        if req.linearizable {
            let idx = self.confirm_read_index().await?;
            self.wait_applied(idx).await?;
        }
        let members = self.core.lock().all_members_sorted();
        let header = self.mvcc.make_header(
            self.cfg.node_id,
            self.current_term(),
            self.mvcc.current_revision(),
        );
        Ok(ChoFastResponse::MemberList(MemberListResponse {
            header,
            members,
        }))
    }

    async fn handle_member_add(
        &self,
        req: MemberAddRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        if req.peer_urls.is_empty() {
            return Err(ChoWireError::InvalidArgument(
                "MemberAdd requires at least one peer URL".to_owned(),
            ));
        }
        let member = {
            let c = self.core.lock();
            for existing in c.voters.values().chain(c.learners.values()) {
                if existing.peer_urls.iter().any(|u| req.peer_urls.contains(u)) {
                    return Err(ChoWireError::InvalidArgument(
                        "peer URL already exists in cluster".to_owned(),
                    ));
                }
            }
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            for u in &req.peer_urls {
                u.hash(&mut hasher);
            }
            let mut candidate_id = hasher.finish().max(2);
            while c.voters.contains_key(&candidate_id) || c.learners.contains_key(&candidate_id) {
                candidate_id = candidate_id.wrapping_add(1).max(2);
            }
            ClusterMember {
                id: candidate_id,
                name: format!("cho-{candidate_id:x}"),
                peer_urls: req.peer_urls,
                client_urls: Vec::new(),
                is_learner: req.is_learner,
            }
        };

        match self.propose_command(RaftCommand::AddMember(member)).await? {
            AppliedOutcome::MemberAdd(resp) => Ok(ChoFastResponse::MemberAdd(resp)),
            _ => Err(ChoWireError::Internal(
                "unexpected MemberAdd outcome".to_owned(),
            )),
        }
    }

    /// Adds a cluster member with an explicit `ClusterMember` descriptor (preserving known
    /// `id`, `name`, and `client_urls` during programmatic cluster scaling).
    ///
    /// # Errors
    ///
    /// Returns [`ChoWireError`] if this node is not the Leader or consensus fails.
    pub async fn add_member_explicit(
        &self,
        member: ClusterMember,
    ) -> Result<MemberAddResponse, ChoWireError> {
        if !self.is_leader() {
            return Err(self.not_leader_error());
        }
        match self.propose_command(RaftCommand::AddMember(member)).await? {
            AppliedOutcome::MemberAdd(resp) => Ok(resp),
            _ => Err(ChoWireError::Internal(
                "unexpected MemberAdd outcome".to_owned(),
            )),
        }
    }

    async fn handle_member_promote(
        &self,
        req: MemberPromoteRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let (leader_last, _) = self.wal.last_index_and_term();
        {
            let c = self.core.lock();
            if !c.learners.contains_key(&req.id) {
                if c.voters.contains_key(&req.id) {
                    return Err(ChoWireError::InvalidArgument(format!(
                        "member {} is already a voting member",
                        req.id
                    )));
                }
                return Err(ChoWireError::MemberNotFound { member_id: req.id });
            }
            let matched = c.match_index.get(&req.id).copied().unwrap_or(0);
            if matched.saturating_add(16) < leader_last {
                return Err(ChoWireError::LearnerNotCaughtUp {
                    member_id: req.id,
                    match_index: matched,
                    leader_last_index: leader_last,
                });
            }
        }

        match self
            .propose_command(RaftCommand::PromoteMember { id: req.id })
            .await?
        {
            AppliedOutcome::MemberPromote(resp) => Ok(ChoFastResponse::MemberPromote(resp)),
            _ => Err(ChoWireError::Internal(
                "unexpected MemberPromote outcome".to_owned(),
            )),
        }
    }

    async fn handle_member_remove(
        &self,
        req: MemberRemoveRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        {
            let c = self.core.lock();
            if !c.voters.contains_key(&req.id) && !c.learners.contains_key(&req.id) {
                return Err(ChoWireError::MemberNotFound { member_id: req.id });
            }
        }
        match self
            .propose_command(RaftCommand::RemoveMember { id: req.id })
            .await?
        {
            AppliedOutcome::MemberRemove(resp) => Ok(ChoFastResponse::MemberRemove(resp)),
            _ => Err(ChoWireError::Internal(
                "unexpected MemberRemove outcome".to_owned(),
            )),
        }
    }

    /// Returns a point-in-time [`MaintenanceStatus`] snapshot for this node.
    #[must_use]
    pub fn maintenance_status(&self) -> MaintenanceStatus {
        let (last_idx, _) = self.wal.last_index_and_term();
        let (leader, term, applied, is_learner) = {
            let c = self.core.lock();
            (
                c.leader_id.unwrap_or(0),
                c.current_term,
                c.applied_index,
                c.role == RaftRole::Learner || c.learners.contains_key(&self.cfg.node_id),
            )
        };
        let redb_bytes = self.mvcc.db_file_size();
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
            header: self
                .mvcc
                .make_header(self.cfg.node_id, term, self.mvcc.current_revision()),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            db_size: i64::try_from(redb_bytes.saturating_add(wal_bytes)).unwrap_or(i64::MAX),
            leader,
            raft_index: last_idx,
            raft_term: term,
            raft_applied_index: applied,
            errors,
            db_size_in_use: i64::try_from(redb_bytes).unwrap_or(i64::MAX),
            is_learner,
        }
    }

    /// Exports a full `postcard`-encoded [`MvccSnapshotData`] image.
    ///
    /// # Errors
    ///
    /// Returns [`ChoWireError`] on storage or serialization failure.
    pub fn export_snapshot_bytes(&self) -> Result<Vec<u8>, ChoWireError> {
        let snap = self.mvcc.export_snapshot().map_err(|e| e.to_wire_error())?;
        postcard::to_stdvec(&snap).map_err(|e| ChoWireError::Internal(e.to_string()))
    }

    /// Appends `cmd` to the Leader's WAL using true concurrent group-commit coalescing (up to
    /// `512` concurrent proposals per `fdatasync`), replicates to a voter quorum (or commits
    /// immediately in 1-node mode), and awaits state-machine application.
    ///
    /// # Errors
    ///
    /// Returns [`ChoWireError`] if this node is not Leader, steps down mid-commit, or apply fails.
    pub async fn propose_command(&self, cmd: RaftCommand) -> Result<AppliedOutcome, ChoWireError> {
        let payload =
            postcard::to_stdvec(&cmd).map_err(|e| ChoWireError::Internal(e.to_string()))?;

        // Fast-fail if not leader before enqueuing.
        if !self.is_leader() {
            return Err(self.not_leader_error());
        }

        let (tx, rx) = oneshot::channel();
        {
            let mut queue = self.proposal_queue.lock();
            if *self.shutdown_tx.borrow() {
                return Err(ChoWireError::Unavailable("node stopping".to_owned()));
            }
            queue.push_back(QueuedProposal { payload, tx });
        }

        {
            let _flush_guard = self.proposal_flush_lock.lock().await;
            if !self.proposal_queue.lock().is_empty() {
                // Coalesce concurrent writers arriving during the adaptive `windlord::prob` delay.
                let gc_delay = self.congestion.group_commit_delay();
                if gc_delay > Duration::ZERO {
                    tokio::time::sleep(gc_delay).await;
                }

                let batch: Vec<QueuedProposal> = {
                    let mut q = self.proposal_queue.lock();
                    let take = q.len().min(MAX_GROUP_COMMIT_BATCH);
                    q.drain(..take).collect()
                };

                if !batch.is_empty() {
                    let (single_voter, entries_opt, hs_opt) = {
                        let mut c = self.core.lock();
                        if c.role == RaftRole::Leader {
                            let (last_idx, _) = self.wal.last_index_and_term();
                            let term = c.current_term;
                            let single_voter =
                                c.voters.len() == 1 && c.voters.contains_key(&self.cfg.node_id);
                            let mut wal_entries = Vec::with_capacity(batch.len());
                            let mut next_idx = last_idx;
                            for item in batch {
                                next_idx += 1;
                                c.waiters.insert(next_idx, item.tx);
                                wal_entries.push(WalLogEntry {
                                    index: next_idx,
                                    term,
                                    payload: item.payload,
                                });
                            }
                            c.match_index.insert(self.cfg.node_id, next_idx);
                            if single_voter {
                                c.commit_index = next_idx;
                            }
                            let hs = if single_voter {
                                Some(WalHardState {
                                    term,
                                    voted_for: Some(self.cfg.node_id),
                                    commit_index: next_idx,
                                })
                            } else {
                                None
                            };
                            (single_voter, Some(wal_entries), hs)
                        } else {
                            let err = Self::not_leader_error_locked(&c);
                            drop(c);
                            for item in batch {
                                let _ = item.tx.send(Err(err.clone()));
                            }
                            (false, None, None)
                        }
                    };

                    if let Some(wal_entries) = entries_opt {
                        let stage_res = self.wal.stage(&wal_entries, hs_opt);
                        let flush_res = match stage_res {
                            Ok(()) => self.wal.flush_and_sync(),
                            Err(e) => Err(e),
                        };
                        if let Err(err) = flush_res {
                            let wire_err = err.to_wire_error();
                            let mut c = self.core.lock();
                            for entry in &wal_entries {
                                if let Some(waiter) = c.waiters.remove(&entry.index) {
                                    let _ = waiter.send(Err(wire_err.clone()));
                                }
                            }
                        } else if single_voter {
                            self.apply_notify.notify_one();
                        } else {
                            self.replicate_notify.notify_waiters();
                        }
                    }
                }
            }
        }

        tokio::time::timeout(self.commit_timeout(), rx)
            .await
            .map_err(|_| ChoWireError::Unavailable("Raft commit timeout".to_owned()))?
            .map_err(|_| ChoWireError::Unavailable("Raft proposal canceled".to_owned()))?
    }

    fn not_leader_error_locked(c: &RaftCore) -> ChoWireError {
        let urls = if !c.leader_client_urls.is_empty() {
            c.leader_client_urls.clone()
        } else if let Some(lid) = c.leader_id
            && let Some(m) = c.voters.get(&lid)
        {
            m.client_urls.clone()
        } else {
            Vec::new()
        };
        ChoWireError::NotLeader {
            leader_id: c.leader_id,
            leader_client_urls: urls,
        }
    }

    /// Handles an incoming `:2380` [`PeerRpcRequest`] from a cluster peer.
    pub async fn handle_peer_rpc(self: &Arc<Self>, req: PeerRpcRequest) -> PeerRpcResponse {
        match req {
            PeerRpcRequest::Vote(v) => PeerRpcResponse::Vote(self.on_vote_req(v)),
            PeerRpcRequest::AppendEntries(ae) => {
                PeerRpcResponse::AppendEntries(self.on_append_entries(&ae))
            }
            PeerRpcRequest::ReadQuorumPing {
                term,
                leader_id,
                read_seq,
                commit_index,
            } => self.on_read_quorum_ping(term, leader_id, read_seq, commit_index),
            PeerRpcRequest::InstallSnapshotChunk(chunk) => {
                PeerRpcResponse::InstallSnapshotChunk(self.on_install_snapshot_chunk(&chunk))
            }
            PeerRpcRequest::ForwardGrpcAsFast(fast_req) => {
                let resp = self.execute_fast(fast_req, false).await;
                PeerRpcResponse::ForwardGrpcAsFast(resp)
            }
        }
    }

    fn on_vote_req(&self, req: VoteReq) -> VoteResp {
        let mut c = self.core.lock();
        if req.term < c.current_term {
            return VoteResp {
                term: c.current_term,
                vote_granted: false,
            };
        }

        // Ongaro §9.6 PreVote leader-lease check: reject PreVote if we heard from a valid Leader
        // within `election_timeout_min`!
        if req.pre_vote
            && let Some(last) = c.last_leader_contact
            && last.elapsed() < self.cfg.election_timeout_min
            && c.leader_id.is_some()
            && c.leader_id != Some(req.candidate_id)
        {
            return VoteResp {
                term: c.current_term,
                vote_granted: false,
            };
        }

        let mut persist_hs = false;
        if !req.pre_vote && req.term > c.current_term {
            c.current_term = req.term;
            self.term_atomic.store(req.term, Ordering::Release);
            c.voted_for = None;
            c.leader_id = None;
            if c.role != RaftRole::Learner {
                c.role = RaftRole::Follower;
            }
            let err = ChoWireError::Unavailable("stepped down on higher Vote term".to_owned());
            c.fail_all_waiters(&err);
            persist_hs = true;
        }

        if c.role == RaftRole::Learner {
            let cur_term = c.current_term;
            let hs = WalHardState {
                term: c.current_term,
                voted_for: c.voted_for,
                commit_index: c.commit_index,
            };
            drop(c);
            if persist_hs {
                let _ = self.wal.append_and_sync(&[], Some(hs));
            }
            return VoteResp {
                term: cur_term,
                vote_granted: false,
            };
        }

        let (my_last_idx, my_last_term) = self.wal.last_index_and_term();
        let up_to_date = (req.last_log_term, req.last_log_index) >= (my_last_term, my_last_idx);
        let can_vote =
            req.pre_vote || c.voted_for.is_none() || c.voted_for == Some(req.candidate_id);

        let granted = up_to_date && can_vote;
        if granted && !req.pre_vote {
            c.voted_for = Some(req.candidate_id);
            c.reset_election_deadline(self.cfg.election_timeout_min, self.cfg.election_timeout_max);
            persist_hs = true;
        }

        let resp_term = c.current_term;
        let hs = WalHardState {
            term: c.current_term,
            voted_for: c.voted_for,
            commit_index: c.commit_index,
        };
        drop(c);
        if persist_hs {
            let _ = self.wal.append_and_sync(&[], Some(hs));
        }
        VoteResp {
            term: resp_term,
            vote_granted: granted,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn on_append_entries(&self, req: &AppendEntriesReq) -> AppendEntriesResp {
        let mut c = self.core.lock();
        if req.term < c.current_term {
            return AppendEntriesResp {
                term: c.current_term,
                success: false,
                match_index: 0,
                conflict_index: 0,
                conflict_term: None,
            };
        }

        let mut hs_dirty = false;
        if req.term > c.current_term
            || c.role == RaftRole::Candidate
            || c.role == RaftRole::PreCandidate
        {
            if req.term > c.current_term {
                c.current_term = req.term;
                self.term_atomic.store(req.term, Ordering::Release);
                c.voted_for = None;
                hs_dirty = true;
            }
            if c.role != RaftRole::Learner {
                c.role = RaftRole::Follower;
            }
            let err = ChoWireError::Unavailable("stepped down on AppendEntries".to_owned());
            c.fail_all_waiters(&err);
        }

        c.leader_id = Some(req.leader_id);
        if !req.leader_client_urls.is_empty() {
            c.leader_client_urls.clone_from(&req.leader_client_urls);
            if let Some(m) = c.voters.get_mut(&req.leader_id)
                && m.client_urls.is_empty()
            {
                m.client_urls.clone_from(&req.leader_client_urls);
            }
        }
        c.last_leader_contact = Some(Instant::now());
        c.reset_election_deadline(self.cfg.election_timeout_min, self.cfg.election_timeout_max);

        let (comp_idx, _) = self.wal.compacted_floor();
        let (my_last_idx, _) = self.wal.last_index_and_term();

        // Check log consistency at `prev_log_index`.
        if req.prev_log_index > 0 && req.prev_log_index >= comp_idx {
            let Some(local_prev_term) = self.wal.term_of(req.prev_log_index) else {
                let cur_term = c.current_term;
                let hs = WalHardState {
                    term: c.current_term,
                    voted_for: c.voted_for,
                    commit_index: c.commit_index,
                };
                drop(c);
                if hs_dirty {
                    let _ = self.wal.append_and_sync(&[], Some(hs));
                }
                return AppendEntriesResp {
                    term: cur_term,
                    success: false,
                    match_index: 0,
                    conflict_index: my_last_idx + 1,
                    conflict_term: None,
                };
            };
            if local_prev_term != req.prev_log_term {
                // Walk back to first index of `local_prev_term` for 1-RTT term backtracking.
                let mut first_of_term = req.prev_log_index;
                while first_of_term > comp_idx + 1 {
                    if self.wal.term_of(first_of_term - 1) == Some(local_prev_term) {
                        first_of_term -= 1;
                    } else {
                        break;
                    }
                }
                let cur_term = c.current_term;
                let hs = WalHardState {
                    term: c.current_term,
                    voted_for: c.voted_for,
                    commit_index: c.commit_index,
                };
                drop(c);
                if hs_dirty {
                    let _ = self.wal.append_and_sync(&[], Some(hs));
                }
                return AppendEntriesResp {
                    term: cur_term,
                    success: false,
                    match_index: 0,
                    conflict_index: first_of_term,
                    conflict_term: Some(local_prev_term),
                };
            }
        }

        // Append any new or conflicting entries.
        let mut to_append = Vec::new();
        let mut truncate_at: Option<u64> = None;
        for entry in &req.entries {
            if entry.index <= comp_idx {
                continue;
            }
            if let Some(existing_term) = self.wal.term_of(entry.index) {
                if existing_term == entry.term {
                    continue;
                }
                truncate_at = Some(entry.index);
            }
            to_append.push(WalLogEntry {
                index: entry.index,
                term: entry.term,
                payload: entry.payload.clone(),
            });
        }

        let new_last_idx = req
            .entries
            .last()
            .map_or(req.prev_log_index, |e| e.index)
            .max(comp_idx);

        if req.leader_commit > c.commit_index {
            let next_commit = req.leader_commit.min(new_last_idx.max(my_last_idx));
            if next_commit > c.commit_index {
                c.commit_index = next_commit;
                hs_dirty = true;
            }
        }

        let cur_term = c.current_term;
        let should_wake_apply = c.commit_index > c.applied_index;
        let hs = WalHardState {
            term: c.current_term,
            voted_for: c.voted_for,
            commit_index: c.commit_index,
        };
        drop(c);

        if let Some(trunc_idx) = truncate_at
            && self.wal.truncate_from(trunc_idx).is_err()
        {
            return AppendEntriesResp {
                term: cur_term,
                success: false,
                match_index: 0,
                conflict_index: trunc_idx,
                conflict_term: None,
            };
        }
        if (!to_append.is_empty() || hs_dirty)
            && self
                .wal
                .append_and_sync(&to_append, if hs_dirty { Some(hs) } else { None })
                .is_err()
        {
            return AppendEntriesResp {
                term: cur_term,
                success: false,
                match_index: 0,
                conflict_index: req.prev_log_index + 1,
                conflict_term: None,
            };
        }
        if should_wake_apply {
            self.apply_notify.notify_one();
        }

        AppendEntriesResp {
            term: cur_term,
            success: true,
            match_index: new_last_idx,
            conflict_index: 0,
            conflict_term: None,
        }
    }

    fn on_read_quorum_ping(
        &self,
        term: u64,
        leader_id: u64,
        read_seq: u64,
        leader_commit: u64,
    ) -> PeerRpcResponse {
        let mut c = self.core.lock();
        if term < c.current_term {
            return PeerRpcResponse::ReadQuorumAck {
                term: c.current_term,
                from_id: self.cfg.node_id,
                read_seq,
                ok: false,
            };
        }
        if term > c.current_term {
            c.current_term = term;
            self.term_atomic.store(term, Ordering::Release);
            c.voted_for = None;
            if c.role != RaftRole::Learner {
                c.role = RaftRole::Follower;
            }
        }
        c.leader_id = Some(leader_id);
        c.last_leader_contact = Some(Instant::now());
        c.reset_election_deadline(self.cfg.election_timeout_min, self.cfg.election_timeout_max);
        let (my_last_idx, _) = self.wal.last_index_and_term();
        let mut wake_apply = false;
        if leader_commit > c.commit_index {
            let next_c = leader_commit.min(my_last_idx);
            if next_c > c.commit_index {
                c.commit_index = next_c;
                wake_apply = c.commit_index > c.applied_index;
            }
        }
        let resp_term = c.current_term;
        drop(c);
        if wake_apply {
            self.apply_notify.notify_one();
        }
        PeerRpcResponse::ReadQuorumAck {
            term: resp_term,
            from_id: self.cfg.node_id,
            read_seq,
            ok: true,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn on_install_snapshot_chunk(&self, req: &SnapshotChunkReq) -> SnapshotChunkResp {
        let mut c = self.core.lock();
        if req.term < c.current_term
            || req.last_included_index < c.commit_index
            || req.last_included_term > req.term
        {
            return SnapshotChunkResp {
                term: c.current_term,
                accepted: false,
            };
        }
        if req.term > c.current_term {
            c.current_term = req.term;
            self.term_atomic.store(req.term, Ordering::Release);
            c.voted_for = None;
            if c.role != RaftRole::Learner {
                c.role = RaftRole::Follower;
            }
        }
        c.leader_id = Some(req.leader_id);
        c.last_leader_contact = Some(Instant::now());
        c.reset_election_deadline(self.cfg.election_timeout_min, self.cfg.election_timeout_max);

        if req.offset == 0 {
            c.incoming_snapshot = Some(IncomingSnapshot {
                term: req.term,
                last_included_index: req.last_included_index,
                last_included_term: req.last_included_term,
                buf: Vec::new(),
            });
        }

        let Some(inc) = c.incoming_snapshot.as_mut() else {
            return SnapshotChunkResp {
                term: c.current_term,
                accepted: false,
            };
        };
        if inc.term != req.term
            || inc.last_included_index != req.last_included_index
            || inc.last_included_term != req.last_included_term
            || inc.buf.len() as u64 != req.offset
        {
            c.incoming_snapshot = None;
            return SnapshotChunkResp {
                term: c.current_term,
                accepted: false,
            };
        }
        inc.buf.extend_from_slice(&req.data);

        if !req.done {
            return SnapshotChunkResp {
                term: c.current_term,
                accepted: true,
            };
        }

        let Some(completed) = c.incoming_snapshot.take() else {
            return SnapshotChunkResp {
                term: c.current_term,
                accepted: false,
            };
        };
        let cur_term = c.current_term;
        let voted_for = c.voted_for;
        drop(c);

        let Ok(snap_data) = postcard::from_bytes::<MvccSnapshotData>(&completed.buf) else {
            return SnapshotChunkResp {
                term: cur_term,
                accepted: false,
            };
        };
        if snap_data.last_included_index != completed.last_included_index
            || snap_data.last_included_term != completed.last_included_term
            || self.mvcc.install_snapshot(&snap_data).is_err()
        {
            return SnapshotChunkResp {
                term: cur_term,
                accepted: false,
            };
        }
        if self
            .wal
            .append_and_sync(
                &[],
                Some(WalHardState {
                    term: cur_term,
                    voted_for,
                    commit_index: completed.last_included_index,
                }),
            )
            .is_err()
        {
            return SnapshotChunkResp {
                term: cur_term,
                accepted: false,
            };
        }
        self.wal
            .set_compacted_floor(completed.last_included_index, completed.last_included_term);
        let _ = self.wal.purge_segments_up_to(completed.last_included_index);

        {
            let mut c2 = self.core.lock();
            c2.commit_index = c2.commit_index.max(completed.last_included_index);
            c2.applied_index = c2.applied_index.max(completed.last_included_index);
            if !snap_data.members.is_empty() {
                c2.voters.clear();
                c2.learners.clear();
                for m in snap_data.members {
                    if m.is_learner {
                        c2.learners.insert(m.id, m);
                    } else {
                        c2.voters.insert(m.id, m);
                    }
                }
                if c2.voters.contains_key(&self.cfg.node_id) && c2.role == RaftRole::Learner {
                    c2.role = RaftRole::Follower;
                }
            }
        }
        let _ = self.applied_tx.send(completed.last_included_index);

        SnapshotChunkResp {
            term: cur_term,
            accepted: true,
        }
    }

    fn step_down_if_higher_term(&self, higher_term: u64) {
        let hs_opt = {
            let mut c = self.core.lock();
            if higher_term <= c.current_term {
                return;
            }
            c.current_term = higher_term;
            self.term_atomic.store(higher_term, Ordering::Release);
            c.voted_for = None;
            c.leader_id = None;
            if c.role != RaftRole::Learner {
                c.role = RaftRole::Follower;
            }
            c.reset_election_deadline(self.cfg.election_timeout_min, self.cfg.election_timeout_max);
            let err = ChoWireError::Unavailable("stepped down on higher peer term".to_owned());
            c.fail_all_waiters(&err);
            Some(WalHardState {
                term: c.current_term,
                voted_for: None,
                commit_index: c.commit_index,
            })
        };
        if let Some(hs) = hs_opt {
            let _ = self.wal.append_and_sync(&[], Some(hs));
        }
    }

    async fn run_applier_loop(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        loop {
            let notified = self.apply_notify.notified();
            let _ = self.apply_committed_entries_once();
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = notified => {}
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply_committed_entries_once(&self) -> Result<(), RaftError> {
        loop {
            let (next_idx, commit_idx) = {
                let c = self.core.lock();
                if c.applied_index >= c.commit_index {
                    return Ok(());
                }
                (c.applied_index + 1, c.commit_index)
            };

            let batch = self.wal.read_range(
                next_idx,
                usize::try_from((commit_idx - next_idx + 1).min(128)).unwrap_or(128),
                4 * 1024 * 1024,
            )?;
            if batch.is_empty() {
                return Err(StorageError::Integrity(format!(
                    "missing committed WAL entry {next_idx} through {commit_idx}"
                ))
                .into());
            }

            for entry in batch {
                let cmd: RaftCommand = postcard::from_bytes(&entry.payload)
                    .map_err(|e| RaftError::Wire(ChoWireError::Internal(e.to_string())))?;
                let outcome = self.apply_single_command(entry.index, entry.term, cmd);
                if let Err(err) = &outcome {
                    if matches!(err, ChoWireError::Internal(_)) {
                        if let Some(tx) = self.core.lock().waiters.remove(&entry.index) {
                            let _ = tx.send(Err(err.clone()));
                        }
                        return Err(err.clone().into());
                    }
                    self.mvcc.apply_meta_only(entry.index, entry.term, None)?;
                }

                let waiter = {
                    let mut c = self.core.lock();
                    c.applied_index = entry.index;
                    c.waiters.remove(&entry.index)
                };
                if let Some(tx) = waiter {
                    let _ = tx.send(outcome);
                }
                let _ = self.applied_tx.send(entry.index);
            }

            // Periodic WAL segment pruning once enough committed entries have been durably checkpointed.
            let (applied, _) = self.mvcc.applied_position();
            let (comp_floor, _) = self.wal.compacted_floor();
            if applied.saturating_sub(comp_floor) >= self.cfg.snapshot_threshold_entries {
                let keep_tail = self.cfg.snapshot_threshold_entries / 2;
                let purge_to = applied.saturating_sub(keep_tail);
                if purge_to > comp_floor && self.mvcc.flush_durable().is_ok() {
                    let _ = self.wal.purge_segments_up_to(purge_to);
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply_single_command(
        &self,
        log_index: u64,
        log_term: u64,
        cmd: RaftCommand,
    ) -> Result<AppliedOutcome, ChoWireError> {
        let mid = self.cfg.node_id;
        match cmd {
            RaftCommand::Noop => {
                self.mvcc
                    .apply_meta_only(log_index, log_term, None)
                    .map_err(|e| e.to_wire_error())?;
                Ok(AppliedOutcome::Noop)
            }
            RaftCommand::Put(req) => {
                let (resp, watch_batch) = self
                    .mvcc
                    .apply_put(log_index, log_term, mid, &req)
                    .map_err(|e| e.to_wire_error())?;
                if let Some(wb) = watch_batch {
                    self.watch_hub.publish(wb);
                }
                Ok(AppliedOutcome::Put(resp))
            }
            RaftCommand::DeleteRange(req) => {
                let (resp, watch_batch) = self
                    .mvcc
                    .apply_delete_range(log_index, log_term, mid, &req)
                    .map_err(|e| e.to_wire_error())?;
                if let Some(wb) = watch_batch {
                    self.watch_hub.publish(wb);
                }
                Ok(AppliedOutcome::DeleteRange(resp))
            }
            RaftCommand::Txn(req) => {
                let (resp, watch_batch) = self
                    .mvcc
                    .apply_txn(log_index, log_term, mid, &req)
                    .map_err(|e| e.to_wire_error())?;
                if let Some(wb) = watch_batch {
                    self.watch_hub.publish(wb);
                }
                Ok(AppliedOutcome::Txn(resp))
            }
            RaftCommand::Compact(req) => {
                let resp = self
                    .mvcc
                    .apply_compact(log_index, log_term, mid, &req)
                    .map_err(|e| e.to_wire_error())?;
                Ok(AppliedOutcome::Compact(resp))
            }
            RaftCommand::LeaseGrant { id, ttl } => {
                let resp = self
                    .mvcc
                    .apply_lease_grant(log_index, log_term, mid, id, ttl)
                    .map_err(|e| e.to_wire_error())?;
                let ttl_u64 = u64::try_from(ttl.max(1)).unwrap_or(1);
                let mut c = self.core.lock();
                c.leases.insert(
                    id,
                    LeaseTimerEntry {
                        expires_at: Instant::now() + Duration::from_secs(ttl_u64),
                        granted_ttl: ttl.max(1),
                        expire_proposed: false,
                    },
                );
                let id_u64 = u64::try_from(id).unwrap_or(0);
                if id_u64 >= c.next_lease_seq {
                    c.next_lease_seq = id_u64 + 1;
                }
                Ok(AppliedOutcome::LeaseGrant(resp))
            }
            RaftCommand::LeaseRevoke { id } => {
                let (resp, watch_batch) = self
                    .mvcc
                    .apply_lease_revoke(log_index, log_term, mid, id, false)
                    .map_err(|e| e.to_wire_error())?;
                self.core.lock().leases.remove(&id);
                if let Some(wb) = watch_batch {
                    self.watch_hub.publish(wb);
                }
                Ok(AppliedOutcome::LeaseRevoke(resp))
            }
            RaftCommand::ExpireLease { id } => {
                let (resp, watch_batch) = self
                    .mvcc
                    .apply_lease_revoke(log_index, log_term, mid, id, true)
                    .map_err(|e| e.to_wire_error())?;
                self.core.lock().leases.remove(&id);
                if let Some(wb) = watch_batch {
                    self.watch_hub.publish(wb);
                }
                Ok(AppliedOutcome::LeaseRevoke(resp))
            }
            RaftCommand::AddMember(member) => {
                let members = {
                    let mut c = self.core.lock();
                    if member.is_learner {
                        c.voters.remove(&member.id);
                        c.learners.insert(member.id, member.clone());
                    } else {
                        c.learners.remove(&member.id);
                        c.voters.insert(member.id, member.clone());
                    }
                    if c.role == RaftRole::Leader && member.id != self.cfg.node_id {
                        c.next_index.entry(member.id).or_insert(1);
                        c.match_index.entry(member.id).or_insert(0);
                    }
                    c.all_members_sorted()
                };
                self.mvcc
                    .apply_meta_only(log_index, log_term, Some(&members))
                    .map_err(|e| e.to_wire_error())?;
                self.replicate_notify.notify_waiters();
                let header = self
                    .mvcc
                    .make_header(mid, log_term, self.mvcc.current_revision());
                Ok(AppliedOutcome::MemberAdd(MemberAddResponse {
                    header,
                    member,
                    members,
                }))
            }
            RaftCommand::PromoteMember { id } => {
                let members = {
                    let mut c = self.core.lock();
                    if let Some(mut m) = c.learners.remove(&id) {
                        m.is_learner = false;
                        c.voters.insert(id, m);
                    }
                    if id == self.cfg.node_id && c.role == RaftRole::Learner {
                        c.role = RaftRole::Follower;
                        c.reset_election_deadline(
                            self.cfg.election_timeout_min,
                            self.cfg.election_timeout_max,
                        );
                    }
                    c.all_members_sorted()
                };
                self.mvcc
                    .apply_meta_only(log_index, log_term, Some(&members))
                    .map_err(|e| e.to_wire_error())?;
                let header = self
                    .mvcc
                    .make_header(mid, log_term, self.mvcc.current_revision());
                Ok(AppliedOutcome::MemberPromote(MemberPromoteResponse {
                    header,
                    members,
                }))
            }
            RaftCommand::RemoveMember { id } => {
                let members = {
                    let mut c = self.core.lock();
                    c.voters.remove(&id);
                    c.learners.remove(&id);
                    c.next_index.remove(&id);
                    c.match_index.remove(&id);
                    if id == self.cfg.node_id && c.role == RaftRole::Leader {
                        c.role = RaftRole::Follower;
                        c.leader_id = None;
                    }
                    c.all_members_sorted()
                };
                self.mvcc
                    .apply_meta_only(log_index, log_term, Some(&members))
                    .map_err(|e| e.to_wire_error())?;
                let header = self
                    .mvcc
                    .make_header(mid, log_term, self.mvcc.current_revision());
                Ok(AppliedOutcome::MemberRemove(MemberRemoveResponse {
                    header,
                    members,
                }))
            }
        }
    }

    async fn run_ticker_loop(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(Duration::from_millis(20));
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let should_elect = {
                        let c = self.core.lock();
                        c.role != RaftRole::Leader
                            && c.role != RaftRole::Learner
                            && c.voters.contains_key(&self.cfg.node_id)
                            && Instant::now() >= c.election_deadline
                    };
                    if should_elect {
                        let node_c = Arc::clone(&self);
                        let mut subs = self.subtasks.lock();
                        while subs.try_join_next().is_some() {}
                        if !*self.shutdown_tx.borrow() {
                            subs.spawn(async move {
                                node_c.run_election().await;
                            });
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn run_election(self: &Arc<Self>) {
        let Ok(_guard) = self.election_lock.try_lock() else {
            return;
        };

        // Phase 1: PreVote (does NOT increment `current_term` on disk!).
        let (pre_term, peers, quorum) = {
            let mut c = self.core.lock();
            if c.role == RaftRole::Leader
                || c.role == RaftRole::Learner
                || !c.voters.contains_key(&self.cfg.node_id)
                || Instant::now() < c.election_deadline
            {
                return;
            }
            c.role = RaftRole::PreCandidate;
            c.reset_election_deadline(self.cfg.election_timeout_min, self.cfg.election_timeout_max);
            let peers: Vec<(u64, Vec<String>)> = c
                .voters
                .iter()
                .filter(|(id, _)| **id != self.cfg.node_id)
                .map(|(id, m)| (*id, m.peer_urls.clone()))
                .collect();
            (c.current_term + 1, peers, c.quorum_size())
        };

        let (last_idx, last_term) = self.wal.last_index_and_term();
        if quorum > 1 {
            let pre_req = PeerRpcRequest::Vote(VoteReq {
                term: pre_term,
                candidate_id: self.cfg.node_id,
                last_log_index: last_idx,
                last_log_term: last_term,
                pre_vote: true,
            });
            let mut pre_votes = 1usize;
            let mut set = tokio::task::JoinSet::new();
            let vote_floor = self
                .cfg
                .election_timeout_min
                .max(Duration::from_millis(250));
            for (_pid, urls) in &peers {
                let client = Arc::clone(&self.peer_client);
                let urls_c = urls.clone();
                let req_c = pre_req.clone();
                let timeout = self.peer_rpc_timeout(urls, vote_floor);
                set.spawn(async move { client.send_rpc(&urls_c, &req_c, timeout).await });
            }
            while let Some(res) = set.join_next().await {
                if let Ok(Ok(PeerRpcResponse::Vote(vr))) = res {
                    if vr.term > pre_term.saturating_sub(1) && !vr.vote_granted {
                        self.step_down_if_higher_term(vr.term);
                    }
                    if vr.vote_granted {
                        pre_votes += 1;
                        if pre_votes >= quorum {
                            break;
                        }
                    }
                }
            }
            if pre_votes < quorum {
                let mut c = self.core.lock();
                if c.role == RaftRole::PreCandidate {
                    c.role = RaftRole::Follower;
                }
                return;
            }
        }

        // Phase 2: Real Vote (increments `current_term` and persists `WalHardState`).
        let (real_term, commit_idx) = {
            let mut c = self.core.lock();
            if c.role != RaftRole::PreCandidate && c.role != RaftRole::Follower {
                return;
            }
            if c.current_term >= pre_term {
                return;
            }
            c.current_term = pre_term;
            self.term_atomic.store(pre_term, Ordering::Release);
            c.voted_for = Some(self.cfg.node_id);
            c.role = RaftRole::Candidate;
            c.leader_id = None;
            c.reset_election_deadline(self.cfg.election_timeout_min, self.cfg.election_timeout_max);
            (c.current_term, c.commit_index)
        };

        let _ = self.wal.append_and_sync(
            &[],
            Some(WalHardState {
                term: real_term,
                voted_for: Some(self.cfg.node_id),
                commit_index: commit_idx,
            }),
        );

        let mut votes = 1usize;
        if votes < quorum {
            let (cur_last_idx, cur_last_term) = self.wal.last_index_and_term();
            let vote_req = PeerRpcRequest::Vote(VoteReq {
                term: real_term,
                candidate_id: self.cfg.node_id,
                last_log_index: cur_last_idx,
                last_log_term: cur_last_term,
                pre_vote: false,
            });
            let mut set = tokio::task::JoinSet::new();
            let vote_floor = self
                .cfg
                .election_timeout_min
                .max(Duration::from_millis(250));
            for (_pid, urls) in peers {
                let client = Arc::clone(&self.peer_client);
                let req_c = vote_req.clone();
                let timeout = self.peer_rpc_timeout(&urls, vote_floor);
                set.spawn(async move { client.send_rpc(&urls, &req_c, timeout).await });
            }
            while let Some(res) = set.join_next().await {
                if let Ok(Ok(PeerRpcResponse::Vote(vr))) = res {
                    if vr.term > real_term {
                        self.step_down_if_higher_term(vr.term);
                        return;
                    }
                    if vr.vote_granted && vr.term == real_term {
                        votes += 1;
                        if votes >= quorum {
                            break;
                        }
                    }
                }
            }
        }

        if votes >= quorum {
            self.become_leader(real_term);
        }
    }

    fn become_leader(&self, term: u64) {
        let (last_idx, _) = self.wal.last_index_and_term();
        let noop_entry = {
            let mut c = self.core.lock();
            if c.role != RaftRole::Candidate || c.current_term != term {
                return;
            }
            c.role = RaftRole::Leader;
            c.leader_id = Some(self.cfg.node_id);
            c.leader_client_urls
                .clone_from(&self.cfg.advertise_client_urls);
            if let Some(me) = c.voters.get_mut(&self.cfg.node_id)
                && !self.cfg.advertise_client_urls.is_empty()
            {
                me.client_urls.clone_from(&self.cfg.advertise_client_urls);
            }

            c.next_index.clear();
            c.match_index.clear();
            let all_ids: Vec<u64> = c.voters.keys().chain(c.learners.keys()).copied().collect();
            for id in all_ids {
                c.next_index.insert(id, last_idx + 1);
                c.match_index.insert(id, 0);
            }

            // Grant every surviving lease a fresh full `granted_ttl` window upon Leader takeover
            // (matching upstream etcd `lessor.Promote`).
            let now = Instant::now();
            for timer in c.leases.values_mut() {
                let secs = u64::try_from(timer.granted_ttl.max(1)).unwrap_or(1);
                timer.expires_at = now + Duration::from_secs(secs);
                timer.expire_proposed = false;
            }

            let noop_idx = last_idx + 1;
            c.match_index.insert(self.cfg.node_id, noop_idx);
            if c.voters.len() == 1 && c.voters.contains_key(&self.cfg.node_id) {
                c.commit_index = noop_idx;
            }
            let payload = postcard::to_stdvec(&RaftCommand::Noop).unwrap_or_default();
            WalLogEntry {
                index: noop_idx,
                term,
                payload,
            }
        };

        let _ = self.wal.append_and_sync(&[noop_entry], None);
        self.apply_notify.notify_one();
        self.replicate_notify.notify_waiters();
    }

    async fn run_replication_loop(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let mut hb = tokio::time::interval(self.cfg.heartbeat_interval);
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = hb.tick() => {
                    if self.is_leader() {
                        self.broadcast_replication_round();
                    }
                }
                () = self.replicate_notify.notified() => {
                    if self.is_leader() {
                        self.broadcast_replication_round();
                    }
                }
            }
        }
    }

    fn broadcast_replication_round(self: &Arc<Self>) {
        let (last_wal_idx, _) = self.wal.last_index_and_term();
        let peers: Vec<(u64, Vec<String>, u64, u64, u64)> = {
            let c = self.core.lock();
            if c.role != RaftRole::Leader {
                return;
            }
            let term = c.current_term;
            let commit = c.commit_index;
            c.voters
                .values()
                .chain(c.learners.values())
                .filter(|m| m.id != self.cfg.node_id && !c.snapshot_inflight.contains(&m.id))
                .map(|m| {
                    let next_i = c.next_index.get(&m.id).copied().unwrap_or(1).max(1);
                    (m.id, m.peer_urls.clone(), next_i, term, commit)
                })
                .collect()
        };

        let mut subs = self.subtasks.lock();
        while subs.try_join_next().is_some() {}
        if *self.shutdown_tx.borrow() {
            return;
        }
        for (peer_id, peer_urls, next_idx, term, leader_commit) in peers {
            let has_backlog = last_wal_idx >= next_idx;
            let (comp_idx, _) = self.wal.compacted_floor();
            let needs_snapshot = next_idx <= comp_idx;

            if has_backlog || needs_snapshot {
                // Only one pipelined replication stream per peer at a time; heartbeats still
                // bypass it on independent QUIC bi-streams (zero HoL blocking).
                if !self.replicating_peers.lock().insert(peer_id) {
                    continue;
                }
                let node_c = Arc::clone(self);
                subs.spawn(async move {
                    node_c
                        .replicate_peer_pipelined(peer_id, peer_urls, term)
                        .await;
                    node_c.replicating_peers.lock().remove(&peer_id);
                });
            } else {
                // Lightweight empty heartbeat / commit_index advance on an independent QUIC stream.
                let node_c = Arc::clone(self);
                subs.spawn(async move {
                    node_c
                        .send_peer_heartbeat(peer_id, peer_urls, next_idx, term, leader_commit)
                        .await;
                });
            }
        }
    }

    async fn send_peer_heartbeat(
        self: &Arc<Self>,
        peer_id: u64,
        peer_urls: Vec<String>,
        next_idx: u64,
        term: u64,
        leader_commit: u64,
    ) {
        let prev_idx = next_idx.saturating_sub(1);
        let prev_term = self.wal.term_of(prev_idx).unwrap_or(0);
        let rpc = PeerRpcRequest::AppendEntries(AppendEntriesReq {
            term,
            leader_id: self.cfg.node_id,
            leader_client_urls: self.cfg.advertise_client_urls.clone(),
            prev_log_index: prev_idx,
            prev_log_term: prev_term,
            entries: Vec::new(),
            leader_commit,
        });
        let timeout = self.peer_rpc_timeout(&peer_urls, Duration::from_millis(500));
        let Ok(PeerRpcResponse::AppendEntries(resp)) =
            self.peer_client.send_rpc(&peer_urls, &rpc, timeout).await
        else {
            return;
        };
        if resp.term > term {
            self.step_down_if_higher_term(resp.term);
            return;
        }
        let need_followup = self.apply_append_entries_response(peer_id, prev_idx, term, resp);
        if need_followup {
            self.replicate_notify.notify_waiters();
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn replicate_peer_pipelined(
        self: &Arc<Self>,
        peer_id: u64,
        peer_urls: Vec<String>,
        term: u64,
    ) {
        let max_inflight = self.cfg.max_pipeline_inflight.max(1);

        loop {
            if *self.shutdown_tx.borrow() {
                return;
            }
            let (next_idx, leader_commit) = {
                let c = self.core.lock();
                if c.role != RaftRole::Leader || c.current_term != term {
                    return;
                }
                (
                    c.next_index.get(&peer_id).copied().unwrap_or(1).max(1),
                    c.commit_index,
                )
            };

            let (comp_idx, _) = self.wal.compacted_floor();
            if next_idx <= comp_idx {
                self.send_snapshot_to_peer(peer_id, &peer_urls, term).await;
                return;
            }

            let (last_wal_idx, _) = self.wal.last_index_and_term();
            if last_wal_idx < next_idx {
                return;
            }

            // Build up to `max_inflight` pipelined `AppendEntries` frames from WAL.
            let mut frames: Vec<(u64, Bytes)> = Vec::with_capacity(max_inflight);
            let mut cursor = next_idx;
            for _ in 0..max_inflight {
                if cursor > last_wal_idx {
                    break;
                }
                let prev_idx = cursor.saturating_sub(1);
                let prev_term = self.wal.term_of(prev_idx).unwrap_or(0);
                let raw_entries = self
                    .wal
                    .read_range(cursor, PIPELINE_BATCH_MAX_ENTRIES, PIPELINE_BATCH_MAX_BYTES)
                    .unwrap_or_default();
                if raw_entries.is_empty() {
                    break;
                }
                let batch_last = raw_entries.last().map_or(prev_idx, |e| e.index);
                let entries: Vec<ReplicatedEntry> = raw_entries
                    .into_iter()
                    .map(|e| ReplicatedEntry {
                        index: e.index,
                        term: e.term,
                        payload: e.payload,
                    })
                    .collect();
                let rpc = PeerRpcRequest::AppendEntries(AppendEntriesReq {
                    term,
                    leader_id: self.cfg.node_id,
                    leader_client_urls: self.cfg.advertise_client_urls.clone(),
                    prev_log_index: prev_idx,
                    prev_log_term: prev_term,
                    entries,
                    leader_commit,
                });
                let Ok(frame) = encode_fast_frame(&rpc, DEFAULT_MAX_FAST_FRAME_BYTES) else {
                    return;
                };
                frames.push((prev_idx, frame));
                cursor = batch_last + 1;
            }

            if frames.is_empty() {
                return;
            }

            let open_timeout = self.peer_rpc_timeout(&peer_urls, Duration::from_millis(500));
            let Ok((mut send, mut recv, active_url)) = self
                .peer_client
                .open_replication_stream(&peer_urls, open_timeout)
                .await
            else {
                return;
            };

            let resp_timeout = self
                .peer_rpc_timeout(&peer_urls, Duration::from_millis(750))
                .saturating_mul(u32::try_from(frames.len().min(4)).unwrap_or(1));
            let prev_indices: Vec<u64> = frames.iter().map(|(pi, _)| *pi).collect();
            let outbound: Vec<Bytes> = frames.into_iter().map(|(_, f)| f).collect();

            let write_fut = async move {
                for frame in outbound {
                    if send.write_all(&frame).await.is_err() {
                        return false;
                    }
                }
                let _ = send.finish();
                true
            };

            let read_fut = async {
                let mut decoder = FastFrameDecoder::new(DEFAULT_MAX_FAST_FRAME_BYTES);
                let mut buf = vec![0u8; 32 * 1024];
                let mut received = Vec::with_capacity(prev_indices.len());
                while received.len() < prev_indices.len() {
                    match tokio::time::timeout(resp_timeout, recv.read(&mut buf)).await {
                        Ok(Ok(Some(n))) => {
                            decoder.push_chunk(&buf[..n]);
                            while let Ok(Some(resp)) = decoder.next_frame::<PeerRpcResponse>() {
                                received.push(resp);
                                if received.len() >= prev_indices.len() {
                                    break;
                                }
                            }
                        }
                        _ => return Err(()),
                    }
                }
                Ok(received)
            };

            let (write_ok, read_res) = tokio::join!(write_fut, read_fut);
            let Ok(responses) = read_res else {
                if !write_ok {
                    self.peer_client.evict_peer(&active_url);
                }
                return;
            };

            let mut retry_needed = false;
            for (prev_idx, rpc_resp) in prev_indices.into_iter().zip(responses) {
                let PeerRpcResponse::AppendEntries(resp) = rpc_resp else {
                    return;
                };
                if resp.term > term {
                    self.step_down_if_higher_term(resp.term);
                    return;
                }
                if !resp.success {
                    let _ = self.apply_append_entries_response(peer_id, prev_idx, term, resp);
                    retry_needed = true;
                    break;
                }
                let _ = self.apply_append_entries_response(peer_id, prev_idx, term, resp);
            }

            let (new_last_wal, _) = self.wal.last_index_and_term();
            let cur_next = self
                .core
                .lock()
                .next_index
                .get(&peer_id)
                .copied()
                .unwrap_or(1);
            if !retry_needed && cur_next > new_last_wal {
                return;
            }
        }
    }

    async fn send_snapshot_to_peer(
        self: &Arc<Self>,
        peer_id: u64,
        peer_urls: &[String],
        term: u64,
    ) {
        let claimed = {
            let mut c = self.core.lock();
            if c.role != RaftRole::Leader || c.current_term != term {
                return;
            }
            c.snapshot_inflight.insert(peer_id)
        };
        if !claimed {
            return;
        }
        let snap_res = self.mvcc.export_snapshot();
        if let Ok(snap) = snap_res
            && let Ok(blob) = postcard::to_stdvec(&snap)
        {
            let res = self
                .peer_client
                .send_snapshot_paced(
                    peer_urls,
                    term,
                    self.cfg.node_id,
                    snap.last_included_index,
                    snap.last_included_term,
                    &blob,
                    self.cfg.snapshot_chunk_bytes,
                )
                .await;
            match res {
                Ok(peer_term) if peer_term > term => {
                    self.step_down_if_higher_term(peer_term);
                }
                Ok(_) => {
                    let mut c = self.core.lock();
                    if c.role == RaftRole::Leader && c.current_term == term {
                        c.match_index.insert(peer_id, snap.last_included_index);
                        c.next_index.insert(peer_id, snap.last_included_index + 1);
                    }
                }
                Err(_) => {}
            }
        }
        self.core.lock().snapshot_inflight.remove(&peer_id);
        self.advance_leader_commit_index();
    }

    fn apply_append_entries_response(
        &self,
        peer_id: u64,
        prev_idx: u64,
        term: u64,
        resp: AppendEntriesResp,
    ) -> bool {
        let (comp_idx, _) = self.wal.compacted_floor();
        let mut need_immediate_followup = false;
        {
            let mut c = self.core.lock();
            if c.role != RaftRole::Leader || c.current_term != term {
                return false;
            }
            if resp.success {
                let prev_match = c.match_index.get(&peer_id).copied().unwrap_or(0);
                if resp.match_index >= prev_match {
                    c.match_index.insert(peer_id, resp.match_index);
                    c.next_index.insert(peer_id, resp.match_index + 1);
                }
                let (last_idx, _) = self.wal.last_index_and_term();
                if resp.match_index < last_idx {
                    need_immediate_followup = true;
                }
            } else {
                let new_next = if let Some(ct) = resp.conflict_term {
                    let mut scan = prev_idx;
                    let mut found = None;
                    while scan > comp_idx {
                        if self.wal.term_of(scan) == Some(ct) {
                            found = Some(scan + 1);
                            break;
                        }
                        scan -= 1;
                    }
                    found.unwrap_or_else(|| resp.conflict_index.max(1))
                } else {
                    resp.conflict_index.max(1)
                };
                c.next_index.insert(peer_id, new_next);
                need_immediate_followup = true;
            }
        }

        self.advance_leader_commit_index();
        need_immediate_followup
    }

    fn advance_leader_commit_index(&self) {
        let hs_to_persist = {
            let mut c = self.core.lock();
            if c.role != RaftRole::Leader {
                return;
            }
            let term = c.current_term;
            let mut voter_matches: Vec<u64> = c
                .voters
                .keys()
                .map(|id| {
                    if *id == self.cfg.node_id {
                        self.wal.last_index_and_term().0
                    } else {
                        c.match_index.get(id).copied().unwrap_or(0)
                    }
                })
                .collect();
            if voter_matches.is_empty() {
                return;
            }
            voter_matches.sort_unstable_by(|a, b| b.cmp(a));
            let quorum_idx = c.quorum_size().saturating_sub(1);
            let candidate_commit = voter_matches[quorum_idx];

            if candidate_commit > c.commit_index && self.wal.term_of(candidate_commit) == Some(term)
            {
                c.commit_index = candidate_commit;
                Some(WalHardState {
                    term,
                    voted_for: c.voted_for,
                    commit_index: candidate_commit,
                })
            } else {
                None
            }
        };

        if let Some(hs) = hs_to_persist {
            let _ = self.wal.append_and_sync(&[], Some(hs));
            self.apply_notify.notify_one();
            // Trigger immediate commit-index propagation to followers!
            self.replicate_notify.notify_waiters();
        }
    }

    async fn run_lease_and_compaction_loop(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval(Duration::from_millis(80));
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => {
                    // 1. Leader-ONLY deterministic lease expiration proposals.
                    let expired_ids: Vec<i64> = {
                        let mut c = self.core.lock();
                        if c.role == RaftRole::Leader {
                            let now = Instant::now();
                            let mut ids = Vec::new();
                            for (lid, entry) in &mut c.leases {
                                if !entry.expire_proposed && now >= entry.expires_at {
                                    entry.expire_proposed = true;
                                    ids.push(*lid);
                                }
                            }
                            ids
                        } else {
                            Vec::new()
                        }
                    };

                    for lid in expired_ids {
                        let node_c = Arc::clone(&self);
                        let mut subs = self.subtasks.lock();
                        while subs.try_join_next().is_some() {}
                        if !*self.shutdown_tx.borrow() {
                            subs.spawn(async move {
                                if node_c.propose_command(RaftCommand::ExpireLease { id: lid }).await.is_err()
                                    && let Some(entry) = node_c.core.lock().leases.get_mut(&lid)
                                {
                                    entry.expire_proposed = false;
                                }
                            });
                        }
                    }

                    // 2. `BudgetPacer`-paced background MVCC physical compaction (paused when `is_dec()`).
                    if let Some(pace_delay) = self.congestion.compaction_step_delay(16 * 1024)
                        && let Ok(pruned) = self.mvcc.compact_step(64)
                        && pruned > 0
                        && pace_delay > Duration::ZERO
                    {
                        tokio::time::sleep(pace_delay.min(Duration::from_millis(20))).await;
                    }
                }
            }
        }
    }
}
