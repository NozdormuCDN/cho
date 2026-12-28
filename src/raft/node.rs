//! Pure-Rust Raft consensus coordinator (`RaftNode`) supporting 1-node instant-quorum and
//! 3/5-node HA (`Follower`, `PreCandidate` with `PreVote`, `Candidate`, `Leader`, `Learner`
//! catch-up + `MemberPromote`), linearizable `ReadIndex`, deterministic Leader-proposed
//! `ExpireLease`, and `BudgetPacer`-paced background compaction.

mod lease;
#[cfg(test)]
mod lease_tests;
mod peer;
mod persistence;
#[cfg(test)]
mod persistence_tests;
mod proposal;
#[cfg(test)]
mod proposal_tests;
mod replication;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::{Notify, oneshot, watch};
use windlord::quinn::ProbTelemetryCollector;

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
    grant_index: u64,
    closing: bool,
}

#[derive(Debug)]
struct RaftCore {
    failure: Option<String>,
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

    fn same_voters(&self, local: u64, peers: &[(u64, Vec<String>)]) -> bool {
        self.voters.contains_key(&local)
            && self.voters.len() == peers.len() + 1
            && peers.iter().all(|(id, urls)| {
                self.voters
                    .get(id)
                    .is_some_and(|peer| peer.peer_urls == *urls)
            })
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
    term: u64,
    payload: Vec<u8>,
    tx: oneshot::Sender<Result<AppliedOutcome, ChoWireError>>,
}

#[derive(Default)]
struct ProposalQueue {
    items: Vec<QueuedProposal>,
    bytes: usize,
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
    apply_gate: Mutex<()>,
    write_order: Mutex<()>,
    proposal_queue: Mutex<ProposalQueue>,
    proposal_notify: Notify,
    proposal_flush_lock: tokio::sync::Mutex<()>,
    replicating_peers: Mutex<HashSet<u64>>,
    contact_probes: Mutex<HashSet<u64>>,
    election_lock: tokio::sync::Mutex<()>,
    read_seq: AtomicU64,
    term_atomic: AtomicU64,
    replicate_notify: Notify,
    apply_notify: Notify,
    applied_tx: watch::Sender<u64>,
    applied_rx: watch::Receiver<u64>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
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
    /// Starts a [`RaftNode`], replaying committed [`RegionWal`] entries into [`RedbMvccEngine`],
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

        let mut hard_state = wal.hard_state();
        let (persisted_applied, applied_term) = mvcc.applied_position();
        if applied_term > hard_state.term
            || wal
                .term_of(persisted_applied)
                .is_some_and(|term| term != applied_term)
        {
            return Err(
                StorageError::Integrity("inconsistent Raft and MVCC terms".to_owned()).into(),
            );
        }
        if persisted_applied > 0
            && (wal.term_of(persisted_applied).is_none() || wal.term_of(1).is_none())
        {
            wal.set_compacted_floor(persisted_applied, applied_term);
        }
        if persisted_applied > hard_state.commit_index {
            hard_state.commit_index = persisted_applied;
            wal.append_and_sync(&[], Some(hard_state))?;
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
            failure: None,
            role: initial_role,
            current_term: hard_state.term,
            voted_for: hard_state.voted_for,
            leader_id: None,
            leader_client_urls: Vec::new(),
            commit_index: hard_state.commit_index,
            applied_index: persisted_applied,
            voters,
            learners,
            next_index: HashMap::new(),
            match_index: HashMap::new(),
            incoming_snapshot: None,
            last_leader_contact: None,
            election_deadline: Instant::now() + cfg.election_timeout_min,
            waiters: BTreeMap::new(),
            leases: HashMap::new(),
            next_lease_seq: (cfg.node_id << 40) | 1,
            rng_state: rng_seed.max(1),
        };
        core.reset_election_deadline(cfg.election_timeout_min, cfg.election_timeout_max);

        core.restore_leases(mvcc.list_leases()?, persisted_applied);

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
            apply_gate: Mutex::new(()),
            write_order: Mutex::new(()),
            proposal_queue: Mutex::default(),
            proposal_notify: Notify::new(),
            proposal_flush_lock: tokio::sync::Mutex::new(()),
            replicating_peers: Mutex::new(HashSet::new()),
            contact_probes: Mutex::default(),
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

        let proposer = tokio::spawn(Arc::clone(&node).run_proposal_loop(shutdown_rx.clone()));
        let applier_task = tokio::spawn(Arc::clone(&node).run_applier_loop(shutdown_rx.clone()));
        let ticker_task = tokio::spawn(Arc::clone(&node).run_ticker_loop(shutdown_rx.clone()));
        let repl_task = tokio::spawn(Arc::clone(&node).run_replication_loop(shutdown_rx.clone()));
        let maint_task = tokio::spawn(Arc::clone(&node).run_lease_and_compaction_loop(shutdown_rx));

        *node.bg_tasks.lock() = vec![
            peer_srv_task,
            proposer,
            applier_task,
            ticker_task,
            repl_task,
            maint_task,
        ];

        Ok(node)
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

    /// Gracefully stops background Raft loops and flushes WAL + `redb` durable state.
    ///
    /// # Errors
    ///
    /// Returns [`RaftError`] if final storage flush fails.
    pub async fn shutdown(&self) -> Result<(), RaftError> {
        self.request_stop();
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
        let state = {
            let core = self.core.lock();
            if let Some(error) = &core.failure {
                return Err(StorageError::Integrity(error.clone()).into());
            }
            core.hard_state()
        };
        self.wal.flush_and_sync()?;
        if self.wal.hard_state() != state {
            return Err(StorageError::Integrity("inconsistent Raft hard state".to_owned()).into());
        }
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

    async fn admit_write(&self) -> Result<crate::storage::WriteAdmissionPermit, ChoWireError> {
        tokio::time::timeout(
            self.commit_timeout(),
            self.congestion.acquire_write_permit(),
        )
        .await
        .map_err(|_| ChoWireError::Unavailable("write admission timeout".to_owned()))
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
        let mut core = self.writer();
        let id = self.cfg.node_id;
        if core.voters.len() != 1 || !core.voters.contains_key(&id) || !core.learners.is_empty() {
            return Ok(());
        }
        let mut next = core.hard_state();
        if self.wal.last_index_and_term().0 > next.commit_index {
            self.wal.truncate_from(next.commit_index + 1)?;
        }
        if next.term == 0 || next.voted_for.is_some_and(|vote| vote != id) {
            next.term += 1;
        }
        next.voted_for = Some(id);
        if !self.persist(&mut core, &[], next) {
            return Err(StorageError::Integrity(
                "cannot persist single-voter leadership".to_owned(),
            )
            .into());
        }
        core.role = RaftRole::Leader;
        core.leader_id = Some(id);
        core.leader_client_urls
            .clone_from(&self.cfg.advertise_client_urls);
        core.match_index.insert(id, next.commit_index);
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
        self.ensure_running()?;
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
        Self::not_leader_error_locked(&self.core.lock())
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
        self.ensure_running()?;
        req.validate().map_err(|err| err.to_wire_error())?;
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
        self.ensure_running()?;
        let (term, read_idx) = {
            let c = self.core.lock();
            if c.role != RaftRole::Leader {
                return Err(Self::not_leader_error_locked(&c));
            }
            (c.current_term, c.commit_index)
        };
        if read_idx == 0 || self.wal.term_of(read_idx) != Some(term) {
            self.propose_command(RaftCommand::Noop).await?;
        }
        let (confirmed_idx, peers, quorum) = {
            let c = self.core.lock();
            if c.role != RaftRole::Leader
                || c.current_term != term
                || !c.voters.contains_key(&self.cfg.node_id)
            {
                return Err(Self::not_leader_error_locked(&c));
            }
            if c.quorum_size() == 1 {
                return Ok(c.commit_index);
            }
            let peers: Vec<_> = c
                .voters
                .iter()
                .filter(|(id, _)| **id != self.cfg.node_id)
                .map(|(id, m)| (*id, m.peer_urls.clone()))
                .collect();
            (c.commit_index, peers, c.quorum_size())
        };
        let seq = self.read_seq.fetch_add(1, Ordering::Relaxed);
        let ping = PeerRpcRequest::ReadQuorumPing {
            term,
            leader_id: self.cfg.node_id,
            read_seq: seq,
            commit_index: confirmed_idx,
        };

        let mut tasks = tokio::task::JoinSet::new();
        for (pid, urls) in &peers {
            let pid = *pid;
            let urls = urls.clone();
            let client = Arc::clone(&self.peer_client);
            let req_c = ping.clone();
            let timeout = self.peer_rpc_timeout(&urls, Duration::from_millis(500));
            tasks.spawn(async move { (pid, client.send_rpc(&urls, &req_c, timeout).await) });
        }

        let mut acks = 1usize; // self vote
        while let Some(joined) = tasks.join_next().await {
            if let Ok((
                pid,
                Ok(PeerRpcResponse::ReadQuorumAck {
                    term: peer_term,
                    read_seq: ack_seq,
                    ok,
                    from_id,
                }),
            )) = joined
            {
                if peer_term > term {
                    self.step_down_if_higher_term(peer_term);
                    return Err(self.not_leader_error());
                }
                if ok && ack_seq == seq && peer_term == term && pid == from_id {
                    acks += 1;
                    if acks >= quorum {
                        let c = self.core.lock();
                        if c.role != RaftRole::Leader
                            || c.current_term != term
                            || !c.same_voters(self.cfg.node_id, &peers)
                        {
                            return Err(ChoWireError::Unavailable(
                                "leadership changed during quorum confirmation".to_owned(),
                            ));
                        }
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
        tokio::select! {
            () = self.stopping() => self.ensure_running(),
            waited = tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|&idx| idx >= target_index)) => {
                waited.map_err(|_| ChoWireError::Unavailable("timeout waiting for state machine apply".to_owned()))?
                    .map(|_| ())
                    .map_err(|_| ChoWireError::Unavailable("node shutting down".to_owned()))
            }
        }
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

    async fn run_applier_loop(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        loop {
            let notified = self.apply_notify.notified();
            if let Err(error) = self.apply_committed_entries_once() {
                self.halt(&mut self.core.lock(), error);
                return;
            }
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
        let _apply = self.apply_gate.lock();
        loop {
            let (next_idx, commit_idx) = {
                let c = self.core.lock();
                if let Some(error) = &c.failure {
                    return Err(StorageError::Integrity(error.clone()).into());
                }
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
                if purge_to > comp_floor {
                    self.mvcc.flush_durable()?;
                    self.wal.purge_segments_up_to(purge_to)?;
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
                    .replay_txn(log_index, log_term, mid, &req)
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
                self.core.lock().register_lease(id, ttl, log_index);
                Ok(AppliedOutcome::LeaseGrant(resp))
            }
            RaftCommand::LeaseRevoke { id } | RaftCommand::ExpireLease { id } => {
                let expired = matches!(cmd, RaftCommand::ExpireLease { .. });
                let (resp, batch) = self
                    .mvcc
                    .apply_lease_revoke(log_index, log_term, mid, id, expired)
                    .map_err(|e| e.to_wire_error())?;
                self.core.lock().leases.remove(&id);
                if let Some(events) = batch {
                    self.watch_hub.publish(events);
                }
                Ok(AppliedOutcome::LeaseRevoke(resp))
            }
            RaftCommand::AddMember(member) => {
                let members = {
                    let mut c = self.writer();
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
                    let mut c = self.writer();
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
                    let mut c = self.writer();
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
                        let mut c = self.core.lock();
                        c.waiters.retain(|_, tx| !tx.is_closed());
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
            let mut c = self.writer();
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
                let mut c = self.writer();
                if c.role == RaftRole::PreCandidate {
                    c.role = RaftRole::Follower;
                }
                return;
            }
        }

        // Phase 2: Real Vote (increments `current_term` and persists `WalHardState`).
        let real_term = pre_term;
        {
            let mut c = self.writer();
            if c.role != RaftRole::PreCandidate
                || c.current_term >= pre_term
                || !c.same_voters(self.cfg.node_id, &peers)
            {
                return;
            }
            let next = WalHardState {
                term: real_term,
                voted_for: Some(self.cfg.node_id),
                commit_index: c.commit_index,
            };
            if !self.persist(&mut c, &[], next) {
                return;
            }
            c.role = RaftRole::Candidate;
            c.reset_election_deadline(self.cfg.election_timeout_min, self.cfg.election_timeout_max);
        }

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
            for (_pid, urls) in &peers {
                let urls = urls.clone();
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
            self.become_leader(real_term, &peers);
        }
    }

    fn become_leader(&self, term: u64, peers: &[(u64, Vec<String>)]) {
        let mut c = self.writer();
        if c.role != RaftRole::Candidate
            || c.current_term != term
            || !c.same_voters(self.cfg.node_id, peers)
        {
            return;
        }
        let (last_idx, _) = self.wal.last_index_and_term();
        let noop_idx = last_idx + 1;
        let payload = match postcard::to_stdvec(&RaftCommand::Noop) {
            Ok(encoded) => encoded,
            Err(error) => {
                self.halt(&mut c, error);
                return;
            }
        };
        let entry = WalLogEntry {
            index: noop_idx,
            term,
            payload,
        };
        let mut next = c.hard_state();
        if c.quorum_size() == 1 {
            next.commit_index = noop_idx;
        }
        if !self.persist(&mut c, &[entry], next) {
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
            timer.closing = false;
        }

        c.match_index.insert(self.cfg.node_id, noop_idx);
        self.replicate_notify.notify_one();
    }
}
