//! Core Raft consensus types, log commands, peer `:2380` RPC envelopes, and configuration.

use std::time::Duration;

use crate::proto::{
    ChoWireError, ClusterMember, CompactRequest, CompactResponse, DeleteRangeRequest,
    DeleteRangeResponse, LeaseGrantResponse, LeaseRevokeResponse, PutRequest, PutResponse,
    TxnRequest, TxnResponse,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Operational role of a `cho` Raft node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RaftRole {
    /// Passive voting replica following an active Leader.
    Follower,
    /// Active election candidate soliciting votes in `current_term`.
    Candidate,
    /// Elected cluster Leader coordinating writes, `ReadIndex`, and `ExpireLease`.
    Leader,
    /// Non-voting replica catching up logs / snapshots prior to `MemberPromote`.
    Learner,
}

/// Replicated state-machine command stored inside a [`crate::storage::WalLogEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RaftCommand {
    /// Term barrier appended upon Leader election (does **not** increment MVCC `current_revision`).
    Noop,
    /// MVCC `Put` write.
    Put(PutRequest),
    /// MVCC `DeleteRange` write.
    DeleteRange(DeleteRangeRequest),
    /// Atomic compare-and-swap `Txn`.
    Txn(TxnRequest),
    /// Historical MVCC `Compact`.
    Compact(CompactRequest),
    /// Deterministic lease creation (`current_revision` unchanged).
    LeaseGrant {
        /// Assigned positive lease ID.
        id: i64,
        /// Granted TTL in seconds.
        ttl: i64,
    },
    /// Client-requested immediate lease revocation.
    LeaseRevoke {
        /// Lease ID to revoke.
        id: i64,
    },
    /// Leader-driven deterministic lease TTL expiration (`RaftCommand::ExpireLease`).
    ExpireLease {
        /// Expired lease ID.
        id: i64,
        #[doc = "Position of the grant selected by the leader."]
        grant_index: u64,
    },
}

impl std::fmt::Display for RaftCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", std::mem::discriminant(self))
    }
}

/// Result produced when a committed [`RaftCommand`] finishes applying on the Leader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppliedOutcome {
    /// `Noop` barrier committed.
    Noop,
    /// `Put` result.
    Put(PutResponse),
    /// `DeleteRange` result.
    DeleteRange(DeleteRangeResponse),
    /// `Txn` result.
    Txn(TxnResponse),
    /// `Compact` result.
    Compact(CompactResponse),
    /// `LeaseGrant` result.
    LeaseGrant(LeaseGrantResponse),
    /// `LeaseRevoke` / `ExpireLease` result.
    LeaseRevoke(LeaseRevokeResponse),
}

/// PEM-encoded mTLS certificate authority, leaf certificate, and zeroized private key.
#[derive(Clone)]
pub struct RaftTlsMaterial {
    /// Cluster CA certificate PEM bytes.
    pub ca_pem: Vec<u8>,
    /// Node/peer certificate PEM bytes.
    pub cert_pem: Vec<u8>,
    /// Node/peer private key PEM bytes (zeroized on drop).
    pub key_pem: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for RaftTlsMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftTlsMaterial")
            .field("ca_pem_len", &self.ca_pem.len())
            .field("cert_pem_len", &self.cert_pem.len())
            .finish_non_exhaustive()
    }
}

/// Runtime parameters for [`crate::raft::node::RaftNode`].
#[derive(Debug, Clone)]
pub struct RaftConfig {
    /// Unique positive Raft member ID of this node.
    pub node_id: u64,
    /// Human-readable member name.
    pub node_name: String,
    /// Deterministic cluster ID.
    pub cluster_id: u64,
    /// Advertised `:2380` peer mTLS URLs for this node.
    pub advertise_peer_urls: Vec<String>,
    /// Advertised `:2379` client mTLS URLs for this node.
    pub advertise_client_urls: Vec<String>,
    /// Initial static cluster member roster (empty bootstraps a 1-node cluster unless `join_as_learner`).
    pub initial_members: Vec<ClusterMember>,
    /// Start uninitialized as a passive Learner awaiting replication from an existing Leader's `MemberAdd`.
    pub join_as_learner: bool,
    /// Minimum randomized election timeout.
    pub election_timeout_min: Duration,
    /// Maximum randomized election timeout.
    pub election_timeout_max: Duration,
    /// Leader heartbeat interval.
    pub heartbeat_interval: Duration,
    /// Applied log entries threshold before compacting old WAL segments via snapshot floor.
    pub snapshot_threshold_entries: u64,
    /// Maximum byte size of each `InstallSnapshotChunk` frame.
    pub snapshot_chunk_bytes: usize,
    /// In-memory `WatchHub` broadcast ring capacity before falling back to `REV_INDEX` disk catch-up.
    pub watch_broadcast_capacity: usize,
    /// Attempt `socket2::SockRef::set_tcp_congestion(b"sscp_prob")` on legacy TCP sockets
    /// (`:2380` peer transport now uses userspace `windlord::quinn` `SSCP-PROB` over QUIC).
    pub enable_sscp_prob_tcp_cc: bool,
    /// Maximum number of `AppendEntries` batches concurrently pipelined per peer QUIC stream.
    pub max_pipeline_inflight: usize,
    /// High-BDP QUIC maximum congestion / flow-control window in bytes (`32 MiB` default).
    pub peer_max_window_bytes: u64,
}

impl Default for RaftConfig {
    fn default() -> Self {
        Self {
            node_id: 1,
            node_name: "cho-1".to_owned(),
            cluster_id: 0xC400_0000_0000_0001,
            advertise_peer_urls: vec!["quic://127.0.0.1:2380".to_owned()],
            advertise_client_urls: vec!["https://127.0.0.1:2379".to_owned()],
            initial_members: Vec::new(),
            join_as_learner: false,
            election_timeout_min: Duration::from_millis(250),
            election_timeout_max: Duration::from_millis(450),
            heartbeat_interval: Duration::from_millis(60),
            snapshot_threshold_entries: 4_096,
            snapshot_chunk_bytes: 64 * 1024,
            watch_broadcast_capacity: 1_024,
            enable_sscp_prob_tcp_cc: true,
            max_pipeline_inflight: 16,
            peer_max_window_bytes: windlord::quinn::DEFAULT_H3_MAX_WINDOW_BYTES,
        }
    }
}

impl RaftConfig {
    /// Tunes Raft election/heartbeat timers and QUIC `SSCP-PROB` pipelining defaults for
    /// cross-continent WAN deployments (e.g. `100–250 ms` RTT with packet loss).
    #[must_use]
    pub fn with_wan_profile(mut self) -> Self {
        self.heartbeat_interval = Duration::from_millis(150);
        self.election_timeout_min = Duration::from_millis(1_200);
        self.election_timeout_max = Duration::from_millis(2_200);
        self.max_pipeline_inflight = 16;
        self.peer_max_window_bytes = windlord::quinn::DEFAULT_H3_MAX_WINDOW_BYTES;
        self
    }
}

/// Errors returned by `cho-raft`.
#[derive(Debug, thiserror::Error)]
pub enum RaftError {
    /// Wire-level semantic error (`NotLeader`, `Compacted`, `LeaseNotFound`, etc.).
    #[error("{0}")]
    Wire(#[from] ChoWireError),
    /// Underlying storage error.
    #[error("storage error: {0}")]
    Storage(#[from] crate::storage::StorageError),
    /// TLS configuration or certificate error.
    #[error("TLS configuration error: {0}")]
    Tls(String),
    /// Network or HTTP/2 peer transport error.
    #[error("peer transport error: {0}")]
    Transport(String),
    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl RaftError {
    /// Maps a [`RaftError`] into a canonical [`ChoWireError`].
    #[must_use]
    pub fn to_wire_error(&self) -> ChoWireError {
        match self {
            Self::Wire(w) => w.clone(),
            Self::Storage(s) => s.to_wire_error(),
            Self::Tls(t) => ChoWireError::Internal(format!("TLS: {t}")),
            Self::Transport(t) => ChoWireError::Unavailable(format!("transport: {t}")),
            Self::Io(e) => ChoWireError::Internal(format!("I/O: {e}")),
        }
    }
}
