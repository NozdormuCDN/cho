//! Canonical MVCC, Watch, Lease, Cluster, Maintenance, and fast-path RPC types for `cho`.

use serde::{Deserialize, Serialize};

/// Error returned across wire codecs and fast-path RPC envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum ChoWireError {
    /// Requested MVCC revision has already been compacted (`etcdserver: mvcc: required revision has been compacted`).
    #[error(
        "etcdserver: mvcc: required revision has been compacted (compact_revision={compact_revision})"
    )]
    Compacted {
        /// Current compacted revision floor.
        compact_revision: u64,
    },
    /// Requested MVCC revision is in the future (`etcdserver: mvcc: required revision is a future revision`).
    #[error(
        "etcdserver: mvcc: required revision {requested} is a future revision (current={current})"
    )]
    FutureRevision {
        /// Requested revision.
        requested: u64,
        /// Current head revision.
        current: u64,
    },
    /// Target node is not the active Raft Leader.
    #[error("raft: not leader (leader_id={leader_id:?})")]
    NotLeader {
        /// Known Raft leader member ID, if elected.
        leader_id: Option<u64>,
        /// Client mTLS URLs advertised by the known leader.
        leader_client_urls: Vec<String>,
    },
    /// Requested lease ID does not exist or has already expired.
    #[error("etcdserver: requested lease not found (id={lease_id})")]
    LeaseNotFound {
        /// Missing lease ID.
        lease_id: i64,
    },
    /// Requested explicit lease ID already exists.
    #[error("etcdserver: lease already exists (id={lease_id})")]
    LeaseAlreadyExists {
        /// Existing lease ID.
        lease_id: i64,
    },
    /// Requested cluster member ID was not found.
    #[error("etcdserver: member not found (id={member_id})")]
    MemberNotFound {
        /// Missing member ID.
        member_id: u64,
    },
    /// Learner cannot be promoted yet because its replicated log has not caught up to the Leader.
    #[error(
        "etcdserver: can only promote a learner member which is in sync with leader (id={member_id}, match={match_index}, leader={leader_last_index})"
    )]
    LearnerNotCaughtUp {
        /// Learner member ID.
        member_id: u64,
        /// Learner's current replicated match index.
        match_index: u64,
        /// Leader's current last log index.
        leader_last_index: u64,
    },
    /// Invalid request parameter.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// Cluster temporarily unavailable (e.g., election in progress or backpressure timeout).
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// Internal storage or consensus error.
    #[error("internal error: {0}")]
    Internal(String),
}

/// Standard `etcd v3` `ResponseHeader` returned in every RPC response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseHeader {
    /// Deterministic cluster identifier.
    pub cluster_id: u64,
    /// Responder member identifier.
    pub member_id: u64,
    /// Current MVCC key-value store revision at the time the operation executed.
    pub revision: u64,
    /// Current Raft term of the responder.
    pub raft_term: u64,
}

/// Canonical `mvccpb.KeyValue` record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyValue {
    /// Raw key bytes.
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    /// Revision at which this key was most recently created.
    pub create_revision: u64,
    /// Revision at which this key was most recently modified.
    pub mod_revision: u64,
    /// Modification count of this key since its most recent creation (`1`-indexed).
    pub version: u64,
    /// Raw value bytes.
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
    /// Attached lease ID (`0` when no lease is attached).
    pub lease: i64,
}

/// Computes the `etcd v3` prefix `range_end` for `prefix` (incrementing the rightmost non-`0xFF`
/// byte and truncating trailing `0xFF` bytes, or returning `vec![0]` if all bytes are `0xFF` or
/// `prefix` is empty).
#[must_use]
pub fn prefix_range_end(prefix: &[u8]) -> Vec<u8> {
    for i in (0..prefix.len()).rev() {
        if prefix[i] < 0xFF {
            let mut end = prefix[..=i].to_vec();
            end[i] += 1;
            return end;
        }
    }
    vec![0]
}

/// Evaluates whether `key` falls within `etcd v3` `[start, range_end)` bounds:
/// - `range_end.is_empty()` -> exact single-key match (`key == start`)
/// - `range_end == [0]` -> unbounded lower-bounded scan (`key >= start`)
/// - otherwise -> half-open lexicographical interval (`key >= start && key < range_end`)
#[must_use]
pub fn key_in_range(key: &[u8], start: &[u8], range_end: &[u8]) -> bool {
    if range_end.is_empty() {
        key == start
    } else if range_end == [0] {
        key >= start
    } else {
        key >= start && key < range_end
    }
}

/// `etcdserverpb.RangeRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RangeRequest {
    /// Start key (or exact key when `range_end` is empty).
    pub key: Vec<u8>,
    /// Exclusive upper bound (`[]` = exact key, `[0]` = `>= key`, else `[key, range_end)`).
    pub range_end: Vec<u8>,
    /// Maximum number of keys to return (`0` = unlimited).
    pub limit: u64,
    /// Point-in-time MVCC snapshot revision (`0` = latest revision).
    pub revision: u64,
    /// If `true`, serves local state immediately without Raft `ReadIndex` quorum confirmation.
    pub serializable: bool,
    /// If `true`, omits value bytes from returned [`KeyValue`] items.
    pub keys_only: bool,
    /// If `true`, returns only the matching key `count` without populating `kvs`.
    pub count_only: bool,
    #[doc = "Ordering and revision filters for the visible key set."]
    pub options: RangeOptions,
}

#[doc = "Range ordering, matching the etcd v3 `SortOrder` values."]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SortOrder {
    #[doc = "Use the default order for this target."]
    #[default]
    None,
    #[doc = "Ascending order."]
    Ascend,
    #[doc = "Descending order."]
    Descend,
}

#[doc = "Visible record attribute used for ordering."]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SortTarget {
    #[doc = "Binary key."]
    #[default]
    Key,
    #[doc = "Key version."]
    Version,
    #[doc = "Creation revision."]
    Create,
    #[doc = "Last modification revision."]
    Mod,
    #[doc = "Plaintext value."]
    Value,
}

#[doc = "Range selection, with zero denoting an unbounded revision."]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RangeOptions {
    #[doc = "Sort direction."]
    pub order: SortOrder,
    #[doc = "Sort attribute."]
    pub target: SortTarget,
    #[doc = "Inclusive modification revision lower bound."]
    pub min_mod_revision: i64,
    #[doc = "Inclusive modification revision upper bound."]
    pub max_mod_revision: i64,
    #[doc = "Inclusive creation revision lower bound."]
    pub min_create_revision: i64,
    #[doc = "Inclusive creation revision upper bound."]
    pub max_create_revision: i64,
}

impl RangeRequest {
    /// Creates a linearizable point-get request for `key` at the latest revision.
    #[must_use]
    pub fn point(key: impl Into<Vec<u8>>) -> Self {
        Self {
            key: key.into(),
            ..Self::default()
        }
    }

    /// Creates a linearizable prefix-list request for all keys starting with `prefix`.
    #[must_use]
    pub fn prefix(prefix: impl Into<Vec<u8>>) -> Self {
        let key = prefix.into();
        let range_end = prefix_range_end(&key);
        Self {
            key,
            range_end,
            ..Self::default()
        }
    }
}

/// `etcdserverpb.RangeResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RangeResponse {
    /// Response header.
    pub header: ResponseHeader,
    /// Matched key-value pairs in ascending key order.
    pub kvs: Vec<KeyValue>,
    /// `true` if `limit > 0` truncated additional matching keys.
    pub more: bool,
    /// Total count of keys matching the range at the target revision.
    pub count: u64,
}

/// `etcdserverpb.PutRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutRequest {
    /// Key bytes to write.
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    /// Value bytes to write.
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
    /// Optional lease ID to attach (`0` = none).
    pub lease: i64,
    /// If `true`, returns the overwritten [`KeyValue`] in [`PutResponse::prev_kv`].
    pub prev_kv: bool,
    /// If `true`, preserves the existing key's value bytes (updating only lease/revision).
    pub ignore_value: bool,
    /// If `true`, preserves the existing key's attached lease ID.
    pub ignore_lease: bool,
}

impl PutRequest {
    /// Creates a basic `PutRequest` writing `(key, value)` with no lease.
    #[must_use]
    pub fn new(key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            ..Self::default()
        }
    }
}

/// `etcdserverpb.PutResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutResponse {
    /// Response header with the newly assigned `revision`.
    pub header: ResponseHeader,
    /// Previous key-value record if `prev_kv` was requested and the key existed.
    pub prev_kv: Option<KeyValue>,
}

/// `etcdserverpb.DeleteRangeRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRangeRequest {
    /// Start key (or exact key when `range_end` is empty).
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    /// Exclusive upper bound (`[]` = exact key, `[0]` = `>= key`, else `[key, range_end)`).
    #[serde(with = "serde_bytes")]
    pub range_end: Vec<u8>,
    /// If `true`, returns all deleted [`KeyValue`] records in [`DeleteRangeResponse::prev_kvs`].
    pub prev_kv: bool,
}

impl DeleteRangeRequest {
    /// Creates a single-key `DeleteRangeRequest`.
    #[must_use]
    pub fn point(key: impl Into<Vec<u8>>) -> Self {
        Self {
            key: key.into(),
            ..Self::default()
        }
    }

    /// Creates a prefix `DeleteRangeRequest`.
    #[must_use]
    pub fn prefix(prefix: impl Into<Vec<u8>>) -> Self {
        let key = prefix.into();
        let range_end = prefix_range_end(&key);
        Self {
            key,
            range_end,
            prev_kv: false,
        }
    }
}

/// `etcdserverpb.DeleteRangeResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRangeResponse {
    /// Response header.
    pub header: ResponseHeader,
    /// Number of live keys deleted.
    pub deleted: u64,
    /// Deleted key-value records when `prev_kv` was requested.
    pub prev_kvs: Vec<KeyValue>,
}

/// Target attribute inspected by a transaction [`TxnCompare`] predicate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompareTarget {
    /// Compare [`KeyValue::version`] (`0` when key does not exist).
    #[default]
    Version,
    /// Compare [`KeyValue::create_revision`] (`0` when key does not exist).
    Create,
    /// Compare [`KeyValue::mod_revision`] (`0` when key does not exist).
    Mod,
    /// Compare [`KeyValue::value`] bytes (false when key does not exist, except `NotEqual` only on existing keys per etcd rules).
    Value,
    #[doc = "Compare the signed lease ID, with zero for an absent attachment."]
    Lease,
}

/// Relational operator for [`TxnCompare`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompareOp {
    /// `lhs == rhs`.
    #[default]
    Equal,
    /// `lhs > rhs`.
    Greater,
    /// `lhs < rhs`.
    Less,
    /// `lhs != rhs`.
    NotEqual,
}

/// `etcdserverpb.Compare` predicate inside a [`TxnRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxnCompare {
    /// Key (or range start when `range_end` is non-empty) to inspect.
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    /// Optional range upper bound (`[]` for single key).
    #[serde(with = "serde_bytes")]
    pub range_end: Vec<u8>,
    /// Attribute of [`KeyValue`] to compare.
    pub target: CompareTarget,
    /// Comparison operator.
    pub op: CompareOp,
    /// Target integer value when `target` is `Version`, `Create`, or `Mod`.
    pub int_value: u64,
    /// Target byte slice when `target` is `Value`.
    #[serde(with = "serde_bytes")]
    pub byte_value: Vec<u8>,
}

impl TxnCompare {
    #[doc = "Compare a key's lease ID against a signed etcd lease identifier."]
    #[must_use]
    pub fn lease(key: impl Into<Vec<u8>>, op: CompareOp, id: i64) -> Self {
        Self {
            key: key.into(),
            target: CompareTarget::Lease,
            op,
            int_value: id.cast_unsigned(),
            ..Self::default()
        }
    }

    /// Compares a key's `version` against `version` (`0` checks non-existence).
    #[must_use]
    pub fn version(key: impl Into<Vec<u8>>, op: CompareOp, version: u64) -> Self {
        Self {
            key: key.into(),
            range_end: Vec::new(),
            target: CompareTarget::Version,
            op,
            int_value: version,
            byte_value: Vec::new(),
        }
    }

    /// Compares a key's `create_revision` against `revision` (`0` checks non-existence).
    #[must_use]
    pub fn create_revision(key: impl Into<Vec<u8>>, op: CompareOp, revision: u64) -> Self {
        Self {
            key: key.into(),
            range_end: Vec::new(),
            target: CompareTarget::Create,
            op,
            int_value: revision,
            byte_value: Vec::new(),
        }
    }

    /// Compares a key's `mod_revision` against `revision` (`0` checks non-existence, K8s create CAS).
    #[must_use]
    pub fn mod_revision(key: impl Into<Vec<u8>>, op: CompareOp, revision: u64) -> Self {
        Self {
            key: key.into(),
            range_end: Vec::new(),
            target: CompareTarget::Mod,
            op,
            int_value: revision,
            byte_value: Vec::new(),
        }
    }

    /// Compares a key's raw `value` against `value`.
    #[must_use]
    pub fn value(key: impl Into<Vec<u8>>, op: CompareOp, value: impl Into<Vec<u8>>) -> Self {
        Self {
            key: key.into(),
            range_end: Vec::new(),
            target: CompareTarget::Value,
            op,
            int_value: 0,
            byte_value: value.into(),
        }
    }
}

/// Operation inside a [`TxnRequest`] `success` or `failure` branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxnOp {
    /// Nested `Range` read.
    Range(RangeRequest),
    /// Nested `Put` write.
    Put(PutRequest),
    /// Nested `DeleteRange` mutation.
    DeleteRange(DeleteRangeRequest),
    /// Nested sub-transaction.
    Txn(TxnRequest),
}

/// Operation result corresponding 1:1 with [`TxnOp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxnOpResponse {
    /// `Range` result.
    Range(RangeResponse),
    /// `Put` result.
    Put(PutResponse),
    /// `DeleteRange` result.
    DeleteRange(DeleteRangeResponse),
    /// Nested `Txn` result.
    Txn(TxnResponse),
}

/// `etcdserverpb.TxnRequest` atomic compare-and-swap transaction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxnRequest {
    /// Conjunction (`AND`) of predicates evaluated atomically.
    pub compares: Vec<TxnCompare>,
    /// Operations executed if all `compares` evaluate to `true`.
    pub success: Vec<TxnOp>,
    /// Operations executed if any predicate in `compares` evaluates to `false`.
    pub failure: Vec<TxnOp>,
}

/// `etcdserverpb.TxnResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxnResponse {
    /// Response header.
    pub header: ResponseHeader,
    /// `true` if `compares` succeeded and `success` ops ran; `false` if `failure` ops ran.
    pub succeeded: bool,
    /// Per-operation responses from the executed branch.
    pub responses: Vec<TxnOpResponse>,
}

/// `etcdserverpb.CompactionRequest`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactRequest {
    /// MVCC revision floor below which historical versions are pruned.
    pub revision: u64,
    /// If `true`, waits for physical pruning to complete before returning.
    pub physical: bool,
}

/// `etcdserverpb.CompactionResponse`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactResponse {
    /// Response header.
    pub header: ResponseHeader,
}

/// Kind of MVCC mutation reported in a [`WatchEvent`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchEventKind {
    /// Key created or updated (`mvccpb.Event.PUT = 0`).
    #[default]
    Put,
    /// Key deleted (`mvccpb.Event.DELETE = 1`).
    Delete,
}

/// `mvccpb.Event` emitted on a watch stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEvent {
    /// Event kind (`Put` or `Delete`).
    pub kind: WatchEventKind,
    /// Key-value state at this event's `mod_revision` (for `Delete`, `value` is empty and `version` is `0`).
    pub kv: KeyValue,
    /// Previous key-value state before this mutation (populated when watcher set `prev_kv = true`).
    pub prev_kv: Option<KeyValue>,
}

/// `etcdserverpb.WatchCreateRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchCreateRequest {
    /// Start key (or exact key when `range_end` is empty).
    pub key: Vec<u8>,
    /// Exclusive upper bound (`[]` = exact key, `[0]` = `>= key`, else `[key, range_end)`).
    pub range_end: Vec<u8>,
    /// Inclusive revision from which to start streaming (`0` = live changes after current revision).
    pub start_revision: u64,
    /// Request periodic progress notifications.
    pub progress_notify: bool,
    #[doc = "Event kinds excluded from live and historical delivery."]
    pub filters: WatchFilters,
    /// Populate [`WatchEvent::prev_kv`] on updates and deletes.
    pub prev_kv: bool,
    /// Optional client-requested watch ID (`0` = server auto-assigns).
    pub watch_id: i64,
}

#[doc = "Server-side etcd watch exclusion filters."]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchFilters {
    #[doc = "Suppress put events."]
    pub no_put: bool,
    #[doc = "Suppress delete events."]
    pub no_delete: bool,
}

/// Bidirectional `etcdserverpb.WatchRequest` union frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchRequest {
    /// Create a new watcher on the stream.
    Create(WatchCreateRequest),
    /// Cancel an existing watcher by `watch_id`.
    Cancel {
        /// Watcher identifier to cancel.
        watch_id: i64,
    },
    /// Request an immediate progress notification carrying the latest MVCC revision in `header`.
    Progress,
}

/// `etcdserverpb.WatchResponse` stream item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchStreamItem {
    /// Response header carrying the current store revision.
    pub header: ResponseHeader,
    /// Watcher identifier.
    pub watch_id: i64,
    /// `true` on the initial confirmation frame after `WatchRequest::Create`.
    pub created: bool,
    /// `true` when the watcher has been canceled (including compaction cancellation).
    pub canceled: bool,
    /// Non-zero when `start_revision` (or lagged position) fell below `compacted_revision`.
    pub compact_revision: u64,
    /// Human-readable cancellation reason, if any.
    pub cancel_reason: String,
    /// Batch of ordered MVCC events matching the watcher's key range.
    pub events: Vec<WatchEvent>,
}

/// `etcdserverpb.LeaseGrantRequest`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseGrantRequest {
    /// Advisory TTL in seconds (`>= 1`).
    pub ttl: i64,
    /// Optional explicit lease ID (`0` = server generates a unique positive ID).
    pub id: i64,
}

/// `etcdserverpb.LeaseGrantResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseGrantResponse {
    /// Response header.
    pub header: ResponseHeader,
    /// Granted lease ID.
    pub id: i64,
    /// Granted server TTL in seconds.
    pub ttl: i64,
}

/// `etcdserverpb.LeaseRevokeRequest`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRevokeRequest {
    /// Lease ID to revoke immediately (deleting all attached keys).
    pub id: i64,
}

/// `etcdserverpb.LeaseRevokeResponse`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRevokeResponse {
    /// Response header.
    pub header: ResponseHeader,
}

/// `etcdserverpb.LeaseKeepAliveRequest`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseKeepAliveRequest {
    /// Lease ID whose TTL deadline should be refreshed.
    pub id: i64,
}

/// `etcdserverpb.LeaseKeepAliveResponse`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseKeepAliveResponse {
    /// Response header.
    pub header: ResponseHeader,
    /// Lease ID.
    pub id: i64,
    /// Refreshed remaining TTL in seconds (`0` if lease already expired/revoked per etcd keepalive stream convention).
    pub ttl: i64,
}

/// `etcdserverpb.LeaseTimeToLiveRequest`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseTimeToLiveRequest {
    /// Lease ID to query.
    pub id: i64,
    /// If `true`, includes all keys currently attached to the lease.
    pub keys: bool,
}

/// `etcdserverpb.LeaseTimeToLiveResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseTimeToLiveResponse {
    /// Response header.
    pub header: ResponseHeader,
    /// Lease ID.
    pub id: i64,
    /// Remaining TTL in seconds (`-1` if lease expired or does not exist).
    pub ttl: i64,
    /// Original granted TTL in seconds (`0` if lease does not exist).
    pub granted_ttl: i64,
    /// Attached keys when `keys = true` was requested.
    pub keys: Vec<Vec<u8>>,
}

/// `etcdserverpb.Member` cluster membership descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterMember {
    /// Unique Raft member ID (`> 0`).
    pub id: u64,
    /// Human-readable node name.
    pub name: String,
    /// Peer Raft replication mTLS URLs (e.g. `https://10.0.0.1:2380`).
    pub peer_urls: Vec<String>,
    /// Client gRPC / fast-path mTLS URLs (e.g. `https://10.0.0.1:2379`).
    pub client_urls: Vec<String>,
    /// `true` if this member is a non-voting Raft Learner catching up logs.
    pub is_learner: bool,
}

/// `etcdserverpb.MemberListRequest`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberListRequest {
    /// Whether to perform a linearizable `ReadIndex` check before listing members.
    pub linearizable: bool,
}

/// `etcdserverpb.MemberListResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberListResponse {
    /// Response header.
    pub header: ResponseHeader,
    /// Current cluster members (voters and learners).
    pub members: Vec<ClusterMember>,
}

/// `etcdserverpb.MemberAddRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberAddRequest {
    /// Peer mTLS URLs of the new node.
    pub peer_urls: Vec<String>,
    /// If `true`, adds the node as a non-voting Raft Learner first.
    pub is_learner: bool,
}

/// `etcdserverpb.MemberAddResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberAddResponse {
    /// Response header.
    pub header: ResponseHeader,
    /// Newly added cluster member descriptor.
    pub member: ClusterMember,
    /// Updated member list across the cluster.
    pub members: Vec<ClusterMember>,
}

/// `etcdserverpb.MemberRemoveRequest`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRemoveRequest {
    /// Member ID to remove.
    pub id: u64,
}

/// `etcdserverpb.MemberRemoveResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRemoveResponse {
    /// Response header.
    pub header: ResponseHeader,
    /// Remaining cluster members.
    pub members: Vec<ClusterMember>,
}

/// `etcdserverpb.MemberPromoteRequest`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberPromoteRequest {
    /// Learner member ID to promote to a full voting Raft member.
    pub id: u64,
}

/// `etcdserverpb.MemberPromoteResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberPromoteResponse {
    /// Response header.
    pub header: ResponseHeader,
    /// Updated cluster members.
    pub members: Vec<ClusterMember>,
}

/// `etcdserverpb.StatusResponse` maintenance telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceStatus {
    /// Response header.
    pub header: ResponseHeader,
    /// Engine version string.
    pub version: String,
    /// Total on-disk storage bytes (WAL + the state image).
    pub db_size: i64,
    /// Current known Raft leader member ID (`0` if none).
    pub leader: u64,
    /// Highest Raft log index known to this node.
    pub raft_index: u64,
    /// Current Raft term.
    pub raft_term: u64,
    /// Highest Raft log index applied to the MVCC state machine.
    pub raft_applied_index: u64,
    /// Active diagnostic warnings or errors.
    pub errors: Vec<String>,
    /// Storage bytes actively in use by the state image.
    pub db_size_in_use: i64,
    /// `true` if this member is currently a Raft Learner.
    pub is_learner: bool,
}

/// `etcdserverpb.SnapshotResponse` streaming chunk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotChunk {
    /// Response header.
    pub header: ResponseHeader,
    /// Remaining bytes after this chunk (`0` on the final chunk).
    pub remaining_bytes: u64,
    /// Raw snapshot slice.
    #[serde(with = "serde_bytes")]
    pub blob: Vec<u8>,
}

/// Native `postcard` fast-path RPC request (Unix Domain Socket & mTLS HTTP/2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChoFastRequest {
    /// MVCC `Range` read.
    Range(RangeRequest),
    /// MVCC `Put` write.
    Put(PutRequest),
    /// MVCC `DeleteRange` write.
    DeleteRange(DeleteRangeRequest),
    /// Atomic compare-and-swap `Txn`.
    Txn(TxnRequest),
    /// Historical revision `Compact`.
    Compact(CompactRequest),
    /// `LeaseGrant`.
    LeaseGrant(LeaseGrantRequest),
    /// `LeaseRevoke`.
    LeaseRevoke(LeaseRevokeRequest),
    /// `LeaseKeepAlive`.
    LeaseKeepAlive(LeaseKeepAliveRequest),
    /// `LeaseTimeToLive`.
    LeaseTimeToLive(LeaseTimeToLiveRequest),
    /// `MemberList`.
    MemberList(MemberListRequest),
    /// `MemberAdd`.
    MemberAdd(MemberAddRequest),
    /// `MemberRemove`.
    MemberRemove(MemberRemoveRequest),
    /// `MemberPromote`.
    MemberPromote(MemberPromoteRequest),
    /// `Maintenance/Status`.
    Status,
    /// `Maintenance/Snapshot` full serialized snapshot image.
    Snapshot,
    /// Streaming `Watch` subscription.
    Watch(WatchCreateRequest),
}

/// Native `postcard` fast-path RPC response (Unix Domain Socket & mTLS HTTP/2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChoFastResponse {
    /// `Range` result.
    Range(RangeResponse),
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
    /// `LeaseRevoke` result.
    LeaseRevoke(LeaseRevokeResponse),
    /// `LeaseKeepAlive` result.
    LeaseKeepAlive(LeaseKeepAliveResponse),
    /// `LeaseTimeToLive` result.
    LeaseTimeToLive(LeaseTimeToLiveResponse),
    /// `MemberList` result.
    MemberList(MemberListResponse),
    /// `MemberAdd` result.
    MemberAdd(MemberAddResponse),
    /// `MemberRemove` result.
    MemberRemove(MemberRemoveResponse),
    /// `MemberPromote` result.
    MemberPromote(MemberPromoteResponse),
    /// `Status` result.
    Status(MaintenanceStatus),
    /// `Snapshot` image bytes.
    Snapshot(#[serde(with = "serde_bytes")] Vec<u8>),
    /// Streaming `Watch` item.
    WatchItem(WatchStreamItem),
    /// Structured error (including `NotLeader` redirect metadata and `Compacted`).
    Error(ChoWireError),
}
