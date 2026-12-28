//! 5-byte gRPC HTTP/2 length-prefixed framing, status trailers, and `etcdserverpb` route table.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderValue};

use crate::proto::etcd_wire::{ProtoError, ProtoMessage};
use crate::proto::types::ChoWireError;

/// Length of the gRPC frame prefix (`1B` compression flag + `4B` big-endian payload length).
pub const GRPC_HEADER_LEN: usize = 5;

/// Default maximum gRPC message payload size (`16 MiB`).
pub const DEFAULT_MAX_GRPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Standard gRPC `content-type` header value.
pub const GRPC_CONTENT_TYPE: &str = "application/grpc";

/// Supported `etcd v3` gRPC HTTP/2 request paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EtcdGrpcMethod {
    /// `/etcdserverpb.KV/Range`
    KvRange,
    /// `/etcdserverpb.KV/Put`
    KvPut,
    /// `/etcdserverpb.KV/DeleteRange`
    KvDeleteRange,
    /// `/etcdserverpb.KV/Txn`
    KvTxn,
    /// `/etcdserverpb.KV/Compact`
    KvCompact,
    /// `/etcdserverpb.Watch/Watch` (bidirectional stream)
    Watch,
    /// `/etcdserverpb.Lease/LeaseGrant`
    LeaseGrant,
    /// `/etcdserverpb.Lease/LeaseRevoke`
    LeaseRevoke,
    /// `/etcdserverpb.Lease/LeaseKeepAlive` (bidirectional stream)
    LeaseKeepAlive,
    /// `/etcdserverpb.Lease/LeaseTimeToLive`
    LeaseTimeToLive,
    /// `/etcdserverpb.Cluster/MemberList`
    ClusterMemberList,
    /// `/etcdserverpb.Cluster/MemberAdd`
    ClusterMemberAdd,
    /// `/etcdserverpb.Cluster/MemberRemove`
    ClusterMemberRemove,
    /// `/etcdserverpb.Cluster/MemberPromote`
    ClusterMemberPromote,
    /// `/etcdserverpb.Maintenance/Status`
    MaintenanceStatus,
    /// `/etcdserverpb.Maintenance/Snapshot` (server stream)
    MaintenanceSnapshot,
}

impl EtcdGrpcMethod {
    /// Canonical HTTP/2 `:path` for this `etcdserverpb` method.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::KvRange => "/etcdserverpb.KV/Range",
            Self::KvPut => "/etcdserverpb.KV/Put",
            Self::KvDeleteRange => "/etcdserverpb.KV/DeleteRange",
            Self::KvTxn => "/etcdserverpb.KV/Txn",
            Self::KvCompact => "/etcdserverpb.KV/Compact",
            Self::Watch => "/etcdserverpb.Watch/Watch",
            Self::LeaseGrant => "/etcdserverpb.Lease/LeaseGrant",
            Self::LeaseRevoke => "/etcdserverpb.Lease/LeaseRevoke",
            Self::LeaseKeepAlive => "/etcdserverpb.Lease/LeaseKeepAlive",
            Self::LeaseTimeToLive => "/etcdserverpb.Lease/LeaseTimeToLive",
            Self::ClusterMemberList => "/etcdserverpb.Cluster/MemberList",
            Self::ClusterMemberAdd => "/etcdserverpb.Cluster/MemberAdd",
            Self::ClusterMemberRemove => "/etcdserverpb.Cluster/MemberRemove",
            Self::ClusterMemberPromote => "/etcdserverpb.Cluster/MemberPromote",
            Self::MaintenanceStatus => "/etcdserverpb.Maintenance/Status",
            Self::MaintenanceSnapshot => "/etcdserverpb.Maintenance/Snapshot",
        }
    }

    /// Resolves an HTTP/2 `:path` into an [`EtcdGrpcMethod`].
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        match path {
            "/etcdserverpb.KV/Range" => Some(Self::KvRange),
            "/etcdserverpb.KV/Put" => Some(Self::KvPut),
            "/etcdserverpb.KV/DeleteRange" => Some(Self::KvDeleteRange),
            "/etcdserverpb.KV/Txn" => Some(Self::KvTxn),
            "/etcdserverpb.KV/Compact" => Some(Self::KvCompact),
            "/etcdserverpb.Watch/Watch" => Some(Self::Watch),
            "/etcdserverpb.Lease/LeaseGrant" => Some(Self::LeaseGrant),
            "/etcdserverpb.Lease/LeaseRevoke" => Some(Self::LeaseRevoke),
            "/etcdserverpb.Lease/LeaseKeepAlive" => Some(Self::LeaseKeepAlive),
            "/etcdserverpb.Lease/LeaseTimeToLive" => Some(Self::LeaseTimeToLive),
            "/etcdserverpb.Cluster/MemberList" => Some(Self::ClusterMemberList),
            "/etcdserverpb.Cluster/MemberAdd" => Some(Self::ClusterMemberAdd),
            "/etcdserverpb.Cluster/MemberRemove" => Some(Self::ClusterMemberRemove),
            "/etcdserverpb.Cluster/MemberPromote" => Some(Self::ClusterMemberPromote),
            "/etcdserverpb.Maintenance/Status" => Some(Self::MaintenanceStatus),
            "/etcdserverpb.Maintenance/Snapshot" => Some(Self::MaintenanceSnapshot),
            _ => None,
        }
    }
}

/// Standard gRPC status codes used by `etcd v3`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcStatus {
    /// `0 OK`
    Ok = 0,
    /// `3 INVALID_ARGUMENT`
    InvalidArgument = 3,
    /// `5 NOT_FOUND`
    NotFound = 5,
    /// `6 ALREADY_EXISTS`
    AlreadyExists = 6,
    /// `7 PERMISSION_DENIED`
    PermissionDenied = 7,
    /// `9 FAILED_PRECONDITION`
    FailedPrecondition = 9,
    /// `11 OUT_OF_RANGE` (`etcd` uses `OutOfRange` for compacted & future MVCC revisions)
    OutOfRange = 11,
    /// `12 UNIMPLEMENTED`
    Unimplemented = 12,
    /// `13 INTERNAL`
    Internal = 13,
    /// `14 UNAVAILABLE`
    Unavailable = 14,
}

impl GrpcStatus {
    /// Returns the decimal ASCII representation for `grpc-status` headers/trailers.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "0",
            Self::InvalidArgument => "3",
            Self::NotFound => "5",
            Self::AlreadyExists => "6",
            Self::PermissionDenied => "7",
            Self::FailedPrecondition => "9",
            Self::OutOfRange => "11",
            Self::Unimplemented => "12",
            Self::Internal => "13",
            Self::Unavailable => "14",
        }
    }

    /// Parses a decimal `grpc-status` header/trailer value.
    #[must_use]
    pub fn from_code(code: u32) -> Self {
        match code {
            0 => Self::Ok,
            3 => Self::InvalidArgument,
            5 => Self::NotFound,
            6 => Self::AlreadyExists,
            7 => Self::PermissionDenied,
            9 => Self::FailedPrecondition,
            11 => Self::OutOfRange,
            12 => Self::Unimplemented,
            14 => Self::Unavailable,
            _ => Self::Internal,
        }
    }
}

/// Maps a [`ChoWireError`] into an `etcd v3`-compatible `(GrpcStatus, message)` pair.
#[must_use]
pub fn map_wire_error_to_grpc(err: &ChoWireError) -> (GrpcStatus, String) {
    match err {
        ChoWireError::Compacted { .. } => (
            GrpcStatus::OutOfRange,
            "etcdserver: mvcc: required revision has been compacted".to_owned(),
        ),
        ChoWireError::FutureRevision { .. } => (
            GrpcStatus::OutOfRange,
            "etcdserver: mvcc: required revision is a future revision".to_owned(),
        ),
        ChoWireError::LeaseNotFound { .. } => (
            GrpcStatus::NotFound,
            "etcdserver: requested lease not found".to_owned(),
        ),
        ChoWireError::LeaseAlreadyExists { .. } => (
            GrpcStatus::FailedPrecondition,
            "etcdserver: lease already exists".to_owned(),
        ),
        ChoWireError::MemberNotFound { .. } => (
            GrpcStatus::NotFound,
            "etcdserver: member not found".to_owned(),
        ),
        ChoWireError::LearnerNotCaughtUp { .. } => {
            (GrpcStatus::FailedPrecondition, err.to_string())
        }
        ChoWireError::InvalidArgument(msg) => (GrpcStatus::InvalidArgument, msg.clone()),
        ChoWireError::NotLeader { .. } | ChoWireError::Unavailable(_) => {
            (GrpcStatus::Unavailable, err.to_string())
        }
        ChoWireError::Internal(msg) => (GrpcStatus::Internal, msg.clone()),
    }
}

/// gRPC framing error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrpcError {
    /// Compressed gRPC frames (`flag != 0`) are not supported.
    #[error("compressed gRPC frames are unsupported (flag={0})")]
    UnsupportedCompression(u8),
    /// Frame length exceeded configured maximum.
    #[error("gRPC frame size {len} exceeds maximum {max}")]
    FrameTooLarge {
        /// Declared frame size.
        len: usize,
        /// Configured cap.
        max: usize,
    },
    /// Stream ended with trailing incomplete frame bytes.
    #[error("truncated gRPC frame")]
    TruncatedFrame,
    /// Underlying Protobuf decode failure.
    #[error("protobuf decode error: {0}")]
    Proto(#[from] ProtoError),
}

/// Wraps an already serialized Protobuf byte slice in a 5-byte uncompressed gRPC frame.
#[must_use]
pub fn encode_grpc_raw_frame(payload: &[u8]) -> Bytes {
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut buf = BytesMut::with_capacity(GRPC_HEADER_LEN + payload.len());
    buf.put_u8(0);
    buf.put_u32(len);
    buf.extend_from_slice(payload);
    buf.freeze()
}

/// Encodes a [`ProtoMessage`] directly into a 5-byte length-prefixed gRPC [`Bytes`] frame.
#[must_use]
pub fn encode_grpc_message<M: ProtoMessage>(msg: &M) -> Bytes {
    let mut frame = Vec::with_capacity(64);
    frame.extend_from_slice(&[0; GRPC_HEADER_LEN]);
    msg.encode_proto(&mut frame);
    let len = u32::try_from(frame.len() - GRPC_HEADER_LEN).unwrap_or(u32::MAX);
    frame[1..GRPC_HEADER_LEN].copy_from_slice(&len.to_be_bytes());
    Bytes::from(frame)
}

/// Decodes a single unary gRPC request/response frame into `M`.
///
/// # Errors
///
/// Returns [`GrpcError`] if the 5-byte prefix is invalid, compressed, oversized, or truncated,
/// or if Protobuf decoding fails.
pub fn decode_unary_grpc_message<M: ProtoMessage>(
    body: &[u8],
    max_frame_bytes: usize,
) -> Result<M, GrpcError> {
    if body.len() < GRPC_HEADER_LEN {
        return Err(GrpcError::TruncatedFrame);
    }
    let compressed = body[0];
    if compressed != 0 {
        return Err(GrpcError::UnsupportedCompression(compressed));
    }
    let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    if len > max_frame_bytes {
        return Err(GrpcError::FrameTooLarge {
            len,
            max: max_frame_bytes,
        });
    }
    if body.len() != GRPC_HEADER_LEN + len {
        return Err(GrpcError::TruncatedFrame);
    }
    Ok(M::decode_proto(&body[GRPC_HEADER_LEN..])?)
}

/// Incremental 5-byte gRPC frame decoder for HTTP/2 streaming bodies (`Watch`, `LeaseKeepAlive`,
/// `Snapshot`).
#[derive(Debug)]
pub struct GrpcFrameDecoder {
    buf: BytesMut,
    max_frame_bytes: usize,
}

impl GrpcFrameDecoder {
    /// Creates a streaming gRPC frame decoder capped at `max_frame_bytes` per message.
    #[must_use]
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            max_frame_bytes,
        }
    }

    /// Appends a raw HTTP/2 `DATA` chunk into the decoder buffer.
    pub fn push_chunk(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Returns `true` if no partial bytes remain buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Attempts to pop and decode the next complete [`ProtoMessage`] from the buffer.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcError`] on invalid compression flag, oversized frame, or malformed Protobuf.
    pub fn next_message<M: ProtoMessage>(&mut self) -> Result<Option<M>, GrpcError> {
        if self.buf.len() < GRPC_HEADER_LEN {
            return Ok(None);
        }
        let compressed = self.buf[0];
        if compressed != 0 {
            return Err(GrpcError::UnsupportedCompression(compressed));
        }
        let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        if len > self.max_frame_bytes {
            return Err(GrpcError::FrameTooLarge {
                len,
                max: self.max_frame_bytes,
            });
        }
        if self.buf.len() < GRPC_HEADER_LEN + len {
            return Ok(None);
        }
        self.buf.advance(GRPC_HEADER_LEN);
        let payload = self.buf.split_to(len);
        let decoded = M::decode_proto(&payload)?;
        Ok(Some(decoded))
    }
}

/// Percent-encodes a `grpc-message` trailer string per the gRPC HTTP/2 specification.
#[must_use]
pub fn percent_encode_grpc_message(msg: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(msg.len());
    for &b in msg.as_bytes() {
        if (0x20..=0x7E).contains(&b) && b != b'%' {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
    }
    out
}

/// Percent-decodes a `grpc-message` trailer string.
#[must_use]
pub fn percent_decode_grpc_message(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Builds an HTTP/2 `HeaderMap` containing `grpc-status` and optional `grpc-message` trailers.
#[must_use]
pub fn build_grpc_trailers(status: GrpcStatus, message: Option<&str>) -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(status.as_str()));
    if let Some(msg) = message
        && !msg.is_empty()
    {
        let encoded = percent_encode_grpc_message(msg);
        if let Ok(val) = HeaderValue::from_str(&encoded) {
            trailers.insert("grpc-message", val);
        }
    }
    trailers
}
