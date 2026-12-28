//! Hand-crafted `#![forbid(unsafe_code)]` Protobuf wire encoder and decoder for `etcd v3`
//! (`etcdserverpb` and `mvccpb`) messages, requiring zero `protoc` or build-time code generation.

use crate::proto::types::{
    ClusterMember, CompactRequest, CompactResponse, CompareOp, CompareTarget, DeleteRangeRequest,
    DeleteRangeResponse, KeyValue, LeaseGrantRequest, LeaseGrantResponse, LeaseKeepAliveRequest,
    LeaseKeepAliveResponse, LeaseRevokeRequest, LeaseRevokeResponse, LeaseTimeToLiveRequest,
    LeaseTimeToLiveResponse, MaintenanceStatus, MemberAddRequest, MemberAddResponse,
    MemberListRequest, MemberListResponse, MemberPromoteRequest, MemberPromoteResponse,
    MemberRemoveRequest, MemberRemoveResponse, PutRequest, PutResponse, RangeRequest,
    RangeResponse, ResponseHeader, SnapshotChunk, SortOrder, SortTarget, TxnCompare, TxnOp,
    TxnOpResponse, TxnRequest, TxnResponse, WatchCreateRequest, WatchEvent, WatchEventKind,
    WatchRequest, WatchStreamItem,
};

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;
const WIRE_I32: u8 = 5;

/// Maximum nested `Txn` recursion depth accepted on the Protobuf wire.
pub const MAX_PROTO_DEPTH: usize = 16;

/// Protobuf wire decoding error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtoError {
    /// Input ended mid-varint or mid-length-delimited slice.
    #[error("unexpected EOF in protobuf payload")]
    UnexpectedEof,
    /// Varint exceeded 10 bytes (64 bits).
    #[error("protobuf varint overflow")]
    VarintOverflow,
    /// Wire type or field tag is invalid.
    #[error("invalid protobuf wire type {0} or field tag")]
    InvalidWireType(u8),
    /// String field contained non-UTF-8 bytes.
    #[error("invalid UTF-8 in protobuf string field")]
    InvalidUtf8,
    /// Nested transaction depth exceeded [`MAX_PROTO_DEPTH`].
    #[error("protobuf nesting depth exceeded maximum ({MAX_PROTO_DEPTH})")]
    RecursionLimitExceeded,
    #[doc = "A numeric option is outside the defined enum."]
    #[error("unknown {0} value {1}")]
    InvalidOption(&'static str, u64),
    /// Missing required `oneof` variant in request/response wrapper.
    #[error("missing required protobuf oneof field: {0}")]
    MissingOneof(&'static str),
}

/// Trait implemented by all `etcd v3` wire-compatible messages in `cho-proto`.
pub trait ProtoMessage: Sized {
    /// Appends the Protobuf wire representation of `self` to `out`.
    fn encode_proto(&self, out: &mut Vec<u8>);

    /// Encodes `self` into a newly allocated byte vector.
    #[must_use]
    fn to_proto_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_proto(&mut out);
        out
    }

    /// Decodes a message from a complete Protobuf byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if `buf` is malformed.
    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError>;
}

/// Appends a base-128 varint to `out`.
#[inline]
pub fn encode_varint(mut val: u64, out: &mut Vec<u8>) {
    while val >= 0x80 {
        out.push(u8::try_from((val & 0x7F) | 0x80).unwrap_or(0x80));
        val >>= 7;
    }
    out.push(u8::try_from(val).unwrap_or(0));
}

/// Decodes a base-128 varint from `buf`, advancing `*pos`.
///
/// # Errors
///
/// Returns [`ProtoError::UnexpectedEof`] or [`ProtoError::VarintOverflow`] on malformed input.
#[inline]
pub fn decode_varint(buf: &[u8], pos: &mut usize) -> Result<u64, ProtoError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err(ProtoError::UnexpectedEof);
        }
        let byte = buf[*pos];
        *pos += 1;
        if shift == 63 && byte > 1 {
            return Err(ProtoError::VarintOverflow);
        }
        result |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err(ProtoError::VarintOverflow);
        }
    }
}

#[inline]
fn encode_tag(field_num: u32, wire_type: u8, out: &mut Vec<u8>) {
    encode_varint((u64::from(field_num) << 3) | u64::from(wire_type), out);
}

#[inline]
fn decode_tag(buf: &[u8], pos: &mut usize) -> Result<(u32, u8), ProtoError> {
    let raw = decode_varint(buf, pos)?;
    let wire_type = u8::try_from(raw & 0x07).unwrap_or(0xFF);
    let field_num = u32::try_from(raw >> 3).map_err(|_| ProtoError::InvalidWireType(wire_type))?;
    if field_num == 0 {
        return Err(ProtoError::InvalidWireType(wire_type));
    }
    Ok((field_num, wire_type))
}

#[inline]
fn encode_u64_if_nonzero(field_num: u32, val: u64, out: &mut Vec<u8>) {
    if val != 0 {
        encode_tag(field_num, WIRE_VARINT, out);
        encode_varint(val, out);
    }
}

#[inline]
fn encode_i64_if_nonzero(field_num: u32, val: i64, out: &mut Vec<u8>) {
    if val != 0 {
        encode_tag(field_num, WIRE_VARINT, out);
        encode_varint(val.cast_unsigned(), out);
    }
}

#[inline]
fn encode_u64_always(field_num: u32, val: u64, out: &mut Vec<u8>) {
    encode_tag(field_num, WIRE_VARINT, out);
    encode_varint(val, out);
}

#[inline]
fn encode_bool_if_true(field_num: u32, val: bool, out: &mut Vec<u8>) {
    if val {
        encode_tag(field_num, WIRE_VARINT, out);
        out.push(1);
    }
}

#[inline]
fn encode_bytes_if_nonempty(field_num: u32, bytes: &[u8], out: &mut Vec<u8>) {
    if !bytes.is_empty() {
        encode_bytes_always(field_num, bytes, out);
    }
}

#[inline]
fn encode_bytes_always(field_num: u32, bytes: &[u8], out: &mut Vec<u8>) {
    encode_tag(field_num, WIRE_LEN, out);
    encode_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

#[inline]
fn encode_str_if_nonempty(field_num: u32, s: &str, out: &mut Vec<u8>) {
    if !s.is_empty() {
        encode_bytes_always(field_num, s.as_bytes(), out);
    }
}

#[inline]
fn encode_submsg<M: ProtoMessage>(field_num: u32, msg: &M, always: bool, out: &mut Vec<u8>) {
    let start = out.len();
    encode_tag(field_num, WIRE_LEN, out);
    let payload = out.len();
    msg.encode_proto(out);
    let end = out.len();
    if !always && payload == end {
        out.truncate(start);
        return;
    }
    encode_varint((end - payload) as u64, out);
    let prefix = out.len() - end;
    out[payload..].rotate_right(prefix);
}

#[inline]
fn read_len_slice<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], ProtoError> {
    let len = usize::try_from(decode_varint(buf, pos)?).map_err(|_| ProtoError::UnexpectedEof)?;
    let end = pos.checked_add(len).ok_or(ProtoError::UnexpectedEof)?;
    if end > buf.len() {
        return Err(ProtoError::UnexpectedEof);
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

#[inline]
fn read_string(buf: &[u8], pos: &mut usize) -> Result<String, ProtoError> {
    let slice = read_len_slice(buf, pos)?;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|_| ProtoError::InvalidUtf8)
}

#[inline]
fn expect_wire(actual: u8, expected: u8) -> Result<(), ProtoError> {
    if actual == expected {
        Ok(())
    } else {
        Err(ProtoError::InvalidWireType(actual))
    }
}

fn skip_field(wire_type: u8, buf: &[u8], pos: &mut usize) -> Result<(), ProtoError> {
    match wire_type {
        WIRE_VARINT => {
            let _ = decode_varint(buf, pos)?;
            Ok(())
        }
        WIRE_I64 => {
            let end = pos.checked_add(8).ok_or(ProtoError::UnexpectedEof)?;
            if end > buf.len() {
                return Err(ProtoError::UnexpectedEof);
            }
            *pos = end;
            Ok(())
        }
        WIRE_LEN => {
            let _ = read_len_slice(buf, pos)?;
            Ok(())
        }
        WIRE_I32 => {
            let end = pos.checked_add(4).ok_or(ProtoError::UnexpectedEof)?;
            if end > buf.len() {
                return Err(ProtoError::UnexpectedEof);
            }
            *pos = end;
            Ok(())
        }
        other => Err(ProtoError::InvalidWireType(other)),
    }
}

impl ProtoMessage for ResponseHeader {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_u64_if_nonzero(1, self.cluster_id, out);
        encode_u64_if_nonzero(2, self.member_id, out);
        encode_u64_if_nonzero(3, self.revision, out);
        encode_u64_if_nonzero(4, self.raft_term, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.cluster_id = decode_varint(buf, &mut pos)?;
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.member_id = decode_varint(buf, &mut pos)?;
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.revision = decode_varint(buf, &mut pos)?;
                }
                4 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.raft_term = decode_varint(buf, &mut pos)?;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for KeyValue {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        out.reserve(self.key.len() + self.value.len() + 64);
        encode_bytes_if_nonempty(1, &self.key, out);
        encode_u64_if_nonzero(2, self.create_revision, out);
        encode_u64_if_nonzero(3, self.mod_revision, out);
        encode_u64_if_nonzero(4, self.version, out);
        encode_bytes_if_nonempty(5, &self.value, out);
        encode_i64_if_nonzero(6, self.lease, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.key = read_len_slice(buf, &mut pos)?.to_vec();
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.create_revision = decode_varint(buf, &mut pos)?;
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.mod_revision = decode_varint(buf, &mut pos)?;
                }
                4 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.version = decode_varint(buf, &mut pos)?;
                }
                5 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.value = read_len_slice(buf, &mut pos)?.to_vec();
                }
                6 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.lease = decode_varint(buf, &mut pos)?.cast_signed();
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for RangeRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_bytes_if_nonempty(1, &self.key, out);
        encode_bytes_if_nonempty(2, &self.range_end, out);
        encode_u64_if_nonzero(3, self.limit, out);
        encode_u64_if_nonzero(4, self.revision, out);
        encode_u64_if_nonzero(5, self.options.order as u64, out);
        encode_u64_if_nonzero(6, self.options.target as u64, out);
        encode_bool_if_true(7, self.serializable, out);
        encode_bool_if_true(8, self.keys_only, out);
        encode_bool_if_true(9, self.count_only, out);
        encode_i64_if_nonzero(10, self.options.min_mod_revision, out);
        encode_i64_if_nonzero(11, self.options.max_mod_revision, out);
        encode_i64_if_nonzero(12, self.options.min_create_revision, out);
        encode_i64_if_nonzero(13, self.options.max_create_revision, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.key = read_len_slice(buf, &mut pos)?.to_vec();
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.range_end = read_len_slice(buf, &mut pos)?.to_vec();
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.limit = decode_varint(buf, &mut pos)?
                        .cast_signed()
                        .max(0)
                        .cast_unsigned();
                }
                4 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.revision = decode_varint(buf, &mut pos)?
                        .cast_signed()
                        .max(0)
                        .cast_unsigned();
                }
                5 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.options.order = match decode_varint(buf, &mut pos)? {
                        0 => SortOrder::None,
                        1 => SortOrder::Ascend,
                        2 => SortOrder::Descend,
                        v => return Err(ProtoError::InvalidOption("sort order", v)),
                    };
                }
                6 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.options.target = match decode_varint(buf, &mut pos)? {
                        0 => SortTarget::Key,
                        1 => SortTarget::Version,
                        2 => SortTarget::Create,
                        3 => SortTarget::Mod,
                        4 => SortTarget::Value,
                        v => return Err(ProtoError::InvalidOption("sort target", v)),
                    };
                }
                10..=13 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    let revision = decode_varint(buf, &mut pos)?.cast_signed();
                    match field {
                        10 => msg.options.min_mod_revision = revision,
                        11 => msg.options.max_mod_revision = revision,
                        12 => msg.options.min_create_revision = revision,
                        _ => msg.options.max_create_revision = revision,
                    }
                }
                7 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.serializable = decode_varint(buf, &mut pos)? != 0;
                }
                8 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.keys_only = decode_varint(buf, &mut pos)? != 0;
                }
                9 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.count_only = decode_varint(buf, &mut pos)? != 0;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for RangeResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        for kv in &self.kvs {
            encode_submsg(2, kv, true, out);
        }
        encode_bool_if_true(3, self.more, out);
        encode_u64_if_nonzero(4, self.count, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.kvs
                        .push(KeyValue::decode_proto(read_len_slice(buf, &mut pos)?)?);
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.more = decode_varint(buf, &mut pos)? != 0;
                }
                4 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.count = decode_varint(buf, &mut pos)?;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for PutRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_bytes_if_nonempty(1, &self.key, out);
        encode_bytes_if_nonempty(2, &self.value, out);
        encode_i64_if_nonzero(3, self.lease, out);
        encode_bool_if_true(4, self.prev_kv, out);
        encode_bool_if_true(5, self.ignore_value, out);
        encode_bool_if_true(6, self.ignore_lease, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.key = read_len_slice(buf, &mut pos)?.to_vec();
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.value = read_len_slice(buf, &mut pos)?.to_vec();
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.lease = decode_varint(buf, &mut pos)?.cast_signed();
                }
                4 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.prev_kv = decode_varint(buf, &mut pos)? != 0;
                }
                5 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.ignore_value = decode_varint(buf, &mut pos)? != 0;
                }
                6 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.ignore_lease = decode_varint(buf, &mut pos)? != 0;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for PutResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        if let Some(prev) = &self.prev_kv {
            encode_submsg(2, prev, true, out);
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.prev_kv = Some(KeyValue::decode_proto(read_len_slice(buf, &mut pos)?)?);
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for DeleteRangeRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_bytes_if_nonempty(1, &self.key, out);
        encode_bytes_if_nonempty(2, &self.range_end, out);
        encode_bool_if_true(3, self.prev_kv, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.key = read_len_slice(buf, &mut pos)?.to_vec();
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.range_end = read_len_slice(buf, &mut pos)?.to_vec();
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.prev_kv = decode_varint(buf, &mut pos)? != 0;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for DeleteRangeResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        encode_u64_if_nonzero(2, self.deleted, out);
        for kv in &self.prev_kvs {
            encode_submsg(3, kv, true, out);
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.deleted = decode_varint(buf, &mut pos)?;
                }
                3 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.prev_kvs
                        .push(KeyValue::decode_proto(read_len_slice(buf, &mut pos)?)?);
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for TxnCompare {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        let result_code: u64 = match self.op {
            CompareOp::Equal => 0,
            CompareOp::Greater => 1,
            CompareOp::Less => 2,
            CompareOp::NotEqual => 3,
        };
        let target_code: u64 = match self.target {
            CompareTarget::Version => 0,
            CompareTarget::Create => 1,
            CompareTarget::Mod => 2,
            CompareTarget::Value => 3,
            CompareTarget::Lease => 4,
        };
        encode_u64_if_nonzero(1, result_code, out);
        encode_u64_if_nonzero(2, target_code, out);
        encode_bytes_if_nonempty(3, &self.key, out);
        // `target_union` is a Protobuf `oneof`: always serialize the active arm even when 0 / empty.
        match self.target {
            CompareTarget::Version => encode_u64_always(4, self.int_value, out),
            CompareTarget::Create => encode_u64_always(5, self.int_value, out),
            CompareTarget::Mod => encode_u64_always(6, self.int_value, out),
            CompareTarget::Value => encode_bytes_always(7, &self.byte_value, out),
            CompareTarget::Lease => encode_u64_always(8, self.int_value, out),
        }
        encode_bytes_if_nonempty(64, &self.range_end, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.op = match decode_varint(buf, &mut pos)? {
                        0 => CompareOp::Equal,
                        1 => CompareOp::Greater,
                        2 => CompareOp::Less,
                        3 => CompareOp::NotEqual,
                        _ => return Err(ProtoError::InvalidWireType(wt)),
                    };
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.target = match decode_varint(buf, &mut pos)? {
                        0 => CompareTarget::Version,
                        1 => CompareTarget::Create,
                        2 => CompareTarget::Mod,
                        3 => CompareTarget::Value,
                        4 => CompareTarget::Lease,
                        _ => return Err(ProtoError::InvalidWireType(wt)),
                    };
                }
                3 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.key = read_len_slice(buf, &mut pos)?.to_vec();
                }
                4..=6 | 8 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.int_value = decode_varint(buf, &mut pos)?;
                }
                7 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.byte_value = read_len_slice(buf, &mut pos)?.to_vec();
                }
                64 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.range_end = read_len_slice(buf, &mut pos)?.to_vec();
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

fn encode_txn_op(op: &TxnOp, out: &mut Vec<u8>) {
    match op {
        TxnOp::Range(req) => encode_submsg(1, req, true, out),
        TxnOp::Put(req) => encode_submsg(2, req, true, out),
        TxnOp::DeleteRange(req) => encode_submsg(3, req, true, out),
        TxnOp::Txn(req) => encode_submsg(4, req, true, out),
    }
}

fn decode_txn_op(buf: &[u8], depth: usize) -> Result<TxnOp, ProtoError> {
    if depth > MAX_PROTO_DEPTH {
        return Err(ProtoError::RecursionLimitExceeded);
    }
    let mut result = None;
    let mut pos = 0;
    while pos < buf.len() {
        let (field, wt) = decode_tag(buf, &mut pos)?;
        match field {
            1 => {
                expect_wire(wt, WIRE_LEN)?;
                result = Some(TxnOp::Range(RangeRequest::decode_proto(read_len_slice(
                    buf, &mut pos,
                )?)?));
            }
            2 => {
                expect_wire(wt, WIRE_LEN)?;
                result = Some(TxnOp::Put(PutRequest::decode_proto(read_len_slice(
                    buf, &mut pos,
                )?)?));
            }
            3 => {
                expect_wire(wt, WIRE_LEN)?;
                result = Some(TxnOp::DeleteRange(DeleteRangeRequest::decode_proto(
                    read_len_slice(buf, &mut pos)?,
                )?));
            }
            4 => {
                expect_wire(wt, WIRE_LEN)?;
                result = Some(TxnOp::Txn(decode_txn_request_depth(
                    read_len_slice(buf, &mut pos)?,
                    depth + 1,
                )?));
            }
            _ => skip_field(wt, buf, &mut pos)?,
        }
    }
    result.ok_or(ProtoError::MissingOneof("RequestOp.request"))
}

fn decode_txn_request_depth(buf: &[u8], depth: usize) -> Result<TxnRequest, ProtoError> {
    if depth > MAX_PROTO_DEPTH {
        return Err(ProtoError::RecursionLimitExceeded);
    }
    let mut msg = TxnRequest::default();
    let mut pos = 0;
    while pos < buf.len() {
        let (field, wt) = decode_tag(buf, &mut pos)?;
        match field {
            1 => {
                expect_wire(wt, WIRE_LEN)?;
                msg.compares
                    .push(TxnCompare::decode_proto(read_len_slice(buf, &mut pos)?)?);
            }
            2 => {
                expect_wire(wt, WIRE_LEN)?;
                msg.success
                    .push(decode_txn_op(read_len_slice(buf, &mut pos)?, depth + 1)?);
            }
            3 => {
                expect_wire(wt, WIRE_LEN)?;
                msg.failure
                    .push(decode_txn_op(read_len_slice(buf, &mut pos)?, depth + 1)?);
            }
            _ => skip_field(wt, buf, &mut pos)?,
        }
    }
    Ok(msg)
}

impl ProtoMessage for TxnRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        for cmp in &self.compares {
            encode_submsg(1, cmp, true, out);
        }
        for op in &self.success {
            let mut sub = Vec::new();
            encode_txn_op(op, &mut sub);
            encode_bytes_always(2, &sub, out);
        }
        for op in &self.failure {
            let mut sub = Vec::new();
            encode_txn_op(op, &mut sub);
            encode_bytes_always(3, &sub, out);
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        decode_txn_request_depth(buf, 0)
    }
}

fn encode_txn_op_resp(resp: &TxnOpResponse, out: &mut Vec<u8>) {
    match resp {
        TxnOpResponse::Range(r) => encode_submsg(1, r, true, out),
        TxnOpResponse::Put(r) => encode_submsg(2, r, true, out),
        TxnOpResponse::DeleteRange(r) => encode_submsg(3, r, true, out),
        TxnOpResponse::Txn(r) => encode_submsg(4, r, true, out),
    }
}

fn decode_txn_op_resp(buf: &[u8], depth: usize) -> Result<TxnOpResponse, ProtoError> {
    if depth > MAX_PROTO_DEPTH {
        return Err(ProtoError::RecursionLimitExceeded);
    }
    let mut result = None;
    let mut pos = 0;
    while pos < buf.len() {
        let (field, wt) = decode_tag(buf, &mut pos)?;
        match field {
            1 => {
                expect_wire(wt, WIRE_LEN)?;
                result = Some(TxnOpResponse::Range(RangeResponse::decode_proto(
                    read_len_slice(buf, &mut pos)?,
                )?));
            }
            2 => {
                expect_wire(wt, WIRE_LEN)?;
                result = Some(TxnOpResponse::Put(PutResponse::decode_proto(
                    read_len_slice(buf, &mut pos)?,
                )?));
            }
            3 => {
                expect_wire(wt, WIRE_LEN)?;
                result = Some(TxnOpResponse::DeleteRange(
                    DeleteRangeResponse::decode_proto(read_len_slice(buf, &mut pos)?)?,
                ));
            }
            4 => {
                expect_wire(wt, WIRE_LEN)?;
                result = Some(TxnOpResponse::Txn(decode_txn_resp_depth(
                    read_len_slice(buf, &mut pos)?,
                    depth + 1,
                )?));
            }
            _ => skip_field(wt, buf, &mut pos)?,
        }
    }
    result.ok_or(ProtoError::MissingOneof("ResponseOp.response"))
}

fn decode_txn_resp_depth(buf: &[u8], depth: usize) -> Result<TxnResponse, ProtoError> {
    if depth > MAX_PROTO_DEPTH {
        return Err(ProtoError::RecursionLimitExceeded);
    }
    let mut msg = TxnResponse::default();
    let mut pos = 0;
    while pos < buf.len() {
        let (field, wt) = decode_tag(buf, &mut pos)?;
        match field {
            1 => {
                expect_wire(wt, WIRE_LEN)?;
                msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
            }
            2 => {
                expect_wire(wt, WIRE_VARINT)?;
                msg.succeeded = decode_varint(buf, &mut pos)? != 0;
            }
            3 => {
                expect_wire(wt, WIRE_LEN)?;
                msg.responses.push(decode_txn_op_resp(
                    read_len_slice(buf, &mut pos)?,
                    depth + 1,
                )?);
            }
            _ => skip_field(wt, buf, &mut pos)?,
        }
    }
    Ok(msg)
}

impl ProtoMessage for TxnResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        encode_bool_if_true(2, self.succeeded, out);
        for resp in &self.responses {
            let mut sub = Vec::new();
            encode_txn_op_resp(resp, &mut sub);
            encode_bytes_always(3, &sub, out);
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        decode_txn_resp_depth(buf, 0)
    }
}

impl ProtoMessage for CompactRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_u64_if_nonzero(1, self.revision, out);
        encode_bool_if_true(2, self.physical, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.revision = decode_varint(buf, &mut pos)?;
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.physical = decode_varint(buf, &mut pos)? != 0;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for CompactResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for WatchEvent {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        if self.kind == WatchEventKind::Delete {
            encode_u64_always(1, 1, out);
        }
        encode_submsg(2, &self.kv, true, out);
        if let Some(prev) = &self.prev_kv {
            encode_submsg(3, prev, true, out);
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.kind = match decode_varint(buf, &mut pos)? {
                        0 => WatchEventKind::Put,
                        1 => WatchEventKind::Delete,
                        _ => return Err(ProtoError::InvalidWireType(wt)),
                    };
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.kv = KeyValue::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                3 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.prev_kv = Some(KeyValue::decode_proto(read_len_slice(buf, &mut pos)?)?);
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for WatchCreateRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_bytes_if_nonempty(1, &self.key, out);
        encode_bytes_if_nonempty(2, &self.range_end, out);
        encode_u64_if_nonzero(3, self.start_revision, out);
        encode_bool_if_true(4, self.progress_notify, out);
        let filters: &[u8] = match (self.filters.no_put, self.filters.no_delete) {
            (false, false) => &[],
            (true, false) => &[0],
            (false, true) => &[1],
            (true, true) => &[0, 1],
        };
        encode_bytes_if_nonempty(5, filters, out);
        encode_bool_if_true(6, self.prev_kv, out);
        encode_i64_if_nonzero(7, self.watch_id, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.key = read_len_slice(buf, &mut pos)?.to_vec();
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.range_end = read_len_slice(buf, &mut pos)?.to_vec();
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.start_revision = decode_varint(buf, &mut pos)?;
                }
                4 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.progress_notify = decode_varint(buf, &mut pos)? != 0;
                }
                5 => {
                    let mut exclude = |filter| match filter {
                        0 => msg.filters.no_put = true,
                        1 => msg.filters.no_delete = true,
                        _ => {}
                    };
                    if wt == WIRE_LEN {
                        let packed = read_len_slice(buf, &mut pos)?;
                        let mut offset = 0;
                        while offset < packed.len() {
                            exclude(decode_varint(packed, &mut offset)?);
                        }
                    } else {
                        expect_wire(wt, WIRE_VARINT)?;
                        exclude(decode_varint(buf, &mut pos)?);
                    }
                }
                6 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.prev_kv = decode_varint(buf, &mut pos)? != 0;
                }
                7 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.watch_id = decode_varint(buf, &mut pos)?.cast_signed();
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for WatchRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        match self {
            Self::Create(req) => encode_submsg(1, req, true, out),
            Self::Cancel { watch_id } => {
                let mut sub = Vec::new();
                encode_i64_if_nonzero(1, *watch_id, &mut sub);
                encode_bytes_always(2, &sub, out);
            }
            Self::Progress => {
                encode_bytes_always(3, &[], out);
            }
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut result = None;
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    let create = WatchCreateRequest::decode_proto(read_len_slice(buf, &mut pos)?)?;
                    result = Some(Self::Create(create));
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    let sub = read_len_slice(buf, &mut pos)?;
                    let mut sub_pos = 0;
                    let mut watch_id = 0i64;
                    while sub_pos < sub.len() {
                        let (sf, swt) = decode_tag(sub, &mut sub_pos)?;
                        if sf == 1 {
                            expect_wire(swt, WIRE_VARINT)?;
                            watch_id = decode_varint(sub, &mut sub_pos)?.cast_signed();
                        } else {
                            skip_field(swt, sub, &mut sub_pos)?;
                        }
                    }
                    result = Some(Self::Cancel { watch_id });
                }
                3 => {
                    expect_wire(wt, WIRE_LEN)?;
                    let _ = read_len_slice(buf, &mut pos)?;
                    result = Some(Self::Progress);
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        result.ok_or(ProtoError::MissingOneof("WatchRequest.request_union"))
    }
}

impl ProtoMessage for WatchStreamItem {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        encode_i64_if_nonzero(2, self.watch_id, out);
        encode_bool_if_true(3, self.created, out);
        encode_bool_if_true(4, self.canceled, out);
        encode_u64_if_nonzero(5, self.compact_revision, out);
        encode_str_if_nonempty(6, &self.cancel_reason, out);
        for ev in &self.events {
            encode_submsg(11, ev, true, out);
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.watch_id = decode_varint(buf, &mut pos)?.cast_signed();
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.created = decode_varint(buf, &mut pos)? != 0;
                }
                4 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.canceled = decode_varint(buf, &mut pos)? != 0;
                }
                5 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.compact_revision = decode_varint(buf, &mut pos)?;
                }
                6 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.cancel_reason = read_string(buf, &mut pos)?;
                }
                11 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.events
                        .push(WatchEvent::decode_proto(read_len_slice(buf, &mut pos)?)?);
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for LeaseGrantRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_i64_if_nonzero(1, self.ttl, out);
        encode_i64_if_nonzero(2, self.id, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.ttl = decode_varint(buf, &mut pos)?.cast_signed();
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.id = decode_varint(buf, &mut pos)?.cast_signed();
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for LeaseGrantResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        encode_i64_if_nonzero(2, self.id, out);
        encode_i64_if_nonzero(3, self.ttl, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.id = decode_varint(buf, &mut pos)?.cast_signed();
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.ttl = decode_varint(buf, &mut pos)?.cast_signed();
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for LeaseRevokeRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_i64_if_nonzero(1, self.id, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.id = decode_varint(buf, &mut pos)?.cast_signed();
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for LeaseRevokeResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for LeaseKeepAliveRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_i64_if_nonzero(1, self.id, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.id = decode_varint(buf, &mut pos)?.cast_signed();
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for LeaseKeepAliveResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        encode_i64_if_nonzero(2, self.id, out);
        encode_i64_if_nonzero(3, self.ttl, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.id = decode_varint(buf, &mut pos)?.cast_signed();
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.ttl = decode_varint(buf, &mut pos)?.cast_signed();
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for LeaseTimeToLiveRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_i64_if_nonzero(1, self.id, out);
        encode_bool_if_true(2, self.keys, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.id = decode_varint(buf, &mut pos)?.cast_signed();
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.keys = decode_varint(buf, &mut pos)? != 0;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for LeaseTimeToLiveResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        encode_i64_if_nonzero(2, self.id, out);
        encode_i64_if_nonzero(3, self.ttl, out);
        encode_i64_if_nonzero(4, self.granted_ttl, out);
        for k in &self.keys {
            encode_bytes_always(5, k, out);
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.id = decode_varint(buf, &mut pos)?.cast_signed();
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.ttl = decode_varint(buf, &mut pos)?.cast_signed();
                }
                4 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.granted_ttl = decode_varint(buf, &mut pos)?.cast_signed();
                }
                5 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.keys.push(read_len_slice(buf, &mut pos)?.to_vec());
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for ClusterMember {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_u64_if_nonzero(1, self.id, out);
        encode_str_if_nonempty(2, &self.name, out);
        for u in &self.peer_urls {
            encode_str_if_nonempty(3, u, out);
        }
        for u in &self.client_urls {
            encode_str_if_nonempty(4, u, out);
        }
        encode_bool_if_true(5, self.is_learner, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.id = decode_varint(buf, &mut pos)?;
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.name = read_string(buf, &mut pos)?;
                }
                3 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.peer_urls.push(read_string(buf, &mut pos)?);
                }
                4 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.client_urls.push(read_string(buf, &mut pos)?);
                }
                5 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.is_learner = decode_varint(buf, &mut pos)? != 0;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for MemberListRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_bool_if_true(1, self.linearizable, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.linearizable = decode_varint(buf, &mut pos)? != 0;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for MemberListResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        for m in &self.members {
            encode_submsg(2, m, true, out);
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.members
                        .push(ClusterMember::decode_proto(read_len_slice(buf, &mut pos)?)?);
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for MemberAddRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        for u in &self.peer_urls {
            encode_str_if_nonempty(1, u, out);
        }
        encode_bool_if_true(2, self.is_learner, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.peer_urls.push(read_string(buf, &mut pos)?);
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.is_learner = decode_varint(buf, &mut pos)? != 0;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for MemberAddResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        encode_submsg(2, &self.member, true, out);
        for m in &self.members {
            encode_submsg(3, m, true, out);
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.member = ClusterMember::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                3 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.members
                        .push(ClusterMember::decode_proto(read_len_slice(buf, &mut pos)?)?);
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for MemberRemoveRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_u64_if_nonzero(1, self.id, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.id = decode_varint(buf, &mut pos)?;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for MemberRemoveResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        for m in &self.members {
            encode_submsg(2, m, true, out);
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.members
                        .push(ClusterMember::decode_proto(read_len_slice(buf, &mut pos)?)?);
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for MemberPromoteRequest {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_u64_if_nonzero(1, self.id, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.id = decode_varint(buf, &mut pos)?;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for MemberPromoteResponse {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        for m in &self.members {
            encode_submsg(2, m, true, out);
        }
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.members
                        .push(ClusterMember::decode_proto(read_len_slice(buf, &mut pos)?)?);
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for MaintenanceStatus {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        encode_str_if_nonempty(2, &self.version, out);
        encode_i64_if_nonzero(3, self.db_size, out);
        encode_u64_if_nonzero(4, self.leader, out);
        encode_u64_if_nonzero(5, self.raft_index, out);
        encode_u64_if_nonzero(6, self.raft_term, out);
        encode_u64_if_nonzero(7, self.raft_applied_index, out);
        for e in &self.errors {
            encode_str_if_nonempty(8, e, out);
        }
        encode_i64_if_nonzero(9, self.db_size_in_use, out);
        encode_bool_if_true(10, self.is_learner, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.version = read_string(buf, &mut pos)?;
                }
                3 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.db_size = decode_varint(buf, &mut pos)?.cast_signed();
                }
                4 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.leader = decode_varint(buf, &mut pos)?;
                }
                5 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.raft_index = decode_varint(buf, &mut pos)?;
                }
                6 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.raft_term = decode_varint(buf, &mut pos)?;
                }
                7 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.raft_applied_index = decode_varint(buf, &mut pos)?;
                }
                8 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.errors.push(read_string(buf, &mut pos)?);
                }
                9 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.db_size_in_use = decode_varint(buf, &mut pos)?.cast_signed();
                }
                10 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.is_learner = decode_varint(buf, &mut pos)? != 0;
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

impl ProtoMessage for SnapshotChunk {
    fn encode_proto(&self, out: &mut Vec<u8>) {
        encode_submsg(1, &self.header, true, out);
        encode_u64_if_nonzero(2, self.remaining_bytes, out);
        encode_bytes_if_nonempty(3, &self.blob, out);
    }

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut msg = Self::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field, wt) = decode_tag(buf, &mut pos)?;
            match field {
                1 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.header = ResponseHeader::decode_proto(read_len_slice(buf, &mut pos)?)?;
                }
                2 => {
                    expect_wire(wt, WIRE_VARINT)?;
                    msg.remaining_bytes = decode_varint(buf, &mut pos)?;
                }
                3 => {
                    expect_wire(wt, WIRE_LEN)?;
                    msg.blob = read_len_slice(buf, &mut pos)?.to_vec();
                }
                _ => skip_field(wt, buf, &mut pos)?,
            }
        }
        Ok(msg)
    }
}

/// Empty Protobuf request used for `Maintenance/Status` and `Maintenance/Snapshot`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EmptyProtoRequest;

impl ProtoMessage for EmptyProtoRequest {
    fn encode_proto(&self, _out: &mut Vec<u8>) {}

    fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
        let mut pos = 0;
        while pos < buf.len() {
            let (_field, wt) = decode_tag(buf, &mut pos)?;
            skip_field(wt, buf, &mut pos)?;
        }
        Ok(Self)
    }
}
