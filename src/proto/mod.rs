//! Canonical MVCC/RPC types, zero-`protoc` `etcd v3` Protobuf wire codec, 5-byte gRPC HTTP/2
//! framing, and `postcard` fast-path framing for `cho`.

pub mod etcd_wire;
pub mod fast_rpc;
pub mod grpc;
mod native;
pub mod types;

pub use types::{
    ChoFastRequest, ChoFastResponse, ChoWireError, ClusterMember, CompactRequest, CompactResponse,
    CompareOp, CompareTarget, DeleteRangeRequest, DeleteRangeResponse, KeyValue, LeaseGrantRequest,
    LeaseGrantResponse, LeaseKeepAliveRequest, LeaseKeepAliveResponse, LeaseRevokeRequest,
    LeaseRevokeResponse, LeaseTimeToLiveRequest, LeaseTimeToLiveResponse, MaintenanceStatus,
    MemberAddRequest, MemberAddResponse, MemberListRequest, MemberListResponse,
    MemberPromoteRequest, MemberPromoteResponse, MemberRemoveRequest, MemberRemoveResponse,
    PutRequest, PutResponse, RangeOptions, RangeRequest, RangeResponse, ResponseHeader,
    SnapshotChunk, SortOrder, SortTarget, TxnCompare, TxnOp, TxnOpResponse, TxnRequest,
    TxnResponse, WatchCreateRequest, WatchEvent, WatchEventKind, WatchFilters, WatchRequest,
    WatchStreamItem, key_in_range, prefix_range_end,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::etcd_wire::ProtoMessage;
    use crate::proto::fast_rpc::{
        DEFAULT_MAX_FAST_FRAME_BYTES, FastFrameDecoder, decode_fast_frame, encode_fast_frame,
    };
    use crate::proto::grpc::{
        DEFAULT_MAX_GRPC_FRAME_BYTES, EtcdGrpcMethod, GrpcFrameDecoder, GrpcStatus,
        decode_unary_grpc_message, encode_grpc_message, percent_decode_grpc_message,
        percent_encode_grpc_message,
    };

    #[test]
    fn etcd_query_options_survive_forwarding_and_old_postcard_stays_readable() {
        let old = [1, b'k', 0, 1, 0, 0, 0, 1];
        let plain: RangeRequest = postcard::from_bytes(&old).unwrap();
        assert_eq!(postcard::to_stdvec(&plain).unwrap(), old);
        let query = [
            10, 1, b'k', 18, 1, 0, 24, 1, 40, 2, 48, 4, 64, 1, 80, 2, 88, 5, 96, 1, 104, 3,
        ];
        let req = RangeRequest::decode_proto(&query).unwrap();
        assert_eq!(req.to_proto_bytes(), query);
        let fast = ChoFastRequest::Txn(TxnRequest {
            success: vec![TxnOp::Range(req)],
            failure: vec![TxnOp::Range(plain)],
            ..TxnRequest::default()
        });
        let bytes = postcard::to_stdvec(&fast).unwrap();
        assert_eq!(
            postcard::from_bytes::<ChoFastRequest>(&bytes).unwrap(),
            fast
        );
        for unknown in [[40, 3], [48, 5]] {
            assert!(RangeRequest::decode_proto(&unknown).is_err());
        }
    }

    #[test]
    fn watch_filter_packed_and_unpacked_native_round_trip() {
        let old = [1, b'k', 0, 2, 0, 1, 10];
        let plain: WatchCreateRequest = postcard::from_bytes(&old).unwrap();
        assert_eq!(postcard::to_stdvec(&plain).unwrap(), old);
        for filters in [vec![0], vec![1], vec![0, 1]] {
            let mut wire = vec![10, 1, b'k', 42, u8::try_from(filters.len()).unwrap()];
            wire.extend_from_slice(&filters);
            let req = WatchCreateRequest::decode_proto(&wire).unwrap();
            assert_eq!(req.to_proto_bytes(), wire);
            let mut unpacked = vec![10, 1, b'k'];
            for filter in filters {
                unpacked.extend_from_slice(&[40, filter]);
            }
            assert_eq!(WatchCreateRequest::decode_proto(&unpacked).unwrap(), req);
            let native = postcard::to_stdvec(&req).unwrap();
            assert_eq!(
                postcard::from_bytes::<WatchCreateRequest>(&native).unwrap(),
                req
            );
        }
    }

    #[test]
    fn etcd_signed_revisions_and_lease_targets_round_trip() {
        let mut negative = vec![32];
        crate::proto::etcd_wire::encode_varint(u64::MAX, &mut negative);
        assert_eq!(RangeRequest::decode_proto(&negative).unwrap().revision, 0);
        for lease in [0, 7, u64::MAX] {
            let mut bytes = vec![16, 4, 26, 1, b'k', 64];
            crate::proto::etcd_wire::encode_varint(lease, &mut bytes);
            assert_eq!(
                TxnCompare::decode_proto(&bytes).unwrap().to_proto_bytes(),
                bytes
            );
        }
    }

    #[test]
    fn prefix_range_end_matches_etcd_semantics() {
        assert_eq!(prefix_range_end(b"/registry/pods/"), b"/registry/pods0");
        assert_eq!(prefix_range_end(b"ab\xff"), b"ac");
        assert_eq!(prefix_range_end(b"\xff\xff"), vec![0]);
        assert_eq!(prefix_range_end(b""), vec![0]);

        let end = prefix_range_end(b"/registry/pods/");
        assert!(key_in_range(
            b"/registry/pods/default/nginx",
            b"/registry/pods/",
            &end
        ));
        assert!(!key_in_range(
            b"/registry/services/default/kubernetes",
            b"/registry/pods/",
            &end
        ));
        assert!(key_in_range(b"zzz", b"a", &[0]));
    }

    #[test]
    fn etcd_wire_roundtrip_all_messages_including_zero_oneof_cas() {
        let hdr = ResponseHeader {
            cluster_id: 0xC400_1234_5678_9ABC,
            member_id: 1,
            revision: 42,
            raft_term: 7,
        };

        // K8s Create-if-not-exists CAS uses mod_revision == 0 inside Compare oneof!
        let txn_req = TxnRequest {
            compares: vec![
                TxnCompare::mod_revision(
                    b"/registry/pods/default/p1".to_vec(),
                    CompareOp::Equal,
                    0,
                ),
                TxnCompare::value(b"/registry/lock".to_vec(), CompareOp::NotEqual, Vec::new()),
            ],
            success: vec![TxnOp::Put(PutRequest {
                key: b"/registry/pods/default/p1".to_vec(),
                value: b"{\"kind\":\"Pod\"}".to_vec(),
                lease: 99,
                prev_kv: true,
                ignore_value: false,
                ignore_lease: false,
            })],
            failure: vec![TxnOp::Range(RangeRequest::point(
                b"/registry/pods/default/p1".to_vec(),
            ))],
        };
        let framed = encode_grpc_message(&txn_req);
        let decoded: TxnRequest =
            decode_unary_grpc_message(&framed, DEFAULT_MAX_GRPC_FRAME_BYTES).unwrap();
        assert_eq!(decoded, txn_req);

        let txn_resp = TxnResponse {
            header: hdr,
            succeeded: true,
            responses: vec![TxnOpResponse::Put(PutResponse {
                header: hdr,
                prev_kv: None,
            })],
        };
        let resp_bytes = txn_resp.to_proto_bytes();
        assert_eq!(TxnResponse::decode_proto(&resp_bytes).unwrap(), txn_resp);

        // Watch stream framing across split chunks
        let w_req1 = WatchRequest::Create(WatchCreateRequest {
            key: b"/registry/".to_vec(),
            range_end: prefix_range_end(b"/registry/"),
            start_revision: 10,
            progress_notify: true,
            filters: crate::proto::WatchFilters::default(),
            prev_kv: true,
            watch_id: 5,
        });
        let w_req2 = WatchRequest::Progress;
        let w_req3 = WatchRequest::Cancel { watch_id: 5 };

        let mut combined = Vec::new();
        combined.extend_from_slice(&encode_grpc_message(&w_req1));
        combined.extend_from_slice(&encode_grpc_message(&w_req2));
        combined.extend_from_slice(&encode_grpc_message(&w_req3));

        let mut dec = GrpcFrameDecoder::new(DEFAULT_MAX_GRPC_FRAME_BYTES);
        for byte in combined.chunks(3) {
            dec.push_chunk(byte);
        }
        assert_eq!(dec.next_message::<WatchRequest>().unwrap(), Some(w_req1));
        assert_eq!(dec.next_message::<WatchRequest>().unwrap(), Some(w_req2));
        assert_eq!(dec.next_message::<WatchRequest>().unwrap(), Some(w_req3));
        assert_eq!(dec.next_message::<WatchRequest>().unwrap(), None);
        assert!(dec.is_empty());

        // Lease, Cluster, Maintenance messages
        let ttl_resp = LeaseTimeToLiveResponse {
            header: hdr,
            id: 777,
            ttl: 25,
            granted_ttl: 30,
            keys: vec![b"k1".to_vec(), b"k2".to_vec()],
        };
        assert_eq!(
            LeaseTimeToLiveResponse::decode_proto(&ttl_resp.to_proto_bytes()).unwrap(),
            ttl_resp
        );

        let status = MaintenanceStatus {
            header: hdr,
            version: "0.1.0".to_owned(),
            db_size: 65536,
            leader: 1,
            raft_index: 120,
            raft_term: 7,
            raft_applied_index: 120,
            errors: Vec::new(),
            db_size_in_use: 32768,
            is_learner: false,
        };
        assert_eq!(
            MaintenanceStatus::decode_proto(&status.to_proto_bytes()).unwrap(),
            status
        );
    }

    #[test]
    fn grpc_routes_and_percent_encoding_roundtrip() {
        let all = [
            EtcdGrpcMethod::KvRange,
            EtcdGrpcMethod::KvPut,
            EtcdGrpcMethod::KvDeleteRange,
            EtcdGrpcMethod::KvTxn,
            EtcdGrpcMethod::KvCompact,
            EtcdGrpcMethod::Watch,
            EtcdGrpcMethod::LeaseGrant,
            EtcdGrpcMethod::LeaseRevoke,
            EtcdGrpcMethod::LeaseKeepAlive,
            EtcdGrpcMethod::LeaseTimeToLive,
            EtcdGrpcMethod::ClusterMemberList,
            EtcdGrpcMethod::ClusterMemberAdd,
            EtcdGrpcMethod::ClusterMemberRemove,
            EtcdGrpcMethod::ClusterMemberPromote,
            EtcdGrpcMethod::MaintenanceStatus,
            EtcdGrpcMethod::MaintenanceSnapshot,
        ];
        for m in all {
            assert_eq!(EtcdGrpcMethod::from_path(m.path()), Some(m));
        }
        let msg = "etcdserver: mvcc: required revision has been compacted (100%)";
        let enc = percent_encode_grpc_message(msg);
        assert_eq!(percent_decode_grpc_message(&enc), msg);
        assert_eq!(GrpcStatus::OutOfRange.as_str(), "11");
    }

    #[test]
    fn grpc_encodes_payloads_in_place_with_canonical_submessage_lengths() {
        use crate::proto::etcd_wire::{ProtoError, encode_varint};
        use crate::proto::grpc::{GRPC_HEADER_LEN, encode_grpc_raw_frame};

        struct Framed(RangeResponse);
        impl ProtoMessage for Framed {
            fn encode_proto(&self, out: &mut Vec<u8>) {
                assert_eq!(out, &[0; GRPC_HEADER_LEN]);
                self.0.encode_proto(out);
            }

            fn decode_proto(buf: &[u8]) -> Result<Self, ProtoError> {
                RangeResponse::decode_proto(buf).map(Self)
            }
        }

        let mut expected = vec![10, 0];
        let mut message = RangeResponse::default();
        for length in [0, 1, 125, 126, 127, 128, 16_380, 16_381, 16_382, 131_072] {
            let kv = KeyValue {
                value: vec![0xab; length],
                ..Default::default()
            };
            let encoded = kv.to_proto_bytes();
            expected.push(18);
            encode_varint(encoded.len() as u64, &mut expected);
            expected.extend(encoded);
            message.kvs.push(kv);
        }
        let wire = encode_grpc_message(&Framed(message.clone()));
        assert_eq!(wire, encode_grpc_raw_frame(&expected));
        assert_eq!(
            decode_unary_grpc_message::<RangeResponse>(&wire, DEFAULT_MAX_GRPC_FRAME_BYTES)
                .unwrap(),
            message
        );
    }

    #[test]
    fn bulk_put_keeps_the_wire_format_and_emits_the_value_in_one_slice() {
        struct LongestSlice(usize);
        impl Extend<u8> for LongestSlice {
            fn extend<I: IntoIterator<Item = u8>>(&mut self, bytes: I) {
                self.0 = self.0.max(bytes.into_iter().count());
            }
        }
        let put = PutRequest::new(b"k", vec![0xab; 4096]);
        let mut expected = vec![1, b'k', 0x80, 0x20];
        expected.extend_from_slice(&put.value);
        expected.extend_from_slice(&[0; 4]);
        assert_eq!(postcard::from_bytes::<PutRequest>(&expected).unwrap(), put);
        let frame = encode_fast_frame(&put, expected.len()).unwrap();
        assert_eq!(&frame[fast_rpc::FAST_HEADER_LEN..], expected);
        assert!(encode_fast_frame(&put, expected.len() - 1).is_err());
        let longest = postcard::to_extend(&put, LongestSlice(0)).unwrap();
        assert_eq!(longest.0, put.value.len());
    }

    #[test]
    fn postcard_fast_frame_roundtrip_and_stream_decoder() {
        let req = ChoFastRequest::Put(PutRequest::new(b"/k".to_vec(), b"v".to_vec()));
        let frame = encode_fast_frame(&req, DEFAULT_MAX_FAST_FRAME_BYTES).unwrap();
        let decoded: ChoFastRequest =
            decode_fast_frame(&frame, DEFAULT_MAX_FAST_FRAME_BYTES).unwrap();
        assert_eq!(decoded, req);

        let item = ChoFastResponse::WatchItem(WatchStreamItem {
            watch_id: 1,
            created: true,
            ..WatchStreamItem::default()
        });
        let f2 = encode_fast_frame(&item, DEFAULT_MAX_FAST_FRAME_BYTES).unwrap();
        let mut sdec = FastFrameDecoder::new(DEFAULT_MAX_FAST_FRAME_BYTES);
        sdec.push_chunk(&f2[..5]);
        assert!(sdec.next_frame::<ChoFastResponse>().unwrap().is_none());
        sdec.push_chunk(&f2[5..]);
        assert_eq!(sdec.next_frame::<ChoFastResponse>().unwrap(), Some(item));
    }
}
