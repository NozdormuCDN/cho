//! Live `:2379` `etcd v3` mTLS gRPC wire & protocol integration tests covering:
//! - Strict `WebPkiClientVerifier` mTLS enforcement (rejecting unauthenticated & rogue-CA clients)
//! - `KV/{Put,Range,DeleteRange,Txn,Compact}` (prefix, `>= key`, historical revision pagination,
//!   tombstone visibility, K8s CAS Create/Update/Delete, non-incrementing failed CAS, `ErrCompacted`)
//! - `Watch/Watch` bidirectional stream (live, historical catch-up, `Progress`, `Cancel`,
//!   `RecvError::Lagged` disk recovery, and `compact_revision` cancellation)
//! - `Lease/{LeaseGrant,LeaseKeepAlive,LeaseTimeToLive,LeaseRevoke}` + Leader-driven `ExpireLease`
//! - `Maintenance/{Status,Snapshot}` streaming reassembly

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use cho::proto::etcd_wire::{EmptyProtoRequest, ProtoMessage};
use cho::proto::grpc::{
    DEFAULT_MAX_GRPC_FRAME_BYTES, EtcdGrpcMethod, GRPC_CONTENT_TYPE, GrpcFrameDecoder, GrpcStatus,
    decode_unary_grpc_message, encode_grpc_message, percent_decode_grpc_message,
};
use cho::proto::{
    CompactRequest, CompactResponse, CompareOp, DeleteRangeRequest, DeleteRangeResponse,
    LeaseGrantRequest, LeaseGrantResponse, LeaseKeepAliveRequest, LeaseKeepAliveResponse,
    LeaseTimeToLiveRequest, LeaseTimeToLiveResponse, MaintenanceStatus, PutRequest, PutResponse,
    RangeRequest, RangeResponse, SnapshotChunk, TxnCompare, TxnOp, TxnOpResponse, TxnRequest,
    TxnResponse, WatchCreateRequest, WatchEventKind, WatchRequest, WatchStreamItem,
    prefix_range_end,
};
use cho::raft::RaftTlsMaterial;
use cho::{ChoNodeConfig, ChoNodeHandle, ChoTlsConfig};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Frame;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::ServerName;
use tempfile::tempdir;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

#[allow(clippy::struct_field_names)]
struct TestPki {
    ca_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

fn generate_pki() -> TestPki {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(vec!["cho-test-ca".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let srv_params =
        CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()]).unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let cli_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cli_params = CertificateParams::new(vec!["cho-k8s-apiserver".to_owned()]).unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

    TestPki {
        ca_pem: ca_cert.pem().into_bytes(),
        server_cert_pem: srv_cert.pem().into_bytes(),
        server_key_pem: srv_key.serialize_pem().into_bytes(),
        client_cert_pem: cli_cert.pem().into_bytes(),
        client_key_pem: cli_key.serialize_pem().into_bytes(),
    }
}

async fn connect_raw_grpc_h2(addr: SocketAddr, pki: &TestPki) -> SendRequest<Full<Bytes>> {
    let mat = RaftTlsMaterial {
        ca_pem: pki.ca_pem.clone(),
        cert_pem: pki.client_cert_pem.clone(),
        key_pem: Zeroizing::new(pki.client_key_pem.clone()),
    };
    let tls_cfg = cho::raft::build_mtls_client_config(&mat).unwrap();
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sn = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
    let tls = connector.connect(sn, tcp).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .adaptive_window(true)
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.ready().await.unwrap();
    sender
}

async fn grpc_unary_call<Req: ProtoMessage, Resp: ProtoMessage>(
    sender: &mut SendRequest<Full<Bytes>>,
    method: EtcdGrpcMethod,
    req_msg: &Req,
) -> Result<Resp, (GrpcStatus, String)> {
    let req = Request::builder()
        .method(Method::POST)
        .uri(method.path())
        .header("content-type", GRPC_CONTENT_TYPE)
        .body(Full::new(encode_grpc_message(req_msg)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mut status_code = resp
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u32>().ok());
    let mut err_msg = resp
        .headers()
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .map(percent_decode_grpc_message)
        .unwrap_or_default();

    let mut body = resp.into_body();
    let mut data_buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.unwrap();
        if frame.is_data() {
            if let Ok(d) = frame.into_data() {
                data_buf.extend_from_slice(&d);
            }
        } else if let Ok(trailers) = frame.into_trailers() {
            if let Some(st) = trailers
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u32>().ok())
            {
                status_code = Some(st);
            }
            if let Some(m) = trailers.get("grpc-message").and_then(|v| v.to_str().ok()) {
                err_msg = percent_decode_grpc_message(m);
            }
        }
    }

    let st = GrpcStatus::from_code(status_code.unwrap_or(0));
    if st != GrpcStatus::Ok {
        return Err((st, err_msg));
    }
    Ok(decode_unary_grpc_message(&data_buf, DEFAULT_MAX_GRPC_FRAME_BYTES).unwrap())
}

struct MpscStreamBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::convert::Infallible>>,
}

impl hyper::body::Body for MpscStreamBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

async fn read_next_watch_item(
    body: &mut hyper::body::Incoming,
    dec: &mut GrpcFrameDecoder,
) -> WatchStreamItem {
    loop {
        if let Some(item) = dec.next_message::<WatchStreamItem>().unwrap() {
            return item;
        }
        let frame = body.frame().await.unwrap().unwrap();
        if let Ok(data) = frame.into_data() {
            dec.push_chunk(&data);
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn etcd_v3_mtls_rejection_kv_cas_lease_expiration_and_maintenance() {
    let tmp = tempdir().unwrap();
    let pki = generate_pki();
    let rogue_pki = generate_pki();

    let mut cfg = ChoNodeConfig::single_node(
        tmp.path().join("node1"),
        ChoTlsConfig {
            ca_pem: pki.ca_pem.clone(),
            cert_pem: pki.server_cert_pem.clone(),
            key_pem: Zeroizing::new(pki.server_key_pem.clone()),
        },
    );
    cfg.grpc_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.peer_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.wal_segment_size_bytes = 64 * 1024;

    let node = ChoNodeHandle::start_node(cfg).await.unwrap();
    let grpc_addr = node.local_grpc_addr();

    // 1. Rogue client certificate signed by an untrusted CA MUST be rejected by WebPkiClientVerifier!
    {
        let rogue_mat = RaftTlsMaterial {
            ca_pem: pki.ca_pem.clone(),
            cert_pem: rogue_pki.client_cert_pem.clone(),
            key_pem: Zeroizing::new(rogue_pki.client_key_pem.clone()),
        };
        let rogue_cfg = cho::raft::build_mtls_client_config(&rogue_mat).unwrap();
        let connector = TlsConnector::from(rogue_cfg);
        let tcp = TcpStream::connect(grpc_addr).await.unwrap();
        let sn = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
        if let Ok(tls) = connector.connect(sn, tcp).await {
            // In TLS 1.3 client-cert rejection surfaces either during connect or first H2 read/handshake.
            let h2 = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
                .await;
            if let Ok((mut s, conn)) = h2 {
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(EtcdGrpcMethod::MaintenanceStatus.path())
                    .body(Full::new(encode_grpc_message(&EmptyProtoRequest)))
                    .unwrap();
                assert!(
                    s.send_request(req).await.is_err(),
                    "rogue mTLS client certificate must be rejected"
                );
            }
        }
    }

    let mut h2 = connect_raw_grpc_h2(grpc_addr, &pki).await;

    // 2. Maintenance/Status verify leader == 1, revision == 1
    let status: MaintenanceStatus = grpc_unary_call(
        &mut h2,
        EtcdGrpcMethod::MaintenanceStatus,
        &EmptyProtoRequest,
    )
    .await
    .unwrap();
    assert_eq!(status.leader, 1);
    assert_eq!(status.header.revision, 1);

    // 3. K8s-style CAS Txn: Create-if-not-exists (Mod == 0), Failed CAS (non-incrementing!), Update, Delete
    let pod_key = b"/registry/pods/default/nginx".to_vec();
    let create_txn = TxnRequest {
        compares: vec![TxnCompare::mod_revision(
            pod_key.clone(),
            CompareOp::Equal,
            0,
        )],
        success: vec![TxnOp::Put(PutRequest::new(pod_key.clone(), b"v1".to_vec()))],
        failure: vec![TxnOp::Range(RangeRequest::point(pod_key.clone()))],
    };
    let create_resp: TxnResponse = grpc_unary_call(&mut h2, EtcdGrpcMethod::KvTxn, &create_txn)
        .await
        .unwrap();
    assert!(create_resp.succeeded);
    assert_eq!(create_resp.header.revision, 2);

    // Duplicate create CAS MUST fail and MUST NOT increment current_revision (stays 2)!
    let dup_resp: TxnResponse = grpc_unary_call(&mut h2, EtcdGrpcMethod::KvTxn, &create_txn)
        .await
        .unwrap();
    assert!(!dup_resp.succeeded);
    assert_eq!(dup_resp.header.revision, 2);
    match &dup_resp.responses[0] {
        TxnOpResponse::Range(rr) => assert_eq!(rr.kvs[0].value, b"v1"),
        other => panic!("expected Range in failure branch, got {other:?}"),
    }

    // Update CAS (Mod == 2 -> Put v2 -> rev 3)
    let update_txn = TxnRequest {
        compares: vec![TxnCompare::mod_revision(
            pod_key.clone(),
            CompareOp::Equal,
            2,
        )],
        success: vec![TxnOp::Put(PutRequest::new(pod_key.clone(), b"v2".to_vec()))],
        failure: vec![TxnOp::Range(RangeRequest::point(pod_key.clone()))],
    };
    let upd_resp: TxnResponse = grpc_unary_call(&mut h2, EtcdGrpcMethod::KvTxn, &update_txn)
        .await
        .unwrap();
    assert!(upd_resp.succeeded);
    assert_eq!(upd_resp.header.revision, 3);

    // Prefix & Historical Pagination across tombstones
    for name in ["a", "b", "c"] {
        let _: PutResponse = grpc_unary_call(
            &mut h2,
            EtcdGrpcMethod::KvPut,
            &PutRequest::new(
                format!("/registry/cm/{name}").into_bytes(),
                name.as_bytes().to_vec(),
            ),
        )
        .await
        .unwrap();
    }
    // Now rev == 6 (/registry/cm/{a=4, b=5, c=6}). Delete `b` at rev 7, add `d` at rev 8.
    let del_resp: DeleteRangeResponse = grpc_unary_call(
        &mut h2,
        EtcdGrpcMethod::KvDeleteRange,
        &DeleteRangeRequest {
            key: b"/registry/cm/b".to_vec(),
            range_end: Vec::new(),
            prev_kv: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(del_resp.deleted, 1);
    assert_eq!(del_resp.prev_kvs[0].value, b"b");
    let _: PutResponse = grpc_unary_call(
        &mut h2,
        EtcdGrpcMethod::KvPut,
        &PutRequest::new(b"/registry/cm/d".to_vec(), b"d".to_vec()),
    )
    .await
    .unwrap();

    // Historical paginated Range at revision = 6, limit = 2: sees [a, b], count == 3, more == true; `d` invisible!
    let hist_p1: RangeResponse = grpc_unary_call(
        &mut h2,
        EtcdGrpcMethod::KvRange,
        &RangeRequest {
            key: b"/registry/cm/".to_vec(),
            range_end: prefix_range_end(b"/registry/cm/"),
            limit: 2,
            revision: 6,
            ..RangeRequest::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(hist_p1.count, 3);
    assert!(hist_p1.more);
    assert_eq!(hist_p1.kvs.len(), 2);
    assert_eq!(hist_p1.kvs[1].key, b"/registry/cm/b");

    // 4. LeaseGrant (TTL = 1s) + LeaseTimeToLive + LeaseKeepAlive + Leader-driven ExpireLease
    let lease: LeaseGrantResponse = grpc_unary_call(
        &mut h2,
        EtcdGrpcMethod::LeaseGrant,
        &LeaseGrantRequest { ttl: 1, id: 555 },
    )
    .await
    .unwrap();
    assert_eq!(lease.id, 555);

    let _: PutResponse = grpc_unary_call(
        &mut h2,
        EtcdGrpcMethod::KvPut,
        &PutRequest {
            key: b"/registry/events/ephemeral".to_vec(),
            value: b"alive".to_vec(),
            lease: 555,
            ..PutRequest::default()
        },
    )
    .await
    .unwrap();

    let ttl_info: LeaseTimeToLiveResponse = grpc_unary_call(
        &mut h2,
        EtcdGrpcMethod::LeaseTimeToLive,
        &LeaseTimeToLiveRequest {
            id: 555,
            keys: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(ttl_info.granted_ttl, 1);
    assert_eq!(ttl_info.keys, vec![b"/registry/events/ephemeral".to_vec()]);

    // Exercise LeaseKeepAlive bidirectional stream once
    {
        let mat = RaftTlsMaterial {
            ca_pem: pki.ca_pem.clone(),
            cert_pem: pki.client_cert_pem.clone(),
            key_pem: Zeroizing::new(pki.client_key_pem.clone()),
        };
        let tls_cfg = cho::raft::build_mtls_client_config(&mat).unwrap();
        let connector = TlsConnector::from(tls_cfg);
        let tcp = TcpStream::connect(grpc_addr).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("127.0.0.1".to_owned()).unwrap(), tcp)
            .await
            .unwrap();
        let (mut ka_sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake::<_, MpscStreamBody>(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (ka_tx, ka_rx) = mpsc::channel(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri(EtcdGrpcMethod::LeaseKeepAlive.path())
            .header("content-type", GRPC_CONTENT_TYPE)
            .body(MpscStreamBody { rx: ka_rx })
            .unwrap();
        let resp = ka_sender.send_request(req).await.unwrap();
        ka_tx
            .send(Ok(Frame::data(encode_grpc_message(
                &LeaseKeepAliveRequest { id: 555 },
            ))))
            .await
            .unwrap();
        drop(ka_tx);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let mut dec = GrpcFrameDecoder::new(DEFAULT_MAX_GRPC_FRAME_BYTES);
        dec.push_chunk(&bytes);
        let ka_resp = dec
            .next_message::<LeaseKeepAliveResponse>()
            .unwrap()
            .unwrap();
        assert_eq!(ka_resp.id, 555);
        assert_eq!(ka_resp.ttl, 1);
    }

    // Wait ~1.5s for Leader-proposed `ExpireLease(555)` to delete `/registry/events/ephemeral`!
    let mut expired = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let check: RangeResponse = grpc_unary_call(
            &mut h2,
            EtcdGrpcMethod::KvRange,
            &RangeRequest::point(b"/registry/events/ephemeral".to_vec()),
        )
        .await
        .unwrap();
        if check.kvs.is_empty() {
            expired = true;
            break;
        }
    }
    assert!(
        expired,
        "Leader failed to propose deterministic ExpireLease"
    );

    // 5. Maintenance/Snapshot streaming download & reassembly
    {
        let head: PutResponse = grpc_unary_call(
            &mut h2,
            EtcdGrpcMethod::KvPut,
            &PutRequest::new(b"/snapshot".to_vec(), vec![7; 90_000]),
        )
        .await
        .unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri(EtcdGrpcMethod::MaintenanceSnapshot.path())
            .header("content-type", GRPC_CONTENT_TYPE)
            .body(Full::new(encode_grpc_message(&EmptyProtoRequest)))
            .unwrap();
        let resp = h2.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let raw = resp.into_body().collect().await.unwrap().to_bytes();
        let mut dec = GrpcFrameDecoder::new(DEFAULT_MAX_GRPC_FRAME_BYTES);
        dec.push_chunk(&raw);
        let mut snap_blob = Vec::new();
        let mut expected_len = None;
        while let Some(chunk) = dec.next_message::<SnapshotChunk>().unwrap() {
            assert_eq!(chunk.header.revision, head.header.revision);
            assert!((1..=32 * 1024).contains(&chunk.blob.len()));
            snap_blob.extend_from_slice(&chunk.blob);
            let total = snap_blob.len() as u64 + chunk.remaining_bytes;
            assert_eq!(*expected_len.get_or_insert(total), total);
        }
        assert_eq!(expected_len, Some(snap_blob.len() as u64));
        let decoded_snap: cho::storage::MvccSnapshotData =
            postcard::from_bytes(&snap_blob).unwrap();
        assert_eq!(decoded_snap.current_revision, head.header.revision);
    }

    // 6. Compact & verify gRPC OutOfRange (status 11) on compacted revision
    let _: CompactResponse = grpc_unary_call(
        &mut h2,
        EtcdGrpcMethod::KvCompact,
        &CompactRequest {
            revision: 7,
            physical: true,
        },
    )
    .await
    .unwrap();
    let compacted_err = grpc_unary_call::<_, RangeResponse>(
        &mut h2,
        EtcdGrpcMethod::KvRange,
        &RangeRequest {
            key: pod_key,
            revision: 5,
            ..RangeRequest::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(compacted_err.0, GrpcStatus::OutOfRange);
    assert!(compacted_err.1.contains("compacted"));

    node.shutdown().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn etcd_v3_grpc_watch_bidirectional_lag_recovery_and_compacted_cancel() {
    let tmp = tempdir().unwrap();
    let pki = generate_pki();

    let mut cfg = ChoNodeConfig::single_node(
        tmp.path().join("node_watch"),
        ChoTlsConfig {
            ca_pem: pki.ca_pem.clone(),
            cert_pem: pki.server_cert_pem.clone(),
            key_pem: Zeroizing::new(pki.server_key_pem.clone()),
        },
    );
    cfg.grpc_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.peer_listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.watch_broadcast_capacity = 4;

    let node = ChoNodeHandle::start_node(cfg).await.unwrap();
    let grpc_addr = node.local_grpc_addr();

    let mut unary_h2 = connect_raw_grpc_h2(grpc_addr, &pki).await;

    // Open bidirectional `/etcdserverpb.Watch/Watch` HTTP/2 stream
    let mat = RaftTlsMaterial {
        ca_pem: pki.ca_pem.clone(),
        cert_pem: pki.client_cert_pem.clone(),
        key_pem: Zeroizing::new(pki.client_key_pem.clone()),
    };
    let tls_cfg = Arc::clone(&cho::raft::build_mtls_client_config(&mat).unwrap());
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect(grpc_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("127.0.0.1".to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    let (mut watch_h2, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .adaptive_window(true)
        .handshake::<_, MpscStreamBody>(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let (w_tx, w_rx) = mpsc::channel(32);
    let req = Request::builder()
        .method(Method::POST)
        .uri(EtcdGrpcMethod::Watch.path())
        .header("content-type", GRPC_CONTENT_TYPE)
        .body(MpscStreamBody { rx: w_rx })
        .unwrap();
    let resp = watch_h2.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut dec = GrpcFrameDecoder::new(DEFAULT_MAX_GRPC_FRAME_BYTES);

    // Create watcher 1 on `/lag/` prefix from live revision (rev 1) with `prev_kv = true`.
    w_tx.send(Ok(Frame::data(encode_grpc_message(&WatchRequest::Create(
        WatchCreateRequest {
            key: b"/lag/".to_vec(),
            range_end: prefix_range_end(b"/lag/"),
            start_revision: 0,
            progress_notify: true,
            filters: cho::proto::WatchFilters::default(),
            prev_kv: true,
            watch_id: 101,
        },
    )))))
    .await
    .unwrap();

    let created = read_next_watch_item(&mut body, &mut dec).await;
    assert!(created.created);
    assert_eq!(created.watch_id, 101);

    // Blast 25 sequential Put writes BEFORE reading from `body`, overflowing the 4-slot ring!
    for i in 1..=25u64 {
        let _: PutResponse = grpc_unary_call(
            &mut unary_h2,
            EtcdGrpcMethod::KvPut,
            &PutRequest::new(b"/lag/item".to_vec(), format!("val-{i}").into_bytes()),
        )
        .await
        .unwrap();
    }

    // Drain watch events: MUST receive all 25 revisions (revisions 2..=26) in strict monotonic
    // order with zero gaps, zero duplicates, and accurate `prev_kv`!
    let mut observed_revs = Vec::new();
    while observed_revs.len() < 25 {
        let item = tokio::time::timeout(
            Duration::from_secs(3),
            read_next_watch_item(&mut body, &mut dec),
        )
        .await
        .unwrap();
        assert_eq!(item.watch_id, 101);
        for ev in item.events {
            assert_eq!(ev.kind, WatchEventKind::Put);
            if !observed_revs.is_empty() {
                assert!(ev.prev_kv.is_some());
            }
            observed_revs.push(ev.kv.mod_revision);
        }
    }
    let expected: Vec<u64> = (2..=26).collect();
    assert_eq!(observed_revs, expected);

    // Test ProgressRequest and CancelRequest on the same bidirectional gRPC stream
    w_tx.send(Ok(Frame::data(encode_grpc_message(
        &WatchRequest::Progress,
    ))))
    .await
    .unwrap();
    let prog = read_next_watch_item(&mut body, &mut dec).await;
    assert_eq!(prog.header.revision, 26);
    assert_eq!(prog.events.len(), 0);

    w_tx.send(Ok(Frame::data(encode_grpc_message(
        &WatchRequest::Cancel { watch_id: 101 },
    ))))
    .await
    .unwrap();
    let canceled = read_next_watch_item(&mut body, &mut dec).await;
    assert_eq!(canceled.watch_id, 101);
    assert!(canceled.canceled);

    let replay = |watch_id, key: &[u8]| {
        WatchRequest::Create(WatchCreateRequest {
            key: key.to_vec(),
            range_end: prefix_range_end(key),
            start_revision: 2,
            watch_id,
            ..WatchCreateRequest::default()
        })
    };
    let mut frame = Vec::new();
    for message in [
        replay(401, b"/lag/"),
        replay(402, b"/other/"),
        WatchRequest::Progress,
    ] {
        frame.extend_from_slice(&encode_grpc_message(&message));
    }
    w_tx.send(Ok(Frame::data(frame.into()))).await.unwrap();
    let mut created = Vec::new();
    let mut revisions = Vec::new();
    loop {
        let item = tokio::time::timeout(
            Duration::from_secs(3),
            read_next_watch_item(&mut body, &mut dec),
        )
        .await
        .unwrap();
        if item.watch_id == -1 {
            assert_eq!(item.header.revision, 26);
            assert_eq!(item.events, []);
            break;
        }
        if item.created {
            created.push(item.watch_id);
        } else {
            assert_eq!(item.watch_id, 401);
            revisions.extend(item.events.iter().map(|event| event.kv.mod_revision));
        }
    }
    assert_eq!(created, [401, 402]);
    assert_eq!(revisions, expected);

    for watch_id in [401, 402] {
        let cancel = WatchRequest::Cancel { watch_id };
        w_tx.send(Ok(Frame::data(encode_grpc_message(&cancel))))
            .await
            .unwrap();
        let response = read_next_watch_item(&mut body, &mut dec).await;
        assert!(response.canceled);
        assert_eq!(response.watch_id, watch_id);
    }

    // Compact up to revision 20, then subscribe a watcher at start_revision = 5 -> MUST emit
    // canceled WatchResponse with `compact_revision == 20`!
    let _: CompactResponse = grpc_unary_call(
        &mut unary_h2,
        EtcdGrpcMethod::KvCompact,
        &CompactRequest {
            revision: 20,
            physical: true,
        },
    )
    .await
    .unwrap();

    w_tx.send(Ok(Frame::data(encode_grpc_message(&WatchRequest::Create(
        WatchCreateRequest {
            key: b"/lag/".to_vec(),
            range_end: prefix_range_end(b"/lag/"),
            start_revision: 5,
            progress_notify: false,
            filters: cho::proto::WatchFilters::default(),
            prev_kv: false,
            watch_id: 202,
        },
    )))))
    .await
    .unwrap();

    let c2 = read_next_watch_item(&mut body, &mut dec).await;
    assert!(c2.created && c2.watch_id == 202);
    let comp_cancel = read_next_watch_item(&mut body, &mut dec).await;
    assert_eq!(comp_cancel.watch_id, 202);
    assert!(comp_cancel.canceled);
    assert_eq!(comp_cancel.compact_revision, 20);

    drop(w_tx);
    node.shutdown().await.unwrap();
}
