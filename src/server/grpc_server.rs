//! `:2379` mTLS HTTP/2 server serving both `etcd v3` gRPC (`/etcdserverpb.*` with 5-byte
//! length-prefixed Protobuf frames and HTTP/2 trailers) and `cho` native `postcard` fast-path RPCs
//! (`/cho.v1.Fast/{Call,Watch}`), strictly enforcing client certificates via `WebPkiClientVerifier`.

use std::collections::HashMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::proto::etcd_wire::{EmptyProtoRequest, ProtoMessage};
use crate::proto::fast_rpc::{
    DEFAULT_MAX_FAST_FRAME_BYTES, FAST_RPC_CALL_PATH, FAST_RPC_WATCH_PATH, decode_fast_frame,
    encode_fast_frame,
};
use crate::proto::grpc::{
    DEFAULT_MAX_GRPC_FRAME_BYTES, EtcdGrpcMethod, GRPC_CONTENT_TYPE, GrpcFrameDecoder, GrpcStatus,
    build_grpc_trailers, decode_unary_grpc_message, encode_grpc_message, map_wire_error_to_grpc,
};
use crate::proto::{
    ChoFastRequest, ChoFastResponse, CompactRequest, DeleteRangeRequest, LeaseGrantRequest,
    LeaseKeepAliveRequest, LeaseRevokeRequest, LeaseTimeToLiveRequest, MemberAddRequest,
    MemberListRequest, MemberPromoteRequest, MemberRemoveRequest, PutRequest, RangeRequest,
    SnapshotChunk, TxnRequest, WatchRequest, WatchStreamItem,
};
use crate::raft::{RaftNode, RaftTlsMaterial, build_mtls_server_config};
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_rustls::TlsAcceptor;

use crate::server::config::ChoError;

/// Streaming HTTP/2 response body yielding both `DATA` frames and gRPC `HEADERS` trailers.
pub(crate) struct FrameChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
}

impl FrameChannelBody {
    fn new(rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>) -> Self {
        Self { rx }
    }

    fn single_bytes(payload: Bytes) -> Self {
        let (tx, rx) = mpsc::channel(1);
        let _ = tx.try_send(Ok(Frame::data(payload)));
        Self { rx }
    }

    fn empty() -> Self {
        let (_tx, rx) = mpsc::channel(1);
        Self { rx }
    }
}

impl Body for FrameChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

/// Spawns the `:2379` mTLS HTTP/2 client listener enforcing `WebPkiClientVerifier`.
///
/// # Errors
///
/// Returns [`ChoError`] if building the mTLS server config fails.
pub(crate) fn spawn_client_mtls_server(
    listener: TcpListener,
    tls: &RaftTlsMaterial,
    raft: Arc<RaftNode>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, ChoError> {
    let server_cfg = build_mtls_server_config(tls)?;
    let acceptor = TlsAcceptor::from(server_cfg);

    let handle = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = conns.join_next(), if !conns.is_empty() => {}
                accept_res = listener.accept() => {
                    let Ok((tcp, _addr)) = accept_res else {
                        continue;
                    };
                    let _ = tcp.set_nodelay(true);
                    let acceptor_c = acceptor.clone();
                    let raft_c = Arc::clone(&raft);
                    let mut conn_shutdown = shutdown_rx.clone();
                    let req_shutdown = shutdown_rx.clone();
                    conns.spawn(async move {
                        let Ok(tls_stream) = acceptor_c.accept(tcp).await else {
                            return;
                        };
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let raft_req = Arc::clone(&raft_c);
                            let sh = req_shutdown.clone();
                            async move { route_client_h2_request(raft_req, req, sh).await }
                        });
                        let conn_fut = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .adaptive_window(true)
                            .serve_connection(TokioIo::new(tls_stream), svc);
                        tokio::select! {
                            _ = conn_shutdown.changed() => {}
                            _ = conn_fut => {}
                        }
                    });
                }
            }
        }
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    });
    Ok(handle)
}

async fn route_client_h2_request(
    raft: Arc<RaftNode>,
    req: Request<Incoming>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<Response<FrameChannelBody>, Infallible> {
    if req.method() != Method::POST {
        let mut resp = Response::new(FrameChannelBody::empty());
        *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        return Ok(resp);
    }

    let path = req.uri().path().to_owned();
    if path == FAST_RPC_CALL_PATH {
        return Ok(handle_fast_call(raft, req).await);
    }
    if path == FAST_RPC_WATCH_PATH {
        return Ok(handle_fast_watch(raft, req).await);
    }

    let Some(method) = EtcdGrpcMethod::from_path(&path) else {
        return Ok(grpc_error_response(
            GrpcStatus::Unimplemented,
            &format!("unknown gRPC method {path}"),
        ));
    };

    Ok(match method {
        EtcdGrpcMethod::Watch => handle_grpc_watch_stream(raft, req, shutdown_rx),
        EtcdGrpcMethod::LeaseKeepAlive => handle_grpc_keepalive_stream(raft, req, shutdown_rx),
        EtcdGrpcMethod::MaintenanceSnapshot => handle_grpc_snapshot_stream(raft, req).await,
        unary => handle_grpc_unary(raft, unary, req).await,
    })
}

async fn handle_fast_call(
    raft: Arc<RaftNode>,
    req: Request<Incoming>,
) -> Response<FrameChannelBody> {
    let Ok(collected) = req.into_body().collect().await else {
        let mut bad = Response::new(FrameChannelBody::empty());
        *bad.status_mut() = StatusCode::BAD_REQUEST;
        return bad;
    };
    let raw = collected.to_bytes();
    let Ok(fast_req) = decode_fast_frame::<ChoFastRequest>(&raw, DEFAULT_MAX_FAST_FRAME_BYTES)
    else {
        let mut bad = Response::new(FrameChannelBody::empty());
        *bad.status_mut() = StatusCode::BAD_REQUEST;
        return bad;
    };

    // `forward_if_follower = false` so `ChoClient` receives `NotLeader` redirect URLs directly!
    let fast_resp = raft.execute_fast(fast_req, false).await;
    if let Ok(frame) = encode_fast_frame(&fast_resp, DEFAULT_MAX_FAST_FRAME_BYTES) {
        let mut ok = Response::new(FrameChannelBody::single_bytes(frame));
        ok.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-cho-postcard"),
        );
        ok
    } else {
        let mut err = Response::new(FrameChannelBody::empty());
        *err.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        err
    }
}

async fn handle_fast_watch(
    raft: Arc<RaftNode>,
    req: Request<Incoming>,
) -> Response<FrameChannelBody> {
    let Ok(collected) = req.into_body().collect().await else {
        let mut bad = Response::new(FrameChannelBody::empty());
        *bad.status_mut() = StatusCode::BAD_REQUEST;
        return bad;
    };
    let raw = collected.to_bytes();
    let Ok(ChoFastRequest::Watch(create)) =
        decode_fast_frame::<ChoFastRequest>(&raw, DEFAULT_MAX_FAST_FRAME_BYTES)
    else {
        let mut bad = Response::new(FrameChannelBody::empty());
        *bad.status_mut() = StatusCode::BAD_REQUEST;
        return bad;
    };

    let mut sub = raft.subscribe_watch_live(create);
    let (tx, rx) = mpsc::channel(128);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = tx.closed() => break,
                maybe_item = sub.rx.recv() => {
                    let Some(item) = maybe_item else {
                        break;
                    };
                    let canceled = item.canceled;
                    let Ok(encoded) = encode_fast_frame(
                        &ChoFastResponse::WatchItem(item),
                        DEFAULT_MAX_FAST_FRAME_BYTES,
                    ) else {
                        break;
                    };
                    if tx.send(Ok(Frame::data(encoded))).await.is_err() || canceled {
                        break;
                    }
                }
            }
        }
    });

    let mut resp = Response::new(FrameChannelBody::new(rx));
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-cho-postcard"),
    );
    resp
}

#[allow(clippy::too_many_lines)]
async fn handle_grpc_unary(
    raft: Arc<RaftNode>,
    method: EtcdGrpcMethod,
    req: Request<Incoming>,
) -> Response<FrameChannelBody> {
    let Ok(collected) = req.into_body().collect().await else {
        return grpc_error_response(GrpcStatus::InvalidArgument, "failed reading gRPC body");
    };
    let raw = collected.to_bytes();

    let fast_req = match method {
        EtcdGrpcMethod::KvRange => {
            match decode_unary_grpc_message::<RangeRequest>(&raw, DEFAULT_MAX_GRPC_FRAME_BYTES) {
                Ok(r) => ChoFastRequest::Range(r),
                Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
            }
        }
        EtcdGrpcMethod::KvPut => {
            match decode_unary_grpc_message::<PutRequest>(&raw, DEFAULT_MAX_GRPC_FRAME_BYTES) {
                Ok(r) => ChoFastRequest::Put(r),
                Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
            }
        }
        EtcdGrpcMethod::KvDeleteRange => match decode_unary_grpc_message::<DeleteRangeRequest>(
            &raw,
            DEFAULT_MAX_GRPC_FRAME_BYTES,
        ) {
            Ok(r) => ChoFastRequest::DeleteRange(r),
            Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
        },
        EtcdGrpcMethod::KvTxn => {
            match decode_unary_grpc_message::<TxnRequest>(&raw, DEFAULT_MAX_GRPC_FRAME_BYTES) {
                Ok(r) => ChoFastRequest::Txn(r),
                Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
            }
        }
        EtcdGrpcMethod::KvCompact => {
            match decode_unary_grpc_message::<CompactRequest>(&raw, DEFAULT_MAX_GRPC_FRAME_BYTES) {
                Ok(r) => ChoFastRequest::Compact(r),
                Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
            }
        }
        EtcdGrpcMethod::LeaseGrant => {
            match decode_unary_grpc_message::<LeaseGrantRequest>(&raw, DEFAULT_MAX_GRPC_FRAME_BYTES)
            {
                Ok(r) => ChoFastRequest::LeaseGrant(r),
                Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
            }
        }
        EtcdGrpcMethod::LeaseRevoke => match decode_unary_grpc_message::<LeaseRevokeRequest>(
            &raw,
            DEFAULT_MAX_GRPC_FRAME_BYTES,
        ) {
            Ok(r) => ChoFastRequest::LeaseRevoke(r),
            Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
        },
        EtcdGrpcMethod::LeaseTimeToLive => {
            match decode_unary_grpc_message::<LeaseTimeToLiveRequest>(
                &raw,
                DEFAULT_MAX_GRPC_FRAME_BYTES,
            ) {
                Ok(r) => ChoFastRequest::LeaseTimeToLive(r),
                Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
            }
        }
        EtcdGrpcMethod::ClusterMemberList => {
            match decode_unary_grpc_message::<MemberListRequest>(&raw, DEFAULT_MAX_GRPC_FRAME_BYTES)
            {
                Ok(r) => ChoFastRequest::MemberList(r),
                Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
            }
        }
        EtcdGrpcMethod::ClusterMemberAdd => {
            match decode_unary_grpc_message::<MemberAddRequest>(&raw, DEFAULT_MAX_GRPC_FRAME_BYTES)
            {
                Ok(r) => ChoFastRequest::MemberAdd(r),
                Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
            }
        }
        EtcdGrpcMethod::ClusterMemberRemove => {
            match decode_unary_grpc_message::<MemberRemoveRequest>(
                &raw,
                DEFAULT_MAX_GRPC_FRAME_BYTES,
            ) {
                Ok(r) => ChoFastRequest::MemberRemove(r),
                Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
            }
        }
        EtcdGrpcMethod::ClusterMemberPromote => {
            match decode_unary_grpc_message::<MemberPromoteRequest>(
                &raw,
                DEFAULT_MAX_GRPC_FRAME_BYTES,
            ) {
                Ok(r) => ChoFastRequest::MemberPromote(r),
                Err(e) => return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string()),
            }
        }
        EtcdGrpcMethod::MaintenanceStatus => {
            if let Err(e) =
                decode_unary_grpc_message::<EmptyProtoRequest>(&raw, DEFAULT_MAX_GRPC_FRAME_BYTES)
            {
                return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string());
            }
            ChoFastRequest::Status
        }
        EtcdGrpcMethod::Watch
        | EtcdGrpcMethod::LeaseKeepAlive
        | EtcdGrpcMethod::MaintenanceSnapshot => {
            return grpc_error_response(GrpcStatus::Internal, "streaming method routed as unary");
        }
    };

    let fast_resp = raft.execute_fast(fast_req, true).await;
    match fast_resp {
        ChoFastResponse::Range(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::Put(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::DeleteRange(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::Txn(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::Compact(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::LeaseGrant(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::LeaseRevoke(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::LeaseTimeToLive(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::MemberList(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::MemberAdd(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::MemberRemove(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::MemberPromote(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::Status(r) => grpc_ok_unary_response(&r),
        ChoFastResponse::Error(err) => {
            let (status, msg) = map_wire_error_to_grpc(&err);
            grpc_error_response(status, &msg)
        }
        _ => grpc_error_response(GrpcStatus::Internal, "unexpected response variant"),
    }
}

async fn handle_grpc_snapshot_stream(
    raft: Arc<RaftNode>,
    req: Request<Incoming>,
) -> Response<FrameChannelBody> {
    let Ok(collected) = req.into_body().collect().await else {
        return grpc_error_response(
            GrpcStatus::InvalidArgument,
            "failed reading Snapshot request",
        );
    };
    if let Err(e) = decode_unary_grpc_message::<EmptyProtoRequest>(
        &collected.to_bytes(),
        DEFAULT_MAX_GRPC_FRAME_BYTES,
    ) {
        return grpc_error_response(GrpcStatus::InvalidArgument, &e.to_string());
    }

    let blob = match raft.export_snapshot_bytes() {
        Ok(b) => b,
        Err(e) => {
            let (st, msg) = map_wire_error_to_grpc(&e);
            return grpc_error_response(st, &msg);
        }
    };

    let header = raft.mvcc().make_header(
        raft.node_id(),
        raft.current_term(),
        raft.mvcc().current_revision(),
    );
    let (tx, rx) = mpsc::channel(32);

    tokio::spawn(async move {
        let chunk_sz = 32 * 1024;
        let total = blob.len();
        let mut offset = 0usize;
        loop {
            let end = (offset + chunk_sz).min(total);
            let rem = (total - end) as u64;
            let chunk = SnapshotChunk {
                header,
                remaining_bytes: rem,
                blob: blob[offset..end].to_vec(),
            };
            if tx
                .send(Ok(Frame::data(encode_grpc_message(&chunk))))
                .await
                .is_err()
            {
                return;
            }
            if end >= total {
                break;
            }
            offset = end;
        }
        let _ = tx
            .send(Ok(Frame::trailers(build_grpc_trailers(
                GrpcStatus::Ok,
                None,
            ))))
            .await;
    });

    grpc_streaming_response(rx)
}

fn handle_grpc_keepalive_stream(
    raft: Arc<RaftNode>,
    req: Request<Incoming>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Response<FrameChannelBody> {
    let mut body = req.into_body();
    let (tx, rx) = mpsc::channel(64);

    tokio::spawn(async move {
        let mut dec = GrpcFrameDecoder::new(DEFAULT_MAX_GRPC_FRAME_BYTES);
        loop {
            let next_f = tokio::select! {
                _ = shutdown_rx.changed() => break,
                f = body.frame() => f,
            };
            let Some(Ok(frame)) = next_f else {
                break;
            };
            if let Ok(data) = frame.into_data() {
                dec.push_chunk(&data);
                loop {
                    match dec.next_message::<LeaseKeepAliveRequest>() {
                        Ok(Some(ka_req)) => {
                            let resp = raft
                                .execute_fast(ChoFastRequest::LeaseKeepAlive(ka_req), true)
                                .await;
                            match resp {
                                ChoFastResponse::LeaseKeepAlive(ka_resp) => {
                                    if tx
                                        .send(Ok(Frame::data(encode_grpc_message(&ka_resp))))
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                                ChoFastResponse::Error(err) => {
                                    let (st, msg) = map_wire_error_to_grpc(&err);
                                    let _ = tx
                                        .send(Ok(Frame::trailers(build_grpc_trailers(
                                            st,
                                            Some(&msg),
                                        ))))
                                        .await;
                                    return;
                                }
                                _ => {}
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = tx
                                .send(Ok(Frame::trailers(build_grpc_trailers(
                                    GrpcStatus::InvalidArgument,
                                    Some(&e.to_string()),
                                ))))
                                .await;
                            return;
                        }
                    }
                }
            }
        }
        let _ = tx
            .send(Ok(Frame::trailers(build_grpc_trailers(
                GrpcStatus::Ok,
                None,
            ))))
            .await;
    });

    grpc_streaming_response(rx)
}

#[allow(clippy::too_many_lines)]
fn handle_grpc_watch_stream(
    raft: Arc<RaftNode>,
    req: Request<Incoming>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Response<FrameChannelBody> {
    let mut body = req.into_body();
    let (tx, rx) = mpsc::channel(256);

    tokio::spawn(async move {
        let mut dec = GrpcFrameDecoder::new(DEFAULT_MAX_GRPC_FRAME_BYTES);
        let cancels: Arc<Mutex<HashMap<i64, oneshot::Sender<()>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        loop {
            let next_f = tokio::select! {
                _ = shutdown_rx.changed() => break,
                f = body.frame() => f,
            };
            let Some(Ok(frame)) = next_f else {
                break;
            };
            if let Ok(data) = frame.into_data() {
                dec.push_chunk(&data);
                loop {
                    let parsed = match dec.next_message::<WatchRequest>() {
                        Ok(Some(m)) => m,
                        Ok(None) => break,
                        Err(e) => {
                            let _ = tx
                                .send(Ok(Frame::trailers(build_grpc_trailers(
                                    GrpcStatus::InvalidArgument,
                                    Some(&e.to_string()),
                                ))))
                                .await;
                            return;
                        }
                    };

                    match parsed {
                        WatchRequest::Create(create) => {
                            let mut sub = raft.subscribe_watch_live(create);
                            let wid = sub.watch_id;
                            let (cancel_tx, mut cancel_rx) = oneshot::channel();
                            cancels.lock().insert(wid, cancel_tx);

                            let tx_sub = tx.clone();
                            let cancels_sub = Arc::clone(&cancels);
                            tokio::spawn(async move {
                                loop {
                                    tokio::select! {
                                        biased;
                                        () = tx_sub.closed() => break,
                                        _ = &mut cancel_rx => break,
                                        maybe_item = sub.rx.recv() => {
                                            let Some(item) = maybe_item else {
                                                break;
                                            };
                                            let is_canceled = item.canceled;
                                            if tx_sub
                                                .send(Ok(Frame::data(encode_grpc_message(&item))))
                                                .await
                                                .is_err()
                                                || is_canceled
                                            {
                                                break;
                                            }
                                        }
                                    }
                                }
                                cancels_sub.lock().remove(&wid);
                            });
                        }
                        WatchRequest::Cancel { watch_id } => {
                            if let Some(cancel_tx) = cancels.lock().remove(&watch_id) {
                                let _ = cancel_tx.send(());
                            }
                            let hdr = raft.mvcc().make_header(
                                raft.node_id(),
                                raft.current_term(),
                                raft.mvcc().current_revision(),
                            );
                            let canceled_item = WatchStreamItem {
                                header: hdr,
                                watch_id,
                                created: false,
                                canceled: true,
                                compact_revision: 0,
                                cancel_reason: String::new(),
                                events: Vec::new(),
                            };
                            if tx
                                .send(Ok(Frame::data(encode_grpc_message(&canceled_item))))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        WatchRequest::Progress => {
                            let hdr = raft.mvcc().make_header(
                                raft.node_id(),
                                raft.current_term(),
                                raft.mvcc().current_revision(),
                            );
                            let prog = WatchStreamItem {
                                header: hdr,
                                watch_id: -1,
                                created: false,
                                canceled: false,
                                compact_revision: 0,
                                cancel_reason: String::new(),
                                events: Vec::new(),
                            };
                            if tx
                                .send(Ok(Frame::data(encode_grpc_message(&prog))))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                }
            }
        }

        // Client closed write half: cancel remaining watchers and emit clean OK trailers.
        let drained: Vec<_> = cancels.lock().drain().map(|(_, c)| c).collect();
        for c in drained {
            let _ = c.send(());
        }
        let _ = tx
            .send(Ok(Frame::trailers(build_grpc_trailers(
                GrpcStatus::Ok,
                None,
            ))))
            .await;
    });

    grpc_streaming_response(rx)
}

fn grpc_ok_unary_response<M: ProtoMessage>(msg: &M) -> Response<FrameChannelBody> {
    let (tx, rx) = mpsc::channel(2);
    let _ = tx.try_send(Ok(Frame::data(encode_grpc_message(msg))));
    let _ = tx.try_send(Ok(Frame::trailers(build_grpc_trailers(
        GrpcStatus::Ok,
        None,
    ))));
    grpc_streaming_response(rx)
}

fn grpc_error_response(status: GrpcStatus, message: &str) -> Response<FrameChannelBody> {
    let (tx, rx) = mpsc::channel(1);
    let trailers = build_grpc_trailers(status, Some(message));
    let _ = tx.try_send(Ok(Frame::trailers(trailers.clone())));
    let mut resp = grpc_streaming_response(rx);
    // Populate trailers-only fallback headers as well so both trailers-only and trailer-frame
    // HTTP/2 gRPC clients decode the error cleanly.
    for (k, v) in &trailers {
        resp.headers_mut().insert(k, v.clone());
    }
    resp
}

fn grpc_streaming_response(
    rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
) -> Response<FrameChannelBody> {
    let mut resp = Response::new(FrameChannelBody::new(rx));
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(GRPC_CONTENT_TYPE));
    resp
}
