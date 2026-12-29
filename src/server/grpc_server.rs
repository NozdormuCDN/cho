//! `:2379` mTLS HTTP/2 server serving both `etcd v3` gRPC (`/etcdserverpb.*` with 5-byte
//! length-prefixed Protobuf frames and HTTP/2 trailers) and `cho` native `postcard` fast-path RPCs
//! (`/cho.v1.Fast/{Call,Watch}`), strictly enforcing client certificates via `WebPkiClientVerifier`.

use std::convert::Infallible;
use std::io::{self, Write};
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
    SnapshotChunk, TxnRequest, WatchRequest,
};
use crate::raft::tls::build_mtls_server_bundle;
use crate::raft::{RaftNode, RaftTlsMaterial};
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::UnixTime;
use rustls::server::danger::ClientCertVerifier;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use zilliax::CertificateInfo;

use crate::server::config::ChoError;

pub(crate) struct GrpcTlsState {
    acceptor: TlsAcceptor,
    client_verifier: Arc<dyn ClientCertVerifier>,
    pub(crate) info: CertificateInfo,
}

pub(crate) fn build_grpc_tls_state(tls: &RaftTlsMaterial) -> Result<Arc<GrpcTlsState>, ChoError> {
    let bundle = build_mtls_server_bundle(tls)?;
    Ok(Arc::new(GrpcTlsState {
        acceptor: TlsAcceptor::from(bundle.config),
        client_verifier: bundle.client_verifier,
        info: bundle.info,
    }))
}

enum ResponseBody {
    Fixed(Option<Bytes>, Option<HeaderMap>),
    Stream(mpsc::Receiver<Result<Frame<Bytes>, Infallible>>),
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Fixed(None, None))
    }

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Fixed(data, trailers) => Poll::Ready(
                data.take()
                    .map(Frame::data)
                    .or_else(|| trailers.take().map(Frame::trailers))
                    .map(Ok),
            ),
            Self::Stream(rx) => rx.poll_recv(cx),
        }
    }
}

/// Spawns the `:2379` mTLS HTTP/2 client listener enforcing `WebPkiClientVerifier`, returning a
/// watch sender for zero-downtime credential/CRL hot-reload.
///
/// # Errors
///
/// Returns [`ChoError`] if building the mTLS server config fails.
pub(crate) fn spawn_client_mtls_server(
    listener: TcpListener,
    tls: &RaftTlsMaterial,
    raft: Arc<RaftNode>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<
    (
        watch::Sender<Arc<GrpcTlsState>>,
        tokio::task::JoinHandle<()>,
    ),
    ChoError,
> {
    let initial = build_grpc_tls_state(tls)?;
    let (tls_tx, tls_rx_root) = watch::channel(initial);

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
                    let mut conn_tls_rx = tls_rx_root.clone();
                    let acceptor_c = conn_tls_rx.borrow_and_update().acceptor.clone();
                    let raft_c = Arc::clone(&raft);
                    let mut conn_shutdown = shutdown_rx.clone();
                    let req_shutdown = shutdown_rx.clone();
                    conns.spawn(async move {
                        let Ok(tls_stream) = acceptor_c.accept(tcp).await else {
                            return;
                        };
                        let Some(peer_certs) = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .filter(|c| !c.is_empty())
                            .map(<[_]>::to_vec)
                        else {
                            return;
                        };
                        let Ok(leaf_info) = CertificateInfo::from_der(&peer_certs[0]) else {
                            return;
                        };
                        if conn_tls_rx
                            .borrow_and_update()
                            .client_verifier
                            .verify_client_cert(&peer_certs[0], &peer_certs[1..], UnixTime::now())
                            .is_err()
                        {
                            return;
                        }
                        let remaining = leaf_info
                            .not_after
                            .saturating_sub(OffsetDateTime::now_utc().unix_timestamp());
                        let expiry = tokio::time::sleep(Duration::from_secs(
                            u64::try_from(remaining).unwrap_or_default(),
                        ));
                        tokio::pin!(expiry);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let raft_req = Arc::clone(&raft_c);
                            let sh = req_shutdown.clone();
                            async move { route_client_h2_request(raft_req, req, sh).await }
                        });
                        let conn_fut = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .adaptive_window(true)
                            .serve_connection(TokioIo::new(tls_stream), svc);
                        tokio::pin!(conn_fut);
                        loop {
                            tokio::select! {
                                _ = conn_shutdown.changed() => break,
                                _ = &mut conn_fut => break,
                                () = &mut expiry => break,
                                changed = conn_tls_rx.changed() => {
                                    if changed.is_err()
                                        || conn_tls_rx
                                            .borrow()
                                            .client_verifier
                                            .verify_client_cert(
                                                &peer_certs[0],
                                                &peer_certs[1..],
                                                UnixTime::now(),
                                            )
                                            .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    });
    Ok((tls_tx, handle))
}

async fn route_client_h2_request(
    raft: Arc<RaftNode>,
    req: Request<Incoming>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<Response<ResponseBody>, Infallible> {
    if req.method() != Method::POST {
        let mut resp = Response::new(ResponseBody::Fixed(None, None));
        *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        return Ok(resp);
    }

    let path = req.uri().path();
    if path == FAST_RPC_CALL_PATH {
        return Ok(handle_fast_call(raft, req).await);
    }
    if path == FAST_RPC_WATCH_PATH {
        return Ok(handle_fast_watch(raft, req).await);
    }

    let Some(method) = EtcdGrpcMethod::from_path(path) else {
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

async fn handle_fast_call(raft: Arc<RaftNode>, req: Request<Incoming>) -> Response<ResponseBody> {
    let Ok(collected) = req.into_body().collect().await else {
        let mut bad = Response::new(ResponseBody::Fixed(None, None));
        *bad.status_mut() = StatusCode::BAD_REQUEST;
        return bad;
    };
    let raw = collected.to_bytes();
    let Ok(fast_req) = decode_fast_frame::<ChoFastRequest>(&raw, DEFAULT_MAX_FAST_FRAME_BYTES)
    else {
        let mut bad = Response::new(ResponseBody::Fixed(None, None));
        *bad.status_mut() = StatusCode::BAD_REQUEST;
        return bad;
    };

    // `forward_if_follower = false` so `ChoClient` receives `NotLeader` redirect URLs directly!
    let fast_resp = raft.execute_fast(fast_req, false).await;
    if let Ok(frame) = encode_fast_frame(&fast_resp, DEFAULT_MAX_FAST_FRAME_BYTES) {
        let mut ok = Response::new(ResponseBody::Fixed(Some(frame), None));
        ok.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-cho-postcard"),
        );
        ok
    } else {
        let mut err = Response::new(ResponseBody::Fixed(None, None));
        *err.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        err
    }
}

async fn handle_fast_watch(raft: Arc<RaftNode>, req: Request<Incoming>) -> Response<ResponseBody> {
    let Ok(collected) = req.into_body().collect().await else {
        let mut bad = Response::new(ResponseBody::Fixed(None, None));
        *bad.status_mut() = StatusCode::BAD_REQUEST;
        return bad;
    };
    let raw = collected.to_bytes();
    let Ok(ChoFastRequest::Watch(create)) =
        decode_fast_frame::<ChoFastRequest>(&raw, DEFAULT_MAX_FAST_FRAME_BYTES)
    else {
        let mut bad = Response::new(ResponseBody::Fixed(None, None));
        *bad.status_mut() = StatusCode::BAD_REQUEST;
        return bad;
    };

    let (tx, rx) = mpsc::channel(1);
    match raft.subscribe_watch_live(create) {
        Ok(mut sub) => {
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
        }
        Err(err) => {
            if let Ok(encoded) =
                encode_fast_frame(&ChoFastResponse::Error(err), DEFAULT_MAX_FAST_FRAME_BYTES)
            {
                let _ = tx.try_send(Ok(Frame::data(encoded)));
            }
        }
    }

    let mut resp = Response::new(ResponseBody::Stream(rx));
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
) -> Response<ResponseBody> {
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

const SNAPSHOT_CHUNK_BYTES: usize = 32 * 1024;

struct SnapshotWriter<'a> {
    tx: &'a mpsc::Sender<Result<Frame<Bytes>, Infallible>>,
    chunk: SnapshotChunk,
}

impl Write for SnapshotWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(SNAPSHOT_CHUNK_BYTES - self.chunk.blob.len());
        self.chunk.blob.extend_from_slice(&buf[..n]);
        if self.chunk.blob.len() == SNAPSHOT_CHUNK_BYTES {
            self.flush()?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.chunk.blob.is_empty() {
            return Ok(());
        }
        self.chunk.remaining_bytes = self
            .chunk
            .remaining_bytes
            .checked_sub(self.chunk.blob.len() as u64)
            .ok_or_else(|| io::Error::other("snapshot size mismatch"))?;
        let frame = Frame::data(encode_grpc_message(&self.chunk));
        tokio::runtime::Handle::current()
            .block_on(
                self.tx
                    .send_timeout(Ok(frame), std::time::Duration::from_secs(30)),
            )
            .map_err(io::Error::other)?;
        self.chunk.blob.clear();
        Ok(())
    }
}

async fn handle_grpc_snapshot_stream(
    raft: Arc<RaftNode>,
    req: Request<Incoming>,
) -> Response<ResponseBody> {
    if let Err(error) = raft.ensure_ready() {
        let (status, message) = map_wire_error_to_grpc(&error);
        return grpc_error_response(status, &message);
    }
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

    let (tx, rx) = mpsc::channel(2);
    tokio::spawn(async move {
        let sender = tx.clone();
        let result = tokio::task::spawn_blocking(move || {
            let view = raft.mvcc().snapshot_view()?;
            let header =
                raft.mvcc()
                    .make_header(raft.node_id(), raft.current_term(), view.current_revision);
            let writer = SnapshotWriter {
                tx: &sender,
                chunk: SnapshotChunk {
                    header,
                    remaining_bytes: postcard::experimental::serialized_size(&view)? as u64,
                    blob: Vec::with_capacity(SNAPSHOT_CHUNK_BYTES),
                },
            };
            let writer = postcard::to_io(&view, writer)?;
            if writer.chunk.remaining_bytes != 0 {
                return Err(crate::storage::StorageError::Integrity(
                    "truncated snapshot".to_owned(),
                ));
            }
            Ok(())
        })
        .await;
        let trailers = match result {
            Ok(Ok(())) => build_grpc_trailers(GrpcStatus::Ok, None),
            Ok(Err(e)) => {
                let (status, msg) = map_wire_error_to_grpc(&e.to_wire_error());
                build_grpc_trailers(status, Some(&msg))
            }
            Err(e) => build_grpc_trailers(GrpcStatus::Internal, Some(&e.to_string())),
        };
        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
    });
    grpc_response(ResponseBody::Stream(rx))
}

fn handle_grpc_keepalive_stream(
    raft: Arc<RaftNode>,
    req: Request<Incoming>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Response<ResponseBody> {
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

    grpc_response(ResponseBody::Stream(rx))
}

fn handle_grpc_watch_stream(
    raft: Arc<RaftNode>,
    req: Request<Incoming>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Response<ResponseBody> {
    if let Err(error) = raft.ensure_ready() {
        let (status, message) = map_wire_error_to_grpc(&error);
        return grpc_error_response(status, &message);
    }
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let decoder = GrpcFrameDecoder::new(DEFAULT_MAX_GRPC_FRAME_BYTES);
        let requests = futures_util::stream::try_unfold(
            (req.into_body(), decoder),
            |(mut body, mut decoder)| async move {
                loop {
                    if let Some(request) = decoder.next_message::<WatchRequest>()? {
                        return Ok::<_, crate::proto::grpc::GrpcError>(Some((
                            request,
                            (body, decoder),
                        )));
                    }
                    let Some(Ok(frame)) = body.frame().await else {
                        return Ok(None);
                    };
                    if let Ok(data) = frame.into_data() {
                        decoder.push_chunk(&data);
                    }
                }
            },
        );
        let output = &tx;
        let serve = raft.watch_hub().serve(
            raft.node_id(),
            || raft.current_term(),
            requests,
            |item| async move {
                output
                    .send(Ok(Frame::data(encode_grpc_message(&item))))
                    .await
                    .is_ok()
            },
        );
        let trailers = tokio::select! {
            () = tx.closed() => return,
            _ = shutdown_rx.changed() => return,
            result = serve => match result {
                Ok(()) => build_grpc_trailers(GrpcStatus::Ok, None),
                Err(error) => build_grpc_trailers(GrpcStatus::InvalidArgument, Some(&error.to_string())),
            },
        };
        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
    });
    grpc_response(ResponseBody::Stream(rx))
}

fn grpc_ok_unary_response<M: ProtoMessage>(msg: &M) -> Response<ResponseBody> {
    grpc_response(ResponseBody::Fixed(
        Some(encode_grpc_message(msg)),
        Some(build_grpc_trailers(GrpcStatus::Ok, None)),
    ))
}

fn grpc_error_response(status: GrpcStatus, message: &str) -> Response<ResponseBody> {
    let trailers = build_grpc_trailers(status, Some(message));
    let mut resp = grpc_response(ResponseBody::Fixed(None, Some(trailers.clone())));
    // Populate trailers-only fallback headers as well so both trailers-only and trailer-frame
    // HTTP/2 gRPC clients decode the error cleanly.
    for (k, v) in &trailers {
        resp.headers_mut().insert(k, v.clone());
    }
    resp
}

fn grpc_response(body: ResponseBody) -> Response<ResponseBody> {
    let mut resp = Response::new(body);
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(GRPC_CONTENT_TYPE));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unary_bodies_finish_after_the_last_data_or_trailers() {
        let mut response = grpc_ok_unary_response(&EmptyProtoRequest).into_body();
        assert!(response.frame().await.unwrap().unwrap().is_data());
        assert!(!response.is_end_stream());
        let trailers = response
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(trailers["grpc-status"], "0");
        assert!(response.is_end_stream());
        assert!(response.frame().await.is_none());
        let mut error = grpc_error_response(GrpcStatus::InvalidArgument, "invalid").into_body();
        assert!(error.frame().await.unwrap().unwrap().is_trailers());
        assert!(error.is_end_stream());
    }
}
