//! Peer `:2380` mTLS HTTP/2 client & server transport (`hyper 1.13` + `tokio-rustls` `aws-lc-rs`)
//! with `TCP_NOTSENT_LOWAT = 32 KiB`, optional `sscp_prob` TCP congestion control, HTTP/2
//! `adaptive_window(true)`, and `BudgetPacer`-paced `InstallSnapshot` chunk streaming.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use cho_proto::fast_rpc::{DEFAULT_MAX_FAST_FRAME_BYTES, decode_fast_frame, encode_fast_frame};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;
use windlord_prob::{
    BudgetPacer, PACING_SHIFT, ProbControlCore, ProbEngine, ProbParams, RttSnapshot,
};

use crate::node::RaftNode;
use crate::tls::{build_mtls_client_config, build_mtls_server_config, configure_peer_tcp_socket};
use crate::types::{PeerRpcRequest, PeerRpcResponse, RaftError, RaftTlsMaterial, SnapshotChunkReq};

/// HTTP/2 `:path` for all `:2380` Raft peer-to-peer RPCs.
pub const PEER_RPC_PATH: &str = "/cho.raft.v1/Rpc";

/// Connection-pooled `:2380` mTLS HTTP/2 peer client with `BudgetPacer` snapshot pacing.
pub struct PeerClient {
    connector: TlsConnector,
    enable_sscp_prob: bool,
    conns: Mutex<HashMap<String, SendRequest<Full<Bytes>>>>,
}

impl std::fmt::Debug for PeerClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerClient")
            .field("enable_sscp_prob", &self.enable_sscp_prob)
            .field("cached_peers", &self.conns.lock().len())
            .finish_non_exhaustive()
    }
}

impl PeerClient {
    /// Creates a new [`PeerClient`] from cluster mTLS credentials.
    ///
    /// # Errors
    ///
    /// Returns [`RaftError::Tls`] if the mTLS client config cannot be built.
    pub fn new(tls: &RaftTlsMaterial, enable_sscp_prob: bool) -> Result<Self, RaftError> {
        let client_cfg = build_mtls_client_config(tls)?;
        Ok(Self {
            connector: TlsConnector::from(client_cfg),
            enable_sscp_prob,
            conns: Mutex::new(HashMap::new()),
        })
    }

    /// Sends a single [`PeerRpcRequest`] to the first reachable URL in `peer_urls` within `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`RaftError::Transport`] if all URLs fail or time out.
    pub async fn send_rpc(
        &self,
        peer_urls: &[String],
        req: &PeerRpcRequest,
        timeout: Duration,
    ) -> Result<PeerRpcResponse, RaftError> {
        let frame = encode_fast_frame(req, DEFAULT_MAX_FAST_FRAME_BYTES)
            .map_err(|e| RaftError::Transport(e.to_string()))?;

        let mut last_err = String::from("peer has no advertised peer_urls");
        for url in peer_urls {
            match tokio::time::timeout(timeout, self.send_frame_once(url, frame.clone())).await {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(_)) => {
                    self.conns.lock().remove(url);
                    // Retry once on fresh connection in case cached H2 stream was closed.
                    match tokio::time::timeout(timeout, self.send_frame_once(url, frame.clone()))
                        .await
                    {
                        Ok(Ok(resp)) => return Ok(resp),
                        Ok(Err(e2)) => {
                            self.conns.lock().remove(url);
                            last_err = e2.to_string();
                        }
                        Err(_) => {
                            self.conns.lock().remove(url);
                            last_err = format!("RPC timeout to {url}");
                        }
                    }
                }
                Err(_) => {
                    self.conns.lock().remove(url);
                    last_err = format!("RPC timeout to {url}");
                }
            }
        }
        Err(RaftError::Transport(last_err))
    }

    /// Streams a serialized `MvccSnapshotData` blob in `chunk_bytes` slices to `peer_urls`,
    /// pacing inter-chunk intervals via a dedicated `16B` [`BudgetPacer`] + `104B` [`ProbEngine`]
    /// (`1 µs/tick`) so large snapshots never starve Raft `Heartbeat` or `ReadIndex` traffic.
    ///
    /// # Errors
    ///
    /// Returns [`RaftError`] if any chunk fails or is rejected by a higher term.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_snapshot_paced(
        &self,
        peer_urls: &[String],
        term: u64,
        leader_id: u64,
        last_included_index: u64,
        last_included_term: u64,
        snapshot_blob: &[u8],
        chunk_bytes: usize,
    ) -> Result<u64, RaftError> {
        let step = chunk_bytes.max(4 * 1024);
        let params = ProbParams::UDP_DEFAULT; // tick_scale = 1000 (1 µs/tick)
        let mut engine = ProbEngine::new(params);
        let mut pacer = BudgetPacer::new(0);
        let mut now_us32 = 0u32;
        let mut srtt_us = 0u32;
        let mut base_us = 0u32;
        let mut jitter_us = 0u32;

        let total = snapshot_blob.len();
        let mut offset = 0usize;

        loop {
            let end = (offset + step).min(total);
            let done = end >= total;
            let slice = if offset < end {
                snapshot_blob[offset..end].to_vec()
            } else {
                Vec::new()
            };
            let frag_len = u32::try_from(slice.len().max(512)).unwrap_or(u32::MAX);

            let chunk_req = PeerRpcRequest::InstallSnapshotChunk(SnapshotChunkReq {
                term,
                leader_id,
                last_included_index,
                last_included_term,
                offset: offset as u64,
                data: slice,
                done,
            });

            let started = Instant::now();
            let resp = self
                .send_rpc(peer_urls, &chunk_req, Duration::from_secs(5))
                .await?;
            let rtt_us = u32::try_from(started.elapsed().as_micros().max(1)).unwrap_or(u32::MAX);
            now_us32 = now_us32.wrapping_add(rtt_us);
            if base_us == 0 || rtt_us < base_us {
                base_us = rtt_us;
            }
            if srtt_us == 0 {
                srtt_us = rtt_us;
                jitter_us = rtt_us >> 2;
            } else {
                let diff = srtt_us.abs_diff(rtt_us);
                jitter_us =
                    u32::try_from((u64::from(jitter_us) * 3 + u64::from(diff)) >> 2).unwrap_or(0);
                srtt_us =
                    u32::try_from((u64::from(srtt_us) * 7 + u64::from(rtt_us)) >> 3).unwrap_or(1);
            }

            let snap = RttSnapshot {
                now32: now_us32,
                srtt: srtt_us,
                rtt_sample: rtt_us,
                rtt_base: base_us,
                rtt_jitter: jitter_us,
                flight: 0,
            };
            ProbControlCore::on_rtt(&mut engine, params, now_us32, rtt_us, base_us);
            ProbControlCore::on_sample(&mut engine, params, snap, frag_len);
            ProbControlCore::record_outcomes(&mut engine, 1, 0);
            ProbControlCore::update_pacer_gain(&engine, &mut pacer, now_us32, srtt_us, false, 0);
            ProbControlCore::on_ack(&mut engine, &mut pacer, params, snap, frag_len);

            let PeerRpcResponse::InstallSnapshotChunk(ack) = resp else {
                return Err(RaftError::Transport(
                    "unexpected response variant to InstallSnapshotChunk".to_owned(),
                ));
            };
            if ack.term > term || !ack.accepted {
                return Ok(ack.term);
            }
            if done {
                return Ok(ack.term);
            }
            offset = end;

            let work_q32 =
                ProbControlCore::pacing_work_q32(&engine, params, 0, engine.cwnd, frag_len);
            pacer.add_work(work_q32);
            let interval_q32 =
                pacer.interval_q32(params.tick_scale, srtt_us, jitter_us, engine.cwnd, frag_len);
            pacer.sub_work(work_q32);
            let sleep_us = (interval_q32 >> PACING_SHIFT).min(5_000);
            if sleep_us > 0 {
                tokio::time::sleep(Duration::from_micros(sleep_us)).await;
            }
        }
    }

    async fn send_frame_once(
        &self,
        base_url: &str,
        frame: Bytes,
    ) -> Result<PeerRpcResponse, RaftError> {
        let mut sender = self.get_or_connect(base_url).await?;
        let http_req = Request::builder()
            .method(Method::POST)
            .uri(PEER_RPC_PATH)
            .header("content-type", "application/x-cho-postcard")
            .body(Full::new(frame))
            .map_err(|e| RaftError::Transport(e.to_string()))?;

        let resp = sender
            .send_request(http_req)
            .await
            .map_err(|e| RaftError::Transport(format!("H2 send to {base_url}: {e}")))?;

        if resp.status() != StatusCode::OK {
            return Err(RaftError::Transport(format!(
                "peer {base_url} returned HTTP {}",
                resp.status()
            )));
        }
        let body_bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| RaftError::Transport(format!("H2 body from {base_url}: {e}")))?
            .to_bytes();
        decode_fast_frame(&body_bytes, DEFAULT_MAX_FAST_FRAME_BYTES)
            .map_err(|e| RaftError::Transport(e.to_string()))
    }

    async fn get_or_connect(&self, base_url: &str) -> Result<SendRequest<Full<Bytes>>, RaftError> {
        if let Some(existing) = self.conns.lock().get(base_url).cloned()
            && existing.is_ready()
        {
            return Ok(existing);
        }

        let parsed = Url::parse(base_url)
            .map_err(|e| RaftError::Transport(format!("invalid peer URL `{base_url}`: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| RaftError::Transport(format!("peer URL `{base_url}` missing host")))?;
        let port = parsed.port().unwrap_or(2380);
        let addr_str = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        let tcp = TcpStream::connect(&addr_str)
            .await
            .map_err(|e| RaftError::Transport(format!("TCP connect {addr_str}: {e}")))?;
        configure_peer_tcp_socket(&tcp, self.enable_sscp_prob);

        let clean_host = host.trim_start_matches('[').trim_end_matches(']');
        let server_name = ServerName::try_from(clean_host.to_owned())
            .map_err(|e| RaftError::Tls(format!("invalid peer ServerName `{clean_host}`: {e}")))?;
        let tls_stream = self
            .connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| RaftError::Transport(format!("mTLS handshake {addr_str}: {e}")))?;

        let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .adaptive_window(true)
            .handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| RaftError::Transport(format!("H2 handshake {addr_str}: {e}")))?;

        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .ready()
            .await
            .map_err(|e| RaftError::Transport(format!("H2 ready {addr_str}: {e}")))?;

        self.conns
            .lock()
            .insert(base_url.to_owned(), sender.clone());
        Ok(sender)
    }
}

/// Spawns the `:2380` Raft peer mTLS HTTP/2 server on an already-bound [`TcpListener`].
///
/// # Errors
///
/// Returns [`RaftError::Tls`] if constructing the mTLS `WebPkiClientVerifier` server config fails.
pub fn spawn_peer_server(
    listener: TcpListener,
    tls: &RaftTlsMaterial,
    enable_sscp_prob: bool,
    node: Arc<RaftNode>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, RaftError> {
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
                    let Ok((tcp, _peer_addr)): Result<(TcpStream, SocketAddr), _> = accept_res else {
                        continue;
                    };
                    configure_peer_tcp_socket(&tcp, enable_sscp_prob);
                    let acceptor_c = acceptor.clone();
                    let node_c = Arc::clone(&node);
                    let mut conn_shutdown = shutdown_rx.clone();
                    conns.spawn(async move {
                        let Ok(tls_stream) = acceptor_c.accept(tcp).await else {
                            return;
                        };
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let node_req = Arc::clone(&node_c);
                            async move { handle_peer_http_request(node_req, req).await }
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

async fn handle_peer_http_request(
    node: Arc<RaftNode>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    if req.method() != Method::POST || req.uri().path() != PEER_RPC_PATH {
        let mut not_found = Response::new(Full::new(Bytes::new()));
        *not_found.status_mut() = StatusCode::NOT_FOUND;
        return Ok(not_found);
    }

    let Ok(collected) = req.into_body().collect().await else {
        let mut bad = Response::new(Full::new(Bytes::new()));
        *bad.status_mut() = StatusCode::BAD_REQUEST;
        return Ok(bad);
    };
    let raw = collected.to_bytes();
    let Ok(rpc_req) = decode_fast_frame::<PeerRpcRequest>(&raw, DEFAULT_MAX_FAST_FRAME_BYTES)
    else {
        let mut bad = Response::new(Full::new(Bytes::new()));
        *bad.status_mut() = StatusCode::BAD_REQUEST;
        return Ok(bad);
    };

    let rpc_resp = node.handle_peer_rpc(rpc_req).await;
    if let Ok(frame) = encode_fast_frame(&rpc_resp, DEFAULT_MAX_FAST_FRAME_BYTES) {
        let mut ok = Response::new(Full::new(frame));
        ok.headers_mut().insert(
            "content-type",
            http::HeaderValue::from_static("application/x-cho-postcard"),
        );
        Ok(ok)
    } else {
        let mut err = Response::new(Full::new(Bytes::new()));
        *err.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        Ok(err)
    }
}
