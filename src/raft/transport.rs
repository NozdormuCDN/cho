//! Peer `:2380` native QUIC (`quinn 0.11`) mTLS transport powered by userspace
//! `windlord::quinn` (`SSCP-PROB`, high-BDP `32 MiB` window, and lock-free
//! [`ProbTelemetryCollector`]).
//!
//! - Unary control RPCs (`Vote`, `ReadQuorumPing`, `ForwardGrpcAsFast`, `InstallSnapshotChunk`,
//!   empty heartbeat `AppendEntries`) open independent QUIC bidirectional streams for zero
//!   Head-of-Line blocking.
//! - Bulk log replication opens a dedicated ordered QUIC bi-stream per peer, allowing up to
//!   `max_pipeline_inflight` `AppendEntries` batches to fly concurrently.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, IdleTimeout, RecvStream, SendStream,
    ServerConfig, TokioRuntime, TransportConfig, VarInt,
};
use tokio::sync::watch;
use url::Url;
use windlord::prob::{
    BudgetPacer, PACING_SHIFT, ProbControlCore, ProbEngine, ProbParams, RttSnapshot,
};
use windlord::quinn::{
    DEFAULT_H3_MAX_WINDOW_BYTES, H3CongestionAlgo, H3TransportOptions, MAX_H3_MAX_WINDOW_BYTES,
    ProbTelemetryCollector, build_controller_factory_with_telemetry,
};

use crate::proto::fast_rpc::{
    DEFAULT_MAX_FAST_FRAME_BYTES, FastFrameDecoder, decode_fast_frame, encode_fast_frame,
};
use crate::raft::node::RaftNode;
use crate::raft::tls::{
    bind_tuned_peer_udp_socket, build_quic_mtls_client_config, build_quic_mtls_server_config,
};
use crate::raft::types::{
    PeerRpcRequest, PeerRpcResponse, RaftError, RaftTlsMaterial, SnapshotChunkReq,
};

/// Legacy HTTP/2 `:path` constant kept for compatibility.
pub const PEER_RPC_PATH: &str = "/cho.raft.v1/Rpc";

const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const PEER_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(2);
const STREAM_READ_BUF_BYTES: usize = 64 * 1024;

fn build_windlord_transport_config(
    max_window_bytes: u64,
    telemetry: Arc<ProbTelemetryCollector>,
) -> Arc<TransportConfig> {
    let clamped = max_window_bytes.clamp(65_536, MAX_H3_MAX_WINDOW_BYTES);
    let factory = build_controller_factory_with_telemetry(
        H3TransportOptions {
            congestion: H3CongestionAlgo::Prob,
            max_window_bytes: clamped,
        },
        Some(telemetry),
    );
    let mut cfg = TransportConfig::default();
    cfg.congestion_controller_factory(factory);
    if let Ok(idle) = IdleTimeout::try_from(PEER_IDLE_TIMEOUT) {
        cfg.max_idle_timeout(Some(idle));
    }
    cfg.keep_alive_interval(Some(PEER_KEEP_ALIVE_INTERVAL));
    let stream_win = clamped.min(8 * 1024 * 1024);
    cfg.stream_receive_window(VarInt::from_u64(stream_win).unwrap_or(VarInt::MAX));
    cfg.receive_window(VarInt::from_u64(clamped).unwrap_or(VarInt::MAX));
    cfg.send_window(clamped);
    Arc::new(cfg)
}

/// Connection-pooled `:2380` native QUIC mTLS peer client backed by `windlord::quinn`
/// (`SSCP-PROB`) with lock-free telemetry and per-peer RTT observation.
pub struct PeerClient {
    client_cfg: ClientConfig,
    telemetry: Arc<ProbTelemetryCollector>,
    max_window_bytes: u64,
    endpoint_v4: Mutex<Option<Endpoint>>,
    endpoint_v6: Mutex<Option<Endpoint>>,
    conns: Mutex<HashMap<String, Connection>>,
}

impl std::fmt::Debug for PeerClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerClient")
            .field("max_window_bytes", &self.max_window_bytes)
            .field("cached_peers", &self.conns.lock().len())
            .finish_non_exhaustive()
    }
}

impl PeerClient {
    /// Creates a new QUIC [`PeerClient`] from cluster mTLS credentials using
    /// [`DEFAULT_H3_MAX_WINDOW_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`RaftError::Tls`] if the TLS 1.3 QUIC client config cannot be built.
    pub fn new(tls: &RaftTlsMaterial, _enable_sscp_prob: bool) -> Result<Self, RaftError> {
        Self::with_options(
            tls,
            DEFAULT_H3_MAX_WINDOW_BYTES,
            Arc::new(ProbTelemetryCollector::new()),
        )
    }

    /// Creates a new QUIC [`PeerClient`] with explicit `max_window_bytes` and shared
    /// [`ProbTelemetryCollector`].
    ///
    /// # Errors
    ///
    /// Returns [`RaftError::Tls`] if the TLS 1.3 QUIC client config cannot be built.
    pub fn with_options(
        tls: &RaftTlsMaterial,
        max_window_bytes: u64,
        telemetry: Arc<ProbTelemetryCollector>,
    ) -> Result<Self, RaftError> {
        let rustls_cfg = build_quic_mtls_client_config(tls)?;
        let quic_crypto = QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| RaftError::Tls(format!("invalid QUIC client crypto config: {e}")))?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(build_windlord_transport_config(
            max_window_bytes,
            Arc::clone(&telemetry),
        ));
        Ok(Self {
            client_cfg,
            telemetry,
            max_window_bytes: max_window_bytes.clamp(65_536, MAX_H3_MAX_WINDOW_BYTES),
            endpoint_v4: Mutex::new(None),
            endpoint_v6: Mutex::new(None),
            conns: Mutex::new(HashMap::new()),
        })
    }

    /// Returns the shared lock-free `windlord::quinn` `SSCP-PROB` telemetry collector.
    #[must_use]
    pub const fn wan_telemetry(&self) -> &Arc<ProbTelemetryCollector> {
        &self.telemetry
    }

    /// Returns the live QUIC smoothed RTT observed to any active connection matching `peer_urls`.
    #[must_use]
    pub fn observed_rtt(&self, peer_urls: &[String]) -> Option<Duration> {
        let guard = self.conns.lock();
        for url in peer_urls {
            if let Some(conn) = guard.get(url)
                && conn.close_reason().is_none()
            {
                let rtt = conn.rtt();
                if rtt > Duration::ZERO {
                    return Some(rtt);
                }
            }
        }
        None
    }

    /// Evicts cached QUIC connections matching `url`.
    pub fn evict_peer(&self, url: &str) {
        self.conns.lock().remove(url);
    }

    /// Gracefully closes cached client QUIC connections and endpoints.
    pub fn close_all(&self) {
        let conns: Vec<Connection> = self.conns.lock().drain().map(|(_, c)| c).collect();
        for conn in conns {
            conn.close(0u32.into(), b"shutdown");
        }
        if let Some(ep) = self.endpoint_v4.lock().take() {
            ep.close(0u32.into(), b"shutdown");
        }
        if let Some(ep) = self.endpoint_v6.lock().take() {
            ep.close(0u32.into(), b"shutdown");
        }
    }

    /// Opens a dedicated ordered QUIC bidirectional stream to the first reachable peer URL for
    /// pipelined `AppendEntries` replication.
    ///
    /// # Errors
    ///
    /// Returns [`RaftError::Transport`] if all URLs fail or time out.
    pub async fn open_replication_stream(
        &self,
        peer_urls: &[String],
        timeout: Duration,
    ) -> Result<(SendStream, RecvStream, String), RaftError> {
        let mut last_err = String::from("peer has no advertised peer_urls");
        for url in peer_urls {
            let attempt = async {
                let conn = self.get_or_connect(url).await?;
                conn.open_bi()
                    .await
                    .map_err(|e| RaftError::Transport(format!("QUIC open_bi to {url}: {e}")))
            };
            match tokio::time::timeout(timeout, attempt).await {
                Ok(Ok((send, recv))) => return Ok((send, recv, url.clone())),
                Ok(Err(_)) => {
                    self.conns.lock().remove(url);
                    let retry = async {
                        let conn = self.get_or_connect(url).await?;
                        conn.open_bi().await.map_err(|e| {
                            RaftError::Transport(format!("QUIC open_bi retry to {url}: {e}"))
                        })
                    };
                    match tokio::time::timeout(timeout, retry).await {
                        Ok(Ok((send, recv))) => return Ok((send, recv, url.clone())),
                        Ok(Err(e2)) => {
                            self.conns.lock().remove(url);
                            last_err = e2.to_string();
                        }
                        Err(_) => {
                            self.conns.lock().remove(url);
                            last_err = format!("QUIC open_bi timeout to {url}");
                        }
                    }
                }
                Err(_) => {
                    self.conns.lock().remove(url);
                    last_err = format!("QUIC open_bi timeout to {url}");
                }
            }
        }
        Err(RaftError::Transport(last_err))
    }

    /// Sends a single [`PeerRpcRequest`] on an independent QUIC bidirectional stream to the first
    /// reachable URL in `peer_urls` within `timeout`.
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
    /// (`1 µs/tick`) on top of QUIC `SSCP-PROB`.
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
        let params = ProbParams::UDP_DEFAULT;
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
        let conn = self.get_or_connect(base_url).await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| RaftError::Transport(format!("QUIC open_bi to {base_url}: {e}")))?;
        send.write_all(&frame)
            .await
            .map_err(|e| RaftError::Transport(format!("QUIC write to {base_url}: {e}")))?;
        send.finish()
            .map_err(|e| RaftError::Transport(format!("QUIC finish to {base_url}: {e}")))?;

        let body_bytes = recv
            .read_to_end(DEFAULT_MAX_FAST_FRAME_BYTES + 16)
            .await
            .map_err(|e| RaftError::Transport(format!("QUIC read from {base_url}: {e}")))?;
        decode_fast_frame(&body_bytes, DEFAULT_MAX_FAST_FRAME_BYTES)
            .map_err(|e| RaftError::Transport(e.to_string()))
    }

    fn get_or_init_endpoint(&self, is_ipv6: bool) -> Result<Endpoint, RaftError> {
        let slot = if is_ipv6 {
            &self.endpoint_v6
        } else {
            &self.endpoint_v4
        };
        let mut guard = slot.lock();
        if let Some(ep) = guard.as_ref() {
            return Ok(ep.clone());
        }
        let bind_addr = if is_ipv6 {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        };
        let udp_sock = bind_tuned_peer_udp_socket(bind_addr)?;
        let mut ep = Endpoint::new(
            EndpointConfig::default(),
            None,
            udp_sock,
            Arc::new(TokioRuntime),
        )?;
        ep.set_default_client_config(self.client_cfg.clone());
        *guard = Some(ep.clone());
        Ok(ep)
    }

    async fn get_or_connect(&self, base_url: &str) -> Result<Connection, RaftError> {
        if let Some(existing) = self.conns.lock().get(base_url).cloned()
            && existing.close_reason().is_none()
        {
            return Ok(existing);
        }

        let (addr, server_name) = parse_peer_url(base_url)?;
        let ep = self.get_or_init_endpoint(addr.is_ipv6())?;
        let connecting = ep
            .connect(addr, &server_name)
            .map_err(|e| RaftError::Transport(format!("QUIC connect {addr}: {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| RaftError::Transport(format!("QUIC mTLS handshake {addr}: {e}")))?;
        self.conns.lock().insert(base_url.to_owned(), conn.clone());
        Ok(conn)
    }
}

/// Parses a `quic://` or `https://` peer URL into `(SocketAddr, server_name)`.
fn parse_peer_url(base_url: &str) -> Result<(SocketAddr, String), RaftError> {
    let parsed = Url::parse(base_url)
        .map_err(|e| RaftError::Transport(format!("invalid peer URL `{base_url}`: {e}")))?;
    match parsed.scheme() {
        "quic" | "https" => {}
        other => {
            return Err(RaftError::Transport(format!(
                "unsupported peer URL scheme `{other}` in `{base_url}` (expected quic:// or https://)"
            )));
        }
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| RaftError::Transport(format!("peer URL `{base_url}` missing host")))?;
    let port = parsed.port().unwrap_or(2380);
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    let addr: SocketAddr = if let Ok(ip) = clean_host.parse::<std::net::IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        use std::net::ToSocketAddrs as _;
        (clean_host, port)
            .to_socket_addrs()
            .map_err(|e| RaftError::Transport(format!("DNS resolve `{clean_host}:{port}`: {e}")))?
            .next()
            .ok_or_else(|| {
                RaftError::Transport(format!("no socket addresses for `{clean_host}:{port}`"))
            })?
    };
    Ok((addr, clean_host.to_owned()))
}

/// Spawns the `:2380` Raft peer native QUIC mTLS server on an already-bound tuned
/// [`std::net::UdpSocket`], sharing `telemetry` and `max_window_bytes` with `windlord::quinn`.
///
/// # Errors
///
/// Returns [`RaftError::Tls`] or [`RaftError::Io`] if constructing the QUIC server endpoint fails.
pub fn spawn_peer_server(
    udp_socket: std::net::UdpSocket,
    tls: &RaftTlsMaterial,
    max_window_bytes: u64,
    telemetry: Arc<ProbTelemetryCollector>,
    node: Arc<RaftNode>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, RaftError> {
    let rustls_cfg = build_quic_mtls_server_config(tls)?;
    let quic_crypto = QuicServerConfig::try_from(rustls_cfg)
        .map_err(|e| RaftError::Tls(format!("invalid QUIC server crypto config: {e}")))?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(build_windlord_transport_config(max_window_bytes, telemetry));

    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(server_cfg),
        udp_socket,
        Arc::new(TokioRuntime),
    )?;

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
                incoming_opt = endpoint.accept() => {
                    let Some(incoming) = incoming_opt else {
                        break;
                    };
                    let node_c = Arc::clone(&node);
                    let mut conn_shutdown = shutdown_rx.clone();
                    conns.spawn(async move {
                        let conn = tokio::select! {
                            _ = conn_shutdown.changed() => return,
                            result = incoming => match result {
                                Ok(conn) => conn,
                                Err(_) => return,
                            },
                        };
                        let mut streams = tokio::task::JoinSet::new();
                        loop {
                            tokio::select! {
                                _ = conn_shutdown.changed() => {
                                    if *conn_shutdown.borrow() {
                                        conn.close(0u32.into(), b"shutdown");
                                        break;
                                    }
                                }
                                _ = streams.join_next(), if !streams.is_empty() => {}
                                bi_res = conn.accept_bi() => {
                                    let Ok((send, recv)) = bi_res else {
                                        break;
                                    };
                                    let node_s = Arc::clone(&node_c);
                                    streams.spawn(async move {
                                        handle_peer_quic_stream(node_s, send, recv).await;
                                    });
                                }
                            }
                        }
                        streams.abort_all();
                        while streams.join_next().await.is_some() {}
                    });
                }
            }
        }
        endpoint.close(0u32.into(), b"shutdown");
        let _ = tokio::time::timeout(Duration::from_millis(200), endpoint.wait_idle()).await;
        while conns.join_next().await.is_some() {}
    });
    Ok(handle)
}

/// Reads length-prefixed `CHOF` frames in FIFO order from a peer QUIC bi-stream, dispatches each
/// [`PeerRpcRequest`] to [`RaftNode::handle_peer_rpc`], and writes back its [`PeerRpcResponse`]
/// in exact FIFO order. Supports both single-request unary streams and persistent pipelined
/// `AppendEntries` replication streams.
async fn handle_peer_quic_stream(node: Arc<RaftNode>, mut send: SendStream, mut recv: RecvStream) {
    let mut decoder = FastFrameDecoder::new(DEFAULT_MAX_FAST_FRAME_BYTES);
    let mut buf = vec![0u8; STREAM_READ_BUF_BYTES];

    loop {
        match recv.read(&mut buf).await {
            Ok(Some(n)) => {
                decoder.push_chunk(&buf[..n]);
                loop {
                    match decoder.next_frame::<PeerRpcRequest>() {
                        Ok(Some(rpc_req)) => {
                            let rpc_resp = node.handle_peer_rpc(rpc_req).await;
                            let Ok(frame) =
                                encode_fast_frame(&rpc_resp, DEFAULT_MAX_FAST_FRAME_BYTES)
                            else {
                                let _ = send.reset(1u32.into());
                                return;
                            };
                            if send.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            let _ = send.reset(2u32.into());
                            return;
                        }
                    }
                }
            }
            Ok(None) => {
                // Clean peer EOF: drain any trailing buffered frames (none expected on well-formed streams).
                let _ = send.finish();
                return;
            }
            Err(_) => {
                let _ = send.reset(3u32.into());
                return;
            }
        }
    }
}
