use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, IdleTimeout, RecvStream, SendStream,
    ServerConfig, TokioRuntime, TransportConfig, VarInt,
};
use tokio::sync::watch;
use url::Url;
use windlord::quinn::{
    DEFAULT_H3_MAX_WINDOW_BYTES, H3CongestionAlgo, H3TransportOptions, MAX_H3_MAX_WINDOW_BYTES,
    ProbTelemetryCollector, build_controller_factory_with_telemetry,
};

use super::network::serve_peer;
use crate::raft::node::RaftNode;
use crate::raft::tls::{
    bind_tuned_peer_udp_socket, build_quic_mtls_client_config, build_quic_mtls_server_config,
};
use crate::raft::types::{RaftError, RaftTlsMaterial};

const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const PEER_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(2);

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

#[doc = "Highest observed append acknowledgement on a live QUIC connection, for diagnostics only."]
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct PeerAck {
    #[doc = "Leader term of the request."]
    pub leader_term: u64,
    #[doc = "One-based local log position echoed by the peer."]
    pub log_index: u64,
}

pub(super) struct Peer {
    url: String,
    conn: Connection,
    ack: Mutex<Option<PeerAck>>,
}

impl Peer {
    pub(super) fn observe(&self, leader_term: u64, log_index: u64) {
        let mut ack = self.ack.lock();
        *ack = (*ack).max(Some(PeerAck {
            leader_term,
            log_index,
        }));
    }
}

/// Connection-pooled `:2380` native QUIC mTLS peer client backed by `windlord::quinn`
/// (`SSCP-PROB`) with lock-free telemetry and per-peer RTT observation.
pub struct PeerClient {
    client_cfg: ClientConfig,
    telemetry: Arc<ProbTelemetryCollector>,
    max_window_bytes: u64,
    endpoint_v4: Mutex<Option<Endpoint>>,
    endpoint_v6: Mutex<Option<Endpoint>>,
    conns: Mutex<HashMap<String, Arc<Peer>>>,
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
    pub fn new(tls: &RaftTlsMaterial) -> Result<Self, RaftError> {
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
        self.observe_active(peer_urls, |peer| {
            let rtt = peer.conn.rtt();
            (!rtt.is_zero()).then_some(rtt)
        })
    }

    pub(super) fn observed_ack(&self, peer_urls: &[String]) -> Option<PeerAck> {
        self.observe_active(peer_urls, |peer| *peer.ack.lock())
    }

    fn observe_active<T>(&self, urls: &[String], read: impl Fn(&Peer) -> Option<T>) -> Option<T> {
        let connections = self.conns.lock();
        urls.iter()
            .filter_map(|url| connections.get(url))
            .filter(|peer| peer.conn.close_reason().is_none())
            .find_map(|peer| read(peer))
    }

    pub(super) fn evict(&self, peer: &Arc<Peer>) {
        let mut connections = self.conns.lock();
        if connections
            .get(&peer.url)
            .is_some_and(|current| Arc::ptr_eq(current, peer))
        {
            connections.remove(&peer.url);
        }
    }

    /// Evicts cached QUIC connections matching `url`.
    pub fn evict_peer(&self, url: &str) {
        self.conns.lock().remove(url);
    }

    /// Gracefully closes cached client QUIC connections and endpoints.
    pub fn close_all(&self) {
        let conns = std::mem::take(&mut *self.conns.lock());
        for peer in conns.into_values() {
            peer.conn.close(0u32.into(), b"shutdown");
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
        let (send, recv, peer) = self.open_stream(peer_urls, timeout).await?;
        Ok((send, recv, peer.url.clone()))
    }

    pub(super) async fn open_stream(
        &self,
        peer_urls: &[String],
        timeout: Duration,
    ) -> Result<(SendStream, RecvStream, Arc<Peer>), RaftError> {
        let mut last = RaftError::Transport("peer has no advertised peer_urls".to_owned());
        for url in peer_urls {
            for _ in 0..2 {
                let deadline = tokio::time::Instant::now() + timeout;
                let peer = match tokio::time::timeout_at(deadline, self.get_or_connect(url)).await {
                    Ok(Ok(peer)) => peer,
                    Ok(Err(err)) => {
                        last = err;
                        continue;
                    }
                    Err(_) => {
                        last = RaftError::Transport(format!("QUIC connection timeout to {url}"));
                        break;
                    }
                };
                let result = tokio::time::timeout_at(deadline, peer.conn.open_bi()).await;
                match result {
                    Ok(Ok((send, recv))) => return Ok((send, recv, peer)),
                    Ok(Err(error)) => {
                        last = RaftError::Transport(format!("QUIC open_bi to {url}: {error}"));
                        self.evict(&peer);
                    }
                    Err(_) => {
                        last = RaftError::Transport(format!("QUIC open_bi timeout to {url}"));
                        self.evict(&peer);
                        break;
                    }
                }
            }
        }
        Err(last)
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

    async fn get_or_connect(&self, base_url: &str) -> Result<Arc<Peer>, RaftError> {
        if let Some(existing) = self.conns.lock().get(base_url).cloned()
            && existing.conn.close_reason().is_none()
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
        let mut connections = self.conns.lock();
        if let Some(current) = connections.get(base_url)
            && current.conn.close_reason().is_none()
        {
            return Ok(current.clone());
        }
        let peer = Arc::new(Peer {
            url: base_url.to_owned(),
            conn,
            ack: Mutex::default(),
        });
        connections.insert(peer.url.clone(), peer.clone());
        Ok(peer)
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
                                        let _ = serve_peer(node_s,send,recv).await;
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
