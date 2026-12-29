use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, IdleTimeout, RecvStream, SendStream,
    ServerConfig, TokioRuntime, TransportConfig, VarInt,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use time::OffsetDateTime;
use tokio::sync::watch;
use url::Url;
use windlord::quinn::{
    DEFAULT_H3_MAX_WINDOW_BYTES, H3CongestionAlgo, H3TransportOptions, MAX_H3_MAX_WINDOW_BYTES,
    ProbTelemetryCollector, build_controller_factory_with_telemetry,
};
use zilliax::CertificateInfo;

use super::network::serve_peer;
use crate::raft::node::RaftNode;
use crate::raft::tls::{
    bind_tuned_peer_udp_socket, build_quic_mtls_client_bundle, build_quic_mtls_server_bundle,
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
    not_after: i64,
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

#[derive(Clone)]
pub(crate) struct PeerClientTlsState {
    generation: u64,
    client_cfg: ClientConfig,
    server_verifier: Arc<dyn ServerCertVerifier>,
    pub(crate) info: CertificateInfo,
}

pub(crate) struct PeerServerControl {
    pub(crate) endpoint: Endpoint,
    pub(crate) verifier_tx: watch::Sender<Arc<dyn ClientCertVerifier>>,
    pub(crate) info: CertificateInfo,
    pub(crate) task: tokio::task::JoinHandle<()>,
}

/// Connection-pooled `:2380` native QUIC mTLS peer client backed by `windlord::quinn`
/// (`SSCP-PROB`) with lock-free telemetry and per-peer RTT observation.
pub struct PeerClient {
    tls_state: RwLock<PeerClientTlsState>,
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
        let clamped = max_window_bytes.clamp(65_536, MAX_H3_MAX_WINDOW_BYTES);
        let tls_state = build_peer_client_tls_state(tls, clamped, &telemetry)?;
        Ok(Self {
            tls_state: RwLock::new(tls_state),
            telemetry,
            max_window_bytes: clamped,
            endpoint_v4: Mutex::new(None),
            endpoint_v6: Mutex::new(None),
            conns: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn prepare_reload(
        &self,
        tls: &RaftTlsMaterial,
    ) -> Result<PeerClientTlsState, RaftError> {
        build_peer_client_tls_state(tls, self.max_window_bytes, &self.telemetry)
    }

    pub(crate) fn apply_reload(&self, mut next: PeerClientTlsState) -> CertificateInfo {
        let info = next.info.clone();
        let next_cfg = next.client_cfg.clone();
        let verifier = Arc::clone(&next.server_verifier);
        let mut conns = self.conns.lock();
        {
            let mut state = self.tls_state.write();
            next.generation = state.generation.wrapping_add(1);
            *state = next;
        }
        for slot in [&self.endpoint_v4, &self.endpoint_v6] {
            if let Some(ep) = slot.lock().as_mut() {
                ep.set_default_client_config(next_cfg.clone());
            }
        }
        let now = UnixTime::now();
        let now_ts = OffsetDateTime::now_utc().unix_timestamp();
        conns.retain(|url, peer| {
            let keep = peer.conn.close_reason().is_none()
                && now_ts < peer.not_after
                && peer_cert_still_trusted(&peer.conn, url, &verifier, now);
            if !keep && peer.conn.close_reason().is_none() {
                peer.conn
                    .close(1u32.into(), b"peer certificate revoked or untrusted");
            }
            keep
        });
        info
    }

    /// Validates and atomically installs updated peer mTLS credentials, closing only cached
    /// outbound QUIC connections that fail verification under the new trust roots or CRL.
    ///
    /// # Errors
    ///
    /// Returns [`RaftError::Tls`] without modifying active credentials if `tls` is invalid.
    pub fn reload_tls(&self, tls: &RaftTlsMaterial) -> Result<CertificateInfo, RaftError> {
        let next = self.prepare_reload(tls)?;
        Ok(self.apply_reload(next))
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
        ep.set_default_client_config(self.tls_state.read().client_cfg.clone());
        *guard = Some(ep.clone());
        Ok(ep)
    }

    async fn get_or_connect(&self, base_url: &str) -> Result<Arc<Peer>, RaftError> {
        let now_ts = OffsetDateTime::now_utc().unix_timestamp();
        let existing = self.conns.lock().get(base_url).cloned();
        if let Some(existing) = existing {
            if existing.conn.close_reason().is_none() && now_ts < existing.not_after {
                return Ok(existing);
            }
            if existing.conn.close_reason().is_none() {
                existing
                    .conn
                    .close(1u32.into(), b"peer certificate expired");
            }
            self.evict(&existing);
        }

        let (server_name, port) = peer_address(base_url)?;
        let addr = tokio::net::lookup_host((server_name.as_str(), port))
            .await?
            .next()
            .ok_or_else(|| RaftError::Transport(format!("no socket addresses for {base_url}")))?;
        let ep = self.get_or_init_endpoint(addr.is_ipv6())?;
        let (client_cfg, start_gen) = {
            let state = self.tls_state.read();
            (state.client_cfg.clone(), state.generation)
        };
        let connecting = ep
            .connect_with(client_cfg, addr, &server_name)
            .map_err(|e| RaftError::Transport(format!("QUIC connect {addr}: {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| RaftError::Transport(format!("QUIC mTLS handshake {addr}: {e}")))?;
        let Some(not_after) = conn
            .peer_identity()
            .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
            .and_then(|chain| {
                chain
                    .first()
                    .and_then(|leaf| CertificateInfo::from_der(leaf).ok())
            })
            .map(|info| info.not_after)
        else {
            conn.close(1u32.into(), b"missing or invalid peer certificate");
            return Err(RaftError::Tls(format!(
                "missing or invalid peer certificate from {base_url}"
            )));
        };
        let mut connections = self.conns.lock();
        let (current_gen, verifier) = {
            let state = self.tls_state.read();
            (state.generation, Arc::clone(&state.server_verifier))
        };
        if current_gen != start_gen
            && !peer_cert_still_trusted(&conn, base_url, &verifier, UnixTime::now())
        {
            conn.close(1u32.into(), b"peer certificate revoked or untrusted");
            return Err(RaftError::Tls(format!(
                "peer {base_url} failed re-verification after concurrent TLS reload"
            )));
        }
        if let Some(current) = connections.get(base_url)
            && current.conn.close_reason().is_none()
            && OffsetDateTime::now_utc().unix_timestamp() < current.not_after
        {
            return Ok(current.clone());
        }
        let peer = Arc::new(Peer {
            url: base_url.to_owned(),
            conn,
            not_after,
            ack: Mutex::default(),
        });
        connections.insert(peer.url.clone(), peer.clone());
        Ok(peer)
    }
}

pub(super) fn peer_address(base_url: &str) -> Result<(String, u16), RaftError> {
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
    if port == 0 {
        return Err(RaftError::Transport(
            "peer port must be positive".to_owned(),
        ));
    }
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    Ok((clean_host.to_ascii_lowercase(), port))
}

fn build_peer_client_tls_state(
    tls: &RaftTlsMaterial,
    max_window_bytes: u64,
    telemetry: &Arc<ProbTelemetryCollector>,
) -> Result<PeerClientTlsState, RaftError> {
    let bundle = build_quic_mtls_client_bundle(tls)?;
    let quic_crypto = QuicClientConfig::try_from(bundle.config)
        .map_err(|e| RaftError::Tls(format!("invalid QUIC client crypto config: {e}")))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(build_windlord_transport_config(
        max_window_bytes,
        Arc::clone(telemetry),
    ));
    Ok(PeerClientTlsState {
        generation: 0,
        client_cfg,
        server_verifier: bundle.server_verifier,
        info: bundle.info,
    })
}

pub(crate) fn build_peer_server_tls_state(
    tls: &RaftTlsMaterial,
    max_window_bytes: u64,
    telemetry: Arc<ProbTelemetryCollector>,
) -> Result<(ServerConfig, Arc<dyn ClientCertVerifier>, CertificateInfo), RaftError> {
    let bundle = build_quic_mtls_server_bundle(tls)?;
    let quic_crypto = QuicServerConfig::try_from(bundle.config)
        .map_err(|e| RaftError::Tls(format!("invalid QUIC server crypto config: {e}")))?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(build_windlord_transport_config(max_window_bytes, telemetry));
    Ok((server_cfg, bundle.client_verifier, bundle.info))
}

fn peer_cert_still_trusted(
    conn: &Connection,
    url: &str,
    verifier: &Arc<dyn ServerCertVerifier>,
    now: UnixTime,
) -> bool {
    let Ok((server_name, _)) = peer_address(url) else {
        return false;
    };
    let Ok(expected) = ServerName::try_from(server_name) else {
        return false;
    };
    let Some(chain) = conn
        .peer_identity()
        .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
    else {
        return false;
    };
    let Some((leaf, intermediates)) = chain.split_first() else {
        return false;
    };
    verifier
        .verify_server_cert(leaf, intermediates, &expected, &[], now)
        .is_ok()
}

async fn serve_peer_connection(
    incoming: quinn::Incoming,
    node: Arc<RaftNode>,
    mut conn_shutdown: watch::Receiver<bool>,
    mut verifier_rx: watch::Receiver<Arc<dyn ClientCertVerifier>>,
) {
    let conn = tokio::select! {
        _ = conn_shutdown.changed() => return,
        result = incoming => match result {
            Ok(conn) => conn,
            Err(_) => return,
        },
    };
    let Some(chain) = conn
        .peer_identity()
        .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
    else {
        conn.close(1u32.into(), b"missing peer certificate");
        return;
    };
    let Some((leaf, intermediates)) = chain.split_first() else {
        conn.close(1u32.into(), b"missing peer certificate");
        return;
    };
    let Ok(leaf_info) = CertificateInfo::from_der(leaf) else {
        conn.close(1u32.into(), b"invalid peer certificate");
        return;
    };
    if verifier_rx
        .borrow_and_update()
        .verify_client_cert(leaf, intermediates, UnixTime::now())
        .is_err()
    {
        conn.close(1u32.into(), b"peer certificate revoked or untrusted");
        return;
    }
    let remaining = leaf_info
        .not_after
        .saturating_sub(OffsetDateTime::now_utc().unix_timestamp());
    let expiry = tokio::time::sleep(Duration::from_secs(
        u64::try_from(remaining).unwrap_or_default(),
    ));
    tokio::pin!(expiry);
    let mut streams = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = conn_shutdown.changed() => {
                if *conn_shutdown.borrow() {
                    conn.close(0u32.into(), b"shutdown");
                    break;
                }
            }
            () = &mut expiry => {
                conn.close(1u32.into(), b"peer certificate expired");
                break;
            }
            changed = verifier_rx.changed() => {
                if changed.is_err()
                    || verifier_rx
                        .borrow()
                        .verify_client_cert(leaf, intermediates, UnixTime::now())
                        .is_err()
                {
                    conn.close(1u32.into(), b"peer certificate revoked or untrusted");
                    break;
                }
            }
            _ = streams.join_next(), if !streams.is_empty() => {}
            bi_res = conn.accept_bi() => {
                let Ok((send, recv)) = bi_res else {
                    break;
                };
                let node_s = Arc::clone(&node);
                streams.spawn(async move {
                    let _ = serve_peer(node_s, send, recv).await;
                });
            }
        }
    }
    streams.abort_all();
    while streams.join_next().await.is_some() {}
}

pub(crate) fn spawn_peer_server_with_reload(
    udp_socket: std::net::UdpSocket,
    tls: &RaftTlsMaterial,
    max_window_bytes: u64,
    telemetry: Arc<ProbTelemetryCollector>,
    node: Arc<RaftNode>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<PeerServerControl, RaftError> {
    let (server_cfg, client_verifier, info) =
        build_peer_server_tls_state(tls, max_window_bytes, telemetry)?;
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(server_cfg),
        udp_socket,
        Arc::new(TokioRuntime),
    )?;
    let endpoint_task = endpoint.clone();
    let (verifier_tx, verifier_rx_root) = watch::channel(client_verifier);

    let task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = conns.join_next(), if !conns.is_empty() => {}
                incoming_opt = endpoint_task.accept() => {
                    let Some(incoming) = incoming_opt else {
                        break;
                    };
                    conns.spawn(serve_peer_connection(
                        incoming,
                        Arc::clone(&node),
                        shutdown_rx.clone(),
                        verifier_rx_root.clone(),
                    ));
                }
            }
        }
        endpoint_task.close(0u32.into(), b"shutdown");
        let _ = tokio::time::timeout(Duration::from_millis(200), endpoint_task.wait_idle()).await;
        while conns.join_next().await.is_some() {}
    });
    Ok(PeerServerControl {
        endpoint,
        verifier_tx,
        info,
        task,
    })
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
    shutdown_rx: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, RaftError> {
    Ok(spawn_peer_server_with_reload(
        udp_socket,
        tls,
        max_window_bytes,
        telemetry,
        node,
        shutdown_rx,
    )?
    .task)
}
