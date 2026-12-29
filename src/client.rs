//! Clean async `ChoClient` supporting Unix Domain Socket (`/run/cho/cho.sock`) `postcard`
//! fast-path, mTLS HTTP/2 `postcard` fast-path with multi-endpoint failover and automatic Raft
//! Leader redirect following, and hybrid `connect_unix_with_tls_failover`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use crate::proto::fast_rpc::{
    DEFAULT_MAX_FAST_FRAME_BYTES, FAST_RPC_CALL_PATH, FAST_RPC_WATCH_PATH, FastFrameDecoder,
    FastRpcError, decode_fast_frame, encode_fast_frame, read_fast_frame, write_fast_frame,
};
use crate::proto::{
    ChoFastRequest, ChoFastResponse, ChoWireError, CompactRequest, CompactResponse,
    DeleteRangeRequest, DeleteRangeResponse, LeaseGrantRequest, LeaseGrantResponse,
    LeaseKeepAliveRequest, LeaseKeepAliveResponse, LeaseRevokeRequest, LeaseRevokeResponse,
    LeaseTimeToLiveRequest, LeaseTimeToLiveResponse, MaintenanceStatus, MemberAddRequest,
    MemberAddResponse, MemberListRequest, MemberListResponse, MemberPromoteRequest,
    MemberPromoteResponse, MemberRemoveRequest, MemberRemoveResponse, PutRequest, PutResponse,
    RangeRequest, RangeResponse, TxnRequest, TxnResponse, WatchCreateRequest, WatchStreamItem,
};
use bytes::Bytes;
use futures_util::Stream;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::{Mutex, RwLock};
use rustls::ClientConfig;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateRevocationListDer, ServerName};
use rustls::sign::SingleCertAndKey;
use time::OffsetDateTime;
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use url::Url;
use zilliax::{Chain, Trust};

/// Errors returned by [`ChoClient`].
#[derive(Debug, thiserror::Error)]
pub enum ChoClientError {
    /// Server-side wire/consensus/MVCC error (`Compacted`, `LeaseNotFound`, `NotLeader`, etc.).
    #[error("{0}")]
    Remote(#[from] ChoWireError),
    /// TLS configuration or certificate error.
    #[error("TLS error: {0}")]
    Tls(String),
    /// Transport / connection / failover exhaustion error.
    #[error("transport error: {0}")]
    Transport(String),
    /// Fast-path framing or `postcard` codec error.
    #[error("codec error: {0}")]
    Codec(#[from] FastRpcError),
    /// Socket I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

struct TlsPool {
    connector: TlsConnector,
    endpoints: RwLock<Vec<String>>,
    preferred: RwLock<Option<String>>,
    cursor: AtomicUsize,
    conns: Mutex<HashMap<String, SendRequest<Full<Bytes>>>>,
}

impl std::fmt::Debug for TlsPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsPool")
            .field("endpoints", &*self.endpoints.read())
            .field("preferred", &*self.preferred.read())
            .finish_non_exhaustive()
    }
}

impl TlsPool {
    fn new(
        endpoints: Vec<String>,
        ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
        crl_pem: Option<&[u8]>,
    ) -> Result<Self, ChoClientError> {
        if endpoints.is_empty() {
            return Err(ChoClientError::Transport(
                "at least one TLS endpoint is required".to_owned(),
            ));
        }
        for ep in &endpoints {
            let _ = Url::parse(ep).map_err(|e| {
                ChoClientError::Transport(format!("invalid endpoint URL `{ep}`: {e}"))
            })?;
        }
        let cfg = build_client_tls_config(ca_pem, client_cert_pem, client_key_pem, crl_pem)?;
        Ok(Self {
            connector: TlsConnector::from(cfg),
            endpoints: RwLock::new(endpoints),
            preferred: RwLock::new(None),
            cursor: AtomicUsize::new(0),
            conns: Mutex::new(HashMap::new()),
        })
    }

    fn pick_endpoint(&self) -> Option<String> {
        if let Some(pref) = self.preferred.read().clone() {
            return Some(pref);
        }
        let eps = self.endpoints.read();
        if eps.is_empty() {
            return None;
        }
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % eps.len();
        Some(eps[idx].clone())
    }

    fn invalidate_endpoint(&self, ep: &str) {
        self.conns.lock().remove(ep);
        let mut pref = self.preferred.write();
        if pref.as_deref() == Some(ep) {
            *pref = None;
        }
    }

    fn update_leader_redirect(&self, leader_urls: &[String]) {
        let Some(first) = leader_urls.first() else {
            *self.preferred.write() = None;
            return;
        };
        {
            let mut eps = self.endpoints.write();
            if !eps.contains(first) {
                eps.push(first.clone());
            }
        }
        *self.preferred.write() = Some(first.clone());
    }

    async fn get_or_connect(
        &self,
        base_url: &str,
    ) -> Result<SendRequest<Full<Bytes>>, ChoClientError> {
        if let Some(existing) = self.conns.lock().get(base_url).cloned()
            && existing.is_ready()
        {
            return Ok(existing);
        }

        let parsed = Url::parse(base_url).map_err(|e| {
            ChoClientError::Transport(format!("invalid endpoint URL `{base_url}`: {e}"))
        })?;
        let host = parsed.host_str().ok_or_else(|| {
            ChoClientError::Transport(format!("endpoint `{base_url}` missing host"))
        })?;
        let port = parsed.port().unwrap_or(2379);
        let addr = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|e| ChoClientError::Transport(format!("TCP connect {addr}: {e}")))?;
        let _ = tcp.set_nodelay(true);

        let clean_host = host.trim_start_matches('[').trim_end_matches(']');
        let server_name = ServerName::try_from(clean_host.to_owned()).map_err(|e| {
            ChoClientError::Tls(format!("invalid TLS ServerName `{clean_host}`: {e}"))
        })?;
        let tls = self
            .connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| ChoClientError::Transport(format!("mTLS handshake {addr}: {e}")))?;

        let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .adaptive_window(true)
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|e| ChoClientError::Transport(format!("H2 handshake {addr}: {e}")))?;

        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .ready()
            .await
            .map_err(|e| ChoClientError::Transport(format!("H2 ready {addr}: {e}")))?;
        self.conns
            .lock()
            .insert(base_url.to_owned(), sender.clone());
        Ok(sender)
    }

    async fn call_once(
        &self,
        endpoint: &str,
        frame: Bytes,
    ) -> Result<ChoFastResponse, ChoClientError> {
        let mut sender = self.get_or_connect(endpoint).await?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(FAST_RPC_CALL_PATH)
            .header("content-type", "application/x-cho-postcard")
            .body(Full::new(frame))
            .map_err(|e| ChoClientError::Transport(e.to_string()))?;

        let resp = tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
            .await
            .map_err(|_| ChoClientError::Transport(format!("RPC timeout on {endpoint}")))?
            .map_err(|e| ChoClientError::Transport(format!("H2 send on {endpoint}: {e}")))?;

        if resp.status() != StatusCode::OK {
            return Err(ChoClientError::Transport(format!(
                "endpoint {endpoint} returned HTTP {}",
                resp.status()
            )));
        }

        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| ChoClientError::Transport(format!("H2 body on {endpoint}: {e}")))?
            .to_bytes();
        Ok(decode_fast_frame(&body, DEFAULT_MAX_FAST_FRAME_BYTES)?)
    }
}

#[derive(Debug)]
enum TransportBackend {
    Unix {
        socket_path: PathBuf,
    },
    Tls {
        pool: Arc<TlsPool>,
    },
    UnixWithTlsFailover {
        socket_path: PathBuf,
        pool: Arc<TlsPool>,
    },
}

/// Async native `postcard` fast-path client for `cho` supporting Unix Domain Sockets, mTLS HTTP/2
/// multi-endpoint failover, and automatic Raft Leader redirect following.
#[derive(Debug, Clone)]
pub struct ChoClient {
    backend: Arc<TransportBackend>,
}

impl ChoClient {
    /// Connects to a local `cho` Unix Domain Socket (e.g. `/run/cho/cho.sock`).
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] if the socket cannot be connected initially.
    pub async fn connect_unix(socket_path: impl AsRef<Path>) -> Result<Self, ChoClientError> {
        let path = socket_path.as_ref().to_path_buf();
        let stream = UnixStream::connect(&path).await?;
        drop(stream);
        Ok(Self {
            backend: Arc::new(TransportBackend::Unix { socket_path: path }),
        })
    }

    /// Creates an mTLS HTTP/2 `postcard` fast-path client across `endpoints` with automatic
    /// multi-endpoint failover and Raft Leader redirect following.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] if `endpoints` is empty or the PEM certificates/keys are invalid.
    pub async fn connect_tls(
        endpoints: Vec<String>,
        ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self, ChoClientError> {
        Self::connect_tls_with_crl(endpoints, ca_pem, client_cert_pem, client_key_pem, None).await
    }

    /// Creates an mTLS HTTP/2 `postcard` fast-path client across `endpoints` with optional CRL
    /// enforcement on server certificates.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] if `endpoints` is empty or the PEM certificates/keys/CRLs are invalid.
    pub async fn connect_tls_with_crl(
        endpoints: Vec<String>,
        ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
        crl_pem: Option<&[u8]>,
    ) -> Result<Self, ChoClientError> {
        let pool = Arc::new(TlsPool::new(
            endpoints,
            ca_pem,
            client_cert_pem,
            client_key_pem,
            crl_pem,
        )?);
        // Probe initial connectivity to at least one configured endpoint so invalid TLS credentials
        // or completely unreachable clusters surface on connect.
        let mut connected = false;
        let snapshot_eps = pool.endpoints.read().clone();
        for ep in &snapshot_eps {
            if pool.get_or_connect(ep).await.is_ok() {
                *pool.preferred.write() = Some(ep.clone());
                connected = true;
                break;
            }
        }
        if !connected {
            return Err(ChoClientError::Transport(
                "unable to establish mTLS HTTP/2 handshake with any configured endpoint".to_owned(),
            ));
        }
        Ok(Self {
            backend: Arc::new(TransportBackend::Tls { pool }),
        })
    }

    /// Connects primarily over a local Unix Domain Socket (`socket_path`) and automatically fails
    /// over to remote mTLS HTTP/2 `endpoints` whenever the local socket is unavailable or not Leader.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] if the mTLS configuration is invalid or `endpoints` is empty.
    pub async fn connect_unix_with_tls_failover(
        socket_path: impl AsRef<Path>,
        endpoints: Vec<String>,
        ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self, ChoClientError> {
        let pool = Arc::new(TlsPool::new(
            endpoints,
            ca_pem,
            client_cert_pem,
            client_key_pem,
            None,
        )?);
        let path = socket_path.as_ref().to_path_buf();
        // Verify at least local UDS or one mTLS endpoint is reachable at creation time.
        if UnixStream::connect(&path).await.is_err() {
            let mut ok = false;
            let eps = pool.endpoints.read().clone();
            for ep in &eps {
                if pool.get_or_connect(ep).await.is_ok() {
                    *pool.preferred.write() = Some(ep.clone());
                    ok = true;
                    break;
                }
            }
            if !ok {
                return Err(ChoClientError::Transport(
                    "neither local Unix socket nor any mTLS failover endpoint is reachable"
                        .to_owned(),
                ));
            }
        }
        Ok(Self {
            backend: Arc::new(TransportBackend::UnixWithTlsFailover {
                socket_path: path,
                pool,
            }),
        })
    }

    /// Executes an MVCC `Range` read.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] on compacted/future revision or transport failure.
    pub async fn range(&self, req: RangeRequest) -> Result<RangeResponse, ChoClientError> {
        match self.dispatch(ChoFastRequest::Range(req)).await? {
            ChoFastResponse::Range(r) => Ok(r),
            other => Err(unexpected_variant("Range", &other)),
        }
    }

    /// Executes an MVCC `Put` write.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] on missing lease or consensus/transport failure.
    pub async fn put(&self, req: PutRequest) -> Result<PutResponse, ChoClientError> {
        match self.dispatch(ChoFastRequest::Put(req)).await? {
            ChoFastResponse::Put(r) => Ok(r),
            other => Err(unexpected_variant("Put", &other)),
        }
    }

    /// Executes an MVCC `DeleteRange` write.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] on consensus or transport failure.
    pub async fn delete_range(
        &self,
        req: DeleteRangeRequest,
    ) -> Result<DeleteRangeResponse, ChoClientError> {
        match self.dispatch(ChoFastRequest::DeleteRange(req)).await? {
            ChoFastResponse::DeleteRange(r) => Ok(r),
            other => Err(unexpected_variant("DeleteRange", &other)),
        }
    }

    /// Executes an atomic compare-and-swap `Txn`.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] on consensus or transport failure.
    pub async fn txn(&self, req: TxnRequest) -> Result<TxnResponse, ChoClientError> {
        match self.dispatch(ChoFastRequest::Txn(req)).await? {
            ChoFastResponse::Txn(r) => Ok(r),
            other => Err(unexpected_variant("Txn", &other)),
        }
    }

    /// Compacts historical MVCC revisions older than `req.revision`.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] on future/compacted revision or transport failure.
    pub async fn compact(&self, req: CompactRequest) -> Result<CompactResponse, ChoClientError> {
        match self.dispatch(ChoFastRequest::Compact(req)).await? {
            ChoFastResponse::Compact(r) => Ok(r),
            other => Err(unexpected_variant("Compact", &other)),
        }
    }

    /// Grants a new TTL lease.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] if explicit lease ID already exists or consensus fails.
    pub async fn lease_grant(
        &self,
        req: LeaseGrantRequest,
    ) -> Result<LeaseGrantResponse, ChoClientError> {
        match self.dispatch(ChoFastRequest::LeaseGrant(req)).await? {
            ChoFastResponse::LeaseGrant(r) => Ok(r),
            other => Err(unexpected_variant("LeaseGrant", &other)),
        }
    }

    /// Immediately revokes a lease and deletes all attached keys.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] if the lease is missing or consensus fails.
    pub async fn lease_revoke(
        &self,
        req: LeaseRevokeRequest,
    ) -> Result<LeaseRevokeResponse, ChoClientError> {
        match self.dispatch(ChoFastRequest::LeaseRevoke(req)).await? {
            ChoFastResponse::LeaseRevoke(r) => Ok(r),
            other => Err(unexpected_variant("LeaseRevoke", &other)),
        }
    }

    /// Refreshes a lease's TTL deadline on the active Leader.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] on transport or consensus failure.
    pub async fn lease_keep_alive(
        &self,
        req: LeaseKeepAliveRequest,
    ) -> Result<LeaseKeepAliveResponse, ChoClientError> {
        match self.dispatch(ChoFastRequest::LeaseKeepAlive(req)).await? {
            ChoFastResponse::LeaseKeepAlive(r) => Ok(r),
            other => Err(unexpected_variant("LeaseKeepAlive", &other)),
        }
    }

    /// Queries remaining TTL and optionally attached keys of a lease.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] on transport or consensus failure.
    pub async fn lease_ttl(
        &self,
        req: LeaseTimeToLiveRequest,
    ) -> Result<LeaseTimeToLiveResponse, ChoClientError> {
        match self.dispatch(ChoFastRequest::LeaseTimeToLive(req)).await? {
            ChoFastResponse::LeaseTimeToLive(r) => Ok(r),
            other => Err(unexpected_variant("LeaseTimeToLive", &other)),
        }
    }

    /// Lists all voting and learner cluster members.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] on transport or consensus failure.
    pub async fn member_list(
        &self,
        linearizable: bool,
    ) -> Result<MemberListResponse, ChoClientError> {
        match self
            .dispatch(ChoFastRequest::MemberList(MemberListRequest {
                linearizable,
            }))
            .await?
        {
            ChoFastResponse::MemberList(r) => Ok(r),
            other => Err(unexpected_variant("MemberList", &other)),
        }
    }

    /// Dynamically adds a new Raft Learner (`is_learner = true`) or Voter (`is_learner = false`).
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] on invalid peer URLs or consensus failure.
    pub async fn member_add(
        &self,
        peer_urls: Vec<String>,
        is_learner: bool,
    ) -> Result<MemberAddResponse, ChoClientError> {
        match self
            .dispatch(ChoFastRequest::MemberAdd(MemberAddRequest {
                peer_urls,
                is_learner,
            }))
            .await?
        {
            ChoFastResponse::MemberAdd(r) => Ok(r),
            other => Err(unexpected_variant("MemberAdd", &other)),
        }
    }

    /// Promotes a caught-up Raft Learner (`id`) to a full voting member.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] if the learner is missing, not caught up, or consensus fails.
    pub async fn member_promote(&self, id: u64) -> Result<MemberPromoteResponse, ChoClientError> {
        match self
            .dispatch(ChoFastRequest::MemberPromote(MemberPromoteRequest { id }))
            .await?
        {
            ChoFastResponse::MemberPromote(r) => Ok(r),
            other => Err(unexpected_variant("MemberPromote", &other)),
        }
    }

    /// Removes a member (`id`) from the Raft cluster.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] if member is not found or consensus fails.
    pub async fn member_remove(&self, id: u64) -> Result<MemberRemoveResponse, ChoClientError> {
        match self
            .dispatch(ChoFastRequest::MemberRemove(MemberRemoveRequest { id }))
            .await?
        {
            ChoFastResponse::MemberRemove(r) => Ok(r),
            other => Err(unexpected_variant("MemberRemove", &other)),
        }
    }

    /// Queries `Maintenance/Status` of the connected node.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] on transport failure.
    pub async fn status(&self) -> Result<MaintenanceStatus, ChoClientError> {
        match self.dispatch(ChoFastRequest::Status).await? {
            ChoFastResponse::Status(s) => Ok(s),
            other => Err(unexpected_variant("Status", &other)),
        }
    }

    /// Downloads a consistent `Maintenance/Snapshot` image from the cluster.
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] on transport or snapshot failure.
    pub async fn snapshot(&self) -> Result<Vec<u8>, ChoClientError> {
        match self.dispatch(ChoFastRequest::Snapshot).await? {
            ChoFastResponse::Snapshot(blob) => Ok(blob),
            other => Err(unexpected_variant("Snapshot", &other)),
        }
    }

    /// Opens a streaming MVCC `Watch` over `[key, range_end)` starting at `start_revision`
    /// (`0` = live changes after current revision), waiting for the server's `created: true`
    /// confirmation frame before returning [`ChoWatchStream`].
    ///
    /// # Errors
    ///
    /// Returns [`ChoClientError`] if no endpoint is reachable.
    pub async fn watch(
        &self,
        key: Vec<u8>,
        range_end: Vec<u8>,
        start_revision: u64,
        prev_kv: bool,
    ) -> Result<ChoWatchStream, ChoClientError> {
        self.watch_request(WatchCreateRequest {
            key,
            range_end,
            start_revision,
            progress_notify: false,
            filters: crate::proto::WatchFilters::default(),
            prev_kv,
            watch_id: 0,
        })
        .await
    }

    #[doc = "Opens a filtered watch with the supplied revision and delivery options."]
    #[doc = "# Errors"]
    #[doc = "Returns the endpoint error when the watch cannot be opened."]
    pub async fn watch_request(
        &self,
        create: WatchCreateRequest,
    ) -> Result<ChoWatchStream, ChoClientError> {
        match &*self.backend {
            TransportBackend::Unix { socket_path } => Self::watch_unix(socket_path, create).await,
            TransportBackend::Tls { pool } => Self::watch_tls(pool, create).await,
            TransportBackend::UnixWithTlsFailover { socket_path, pool } => {
                if let Ok(s) = Self::watch_unix(socket_path, create.clone()).await {
                    Ok(s)
                } else {
                    Self::watch_tls(pool, create).await
                }
            }
        }
    }

    async fn dispatch(&self, req: ChoFastRequest) -> Result<ChoFastResponse, ChoClientError> {
        match &*self.backend {
            TransportBackend::Unix { socket_path } => {
                Self::call_unix_with_retry(socket_path, &req).await
            }
            TransportBackend::Tls { pool } => Self::call_tls_with_failover(pool, &req).await,
            TransportBackend::UnixWithTlsFailover { socket_path, pool } => {
                match Self::call_unix_once(socket_path, &req).await {
                    Ok(ChoFastResponse::Error(
                        ChoWireError::NotLeader { .. } | ChoWireError::Unavailable(_),
                    ))
                    | Err(_) => Self::call_tls_with_failover(pool, &req).await,
                    Ok(ChoFastResponse::Error(app_err)) => Err(ChoClientError::Remote(app_err)),
                    Ok(ok_resp) => Ok(ok_resp),
                }
            }
        }
    }

    async fn call_unix_once(
        socket_path: &Path,
        req: &ChoFastRequest,
    ) -> Result<ChoFastResponse, ChoClientError> {
        let mut stream = UnixStream::connect(socket_path).await?;
        write_fast_frame(&mut stream, req, DEFAULT_MAX_FAST_FRAME_BYTES).await?;
        let resp: Option<ChoFastResponse> =
            read_fast_frame(&mut stream, DEFAULT_MAX_FAST_FRAME_BYTES).await?;
        resp.ok_or_else(|| {
            ChoClientError::Transport("Unix socket closed before response".to_owned())
        })
    }

    async fn call_unix_with_retry(
        socket_path: &Path,
        req: &ChoFastRequest,
    ) -> Result<ChoFastResponse, ChoClientError> {
        for attempt in 0..25u32 {
            let resp = Self::call_unix_once(socket_path, req).await?;
            match resp {
                ChoFastResponse::Error(
                    err @ (ChoWireError::NotLeader { .. } | ChoWireError::Unavailable(_)),
                ) if attempt < 24 => {
                    let _ = err;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                }
                ChoFastResponse::Error(err) => return Err(ChoClientError::Remote(err)),
                ok => return Ok(ok),
            }
        }
        Err(ChoClientError::Transport(
            "Unix socket retries exhausted during cluster transition".to_owned(),
        ))
    }

    async fn call_tls_with_failover(
        pool: &TlsPool,
        req: &ChoFastRequest,
    ) -> Result<ChoFastResponse, ChoClientError> {
        let frame = encode_fast_frame(req, DEFAULT_MAX_FAST_FRAME_BYTES)?;
        let max_attempts = (pool.endpoints.read().len().max(3)) * 12;
        let mut last_err = String::from("no TLS endpoints available");

        for attempt in 0..max_attempts {
            let Some(ep) = pool.pick_endpoint() else {
                break;
            };
            match pool.call_once(&ep, frame.clone()).await {
                Ok(ChoFastResponse::Error(ChoWireError::NotLeader {
                    leader_client_urls, ..
                })) => {
                    if leader_client_urls.is_empty() || leader_client_urls.contains(&ep) {
                        pool.invalidate_endpoint(&ep);
                        tokio::time::sleep(Duration::from_millis(60)).await;
                    } else {
                        pool.update_leader_redirect(&leader_client_urls);
                    }
                    last_err = format!("endpoint {ep} is not leader");
                }
                Ok(ChoFastResponse::Error(ChoWireError::Unavailable(msg))) => {
                    pool.invalidate_endpoint(&ep);
                    last_err = msg;
                    if attempt + 1 < max_attempts {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                    }
                }
                Ok(ChoFastResponse::Error(app_err)) => {
                    return Err(ChoClientError::Remote(app_err));
                }
                Ok(ok_resp) => return Ok(ok_resp),
                Err(transport_err) => {
                    pool.invalidate_endpoint(&ep);
                    last_err = transport_err.to_string();
                    if attempt >= pool.endpoints.read().len() {
                        tokio::time::sleep(Duration::from_millis(40)).await;
                    }
                }
            }
        }
        Err(ChoClientError::Transport(format!(
            "all TLS endpoints failed after failover retries: {last_err}"
        )))
    }

    async fn watch_unix(
        socket_path: &Path,
        create: WatchCreateRequest,
    ) -> Result<ChoWatchStream, ChoClientError> {
        let mut stream = UnixStream::connect(socket_path).await?;
        write_fast_frame(
            &mut stream,
            &ChoFastRequest::Watch(create),
            DEFAULT_MAX_FAST_FRAME_BYTES,
        )
        .await?;

        let first: Option<ChoFastResponse> =
            read_fast_frame(&mut stream, DEFAULT_MAX_FAST_FRAME_BYTES).await?;
        let watch_id = match first {
            Some(ChoFastResponse::WatchItem(item)) if item.created => item.watch_id,
            Some(ChoFastResponse::Error(e)) => return Err(ChoClientError::Remote(e)),
            _ => {
                return Err(ChoClientError::Transport(
                    "missing initial Watch created confirmation on Unix socket".to_owned(),
                ));
            }
        };

        let (tx, rx) = mpsc::channel(128);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = tx.closed() => break,
                    frame_res = read_fast_frame::<_, ChoFastResponse>(&mut stream, DEFAULT_MAX_FAST_FRAME_BYTES) => {
                        match frame_res {
                            Ok(Some(ChoFastResponse::WatchItem(item))) => {
                                let is_canceled = item.canceled;
                                if tx.send(Ok(item)).await.is_err() || is_canceled {
                                    break;
                                }
                            }
                            Ok(Some(ChoFastResponse::Error(e))) => {
                                let _ = tx.send(Err(ChoClientError::Remote(e))).await;
                                break;
                            }
                            Ok(Some(_) | None) => break,
                            Err(e) => {
                                let _ = tx.send(Err(ChoClientError::Codec(e))).await;
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(ChoWatchStream { watch_id, rx })
    }

    #[allow(clippy::too_many_lines)]
    async fn watch_tls(
        pool: &Arc<TlsPool>,
        create: WatchCreateRequest,
    ) -> Result<ChoWatchStream, ChoClientError> {
        let frame =
            encode_fast_frame(&ChoFastRequest::Watch(create), DEFAULT_MAX_FAST_FRAME_BYTES)?;
        let tries = pool.endpoints.read().len().max(1) * 3;
        let mut last_err = String::from("no reachable TLS endpoint for Watch");

        for _ in 0..tries {
            let Some(ep) = pool.pick_endpoint() else {
                break;
            };
            let mut sender = match pool.get_or_connect(&ep).await {
                Ok(s) => s,
                Err(e) => {
                    pool.invalidate_endpoint(&ep);
                    last_err = e.to_string();
                    continue;
                }
            };
            let http_req = Request::builder()
                .method(Method::POST)
                .uri(FAST_RPC_WATCH_PATH)
                .header("content-type", "application/x-cho-postcard")
                .body(Full::new(frame.clone()))
                .map_err(|e| ChoClientError::Transport(e.to_string()))?;

            let resp =
                match tokio::time::timeout(Duration::from_secs(5), sender.send_request(http_req))
                    .await
                {
                    Ok(Ok(r)) if r.status() == StatusCode::OK => r,
                    Ok(Ok(r)) => {
                        pool.invalidate_endpoint(&ep);
                        last_err = format!("HTTP {} from {ep}", r.status());
                        continue;
                    }
                    Ok(Err(e)) => {
                        pool.invalidate_endpoint(&ep);
                        last_err = e.to_string();
                        continue;
                    }
                    Err(_) => {
                        pool.invalidate_endpoint(&ep);
                        last_err = format!("Watch connect timeout on {ep}");
                        continue;
                    }
                };

            let mut body = resp.into_body();
            let mut decoder = FastFrameDecoder::new(DEFAULT_MAX_FAST_FRAME_BYTES);
            let mut created_id = None;
            let mut early_items = Vec::new();

            while created_id.is_none() {
                let Some(chunk_res) = body.frame().await else {
                    break;
                };
                let Ok(h2_frame) = chunk_res else {
                    break;
                };
                if let Ok(data) = h2_frame.into_data() {
                    decoder.push_chunk(&data);
                    while let Some(msg) = decoder.next_frame::<ChoFastResponse>()? {
                        match msg {
                            ChoFastResponse::WatchItem(item)
                                if created_id.is_none() && item.created =>
                            {
                                created_id = Some(item.watch_id);
                            }
                            ChoFastResponse::WatchItem(item) => {
                                early_items.push(item);
                            }
                            ChoFastResponse::Error(e) => return Err(ChoClientError::Remote(e)),
                            _ => {}
                        }
                    }
                }
            }

            let Some(watch_id) = created_id else {
                pool.invalidate_endpoint(&ep);
                last_err = format!("missing Watch created frame from {ep}");
                continue;
            };

            let (tx, rx) = mpsc::channel(128);
            tokio::spawn(async move {
                for early in early_items {
                    let canceled = early.canceled;
                    if tx.send(Ok(early)).await.is_err() || canceled {
                        return;
                    }
                }
                loop {
                    tokio::select! {
                        biased;
                        () = tx.closed() => break,
                        next_f = body.frame() => {
                            let Some(res) = next_f else {
                                break;
                            };
                            let Ok(h2_frame) = res else {
                                break;
                            };
                            if let Ok(data) = h2_frame.into_data() {
                                decoder.push_chunk(&data);
                                loop {
                                    match decoder.next_frame::<ChoFastResponse>() {
                                        Ok(Some(ChoFastResponse::WatchItem(item))) => {
                                            let canceled = item.canceled;
                                            if tx.send(Ok(item)).await.is_err() || canceled {
                                                return;
                                            }
                                        }
                                        Ok(Some(ChoFastResponse::Error(e))) => {
                                            let _ = tx.send(Err(ChoClientError::Remote(e))).await;
                                            return;
                                        }
                                        Ok(Some(_)) => {}
                                        Ok(None) => break,
                                        Err(e) => {
                                            let _ = tx.send(Err(ChoClientError::Codec(e))).await;
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            });

            return Ok(ChoWatchStream { watch_id, rx });
        }

        Err(ChoClientError::Transport(last_err))
    }
}

/// Active streaming `Watch` handle returned by [`ChoClient::watch`].
#[derive(Debug)]
pub struct ChoWatchStream {
    watch_id: i64,
    rx: mpsc::Receiver<Result<WatchStreamItem, ChoClientError>>,
}

impl ChoWatchStream {
    /// Returns the server-assigned `watch_id`.
    #[must_use]
    pub const fn watch_id(&self) -> i64 {
        self.watch_id
    }

    /// Awaits the next [`WatchStreamItem`] batch (or `None` when the stream closes).
    pub async fn next_item(&mut self) -> Option<Result<WatchStreamItem, ChoClientError>> {
        self.rx.recv().await
    }
}

impl Stream for ChoWatchStream {
    type Item = Result<WatchStreamItem, ChoClientError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

fn unexpected_variant(expected: &str, got: &ChoFastResponse) -> ChoClientError {
    ChoClientError::Transport(format!("expected ChoFastResponse::{expected}, got {got:?}"))
}

fn build_client_tls_config(
    ca_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
    crl_pem: Option<&[u8]>,
) -> Result<Arc<ClientConfig>, ChoClientError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let ca_str = std::str::from_utf8(ca_pem)
        .map_err(|e| ChoClientError::Tls(format!("CA PEM is not valid UTF-8: {e}")))?;
    let cert_str = std::str::from_utf8(client_cert_pem)
        .map_err(|e| ChoClientError::Tls(format!("client cert PEM is not valid UTF-8: {e}")))?;
    let key_str = std::str::from_utf8(client_key_pem)
        .map_err(|e| ChoClientError::Tls(format!("client key PEM is not valid UTF-8: {e}")))?;

    let roots = Arc::new(
        Trust::rustls_roots(ca_str)
            .map_err(|e| ChoClientError::Tls(format!("invalid CA trust bundle: {e}")))?,
    );
    let crls = match crl_pem {
        Some(raw) => {
            if raw.iter().all(u8::is_ascii_whitespace) {
                return Err(ChoClientError::Tls(
                    "configured CRL bundle is empty".to_owned(),
                ));
            }
            let crl_str = std::str::from_utf8(raw)
                .map_err(|e| ChoClientError::Tls(format!("CRL PEM is not valid UTF-8: {e}")))?;
            let _ = Trust::from_pem(ca_str)
                .map_err(|e| ChoClientError::Tls(format!("invalid CA trust bundle: {e}")))?
                .with_crls(crl_str)
                .map_err(|e| ChoClientError::Tls(format!("invalid CRL bundle: {e}")))?;
            CertificateRevocationListDer::pem_slice_iter(raw)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| ChoClientError::Tls(format!("invalid CRL PEM: {e}")))?
        }
        None => Vec::new(),
    };
    let server_verifier = if crls.is_empty() {
        WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider)).build()
    } else {
        WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider))
            .with_crls(crls)
            .only_check_end_entity_revocation()
            .enforce_revocation_expiration()
            .build()
    }
    .map_err(|e| ChoClientError::Tls(format!("failed building WebPkiServerVerifier: {e}")))?;

    let chain = Chain::from_pem(cert_str)
        .map_err(|e| ChoClientError::Tls(format!("invalid client cert PEM: {e}")))?;
    let _info = chain
        .client_info(OffsetDateTime::now_utc())
        .map_err(|e| ChoClientError::Tls(format!("client cert rejected: {e}")))?;
    let certified = chain
        .certified_key(key_str, &provider)
        .map_err(|e| ChoClientError::Tls(format!("invalid client mTLS cert/key: {e}")))?;

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ChoClientError::Tls(format!("TLS protocol error: {e}")))?
        .with_webpki_verifier(server_verifier)
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_tls_rejects_empty_endpoints_and_malformed_urls() {
        let err_empty = ChoClient::connect_tls(Vec::new(), b"ca", b"cert", b"key")
            .await
            .unwrap_err();
        assert!(matches!(err_empty, ChoClientError::Transport(_)));

        let err_url =
            ChoClient::connect_tls(vec![":::not-a-url".to_owned()], b"ca", b"cert", b"key")
                .await
                .unwrap_err();
        assert!(matches!(err_url, ChoClientError::Transport(_)));

        let err_pem = ChoClient::connect_tls(
            vec!["https://127.0.0.1:2379".to_owned()],
            b"not-valid-pem",
            b"cert",
            b"key",
        )
        .await
        .unwrap_err();
        assert!(matches!(err_pem, ChoClientError::Tls(_)));
    }

    #[tokio::test]
    async fn connect_tls_rejects_server_only_expired_and_leaked_key_pems() {
        let now = OffsetDateTime::now_utc();
        let auth =
            zilliax::Authority::generate("cho-client-unit", zilliax::Algorithm::P256, now).unwrap();
        let server_id = zilliax::Identity::server(["127.0.0.1"]).unwrap();
        let server_bundle = auth.issuer.issue(&server_id, now).unwrap();
        let err_eku = ChoClient::connect_tls(
            vec!["https://127.0.0.1:2379".to_owned()],
            auth.root_pem().as_bytes(),
            server_bundle.chain.pem().as_bytes(),
            server_bundle.key_pem().as_bytes(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err_eku, ChoClientError::Tls(_)));

        let mut client_id = zilliax::Identity::client("cho-expired").unwrap();
        client_id.lifetime_seconds = 60;
        let expired_bundle = auth
            .issuer
            .issue(&client_id, now - time::Duration::seconds(120))
            .unwrap();
        let err_expired = ChoClient::connect_tls(
            vec!["https://127.0.0.1:2379".to_owned()],
            auth.root_pem().as_bytes(),
            expired_bundle.chain.pem().as_bytes(),
            expired_bundle.key_pem().as_bytes(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err_expired, ChoClientError::Tls(_)));

        let valid_client = auth
            .issuer
            .issue(&zilliax::Identity::client("cho-ok").unwrap(), now)
            .unwrap();
        let leaked_ca = format!("{}\n{}", auth.root_pem(), auth.root_key_pem());
        let err_leak = ChoClient::connect_tls(
            vec!["https://127.0.0.1:2379".to_owned()],
            leaked_ca.as_bytes(),
            valid_client.chain.pem().as_bytes(),
            valid_client.key_pem().as_bytes(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err_leak, ChoClientError::Tls(_)));
    }
}
