//! Strict `aws-lc-rs` mTLS configuration backed by `zilliax` trust, EKU, key-match, and CRL
//! validation for `:2379` TCP HTTP/2 and `:2380` QUIC TLS 1.3 Raft peer transport, plus `8 MiB`
//! UDP socket buffer tuning.

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::sign::SingleCertAndKey;
use rustls::{ClientConfig, ServerConfig};
use socket2::{Domain, Protocol, Socket, Type};
use time::OffsetDateTime;
use zilliax::{CertificateInfo, Chain, Trust};

use crate::raft::types::{RaftError, RaftTlsMaterial};

/// ALPN protocol identifier for `:2380` Raft peer QUIC transport.
pub const PEER_QUIC_ALPN: &[u8] = b"cho-openraft-quic/4";

/// Target OS UDP receive/send buffer size (`8 MiB`) for high-BDP cross-continent QUIC links.
pub const PEER_UDP_SOCKET_BUFFER_BYTES: usize = 8 * 1024 * 1024;

pub(crate) struct VerifiedServerTls {
    pub(crate) config: Arc<ServerConfig>,
    pub(crate) client_verifier: Arc<dyn ClientCertVerifier>,
    pub(crate) info: CertificateInfo,
}

pub(crate) struct VerifiedClientTls {
    pub(crate) config: Arc<ClientConfig>,
    pub(crate) server_verifier: Arc<dyn ServerCertVerifier>,
    pub(crate) info: CertificateInfo,
}

/// Binds a non-blocking UDP socket on `addr` tuned with `8 MiB` `SO_RCVBUF` / `SO_SNDBUF`
/// (gracefully clamping if the host kernel caps `rmem_max` / `wmem_max`).
///
/// # Errors
///
/// Returns [`RaftError::Io`] if creating or binding the UDP socket fails.
pub fn bind_tuned_peer_udp_socket(addr: SocketAddr) -> Result<std::net::UdpSocket, RaftError> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = socket.set_recv_buffer_size(PEER_UDP_SOCKET_BUFFER_BYTES);
    let _ = socket.set_send_buffer_size(PEER_UDP_SOCKET_BUFFER_BYTES);
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

fn pem_str<'a>(bytes: &'a [u8], label: &str) -> Result<&'a str, RaftError> {
    std::str::from_utf8(bytes)
        .map_err(|e| RaftError::Tls(format!("{label} PEM is not valid UTF-8: {e}")))
}

/// Parses and validates PEM certificates from `pem_bytes` via [`zilliax::Chain`], rejecting
/// private key material embedded in public PEM files.
///
/// # Errors
///
/// Returns [`RaftError::Tls`] if parsing fails, the chain is malformed, or no certificate exists.
pub fn parse_cert_chain(pem_bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, RaftError> {
    let text = pem_str(pem_bytes, "certificate")?;
    let chain = Chain::from_pem(text)
        .map_err(|e| RaftError::Tls(format!("invalid certificate PEM: {e}")))?;
    chain
        .der()
        .map_err(|e| RaftError::Tls(format!("invalid certificate chain: {e}")))
}

/// Parses a single private key from `pem_bytes`.
///
/// # Errors
///
/// Returns [`RaftError::Tls`] if parsing fails.
pub fn parse_private_key(pem_bytes: &[u8]) -> Result<PrivateKeyDer<'static>, RaftError> {
    PrivateKeyDer::from_pem_slice(pem_bytes)
        .map_err(|e| RaftError::Tls(format!("invalid private key PEM: {e}")))
}

struct VerifierSet {
    client: Arc<dyn ClientCertVerifier>,
    server: Arc<WebPkiServerVerifier>,
}

fn build_verifiers(
    material: &RaftTlsMaterial,
    provider: &Arc<CryptoProvider>,
) -> Result<VerifierSet, RaftError> {
    let ca_str = pem_str(&material.ca_pem, "CA")?;
    let roots = Arc::new(
        Trust::rustls_roots(ca_str)
            .map_err(|e| RaftError::Tls(format!("invalid CA trust bundle: {e}")))?,
    );

    let crls = match material.crl_pem.as_deref() {
        Some(raw) => {
            if raw.iter().all(u8::is_ascii_whitespace) {
                return Err(RaftError::Tls("configured CRL bundle is empty".to_owned()));
            }
            let crl_str = pem_str(raw, "CRL")?;
            let _ = Trust::from_pem(ca_str)
                .map_err(|e| RaftError::Tls(format!("invalid CA trust bundle: {e}")))?
                .with_crls(crl_str)
                .map_err(|e| RaftError::Tls(format!("invalid CRL bundle: {e}")))?;
            CertificateRevocationListDer::pem_slice_iter(raw)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| RaftError::Tls(format!("invalid CRL PEM: {e}")))?
        }
        None => Vec::new(),
    };

    let client_verifier = if crls.is_empty() {
        WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(provider))
            .build()
    } else {
        WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(provider))
            .with_crls(crls.clone())
            .only_check_end_entity_revocation()
            .enforce_revocation_expiration()
            .build()
    }
    .map_err(|e| RaftError::Tls(format!("failed building WebPkiClientVerifier: {e}")))?;

    let server_verifier = if crls.is_empty() {
        WebPkiServerVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(provider))
            .build()
    } else {
        WebPkiServerVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(provider))
            .with_crls(crls)
            .only_check_end_entity_revocation()
            .enforce_revocation_expiration()
            .build()
    }
    .map_err(|e| RaftError::Tls(format!("failed building WebPkiServerVerifier: {e}")))?;

    Ok(VerifierSet {
        client: client_verifier,
        server: server_verifier,
    })
}

fn load_certified_key(
    material: &RaftTlsMaterial,
    provider: &CryptoProvider,
    require_server: bool,
    require_client: bool,
) -> Result<(Arc<SingleCertAndKey>, CertificateInfo), RaftError> {
    let cert_str = pem_str(&material.cert_pem, "leaf certificate")?;
    let key_str = pem_str(&material.key_pem, "private key")?;
    let chain =
        Chain::from_pem(cert_str).map_err(|e| RaftError::Tls(format!("invalid leaf PEM: {e}")))?;
    let now = OffsetDateTime::now_utc();
    let info = match (require_server, require_client) {
        (true, true) => {
            let server_id = chain
                .server_identity(now)
                .map_err(|e| RaftError::Tls(format!("peer cert lacks valid server usage: {e}")))?;
            let _ = chain
                .client_info(now)
                .map_err(|e| RaftError::Tls(format!("peer cert lacks valid client usage: {e}")))?;
            server_id.info
        }
        (true, false) => {
            chain
                .server_identity(now)
                .map_err(|e| RaftError::Tls(format!("server cert rejected: {e}")))?
                .info
        }
        (false, true) => chain
            .client_info(now)
            .map_err(|e| RaftError::Tls(format!("client cert rejected: {e}")))?,
        (false, false) => chain
            .info()
            .map_err(|e| RaftError::Tls(format!("invalid certificate info: {e}")))?,
    };
    let certified = chain
        .certified_key(key_str, provider)
        .map_err(|e| RaftError::Tls(format!("invalid cert/key pair: {e}")))?;
    Ok((Arc::new(SingleCertAndKey::from(certified)), info))
}

fn self_verify_peer_chain(
    material: &RaftTlsMaterial,
    client_verifier: &Arc<dyn ClientCertVerifier>,
) -> Result<(), RaftError> {
    let certs = parse_cert_chain(&material.cert_pem)?;
    let (leaf, intermediates) = certs
        .split_first()
        .ok_or_else(|| RaftError::Tls("peer certificate chain is empty".to_owned()))?;
    client_verifier
        .verify_client_cert(leaf, intermediates, UnixTime::now())
        .map(|_| ())
        .map_err(|e| RaftError::Tls(format!("peer cert failed local CA/CRL check: {e}")))
}

pub(crate) fn build_mtls_server_bundle(
    material: &RaftTlsMaterial,
) -> Result<VerifiedServerTls, RaftError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifiers = build_verifiers(material, &provider)?;
    let (identity, info) = load_certified_key(material, &provider, true, false)?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RaftError::Tls(format!("TLS protocol version config error: {e}")))?
        .with_client_cert_verifier(Arc::clone(&verifiers.client))
        .with_cert_resolver(identity);
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(VerifiedServerTls {
        config: Arc::new(cfg),
        client_verifier: verifiers.client,
        info,
    })
}

pub(crate) fn build_mtls_client_bundle(
    material: &RaftTlsMaterial,
) -> Result<VerifiedClientTls, RaftError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifiers = build_verifiers(material, &provider)?;
    // Do NOT self-verify the presented client cert against `ca_pem`: `:2379` clients may
    // legitimately trust the server CA while presenting another CA's leaf (e.g. negative tests).
    let (identity, info) = load_certified_key(material, &provider, false, true)?;
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RaftError::Tls(format!("TLS protocol version config error: {e}")))?
        .with_webpki_verifier(Arc::clone(&verifiers.server))
        .with_client_cert_resolver(identity);
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(VerifiedClientTls {
        config: Arc::new(cfg),
        server_verifier: verifiers.server,
        info,
    })
}

pub(crate) fn build_quic_mtls_server_bundle(
    material: &RaftTlsMaterial,
) -> Result<VerifiedServerTls, RaftError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifiers = build_verifiers(material, &provider)?;
    let (identity, info) = load_certified_key(material, &provider, true, true)?;
    self_verify_peer_chain(material, &verifiers.client)?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| RaftError::Tls(format!("TLS protocol version config error: {e}")))?
        .with_client_cert_verifier(Arc::clone(&verifiers.client))
        .with_cert_resolver(identity);
    cfg.alpn_protocols = vec![PEER_QUIC_ALPN.to_vec()];
    cfg.max_early_data_size = 0;
    Ok(VerifiedServerTls {
        config: Arc::new(cfg),
        client_verifier: verifiers.client,
        info,
    })
}

pub(crate) fn build_quic_mtls_client_bundle(
    material: &RaftTlsMaterial,
) -> Result<VerifiedClientTls, RaftError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifiers = build_verifiers(material, &provider)?;
    let (identity, info) = load_certified_key(material, &provider, true, true)?;
    self_verify_peer_chain(material, &verifiers.client)?;
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| RaftError::Tls(format!("TLS protocol version config error: {e}")))?
        .with_webpki_verifier(Arc::clone(&verifiers.server))
        .with_client_cert_resolver(identity);
    cfg.alpn_protocols = vec![PEER_QUIC_ALPN.to_vec()];
    Ok(VerifiedClientTls {
        config: Arc::new(cfg),
        server_verifier: verifiers.server,
        info,
    })
}

/// Builds an HTTP/2-only `rustls::ServerConfig` backed exclusively by `aws-lc-rs` and enforcing
/// mandatory client certificate verification via [`WebPkiClientVerifier`].
///
/// # Errors
///
/// Returns [`RaftError::Tls`] on invalid CA, CRL, leaf cert, EKU, or key material.
pub fn build_mtls_server_config(
    material: &RaftTlsMaterial,
) -> Result<Arc<ServerConfig>, RaftError> {
    Ok(build_mtls_server_bundle(material)?.config)
}

/// Builds an HTTP/2-only `rustls::ClientConfig` backed exclusively by `aws-lc-rs` presenting
/// client mTLS credentials signed with `ClientAuth` EKU.
///
/// # Errors
///
/// Returns [`RaftError::Tls`] on invalid CA, CRL, client cert, EKU, or key material.
pub fn build_mtls_client_config(
    material: &RaftTlsMaterial,
) -> Result<Arc<ClientConfig>, RaftError> {
    Ok(build_mtls_client_bundle(material)?.config)
}

/// Builds a TLS 1.3 QUIC `rustls::ServerConfig` enforcing mandatory peer mTLS via
/// [`WebPkiClientVerifier`] with ALPN [`PEER_QUIC_ALPN`].
///
/// # Errors
///
/// Returns [`RaftError::Tls`] on invalid CA, CRL, peer cert, dual EKU, or key material.
pub fn build_quic_mtls_server_config(
    material: &RaftTlsMaterial,
) -> Result<Arc<ServerConfig>, RaftError> {
    Ok(build_quic_mtls_server_bundle(material)?.config)
}

/// Builds a TLS 1.3 QUIC `rustls::ClientConfig` presenting peer mTLS credentials with ALPN
/// [`PEER_QUIC_ALPN`].
///
/// # Errors
///
/// Returns [`RaftError::Tls`] on invalid CA, CRL, peer cert, dual EKU, or key material.
pub fn build_quic_mtls_client_config(
    material: &RaftTlsMaterial,
) -> Result<Arc<ClientConfig>, RaftError> {
    Ok(build_quic_mtls_client_bundle(material)?.config)
}
