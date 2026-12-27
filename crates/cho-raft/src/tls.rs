//! Strict `aws-lc-rs` mTLS configuration (`WebPkiClientVerifier`) and `:2380` TCP socket
//! tuning (`TCP_NOTSENT_LOWAT = 32 KiB` + optional `sscp_prob` congestion control).

use std::sync::Arc;

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use socket2::SockRef;
use tokio::net::TcpStream;

use crate::types::{RaftError, RaftTlsMaterial};

/// `32 KiB` `TCP_NOTSENT_LOWAT` threshold limiting unsent kernel socket buffer occupancy so large
/// Raft log or snapshot writes never bloat latency for concurrent HTTP/2 `Heartbeat`/`ReadIndex` frames.
pub const PEER_TCP_NOTSENT_LOWAT_BYTES: u32 = 32 * 1024;

/// Applies `TCP_NODELAY`, `TCP_NOTSENT_LOWAT = 32 KiB`, and optional `sscp_prob` TCP congestion
/// control to a peer `:2380` `TcpStream`.
pub fn configure_peer_tcp_socket(stream: &TcpStream, enable_sscp_prob: bool) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let _ = sock.set_tcp_notsent_lowat(PEER_TCP_NOTSENT_LOWAT_BYTES);
    if enable_sscp_prob {
        // Gracefully ignore ENOENT on hosts where `bpf_tcp_sscp_prob` is not yet registered.
        let _ = sock.set_tcp_congestion(b"sscp_prob");
    }
}

/// Parses PEM certificates from `pem_bytes` using `rustls_pki_types::pem::PemObject`.
///
/// # Errors
///
/// Returns [`RaftError::Tls`] if parsing fails or no certificate is present.
pub fn parse_cert_chain(pem_bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, RaftError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| RaftError::Tls(format!("invalid certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(RaftError::Tls(
            "certificate PEM contained zero certificates".to_owned(),
        ));
    }
    Ok(certs)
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

/// Builds an HTTP/2-only `rustls::ServerConfig` backed exclusively by `aws-lc-rs` and enforcing
/// mandatory client certificate verification via [`WebPkiClientVerifier`].
///
/// # Errors
///
/// Returns [`RaftError::Tls`] on invalid CA, leaf cert, or key material.
pub fn build_mtls_server_config(
    material: &RaftTlsMaterial,
) -> Result<Arc<ServerConfig>, RaftError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    for ca_cert in parse_cert_chain(&material.ca_pem)? {
        roots
            .add(ca_cert)
            .map_err(|e| RaftError::Tls(format!("failed adding CA root: {e}")))?;
    }

    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| RaftError::Tls(format!("failed building WebPkiClientVerifier: {e}")))?;

    let cert_chain = parse_cert_chain(&material.cert_pem)?;
    let key = parse_private_key(&material.key_pem)?;

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RaftError::Tls(format!("TLS protocol version config error: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key)
        .map_err(|e| RaftError::Tls(format!("invalid server cert/key pair: {e}")))?;

    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

/// Builds an HTTP/2-only `rustls::ClientConfig` backed exclusively by `aws-lc-rs` presenting
/// client mTLS credentials signed by the cluster CA.
///
/// # Errors
///
/// Returns [`RaftError::Tls`] on invalid CA, client cert, or key material.
pub fn build_mtls_client_config(
    material: &RaftTlsMaterial,
) -> Result<Arc<ClientConfig>, RaftError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    for ca_cert in parse_cert_chain(&material.ca_pem)? {
        roots
            .add(ca_cert)
            .map_err(|e| RaftError::Tls(format!("failed adding CA root: {e}")))?;
    }

    let cert_chain = parse_cert_chain(&material.cert_pem)?;
    let key = parse_private_key(&material.key_pem)?;

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RaftError::Tls(format!("TLS protocol version config error: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, key)
        .map_err(|e| RaftError::Tls(format!("invalid client cert/key pair: {e}")))?;

    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}
