//! Strict `aws-lc-rs` mTLS configuration (`WebPkiClientVerifier`) for `:2379` TCP HTTP/2 and
//! `:2380` QUIC TLS 1.3 Raft peer transport, plus `8 MiB` UDP socket buffer tuning.

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::TcpStream;

use crate::raft::types::{RaftError, RaftTlsMaterial};

/// `32 KiB` `TCP_NOTSENT_LOWAT` threshold for TCP peer sockets (legacy helper).
pub const PEER_TCP_NOTSENT_LOWAT_BYTES: u32 = 32 * 1024;

/// ALPN protocol identifier for `:2380` Raft peer QUIC transport.
pub const PEER_QUIC_ALPN: &[u8] = b"cho-openraft-quic/2";

/// Target OS UDP receive/send buffer size (`8 MiB`) for high-BDP cross-continent QUIC links.
pub const PEER_UDP_SOCKET_BUFFER_BYTES: usize = 8 * 1024 * 1024;

/// Applies `TCP_NODELAY`, `TCP_NOTSENT_LOWAT = 32 KiB`, and optional `sscp_prob` TCP congestion
/// control to a TCP `TcpStream`.
pub fn configure_peer_tcp_socket(stream: &TcpStream, enable_sscp_prob: bool) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let _ = sock.set_tcp_notsent_lowat(PEER_TCP_NOTSENT_LOWAT_BYTES);
    if enable_sscp_prob {
        // Gracefully ignore ENOENT on hosts where `bpf_tcp_sscp_prob` is not yet registered.
        let _ = sock.set_tcp_congestion(b"sscp_prob");
    }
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

fn build_server_config_with_alpn(
    material: &RaftTlsMaterial,
    alpn: &[u8],
    tls13_only: bool,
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

    let builder = ServerConfig::builder_with_provider(provider);
    let versioned = if tls13_only {
        builder.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(|e| RaftError::Tls(format!("TLS protocol version config error: {e}")))?;

    let mut cfg = versioned
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key)
        .map_err(|e| RaftError::Tls(format!("invalid server cert/key pair: {e}")))?;

    cfg.alpn_protocols = vec![alpn.to_vec()];
    if tls13_only {
        cfg.max_early_data_size = 0;
    }
    Ok(Arc::new(cfg))
}

fn build_client_config_with_alpn(
    material: &RaftTlsMaterial,
    alpn: &[u8],
    tls13_only: bool,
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

    let builder = ClientConfig::builder_with_provider(provider);
    let versioned = if tls13_only {
        builder.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(|e| RaftError::Tls(format!("TLS protocol version config error: {e}")))?;

    let mut cfg = versioned
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, key)
        .map_err(|e| RaftError::Tls(format!("invalid client cert/key pair: {e}")))?;

    cfg.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(cfg))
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
    build_server_config_with_alpn(material, b"h2", false)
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
    build_client_config_with_alpn(material, b"h2", false)
}

/// Builds a TLS 1.3 QUIC `rustls::ServerConfig` enforcing mandatory peer mTLS via
/// [`WebPkiClientVerifier`] with ALPN [`PEER_QUIC_ALPN`].
///
/// # Errors
///
/// Returns [`RaftError::Tls`] on invalid CA, leaf cert, or key material.
pub fn build_quic_mtls_server_config(
    material: &RaftTlsMaterial,
) -> Result<Arc<ServerConfig>, RaftError> {
    build_server_config_with_alpn(material, PEER_QUIC_ALPN, true)
}

/// Builds a TLS 1.3 QUIC `rustls::ClientConfig` presenting peer mTLS credentials with ALPN
/// [`PEER_QUIC_ALPN`].
///
/// # Errors
///
/// Returns [`RaftError::Tls`] on invalid CA, client cert, or key material.
pub fn build_quic_mtls_client_config(
    material: &RaftTlsMaterial,
) -> Result<Arc<ClientConfig>, RaftError> {
    build_client_config_with_alpn(material, PEER_QUIC_ALPN, true)
}
