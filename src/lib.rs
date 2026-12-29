//! Standalone pure-Rust `etcd v3`-compatible distributed consensus store powered by `windlord`
//! QUIC (`SSCP-PROB`) WAN replication, a sequential `RegionWal` and versioned radix indexes,
//! and `aws-lc-rs` `AES-256-GCM` envelope encryption.
//!
//! Feature flags:
//! - `proto`: canonical MVCC/RPC types, zero-`protoc` `etcd v3` Protobuf wire codec, gRPC framing,
//!   and `postcard` fast-path framing.
//! - `client`: async Unix Domain Socket and mTLS HTTP/2 `postcard` fast-path client.
//! - `storage`: durable storage (`RegionWal`, `MvccEngine`) and
//!   `windlord::prob` NVMe congestion controller.
//! - `raft`: `OpenRaft` consensus, linearizable `ReadIndex`, zero-gap `WatchHub`, and native
//!   `:2380` QUIC peer transport backed by `windlord::quinn`.
//! - `server`: node lifecycle handle, `:2379` `etcd v3` mTLS gRPC server, UDS fast-path server,
//!   and zero-downtime TLS/CRL hot-reload ([`ChoNodeHandle::reload_tls`]).
//! - `cli`: `cho` daemon (with `SIGHUP` TLS/CRL reload), `cho ctl`, and `zilliax`-backed
//!   `cho pki` command-line binary.
//! - `mimalloc`: `mimalloc` global allocator for the `cho` binary.

#[cfg(feature = "proto")]
pub mod proto;

#[cfg(feature = "storage")]
#[doc = "Ordered WAL, in-memory MVCC, snapshots and admission control."]
pub mod storage;

#[cfg(feature = "raft")]
#[doc = "Single-group `OpenRaft` consensus and replicated state."]
pub mod raft;

#[cfg(feature = "client")]
pub mod client;

#[cfg(feature = "server")]
pub mod server;

#[cfg(feature = "server")]
pub use server::{ChoDaemonToml, ChoError, ChoNodeConfig, ChoNodeHandle, ChoTlsConfig, start_node};
