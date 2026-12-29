<div align="center">

```text
   ██████╗██╗  ██╗ ██████╗
  ██╔════╝██║  ██║██╔═══██╗
  ██║     ███████║██║   ██║
  ██║     ██╔══██║██║   ██║
  ╚██████╗██║  ██║╚██████╔╝
   ╚═════╝╚═╝  ╚═╝ ╚═════╝
  ━━━  L O R E W A L K E R   C O N S E N S U S   &   M V C C   E N G I N E  ━━━
```

### Pure Rust · etcd v3 API · OpenRaft · Windlord QUIC

</div>

Cho runs one [OpenRaft group](src/raft/node.rs) for both single-node and replicated deployments. Clients use mTLS gRPC or the native protocol on `:2379` and a local Unix socket. [Peers](src/raft/network.rs) exchange OpenRaft requests over authenticated QUIC on `:2380`.

## Build and run

```sh
cargo build --locked --release --bin cho
target/release/cho daemon --config /etc/cho/cho.toml
```

Configure [node identity, storage, TLS and the initial peer roster](src/server/config.rs) before startup. Follow the [volume and release procedure](docs/hearthstone-261229.md) for installation, restart and recovery.

```sh
cho ctl put /app/config '{"region":"global"}'
cho ctl get /app/ --prefix
cho ctl status
cho pki init --pki-dir /etc/cho/pki
```

Cluster TLS trust, constrained intermediate signing, CRL revocation, and zero-downtime rotation are backed by `zilliax`. Run `cho pki` to provision and rotate standalone clusters, and reload credentials in place via `SIGHUP` (`cho daemon`) or `ChoNodeHandle::reload_tls`.

## Library

Use the [Cargo features](Cargo.toml) to build the [client](src/client.rs) independently or embed [a server](src/server/mod.rs). The daemon uses mimalloc by default. [RegionWal](src/storage/wal.rs) persists the log. The [state machine](src/raft/state.rs) publishes MVCC revisions and [Watch events](src/raft/watch.rs) from [versioned radix trees](src/storage/mvcc/index.rs). [Incremental snapshots](src/storage/mvcc/image.rs) retain durable versions across restarts. [Windlord](src/storage/congestion.rs) controls admission and compaction pacing. [Dredge](src/storage/mvcc/key.rs) handles key encoding.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)
