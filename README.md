# `cho` — Pure-Rust `etcd v3`-Compatible Distributed Consensus Store

`cho` (Lorewalker Cho) is a Layer-0 `#![forbid(unsafe_code)]`, pure-Rust `etcd v3`-compatible distributed consensus key-value store designed for both single-node bare-metal deployments and 3/5-node high-availability clusters, with zero Kubernetes coupling.

## Architecture

- **Tier 0 (`RegionWal`)**: Pre-allocated sequential segment files (`28B` magic + `crc32fast` frame headers), micro-batched `FileExt::write_at` + `fdatasync`, lock-free `FileExt::read_at` replication reads, whole-segment `unlink` truncation after Raft snapshots, and crash-tail recovery.
- **Tier 1 (`ShardedS3Fifo` + `RangeSingleflight`)**: Scan-resistant `10% Small / 90% Main + Ghost` compact-slot plaintext arena caching `(mod_revision, Zeroizing<Vec<u8>>)` entries with explicit zeroization on eviction, plus Singleflight read coalescing for concurrent range scans.
- **Tier 2 (`RedbMvccEngine`)**: Composite `(key, !rev_be)` multi-version B-Tree supporting exact $O(\log N)$ historical `Range(revision = R, limit = N)` snapshot pagination, `REV_INDEX` watch catch-up and incremental `Compact(rev)`, `aws-lc-rs` `AES-256-GCM` envelope encryption (`AAD = key || mod_rev.to_le_bytes()`), and amortized batch commits backed by WAL replay.
- **Congestion Control (`windlord-prob`)**: Fixed-point `104B ProbEngine` (`tick_scale = 10`, `100 ns/tick`) + `16B BudgetPacer` governing adaptive WAL group-commit delays (`0 µs` -> `100 µs..1 ms` -> `2..5 ms`), paced background compaction (paused in `DEC`), and client write admission backpressure (`cong_q >= 52428`).
- **Consensus & Dual Transport (`cho-raft` / `cho` / `cho-client`)**:
  - 1-node instant-quorum mode and 3/5-node HA Raft (`PreVote`, `Leader`, `Follower`, `Learner` catch-up + `MemberPromote`, linearizable `ReadIndex`, leader-proposed `ExpireLease`, zero-gap `WatchHub`).
  - `:2379` `etcd v3` mTLS gRPC (`KV`, `Watch`, `Lease`, `Cluster`, `Maintenance`) with zero `protoc` hand-crafted wire codec.
  - `/run/cho/cho.sock` Unix Domain Socket and mTLS HTTP/2 `postcard` fast-path RPC with automatic multi-endpoint failover and leader redirect following.

## Verification

```bash
cargo xtask ci
```
