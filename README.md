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

### 纯 Rust · `etcd v3` 兼容 · 面向跨洲广域网优化的三层存储与 QUIC 共识引擎

**`#![forbid(unsafe_code)]` · 单 Crate `cho` · `:2380` 原生 QUIC (`windlord::quinn` `SSCP-PROB`) · `RegionWal` + `S3-FIFO` + `redb` MVCC · `AES-256-GCM` 信封加密**

</div>

---

## 核心特性

- **单一 Crate 架构（`cho`）**：将 `proto` / `storage` / `raft` / `client` / `server` / `cli` 统一收口到顶层单个 `cho` 包，通过 Cargo `[features]` 按需裁剪，零子 Crate 碎片。
- **跨洲广域网 `:2380` QUIC 复制引擎**：
  - 使用 `quinn 0.11` + TLS 1.3 mTLS（ALPN `cho-raft-quic/1`，`WebPkiClientVerifier`）替代单 TCP 连接 HTTP/2，彻底消除队头阻塞（HoL）。
  - 集成用户态 [`windlord::quinn`](https://github.com/NozdormuCDN/windlord) `SSCP-PROB` 拥塞控制（默认 `32 MiB` 高 BDP 窗口、`8 MiB` UDP 缓冲与无锁 `ProbTelemetryCollector` 遥测）。
  - 支持 **并发 WAL Group-Commit 批处理**（单次 `fdatasync` 最多合并 `512` 条提议）、**per-peer 流水线 `AppendEntries`**（默认最多 `16` 批并发在途）及 **RTT 自适应 RPC 超时**。
  - 提供 `ChoNodeConfig::with_wan_profile()` / `RaftConfig::with_wan_profile()` 一键广域网预设（`heartbeat = 150ms`，`election_timeout = 1200..2200ms`）。
- **三层存储流水线**：
  - Tier 0 `RegionWal`：预分配顺序段（`28B` 魔数 + `crc32fast` 帧头）、微批 `write_at` + `sync_data()`、无锁 `read_at` 复制读、快照后整段 `unlink`。
  - Tier 1 `ShardedS3Fifo` + `RangeSingleflight`：`10% Small / 90% Main + Ghost` 抗全表扫描明文缓存，驱逐自动 `zeroize`。
  - Tier 2 `RedbMvccEngine`：复合键 `(key, !rev_be)` 精确历史快照分页、`aws-lc-rs` `AES-256-GCM` 信封加密（绑定 `AAD = key || mod_rev.to_le_bytes()`）。
- **独立运行与协议兼容**：
  - 默认独立路径为 `/etc/cho/cho.toml` 与 `/var/lib/cho`（兼容旧 TOML 字段别名）。
  - `:2379` 保留 mTLS HTTP/2 `etcd v3` gRPC 兼容层与 `/cho.v1.Fast/*` `postcard` 快路径；本地提供 `/run/cho/cho.sock` Unix Domain Socket 快路径。

## Feature Flags

The [storage feature](Cargo.toml) uses [Dredge for MVCC key encoding and decoding](src/storage/mvcc/key.rs) and [Windlord for write admission and compaction pacing](src/storage/congestion.rs). The [Raft peer transport](src/raft/transport.rs) enables Windlord’s Quinn adapter.

| Feature | 默认 | 说明 |
| :--- | :---: | :--- |
| `proto` | - | MVCC/RPC 类型、零 `protoc` `etcd v3` Protobuf 编解码、gRPC 与 `postcard` 帧 |
| `client` | - | `ChoClient`（UDS + mTLS HTTP/2 自动故障切换与 Leader 重定向） |
| `storage` | - | `RegionWal`、`ShardedS3Fifo`、`RedbMvccEngine`、`windlord::prob` 拥塞控制 |
| `raft` | - | `RaftNode`、`ReadIndex`、`WatchHub`、`:2380` 原生 QUIC (`windlord::quinn`) |
| `server` | ✓ | `ChoNodeHandle`、`:2379` `etcd v3` mTLS gRPC 网关、UDS 服务 |
| `cli` | ✓ | `cho` 守护进程与 `cho ctl` CLI |
| `mimalloc` | ✓ | `cho` 二进制全局分配器 |

## 快速上手

```bash
# 运行完整 CI（fmt、多 feature-slice clippy -D warnings、单元/HA/跨洲 WAN 集成测试、doc、policy）
cargo xtask ci

# 启动独立守护进程
cho daemon --config /etc/cho/cho.toml

# 使用 cho ctl
cho ctl put /app/config '{"region":"global"}'
cho ctl get /app/ --prefix
cho ctl status
```

[Hearthstone release compatibility, shutdown and restore checks](docs/hearthstone-261228.md)

## 许可协议（License）

本项目采用 **[MIT + NO CLAUDE License (`MITNC-1.0`)](LICENSE)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）。
详情请参阅仓库根目录 [LICENSE](LICENSE)。
