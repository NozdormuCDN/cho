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

### 📜 纯 Rust · `etcd v3` 协议兼容的三层存储与零浮点拥塞感知 Raft 共识引擎

**`#![forbid(unsafe_code)]` · `RegionWal` + `S3-FIFO` + `redb` MVCC · `AES-256-GCM` 静态信封加密 · `windlord-prob` `104B` 磁盘步进 · UDS `postcard` & `:2379` mTLS 双通道**

<p>
  <img alt="Rust Edition 2024" src="https://img.shields.io/badge/Rust-2024%20Edition-f74c00?style=for-the-badge&logo=rust&logoColor=white" />
  <img alt="Safety forbid unsafe_code" src="https://img.shields.io/badge/Safety-%23!%5Bforbid(unsafe__code)%5D-2ea44f?style=for-the-badge" />
  <img alt="Protocol etcd v3 + UDS Postcard" src="https://img.shields.io/badge/Wire-etcd%20v3%20gRPC%20%2B%20UDS%20Postcard-0969da?style=for-the-badge" />
  <img alt="Crypto aws-lc-rs AES-256-GCM" src="https://img.shields.io/badge/Crypto-aws--lc--rs%20AES--256--GCM-blueviolet?style=for-the-badge" />
  <img alt="Congestion windlord-prob 104B" src="https://img.shields.io/badge/I%2FO%20Pacing-windlord--prob%20104B-d97706?style=for-the-badge" />
  <img alt="License MIT" src="https://img.shields.io/badge/License-MIT-lightgrey?style=for-the-badge" />
</p>

<p>
  <a href="#-核心亮点">核心亮点</a> •
  <a href="#-架构分层与三层存储流水线">架构分层</a> •
  <a href="#-核心机制与对标矩阵">核心机制对标</a> •
  <a href="#-工作区结构">工作区结构</a> •
  <a href="#-快速上手">快速上手</a> •
  <a href="#-生态联动">生态联动</a>
</p>

</div>

---

## ✨ 核心亮点

**Cho（游学者周卓）** 是面向云原生控制面、不可变裸金属操作系统与高并发配置中心打造的 **Layer-0 纯血 Rust 分布式共识 KV 存储引擎**。它完全摒弃 Go 运行时 GC 停顿、`bbolt` 全局 `mmap` 页分裂抖动以及 `protoc` 外部代码生成依赖，既可在单机裸金属以 **1-Node Instant-Quorum** 极速运行，亦可无缝扩容为 **3/5 节点 PreVote + Learner 高可用 Raft 集群**，且对 Kubernetes 保持 **零业务耦合**。

<table>
  <tr>
    <td width="50%">
      <strong>🏛️ 三层存储流水线（WAL → S3-FIFO → <code>redb</code> MVCC）</strong><br/>
      <b>Tier 0 <code>RegionWal</code></b> 采用预分配顺序段文件（<code>28B</code> 魔数 + <code>crc32fast</code> 帧头）、微批 <code>write_at</code> + <code>fdatasync</code> 与无锁 <code>read_at</code> 复制读，快照后整段 <code>unlink</code> 零碎片回收；<b>Tier 1 <code>ShardedS3Fifo</code></b> 以 <code>10% Small / 90% Main + Ghost</code> 抗全表扫描明文缓存配合 <code>RangeSingleflight</code> 合并突发并发读；<b>Tier 2 <code>RedbMvccEngine</code></b> 以复合键 <code>(key, !rev_be)</code> 实现精确 $O(\log N)$ 历史版本分页快照读与增量 <code>Compact(rev)</code>。
    </td>
    <td width="50%">
      <strong>🌪️ <code>windlord-prob</code> 零浮点 NVMe 拥塞闭环</strong><br/>
      直接内嵌 <a href="https://github.com/NozdormuCDN/windlord">Windlord</a> 的 <code>104B ProbEngine</code>（标定 <code>tick_scale = 10</code>，<code>100 ns/tick</code>）与 <code>16B BudgetPacer</code>：实时观测每次 WAL / <code>redb</code> 落盘时延，动态调节自适应 Group-Commit 微批窗口（<code>0 µs → 100 µs..1 ms → 2..5 ms</code>），在 <code>DEC</code> 排空期自动暂停后台 MVCC 压缩，并在 <code>cong_q &gt;= 52428</code>（<code>0.80</code>）时平滑收缩客户端写入并发上限，彻底根除磁盘长尾雪崩。
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>🔐 全工作区 <code>#![forbid(unsafe_code)]</code> 与信封加密</strong><br/>
      从网络编解码、Raft 状态机到三级存储全量禁止 <code>unsafe</code>、<code>unwrap()</code> 与 <code>expect()</code>。密码学底座独占 <code>aws-lc-rs</code>：落盘层支持基于 KEK 的 <code>AES-256-GCM</code> 信封加密（绑定 <code>AAD = key || mod_rev.to_le_bytes()</code> 防重放篡改），内存缓存驱逐时通过 <code>Zeroizing&lt;Vec&lt;u8&gt;&gt;</code> 立即擦除明文残余。
    </td>
    <td width="50%">
      <strong>⚡ 双协议传输：<code>:2379</code> <code>etcd v3</code> + UDS <code>postcard</code> 快路径</strong><br/>
      对外提供零 <code>protoc</code> 手写线缆编解码的 <code>:2379</code> <code>etcd v3</code> mTLS HTTP/2 gRPC（覆盖 <code>KV</code> / <code>Watch</code> / <code>Lease</code> / <code>Cluster</code> / <code>Maintenance</code>）；对同机控制面提供 <code>/run/cho/cho.sock</code> Unix Domain Socket + mTLS HTTP/2 <code>postcard</code> 二进制快路径，<code>cho-client</code> 内置自动故障切换与 Leader 重定向追踪。
    </td>
  </tr>
</table>

---

## 🏗️ 架构分层与三层存储流水线

```mermaid
flowchart TB
    subgraph Clients["客户端与控制面接入"]
        EtcdCli["etcdctl / 标准 etcd v3 客户端"]
        ChoCli["cho-client / cho ctl (自动 Failover & Leader 追踪)"]
    end

    subgraph Transport["双通道零 unsafe 接入层 (cho)"]
        Grpc[":2379 etcd v3 mTLS HTTP/2 gRPC (KV · Watch · Lease · Cluster · Maintenance)"]
        FastPath["/run/cho/cho.sock UDS & mTLS HTTP/2 Postcard Fast-Path"]
        PeerRpc[":2380 Peer mTLS Raft Transport"]
    end

    subgraph Consensus["Raft 共识与线性一致层 (cho-raft)"]
        RaftCore["1-Node Instant-Quorum / 3-5 Node HA Raft (PreVote · Learner · ReadIndex)"]
        LeaseMgr["Leader-Proposed ExpireLease & TTL KeepAlive"]
        WatchHub["Zero-Gap MVCC WatchHub (REV_INDEX 历史追赶 + 实时广播)"]
    end

    subgraph Storage["三层存储与拥塞控制引擎 (cho-storage)"]
        Prob["ChoCongestionController (windlord-prob 104B ProbEngine + 16B BudgetPacer)"]
        Tier0["Tier 0: RegionWal (28B CRC32 帧 · 微批 fdatasync · 整段 Unlink)"]
        Tier1["Tier 1: ShardedS3Fifo (10/90 + Ghost 抗扫描 · Zeroize 擦除) + RangeSingleflight"]
        Tier2["Tier 2: RedbMvccEngine ((key, !rev_be) B-Tree · AES-256-GCM 信封加密)"]
    end

    EtcdCli --> Grpc
    ChoCli --> FastPath
    Grpc --> RaftCore
    FastPath --> RaftCore
    PeerRpc <--> RaftCore
    RaftCore --> LeaseMgr
    RaftCore --> WatchHub
    RaftCore --> Tier0
    RaftCore --> Tier1
    Tier0 --> Tier2
    Tier1 --> Tier2
    WatchHub --> Tier2
    Prob -. "自适应 Group-Commit / 暂停 Compaction / 写入背压" .- Tier0
    Prob -. "BudgetPacer 步进压缩" .- Tier2
```

---

## 📊 核心机制与对标矩阵

### 1. `Cho` vs 传统 `etcd` / `Kine` 架构对比

| 维度 | 传统 `etcd` (`Go + bbolt`) | `Kine` (`Go + SQLite`) | **`Cho` (`Pure Rust`)** |
| :--- | :--- | :--- | :--- |
| **内存安全与 GC** | Go GC STW 在百万对象下易触发选举超时 | Go GC + CGO SQLite 锁竞争 | **零 GC · 全栈 `#![forbid(unsafe_code)]` · `mimalloc`** |
| **底层 MVCC 引擎** | `bbolt` 全局 `mmap` 单写锁 + Freelist 碎片 | 单表追加日志，Compaction 期间写放大严重 | **`RegionWal` 顺序段 + `redb` `(key, !rev_be)` 纯 Rust B-Tree** |
| **热读与防缓存击穿** | OS Page Cache（一次全量 `LIST` 即可冲刷热键） | 无内建抗扫描缓存 | **分片 `S3-FIFO`（抗扫描）+ `RangeSingleflight` 并发读合并** |
| **磁盘 I/O 拥塞控制** | 固定超时 / 静态限流阈值 | 无磁盘排队感知 | **`windlord-prob` `104B` 定点时延自归因 + 动态微批/压缩避让** |
| **静态与内存机密保护** | 需外挂 KMS / Kubernetes API 层加密 | 明文存储于 SQLite 页 | **原生 `aws-lc-rs` `AES-256-GCM` 信封加密（绑定 Key+Rev AAD）+ 驱逐 `zeroize`** |
| **本机控制面通信** | TCP Loopback HTTP/2 + Protobuf 反射开销 | TCP Loopback gRPC | **`/run/cho/cho.sock` UDS `postcard` 零拷贝快路径 + `:2379` 兼容并存** |
| **动态扩容演进** | 需手工维护初始集群拓扑参数 | 不支持原生 Raft 多副本 | **单节点零配置起步 → 在线 `Learner` 追赶 → `MemberPromote` 无损升主** |

### 2. 工程与安全质量门禁（`cargo xtask ci`）

| 门禁项 | 策略 / 状态 | 说明 |
| :--- | :---: | :--- |
| **`unsafe` 代码禁令** | `unsafe_code = "forbid"` | 全工作区 6 个 Crate 零 `unsafe` 块 |
| **Panic 防护门禁** | `unwrap_used` / `expect_used = "deny"` | 库与守护进程热路径严禁隐式崩溃以及 `dbg!` / `println!` |
| **密码学单一可信源** | `aws-lc-rs` 独占 | 统一承载 `rustls` TLS 1.3/1.2 mTLS、`rcgen` 证书与 `AES-256-GCM` |
| **编译期静态与文档门禁** | `clippy::pedantic` + `rustdoc -D warnings` | 全目标零告警通过 |
| **端到端高可用验证** | 19 项单元 + 多节点 Raft E2E | 覆盖 Crash-Tail 恢复、历史版本分页、Watch 零漏事件、Learner 升格、KEK 加密与拥塞背压 |

---

## 📦 工作区结构

| Crate | 类型 | 安全约束 | 核心职责 |
| :--- | :---: | :--- | :--- |
| **`crates/cho-proto`** | `lib` | `#![forbid(unsafe_code)]` | 共享数据模型（`Range`/`Put`/`DeleteRange`/`Txn`/`Watch`/`Lease`/`Cluster`/`Maintenance`）、前缀区间算法与零 `protoc` `etcdserverpb` Protobuf 线缆编解码器 |
| **`crates/cho-storage`** | `lib` | `#![forbid(unsafe_code)]` | 三层存储引擎（`RegionWal`、`ShardedS3Fifo` + `RangeSingleflight`、`RedbMvccEngine` `AES-256-GCM`）与 `ChoCongestionController`（`windlord-prob`） |
| **`crates/cho-raft`** | `lib` | `#![forbid(unsafe_code)]` | 单机直通与 3/5 节点 HA Raft 共识内核（`PreVote`、`Learner`、`ReadIndex`、Leader `ExpireLease`、零间隙 `WatchHub`、`:2380` mTLS Peer 传输） |
| **`crates/cho-client`** | `lib` | `#![forbid(unsafe_code)]` | 高性能异步 Rust 客户端：支持 `/run/cho/cho.sock` UDS `postcard` 优先连接、多 HTTPS 端点故障切换与自动 Leader 跟随 |
| **`crates/cho`** | `bin` + `lib` | `#![forbid(unsafe_code)]` | 守护进程与运维 CLI（`cho daemon` + `cho ctl`，默认开启 `mimalloc` 全局分配器 `default = ["mimalloc"]`），承载 `:2379` `etcd v3` mTLS gRPC 网关、UDS 服务与 `Hearthstone OS` `/hearth/state/cho` 路径约定 |
| **`crates/xtask`** | `bin` | `#![forbid(unsafe_code)]` | 自动化构建与质量门禁编排（`fmt`、`lint`、`test`、`doc`、`deny`、`ci`） |

---

## 🚀 快速上手

### 1. 构建与运行全量 CI 门禁

```bash
# 运行格式、Clippy pedantic (-D warnings)、全量单元/集群 E2E 测试、Rustdoc 与依赖策略审计
cargo xtask ci

# 编译优化后的生产二进制
cargo build --release -p cho
```

### 2. 启动 `cho` 守护进程与使用 `cho ctl`

默认适配不可变基座 [Hearthstone OS](https://github.com/NozdormuCDN/hearthstone) 的加密持久分区布局（`/hearth/state/cho` + `/run/cho/cho.sock`）：

```toml
# /etc/bob/cho.toml
node_id = 1
data_dir = "/hearth/state/cho"
unix_socket_path = "/run/cho/cho.sock"
client_listen_addr = "0.0.0.0:2379"
peer_listen_addr = "0.0.0.0:2380"
kek_path = "/hearth/state/bob/pki/cho.kek"
prob_tick_scale = 10

[tls]
ca_cert_path = "/hearth/state/bob/pki/cluster-ca.crt"
cert_path = "/hearth/state/bob/pki/cho-server.crt"
key_path = "/hearth/state/bob/pki/cho-server.key"
```

```bash
# 启动守护进程
./target/release/cho daemon --config /etc/bob/cho.toml

# 通过本机 UDS 快路径执行 KV 读写、历史 MVCC 快照查询与实时 Watch
./target/release/cho ctl put /registry/services/default/gateway '{"port":443}'
./target/release/cho ctl get /registry/services/ --prefix
./target/release/cho ctl get /registry/services/default/gateway --rev 1
./target/release/cho ctl watch /registry/ --prefix --prev-kv

# 查看节点 Raft 状态与在线扩容 Learner -> Voter
./target/release/cho ctl status
./target/release/cho ctl member-add https://198.51.100.11:2380 --learner
./target/release/cho ctl member-promote <MEMBER_ID>
```

### 3. 在 Rust 控制面中嵌入式接入 `ChoClient`

```rust
use std::path::Path;
use cho_client::ChoClient;
use cho_proto::{PutRequest, RangeRequest};

# async fn demo(ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
// 优先走本机 /run/cho/cho.sock 零拷贝 UDS，故障时自动回退至多节点 mTLS HTTPS 端点并追踪 Leader
let client = ChoClient::connect_unix_with_tls_failover(
    Path::new("/run/cho/cho.sock"),
    vec![
        "https://203.0.113.10:2379".to_owned(),
        "https://198.51.100.11:2379".to_owned(),
    ],
    ca_pem,
    cert_pem,
    key_pem,
)
.await?;

client
    .put(PutRequest::new(
        b"/registry/configmaps/default/app".to_vec(),
        b"{\"mode\":\"fast\"}".to_vec(),
    ))
    .await?;

let resp = client
    .range(RangeRequest::prefix(b"/registry/configmaps/".to_vec()))
    .await?;
assert_eq!(resp.kvs.len(), 1);
# Ok(())
# }
```

---

## 🌌 生态联动

`Cho` 是 **NozdormuCDN 纯血 Rust 云原生基础设施栈** 的共识与状态基石，亦可作为独立的通用 `etcd v3` 替代引擎嵌入任何 Rust / Go 系统：

| 项目 | 层级与定位 |
| :--- | :--- |
| **[Hearthstone](https://github.com/NozdormuCDN/hearthstone)** | 不可变 `EROFS` + A/B UKI + TPM 2.0 `LUKS2` XFS + 纯 Rust PID 1 (`hearthd`) 云原生 Linux 基座 |
| **[Windlord](https://github.com/NozdormuCDN/windlord)** | 多指令集 SIMD `SSCP` 协议栈与 `104B` 零浮点 `SSCP-PROB` 拥塞控制基础设施（为 `Cho` 提供 NVMe I/O 步进内核） |
| **[Cho](https://github.com/NozdormuCDN/cho)** *(本仓库)* | `#![forbid(unsafe_code)]` 三层存储（`RegionWal` + `S3-FIFO` + `redb` `AES-256-GCM`）与 `etcd v3` 兼容 Raft 共识引擎 |
| **[Bob](https://github.com/NozdormuCDN/bob)** | 100% 纯 Rust Kubernetes 发行版（控制面、零浮点调度器、`aya` CO-RE eBPF 数据面、`clone3` 容器运行时与 Rust WASM 控制面板） |

---

## 📄 License

[MIT](LICENSE) © 2026 Cho / NozdormuCDN Contributors
