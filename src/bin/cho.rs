#![doc = "Cho daemon, local administration and offline storage checks."]

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cho::client::ChoClient;
use cho::proto::{DeleteRangeRequest, PutRequest, RangeRequest, WatchEventKind, prefix_range_end};
use cho::{ChoDaemonToml, ChoError, ChoNodeHandle};
use clap::{Args, Parser, Subcommand};

#[path = "cho/notify.rs"]
mod notify;
#[path = "cho/pki.rs"]
mod pki;
#[path = "cho/storage.rs"]
mod storage;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "cho",
    version,
    about = "Pure-Rust etcd v3-compatible distributed consensus store"
)]
struct Cli {
    #[command(subcommand)]
    command: TopCommand,
}

#[derive(Debug, Subcommand)]
enum TopCommand {
    /// Start the `cho` consensus & MVCC storage daemon.
    Daemon {
        /// Path to `cho.toml` configuration file.
        #[arg(long, default_value = "/etc/cho/cho.toml")]
        config: PathBuf,
    },
    #[command(about = "Administrative and KV control client")]
    Ctl(CtlArgs),
    #[command(
        subcommand,
        about = "Check offline release and persistent state compatibility"
    )]
    Storage(storage::Action),
    #[command(about = "Manage standalone cluster PKI (Zilliax-backed root, signer, leaves, CRL)")]
    Pki(pki::PkiArgs),
}

#[derive(Debug, Args)]
struct CtlArgs {
    #[command(flatten)]
    connection: Connection,
    #[command(subcommand)]
    action: Control,
}

#[derive(Debug, Args)]
struct Connection {
    /// Unix Domain Socket path for local zero-copy `postcard` fast-path.
    #[arg(long, default_value = "/run/cho/cho.sock")]
    socket: PathBuf,
    /// Comma-separated mTLS HTTP/2 client endpoints (overrides `--socket` when non-empty).
    #[arg(long, value_delimiter = ',')]
    endpoints: Vec<String>,
    /// Cluster CA PEM file for mTLS connections.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Client certificate PEM file for mTLS connections.
    #[arg(long)]
    cert: Option<PathBuf>,
    /// Client private key PEM file for mTLS connections.
    #[arg(long)]
    key: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Control {
    #[command(
        about = "Probe the local socket and optionally verify a restored record and membership"
    )]
    Ready {
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
    #[command(flatten)]
    Rpc(CtlAction),
}

#[derive(Debug, Subcommand)]
enum CtlAction {
    /// Query node & Raft `Maintenance/Status`.
    Status,
    /// Read one key or a prefix range.
    Get {
        /// Key or prefix string.
        key: String,
        /// Treat `key` as a prefix scan.
        #[arg(long)]
        prefix: bool,
        /// Point-in-time historical MVCC revision (`0` = latest).
        #[arg(long, default_value_t = 0)]
        rev: u64,
        /// Maximum number of entries to return (`0` = unlimited).
        #[arg(long, default_value_t = 0)]
        limit: u64,
        /// Return keys only without values.
        #[arg(long)]
        keys_only: bool,
    },
    /// Write a key-value pair.
    Put {
        /// Key string.
        key: String,
        /// Value string.
        value: String,
        /// Optional lease ID (`0` = none).
        #[arg(long, default_value_t = 0)]
        lease: i64,
    },
    /// Delete a single key or prefix range.
    Del {
        /// Key or prefix string.
        key: String,
        /// Delete all keys sharing `key` prefix.
        #[arg(long)]
        prefix: bool,
    },
    /// Stream real-time MVCC watch events.
    Watch {
        /// Key or prefix string.
        key: String,
        /// Watch all keys sharing `key` prefix.
        #[arg(long)]
        prefix: bool,
        /// Inclusive start revision (`0` = live changes).
        #[arg(long, default_value_t = 0)]
        rev: u64,
        /// Include previous key-value on updates and deletes.
        #[arg(long)]
        prev_kv: bool,
    },
    /// List cluster members.
    MemberList,
    /// Add a new cluster member (voter or `--learner`).
    MemberAdd {
        /// Peer `:2380` mTLS URL of the new node.
        peer_url: String,
        /// Add as a non-voting Raft Learner first.
        #[arg(long)]
        learner: bool,
    },
    /// Promote a caught-up Learner to a full Voter.
    MemberPromote {
        /// Member ID to promote.
        member_id: u64,
    },
    /// Remove a member from the cluster.
    MemberRemove {
        /// Member ID to remove.
        member_id: u64,
    },
    /// Save a consistent MVCC snapshot image to `output`.
    Snapshot {
        /// Destination snapshot file path.
        output: PathBuf,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let res = match cli.command {
        TopCommand::Daemon { config } => run_daemon(&config).await,
        TopCommand::Ctl(args) => run_ctl(args).await,
        TopCommand::Storage(action) => action.run(),
        TopCommand::Pki(args) => args.run(),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_daemon(config_path: &Path) -> Result<(), ChoError> {
    let parsed = ChoDaemonToml::from_toml_path(config_path)?;
    let cfg = parsed.into_node_config()?;

    let supervisor = notify::Supervisor::from_env()?;
    let handle = ChoNodeHandle::start_node(cfg).await?;
    let _ = writeln!(
        io::stderr(),
        "cho daemon started: grpc={}, peer={}, uds={:?}",
        handle.local_grpc_addr(),
        handle.local_peer_addr(),
        handle.unix_socket_path()
    );
    let stop = async {
        tokio::select! {
            () = wait_for_shutdown_signal() => {}
            () = handle.raft().stopping() => {}
            () = watch_sighup_reloads(config_path, &handle) => {}
        }
    };
    let result = if let Some(supervisor) = supervisor {
        let result = tokio::select! {
            biased;
            () = stop => Ok(()),
            outcome = supervisor.monitor(&handle) => outcome,
        };
        result.and(supervisor.stopping())
    } else {
        stop.await;
        Ok(())
    };
    handle.shutdown().await?;
    result
}

#[cfg(unix)]
async fn watch_sighup_reloads(config_path: &Path, handle: &ChoNodeHandle) {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut sighup) = signal(SignalKind::hangup()) else {
        return std::future::pending().await;
    };
    while sighup.recv().await.is_some() {
        let reloaded = ChoDaemonToml::from_toml_path(config_path)
            .and_then(|d| d.load_tls_config())
            .and_then(|tls| handle.reload_tls(&tls));
        match reloaded {
            Ok(info) => {
                tracing::info!(
                    fingerprint = %info.fingerprint,
                    serial = %info.serial,
                    not_after = info.not_after,
                    "reloaded cho mTLS credentials"
                );
            }
            Err(error) => {
                tracing::warn!(%error, "deferred cho mTLS reload; retaining active credentials");
            }
        }
    }
    std::future::pending::<()>().await;
}

#[cfg(not(unix))]
async fn watch_sighup_reloads(_config_path: &Path, _handle: &ChoNodeHandle) {
    std::future::pending::<()>().await;
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn connect_ctl_client(args: &Connection) -> Result<ChoClient, ChoError> {
    if args.endpoints.is_empty() {
        Ok(ChoClient::connect_unix(&args.socket).await?)
    } else {
        let ca =
            fs::read(args.ca.as_ref().ok_or_else(|| {
                ChoError::Config("--ca is required with --endpoints".to_owned())
            })?)?;
        let cert =
            fs::read(args.cert.as_ref().ok_or_else(|| {
                ChoError::Config("--cert is required with --endpoints".to_owned())
            })?)?;
        let key =
            fs::read(args.key.as_ref().ok_or_else(|| {
                ChoError::Config("--key is required with --endpoints".to_owned())
            })?)?;
        if args.socket.exists() {
            Ok(ChoClient::connect_unix_with_tls_failover(
                &args.socket,
                args.endpoints.clone(),
                &ca,
                &cert,
                &key,
            )
            .await?)
        } else {
            Ok(ChoClient::connect_tls(args.endpoints.clone(), &ca, &cert, &key).await?)
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run_ctl(args: CtlArgs) -> Result<(), ChoError> {
    let action = match args.action {
        Control::Rpc(action) => action,
        Control::Ready { checkpoint } => {
            if !args.connection.endpoints.is_empty() {
                return Err(ChoError::Config(
                    "ready requires the local socket".to_owned(),
                ));
            }
            let expected = checkpoint.as_deref().map(storage::read_json).transpose()?;
            return storage::print_json(
                &cho::server::probe_local(&args.connection.socket, expected.as_ref()).await?,
            );
        }
    };
    let client = connect_ctl_client(&args.connection).await?;
    let mut out = io::stdout();

    match action {
        CtlAction::Status => {
            storage::print_json(&client.status().await?)?;
        }
        CtlAction::Get {
            key,
            prefix,
            rev,
            limit,
            keys_only,
        } => {
            let key_bytes = key.into_bytes();
            let range_end = if prefix {
                prefix_range_end(&key_bytes)
            } else {
                Vec::new()
            };
            let resp = client
                .range(RangeRequest {
                    key: key_bytes,
                    range_end,
                    limit,
                    revision: rev,
                    serializable: false,
                    keys_only,
                    ..RangeRequest::default()
                })
                .await?;
            for kv in resp.kvs {
                writeln!(out, "{}", String::from_utf8_lossy(&kv.key))?;
                if !keys_only {
                    writeln!(out, "{}", String::from_utf8_lossy(&kv.value))?;
                }
            }
        }
        CtlAction::Put { key, value, lease } => {
            let mut req = PutRequest::new(key.into_bytes(), value.into_bytes());
            req.lease = lease;
            let resp = client.put(req).await?;
            writeln!(out, "OK (rev={})", resp.header.revision)?;
        }
        CtlAction::Del { key, prefix } => {
            let kb = key.into_bytes();
            let req = if prefix {
                DeleteRangeRequest::prefix(kb)
            } else {
                DeleteRangeRequest::point(kb)
            };
            let resp = client.delete_range(req).await?;
            writeln!(out, "{} (rev={})", resp.deleted, resp.header.revision)?;
        }
        CtlAction::Watch {
            key,
            prefix,
            rev,
            prev_kv,
        } => {
            let kb = key.into_bytes();
            let range_end = if prefix {
                prefix_range_end(&kb)
            } else {
                Vec::new()
            };
            let mut stream = client.watch(kb, range_end, rev, prev_kv).await?;
            while let Some(item_res) = stream.next_item().await {
                let item = item_res?;
                if item.canceled {
                    writeln!(
                        out,
                        "CANCELED (compact_rev={}, reason={})",
                        item.compact_revision, item.cancel_reason
                    )?;
                    break;
                }
                for ev in item.events {
                    let kind = match ev.kind {
                        WatchEventKind::Put => "PUT",
                        WatchEventKind::Delete => "DELETE",
                    };
                    writeln!(
                        out,
                        "{kind} {} {}",
                        String::from_utf8_lossy(&ev.kv.key),
                        String::from_utf8_lossy(&ev.kv.value)
                    )?;
                }
            }
        }
        CtlAction::MemberList => {
            let resp = client.member_list(true).await?;
            for m in resp.members {
                writeln!(
                    out,
                    "{:x}: name={} learner={} peers={:?} clients={:?}",
                    m.id, m.name, m.is_learner, m.peer_urls, m.client_urls
                )?;
            }
        }
        CtlAction::MemberAdd { peer_url, learner } => {
            let resp = client.member_add(vec![peer_url], learner).await?;
            writeln!(
                out,
                "Member {:x} added to cluster {:x}",
                resp.member.id, resp.header.cluster_id
            )?;
        }
        CtlAction::MemberPromote { member_id } => {
            let resp = client.member_promote(member_id).await?;
            writeln!(
                out,
                "Member {member_id:x} promoted in cluster {:x}",
                resp.header.cluster_id
            )?;
        }
        CtlAction::MemberRemove { member_id } => {
            let resp = client.member_remove(member_id).await?;
            writeln!(
                out,
                "Member {member_id:x} removed from cluster {:x}",
                resp.header.cluster_id
            )?;
        }
        CtlAction::Snapshot { output } => {
            let blob = client.snapshot().await?;
            fs::write(&output, &blob)?;
            writeln!(
                out,
                "Snapshot saved to {} ({} bytes)",
                output.display(),
                blob.len()
            )?;
        }
    }
    Ok(())
}
