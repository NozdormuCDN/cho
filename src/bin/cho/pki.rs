//! Standalone `cho pki` lifecycle commands backed by `zilliax::Store`.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use cho::ChoError;
use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;
use time::OffsetDateTime;
use zilliax::{Algorithm, Identity, Plan, Profile, Slot, Source, Store, Trigger, fingerprint};

use super::storage::print_json;

const CHO_TENANT: &str = "cho";
const CHO_DOMAIN: &str = "cho-cluster";
const ROOT_STORE_DIR: &str = "zilliax-root";
const SIGNER_STORE_DIR: &str = "zilliax-signer";
const RECOVERY_STORE_DIR: &str = "zilliax-recovery";
const CA_FILE: &str = "ca.crt";
const CRL_FILE: &str = "ca.crl";
const DEFAULT_LEAF_LIFETIME_SECS: u32 = 30 * 86_400;

#[derive(Debug, Args)]
pub(super) struct PkiArgs {
    /// Directory containing `zilliax-root/`, `zilliax-signer/`, `zilliax-recovery/`, `ca.crt`, and `ca.crl`.
    #[arg(long, default_value = "/etc/cho/pki")]
    pki_dir: PathBuf,
    #[command(subcommand)]
    action: Action,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RotationPhase {
    Prepare,
    Switch,
    Retire,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Initialize root CA, delegated `path_len = 0` online signer, offline recovery backup, `ca.crt`, and `ca.crl`.
    Init,
    /// Issue a dual-EKU (`Profile::Peer`) node certificate suitable for both `:2379` and `:2380`.
    IssuePeer {
        /// Logical node name (also used as CN and output file stem).
        #[arg(long)]
        name: String,
        /// One or more DNS names or IP addresses to bind as SANs.
        #[arg(long = "san", required = true)]
        sans: Vec<String>,
        /// Output directory for `<name>.crt`, `<name>.key`, and `ca.crt` (defaults to `--pki-dir`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Leaf certificate lifetime in seconds (60..=31622400).
        #[arg(long, default_value_t = DEFAULT_LEAF_LIFETIME_SECS)]
        lifetime_secs: u32,
    },
    /// Issue a client-only (`Profile::Client`) mTLS certificate for `:2379` access.
    IssueClient {
        /// Client principal name (used as CN and output file stem).
        #[arg(long)]
        name: String,
        /// Optional URI principal SAN.
        #[arg(long)]
        uri: Option<String>,
        /// Output directory for `<name>.crt`, `<name>.key`, and `ca.crt` (defaults to `--pki-dir`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Leaf certificate lifetime in seconds (60..=31622400).
        #[arg(long, default_value_t = DEFAULT_LEAF_LIFETIME_SECS)]
        lifetime_secs: u32,
    },
    /// Renew an existing peer or client slot into `<out_dir>`.
    Renew {
        /// Zilliax slot name (e.g. `peer-cho-1` or `client-admin`).
        #[arg(long)]
        slot: String,
        /// Optional idempotency token for the renewal operation.
        #[arg(long)]
        request_id: Option<String>,
        /// Output directory for renewed `<stem>.crt`, `<stem>.key`, and `ca.crt` (defaults to `--pki-dir`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Execute one phase of zero-downtime overlapping CA rotation (`prepare`, `switch`, or `retire`).
    RotateCa {
        /// Rotation phase to execute.
        #[arg(long)]
        phase: RotationPhase,
    },
    /// Revoke a certificate in a slot and regenerate `ca.crl`.
    Revoke {
        /// Zilliax slot name (e.g. `peer-cho-3` or `client-admin`).
        #[arg(long)]
        slot: String,
        /// Certificate SHA-256 hex fingerprint (defaults to the slot's active version).
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Re-delegate a fresh online signer from `zilliax-recovery/` and reissue requested slots.
    RecoverExpired {
        /// Slot names to reissue from the recovered signer.
        #[arg(long = "slot")]
        slots: Vec<String>,
        /// Output directory for reissued files (defaults to `--pki-dir`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Inspect CA trust bundle fingerprint and optional slot lifecycle status.
    Status {
        /// Optional slot name to inspect.
        #[arg(long)]
        slot: Option<String>,
    },
}

#[derive(Serialize)]
struct IssuedSummary {
    slot: String,
    fingerprint: String,
    serial: String,
    not_after: i64,
    cert_file: PathBuf,
    key_file: PathBuf,
    ca_file: PathBuf,
}

#[derive(Serialize)]
struct RotateSummary {
    phase: &'static str,
    roots_fingerprint: String,
    ca_file: PathBuf,
    crl_file: Option<PathBuf>,
}

#[derive(Serialize)]
struct RevokeSummary {
    slot: String,
    fingerprint: String,
    crl_file: PathBuf,
}

#[derive(Serialize)]
struct RecoverSummary {
    roots_fingerprint: String,
    ca_file: PathBuf,
    crl_file: PathBuf,
    reissued: Vec<IssuedSummary>,
}

#[derive(Serialize)]
struct PkiStatusSummary {
    domain: &'static str,
    roots_fingerprint: String,
    ca_file: PathBuf,
    crl_file: PathBuf,
    slot_status: Option<zilliax::Status>,
}

#[allow(clippy::needless_pass_by_value)]
fn pki_err(err: zilliax::Error) -> ChoError {
    ChoError::Config(format!("zilliax PKI error: {err}"))
}

fn ensure_private_dir(path: &Path) -> Result<(), ChoError> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn atomic_write_mode(path: &Path, data: &[u8], mode: u32) -> Result<(), ChoError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let mut nonce = [0u8; 8];
    aws_lc_rs::rand::fill(&mut nonce)
        .map_err(|_| ChoError::Config("aws-lc-rs CSPRNG failed generating temp name".to_owned()))?;
    let suffix = nonce.iter().fold(String::with_capacity(16), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    });
    let tmp = parent.join(format!(".{file_name}.tmp.{suffix}"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    let write_res = (|| -> Result<(), ChoError> {
        file.write_all(data)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn slot_stem(slot_name: &str) -> &str {
    slot_name
        .strip_prefix("peer-")
        .or_else(|| slot_name.strip_prefix("client-"))
        .unwrap_or(slot_name)
}

fn write_bundle_files(
    out_dir: &Path,
    stem: &str,
    roots_pem: &str,
    bundle: &zilliax::Bundle,
) -> Result<(PathBuf, PathBuf, PathBuf), ChoError> {
    fs::create_dir_all(out_dir)?;
    let cert_file = out_dir.join(format!("{stem}.crt"));
    let key_file = out_dir.join(format!("{stem}.key"));
    let ca_file = out_dir.join(CA_FILE);
    atomic_write_mode(&cert_file, bundle.chain.pem().as_bytes(), 0o644)?;
    atomic_write_mode(&key_file, bundle.key_pem().as_bytes(), 0o600)?;
    atomic_write_mode(&ca_file, roots_pem.as_bytes(), 0o644)?;
    Ok((cert_file, key_file, ca_file))
}

fn refresh_recovery_backup(root_store: &Store, recovery_dir: &Path) -> Result<(), ChoError> {
    let parent = recovery_dir.parent().unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let tmp_dir = parent.join(format!("{RECOVERY_STORE_DIR}.tmp.{pid}"));
    let old_dir = parent.join(format!("{RECOVERY_STORE_DIR}.old.{pid}"));
    if tmp_dir.try_exists()? {
        fs::remove_dir_all(&tmp_dir)?;
    }
    if old_dir.try_exists()? {
        fs::remove_dir_all(&old_dir)?;
    }
    root_store.backup(&tmp_dir).map_err(pki_err)?;
    let had_existing = recovery_dir.try_exists()?;
    if had_existing {
        fs::rename(recovery_dir, &old_dir)?;
    }
    if let Err(err) = fs::rename(&tmp_dir, recovery_dir) {
        if had_existing {
            let _ = fs::rename(&old_dir, recovery_dir);
        }
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(err.into());
    }
    if had_existing {
        let _ = fs::remove_dir_all(&old_dir);
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn run_init(pki_dir: &Path, now: OffsetDateTime) -> Result<(), ChoError> {
    ensure_private_dir(pki_dir)?;
    let root_dir = pki_dir.join(ROOT_STORE_DIR);
    let signer_dir = pki_dir.join(SIGNER_STORE_DIR);
    let recovery_dir = pki_dir.join(RECOVERY_STORE_DIR);

    let root_store = Store::open(&root_dir).map_err(pki_err)?;
    let _ = root_store
        .init_authority(CHO_DOMAIN, Algorithm::P256, now)
        .map_err(pki_err)?;
    let roots = root_store.roots(CHO_DOMAIN).map_err(pki_err)?;
    let signer_store = Store::open(&signer_dir).map_err(pki_err)?;
    let _ = root_store
        .delegate(CHO_DOMAIN, &signer_store, Algorithm::P256, now)
        .map_err(pki_err)?;
    if !recovery_dir.try_exists()? {
        root_store.backup(&recovery_dir).map_err(pki_err)?;
    }
    let crl = signer_store.crl(CHO_DOMAIN, now).map_err(pki_err)?;
    let ca_file = pki_dir.join(CA_FILE);
    let crl_file = pki_dir.join(CRL_FILE);
    atomic_write_mode(&ca_file, roots.as_bytes(), 0o644)?;
    atomic_write_mode(&crl_file, crl.as_bytes(), 0o644)?;
    print_json(&RotateSummary {
        phase: "init",
        roots_fingerprint: fingerprint(roots.as_bytes()),
        ca_file,
        crl_file: Some(crl_file),
    })
}

fn issue_slot(
    pki_dir: &Path,
    slot_name: &str,
    stem: &str,
    identity: Identity,
    out_dir: &Path,
    now: OffsetDateTime,
) -> Result<IssuedSummary, ChoError> {
    let root_store = Store::open_existing(pki_dir.join(ROOT_STORE_DIR)).map_err(pki_err)?;
    let signer_store = Store::open_existing(pki_dir.join(SIGNER_STORE_DIR)).map_err(pki_err)?;
    let slot = Slot::new(CHO_TENANT, CHO_DOMAIN, slot_name).map_err(pki_err)?;
    let plan = Plan::new(slot, identity, Source::Private, [slot_name]).map_err(pki_err)?;
    let mut job = signer_store
        .begin(&plan, Trigger::Ensure, now)
        .map_err(pki_err)?;
    let bundle = job.issue_private(now).map_err(pki_err)?;
    let info = bundle.chain.info().map_err(pki_err)?;
    let roots = root_store.roots(CHO_DOMAIN).map_err(pki_err)?;
    let (cert_file, key_file, ca_file) = write_bundle_files(out_dir, stem, &roots, &bundle)?;
    let _ = job
        .observe(slot_name, &info.fingerprint, now)
        .map_err(pki_err)?;
    Ok(IssuedSummary {
        slot: slot_name.to_owned(),
        fingerprint: info.fingerprint,
        serial: info.serial,
        not_after: info.not_after,
        cert_file,
        key_file,
        ca_file,
    })
}

fn run_renew(
    pki_dir: &Path,
    slot_name: &str,
    request_id: Option<&str>,
    out_dir: &Path,
    now: OffsetDateTime,
) -> Result<(), ChoError> {
    let root_store = Store::open_existing(pki_dir.join(ROOT_STORE_DIR)).map_err(pki_err)?;
    let signer_store = Store::open_existing(pki_dir.join(SIGNER_STORE_DIR)).map_err(pki_err)?;
    let slot = Slot::new(CHO_TENANT, CHO_DOMAIN, slot_name).map_err(pki_err)?;
    let status = signer_store.status(&slot).map_err(pki_err)?;
    let token =
        request_id.map_or_else(|| format!("manual-{}", now.unix_timestamp()), str::to_owned);
    let mut job = signer_store
        .begin(&status.plan, Trigger::Renew(&token), now)
        .map_err(pki_err)?;
    let bundle = job.issue_private(now).map_err(pki_err)?;
    let info = bundle.chain.info().map_err(pki_err)?;
    let roots = root_store.roots(CHO_DOMAIN).map_err(pki_err)?;
    let (cert_file, key_file, ca_file) =
        write_bundle_files(out_dir, slot_stem(slot_name), &roots, &bundle)?;
    for target in &status.plan.targets {
        let _ = job
            .observe(target, &info.fingerprint, now)
            .map_err(pki_err)?;
    }
    print_json(&IssuedSummary {
        slot: slot_name.to_owned(),
        fingerprint: info.fingerprint,
        serial: info.serial,
        not_after: info.not_after,
        cert_file,
        key_file,
        ca_file,
    })
}

fn run_rotate_ca(
    pki_dir: &Path,
    phase: RotationPhase,
    now: OffsetDateTime,
) -> Result<(), ChoError> {
    let root_store = Store::open_existing(pki_dir.join(ROOT_STORE_DIR)).map_err(pki_err)?;
    let signer_store = Store::open_existing(pki_dir.join(SIGNER_STORE_DIR)).map_err(pki_err)?;
    let ca_file = pki_dir.join(CA_FILE);
    let crl_file = pki_dir.join(CRL_FILE);

    match phase {
        RotationPhase::Prepare => {
            let roots = root_store
                .prepare_rotation(CHO_DOMAIN, Algorithm::P256, now)
                .map_err(pki_err)?;
            atomic_write_mode(&ca_file, roots.as_bytes(), 0o644)?;
            print_json(&RotateSummary {
                phase: "prepare",
                roots_fingerprint: fingerprint(roots.as_bytes()),
                ca_file,
                crl_file: None,
            })
        }
        RotationPhase::Switch => {
            if !ca_file.try_exists()? {
                return Err(ChoError::Config(format!(
                    "missing {} — run `cho pki rotate-ca --phase prepare` and deploy trust roots before switching",
                    ca_file.display()
                )));
            }
            let observed = fingerprint(&fs::read(&ca_file)?);
            root_store
                .switch_authority(CHO_DOMAIN, &observed, now)
                .map_err(pki_err)?;
            let signer_roots = root_store
                .delegate(CHO_DOMAIN, &signer_store, Algorithm::P256, now)
                .map_err(pki_err)?;
            let signer_fp = fingerprint(signer_roots.as_bytes());
            signer_store
                .switch_authority(CHO_DOMAIN, &signer_fp, now)
                .map_err(pki_err)?;
            let roots = root_store.roots(CHO_DOMAIN).map_err(pki_err)?;
            let crl = signer_store.crl(CHO_DOMAIN, now).map_err(pki_err)?;
            atomic_write_mode(&ca_file, roots.as_bytes(), 0o644)?;
            atomic_write_mode(&crl_file, crl.as_bytes(), 0o644)?;
            refresh_recovery_backup(&root_store, &pki_dir.join(RECOVERY_STORE_DIR))?;
            print_json(&RotateSummary {
                phase: "switch",
                roots_fingerprint: fingerprint(roots.as_bytes()),
                ca_file,
                crl_file: Some(crl_file),
            })
        }
        RotationPhase::Retire => {
            let _ = signer_store
                .retire_authority(CHO_DOMAIN, now)
                .map_err(pki_err)?;
            let roots = root_store
                .retire_authority(CHO_DOMAIN, now)
                .map_err(pki_err)?;
            let crl = signer_store.crl(CHO_DOMAIN, now).map_err(pki_err)?;
            atomic_write_mode(&ca_file, roots.as_bytes(), 0o644)?;
            atomic_write_mode(&crl_file, crl.as_bytes(), 0o644)?;
            print_json(&RotateSummary {
                phase: "retire",
                roots_fingerprint: fingerprint(roots.as_bytes()),
                ca_file,
                crl_file: Some(crl_file),
            })
        }
    }
}

fn run_revoke(
    pki_dir: &Path,
    slot_name: &str,
    fp_override: Option<&str>,
    now: OffsetDateTime,
) -> Result<(), ChoError> {
    let signer_store = Store::open_existing(pki_dir.join(SIGNER_STORE_DIR)).map_err(pki_err)?;
    let slot = Slot::new(CHO_TENANT, CHO_DOMAIN, slot_name).map_err(pki_err)?;
    let fp = match fp_override {
        Some(value) => value.to_owned(),
        None => {
            signer_store
                .status(&slot)
                .map_err(pki_err)?
                .active
                .ok_or_else(|| {
                    ChoError::Config(format!("slot `{slot_name}` has no active certificate"))
                })?
                .info
                .fingerprint
        }
    };
    signer_store.revoke(&slot, &fp, now).map_err(pki_err)?;
    let crl = signer_store.crl(CHO_DOMAIN, now).map_err(pki_err)?;
    let crl_file = pki_dir.join(CRL_FILE);
    atomic_write_mode(&crl_file, crl.as_bytes(), 0o644)?;
    print_json(&RevokeSummary {
        slot: slot_name.to_owned(),
        fingerprint: fp,
        crl_file,
    })
}

fn delegate_recovered_signer(
    recovery_store: &Store,
    signer_dir: &Path,
    prev_crl: Option<&str>,
    now: OffsetDateTime,
) -> Result<(Store, String, String), ChoError> {
    let new_signer = Store::open(signer_dir).map_err(pki_err)?;
    let roots = recovery_store
        .delegate(CHO_DOMAIN, &new_signer, Algorithm::P256, now)
        .map_err(pki_err)?;
    let new_crl = new_signer.crl(CHO_DOMAIN, now).map_err(pki_err)?;
    let crl = match prev_crl {
        Some(old) if !old.trim().is_empty() => {
            let combined = format!("{old}{new_crl}");
            if zilliax::Trust::from_pem(&roots)
                .and_then(|t| t.with_crls(&combined))
                .is_ok()
            {
                combined
            } else {
                new_crl
            }
        }
        _ => new_crl,
    };
    Ok((new_signer, roots, crl))
}

fn run_recover_expired(
    pki_dir: &Path,
    slots: &[String],
    out_dir: &Path,
    now: OffsetDateTime,
) -> Result<(), ChoError> {
    let recovery_store = Store::open_existing(pki_dir.join(RECOVERY_STORE_DIR)).map_err(pki_err)?;
    let signer_dir = pki_dir.join(SIGNER_STORE_DIR);
    let mut plans = Vec::with_capacity(slots.len());
    let mut prev_crl = None;
    let ca_file = pki_dir.join(CA_FILE);
    let crl_file = pki_dir.join(CRL_FILE);
    if signer_dir.try_exists()? {
        let old_signer = Store::open_existing(&signer_dir).map_err(pki_err)?;
        prev_crl = old_signer.crl(CHO_DOMAIN, now).ok();
        for slot_name in slots {
            let slot = Slot::new(CHO_TENANT, CHO_DOMAIN, slot_name).map_err(pki_err)?;
            let status = old_signer.status(&slot).map_err(pki_err)?;
            if status.withdrawn {
                return Err(ChoError::Config(format!(
                    "cannot reissue withdrawn slot `{slot_name}` during recover-expired"
                )));
            }
            plans.push((slot_name.clone(), status.plan));
        }
    } else if !slots.is_empty() {
        return Err(ChoError::Config(format!(
            "cannot resolve slot plans: missing {}",
            signer_dir.display()
        )));
    }
    if prev_crl.is_none() && crl_file.try_exists()? {
        prev_crl = fs::read_to_string(&crl_file).ok();
    }
    let backup = if signer_dir.try_exists()? {
        let path = pki_dir.join(format!(
            "{SIGNER_STORE_DIR}.expired.{}",
            now.unix_timestamp()
        ));
        let path = if path.try_exists()? {
            pki_dir.join(format!(
                "{SIGNER_STORE_DIR}.expired.{}.{}",
                now.unix_timestamp(),
                std::process::id()
            ))
        } else {
            path
        };
        fs::rename(&signer_dir, &path)?;
        Some(path)
    } else {
        None
    };
    let (new_signer, roots, crl) =
        match delegate_recovered_signer(&recovery_store, &signer_dir, prev_crl.as_deref(), now) {
            Ok(ok) => ok,
            Err(err) => {
                if let Some(backup_path) = backup {
                    let _ = fs::remove_dir_all(&signer_dir);
                    let _ = fs::rename(backup_path, &signer_dir);
                }
                return Err(err);
            }
        };
    atomic_write_mode(&ca_file, roots.as_bytes(), 0o644)?;
    atomic_write_mode(&crl_file, crl.as_bytes(), 0o644)?;

    let mut reissued = Vec::with_capacity(plans.len());
    for (slot_name, plan) in plans {
        let mut job = new_signer
            .begin(&plan, Trigger::Ensure, now)
            .map_err(pki_err)?;
        let bundle = job.issue_private(now).map_err(pki_err)?;
        let info = bundle.chain.info().map_err(pki_err)?;
        let (cert_file, key_file, out_ca) =
            write_bundle_files(out_dir, slot_stem(&slot_name), &roots, &bundle)?;
        for target in &plan.targets {
            let _ = job
                .observe(target, &info.fingerprint, now)
                .map_err(pki_err)?;
        }
        reissued.push(IssuedSummary {
            slot: slot_name,
            fingerprint: info.fingerprint,
            serial: info.serial,
            not_after: info.not_after,
            cert_file,
            key_file,
            ca_file: out_ca,
        });
    }
    print_json(&RecoverSummary {
        roots_fingerprint: fingerprint(roots.as_bytes()),
        ca_file,
        crl_file,
        reissued,
    })
}

fn run_status(pki_dir: &Path, slot_name: Option<&str>) -> Result<(), ChoError> {
    let root_store = Store::open_existing(pki_dir.join(ROOT_STORE_DIR)).map_err(pki_err)?;
    let roots = root_store.roots(CHO_DOMAIN).map_err(pki_err)?;
    let slot_status = match slot_name {
        Some(name) => {
            let signer_store =
                Store::open_existing(pki_dir.join(SIGNER_STORE_DIR)).map_err(pki_err)?;
            let slot = Slot::new(CHO_TENANT, CHO_DOMAIN, name).map_err(pki_err)?;
            Some(signer_store.status(&slot).map_err(pki_err)?)
        }
        None => None,
    };
    print_json(&PkiStatusSummary {
        domain: CHO_DOMAIN,
        roots_fingerprint: fingerprint(roots.as_bytes()),
        ca_file: pki_dir.join(CA_FILE),
        crl_file: pki_dir.join(CRL_FILE),
        slot_status,
    })
}

impl PkiArgs {
    pub(super) fn run(self) -> Result<(), ChoError> {
        let now = OffsetDateTime::now_utc();
        match self.action {
            Action::Init => run_init(&self.pki_dir, now),
            Action::IssuePeer {
                name,
                sans,
                out_dir,
                lifetime_secs,
            } => {
                let mut names = BTreeSet::new();
                for san in sans {
                    names.insert(zilliax::normalize_name(&san).map_err(pki_err)?);
                }
                let identity = Identity {
                    profile: Profile::Peer,
                    names,
                    common_name: Some(name.clone()),
                    organization: Some("cho:peers".to_owned()),
                    uri: None,
                    algorithm: Algorithm::P256,
                    lifetime_seconds: lifetime_secs,
                };
                let slot_name = format!("peer-{name}");
                let out = out_dir.unwrap_or_else(|| self.pki_dir.clone());
                let summary = issue_slot(&self.pki_dir, &slot_name, &name, identity, &out, now)?;
                print_json(&summary)
            }
            Action::IssueClient {
                name,
                uri,
                out_dir,
                lifetime_secs,
            } => {
                let mut identity = Identity::client(&name).map_err(pki_err)?;
                identity.lifetime_seconds = lifetime_secs;
                if let Some(uri_val) = uri {
                    identity = identity.with_uri(uri_val).map_err(pki_err)?;
                }
                let slot_name = format!("client-{name}");
                let out = out_dir.unwrap_or_else(|| self.pki_dir.clone());
                let summary = issue_slot(&self.pki_dir, &slot_name, &name, identity, &out, now)?;
                print_json(&summary)
            }
            Action::Renew {
                slot,
                request_id,
                out_dir,
            } => {
                let out = out_dir.unwrap_or_else(|| self.pki_dir.clone());
                run_renew(&self.pki_dir, &slot, request_id.as_deref(), &out, now)
            }
            Action::RotateCa { phase } => run_rotate_ca(&self.pki_dir, phase, now),
            Action::Revoke { slot, fingerprint } => {
                run_revoke(&self.pki_dir, &slot, fingerprint.as_deref(), now)
            }
            Action::RecoverExpired { slots, out_dir } => {
                let out = out_dir.unwrap_or_else(|| self.pki_dir.clone());
                run_recover_expired(&self.pki_dir, &slots, &out, now)
            }
            Action::Status { slot } => run_status(&self.pki_dir, slot.as_deref()),
        }
    }
}
