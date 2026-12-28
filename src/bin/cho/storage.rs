use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use cho::server::Checkpoint;
use cho::storage::mvcc::{READABLE_FORMATS, STORAGE_FORMAT};
use cho::{ChoDaemonToml, ChoError};
use clap::Subcommand;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

#[derive(Debug, Subcommand)]
pub(super) enum Action {
    #[command(
        about = "Print the storage contract and optionally check another build in both directions"
    )]
    Manifest {
        #[arg(long, value_name = "MANIFEST")]
        check: Option<PathBuf>,
    },
    #[command(about = "Read a stopped volume and print a checkpoint for a stable record")]
    Checkpoint {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        key: String,
    },
    #[command(about = "Match the stopped volume against a pinned checkpoint")]
    Verify {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        checkpoint: PathBuf,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u8,
    version: String,
    writer: u8,
    readers: Vec<u8>,
}

pub(super) fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, ChoError> {
    const MAX_BYTES: u64 = 1024 * 1024;
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(ChoError::Config("document exceeds 1 MiB".to_owned()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|err| ChoError::Config(format!("{}: {err}", path.display())))
}

pub(super) fn print_json(value: &impl Serialize) -> Result<(), ChoError> {
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| ChoError::Config(format!("JSON serialize: {e}")))?;
    writeln!(io::stdout(), "{json}")?;
    Ok(())
}

impl Action {
    pub(super) fn run(self) -> Result<(), ChoError> {
        match self {
            Self::Manifest { check } => {
                let local = Manifest {
                    schema: 1,
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    writer: STORAGE_FORMAT,
                    readers: READABLE_FORMATS.to_vec(),
                };
                if let Some(path) = check {
                    let other: Manifest = read_json(&path)?;
                    if other.schema != local.schema || !other.readers.contains(&other.writer) {
                        return Err(ChoError::Config(
                            "unsupported or inconsistent Cho manifest".to_owned(),
                        ));
                    }
                    if !local.readers.contains(&other.writer) {
                        return Err(ChoError::Config(
                            "local reader cannot read the other writer".to_owned(),
                        ));
                    }
                    if !other.readers.contains(&local.writer) {
                        return Err(ChoError::Config(
                            "other reader cannot read the local writer".to_owned(),
                        ));
                    }
                }
                print_json(&local)
            }
            Self::Checkpoint { config, key } => print_json(&Checkpoint::capture(
                &ChoDaemonToml::from_toml_path(&config)?,
                &key,
            )?),
            Self::Verify { config, checkpoint } => {
                let expected: Checkpoint = read_json(&checkpoint)?;
                expected.verify(&ChoDaemonToml::from_toml_path(&config)?)?;
                print_json(&expected)
            }
        }
    }
}
