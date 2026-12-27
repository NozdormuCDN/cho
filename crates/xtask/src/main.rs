//! Development and CI checks for `cho`, run as `cargo xtask <task>`.

mod checks;
mod policy;
mod step;
mod task_error;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::step::report;
use crate::task_error::TaskError;

/// Workspace automation tasks for `cho`.
#[derive(Debug, Parser)]
#[command(name = "cargo xtask", bin_name = "cargo xtask")]
struct Cli {
    #[command(subcommand)]
    task: Task,
}

#[derive(Debug, Subcommand)]
enum Task {
    /// Build pure-static `musl` `cho` binary for Hearthstone OS (`EROFS` rootfs).
    BuildMusl {
        /// Rust `musl` target triple (`x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`).
        #[arg(long, default_value = "x86_64-unknown-linux-musl")]
        target: String,
        /// Optional output directory where the stripped static `cho` binary is copied.
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Format workspace crates with rustfmt (or check formatting with `--check`).
    Fmt {
        /// Only check formatting without modifying files.
        #[arg(long)]
        check: bool,
    },
    /// Run clippy across all targets and features, denying all warnings.
    Lint,
    /// Run unit, integration, and documentation tests across the workspace.
    Test {
        /// Additional arguments forwarded to `cargo test` or `cargo nextest run`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Build workspace documentation with `-D warnings`.
    Doc,
    /// Verify workspace policies, banned crates, allocator graph, and SPDX licenses.
    Deny,
    /// Run `fmt --check`, `lint`, `test`, `doc`, and `deny` in sequence (offline).
    Ci,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.task {
        Task::BuildMusl { target, out_dir } => checks::build_musl(&target, out_dir.as_deref()),
        Task::Fmt { check } => checks::fmt(check),
        Task::Lint => checks::lint(),
        Task::Test { args } => checks::test(&args),
        Task::Doc => checks::doc(),
        Task::Deny => checks::deny(),
        Task::Ci => checks::ci(),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report(format_args!("error: {}", chain(&error)));
            ExitCode::FAILURE
        }
    }
}

fn chain(error: &TaskError) -> String {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}
