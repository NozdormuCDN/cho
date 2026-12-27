//! CI check implementations for `cargo xtask`.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use crate::policy;
use crate::step::{Step, report, workspace_root};
use crate::task_error::TaskError;

/// Builds pure-static `musl` `cho` binary (`--release --locked --target <target>`).
pub(crate) fn build_musl(target: &str, out_dir: Option<&Path>) -> Result<(), TaskError> {
    Step::cargo([
        "build",
        "--locked",
        "--release",
        "--target",
        target,
        "-p",
        "cho",
    ])
    .env("RUSTFLAGS", "-C target-feature=+crt-static")
    .run()?;

    let built = workspace_root()
        .join("target")
        .join(target)
        .join("release")
        .join("cho");
    if let Some(dest_dir) = out_dir {
        fs::create_dir_all(dest_dir).map_err(|source| TaskError::Io {
            path: dest_dir.to_path_buf(),
            source,
        })?;
        let dest = dest_dir.join("cho");
        fs::copy(&built, &dest).map_err(|source| TaskError::Io {
            path: dest.clone(),
            source,
        })?;
        report(format_args!(
            "musl: staged static binary -> {}",
            dest.display()
        ));
    } else {
        report(format_args!(
            "musl: built static binary -> {}",
            built.display()
        ));
    }
    Ok(())
}

/// Runs `cargo fmt -p <member>...` over workspace members only (or `--check` when `check` is true).
pub(crate) fn fmt(check: bool) -> Result<(), TaskError> {
    let members = policy::workspace_member_names()?;
    let mut args = vec!["fmt".to_owned()];
    for member in members {
        args.push("-p".to_owned());
        args.push(member);
    }
    let step = Step::cargo(args);
    if check {
        step.args(["--", "--check"])
    } else {
        step
    }
    .run()
}

/// Runs clippy across workspace targets/features and key `--no-default-features` slices.
pub(crate) fn lint() -> Result<(), TaskError> {
    Step::cargo([
        "clippy",
        "--locked",
        "--workspace",
        "--all-targets",
        "--all-features",
        "--",
        "-D",
        "warnings",
    ])
    .run()?;

    for slice in ["proto", "client", "storage", "raft", "server"] {
        Step::cargo([
            "clippy",
            "--locked",
            "-p",
            "cho",
            "--lib",
            "--no-default-features",
            "--features",
            slice,
            "--",
            "-D",
            "warnings",
        ])
        .run()?;
    }
    Ok(())
}

/// Runs unit, integration, and doc tests across the workspace.
pub(crate) fn test<S: AsRef<OsStr>>(extra_args: &[S]) -> Result<(), TaskError> {
    if Step::cargo(["nextest", "--version"]).succeeds_quietly() {
        Step::cargo([
            "nextest",
            "run",
            "--locked",
            "--workspace",
            "--all-features",
        ])
        .args(extra_args)
        .run()?;
    } else {
        Step::cargo(["test", "--locked", "--workspace", "--all-features"])
            .args(extra_args)
            .run()?;
    }
    Step::cargo(["test", "--locked", "--workspace", "--doc", "--all-features"]).run()
}

/// Builds workspace documentation with `RUSTDOCFLAGS="-D warnings"`.
pub(crate) fn doc() -> Result<(), TaskError> {
    Step::cargo([
        "doc",
        "--locked",
        "--workspace",
        "--no-deps",
        "--all-features",
    ])
    .env("RUSTDOCFLAGS", "-D warnings")
    .run()
}

/// Verifies dependency, license (`MITNC-1.0` + SPDX allowlist), unsafe-code, and workspace
/// policies, plus optional `cargo deny check`.
pub(crate) fn deny() -> Result<(), TaskError> {
    policy::verify_workspace_and_deps()?;
    if Step::cargo(["deny", "--version"]).succeeds_quietly() {
        Step::cargo(["deny", "--locked", "check", "licenses", "bans", "sources"]).run()
    } else {
        report(format_args!(
            "note: `cargo-deny` binary is not installed in PATH; metadata policy checks passed"
        ));
        Ok(())
    }
}

/// Runs all CI checks in sequence: `fmt --check`, `lint`, `test`, `doc`, `deny`.
pub(crate) fn ci() -> Result<(), TaskError> {
    fmt(true)?;
    lint()?;
    test::<&str>(&[])?;
    doc()?;
    deny()
}
