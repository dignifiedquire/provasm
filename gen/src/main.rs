//! Generates the s2n-bignum Rust sources and checks them against the proofs.

extern crate alloc;

mod check;
mod cpp;
mod emit;
mod error;
mod gas;
mod header;
mod proof;
mod reads;
mod regions;
mod source;
mod tables;
mod term;
mod vendored;

use std::{
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use error::{Error, Result};

const USAGE: &str = "usage: provasm-gen <generate|check> [workspace] [target...]";

fn commit(checkout: &Path) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(checkout)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|source| Error::Io {
            path: "git".into(),
            source,
        })?;
    let commit = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if output.status.success() && !commit.is_empty() {
        Ok(commit)
    } else {
        Err(Error::Check(format!(
            "{} is not a git checkout",
            checkout.display()
        )))
    }
}

fn run(command: &str, workspace: &Path, targets: &[String]) -> Result<bool> {
    let checkout = workspace.join("thirdparty").join("s2n-bignum");
    let (routines, skipped) = source::routines(&checkout)?;
    match command {
        "generate" => {
            let library = workspace.join("crates");
            let mut tables = tables::load(&checkout, &routines)?;
            let (vendored, constants) = vendored::load(workspace)?;
            tables.extend(constants);
            let commit = commit(&checkout)?;
            emit::generate(&library, &routines, &vendored, &tables, &skipped, &commit)?;
            println!(
                "generated {} routines and {} tables, left out {}",
                routines.len() + vendored.len(),
                tables.len(),
                skipped.len()
            );
            Ok(true)
        }
        "check" => {
            let tables = tables::load(&checkout, &routines)?;
            let (vendored, _) = vendored::load(workspace)?;
            let known = |target: &String| check::TARGETS.iter().any(|(known, _)| known == target);
            if let Some(unknown) = targets.iter().find(|target| !known(target)) {
                return Err(Error::Check(format!(
                    "{unknown} is not a target of the checker"
                )));
            }
            let mut is_clean = true;
            let selected = check::TARGETS
                .into_iter()
                .filter(|(target, _)| targets.is_empty() || targets.iter().any(|t| t == target));
            for (target, arch) in selected {
                let report = check::check(workspace, &routines, &vendored, &tables, target, arch)?;
                println!(
                    "{target}: {} identical ({} of them to an object assembled here), {} different, {} without listed bytes",
                    report.identical,
                    report.assembled,
                    report.different.len(),
                    report.unlisted.len()
                );
                for line in report.different.iter().chain(&report.unlisted) {
                    println!("  {line}");
                }
                is_clean &= report.different.is_empty() && report.unlisted.is_empty();
            }
            Ok(is_clean)
        }
        _ => Err(Error::Check(USAGE.to_owned())),
    }
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let Some(command) = arguments.next() else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let workspace = arguments
        .next()
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    let targets: Vec<String> = arguments.collect();
    match run(&command, &workspace, &targets) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
