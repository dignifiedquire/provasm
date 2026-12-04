//! Compares the machine code of a built library with the proved bytes.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use object::{Object, ObjectSection, ObjectSymbol};

use crate::{
    error::{Error, Result},
    proof::Code,
    source::{Arch, FAMILIES, Routine},
};

const CRATE: &str = "s2n_bignum";

pub(crate) const TARGETS: [(&str, Arch); 4] = [
    ("aarch64-unknown-linux-gnu", Arch::Aarch64),
    ("aarch64-apple-darwin", Arch::Aarch64),
    ("x86_64-unknown-linux-gnu", Arch::X86_64),
    ("x86_64-apple-darwin", Arch::X86_64),
];

/// The outcome of comparing the routines of a single target.
#[derive(Debug, Default)]
pub(crate) struct Report {
    pub(crate) identical: usize,
    pub(crate) unlisted: Vec<String>,
    pub(crate) different: Vec<String>,
}

fn failure(message: impl Into<String>) -> Error {
    Error::Check(message.into())
}

fn objects(dir: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for path in entries.filter_map(|entry| Some(entry.ok()?.path())) {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if path.is_dir() {
            objects(&path, found);
        } else if name.starts_with(CRATE) && name.ends_with(".o") {
            found.push(path);
        }
    }
}

fn build(workspace: &Path, target: &str) -> Result<PathBuf> {
    let target_dir = workspace.join("target").join("check").join(target);
    let mut stale = Vec::new();
    objects(&target_dir, &mut stale);
    for path in stale {
        fs::remove_file(&path).map_err(|source| Error::Io { path, source })?;
    }
    let status = Command::new("cargo")
        .current_dir(workspace)
        .args([
            "rustc",
            "--quiet",
            "--package",
            "s2n-bignum",
            "--lib",
            "--release",
        ])
        .args(["--target", target, "--features", &FAMILIES.join(",")])
        .arg("--target-dir")
        .arg(&target_dir)
        .args(["--", "--emit=obj", "-C", "codegen-units=1"])
        .status()
        .map_err(|source| Error::Io {
            path: "cargo".into(),
            source,
        })?;
    if !status.success() {
        return Err(failure(format!("the build for {target} failed")));
    }
    let mut built = Vec::new();
    objects(&target_dir, &mut built);
    match built.as_slice() {
        [object] => Ok(object.clone()),
        _ => Err(failure(format!(
            "expected one object for {target}, found {}",
            built.len()
        ))),
    }
}

/// Returns the bytes from each function of the library to the next symbol, by path.
fn functions(data: &[u8]) -> Result<HashMap<String, Vec<u8>>> {
    let file = object::File::parse(data).map_err(|error| failure(error.to_string()))?;
    let mut starts: HashMap<_, Vec<u64>> = HashMap::new();
    for symbol in file.symbols() {
        if let Some(section) = symbol.section_index() {
            starts.entry(section).or_default().push(symbol.address());
        }
    }
    let mut functions = HashMap::new();
    for symbol in file.symbols() {
        let Ok(name) = symbol.name() else { continue };
        let path = format!("{:#}", rustc_demangle::demangle(name));
        let Some(index) = symbol.section_index().filter(|_| path.starts_with(CRATE)) else {
            continue;
        };
        let section = file
            .section_by_index(index)
            .map_err(|error| failure(error.to_string()))?;
        let data = section.data().map_err(|error| failure(error.to_string()))?;
        let end = section.address() + section.size();
        let next = starts
            .get(&index)
            .into_iter()
            .flatten()
            .filter(|start| **start > symbol.address())
            .min()
            .copied()
            .unwrap_or(end);
        let range = usize::try_from(symbol.address() - section.address())
            .ok()
            .zip(usize::try_from(next - section.address()).ok());
        if let Some(code) = range.and_then(|(start, end)| data.get(start..end)) {
            functions.insert(path, code.to_vec());
        }
    }
    Ok(functions)
}

/// Returns whether `built` is `proved`, followed at most by alignment padding.
fn matches(built: &[u8], proved: &[u8]) -> bool {
    built
        .strip_prefix(proved)
        .is_some_and(|padding| padding.len() < 16)
}

fn compare(routines: &[Routine], arch: Arch, functions: &HashMap<String, Vec<u8>>) -> Report {
    let mut report = Report::default();
    for routine in routines.iter().filter(|routine| routine.arch == arch) {
        let name = routine.name();
        let path = format!(
            "{CRATE}::{}::{}::raw::{name}::{name}",
            arch.module(),
            routine.family
        );
        let Code::Listed(proved) = &routine.proof.code else {
            report.unlisted.push(path);
            continue;
        };
        match functions.get(&path) {
            Some(built) if matches(built, proved) => report.identical += 1,
            Some(built) => {
                let at = built.iter().zip(proved).take_while(|(a, b)| a == b).count();
                let sizes = format!("built {} bytes, proved {}", built.len(), proved.len());
                report
                    .different
                    .push(format!("{path}: {sizes}, first difference at {at}"));
            }
            None => report.different.push(format!("{path}: not in the object")),
        }
    }
    report
}

/// Builds the library for `target` and compares every routine with its proof.
pub(crate) fn check(
    workspace: &Path,
    routines: &[Routine],
    target: &str,
    arch: Arch,
) -> Result<Report> {
    let object = build(workspace, target)?;
    let data = fs::read(&object).map_err(|source| Error::Io {
        path: object,
        source,
    })?;
    Ok(compare(routines, arch, &functions(&data)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proved_bytes_with_alignment_padding_match() {
        assert!(matches(&[1, 2, 3, 0x90, 0x90], &[1, 2, 3]));
        assert!(matches(&[1, 2, 3], &[1, 2, 3]));
    }

    #[test]
    fn changed_missing_or_extra_code_does_not_match() {
        assert!(!matches(&[1, 2, 4], &[1, 2, 3]));
        assert!(!matches(&[1, 2], &[1, 2, 3]));
        let mut longer = vec![1, 2, 3];
        longer.extend([0; 16]);
        assert!(!matches(&longer, &[1, 2, 3]));
    }
}
