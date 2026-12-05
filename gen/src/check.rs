//! Compares the machine code of a built library with the proved bytes.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use object::{Architecture, Object, ObjectSection, ObjectSymbol, RelocationTarget};

use crate::{
    error::{Error, Result},
    proof::Code,
    source::{self, Arch, FAMILIES, Routine},
    tables::Table,
    vendored::{self, Origin},
};

pub(crate) const TARGETS: [(&str, Arch); 6] = [
    ("aarch64-unknown-linux-gnu", Arch::Aarch64),
    ("aarch64-apple-darwin", Arch::Aarch64),
    ("aarch64-pc-windows-msvc", Arch::Aarch64),
    ("x86_64-unknown-linux-gnu", Arch::X86_64),
    ("x86_64-apple-darwin", Arch::X86_64),
    ("x86_64-pc-windows-msvc", Arch::X86_64),
];

/// The outcome of comparing the routines of a single target.
#[derive(Debug, Default)]
pub(crate) struct Report {
    pub(crate) identical: usize,
    /// The routines among the identical ones compared with an object assembled here.
    pub(crate) assembled: usize,
    pub(crate) unlisted: Vec<String>,
    pub(crate) different: Vec<String>,
}

fn failure(message: impl Into<String>) -> Error {
    Error::Check(message.into())
}

fn objects(dir: &Path, prefix: &str, found: &mut Vec<PathBuf>) {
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
            objects(&path, prefix, found);
        } else if name.starts_with(prefix) && name.ends_with(".o") {
            found.push(path);
        }
    }
}

fn build(workspace: &Path, name: &str, target: &str) -> Result<PathBuf> {
    let target_dir = workspace.join("target").join("check").join(target);
    let status = Command::new("cargo")
        .current_dir(workspace)
        .args([
            "rustc",
            "--quiet",
            "--package",
            &format!("provasm-{name}"),
            "--lib",
            "--release",
        ])
        .args(["--target", target])
        .arg("--target-dir")
        .arg(&target_dir)
        .args(["--", "--emit=obj", "-C", "codegen-units=1"])
        .status()
        .map_err(|source| Error::Io {
            path: "cargo".into(),
            source,
        })?;
    if !status.success() {
        return Err(failure(format!("the build of {name} for {target} failed")));
    }
    let mut built = Vec::new();
    let prefix = format!("provasm_{}-", name.replace('-', "_"));
    objects(&target_dir, &prefix, &mut built);
    // An unchanged library is not built again, and an earlier one leaves its object behind.
    let modified = |path: &PathBuf| {
        fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok()
    };
    built
        .into_iter()
        .max_by_key(modified)
        .ok_or_else(|| failure(format!("the build of {name} for {target} left no object")))
}

/// The code of a function in an object file.
#[derive(Debug, Default, PartialEq)]
struct Function {
    bytes: Vec<u8>,
    /// The offset and the target of each field the linker fills in.
    references: Vec<(usize, String)>,
    /// The value the linker adds to the address of the target of each reference.
    addends: Vec<i64>,
}

/// Returns the code from each function of the library to the next symbol, by path.
fn functions(data: &[u8]) -> Result<HashMap<String, Function>> {
    symbols(data, false)
}

/// Returns the code from each symbol of an object file to the next one, by name.
///
/// For a library these are the symbols of the provasm crates, by path. For a reference object
/// they are the global symbols, because a label of a source may be a local symbol.
fn symbols(data: &[u8], is_reference: bool) -> Result<HashMap<String, Function>> {
    let file = object::File::parse(data).map_err(|error| failure(error.to_string()))?;
    let is_x86_64 = file.architecture() == Architecture::X86_64;
    let mut starts: HashMap<_, Vec<u64>> = HashMap::new();
    for symbol in file.symbols() {
        if let Some(section) = symbol
            .section_index()
            .filter(|_| !is_reference || symbol.is_global())
        {
            starts.entry(section).or_default().push(symbol.address());
        }
    }
    let mut functions = HashMap::new();
    for symbol in file.symbols() {
        let Ok(name) = symbol.name() else { continue };
        let path = format!("{:#}", rustc_demangle::demangle(name));
        let is_wanted = if is_reference {
            symbol.is_global()
        } else {
            path.starts_with("provasm_")
        };
        let Some(index) = symbol.section_index().filter(|_| is_wanted) else {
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
        let Some((start, end)) = range else { continue };
        let Some(code) = data.get(start..end) else {
            continue;
        };
        let mut bytes = code.to_vec();
        let mut references = Vec::new();
        for (offset, relocation) in section.relocations() {
            let offset = usize::try_from(offset - section.address()).ok();
            let Some(offset) = offset.filter(|offset| (start..end).contains(offset)) else {
                continue;
            };
            let target = match relocation.target() {
                RelocationTarget::Symbol(index) => file.symbol_by_index(index).ok(),
                _ => None,
            };
            let name = target.as_ref().and_then(|symbol| symbol.name().ok());
            let name = name.map(|name| format!("{:#}", rustc_demangle::demangle(name)));
            // A reference to a local label names its section.
            let section = target
                .as_ref()
                .and_then(|symbol| file.section_by_index(symbol.section_index()?).ok());
            let section = section.as_ref().and_then(|section| section.name().ok());
            let name = name
                .filter(|name| !name.is_empty())
                .or(section.map(str::to_owned));
            let mut addend = relocation.addend();
            // Mach-O keeps the addend of an `x86_64` reference in the field itself.
            let field = bytes.get_mut(offset - start..offset - start + 4);
            if let Some(field) = field.filter(|_| is_x86_64 && relocation.has_implicit_addend()) {
                let stored: [u8; 4] = (&*field).try_into().unwrap_or_default();
                addend += i64::from(i32::from_le_bytes(stored));
                field.fill(0);
            }
            references.push((offset - start, name.unwrap_or_default(), addend));
        }
        references.sort();
        let addends = references.iter().map(|(_, _, addend)| *addend).collect();
        let references = references
            .into_iter()
            .map(|(offset, name, _)| (offset, name))
            .collect();
        let function = Function {
            bytes,
            references,
            addends,
        };
        functions.insert(path, function);
    }
    Ok(functions)
}

/// Assembles the upstream source of `routine` and returns the code from its entry label.
///
/// The proof of such a routine loads its code from the object file the upstream build makes.
/// The assembler is clang, or the cross compiler in the variable `REFERENCE_CC`.
fn reference(workspace: &Path, routine: &Routine) -> Result<Vec<u8>> {
    let source = routine.source();
    let checkout = workspace.join("thirdparty").join("s2n-bignum");
    let dir = workspace.join("target").join("check").join("reference");
    let io = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::Io { path, source }
    };
    fs::create_dir_all(&dir).map_err(io(&dir))?;
    let object = dir.join(format!("{}-{}.o", routine.arch.module(), routine.stem));
    let (target, extensions): (&str, &[&str]) = match routine.arch {
        Arch::Aarch64 => (
            "--target=aarch64-unknown-linux-gnu",
            &["-march=armv8.2-a+sha3"],
        ),
        Arch::X86_64 => ("--target=x86_64-unknown-linux-gnu", &[]),
    };
    // A cross compiler named in REFERENCE_CC has its target built in, clang takes a flag.
    let (compiler, target) = match std::env::var("REFERENCE_CC") {
        Ok(compiler) => (compiler, None),
        Err(_) => ("clang".to_owned(), Some(target)),
    };
    let status = Command::new(&compiler)
        .args(target)
        .args(extensions)
        .arg("-c")
        .arg("-I")
        .arg(checkout.join("include"))
        .arg("-o")
        .arg(&object)
        .arg(checkout.join(&source))
        .status()
        .map_err(io(Path::new(&compiler)))?;
    if !status.success() {
        return Err(failure(format!("{compiler} did not assemble {source}")));
    }
    let data = fs::read(&object).map_err(io(&object))?;
    let file = object::File::parse(&*data).map_err(|error| failure(error.to_string()))?;
    let entry = file
        .symbols()
        .find(|symbol| symbol.name() == Ok(routine.symbol.as_str()));
    let code = entry.and_then(|symbol| {
        let section = file.section_by_index(symbol.section_index()?).ok()?;
        let start = usize::try_from(symbol.address() - section.address()).ok()?;
        Some(section.data().ok()?.get(start..)?.to_vec())
    });
    code.ok_or_else(|| failure(format!("{source}: no code at the entry label")))
}

/// Returns the vendored source `text` as the checker assembles it.
fn reference_source(text: &str, forces_vex3: bool) -> String {
    // The padding of an alignment directive depends on the address of the function, so the
    // generated code leaves the directives out of its code, and so does the reference. With
    // `forces_vex3`, clang encodes as the GNU assembler does where LLVM would swap operands.
    let mut is_code = true;
    let mut source = String::new();
    for line in text.lines() {
        let statement = line.trim();
        let directive = statement.split_whitespace().next().unwrap_or_default();
        match directive {
            ".text" => is_code = true,
            ".section" => is_code = false,
            _ => {}
        }
        if is_code && matches!(directive, ".align" | ".balign" | ".p2align") {
            continue;
        }
        if forces_vex3 {
            source.push_str(&vendored::force_vex3(statement));
        } else {
            source.push_str(line);
        }
        source.push('\n');
    }
    source
}

/// Assembles the vendored source at `path` and returns its routines and its read-only data.
///
/// The assembler is clang, or the compiler in the variable `REFERENCE_CC`.
fn vendored_reference(
    workspace: &Path,
    origin: Origin,
    path: &str,
) -> Result<(HashMap<String, Function>, Vec<u8>)> {
    let io = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::Io { path, source }
    };
    let dir = workspace.join("target").join("check").join("reference");
    fs::create_dir_all(&dir).map_err(io(&dir))?;
    let upstream = workspace.join("thirdparty").join(origin.dir()).join(path);
    let text = fs::read_to_string(&upstream).map_err(io(&upstream))?;
    let stem = Path::new(path).file_stem().unwrap_or_default();
    let source = dir.join(stem).with_extension("S");
    let object = dir.join(stem).with_extension("o");
    let (compiler, target) = match std::env::var("REFERENCE_CC") {
        Ok(compiler) => (compiler, None),
        Err(_) => (
            "clang".to_owned(),
            Some("--target=x86_64-unknown-linux-gnu"),
        ),
    };
    let forces_vex3 = origin == Origin::Vale && target.is_some();
    fs::write(&source, reference_source(&text, forces_vex3)).map_err(io(&source))?;
    let status = Command::new(&compiler)
        .args(target)
        .arg("-c")
        .arg("-I")
        .arg(workspace.join("gen").join("include"))
        .arg("-o")
        .arg(&object)
        .arg(&source)
        .status()
        .map_err(io(Path::new(&compiler)))?;
    if !status.success() {
        return Err(failure(format!("{compiler} did not assemble {path}")));
    }
    let data = fs::read(&object).map_err(io(&object))?;
    let file = object::File::parse(&*data).map_err(|error| failure(error.to_string()))?;
    let constants = file.section_by_name(".rodata");
    let constants = constants.and_then(|section| Some(section.data().ok()?.to_vec()));
    Ok((symbols(&data, true)?, constants.unwrap_or_default()))
}

/// Returns why the built routine or static is not the one of the reference object.
fn vendored_difference(
    built: Option<&Function>,
    reference: Option<&Function>,
    table: Option<&str>,
) -> Option<String> {
    let (Some(built), Some(reference)) = (built, reference) else {
        return Some("not in both objects".to_owned());
    };
    if !matches(&built.bytes, &reference.bytes) {
        let same = built.bytes.iter().zip(&reference.bytes);
        let at = same.take_while(|(a, b)| a == b).count();
        let (built, assembled) = (built.bytes.len(), reference.bytes.len());
        return Some(format!(
            "built {built} bytes, assembled {assembled}, first difference at {at}"
        ));
    }
    let offsets = |function: &Function| -> Vec<(usize, i64)> {
        let offsets = function.references.iter().map(|(at, _)| *at);
        offsets.zip(function.addends.iter().copied()).collect()
    };
    let is_table = |(_, name): &(usize, String)| Some(name.as_str()) == table;
    let is_data = |(_, name): &(usize, String)| name == ".rodata";
    let is_same = offsets(built) == offsets(reference)
        && built.references.iter().all(is_table)
        && reference.references.iter().all(is_data);
    (!is_same).then(|| {
        format!(
            "references {:?} {:?}, assembled {:?} {:?}",
            built.references, built.addends, reference.references, reference.addends
        )
    })
}

/// Compares the routines of Vale and Linux with objects assembled from the vendored sources.
fn compare_vendored(
    workspace: &Path,
    routines: &[&vendored::Routine],
    functions: &HashMap<String, Function>,
    report: &mut Report,
) -> Result<()> {
    let mut references: HashMap<&str, (HashMap<String, Function>, Vec<u8>)> = HashMap::new();
    for routine in routines {
        if !references.contains_key(routine.path) {
            let reference = vendored_reference(workspace, routine.origin, routine.path)?;
            references.insert(routine.path, reference);
        }
        let Some((assembled, constants)) = references.get(routine.path) else {
            continue;
        };
        let module = format!("provasm_aes_gcm::{}", Arch::X86_64.module());
        let name = &routine.symbol;
        let path = format!("{module}::{}::{name}::{name}", routine.origin.module());
        let table = routine.constants.as_ref().map(|(table, _)| table);
        let table = table.map(|table| format!("{module}::tables::{table}"));
        let code = vendored_difference(functions.get(&path), assembled.get(name), table.as_deref());
        // The static must hold the read-only data of the same object.
        let data = table.as_ref().and_then(|table| {
            let is_same = functions
                .get(table)
                .is_some_and(|built| built.bytes.starts_with(constants) && !constants.is_empty());
            (!is_same).then(|| format!("{table} is not the data of the source"))
        });
        match code.or(data) {
            None => {
                report.identical += 1;
                report.assembled += 1;
            }
            Some(reason) => report.different.push(format!("{path}: {reason}")),
        }
    }
    Ok(())
}

/// Returns whether `built` is `proved`, followed at most by alignment padding.
fn matches(built: &[u8], proved: &[u8]) -> bool {
    built
        .strip_prefix(proved)
        .is_some_and(|padding| padding.len() < 16)
}

/// Returns why `built` is not the code of `proof` with its references to `table`.
fn difference(built: &Function, proof: &Code, table: Option<&str>) -> Option<String> {
    let (proved, offsets): (&[u8], &[usize]) = match proof {
        Code::Listed(bytes) => (bytes, &[]),
        Code::Relocated { bytes, references } => (bytes, references),
        Code::FromObject | Code::Missing => return Some("no listed bytes".to_owned()),
    };
    if !matches(&built.bytes, proved) {
        let same = built.bytes.iter().zip(proved).take_while(|(a, b)| a == b);
        let (sizes, at) = ((built.bytes.len(), proved.len()), same.count());
        let (built, proved) = sizes;
        return Some(format!(
            "built {built} bytes, proved {proved}, first difference at {at}"
        ));
    }
    let expected: Vec<(usize, &str)> = offsets
        .iter()
        .map(|offset| (*offset, table.unwrap_or_default()))
        .collect();
    let found = built
        .references
        .iter()
        .map(|(at, name)| (*at, name.as_str()));
    (!found.eq(expected.iter().copied()))
        .then(|| format!("references {:?}, proved {expected:?}", built.references))
}

fn compare(
    package: &str,
    routines: &[&Routine],
    tables: &[Table],
    arch: Arch,
    functions: &HashMap<String, Function>,
    references: &HashMap<String, Vec<u8>>,
    report: &mut Report,
) {
    for routine in routines {
        let name = routine.name();
        let family = format!("provasm_{}::{}", package.replace('-', "_"), arch.module());
        let path = format!("{family}::raw::{name}::{name}");
        let assembled = references.get(&name).cloned().map(Code::Listed);
        let code = assembled.as_ref().unwrap_or(&routine.proof.code);
        if matches!(code, Code::FromObject | Code::Missing) {
            report.unlisted.push(path);
            continue;
        }
        let table = tables.iter().find(|table| {
            let is_beside = table.arch == arch && table.family == routine.family;
            is_beside && table.readers.contains(&name)
        });
        let table = table.map(|table| format!("{family}::tables::{}", table.name));
        let Some(built) = functions.get(&path) else {
            report.different.push(format!("{path}: not in the object"));
            continue;
        };
        match difference(built, code, table.as_deref()) {
            None => {
                report.identical += 1;
                report.assembled += usize::from(assembled.is_some());
            }
            Some(reason) => report.different.push(format!("{path}: {reason}")),
        }
    }
}

/// Builds every family crate for `target` and compares every routine with its proof.
pub(crate) fn check(
    workspace: &Path,
    routines: &[Routine],
    vendored: &[vendored::Routine],
    tables: &[Table],
    target: &str,
    arch: Arch,
) -> Result<Report> {
    let mut report = Report::default();
    for family in FAMILIES {
        let is_own = |routine: &&Routine| {
            routine.family == family && routine.arch == arch && routine.alias_of.is_none()
        };
        let own: Vec<&Routine> = routines.iter().filter(is_own).collect();
        let is_outside = family == vendored::FAMILY && arch == Arch::X86_64;
        let outside: Vec<&vendored::Routine> = vendored.iter().filter(|_| is_outside).collect();
        if own.is_empty() && outside.is_empty() {
            continue;
        }
        let (package, _) = source::package(family)?;
        let object = build(workspace, package, target)?;
        let data = fs::read(&object).map_err(|source| Error::Io {
            path: object,
            source,
        })?;
        let mut references = HashMap::new();
        for routine in &own {
            if routine.proof.code == Code::FromObject {
                references.insert(routine.name(), reference(workspace, routine)?);
            }
        }
        let functions = functions(&data)?;
        compare(
            package,
            &own,
            tables,
            arch,
            &functions,
            &references,
            &mut report,
        );
        compare_vendored(workspace, &outside, &functions, &mut report)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proved_bytes_with_alignment_padding_match() {
        assert!(matches(&[1, 2, 3, 0x90, 0x90], &[1, 2, 3]));
        assert!(matches(&[1, 2, 3], &[1, 2, 3]));
    }

    fn setup_function(references: &[(usize, &str)]) -> (Function, Code) {
        let references = references
            .iter()
            .map(|(at, name)| (*at, (*name).to_owned()));
        let built = Function {
            bytes: vec![1, 0, 0, 0, 0, 2],
            references: references.collect(),
            addends: Vec::new(),
        };
        let proved = Code::Relocated {
            bytes: vec![1, 0, 0, 0, 0, 2],
            references: vec![1],
        };
        (built, proved)
    }

    #[test]
    fn reference_to_the_table_at_the_proved_offset_is_accepted() {
        let (built, proved) = setup_function(&[(1, "t")]);
        assert_eq!(difference(&built, &proved, Some("t")), None);
    }

    #[test]
    fn missing_moved_extra_or_foreign_reference_is_a_difference() {
        for references in [&[][..], &[(2, "t")], &[(1, "t"), (5, "t")], &[(1, "u")]] {
            let (built, proved) = setup_function(references);
            assert!(difference(&built, &proved, Some("t")).is_some());
        }
    }

    #[test]
    fn reference_in_code_proved_without_one_is_a_difference() {
        let (built, _) = setup_function(&[(1, "t")]);
        let proved = Code::Listed(built.bytes.clone());
        assert!(difference(&built, &proved, None).is_some());
    }

    #[test]
    fn reference_source_drops_the_alignment_of_code_and_keeps_the_one_of_data() {
        let text = ".section .rodata\n.p2align 4\n.La:\n.text\n.p2align 4\nf:\n  vpxor %xmm8, %xmm1, %xmm1\n.balign 16\n";
        let kept = ".section .rodata\n.p2align 4\n.La:\n.text\nf:\n  vpxor %xmm8, %xmm1, %xmm1\n";
        assert_eq!(reference_source(text, false), kept);
        let marked = reference_source(text, true);
        assert!(marked.contains("\n{vex3} vpxor %xmm8, %xmm1, %xmm1\n"));
        assert!(marked.contains(".p2align 4\n.La:") && !marked.contains(".balign"));
    }

    fn setup_reference(at: usize, name: &str, addend: i64) -> Function {
        Function {
            bytes: vec![1, 0, 0, 0, 0, 2],
            references: vec![(at, name.to_owned())],
            addends: vec![addend],
        }
    }

    #[test]
    fn vendored_routine_must_refer_to_its_static_where_the_source_refers_to_its_data() {
        let assembled = setup_reference(1, ".rodata", 12);
        let difference = |built: &Function| {
            vendored_difference(Some(built), Some(&assembled), Some("t")).is_some()
        };
        assert!(!difference(&setup_reference(1, "t", 12)));
        assert!(difference(&setup_reference(1, "t", 28)));
        assert!(difference(&setup_reference(2, "t", 12)));
        assert!(difference(&setup_reference(1, "u", 12)));
        assert!(difference(&Function {
            bytes: vec![1, 0, 0, 0, 0, 3],
            ..setup_reference(1, "t", 12)
        }));
        assert!(vendored_difference(None, Some(&assembled), Some("t")).is_some());
        let text = setup_reference(1, ".text", 12);
        assert!(
            vendored_difference(Some(&setup_reference(1, "t", 12)), Some(&text), Some("t"))
                .is_some()
        );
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
