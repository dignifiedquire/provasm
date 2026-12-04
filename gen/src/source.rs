//! Collects the routines of a pinned s2n-bignum checkout.

use std::path::Path;

use crate::{
    cpp::Preprocessor,
    error::{Error, Result, read},
    gas,
    header::{self, Prototype, Type},
    proof::{self, Proof},
};

pub(crate) const FAMILIES: [&str; 3] = ["mldsa", "mlkem", "sha3"];

/// The instructions every `x86_64` CPU has.
const BASELINE: [&str; 33] = [
    "add", "and", "cmova", "cmp", "imul", "inc", "ja", "jae", "jb", "jmp", "jne", "jz", "mov",
    "movabs", "movd", "movdqa", "movdqu", "movq", "movzx", "or", "pand", "pcmpgtw", "pmovmskb",
    "psrlw", "repz", "ret", "setne", "shl", "shr", "sub", "test", "xor", "endbr64",
];
/// The BMI2, POPCNT, SSSE3 and SSE4.1 instructions the `Avx2` token covers.
const COVERED: [&str; 6] = ["pblendw", "pext", "pinsrd", "pinsrq", "popcnt", "pshufb"];
const COMMON_DEFINES: [(&str, &str); 5] = [
    ("WINDOWS_ABI", "0"),
    ("S2N_BN_HIDE_SYMBOLS", "1"),
    ("__linux__", "1"),
    ("__ELF__", "1"),
    ("__STDC_VERSION__", "199901L"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arch {
    Aarch64,
    X86_64,
}

impl Arch {
    pub(crate) const ALL: [Self; 2] = [Self::Aarch64, Self::X86_64];

    /// Returns the directory of this architecture in s2n-bignum.
    pub(crate) fn dir(self) -> &'static str {
        match self {
            Self::Aarch64 => "arm",
            Self::X86_64 => "x86",
        }
    }

    /// Returns the Rust module of this architecture.
    pub(crate) fn module(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86_64",
        }
    }

    /// Returns the calling convention the upstream theorems are stated for.
    pub(crate) fn abi(self) -> &'static str {
        match self {
            Self::Aarch64 => "C",
            Self::X86_64 => "sysv64",
        }
    }

    fn define(self) -> (&'static str, &'static str) {
        match self {
            Self::Aarch64 => ("__AARCH64EL__", "1"),
            Self::X86_64 => ("__x86_64__", "1"),
        }
    }

    fn preprocessor(self, root: &Path) -> Preprocessor {
        let mut defines = COMMON_DEFINES.to_vec();
        defines.push(self.define());
        Preprocessor::new(&root.join("include"), &defines)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum License {
    /// May be offered under any terms.
    Free,
    /// Requires the copyright notice to stay.
    Notice,
    /// Has no option compatible with `MIT OR Apache-2.0`.
    Excluded,
}

impl License {
    fn of(banner: &[String]) -> Self {
        let expression = banner
            .iter()
            .find_map(|line| line.split_once("SPDX-License-Identifier:"))
            .map_or("", |(_, expression)| expression);
        let options: Vec<&str> = expression.split_whitespace().collect();
        if options.contains(&"MIT-0") {
            Self::Free
        } else if options.contains(&"MIT") || options.contains(&"ISC") {
            Self::Notice
        } else {
            Self::Excluded
        }
    }
}

/// A CPU extension a routine needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Feature {
    Avx2,
    Sha3,
}

impl Feature {
    /// Returns the name of the token type in the library.
    pub(crate) fn token(self) -> &'static str {
        match self {
            Self::Avx2 => "Avx2",
            Self::Sha3 => "Sha3",
        }
    }

    fn of(arch: Arch, statements: &[String], source: &str) -> Result<Option<Self>> {
        match arch {
            Arch::Aarch64 => {
                let mut directives = statements.iter().filter(|s| s.starts_with(".arch"));
                Ok(directives.any(|s| s.contains("sha3")).then_some(Self::Sha3))
            }
            Arch::X86_64 => {
                let mut has_extension = false;
                for statement in statements {
                    has_extension |= is_x86_extension(statement, source)?;
                }
                Ok(has_extension.then_some(Self::Avx2))
            }
        }
    }
}

/// Returns whether `statement` needs an extension the `Avx2` token covers.
///
/// # Errors
///
/// If the instruction is in neither list, because LLVM assembles any extension unasked.
fn is_x86_extension(statement: &str, source: &str) -> Result<bool> {
    let statement = statement.strip_prefix("{vex3} ").unwrap_or(statement);
    let mnemonic = statement.split_whitespace().next().unwrap_or_default();
    let is_wider_than_avx2 = statement.contains("zmm") || mnemonic.starts_with("vf");
    if mnemonic.ends_with(':') || mnemonic.starts_with('.') || BASELINE.contains(&mnemonic) {
        Ok(false)
    } else if (mnemonic.starts_with('v') && !is_wider_than_avx2) || COVERED.contains(&mnemonic) {
        Ok(true)
    } else {
        let message = format!("no CPU extension is recorded for `{statement}`");
        Err(Error::unsupported(source, message))
    }
}

/// Returns `prototype` with every scalar argument as wide as the register it is passed in.
///
/// # Errors
///
/// If a narrow argument is signed, because the proofs were not read for its extension.
fn widen(mut prototype: Prototype, source: &str) -> Result<Prototype> {
    for argument in &mut prototype.arguments {
        // The theorems state scalars as 64-bit words, and the ABIs leave the upper bits of a
        // narrower argument undefined.
        match &mut argument.ty {
            Type::Scalar(scalar @ ("u8" | "u16" | "u32")) => *scalar = "u64",
            Type::Scalar("u64") | Type::Pointer { .. } => {}
            Type::Scalar(scalar) => {
                let message = format!("argument `{}` has the type {scalar}", argument.name);
                return Err(Error::unsupported(source, message));
            }
        }
    }
    Ok(prototype)
}

/// Returns the alignment in bytes that the proof asks of each argument, by position.
fn alignments(proof: &Proof, count: usize, source: &str) -> Result<Vec<Option<u32>>> {
    let names = match proof.arguments.as_slice() {
        [names] if names.len() == count => names,
        _ => {
            let message = "the proof does not state one argument list of the header's length";
            return Err(Error::unsupported(source, message));
        }
    };
    let alignment = |name: &String| {
        let stated = proof.alignments.iter().filter(|(stated, _)| stated == name);
        stated.map(|(_, bytes)| *bytes).max()
    };
    Ok(names.iter().map(alignment).collect())
}

#[derive(Debug)]
pub(crate) struct Routine {
    pub(crate) arch: Arch,
    pub(crate) family: &'static str,
    pub(crate) stem: String,
    pub(crate) symbol: String,
    pub(crate) license: License,
    pub(crate) banner: Vec<String>,
    pub(crate) statements: Vec<String>,
    pub(crate) prototype: Prototype,
    pub(crate) proof: Proof,
    pub(crate) feature: Option<Feature>,
    /// The alignment in bytes the proof asks of each argument.
    pub(crate) alignments: Vec<Option<u32>>,
}

impl Routine {
    /// Returns the name of the Rust function, the upstream symbol in lower case.
    pub(crate) fn name(&self) -> String {
        self.symbol.to_lowercase()
    }

    /// Returns the path of the upstream source, relative to the checkout.
    pub(crate) fn source(&self) -> String {
        format!("{}/{}/{}.S", self.arch.dir(), self.family, self.stem)
    }
}

/// A source file the generator leaves out.
#[derive(Debug)]
pub(crate) struct Exclusion {
    pub(crate) source: String,
    pub(crate) reason: &'static str,
}

fn banner(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim_end)
        .take_while(|line| line.is_empty() || line.starts_with("//"))
        .map(str::to_owned)
        .collect()
}

/// Returns every routine of the supported families, and the files left out.
pub(crate) fn routines(root: &Path) -> Result<(Vec<Routine>, Vec<Exclusion>)> {
    let mut routines = Vec::new();
    let mut skipped = Vec::new();
    for arch in Arch::ALL {
        let header = arch
            .preprocessor(root)
            .run(&root.join("include/s2n-bignum.h"))?;
        let prototypes = header::prototypes(&header);
        for family in FAMILIES {
            let dir = root.join(arch.dir()).join(family);
            let entries = std::fs::read_dir(&dir).map_err(|source| Error::Io {
                path: dir.clone(),
                source,
            })?;
            let mut paths: Vec<_> = entries
                .filter_map(|entry| Some(entry.ok()?.path()))
                .filter(|path| path.extension().is_some_and(|extension| extension == "S"))
                .collect();
            paths.sort();
            for path in paths {
                let stem = path
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                let source = format!("{}/{family}/{stem}.S", arch.dir());
                let banner = banner(&read(&path)?);
                let license = License::of(&banner);
                if license == License::Excluded {
                    let reason = "no licence option compatible with MIT OR Apache-2.0";
                    skipped.push(Exclusion { source, reason });
                    continue;
                }
                let lines = arch.preprocessor(root).run(&path)?;
                let expanded = gas::expand_macros(&gas::statements(&lines), &source)?;
                let reduced = gas::routine(&expanded, &source)?;
                let statements = match arch {
                    Arch::Aarch64 => reduced.statements,
                    Arch::X86_64 => reduced
                        .statements
                        .iter()
                        .map(|s| gas::force_vex3(s))
                        .collect(),
                };
                let Some(prototype) = prototypes.get(&reduced.symbol).cloned() else {
                    let message = format!("no usable prototype for {}", reduced.symbol);
                    return Err(Error::unsupported(source, message));
                };
                let prototype = widen(prototype, &source)?;
                let proof = proof::load(root, arch, family, &stem)?;
                routines.push(Routine {
                    arch,
                    family,
                    feature: Feature::of(arch, &statements, &source)?,
                    alignments: alignments(&proof, prototype.arguments.len(), &source)?,
                    proof,
                    stem,
                    symbol: reduced.symbol,
                    license,
                    banner,
                    statements,
                    prototype,
                });
            }
        }
    }
    Ok((routines, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn license(header: &str) -> License {
        License::of(&[header.to_owned()])
    }

    #[test]
    fn licence_without_attribution_is_free() {
        assert_eq!(
            license("// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0"),
            License::Free
        );
    }

    #[test]
    fn licence_with_attribution_requires_the_notice() {
        assert_eq!(
            license("// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT"),
            License::Notice
        );
        assert_eq!(
            license("// SPDX-License-Identifier: Apache-2.0 OR ISC"),
            License::Notice
        );
    }

    #[test]
    fn apache_only_and_unmarked_files_are_excluded() {
        assert_eq!(
            license("// SPDX-License-Identifier: Apache-2.0"),
            License::Excluded
        );
        assert_eq!(license("// no identifier"), License::Excluded);
    }

    #[test]
    fn baseline_and_covered_instructions_are_told_apart() {
        let needs = |statement| is_x86_extension(statement, "f.S").unwrap();
        assert!(!needs("mov rax, rdi"));
        assert!(!needs("1:"));
        assert!(needs("{vex3} vpaddd ymm0, ymm1, ymm9"));
        assert!(needs("pext rax, rax, r9"));
    }

    #[test]
    fn instruction_of_an_unrecorded_extension_is_refused() {
        assert!(is_x86_extension("mulx r8, r9, [rsi]", "f.S").is_err());
        assert!(is_x86_extension("vpaddd zmm0, zmm1, zmm2", "f.S").is_err());
    }

    fn prototype(ty: Type) -> Prototype {
        let name = "n".to_owned();
        Prototype {
            result: Some("u32"),
            arguments: vec![header::Argument { name, ty }],
        }
    }

    #[test]
    fn narrow_unsigned_argument_fills_its_register() {
        let widened = widen(prototype(Type::Scalar("u32")), "f.S").unwrap();
        assert_eq!(widened, prototype(Type::Scalar("u64")));
    }

    #[test]
    fn narrow_signed_argument_is_refused() {
        assert!(widen(prototype(Type::Scalar("i32")), "f.S").is_err());
    }
}
