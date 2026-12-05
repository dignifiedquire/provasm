//! Collects the routines of a pinned s2n-bignum checkout.

use std::path::Path;

use crate::{
    cpp::Preprocessor,
    error::{Error, Result, read},
    gas,
    header::{self, Prototype, Type},
    proof::{self, Code, Proof},
};

pub(crate) const FAMILIES: [&str; 13] = [
    "aes-xts",
    "aes_gcm",
    "curve25519",
    "fastmul",
    "generic",
    "mldsa",
    "mlkem",
    "p256",
    "p384",
    "p521",
    "secp256k1",
    "sha3",
    "sm2",
];

/// Returns the directory and the subject of the crate holding `family`.
pub(crate) fn package(family: &str) -> Result<(&'static str, &'static str)> {
    let package = match family {
        "aes-xts" => ("aes-xts", "AES-XTS encryption and decryption"),
        "aes_gcm" => ("aes-gcm", "AES-GCM encryption and decryption"),
        "secp256k1" => ("k256", "secp256k1 field, scalar and point arithmetic"),
        "sm2" => ("sm2", "SM2 field, scalar and point arithmetic"),
        "curve25519" => (
            "curve25519",
            "Curve25519 field, scalar and point arithmetic",
        ),
        "fastmul" => (
            "fastmul",
            "multiplication, squaring and Montgomery reduction of fixed sizes",
        ),
        "generic" => ("bigint", "integer arithmetic of any length"),
        "mldsa" => ("ml-dsa", "ML-DSA polynomial arithmetic"),
        "mlkem" => ("ml-kem", "ML-KEM polynomial arithmetic"),
        "p256" => ("p256", "NIST P-256 field, scalar and point arithmetic"),
        "p384" => ("p384", "NIST P-384 field, scalar and point arithmetic"),
        "p521" => ("p521", "NIST P-521 field, scalar and point arithmetic"),
        "sha3" => ("keccak", "the 1600-bit Keccak permutation"),
        _ => return Err(Error::unsupported(family, "no crate holds this family")),
    };
    Ok(package)
}

/// The instructions every `x86_64` CPU has.
const BASELINE: [&str; 73] = [
    "adc", "add", "and", "bsf", "bsr", "bswap", "bt", "btc", "btr", "bts", "call", "cmc", "cmova",
    "cmovae", "cmovb", "cmovc", "cmove", "cmovnbe", "cmovnc", "cmovne", "cmovns", "cmovnz",
    "cmovs", "cmovz", "cmp", "dec", "endbr64", "imul", "inc", "ja", "jae", "jb", "jbe", "jc", "je",
    "jmp", "jnbe", "jnc", "jne", "jnz", "jz", "lea", "mov", "movabs", "movd", "movdqa", "movdqu",
    "movq", "movzx", "mul", "neg", "not", "or", "pand", "pcmpgtw", "pmovmskb", "pop", "psrlw",
    "push", "rcr", "repz", "ret", "sar", "sbb", "setne", "shl", "shld", "shr", "shrd", "stc",
    "sub", "test", "xor",
];
/// The BMI2, POPCNT, SSSE3 and SSE4.1 instructions the `Avx2` token covers.
const COVERED: [&str; 6] = ["pblendw", "pext", "pinsrd", "pinsrq", "popcnt", "pshufb"];
/// The ADX and BMI2 instructions the `Adx` token covers.
const ADX: [&str; 3] = ["adcx", "adox", "mulx"];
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
    Adx,
    Avx2,
    Sha3,
    Aes,
    AesNi,
    AesNiAvx,
    AesNiAvxMovbe,
    VaesAvx2,
    VaesAvx512,
}

impl Feature {
    /// Returns the name of the token type in the library.
    /// Returns the CPU extensions the token stands for, as prose.
    pub(crate) fn extensions(self) -> &'static str {
        match self {
            Self::Adx => "ADX and BMI2",
            Self::Avx2 => "AVX2, BMI2, POPCNT, SSE4.1 and SSSE3",
            Self::Sha3 => "the SHA-3 extension",
            Self::Aes => "AES and PMULL",
            Self::AesNi => "AES-NI, PCLMULQDQ, SSSE3 and SSE4.1",
            Self::AesNiAvx => "AES-NI, PCLMULQDQ, AVX, SSSE3 and SSE4.1",
            Self::AesNiAvxMovbe => "AES-NI, PCLMULQDQ, AVX, MOVBE, SSSE3 and SSE4.1",
            Self::VaesAvx2 => "VAES, VPCLMULQDQ, AVX2, AES-NI and PCLMULQDQ",
            Self::VaesAvx512 => {
                "VAES, VPCLMULQDQ, AVX512BW, AVX512VL, BMI2, AVX2, AES-NI and PCLMULQDQ"
            }
        }
    }

    pub(crate) fn token(self) -> &'static str {
        match self {
            Self::Adx => "Adx",
            Self::Avx2 => "Avx2",
            Self::Sha3 => "Sha3",
            Self::Aes => "Aes",
            Self::AesNi => "AesNi",
            Self::AesNiAvx => "AesNiAvx",
            Self::AesNiAvxMovbe => "AesNiAvxMovbe",
            Self::VaesAvx2 => "VaesAvx2",
            Self::VaesAvx512 => "VaesAvx512",
        }
    }

    fn of(arch: Arch, statements: &[String], source: &str) -> Result<Option<Self>> {
        match arch {
            Arch::Aarch64 => {
                let directives = statements.iter().filter(|s| s.starts_with(".arch"));
                let has = |extension: &str| directives.clone().any(|s| s.contains(extension));
                match (has("sha3"), has("crypto")) {
                    (true, true) => {
                        let message = "no token covers both kinds of extension";
                        Err(Error::unsupported(source, message))
                    }
                    (true, false) => Ok(Some(Self::Sha3)),
                    (false, true) => Ok(Some(Self::Aes)),
                    (false, false) => Ok(None),
                }
            }
            Arch::X86_64 => {
                let mut needed = None;
                for statement in statements.iter().filter(|s| !gas::is_comment(s)) {
                    let feature = x86_extension(statement, source)?;
                    if needed.is_some() && feature.is_some() && feature != needed {
                        let message = "no token covers both kinds of extension";
                        return Err(Error::unsupported(source, message));
                    }
                    needed = needed.or(feature);
                }
                Ok(needed)
            }
        }
    }
}

/// Returns the token covering the extension `statement` needs.
///
/// # Errors
///
/// If the instruction is in neither list, because LLVM assembles any extension unasked.
fn x86_extension(statement: &str, source: &str) -> Result<Option<Feature>> {
    let statement = statement.strip_prefix("{vex3} ").unwrap_or(statement);
    let mnemonic = statement.split_whitespace().next().unwrap_or_default();
    let is_wider_than_avx2 = statement.contains("zmm") || mnemonic.starts_with("vf");
    if mnemonic.ends_with(':') || mnemonic.starts_with('.') || BASELINE.contains(&mnemonic) {
        Ok(None)
    } else if (mnemonic.starts_with('v') && !is_wider_than_avx2) || COVERED.contains(&mnemonic) {
        Ok(Some(Feature::Avx2))
    } else if ADX.contains(&mnemonic) {
        Ok(Some(Feature::Adx))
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
            Type::Scalar("u64" | "i64") | Type::Pointer { .. } => {}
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
        // A trailing argument the theorem leaves out is one the code does not use.
        [names] if names.len() <= count => names,
        _ => {
            let message = "the proof does not state one argument list within the header's length";
            return Err(Error::unsupported(source, message));
        }
    };
    let alignment = |name: &String| {
        let stated = proof.alignments.iter().filter(|(stated, _)| stated == name);
        stated.map(|(_, bytes)| *bytes).max()
    };
    let mut alignments: Vec<Option<u32>> = names.iter().map(alignment).collect();
    alignments.resize(count, None);
    Ok(alignments)
}

#[derive(Debug)]
pub(crate) struct Routine {
    pub(crate) arch: Arch,
    pub(crate) family: &'static str,
    pub(crate) stem: String,
    pub(crate) symbol: String,
    pub(crate) license: License,
    pub(crate) banner: Vec<String>,
    /// The comment above the declaration in the header.
    pub(crate) summary: Vec<String>,
    pub(crate) statements: Vec<String>,
    pub(crate) prototype: Prototype,
    pub(crate) proof: Proof,
    pub(crate) feature: Option<Feature>,
    /// The alignment in bytes the proof asks of each argument.
    pub(crate) alignments: Vec<Option<u32>>,
    /// The theorem stating the result.
    pub(crate) theorem: String,
    /// The routine whose code a second label at its entry address names.
    pub(crate) alias_of: Option<String>,
    pub(crate) data: Option<gas::Data>,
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

/// Returns the theorem stating the result of the routine of the file `stem`.
fn theorem(proof: &Proof, stem: &str) -> String {
    let expected = format!("{}_SUBROUTINE_CORRECT", stem.to_uppercase());
    if proof.theorems.contains(&expected) {
        return expected;
    }
    // A file name may say more than the theorem does, as `mlkem_rej_uniform_VARIABLE_TIME`.
    let is_variant = |name: &&String| name.contains("_NOIBT_") || name.contains("_WINDOWS_");
    let mut stated = proof
        .theorems
        .iter()
        .filter(|name| name.ends_with("_SUBROUTINE_CORRECT") && !is_variant(name));
    match (stated.next(), stated.next()) {
        (Some(only), None) => only.clone(),
        _ => expected,
    }
}

/// Returns the routine a second label at the entry of `routine` names.
///
/// # Errors
///
/// If no theorem covers the label: neither one of its own nor, with the same interface, the
/// one of `routine`.
fn alias(routine: &Routine, symbol: String, prototype: Prototype) -> Result<Routine> {
    let stated = |kind: &str| {
        let theorem = format!("{}_SUBROUTINE_{kind}", symbol.to_uppercase());
        routine.proof.theorems.contains(&theorem).then_some(theorem)
    };
    let is_same = prototype == routine.prototype;
    let theorem = match stated("CORRECT") {
        Some(theorem) => theorem,
        None if is_same && routine.proof.is_correct => routine.theorem.clone(),
        None => {
            let message = format!("no theorem states the result of {symbol}");
            return Err(Error::unsupported(routine.source(), message));
        }
    };
    let mut proof = routine.proof.clone();
    proof.is_correct = true;
    proof.is_safe = stated("SAFE").is_some() || (is_same && proof.is_safe);
    Ok(Routine {
        arch: routine.arch,
        family: routine.family,
        stem: routine.stem.clone(),
        symbol,
        license: routine.license,
        banner: routine.banner.clone(),
        summary: Vec::new(),
        statements: Vec::new(),
        prototype,
        proof,
        feature: routine.feature,
        alignments: Vec::new(),
        theorem,
        alias_of: Some(routine.name()),
        data: None,
    })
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

/// Replaces each alignment directive in aarch64 `statements` by the padding it yields.
///
/// The proved bytes hold the padding for a routine at an aligned address. The entry of a
/// Rust function has no such address, so the padding is written out.
fn pad(statements: &[String], source: &str) -> Result<Vec<String>> {
    let mut padded = Vec::new();
    let mut offset = 0u64;
    let mut is_known = true;
    for statement in statements {
        if gas::is_comment(statement) {
            padded.push(statement.clone());
            continue;
        }
        let mut words = statement.split_whitespace();
        let directive = words.next().unwrap_or_default();
        let operand = words.next().and_then(|operand| operand.parse::<u32>().ok());
        let boundary = match (directive, operand) {
            (".align" | ".p2align", Some(power)) => 1u64.checked_shl(power),
            (".balign", Some(bytes)) => Some(u64::from(bytes)),
            _ => None,
        };
        match boundary {
            Some(boundary) if is_known && boundary.is_power_of_two() && boundary >= 4 => {
                while !offset.is_multiple_of(boundary) {
                    padded.push("nop".to_owned());
                    offset += 4;
                }
            }
            _ if directive.contains("align") => {
                let message = format!("cannot place the padding of {statement}");
                return Err(Error::unsupported(source, message));
            }
            _ => {
                let is_label = statement.ends_with(':');
                let is_sizeless = [".arch", ".arch_extension", ".cpu"].contains(&directive);
                if statement.starts_with('.') && !is_sizeless {
                    is_known = false;
                } else if !is_label && !is_sizeless {
                    offset += 4;
                }
                padded.push(statement.clone());
            }
        }
    }
    Ok(padded)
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
        let summaries = header::summaries(&read(&root.join("include/s2n-bignum.h"))?);
        for family in FAMILIES {
            let dir = root.join(arch.dir()).join(family);
            // A family may exist for one architecture only.
            if !dir.is_dir() {
                continue;
            }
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
                let lines = arch.preprocessor(root).keep_comments().run(&path)?;
                let expanded = gas::expand_macros(&gas::statements(&lines), &source)?;
                let reduced = gas::routine(&expanded, &source)?;
                let statements = match arch {
                    Arch::Aarch64 => pad(&reduced.statements, &source)?,
                    Arch::X86_64 => reduced
                        .statements
                        .iter()
                        .map(|s| gas::force_vex3(s))
                        .collect(),
                };
                let prototype = |symbol: &str| match prototypes.get(symbol).cloned() {
                    Some(prototype) => widen(prototype, &source),
                    None => {
                        let message = format!("no usable prototype for {symbol}");
                        Err(Error::unsupported(source.as_str(), message))
                    }
                };
                let proof = proof::load(root, arch, family, &stem)?;
                if proof.code == Code::Missing {
                    let reason = "the proof names no machine code to compare the built code with";
                    let source = source.clone();
                    skipped.push(Exclusion { source, reason });
                    continue;
                }
                let routine = Routine {
                    arch,
                    family,
                    feature: Feature::of(arch, &statements, &source)?,
                    prototype: prototype(&reduced.symbol)?,
                    alignments: Vec::new(),
                    theorem: theorem(&proof, &stem),
                    alias_of: None,
                    data: reduced.data,
                    proof,
                    stem,
                    symbol: reduced.symbol,
                    license,
                    banner,
                    summary: Vec::new(),
                    statements,
                };
                let mut entries = vec![];
                for symbol in reduced.aliases {
                    entries.push(alias(&routine, symbol.clone(), prototype(&symbol)?)?);
                }
                entries.insert(0, routine);
                for mut routine in entries {
                    let count = routine.prototype.arguments.len();
                    routine.alignments = alignments(&routine.proof, count, &source)?;
                    let summary = summaries.get(&routine.symbol);
                    routine.summary = summary.cloned().unwrap_or_default();
                    routines.push(routine);
                }
            }
        }
    }
    Ok((routines, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_directive_becomes_the_padding_from_the_entry() {
        let lines =
            |text: &[&str]| -> Vec<String> { text.iter().map(|s| (*s).to_owned()).collect() };
        let body = lines(&[
            ".arch armv8-a",
            "ret",
            ".align 4",
            "1:",
            "ret",
            ".balign 4",
            "ret",
        ]);
        let expected = lines(&[
            ".arch armv8-a",
            "ret",
            "nop",
            "nop",
            "nop",
            "1:",
            "ret",
            "ret",
        ]);
        assert_eq!(pad(&body, "f.S").ok(), Some(expected));
        assert!(pad(&lines(&[".quad 1", ".align 4"]), "f.S").is_err());
        assert!(pad(&lines(&["ret", ".align x"]), "f.S").is_err());
    }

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
        let needs = |statement| x86_extension(statement, "f.S").unwrap();
        assert_eq!(needs("mov rax, rdi"), None);
        assert_eq!(needs("1:"), None);
        assert_eq!(needs("{vex3} vpaddd ymm0, ymm1, ymm9"), Some(Feature::Avx2));
        assert_eq!(needs("pext rax, rax, r9"), Some(Feature::Avx2));
        assert_eq!(needs("mulx r8, r9, [rsi]"), Some(Feature::Adx));
    }

    #[test]
    fn instruction_of_an_unrecorded_extension_is_refused() {
        assert!(x86_extension("pdep r8, r9, r10", "f.S").is_err());
        assert!(x86_extension("vpaddd zmm0, zmm1, zmm2", "f.S").is_err());
    }

    #[test]
    fn routine_needing_two_tokens_is_refused() {
        let statements = |list: [&str; 2]| list.map(str::to_owned).to_vec();
        let one = statements(["adcx rax, rbx", "mulx r8, r9, [rsi]"]);
        assert_eq!(
            Feature::of(Arch::X86_64, &one, "f.S").unwrap(),
            Some(Feature::Adx)
        );
        let two = statements(["adcx rax, rbx", "pext rax, rax, r9"]);
        assert!(Feature::of(Arch::X86_64, &two, "f.S").is_err());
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
