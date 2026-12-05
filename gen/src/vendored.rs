//! Collects the routines of the assembly files vendored from Vale and from Linux.

use std::{collections::HashMap, path::Path};

use crate::{
    cpp::Preprocessor,
    error::{Error, Result, read},
    gas,
    header::{self, Prototype},
    source::{Arch, Feature},
    tables::Table,
};

mod contract;

/// The family whose crate holds the vendored routines.
pub(crate) const FAMILY: &str = "aes_gcm";

const SOURCES: [Source; 4] = [
    Source {
        origin: Origin::Vale,
        path: "vale/src/aesgcm-x86_64-linux.S",
        constants: None,
    },
    Source {
        origin: Origin::Linux,
        path: "arch/x86/crypto/aes-gcm-aesni-x86_64.S",
        constants: Some("AES_GCM_AESNI_CONSTANTS"),
    },
    Source {
        origin: Origin::Linux,
        path: "arch/x86/crypto/aes-gcm-vaes-avx2.S",
        constants: Some("AES_GCM_VAES_AVX2_CONSTANTS"),
    },
    Source {
        origin: Origin::Linux,
        path: "arch/x86/crypto/aes-gcm-vaes-avx512.S",
        constants: Some("AES_GCM_VAES_AVX512_CONSTANTS"),
    },
];

/// The `x86_64` instructions every CPU has, in AT&T spelling.
const BASELINE: [&str; 51] = [
    "adc", "add", "and", "cmp", "dec", "imul", "ja", "jae", "jb", "jbe", "je", "jg", "jge", "jl",
    "jle", "jmp", "jne", "jnz", "jz", "lea", "mov", "movd", "movdqa", "movdqu", "movl", "movq",
    "movzbl", "movzwl", "neg", "or", "paddd", "paddq", "pand", "pcmpeqd", "pop", "pshufd", "pslld",
    "psllq", "psrad", "psrld", "push", "pxor", "ret", "ror", "sar", "sete", "shl", "shr", "sub",
    "test", "xor",
];
/// The AES-NI, PCLMULQDQ, SSSE3 and SSE4.1 instructions every token here covers.
const AES_NI: [&str; 11] = [
    "aesenc",
    "aesenclast",
    "aeskeygenassist",
    "pclmulqdq",
    "pextrb",
    "pextrd",
    "pextrq",
    "pinsrd",
    "pinsrq",
    "pshufb",
    "ptest",
];
/// The VEX-coded instructions the tokens with AVX cover, on 128-bit registers.
const AVX: [&str; 25] = [
    "vaesenc",
    "vaesenclast",
    "vmovd",
    "vmovdqa",
    "vmovdqu",
    "vmovq",
    "vpaddd",
    "vpaddq",
    "vpalignr",
    "vpand",
    "vpclmulqdq",
    "vpextrb",
    "vpextrd",
    "vpextrq",
    "vpinsrq",
    "vpshufb",
    "vpshufd",
    "vpslldq",
    "vpsllq",
    "vpsrad",
    "vpsrldq",
    "vptest",
    "vpunpckhqdq",
    "vpunpcklqdq",
    "vpxor",
];
/// The instructions the tokens with AVX2 add, besides the ones above on 256-bit registers.
const AVX2: [&str; 5] = [
    "vbroadcasti128",
    "vextracti128",
    "vinserti128",
    "vpblendd",
    "vzeroupper",
];
/// The AVX-512 and BMI2 instructions the `VaesAvx512` token adds.
const AVX512: [&str; 10] = [
    "bzhi",
    "kmovd",
    "kmovq",
    "vbroadcasti32x4",
    "vextracti32x4",
    "vinserti64x4",
    "vmovdqu8",
    "vpternlogd",
    "vpxord",
    "vshufi64x2",
];

/// Where a vendored routine comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    Vale,
    Linux,
}

impl Origin {
    /// Returns the directory of the vendored files under `thirdparty`.
    pub(crate) fn dir(self) -> &'static str {
        match self {
            Self::Vale => "hacl-packages",
            Self::Linux => "linux",
        }
    }

    /// Returns the name of the upstream project.
    pub(crate) fn project(self) -> &'static str {
        match self {
            Self::Vale => "hacl-packages",
            Self::Linux => "Linux",
        }
    }

    /// Returns the origin as the manifest states it.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Vale => "Vale",
            Self::Linux => "Linux",
        }
    }

    /// Returns the Rust module of the raw functions.
    pub(crate) fn module(self) -> &'static str {
        match self {
            Self::Vale => "raw",
            Self::Linux => "unproved",
        }
    }

    /// Returns what backs the correctness of the routines, as the manifest states it.
    pub(crate) fn assurance(self) -> &'static str {
        match self {
            Self::Vale => {
                "F\\*/Vale proof at model level: correctness, memory safety, secret independence; printer and assembler trusted"
            }
            Self::Linux => {
                "No proof. Tested against Wycheproof and NIST CAVP here; deployed in Linux"
            }
        }
    }

    /// Returns the licence of the assembly file.
    pub(crate) fn license(self) -> &'static str {
        match self {
            Self::Vale => "MIT OR Apache-2.0",
            Self::Linux => "Apache-2.0 OR BSD-2-Clause",
        }
    }
}

struct Source {
    origin: Origin,
    /// The path below the directory of the origin.
    path: &'static str,
    /// The name of the static holding the read-only data of the file.
    constants: Option<&'static str>,
}

/// A single routine of a vendored file.
#[derive(Debug)]
pub(crate) struct Routine {
    pub(crate) origin: Origin,
    /// The path of the source below the directory of the origin.
    pub(crate) path: &'static str,
    pub(crate) commit: String,
    pub(crate) symbol: String,
    /// The leading comment of the source, or the licence notice of a source without one.
    pub(crate) banner: Vec<String>,
    /// The comment of the source describing the routine.
    pub(crate) description: Vec<String>,
    pub(crate) contract: contract::Contract,
    pub(crate) statements: Vec<String>,
    pub(crate) prototype: Prototype,
    pub(crate) feature: Feature,
    /// The static holding the data the code refers to, with the offset of each label.
    pub(crate) constants: Option<(&'static str, Vec<(String, usize)>)>,
}

impl Routine {
    /// Returns the path of the source, relative to the workspace.
    pub(crate) fn source(&self) -> String {
        format!("thirdparty/{}/{}", self.origin.dir(), self.path)
    }
}

/// The code and data of a file, split at its exported labels.
#[derive(Debug, Default, PartialEq)]
struct Parts {
    /// The exported labels in order, each with its statements.
    functions: Vec<(String, Vec<String>)>,
    data: Vec<u8>,
    /// The offset of each label in the data.
    labels: Vec<(String, usize)>,
}

fn unsupported(context: &str, message: impl Into<String>) -> Error {
    Error::unsupported(context, message)
}

fn integer(text: &str) -> Option<u128> {
    let text = text.trim();
    match text.strip_prefix("0x") {
        Some(hex) => u128::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Splits the expanded statements of a file into its exported routines and its read-only data.
///
/// An alignment directive in the code is dropped. It only inserts no-operation instructions,
/// and their number depends on the address of the function.
fn split(statements: &[String], context: &str) -> Result<Parts> {
    let mut parts = Parts::default();
    let mut exported: Vec<&str> = Vec::new();
    let mut is_data = false;
    let mut is_finished = false;
    for statement in statements {
        if gas::is_comment(statement) {
            if let Some((_, body)) = parts.functions.last_mut().filter(|_| !is_data) {
                body.push(statement.clone());
            }
            continue;
        }
        let (word, operands) = statement.split_once(' ').unwrap_or((statement, ""));
        let is_alignment = matches!(word, ".align" | ".balign" | ".p2align");
        match word {
            ".text" => is_data = false,
            ".section" if operands.starts_with(".rodata") => is_data = true,
            ".section" if operands.starts_with(".note.GNU-stack") => is_finished = true,
            ".section" => return Err(unsupported(context, format!("section {operands}"))),
            _ if is_finished => {
                return Err(unsupported(context, format!("after the end: {statement}")));
            }
            ".globl" | ".global" => exported.push(operands.trim()),
            _ if is_data => {
                let width = match word {
                    ".byte" => 1,
                    ".long" => 4,
                    ".quad" => 8,
                    ".octa" => 16,
                    _ => 0,
                };
                if is_alignment {
                    let boundary = match (word, integer(operands)) {
                        (".balign", Some(bytes)) => usize::try_from(bytes).ok(),
                        (_, Some(power)) => u32::try_from(power)
                            .ok()
                            .and_then(|power| 1usize.checked_shl(power)),
                        _ => None,
                    };
                    let boundary = boundary
                        .filter(|boundary| boundary.is_power_of_two())
                        .ok_or_else(|| unsupported(context, format!("alignment {statement}")))?;
                    while !parts.data.len().is_multiple_of(boundary) {
                        parts.data.push(0);
                    }
                } else if width > 0 {
                    for item in operands.split(',') {
                        let value = integer(item)
                            .ok_or_else(|| unsupported(context, format!("data item {item}")))?;
                        let bytes = value.to_le_bytes();
                        let (kept, dropped) = bytes.split_at(width);
                        if dropped.iter().any(|byte| *byte != 0) {
                            return Err(unsupported(context, format!("data item {item}")));
                        }
                        parts.data.extend(kept);
                    }
                } else {
                    match gas::label(statement) {
                        Some((name, "")) => parts.labels.push((name.to_owned(), parts.data.len())),
                        _ => return Err(unsupported(context, format!("in the data: {statement}"))),
                    }
                }
            }
            _ if is_alignment => {}
            _ => match gas::label(statement) {
                Some((name, "")) if exported.contains(&name) => {
                    trim_comments(&mut parts.functions);
                    parts.functions.push((name.to_owned(), Vec::new()));
                }
                found => {
                    let Some((_, body)) = parts.functions.last_mut() else {
                        return Err(unsupported(
                            context,
                            format!("before an entry: {statement}"),
                        ));
                    };
                    match found {
                        Some((name, rest)) => {
                            body.push(format!("{name}:"));
                            if !rest.is_empty() {
                                body.push(rest.to_owned());
                            }
                        }
                        None => body.push(statement.clone()),
                    }
                }
            },
        }
    }
    trim_comments(&mut parts.functions);
    Ok(parts)
}

/// Removes the comments after the last statement of the last function.
///
/// They describe what follows the function in the source.
fn trim_comments(functions: &mut [(String, Vec<String>)]) {
    if let Some((_, body)) = functions.last_mut() {
        while body.last().is_some_and(|last| gas::is_comment(last)) {
            body.pop();
        }
    }
}

/// Gives each numeric label of `body` a name of its own, in the definition and its references.
///
/// A numeric label may be defined many times, and `1f` and `1b` refer to the nearest
/// definition after and before.
fn name_numeric_labels(body: &[String]) -> Vec<String> {
    let number = |statement: &str| {
        let digits = statement.strip_suffix(':')?;
        let is_number = !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit());
        is_number.then(|| digits.to_owned())
    };
    let definitions: Vec<(usize, String)> = body
        .iter()
        .enumerate()
        .filter_map(|(at, statement)| Some((at, number(statement)?)))
        .collect();
    let name = |at: usize, digits: &str| format!(".Lnumeric{digits}_{at}");
    let target = |word: &str, from: usize| {
        let (digits, direction) = word.split_at_checked(word.len().checked_sub(1)?)?;
        let mut same = definitions.iter().filter(|(_, number)| number == digits);
        let (at, _) = match direction {
            "f" => same.find(|(at, _)| *at > from)?,
            "b" => same.rfind(|(at, _)| *at < from)?,
            _ => return None,
        };
        Some(name(*at, digits))
    };
    body.iter()
        .enumerate()
        .map(|(at, statement)| {
            if gas::is_comment(statement) {
                return statement.clone();
            }
            if let Some(digits) = number(statement) {
                return format!("{}:", name(at, &digits));
            }
            let mut renamed = String::new();
            let mut word = String::new();
            for c in statement.chars().chain([' ']) {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$') {
                    word.push(c);
                    continue;
                }
                renamed.push_str(&target(&word, at).unwrap_or_else(|| word.clone()));
                word.clear();
                renamed.push(c);
            }
            renamed.trim_end().to_owned()
        })
        .collect()
}

fn vector_register(operand: &str) -> Option<u32> {
    let number = operand
        .strip_prefix("%ymm")
        .or_else(|| operand.strip_prefix("%xmm"))?;
    number.parse().ok()
}

/// Forces the three-byte VEX prefix where LLVM would swap two sources to shorten it.
///
/// The GNU assembler keeps the order of the operands, and the built code is compared with
/// its output.
pub(crate) fn force_vex3(statement: &str) -> String {
    let (mnemonic, operands) = statement.split_once(' ').unwrap_or((statement, ""));
    let registers: Option<Vec<u32>> = gas::operand_list(operands)
        .iter()
        .map(|operand| vector_register(operand))
        .collect();
    match registers.as_deref() {
        Some([second, first, _]) if mnemonic.starts_with('v') && *first < 8 && *second >= 8 => {
            format!("{{vex3}} {statement}")
        }
        _ => statement.to_owned(),
    }
}

/// Returns the mnemonic of `statement` without the operand size suffix of a general instruction.
fn mnemonic(statement: &str) -> &str {
    let statement = statement.strip_prefix("{vex3} ").unwrap_or(statement);
    let word = statement.split(' ').next().unwrap_or_default();
    match word {
        "movbeq" => "movbe",
        _ => word,
    }
}

/// Checks that every instruction of `statements` is one the token `feature` covers.
///
/// # Errors
///
/// If an instruction is in no list, because LLVM assembles any extension unasked.
fn check_instructions(statements: &[String], feature: Feature, context: &str) -> Result<()> {
    let lists: &[&[&str]] = match feature {
        Feature::AesNi => &[&AES_NI],
        Feature::AesNiAvx => &[&AES_NI, &AVX],
        Feature::AesNiAvxMovbe => &[&AES_NI, &AVX, &["movbe"]],
        Feature::VaesAvx2 => &[&AES_NI, &AVX, &AVX2],
        Feature::VaesAvx512 => &[&AES_NI, &AVX, &AVX2, &AVX512],
        _ => &[],
    };
    for statement in statements.iter().filter(|s| !gas::is_comment(s)) {
        let mnemonic = mnemonic(statement);
        let is_wide = statement.contains("%ymm");
        let has_wide = matches!(feature, Feature::VaesAvx2 | Feature::VaesAvx512);
        // A mask register, a 512-bit register and the registers from 16 on need AVX-512.
        let is_extended = statement.contains("%k")
            || statement.contains("%zmm")
            || (16..32).any(|number| statement.contains(&format!("mm{number}")));
        let is_known =
            BASELINE.contains(&mnemonic) || lists.iter().any(|list| list.contains(&mnemonic));
        let is_covered =
            is_known && (has_wide || !is_wide) && (feature == Feature::VaesAvx512 || !is_extended);
        if !statement.ends_with(':') && !is_covered {
            let message = format!("no CPU extension is recorded for `{statement}`");
            return Err(unsupported(context, message));
        }
    }
    Ok(())
}

/// Returns the token of the routine `symbol` of `source`.
fn feature(source: &Source, symbol: &str) -> Feature {
    match source.constants {
        None => Feature::AesNiAvxMovbe,
        Some("AES_GCM_AESNI_CONSTANTS") if symbol.ends_with("_avx") => Feature::AesNiAvx,
        Some("AES_GCM_AESNI_CONSTANTS") => Feature::AesNi,
        Some("AES_GCM_VAES_AVX2_CONSTANTS") => Feature::VaesAvx2,
        Some(_) => Feature::VaesAvx512,
    }
}

/// Returns the first commit hash the README beside the vendored files names.
fn commit(dir: &Path) -> Result<String> {
    let readme = dir.join("README.md");
    let text = read(&readme)?;
    let is_hash = |word: &&str| word.len() == 40 && word.chars().all(|c| c.is_ascii_hexdigit());
    let hash = text.split('`').find(is_hash);
    hash.map(str::to_owned)
        .ok_or_else(|| unsupported(&readme.display().to_string(), "no commit hash"))
}

/// Returns the prototypes and descriptions the comments of a Linux assembly file state.
///
/// In a name, `{enc,dec}` stands for both words and `##suffix` for any ending.
fn linux_prototypes(text: &str) -> Vec<(String, Prototype, Vec<String>)> {
    let comments: Vec<Option<&str>> = text
        .lines()
        .map(|line| line.strip_prefix("//").map(str::trim_end))
        .collect();
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(line) = comments.get(at) {
        let is_start = line.is_some_and(|line| {
            let line = line.trim_start();
            line.starts_with("void aes_gcm_") || line.starts_with("bool aes_gcm_")
        });
        if !is_start {
            at += 1;
            continue;
        }
        let mut declarations = String::new();
        while let Some(Some(line)) = comments.get(at) {
            at += 1;
            declarations.push_str(line);
            declarations.push(' ');
            let is_last = line.ends_with(");")
                && !comments.get(at).is_some_and(|next| {
                    next.is_some_and(|next| next.trim_start().starts_with("bool aes_gcm_"))
                });
            if is_last {
                break;
            }
        }
        let description: Vec<String> = comments
            .get(at..)
            .unwrap_or_default()
            .iter()
            .map_while(|line| line.map(|line| line.strip_prefix(' ').unwrap_or(line).to_owned()))
            .skip_while(String::is_empty)
            .collect();
        for declaration in declarations.split(';') {
            let variants = match declaration.split_once("{enc,dec}") {
                Some((start, end)) => vec![format!("{start}enc{end}"), format!("{start}dec{end}")],
                None => vec![declaration.to_owned()],
            };
            for declaration in variants {
                // The key structure is opaque here, and the routines read it as bytes.
                let mut translated = String::from("extern ");
                let mut rest = declaration.trim();
                while let Some((before, after)) = rest.split_once("struct ") {
                    let end = after
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .unwrap_or(after.len());
                    translated.push_str(before);
                    translated.push_str("uint8_t");
                    rest = after.get(end..).unwrap_or_default();
                }
                translated.push_str(rest);
                let lines = [format!("{translated};")];
                for (name, prototype) in header::prototypes(&lines) {
                    found.push((name, prototype, description.clone()));
                }
            }
        }
    }
    found
}

/// Returns the prototype and description of `symbol` among those `stated` in the comments.
fn linux_prototype(
    stated: &[(String, Prototype, Vec<String>)],
    symbol: &str,
) -> Option<(Prototype, Vec<String>)> {
    // The AES-NI file generates each routine twice from one macro, and names only the form
    // without AVX in two of its comments.
    let plain = symbol.strip_suffix("_avx").unwrap_or(symbol);
    let matches = |name: &str, symbol: &str| match name.strip_suffix("##suffix") {
        Some(prefix) => symbol.starts_with(prefix),
        None => name == symbol,
    };
    let exact = stated.iter().find(|(name, ..)| matches(name, symbol));
    let (_, prototype, description) =
        exact.or_else(|| stated.iter().find(|(name, ..)| matches(name, plain)))?;
    Some((prototype.clone(), description.clone()))
}

/// Returns the prototypes `Vale.h` declares, by function name.
fn vale_prototypes(text: &str) -> HashMap<String, Prototype> {
    let mut code = String::new();
    let mut rest = text;
    while let Some((before, comment)) = rest.split_once("/*") {
        code.push_str(before);
        rest = comment.split_once("*/").map_or("", |(_, after)| after);
    }
    code.push_str(rest);
    let lines: Vec<String> = code
        .lines()
        .filter(|line| !line.starts_with('#') && !line.starts_with("extern \"C\""))
        .map(str::to_owned)
        .collect();
    header::prototypes(&lines)
}

fn banner(text: &str) -> Vec<String> {
    let mut lines = text.lines().map(str::trim_end);
    let first = lines.next().unwrap_or_default();
    let spdx = first
        .strip_prefix("/*")
        .and_then(|line| line.strip_suffix("*/"))
        .map(|line| format!("// {}", line.trim()));
    let rest = lines.take_while(|line| line.starts_with("//"));
    spdx.into_iter().chain(rest.map(str::to_owned)).collect()
}

/// Returns every routine of the vendored files, and the statics holding their data.
pub(crate) fn load(workspace: &Path) -> Result<(Vec<Routine>, Vec<Table>)> {
    let mut routines = Vec::new();
    let mut tables = Vec::new();
    let include = workspace.join("gen").join("include");
    for source in &SOURCES {
        let dir = workspace.join("thirdparty").join(source.origin.dir());
        let commit = commit(&dir)?;
        let path = dir.join(source.path);
        let text = read(&path)?;
        let lines = Preprocessor::new(&include, &[])
            .keep_comments()
            .run(&path)?;
        let expanded = gas::expand_macros(&gas::statements(&lines), source.path)?;
        let parts = split(&expanded, source.path)?;
        let stated = match source.origin {
            Origin::Linux => linux_prototypes(&text),
            Origin::Vale => Vec::new(),
        };
        let declared = match source.origin {
            Origin::Vale => vale_prototypes(&read(&dir.join("include/internal/Vale.h"))?),
            Origin::Linux => HashMap::new(),
        };
        let banner = match source.origin {
            Origin::Linux => banner(&text),
            Origin::Vale => contract::VALE_NOTICE.map(str::to_owned).to_vec(),
        };
        let mut readers = Vec::new();
        for (symbol, body) in &parts.functions {
            let found = match source.origin {
                Origin::Linux => linux_prototype(&stated, symbol),
                Origin::Vale => declared.get(symbol).cloned().map(|p| (p, Vec::new())),
            };
            let Some((mut prototype, description)) = found else {
                // A routine no pinned file declares has no signature to give it.
                if source.origin == Origin::Vale {
                    continue;
                }
                let message = format!("no prototype for {symbol}");
                return Err(unsupported(source.path, message));
            };
            let contract = contract::of(source.origin, symbol, &mut prototype)
                .ok_or_else(|| unsupported(source.path, format!("no contract for {symbol}")))?;
            let named = name_numeric_labels(body);
            let mut statements = gas::numeric_labels(&named, source.path)?;
            if source.origin == Origin::Vale {
                statements = statements.iter().map(|s| force_vex3(s)).collect();
            }
            let feature = feature(source, symbol);
            check_instructions(&statements, feature, source.path)?;
            let is_reader = statements
                .iter()
                .any(|statement| !gas::is_comment(statement) && statement.contains(".L"));
            let constants = source
                .constants
                .filter(|_| is_reader)
                .map(|name| (name, parts.labels.clone()));
            if is_reader {
                readers.push(symbol.clone());
            }
            routines.push(Routine {
                origin: source.origin,
                path: source.path,
                commit: commit.clone(),
                symbol: symbol.clone(),
                banner: banner.clone(),
                description,
                contract,
                statements,
                prototype,
                feature,
                constants,
            });
        }
        if let Some(name) = source.constants {
            tables.push(Table {
                family: FAMILY,
                arch: Arch::X86_64,
                name: name.to_owned(),
                element: "u8",
                values: parts.data.iter().map(|byte| i128::from(*byte)).collect(),
                alignment: Some(32),
                source: format!("thirdparty/{}/{}", source.origin.dir(), source.path),
                users: Vec::new(),
                readers,
            });
        } else if !parts.data.is_empty() {
            return Err(unsupported(source.path, "data without a static"));
        }
    }
    Ok((routines, tables))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::to_owned).collect()
    }

    #[test]
    fn file_is_split_at_its_exported_labels_and_alignment_in_code_is_dropped() {
        let source = ".section .rodata\n.p2align 4\n.La:\n.quad 1\n.Lb:\n.octa 0x0102\n.byte 3,4\n.text\n.globl f\nf:\n// loads\nmov .Lb(%rip), %rax\n.p2align 4\n.Lloop:\njmp .Lloop\n// describes g\n.globl g\ng:\nret\n";
        let parts = split(&lines(source), "f.S").unwrap();
        let body = |text: &[&str]| text.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let functions = vec![
            (
                "f".to_owned(),
                body(&["// loads", "mov .Lb(%rip), %rax", ".Lloop:", "jmp .Lloop"]),
            ),
            ("g".to_owned(), body(&["ret"])),
        ];
        assert_eq!(parts.functions, functions);
        let mut data = vec![1, 0, 0, 0, 0, 0, 0, 0, 2, 1];
        data.extend([0; 14]);
        data.extend([3, 4]);
        assert_eq!(parts.data, data);
        assert_eq!(parts.labels, [(".La".to_owned(), 0), (".Lb".to_owned(), 8)]);
    }

    #[test]
    fn numeric_label_refers_to_the_nearest_definition_in_its_direction() {
        let body = lines("jl 1f\n1:\njmp 1b\njmp 1f\n1:\nmov $1, %eax\njmp 2f");
        let expected = lines(
            "jl .Lnumeric1_1\n.Lnumeric1_1:\njmp .Lnumeric1_1\njmp .Lnumeric1_4\n.Lnumeric1_4:\nmov $1, %eax\njmp 2f",
        );
        assert_eq!(name_numeric_labels(&body), expected);
    }

    #[test]
    fn code_before_an_entry_and_unread_data_are_refused() {
        assert!(split(&lines(".text\nret\n"), "f.S").is_err());
        assert!(split(&lines(".section .rodata\n.asciz \"a\"\n"), "f.S").is_err());
        assert!(split(&lines(".section .rodata\n.byte 256\n"), "f.S").is_err());
        assert!(split(&lines(".section .data\n"), "f.S").is_err());
    }

    #[test]
    fn vex3_is_forced_where_the_first_source_is_high_and_the_second_low() {
        assert_eq!(
            force_vex3("vpxor %xmm8, %xmm7, %xmm7"),
            "{vex3} vpxor %xmm8, %xmm7, %xmm7"
        );
        assert_eq!(
            force_vex3("vpxor %xmm7, %xmm8, %xmm7"),
            "vpxor %xmm7, %xmm8, %xmm7"
        );
        assert_eq!(
            force_vex3("vpxor 16(%rdi), %xmm7, %xmm7"),
            "vpxor 16(%rdi), %xmm7, %xmm7"
        );
        assert_eq!(force_vex3("pxor %xmm8, %xmm7"), "pxor %xmm8, %xmm7");
    }

    #[test]
    fn instruction_outside_the_token_of_the_routine_is_refused() {
        let check = |statement: &str, feature| {
            check_instructions(&[statement.to_owned()], feature, "f.S").is_ok()
        };
        assert!(check("aesenc %xmm1, %xmm0", Feature::AesNi));
        assert!(!check("vaesenc %xmm1, %xmm0, %xmm0", Feature::AesNi));
        assert!(check("vaesenc %xmm1, %xmm0, %xmm0", Feature::AesNiAvx));
        assert!(!check("vaesenc %ymm1, %ymm0, %ymm0", Feature::AesNiAvx));
        assert!(check("vaesenc %ymm1, %ymm0, %ymm0", Feature::VaesAvx2));
        assert!(!check("vaesenc %zmm1, %zmm0, %zmm0", Feature::VaesAvx2));
        assert!(check("vaesenc %zmm1, %zmm0, %zmm0", Feature::VaesAvx512));
        assert!(!check("movbeq %rax, 8(%rdi)", Feature::AesNiAvx));
        assert!(check("movbeq %rax, 8(%rdi)", Feature::AesNiAvxMovbe));
        assert!(!check("vpxor %xmm17, %xmm0, %xmm0", Feature::VaesAvx2));
        assert!(!check("sha256rnds2 %xmm1, %xmm0", Feature::VaesAvx512));
    }

    #[test]
    fn linux_comment_gives_the_prototype_of_each_routine_it_names() {
        let text = "// void aes_gcm_{enc,dec}_update_##suffix(const struct aes_gcm_key_aesni *key,\n//\t\t\t\t  const u32 le_ctr[4], u8 ghash_acc[16],\n//\t\t\t\t  const u8 *src, u8 *dst, int datalen);\n//\n// Does the work.\n.macro m\n// bool aes_gcm_dec_final_aesni(const u8 tag[16], int taglen);\n";
        let stated = linux_prototypes(text);
        let names: Vec<&str> = stated.iter().map(|(name, ..)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "aes_gcm_enc_update_##suffix",
                "aes_gcm_dec_update_##suffix",
                "aes_gcm_dec_final_aesni"
            ]
        );
        let (prototype, description) =
            linux_prototype(&stated, "aes_gcm_dec_update_aesni_avx").unwrap();
        assert_eq!(description, ["Does the work."]);
        let types: Vec<String> = prototype
            .arguments
            .iter()
            .map(|argument| format!("{:?}", argument.ty))
            .collect();
        assert_eq!(prototype.result, None);
        assert_eq!(types.len(), 6);
        assert!(types[0].contains("\"u8\"") && types[0].contains("is_mutable: false"));
        assert!(types[1].contains("\"u32\"") && types[1].contains("Some(4)"));
        assert!(types[5].contains("\"i32\""));
        let (prototype, _) = linux_prototype(&stated, "aes_gcm_dec_final_aesni_avx").unwrap();
        assert_eq!(prototype.result, Some("bool"));
        assert!(linux_prototype(&stated, "aes_gcm_enc_final_aesni").is_none());
    }

    #[test]
    fn vale_header_gives_the_declared_routines_only() {
        let text = "/* MIT */\n#include <string.h>\nextern \"C\" {\nextern uint64_t aes128_key_expansion(uint8_t *x0, uint8_t *x1);\n\nextern uint64_t\ncompute_iv_stdcall(\n  uint8_t *x0,\n  uint64_t x1\n);\n";
        let declared = vale_prototypes(text);
        assert_eq!(declared.len(), 2);
        assert_eq!(declared["compute_iv_stdcall"].arguments.len(), 2);
        assert!(!declared.contains_key("gctr128_bytes"));
    }
}
