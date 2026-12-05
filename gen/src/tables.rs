//! Extracts the constant tables that the theorems require as arguments.

use std::path::Path;

use crate::{
    error::{Error, Result, read},
    header::Type,
    source::{Arch, Routine},
};

/// Which table of which proof file a routine takes for an argument.
///
/// The link is declared here by hand. [`load`] checks that the proof of the routine names
/// the table and that the table has the length and element range of the argument.
struct Binding {
    arch: Arch,
    stem: &'static str,
    argument: &'static str,
    file: &'static str,
    table: &'static str,
}

#[rustfmt::skip]
const BINDINGS: [Binding; 41] = [
    Binding::new(Arch::Aarch64, "mldsa_ntt", "z_012345", "arm/proofs/mldsa_ntt.ml", "ntt_zetas_layer012345"),
    Binding::new(Arch::Aarch64, "mldsa_ntt", "z_67", "arm/proofs/mldsa_ntt.ml", "ntt_zetas_layer67"),
    Binding::new(Arch::Aarch64, "mldsa_intt", "z_78", "arm/proofs/mldsa_intt.ml", "zetas_layer78"),
    Binding::new(Arch::Aarch64, "mldsa_intt", "z_123456", "arm/proofs/mldsa_intt.ml", "zetas_layer123456"),
    Binding::new(Arch::Aarch64, "mldsa_polyz_unpack_17", "t", "common/mlkem_mldsa.ml", "mldsa_polyz_unpack_17_indices"),
    Binding::new(Arch::Aarch64, "mldsa_polyz_unpack_19", "t", "common/mlkem_mldsa.ml", "mldsa_polyz_unpack_19_indices"),
    Binding::new(Arch::Aarch64, "mldsa_rej_uniform_VARIABLE_TIME", "table", "arm/proofs/mldsa_rej_uniform_VARIABLE_TIME.ml", "mldsa_rej_uniform_table"),
    Binding::new(Arch::Aarch64, "mldsa_rej_uniform_eta2_VARIABLE_TIME", "table", "arm/proofs/mldsa_rej_uniform_eta_table.ml", "mldsa_rej_uniform_eta_table"),
    Binding::new(Arch::Aarch64, "mldsa_rej_uniform_eta4_VARIABLE_TIME", "table", "arm/proofs/mldsa_rej_uniform_eta_table.ml", "mldsa_rej_uniform_eta_table"),
    Binding::new(Arch::Aarch64, "mlkem_ntt", "z_01234", "arm/proofs/mlkem_ntt.ml", "ntt_zetas_layer01234"),
    Binding::new(Arch::Aarch64, "mlkem_ntt", "z_56", "arm/proofs/mlkem_ntt.ml", "ntt_zetas_layer56"),
    Binding::new(Arch::Aarch64, "mlkem_intt", "z_01234", "arm/proofs/mlkem_intt.ml", "intt_zetas_layer01234"),
    Binding::new(Arch::Aarch64, "mlkem_intt", "z_56", "arm/proofs/mlkem_intt.ml", "intt_zetas_layer56"),
    Binding::new(Arch::Aarch64, "mlkem_mulcache_compute", "z", "arm/proofs/mlkem_mulcache_compute.ml", "mulcache_zetas"),
    Binding::new(Arch::Aarch64, "mlkem_mulcache_compute", "t", "arm/proofs/mlkem_mulcache_compute.ml", "mulcache_zetas_twisted"),
    Binding::new(Arch::Aarch64, "mlkem_rej_uniform_VARIABLE_TIME", "table", "arm/proofs/mlkem_rej_uniform_VARIABLE_TIME.ml", "mlkem_rej_uniform_table"),
    Binding::new(Arch::Aarch64, "sha3_keccak_f1600", "rc", "arm/proofs/utils/keccak_spec.ml", "round_constants"),
    Binding::new(Arch::Aarch64, "sha3_keccak_f1600_alt", "rc", "arm/proofs/utils/keccak_spec.ml", "round_constants"),
    Binding::new(Arch::Aarch64, "sha3_keccak_f1600_alt2", "rc", "arm/proofs/utils/keccak_spec.ml", "round_constants"),
    Binding::new(Arch::Aarch64, "sha3_keccak2_f1600", "rc", "arm/proofs/utils/keccak_spec.ml", "round_constants"),
    Binding::new(Arch::Aarch64, "sha3_keccak2_f1600_alt", "rc", "arm/proofs/utils/keccak_spec.ml", "round_constants"),
    Binding::new(Arch::Aarch64, "sha3_keccak4_f1600", "rc", "arm/proofs/utils/keccak_spec.ml", "round_constants"),
    Binding::new(Arch::Aarch64, "sha3_keccak4_f1600_alt", "rc", "arm/proofs/utils/keccak_spec.ml", "round_constants"),
    Binding::new(Arch::Aarch64, "sha3_keccak4_f1600_alt2", "rc", "arm/proofs/utils/keccak_spec.ml", "round_constants"),
    Binding::new(Arch::X86_64, "mldsa_ntt", "zetas", "x86/proofs/mldsa_ntt.ml", "mldsa_complete_qdata"),
    Binding::new(Arch::X86_64, "mldsa_intt", "zetas", "x86/proofs/mldsa_intt.ml", "mldsa_complete_qdata"),
    Binding::new(Arch::X86_64, "mldsa_pointwise", "qdata", "common/mlkem_mldsa.ml", "mldsa_pointwise_consts"),
    Binding::new(Arch::X86_64, "mldsa_pointwise_acc_l4", "qdata", "common/mlkem_mldsa.ml", "mldsa_pointwise_acc_consts"),
    Binding::new(Arch::X86_64, "mldsa_pointwise_acc_l5", "qdata", "common/mlkem_mldsa.ml", "mldsa_pointwise_acc_consts"),
    Binding::new(Arch::X86_64, "mldsa_pointwise_acc_l7", "qdata", "common/mlkem_mldsa.ml", "mldsa_pointwise_acc_consts"),
    Binding::new(Arch::X86_64, "mldsa_rej_uniform_VARIABLE_TIME", "table", "x86/proofs/mldsa_rej_uniform_table.ml", "mldsa_rej_uniform_table"),
    Binding::new(Arch::X86_64, "mldsa_rej_uniform_eta2_VARIABLE_TIME", "table", "x86/proofs/mldsa_rej_uniform_table.ml", "mldsa_rej_uniform_table"),
    Binding::new(Arch::X86_64, "mldsa_rej_uniform_eta4_VARIABLE_TIME", "table", "x86/proofs/mldsa_rej_uniform_table.ml", "mldsa_rej_uniform_table"),
    Binding::new(Arch::X86_64, "mlkem_ntt", "qdata", "x86/proofs/mlkem_ntt.ml", "qdata_full"),
    Binding::new(Arch::X86_64, "mlkem_intt", "qdata", "x86/proofs/mlkem_intt.ml", "qdata_full"),
    Binding::new(Arch::X86_64, "mlkem_mulcache_compute", "qdata", "x86/proofs/mlkem_mulcache_compute.ml", "qdata_full"),
    Binding::new(Arch::X86_64, "mlkem_rej_uniform_VARIABLE_TIME", "table", "x86/proofs/mlkem_rej_uniform_VARIABLE_TIME.ml", "mlkem_rej_uniform_table"),
    Binding::new(Arch::X86_64, "sha3_keccak4_f1600", "rc", "x86/proofs/utils/keccak_spec.ml", "round_constants"),
    Binding::new(Arch::X86_64, "sha3_keccak4_f1600_alt", "rc", "x86/proofs/utils/keccak_spec.ml", "round_constants"),
    Binding::new(Arch::X86_64, "sha3_keccak4_f1600_alt", "rho8", "x86/proofs/utils/keccak_spec.ml", "rho8_constant"),
    Binding::new(Arch::X86_64, "sha3_keccak4_f1600_alt", "rho56", "x86/proofs/utils/keccak_spec.ml", "rho56_constant"),
];

impl Binding {
    const fn new(
        arch: Arch,
        stem: &'static str,
        argument: &'static str,
        file: &'static str,
        table: &'static str,
    ) -> Self {
        Self {
            arch,
            stem,
            argument,
            file,
            table,
        }
    }
}

/// A table of a proof file, as the routine named in `routine` takes it.
#[derive(Debug, PartialEq)]
pub(crate) struct Table {
    pub(crate) family: &'static str,
    pub(crate) arch: Arch,
    pub(crate) name: String,
    pub(crate) element: &'static str,
    pub(crate) values: Vec<i128>,
    /// The boundary in bytes a routine taking the table asks for.
    pub(crate) alignment: Option<u32>,
    pub(crate) source: String,
    /// The routines that take the table, each with the argument it is passed as.
    pub users: Vec<(String, &'static str)>,
    /// The routines whose code refers to the table.
    pub(crate) readers: Vec<String>,
}

/// Returns the values of the list that `text` defines as `name`.
fn list(text: &str, name: &str) -> Option<Vec<i128>> {
    let definition = text
        .match_indices(&format!("`{name}"))
        .find_map(|(start, pattern)| {
            text.get(start + pattern.len()..)?
                .trim_start()
                .strip_prefix(':')
        })?;
    let (_, items) = definition.split_once('[')?;
    let (items, _) = items.split_once(']')?;
    items
        .split(';')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| {
            let (sign, digits) = match item.strip_prefix("--") {
                Some(rest) => (-1, rest.trim()),
                None => (1, item),
            };
            let digits = digits.strip_prefix("word ").unwrap_or(digits).trim();
            let digits = digits.strip_prefix('&').unwrap_or(digits).trim();
            let value = match digits.strip_prefix("0x") {
                Some(hex) => i128::from_str_radix(hex, 16),
                None => digits.parse(),
            };
            value.ok().map(|value: i128| sign * value)
        })
        .collect()
}

/// Returns `bytes` as little-endian 64-bit words.
fn words(bytes: &[i128]) -> Option<Vec<i128>> {
    bytes
        .chunks(8)
        .map(|chunk| {
            let mut word = [0u8; 8];
            for (byte, value) in word.iter_mut().zip(chunk) {
                *byte = u8::try_from(*value).ok()?;
            }
            (chunk.len() == 8).then_some(i128::from(u64::from_le_bytes(word)))
        })
        .collect()
}

fn is_word(text: &str, name: &str) -> bool {
    let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '\'';
    text.match_indices(name).any(|(start, _)| {
        let before = text.get(..start).and_then(|head| head.chars().next_back());
        let after = text
            .get(start + name.len()..)
            .and_then(|tail| tail.chars().next());
        !before.is_some_and(is_part) && !after.is_some_and(is_part)
    })
}

fn fits(element: &str, value: i128) -> bool {
    let (min, max) = match element {
        "u8" => (i128::from(u8::MIN), i128::from(u8::MAX)),
        "i16" => (i128::from(i16::MIN), i128::from(i16::MAX)),
        "i32" => (i128::from(i32::MIN), i128::from(i32::MAX)),
        "u64" => (i128::from(u64::MIN), i128::from(u64::MAX)),
        _ => return false,
    };
    (min..=max).contains(&value)
}

/// Returns the tables bound to the arguments of `routines` and those their sources define.
///
/// Sources defining the same words share a table.
///
/// # Errors
///
/// If the proof of a routine does not name its bound table, or if the table is absent, has
/// another length than the argument, or holds a value outside the element type.
pub(crate) fn load(root: &Path, routines: &[Routine]) -> Result<Vec<Table>> {
    let mut tables: Vec<Table> = Vec::new();
    for binding in &BINDINGS {
        let proof = format!("{}/proofs/{}.ml", binding.arch.dir(), binding.stem);
        let error = |message: String| Error::unsupported(proof.clone(), message);
        let routine = routines
            .iter()
            .find(|routine| routine.arch == binding.arch && routine.stem == binding.stem)
            .ok_or_else(|| error("the routine of a table binding is not generated".to_owned()))?;
        let argument = routine
            .prototype
            .arguments
            .iter()
            .find(|argument| argument.name == binding.argument);
        let Some(Type::Pointer {
            element,
            is_mutable: false,
            len,
        }) = argument.map(|argument| &argument.ty)
        else {
            return Err(error(format!(
                "{} is not a constant argument",
                binding.argument
            )));
        };
        if !is_word(&read(&root.join(&proof))?, binding.table) {
            return Err(error(format!("the proof does not name {}", binding.table)));
        }
        let listed = list(&read(&root.join(binding.file))?, binding.table)
            .ok_or_else(|| error(format!("cannot read the list {}", binding.table)))?;
        let values = match *element {
            "u64" if listed.iter().all(|value| fits("u8", *value)) && listed.len() > 64 => {
                words(&listed).ok_or_else(|| error(format!("cannot pack {}", binding.table)))?
            }
            _ => listed,
        };
        if len.is_some_and(|len| len != values.len()) {
            let message = format!("{} has {} values", binding.table, values.len());
            return Err(error(message));
        }
        if !values.iter().all(|value| fits(element, *value)) {
            return Err(error(format!("{} does not fit {element}", binding.table)));
        }
        let user = (routine.name(), binding.argument);
        let arguments = routine.prototype.arguments.iter();
        let alignment = arguments
            .zip(&routine.alignments)
            .find_map(|(argument, alignment)| {
                (argument.name == binding.argument).then_some(*alignment)?
            });
        if alignment.is_some_and(|bytes| bytes != 32) {
            return Err(error(format!("no type aligns {}", binding.table)));
        }
        let base = binding.table.to_uppercase();
        let is_same = |table: &Table| table.arch == binding.arch && table.family == routine.family;
        let has_other_element = tables
            .iter()
            .any(|table| is_same(table) && table.name == base && table.element != *element);
        let name = if has_other_element {
            format!("{base}_{}", element.to_uppercase())
        } else {
            base
        };
        match tables
            .iter_mut()
            .find(|table| is_same(table) && table.name == name)
        {
            Some(table) if table.values == values && table.element == *element => {
                table.users.push(user);
                table.alignment = table.alignment.max(alignment);
            }
            Some(_) => {
                let message = format!("{} differs from the table of the same name", binding.table);
                return Err(error(message));
            }
            None => tables.push(Table {
                family: routine.family,
                arch: binding.arch,
                name,
                element,
                values,
                alignment,
                source: binding.file.to_owned(),
                users: vec![user],
                readers: Vec::new(),
            }),
        }
    }
    for routine in routines {
        let Some(data) = &routine.data else { continue };
        let values: Vec<i128> = data.words.iter().copied().map(i128::from).collect();
        let is_same = |table: &&mut Table| {
            let is_beside = table.arch == routine.arch && table.family == routine.family;
            is_beside && !table.readers.is_empty() && table.values == values
        };
        match tables.iter_mut().find(is_same) {
            Some(table) => table.readers.push(routine.name()),
            None => tables.push(Table {
                family: routine.family,
                arch: routine.arch,
                name: data.symbol.to_uppercase(),
                element: "u64",
                values,
                alignment: None,
                source: routine.source(),
                users: Vec::new(),
                readers: vec![routine.name()],
            }),
        }
    }
    Ok(tables)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_list_with_negation_is_read() {
        let text =
            "let t = define\n `t:int list =\n   [-- &3572223; &964937599;\n    &0; -- &1]`;;";
        assert_eq!(list(text, "t"), Some(vec![-3_572_223, 964_937_599, 0, -1]));
    }

    #[test]
    fn byte_and_word_lists_are_read() {
        let bytes = "`b:byte list = MAP word [\n  255; 0;   1]`";
        assert_eq!(list(bytes, "b"), Some(vec![255, 0, 1]));
        let words = "`rc:int64 list = [0x0000000000000001; 0x8000000080008008]`";
        assert_eq!(list(words, "rc"), Some(vec![1, 0x8000_0000_8000_8008]));
    }

    #[test]
    fn list_of_another_name_is_not_found() {
        assert_eq!(list("`t:int list = [&1]`", "u"), None);
        assert_eq!(list("`t_long:int list = [&1]`", "t"), None);
    }

    #[test]
    fn annotated_and_prefixed_definitions_are_read() {
        let spaced = "`twisted: int list =\n  [\n   &167; -- &167]`";
        assert_eq!(list(spaced, "twisted"), Some(vec![167, -167]));
        let words = "`rho8:int64 list =\n [word 0x0605040302010007;\n  word 0x0E0D0C0B0A09080F]`";
        assert_eq!(
            list(words, "rho8"),
            Some(vec![0x0605_0403_0201_0007, 0x0E0D_0C0B_0A09_080F])
        );
    }

    #[test]
    fn bytes_pack_into_little_endian_words() {
        let bytes: Vec<i128> = (1..=16).collect();
        assert_eq!(
            words(&bytes),
            Some(vec![0x0807_0605_0403_0201, 0x100F_0E0D_0C0B_0A09])
        );
        assert_eq!(words(&[1, 2, 3]), None);
    }

    #[test]
    fn table_name_must_appear_as_a_whole_word() {
        assert!(is_word("= MAP iword qdata_full /\\", "qdata_full"));
        assert!(!is_word("= MAP iword qdata_full2 /\\", "qdata_full"));
        assert!(!is_word("my_qdata_full", "qdata_full"));
    }

    #[test]
    fn computed_item_is_refused() {
        assert_eq!(list("`t:int list = [&1; &2 + &3]`", "t"), None);
    }

    #[test]
    fn value_must_fit_the_element_type() {
        assert!(fits("i32", -915_382_907));
        assert!(!fits("i16", 40_000));
        assert!(!fits("u8", -1));
    }
}
