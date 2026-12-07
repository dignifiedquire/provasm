//! Reads what a HOL Light proof file states about a routine.

use std::path::Path;

use crate::{
    error::{Result, read},
    regions::Regions,
    source::Arch,
};

/// Where the machine code of a proof comes from.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Code {
    /// The proof file lists the bytes, checked against the object file upstream.
    Listed(Vec<u8>),
    /// The proof loads the bytes from the object file.
    FromObject,
    /// The proof lists the bytes and is stated for any address of the data they refer to.
    Relocated {
        /// The code as an object file holds it, each reference with a displacement of zero.
        bytes: Vec<u8>,
        /// The offset of each field the linker fills in.
        references: Vec<usize>,
    },
    /// The proof file names no machine code for this routine.
    Missing,
}

/// Returns the names inside every `MAYCHANGE [...]` list of `statements`.
fn changed(statements: &str) -> Vec<String> {
    let mut names = Vec::new();
    for (_, list) in statements.split("MAYCHANGE").skip(1).filter_map(|rest| {
        let rest = rest.trim_start().strip_prefix('[')?;
        let mut depth = 1_usize;
        let end = rest.char_indices().find(|(_, c)| {
            match c {
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
            depth == 0
        });
        end.and_then(|(end, _)| rest.get(..end))
            .map(|list| ((), list))
    }) {
        let words = list.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        for word in words.filter(|word| !word.is_empty()) {
            if !names.iter().any(|name| name == word) {
                names.push(word.to_owned());
            }
        }
    }
    names
}

/// Returns the variable an entry of a `C_ARGUMENTS` list passes.
fn name(entry: &str) -> &str {
    entry.rsplit(' ').next().unwrap_or(entry)
}

/// Returns the Rust type of the value an entry of a `C_ARGUMENTS` list passes in a 64-bit
/// register: `u64` for a variable or a `word` of one, a narrower unsigned type for a
/// zero-extended variable of the type `statement` declares, and `None` for any other entry.
fn narrowing(entry: &str, statement: &str) -> Option<Option<&'static str>> {
    let is_plain = |name: &str| {
        let mut chars = name.chars();
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '\'')
    };
    match entry.split_once(' ') {
        None if is_plain(entry) => Some(Some("u64")),
        Some(("word", name)) if is_plain(name) => Some(Some("u64")),
        Some(("word_zx", name)) if is_plain(name) => {
            let types = [("int32", "u32"), ("int16", "u16"), ("byte", "u8")];
            let declared = |ty: &str| statement.contains(&format!("{name}:{ty})"));
            Some(
                types
                    .into_iter()
                    .find(|(ty, _)| declared(ty))
                    .map(|(_, rust)| rust),
            )
        }
        _ => Some(None),
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Proof {
    pub(crate) code: Code,
    pub(crate) is_correct: bool,
    pub(crate) is_safe: bool,
    /// The `..._SUBROUTINE_CORRECT` and `..._SUBROUTINE_SAFE` theorems the file proves.
    pub(crate) theorems: Vec<String>,
    /// The argument names of each distinct `C_ARGUMENTS` list in the subroutine theorems.
    pub(crate) arguments: Vec<Vec<String>>,
    /// The names inside the `MAYCHANGE` lists of the subroutine theorems.
    pub(crate) changed: Vec<String>,
    /// The positions of the arguments the theorems extend from a narrower value, each with
    /// the unsigned Rust type of that value, or `None` if the generator cannot name one.
    pub(crate) narrowed: Vec<(usize, Option<&'static str>)>,
    /// Every `aligned <bytes> <name>` condition in the file.
    pub(crate) alignments: Vec<(String, u32)>,
    /// The byte counts the subroutine theorems state conditions on.
    pub(crate) lengths: Vec<Length>,
    /// The regions and length conditions of the subroutine theorems, if they have one argument list.
    pub(crate) regions: Regions,
}

/// What the subroutine theorems state about a byte count.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Length {
    pub(crate) name: String,
    /// The pointers of the `(<pointer>,val <length>)` regions.
    pub(crate) pointers: Vec<String>,
    /// The counts of the `<count> divides val <length>` conditions.
    pub(crate) multiples: Vec<u64>,
    /// The counts of the `<count> <= val <length>` conditions.
    pub(crate) minimums: Vec<u64>,
    /// The counts of the `8 * val <length> = <count> * LENGTH <list>` conditions.
    pub(crate) ratios: Vec<u64>,
    /// Whether a theorem uses the byte count in a form not listed above.
    pub(crate) has_other_use: bool,
}

pub(crate) fn load(root: &Path, arch: Arch, family: &str, stem: &str) -> Result<Proof> {
    let path = root
        .join(arch.dir())
        .join("proofs")
        .join(format!("{stem}.ml"));
    let object = format!("\"{}/{family}/{stem}.o\"", arch.dir());
    Ok(parse(&read(&path)?, &object, arch))
}

fn parse(text: &str, object: &str, arch: Arch) -> Proof {
    let text = strip_comments(text);
    let code = [
        "define_assert_from_elf",
        "define_assert_relocs_from_elf",
        "define_from_elf",
    ]
    .iter()
    .find_map(|keyword| {
        let (head, list) = text.match_indices(keyword).find_map(|(start, _)| {
            let rest = text.get(start + keyword.len()..)?;
            let rest = rest.strip_prefix(|c: char| c.is_whitespace())?;
            let end = rest.find(['[', ';']).unwrap_or(rest.len());
            rest.split_at_checked(end)
                .filter(|(head, _)| head.contains(object))
        })?;
        Some(match *keyword {
            "define_assert_from_elf" => Code::Listed(bytes(list, arch)),
            "define_from_elf" => Code::FromObject,
            _ => {
                let relocated = match arch {
                    Arch::Aarch64 => relocated_words(list),
                    Arch::X86_64 => relocated_bytes(&text, head, list),
                };
                let (bytes, references) = relocated?;
                Code::Relocated { bytes, references }
            }
        })
    })
    .unwrap_or(Code::Missing);
    let mut arguments: Vec<Vec<String>> = Vec::new();
    let mut narrowed = Vec::new();
    let stated = statements(&text).join(" ");
    for (_, list) in stated.split("C_ARGUMENTS").skip(1).filter_map(|rest| {
        rest.trim_start()
            .strip_prefix('[')?
            .split_once(']')
            .map(|(list, _)| ((), list))
    }) {
        let entries = list.split(';').map(str::trim);
        for (position, entry) in entries.clone().enumerate() {
            let width = narrowing(entry, &stated);
            if width != Some(Some("u64")) && !narrowed.iter().any(|(at, _)| *at == position) {
                narrowed.push((position, width.flatten()));
            }
        }
        let names: Vec<String> = entries.map(|entry| name(entry).to_owned()).collect();
        if !arguments.contains(&names) {
            arguments.push(names);
        }
    }
    let mut alignments = Vec::new();
    let mut words = text.split_whitespace().peekable();
    while let Some(word) = words.next() {
        let bytes = words.peek().and_then(|bytes| bytes.parse::<u32>().ok());
        if let Some(bytes) = bytes.filter(|_| word.trim_start_matches('(') == "aligned") {
            words.next();
            let name: String = words
                .next()
                .unwrap_or_default()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !alignments.contains(&(name.clone(), bytes)) {
                alignments.push((name, bytes));
            }
        }
    }
    let mut regions = Regions::default();
    if let [names] = arguments.as_slice() {
        for statement in statements(&text) {
            regions.read(statement, names);
        }
    }
    let theorems = theorems(&text);
    let has = |suffix: &str| theorems.iter().any(|name| name.ends_with(suffix));
    Proof {
        regions,
        code,
        is_correct: has("_SUBROUTINE_CORRECT"),
        is_safe: has("_SUBROUTINE_SAFE"),
        theorems,
        arguments,
        changed: changed(&stated),
        narrowed,
        alignments,
        lengths: lengths(&text),
    }
}

fn theorems(text: &str) -> Vec<String> {
    let names = text
        .split("\nlet ")
        .filter_map(|theorem| theorem.split_whitespace().next());
    names
        .filter(|name| name.ends_with("_SUBROUTINE_CORRECT") || name.ends_with("_SUBROUTINE_SAFE"))
        .map(str::to_owned)
        .collect()
}

/// Returns the code and the reference offsets of an `aarch64` list with relocated instructions.
fn relocated_words(list: &str) -> Option<(Vec<u8>, Vec<usize>)> {
    let (list, _) = list.strip_prefix('[')?.split_once("]);;")?;
    let mut bytes = Vec::new();
    let mut references = Vec::new();
    for entry in list.split(';').map(str::trim) {
        let numbers = || {
            let (_, numbers) = entry.split_once("`:num`),")?;
            let numbers = numbers.strip_suffix(')')?.split(',');
            let numbers: Option<Vec<u32>> = numbers.map(|n| n.trim().parse().ok()).collect();
            numbers
        };
        let word = if let Some(word) = entry.strip_prefix("w 0x") {
            u32::from_str_radix(word, 16).ok()?
        } else if entry.starts_with("ADRP ") {
            let [0, offset, register @ 0..32] = *numbers()?.as_slice() else {
                return None;
            };
            if usize::try_from(offset).ok()? != bytes.len() {
                return None;
            }
            references.push(bytes.len());
            0x9000_0000 | register
        } else if entry.starts_with("ADD_rri64 ") {
            let [0, to @ 0..32, from] = *numbers()?.as_slice() else {
                return None;
            };
            if to != from {
                return None;
            }
            references.push(bytes.len());
            0x9100_0000 | (from << 5) | to
        } else {
            return None;
        };
        bytes.extend(word.to_le_bytes());
    }
    Some((bytes, references))
}

/// Returns the code and the reference offsets of an `x86_64` body the definition at `head` uses.
fn relocated_bytes(text: &str, head: &str, prefix: &str) -> Option<(Vec<u8>, Vec<usize>)> {
    let body = head
        .split_whitespace()
        .find(|word| word.ends_with("_body"))?;
    let (_, definition) = text.split_once(&format!("\nlet {body} "))?;
    let (_, definition) = definition.split_once("fun prefix b ADDR ->")?;
    let (definition, _) = definition.split_once("]];;")?;
    let (prefix, _) = prefix.strip_prefix('[')?.split_once(']')?;
    let mut code = bytes(prefix, Arch::X86_64);
    let mut references = Vec::new();
    for (index, segment) in definition.split("ADDR").enumerate() {
        if index > 0 {
            let (reference, _) = segment.split_once("b[")?;
            let reference: String = reference.split_whitespace().collect();
            if !(reference.starts_with("(\"") && reference.ends_with(",(-4));")) {
                return None;
            }
            references.push(code.len());
            code.extend([0; 4]);
        }
        code.extend(bytes(segment, Arch::X86_64));
    }
    Some((code, references))
}

/// Returns the statement of each `..._SUBROUTINE_CORRECT` theorem for the standard ABI.
fn statements(text: &str) -> Vec<&str> {
    let theorems = text.split("\nlet ").filter(|theorem| {
        let name = theorem.split_whitespace().next().unwrap_or_default();
        name.ends_with("_SUBROUTINE_CORRECT") && !name.contains("WINDOWS")
    });
    theorems
        .filter_map(|theorem| theorem.split('`').nth(1))
        .collect()
}

fn lengths(text: &str) -> Vec<Length> {
    let mut lengths: Vec<Length> = Vec::new();
    for statement in statements(text) {
        let words: Vec<&str> = statement.split_whitespace().collect();
        for (position, word) in words.iter().enumerate() {
            let region = word.strip_suffix(",val");
            if region.is_none() && word.trim_start_matches('(') != "val" {
                continue;
            }
            let word_at = |offset: isize| {
                let index = position.checked_add_signed(offset)?;
                words.get(index).copied()
            };
            let number_at = |offset| word_at(offset)?.trim_start_matches('(').parse::<u64>().ok();
            let name = identifier(word_at(1).unwrap_or_default());
            let length = match lengths.iter_mut().find(|length| length.name == name) {
                Some(length) => length,
                None => {
                    lengths.push(Length {
                        name,
                        ..Length::default()
                    });
                    let Some(length) = lengths.last_mut() else {
                        continue;
                    };
                    length
                }
            };
            let (list, value, is_new) = if let Some(pointer) = region {
                let pointer = pointer
                    .rsplit(['(', '['])
                    .next()
                    .unwrap_or(pointer)
                    .to_owned();
                let is_new = !length.pointers.contains(&pointer);
                if is_new {
                    length.pointers.push(pointer);
                }
                continue;
            } else if let (Some(count), Some("divides")) = (number_at(-2), word_at(-1)) {
                (&mut length.multiples, count, true)
            } else if let (Some(count), Some("<=")) = (number_at(-2), word_at(-1)) {
                (&mut length.minimums, count, true)
            } else if let (Some(8), Some("*"), Some("="), Some(count), Some("*"), Some("LENGTH")) = (
                number_at(-2),
                word_at(-1),
                word_at(2),
                number_at(3),
                word_at(4),
                word_at(5),
            ) {
                (&mut length.ratios, count, true)
            } else if let (Some("LENGTH"), Some("="), Some(_), Some("*")) =
                (word_at(-5), word_at(-3), number_at(-2), word_at(-1))
            {
                continue;
            } else {
                length.has_other_use = true;
                continue;
            };
            if is_new && !list.contains(&value) {
                list.push(value);
            }
        }
    }
    lengths
}

fn identifier(word: &str) -> String {
    let is_part = |c: &char| c.is_ascii_alphanumeric() || *c == '_';
    word.chars().take_while(is_part).collect()
}

fn bytes(list: &str, arch: Arch) -> Vec<u8> {
    let list = list.split("];;").next().unwrap_or_default();
    let values = list
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter_map(|token| u32::from_str_radix(token.strip_prefix("0x")?, 16).ok());
    match arch {
        Arch::Aarch64 => values.flat_map(u32::to_le_bytes).collect(),
        Arch::X86_64 => values
            .filter_map(|value| u8::try_from(value).ok())
            .collect(),
    }
}

fn strip_comments(text: &str) -> String {
    let mut stripped = String::with_capacity(text.len());
    let mut depth = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '(' && chars.next_if_eq(&'*').is_some() {
            depth += 1;
        } else if c == '*' && depth > 0 && chars.next_if_eq(&')').is_some() {
            depth -= 1;
        } else if depth == 0 {
            stripped.push(c);
        }
    }
    stripped
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARM: &str = r#"
(**** print_literal_from_elf "arm/p256/unopt/f_base.o";; ****)
let f_unopt_mc = define_assert_from_elf "f_unopt_mc" "arm/p256/unopt/f_base.o"
[ 0x11111111 ];;
let f_mc = define_assert_from_elf
 "f_mc" "arm/p256/f.o"
[
  0xd10103ff;       (* arm_SUB SP SP (rvalue (word 64)) *)
  0xd65f03c0        (* arm_RET X30 (* nested 0x99999999 *) *)
];;
let F_SUBROUTINE_CORRECT = prove (`0x12345678`, ALL_TAC);;
"#;

    #[test]
    fn listed_words_are_those_of_the_routines_own_object() {
        let proof = parse(ARM, "\"arm/p256/f.o\"", Arch::Aarch64);
        let expected = [0xff, 0x03, 0x01, 0xd1, 0xc0, 0x03, 0x5f, 0xd6];
        assert_eq!(proof.code, Code::Listed(expected.to_vec()));
    }

    #[test]
    fn theorems_are_reported_separately() {
        let proof = parse(ARM, "\"arm/p256/f.o\"", Arch::Aarch64);
        assert!(proof.is_correct);
        assert!(!proof.is_safe);
    }

    #[test]
    fn theorem_is_found_whatever_the_spacing_before_its_definition() {
        let text = "\nlet F_SUBROUTINE_CORRECT  = prove\n (`C_ARGUMENTS [z] s`, TAC);;\nlet F_SUBROUTINE_SAFE\n= prove\n (`C_ARGUMENTS [z] s`, TAC);;";
        let proof = parse(text, "\"x86/f.o\"", Arch::X86_64);
        assert!(proof.is_correct);
        assert!(proof.is_safe);
    }

    #[test]
    fn argument_order_and_alignment_conditions_are_collected() {
        let text = "\nlet F_LEMMA = prove\n (`C_ARGUMENTS [z; k; x] s`, TAC);;\nlet F_SUBROUTINE_CORRECT = prove\n (`!a zetas. aligned 32 a /\\ aligned 32 zetas /\\ (aligned 16 stackpointer) ==> C_ARGUMENTS [a; zetas] s /\\ WINDOWS_C_ARGUMENTS [a; zetas] s /\\ aligned_bytes_loaded s`, TAC);;";
        let proof = parse(text, "\"x86/f.o\"", Arch::X86_64);
        assert_eq!(proof.arguments, [["a", "zetas"]]);
        let expected = [("a", 32), ("zetas", 32), ("stackpointer", 16)];
        let expected: Vec<(String, u32)> = expected.map(|(n, b)| (n.to_owned(), b)).to_vec();
        assert_eq!(proof.alignments, expected);
    }

    fn length(statement: &str) -> Length {
        let text = format!("\nlet F_SUBROUTINE_CORRECT = prove\n (`{statement}`,\n TAC);;");
        let mut lengths = lengths(&text);
        assert_eq!(lengths.len(), 1);
        lengths.remove(0)
    }

    #[test]
    fn region_and_conditions_of_a_byte_count_are_collected_once() {
        let stated = length(
            "8 divides val buflen /\\ 8 <= val buflen /\\ LENGTH l = 2 * val buflen /\\ [(buf,val buflen); (table,4096)] ==> read(memory :> bytes(buf,val buflen)) s = x",
        );
        let expected = Length {
            name: "buflen".to_owned(),
            pointers: vec!["buf".to_owned()],
            multiples: vec![8],
            minimums: vec![8],
            ratios: vec![],
            has_other_use: false,
        };
        assert_eq!(stated, expected);
    }

    #[test]
    fn relation_to_the_list_length_is_kept_as_a_ratio() {
        let stated = length("24 divides val buflen /\\ 8 * val buflen = 12 * LENGTH inlist");
        assert_eq!((stated.multiples, stated.ratios), (vec![24], vec![12]));
        assert!(!stated.has_other_use);
    }

    #[test]
    fn upper_bound_on_a_byte_count_is_reported_as_another_use() {
        assert!(length("8 divides val buflen /\\ val buflen <= 4096").has_other_use);
    }

    #[test]
    fn conditions_outside_the_subroutine_theorems_are_ignored() {
        let text = "\nlet F_CORRECT = prove\n (`val buflen < 7`, TAC);;\nlet F_WINDOWS_SUBROUTINE_CORRECT = prove\n (`val buflen < 9`, TAC);;";
        assert_eq!(lengths(text), []);
    }

    #[test]
    fn x86_list_is_read_as_bytes() {
        let text = "let g_mc = define_assert_from_elf \"g_mc\" \"x86/mldsa/g.o\"\n[ 0xf3; 0x0f; 0x1e; 0xfa; 0xc3 ];;";
        let proof = parse(text, "\"x86/mldsa/g.o\"", Arch::X86_64);
        assert_eq!(proof.code, Code::Listed(vec![0xf3, 0x0f, 0x1e, 0xfa, 0xc3]));
    }

    #[test]
    fn code_loaded_from_the_object_has_no_list() {
        let text = "let h_mc =\n  define_from_elf \"h_mc\"\n  \"arm/p256/h.o\";;";
        assert_eq!(
            parse(text, "\"arm/p256/h.o\"", Arch::Aarch64).code,
            Code::FromObject
        );
    }

    #[test]
    fn relocated_words_keep_the_register_and_drop_the_displacement() {
        let text = "let k_mc,data =\n  define_assert_relocs_from_elf\n    ~map_symbol_name:(function | s -> failwith (\"unknown: \" ^ s))\n    \"k_mc\"\n    \"arm/curve25519/k.o\"\n(fun w BL ADR ADRP ADD_rri64 -> [\n  w 0xd10703ff;\n  ADRP (mk_var(\"k_data\",`:num`),0,4,19);\n  ADD_rri64 (mk_var(\"k_data\",`:num`),0,19,19);\n  w 0xd65f03c0\n]);;";
        let proof = parse(text, "\"arm/curve25519/k.o\"", Arch::Aarch64);
        let bytes = [0xd107_03ffu32, 0x9000_0013, 0x9100_0273, 0xd65f_03c0];
        let expected = Code::Relocated {
            bytes: bytes.into_iter().flat_map(u32::to_le_bytes).collect(),
            references: vec![4, 8],
        };
        assert_eq!(proof.code, expected);
    }

    #[test]
    fn relocated_words_at_another_offset_or_between_registers_are_missing() {
        let list = |entries: &str| format!("[\n  w 0xd10703ff;\n  {entries}\n]);;");
        let reference = "(mk_var(\"k_data\",`:num`)";
        assert!(relocated_words(&list(&format!("ADRP {reference},0,4,19)"))).is_some());
        assert_eq!(
            relocated_words(&list(&format!("ADRP {reference},0,8,19)"))),
            None
        );
        assert_eq!(
            relocated_words(&list(&format!("ADRP {reference},8,4,19)"))),
            None
        );
        assert_eq!(
            relocated_words(&list(&format!("ADD_rri64 {reference},0,19,20)"))),
            None
        );
        assert_eq!(
            relocated_words(&list("BL (mk_var(\"f\",`:num`),0,4)")),
            None
        );
    }

    const X86: &str = "\nlet k_body : 'a. int list -> 'a list =\n  fun prefix b ADDR -> [b(prefix @ [\n  0x53;\n  0x4c; 0x8d; 0x15]); ADDR (\"WHOLE_READONLY_data\",(-4)); b[\n  0xc3\n]];;\nlet k_mc, _ =\n    define_assert_relocs_from_elf \"k_mc\"\n    \"x86/curve25519/k.o\"\n    (fun b ADDR -> k_body\n       [0xf3; 0x0f; 0x1e; 0xfa]\n       b ADDR);;\nlet k_windows_mc, _ =\n    define_assert_relocs_from_elf \"k_windows_mc\"\n    \"x86/curve25519/k.obj\"\n    (fun b ADDR -> k_body\n       [0xf3; 0x0f; 0x1e; 0xfa; 0x57]\n       b ADDR);;";

    #[test]
    fn relocated_bytes_follow_the_prefix_of_the_standard_abi() {
        let proof = parse(X86, "\"x86/curve25519/k.o\"", Arch::X86_64);
        let expected = Code::Relocated {
            bytes: vec![
                0xf3, 0x0f, 0x1e, 0xfa, 0x53, 0x4c, 0x8d, 0x15, 0, 0, 0, 0, 0xc3,
            ],
            references: vec![8],
        };
        assert_eq!(proof.code, expected);
    }

    #[test]
    fn relocated_bytes_with_another_addend_are_missing() {
        let text = X86.replace("(-4)", "(-8)");
        let proof = parse(&text, "\"x86/curve25519/k.o\"", Arch::X86_64);
        assert_eq!(proof.code, Code::Missing);
    }

    #[test]
    fn theorems_of_both_kinds_are_named() {
        let text = "\nlet F_SUBROUTINE_CORRECT = prove(`x`, T);;\nlet F_CORRECT = prove(`x`, T);;\nlet F_BYTE_SUBROUTINE_SAFE = prove(`x`, T);;";
        assert_eq!(
            theorems(text),
            ["F_SUBROUTINE_CORRECT", "F_BYTE_SUBROUTINE_SAFE"]
        );
    }

    #[test]
    fn changed_names_come_from_every_maychange_list() {
        let statement = "(MAYCHANGE [PC; X0] ,, MAYCHANGE [memory :> bytes(z, 8 * 4)])";
        assert_eq!(
            changed(statement),
            ["PC", "X0", "memory", "bytes", "z", "8", "4"]
        );
    }

    #[test]
    fn narrowing_names_the_type_of_a_zero_extended_argument() {
        let statement = "forall a (bound:int32) pc. C_ARGUMENTS [a; word_zx bound] s";
        assert_eq!(narrowing("a", statement), Some(Some("u64")));
        assert_eq!(narrowing("word k", statement), Some(Some("u64")));
        assert_eq!(narrowing("word_zx bound", statement), Some(Some("u32")));
        assert_eq!(narrowing("word_zx other", statement), Some(None));
        assert_eq!(narrowing("word_sx bound", statement), Some(None));
        assert_eq!(name("word_zx bound"), "bound");
    }

    #[test]
    fn proof_of_another_object_is_missing() {
        assert_eq!(
            parse(ARM, "\"arm/p256/other.o\"", Arch::Aarch64).code,
            Code::Missing
        );
    }
}
