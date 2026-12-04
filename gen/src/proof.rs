//! Reads what a HOL Light proof file states about a routine.

use std::path::Path;

use crate::{
    error::{Result, read},
    source::Arch,
};

/// Where the machine code of a proof comes from.
#[derive(Debug, PartialEq)]
pub(crate) enum Code {
    /// The proof file lists the bytes, checked against the object file upstream.
    Listed(Vec<u8>),
    /// The proof loads the bytes from the object file.
    FromObject,
    /// The proof is stated for any address of the data the code refers to.
    Relocated,
    /// The proof file names no machine code for this routine.
    Missing,
}

#[derive(Debug)]
pub(crate) struct Proof {
    pub(crate) code: Code,
    pub(crate) is_correct: bool,
    pub(crate) is_safe: bool,
    /// The argument names of each distinct `C_ARGUMENTS` list in the file.
    pub(crate) arguments: Vec<Vec<String>>,
    /// Every `aligned <bytes> <name>` condition in the file.
    pub(crate) alignments: Vec<(String, u32)>,
    /// The byte counts the subroutine theorems state conditions on.
    pub(crate) lengths: Vec<Length>,
}

/// What the subroutine theorems state about a byte count.
#[derive(Debug, Default, PartialEq)]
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
        let (_, list) = text.match_indices(keyword).find_map(|(start, _)| {
            let rest = text.get(start + keyword.len()..)?;
            let rest = rest.strip_prefix(|c: char| c.is_whitespace())?;
            let end = rest.find(['[', ';']).unwrap_or(rest.len());
            rest.split_at_checked(end)
                .filter(|(head, _)| head.contains(object))
        })?;
        Some(match *keyword {
            "define_assert_from_elf" => Code::Listed(bytes(list, arch)),
            "define_from_elf" => Code::FromObject,
            _ => Code::Relocated,
        })
    })
    .unwrap_or(Code::Missing);
    let mut arguments: Vec<Vec<String>> = Vec::new();
    for (_, list) in text.split("C_ARGUMENTS").skip(1).filter_map(|rest| {
        rest.trim_start()
            .strip_prefix('[')?
            .split_once(']')
            .map(|(list, _)| ((), list))
    }) {
        let names: Vec<String> = list.split(';').map(|name| name.trim().to_owned()).collect();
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
    Proof {
        code,
        is_correct: text.contains("_SUBROUTINE_CORRECT ="),
        is_safe: text.contains("_SUBROUTINE_SAFE ="),
        arguments,
        alignments,
        lengths: lengths(&text),
    }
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
    fn argument_order_and_alignment_conditions_are_collected() {
        let text = "aligned 32 a /\\ aligned 32 zetas /\\ (aligned 16 stackpointer) ==> C_ARGUMENTS [a; zetas] s /\\ WINDOWS_C_ARGUMENTS [a; zetas] s /\\ aligned_bytes_loaded s";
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
    fn relocated_code_is_distinguished() {
        let text = "let k_mc, _ = define_assert_relocs_from_elf \"k_mc\"\n \"x86/curve25519/k.o\" (fun b -> []);;";
        let proof = parse(text, "\"x86/curve25519/k.o\"", Arch::X86_64);
        assert_eq!(proof.code, Code::Relocated);
    }

    #[test]
    fn proof_of_another_object_is_missing() {
        assert_eq!(
            parse(ARM, "\"arm/p256/other.o\"", Arch::Aarch64).code,
            Code::Missing
        );
    }
}
