//! Reads what a HOL Light proof file states about a routine.

use std::path::Path;

use crate::{
    error::{Error, Result, read},
    regions::Regions,
    source::Arch,
    term::{Form, Term, Type},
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

/// The statement of a subroutine theorem, as written and as the term it parses to.
#[derive(Clone, Debug)]
pub(crate) struct Statement {
    text: String,
    pub(crate) term: Term,
}

impl Statement {
    /// Returns the statement `text` writes, or why it does not parse.
    pub(crate) fn parse(text: &str) -> core::result::Result<Self, String> {
        let term = Term::parse(text)?;
        Ok(Self {
            text: text.to_owned(),
            term,
        })
    }

    /// Returns the text of `term`, a part of this statement, as written.
    pub(crate) fn source(&self, term: &Term) -> &str {
        self.text.get(term.span.clone()).unwrap_or_default()
    }

    /// Returns the text of `term` with each run of whitespace made a single space.
    pub(crate) fn text(&self, term: &Term) -> String {
        self.text_between(term.span.start, term.span.end)
    }

    /// Returns the text between two bytes with each run of whitespace made a single space.
    pub(crate) fn text_between(&self, start: usize, end: usize) -> String {
        let text = self.text.get(start..end).unwrap_or_default();
        let words: Vec<&str> = text.split_whitespace().collect();
        words.join(" ")
    }
}

/// Returns the names inside every `MAYCHANGE` list of `statements`.
fn changed(statements: &[&Statement]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for term in statements.iter().flat_map(|s| s.term.subterms()) {
        let (function, lists) = term.application();
        if function.name() != Some("MAYCHANGE") {
            continue;
        }
        let parts = lists.iter().flat_map(|list| list.subterms());
        for name in parts.filter_map(Term::name) {
            if !names.iter().any(|known| known == name) {
                names.push(name.to_owned());
            }
        }
    }
    names
}

/// Returns the variable an entry of a `C_ARGUMENTS` list passes.
fn variable_of(entry: &Term, statement: &Statement) -> String {
    let (function, arguments) = entry.application();
    let name = arguments.last().copied().unwrap_or(function).name();
    let last_word = || {
        statement
            .source(entry)
            .rsplit(' ')
            .next()
            .unwrap_or_default()
    };
    name.unwrap_or_else(last_word).to_owned()
}

/// Returns the Rust type of the value an entry of a `C_ARGUMENTS` list passes in a 64-bit
/// register: `u64` for one of `variables` or a `word` of one, a narrower unsigned type for a
/// zero-extended variable of a type `declarations` gives, and `None` for any other entry.
fn entry_type(
    entry: &Term,
    variables: &[&str],
    declarations: &[(&str, &Type)],
) -> Option<&'static str> {
    let variable = |term: &Term| {
        term.name()
            .filter(|name| variables.contains(name))
            .is_some()
    };
    let (function, arguments) = entry.application();
    match (function.name(), arguments.as_slice()) {
        (Some(_), []) if variable(entry) => Some("u64"),
        (Some("word"), [argument]) if variable(argument) => Some("u64"),
        (Some("word_zx"), [argument]) => {
            let name = argument.name().filter(|name| variables.contains(name))?;
            let is_declared = |hol: &str| {
                let mut types = declarations
                    .iter()
                    .filter(|(variable, _)| *variable == name);
                types.any(|(_, ty)| ty.name == hol && ty.arguments.is_empty())
            };
            let types = [("int32", "u32"), ("int16", "u16"), ("byte", "u8")];
            let found = types.into_iter().find(|(hol, _)| is_declared(hol));
            found.map(|(_, rust)| rust)
        }
        _ => None,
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
    parse(&read(&path)?, &object, arch)
        .map_err(|message| Error::unsupported(path.display().to_string(), message))
}

/// Returns what the proof file `text` states, or why a subroutine theorem does not parse.
fn parse(text: &str, object: &str, arch: Arch) -> core::result::Result<Proof, String> {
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
    let mut subroutine_statements = Vec::new();
    for (name, quotation) in quotations(&text) {
        let statement = Statement::parse(quotation).map_err(|error| format!("{name}: {error}"))?;
        subroutine_statements.push((name, statement));
    }
    let is_standard =
        |name: &str| name.ends_with("_SUBROUTINE_CORRECT") && !name.contains("WINDOWS");
    let statements: Vec<&Statement> = subroutine_statements
        .iter()
        .filter(|(name, _)| is_standard(name))
        .map(|(_, statement)| statement)
        .collect();
    let declarations: Vec<(&str, &Type)> = statements
        .iter()
        .flat_map(|statement| statement.term.subterms())
        .filter_map(|term| match &term.form {
            Form::Typed(inner, ty) => Some((inner.name()?, ty)),
            _ => None,
        })
        .collect();
    let mut arguments: Vec<Vec<String>> = Vec::new();
    let mut narrowed = Vec::new();
    for statement in &statements {
        let variables = statement.term.universal_variables();
        for term in statement.term.subterms() {
            let Form::Apply(function, list) = &term.form else {
                continue;
            };
            let (Some("C_ARGUMENTS"), Form::List(entries)) = (function.name(), &list.form) else {
                continue;
            };
            for (position, entry) in entries.iter().enumerate() {
                let width = entry_type(entry, &variables, &declarations);
                if width != Some("u64") && !narrowed.iter().any(|(at, _)| *at == position) {
                    narrowed.push((position, width));
                }
            }
            let names: Vec<String> = entries
                .iter()
                .map(|entry| variable_of(entry, statement))
                .collect();
            if !arguments.contains(&names) {
                arguments.push(names);
            }
        }
    }
    let mut alignments = Vec::new();
    let terms = subroutine_statements
        .iter()
        .flat_map(|(_, statement)| statement.term.subterms());
    for term in terms {
        let (function, operands) = term.application();
        let (Some("aligned"), [bytes, name]) = (function.name(), operands.as_slice()) else {
            continue;
        };
        let bytes = bytes.name().and_then(|bytes| bytes.parse::<u32>().ok());
        let Some(bytes) = bytes else {
            continue;
        };
        let name = name.name().unwrap_or_default().to_owned();
        if !alignments.contains(&(name.clone(), bytes)) {
            alignments.push((name, bytes));
        }
    }
    let mut regions = Regions::default();
    if let [names] = arguments.as_slice() {
        for statement in &statements {
            regions.read(statement, names);
        }
    }
    let theorems = theorems(&text);
    let has = |suffix: &str| theorems.iter().any(|name| name.ends_with(suffix));
    Ok(Proof {
        regions,
        code,
        is_correct: has("_SUBROUTINE_CORRECT"),
        is_safe: has("_SUBROUTINE_SAFE"),
        theorems,
        arguments,
        changed: changed(&statements),
        narrowed,
        alignments,
        lengths: lengths(&statements),
    })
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

/// Returns the name and the quoted statement of each subroutine theorem stated in `text`.
fn quotations(text: &str) -> Vec<(&str, &str)> {
    let theorems = text.split("\nlet ").filter_map(|theorem| {
        let name = theorem.split_whitespace().next()?;
        let is_subroutine =
            name.ends_with("_SUBROUTINE_CORRECT") || name.ends_with("_SUBROUTINE_SAFE");
        let statement = theorem.split('`').nth(1)?;
        is_subroutine.then_some((name, statement))
    });
    theorems.collect()
}

/// A form a theorem puts a byte count `val <length>` in.
enum Use {
    /// The size of the region of a pointer, the pointer as the theorem writes it.
    Region(String),
    Multiple(u64),
    Minimum(u64),
    Ratio(u64),
    /// The length of a list as a multiple of the count. It puts no condition on the count.
    ListLength,
}

/// Returns the length argument of the byte count `term` is, `val <length>`.
fn length_of(term: &Term) -> Option<&str> {
    let Form::Apply(function, argument) = &term.form else {
        return None;
    };
    (function.name() == Some("val")).then(|| argument.name())?
}

/// Returns the start of the byte count the form `term` uses, with the form.
fn use_of(term: &Term, statement: &Statement) -> Option<(usize, Use)> {
    fn product(term: &Term) -> Option<(&Term, &Term)> {
        match &term.form {
            Form::Infix("*", left, right) => Some((left, right)),
            _ => None,
        }
    }
    let number = |term: &Term| term.name()?.parse::<u64>().ok();
    let is_list_length = |term: &Term| term.application().0.name() == Some("LENGTH");
    let at = |term: &Term| length_of(term).map(|_| term.span.start);
    let Form::Infix(operator, left, right) = &term.form else {
        return None;
    };
    match *operator {
        "," => {
            let pointer = left.name().unwrap_or_else(|| statement.source(left));
            Some((at(right)?, Use::Region(pointer.to_owned())))
        }
        "divides" => Some((at(right)?, Use::Multiple(number(left)?))),
        "<=" => Some((at(right)?, Use::Minimum(number(left)?))),
        "=" => {
            if let (Some((eight, length)), Some((ratio, list))) = (product(left), product(right))
                && number(eight) == Some(8)
                && is_list_length(list)
            {
                return Some((at(length)?, Use::Ratio(number(ratio)?)));
            }
            let (multiple, length) = product(right)?;
            let is_count = is_list_length(left) && number(multiple).is_some();
            is_count.then_some((at(length)?, Use::ListLength))
        }
        _ => None,
    }
}

fn lengths(statements: &[&Statement]) -> Vec<Length> {
    let mut lengths: Vec<Length> = Vec::new();
    for statement in statements {
        let terms = statement.term.subterms();
        let uses: Vec<(usize, Use)> = terms
            .iter()
            .filter_map(|term| use_of(term, statement))
            .collect();
        for term in &terms {
            let Some(name) = length_of(term) else {
                continue;
            };
            if !lengths.iter().any(|length| length.name == name) {
                lengths.push(Length {
                    name: name.to_owned(),
                    ..Length::default()
                });
            }
            let Some(length) = lengths.iter_mut().find(|length| length.name == name) else {
                continue;
            };
            let entry = uses.iter().find(|(start, _)| *start == term.span.start);
            let (list, value) = match entry.map(|(_, form)| form) {
                Some(Use::Region(pointer)) => {
                    if !length.pointers.contains(pointer) {
                        length.pointers.push(pointer.clone());
                    }
                    continue;
                }
                Some(Use::Multiple(count)) => (&mut length.multiples, *count),
                Some(Use::Minimum(count)) => (&mut length.minimums, *count),
                Some(Use::Ratio(count)) => (&mut length.ratios, *count),
                Some(Use::ListLength) => continue,
                None => {
                    length.has_other_use = true;
                    continue;
                }
            };
            if !list.contains(&value) {
                list.push(value);
            }
        }
    }
    lengths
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

    fn setup_proof(text: &str, object: &str, arch: Arch) -> Proof {
        parse(text, object, arch).expect("the subroutine theorems parse")
    }

    #[test]
    fn listed_words_are_those_of_the_routines_own_object() {
        let proof = setup_proof(ARM, "\"arm/p256/f.o\"", Arch::Aarch64);
        let expected = [0xff, 0x03, 0x01, 0xd1, 0xc0, 0x03, 0x5f, 0xd6];
        assert_eq!(proof.code, Code::Listed(expected.to_vec()));
    }

    #[test]
    fn theorems_are_reported_separately() {
        let proof = setup_proof(ARM, "\"arm/p256/f.o\"", Arch::Aarch64);
        assert!(proof.is_correct);
        assert!(!proof.is_safe);
    }

    #[test]
    fn theorem_is_found_whatever_the_spacing_before_its_definition() {
        let text = "\nlet F_SUBROUTINE_CORRECT  = prove\n (`C_ARGUMENTS [z] s`, TAC);;\nlet F_SUBROUTINE_SAFE\n= prove\n (`C_ARGUMENTS [z] s`, TAC);;";
        let proof = setup_proof(text, "\"x86/f.o\"", Arch::X86_64);
        assert!(proof.is_correct);
        assert!(proof.is_safe);
    }

    #[test]
    fn argument_order_and_alignment_conditions_are_collected() {
        let text = "\nlet F_LEMMA = prove\n (`C_ARGUMENTS [z; k; x] s`, TAC);;\nlet F_SUBROUTINE_CORRECT = prove\n (`!a zetas. aligned 32 a /\\ aligned 32 zetas /\\ (aligned 16 stackpointer) ==> C_ARGUMENTS [a; zetas] s /\\ WINDOWS_C_ARGUMENTS [a; zetas] s /\\ aligned_bytes_loaded s`, TAC);;";
        let proof = setup_proof(text, "\"x86/f.o\"", Arch::X86_64);
        assert_eq!(proof.arguments, [["a", "zetas"]]);
        let expected = [("a", 32), ("zetas", 32), ("stackpointer", 16)];
        let expected: Vec<(String, u32)> = expected.map(|(n, b)| (n.to_owned(), b)).to_vec();
        assert_eq!(proof.alignments, expected);
    }

    fn length(statement: &str) -> Length {
        let text = format!("\nlet F_SUBROUTINE_CORRECT = prove\n (`{statement}`,\n TAC);;");
        let mut lengths = setup_proof(&text, "\"x86/f.o\"", Arch::X86_64).lengths;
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
        assert_eq!(setup_proof(text, "\"x86/f.o\"", Arch::X86_64).lengths, []);
    }

    #[test]
    fn x86_list_is_read_as_bytes() {
        let text = "let g_mc = define_assert_from_elf \"g_mc\" \"x86/mldsa/g.o\"\n[ 0xf3; 0x0f; 0x1e; 0xfa; 0xc3 ];;";
        let proof = setup_proof(text, "\"x86/mldsa/g.o\"", Arch::X86_64);
        assert_eq!(proof.code, Code::Listed(vec![0xf3, 0x0f, 0x1e, 0xfa, 0xc3]));
    }

    #[test]
    fn code_loaded_from_the_object_has_no_list() {
        let text = "let h_mc =\n  define_from_elf \"h_mc\"\n  \"arm/p256/h.o\";;";
        assert_eq!(
            setup_proof(text, "\"arm/p256/h.o\"", Arch::Aarch64).code,
            Code::FromObject
        );
    }

    #[test]
    fn relocated_words_keep_the_register_and_drop_the_displacement() {
        let text = "let k_mc,data =\n  define_assert_relocs_from_elf\n    ~map_symbol_name:(function | s -> failwith (\"unknown: \" ^ s))\n    \"k_mc\"\n    \"arm/curve25519/k.o\"\n(fun w BL ADR ADRP ADD_rri64 -> [\n  w 0xd10703ff;\n  ADRP (mk_var(\"k_data\",`:num`),0,4,19);\n  ADD_rri64 (mk_var(\"k_data\",`:num`),0,19,19);\n  w 0xd65f03c0\n]);;";
        let proof = setup_proof(text, "\"arm/curve25519/k.o\"", Arch::Aarch64);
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
        let proof = setup_proof(X86, "\"x86/curve25519/k.o\"", Arch::X86_64);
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
        let proof = setup_proof(&text, "\"x86/curve25519/k.o\"", Arch::X86_64);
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
        let text = "(MAYCHANGE [PC; X0] ,, MAYCHANGE [memory :> bytes(z, 8 * 4)]) /\\ x = y";
        let statement = Statement::parse(text).unwrap();
        let changed = changed(&[&statement]);
        for name in ["PC", "X0", "memory", "z"] {
            assert!(changed.iter().any(|known| known == name), "{name}");
        }
        assert!(!changed.iter().any(|known| known == "x" || known == "y"));
    }

    #[test]
    fn narrowing_names_the_type_of_a_zero_extended_argument() {
        let statement = "forall a (bound:int32) k other pc. C_ARGUMENTS [a; word k; word_zx bound; word_zx other; word_sx bound] s";
        let text = format!("\nlet F_SUBROUTINE_CORRECT = prove\n (`{statement}`,\n TAC);;");
        let proof = setup_proof(&text, "\"x86/f.o\"", Arch::X86_64);
        assert_eq!(proof.narrowed, [(2, Some("u32")), (3, None), (4, None)]);
        assert_eq!(proof.arguments, [["a", "k", "bound", "other", "bound"]]);
    }

    #[test]
    fn constant_in_the_arguments_is_not_a_plain_value() {
        let statement = "forall a pc. C_ARGUMENTS [a; word 4; table; word table] s";
        let text = format!("\nlet F_SUBROUTINE_CORRECT = prove\n (`{statement}`,\n TAC);;");
        let proof = setup_proof(&text, "\"x86/f.o\"", Arch::X86_64);
        assert_eq!(proof.narrowed, [(1, None), (2, None), (3, None)]);
    }

    #[test]
    fn subroutine_theorem_that_does_not_parse_fails_the_proof() {
        let text = "\nlet F_SUBROUTINE_SAFE = prove\n (`!a. P a ==>`, TAC);;";
        assert!(parse(text, "\"x86/f.o\"", Arch::X86_64).is_err());
    }

    #[test]
    fn proof_of_another_object_is_missing() {
        assert_eq!(
            setup_proof(ARM, "\"arm/p256/other.o\"", Arch::Aarch64).code,
            Code::Missing
        );
    }
}
