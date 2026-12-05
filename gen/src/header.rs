//! Reads the C prototypes of `s2n-bignum.h`.

use std::collections::HashMap;

const KEYWORDS: [&str; 12] = [
    "as", "fn", "in", "loop", "match", "mod", "move", "ref", "self", "type", "use", "where",
];

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Type {
    Scalar(&'static str),
    Pointer {
        element: &'static str,
        is_mutable: bool,
        len: Option<usize>,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Argument {
    pub(crate) name: String,
    pub(crate) ty: Type,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Prototype {
    pub(crate) result: Option<&'static str>,
    pub(crate) arguments: Vec<Argument>,
}

/// Returns the prototypes in preprocessed header lines, by function name.
pub(crate) fn prototypes(lines: &[String]) -> HashMap<String, Prototype> {
    let text = lines.join(" ");
    let mut prototypes = HashMap::new();
    for declaration in text.split(';') {
        let Some(declaration) = declaration.trim().strip_prefix("extern ") else {
            continue;
        };
        // A routine whose prototype is skipped here fails later, when it is looked up.
        if let Some((name, prototype)) = prototype(declaration) {
            prototypes.insert(name, prototype);
        }
    }
    prototypes
}

/// Returns the comment above each declaration in the header `text`, by function name.
///
/// Declarations following one another without a blank line share a comment.
pub(crate) fn summaries(text: &str) -> HashMap<String, Vec<String>> {
    let mut summaries = HashMap::new();
    let mut comment: Vec<String> = Vec::new();
    let mut is_open = false;
    for line in text.lines().map(str::trim) {
        if let Some(words) = line.strip_prefix("//") {
            if !is_open {
                comment.clear();
            }
            is_open = true;
            comment.push(words.trim().to_owned());
        } else if let Some(declaration) = line.strip_prefix("extern ") {
            is_open = false;
            let head = declaration.split('(').next().unwrap_or_default();
            if let Some(name) = head.split_whitespace().last() {
                summaries.insert(name.to_owned(), comment.clone());
            }
        } else if line.is_empty() {
            is_open = false;
            comment.clear();
        }
    }
    summaries
}

fn scalar(name: &str) -> Option<&'static str> {
    Some(match name {
        "uint8_t" | "u8" => "u8",
        "uint16_t" => "u16",
        "uint32_t" | "unsigned" | "u32" => "u32",
        // Both supported architectures have 64-bit sizes.
        "uint64_t" | "size_t" | "u64" => "u64",
        "bool" => "bool",
        // The key schedule is an opaque structure, and the routines read it as bytes.
        "s2n_bignum_AES_KEY" => "u8",
        "int8_t" => "i8",
        "int16_t" => "i16",
        "int32_t" | "int" => "i32",
        "int64_t" => "i64",
        _ => return None,
    })
}

fn prototype(declaration: &str) -> Option<(String, Prototype)> {
    let (head, arguments) = declaration.strip_suffix(')')?.split_once('(')?;
    let (result, name) = head.trim().rsplit_once(' ')?;
    let result = match result.trim() {
        "void" => None,
        other => Some(scalar(other)?),
    };
    let arguments = arguments
        .split(',')
        .map(str::trim)
        .filter(|argument| !argument.is_empty() && *argument != "void")
        .map(argument)
        .collect::<Option<_>>()?;
    Some((name.to_owned(), Prototype { result, arguments }))
}

fn argument(text: &str) -> Option<Argument> {
    let (text, is_mutable) = match text.strip_prefix("const ") {
        Some(rest) => (rest.trim(), false),
        None => (text, true),
    };
    let (element, declarator) = text.split_once(' ')?;
    let element = scalar(element)?;
    let declarator = declarator.trim();
    let (name, ty) = if let Some(name) = declarator.strip_prefix('*') {
        let ty = Type::Pointer {
            element,
            is_mutable,
            len: None,
        };
        (name.trim(), ty)
    } else if let Some((name, len)) = declarator.split_once('[') {
        let len = len.strip_suffix(']')?.trim();
        let len = len
            .strip_prefix("static")
            .unwrap_or(len)
            .trim()
            .parse()
            .ok();
        let ty = Type::Pointer {
            element,
            is_mutable,
            len,
        };
        (name.trim(), ty)
    } else {
        (declarator, Type::Scalar(element))
    };
    let is_name = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let name = if KEYWORDS.contains(&name) {
        format!("r#{name}")
    } else {
        name.to_owned()
    };
    is_name.then_some(Argument { name, ty })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comment_belongs_to_each_declaration_directly_below_it() {
        let text = "// Add, z := x + y\n// Inputs x, y; output z\nextern void f (int x);\nextern void f_alt (int x);\n\nextern void g (int x);\n// Other\nextern uint64_t h(int x);";
        let summaries = summaries(text);
        let add = vec![
            "Add, z := x + y".to_owned(),
            "Inputs x, y; output z".to_owned(),
        ];
        assert_eq!(summaries.get("f"), Some(&add));
        assert_eq!(summaries.get("f_alt"), Some(&add));
        assert_eq!(summaries.get("g"), Some(&Vec::new()));
        assert_eq!(summaries.get("h"), Some(&vec!["Other".to_owned()]));
    }

    fn parse(text: &str) -> HashMap<String, Prototype> {
        prototypes(&[text.to_owned()])
    }

    fn pointer(element: &'static str, is_mutable: bool, len: Option<usize>) -> Type {
        Type::Pointer {
            element,
            is_mutable,
            len,
        }
    }

    #[test]
    fn array_lengths_and_constness_are_kept() {
        let text = "extern void mldsa_ntt_arm(int32_t a[static 256], const int32_t z_012345[144], const int32_t z_67[384]);";
        let prototypes = parse(text);
        let prototype = prototypes.get("mldsa_ntt_arm").unwrap();
        assert_eq!(prototype.result, None);
        let types: Vec<Type> = prototype.arguments.iter().map(|a| a.ty.clone()).collect();
        assert_eq!(
            types,
            [
                pointer("i32", true, Some(256)),
                pointer("i32", false, Some(144)),
                pointer("i32", false, Some(384))
            ]
        );
    }

    #[test]
    fn pointers_scalars_and_results_are_mapped() {
        let text = "extern uint64_t rej(int32_t r[static 256], const uint8_t *buf, unsigned buflen, const uint8_t table[static 4096]);";
        let prototypes = parse(text);
        let prototype = prototypes.get("rej").unwrap();
        assert_eq!(prototype.result, Some("u64"));
        assert_eq!(
            prototype.arguments.get(1).unwrap().ty,
            pointer("u8", false, None)
        );
        assert_eq!(prototype.arguments.get(2).unwrap().ty, Type::Scalar("u32"));
    }

    #[test]
    fn rust_keywords_are_escaped() {
        let prototypes = parse("extern void f(const uint8_t *in, uint64_t len);");
        let names: Vec<&str> = prototypes
            .get("f")
            .unwrap()
            .arguments
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(names, ["r#in", "len"]);
    }

    #[test]
    fn other_declarations_are_skipped() {
        let text = "struct key { uint64_t rd_key[30]; int rounds; }; typedef struct key KEY; extern void g(uint64_t x);";
        assert_eq!(parse(text).len(), 1);
    }

    #[test]
    fn declaration_with_an_unknown_type_is_absent() {
        assert!(parse("extern void f(const KEY *key);").is_empty());
    }
}
