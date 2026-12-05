//! Reads the memory regions and the conditions on lengths a subroutine theorem states.

/// A number of bytes: a constant times the values of length arguments.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Size {
    pub(crate) bytes: u64,
    /// The length arguments multiplied in, sorted.
    pub(crate) lengths: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Relation {
    Less,
    AtMost,
    AtLeast,
    MultipleOf,
}

/// A condition `val <length> <relation> <value>` among the hypotheses.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Bound {
    pub(crate) length: String,
    pub(crate) relation: Relation,
    pub(crate) value: u64,
}

/// What a theorem states about the memory its arguments point to.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Regions {
    /// Each distinct size stated for a pointer argument.
    pub(crate) sizes: Vec<(String, Size)>,
    /// The pointer arguments with a region whose size was not understood.
    pub(crate) unread: Vec<String>,
    pub(crate) bounds: Vec<Bound>,
    /// The pairs of arguments whose regions must not overlap.
    pub(crate) disjoint: Vec<(String, String)>,
    /// Whether a hypothesis on an argument has a form not listed above.
    pub(crate) has_other_condition: bool,
}

impl Regions {
    /// Adds what `statement` states about `arguments`.
    pub(crate) fn read(&mut self, statement: &str, arguments: &[String]) {
        let is_argument = |name: &str| arguments.iter().any(|argument| argument == name);
        for (start, _) in statement.match_indices('(') {
            let (before, inside) = statement.split_at(start);
            let Some((name, size)) = region(inside) else {
                continue;
            };
            if !is_argument(name) {
                continue;
            }
            let before = before.trim_end();
            let unit = if before.ends_with("bignum_from_memory") || before.ends_with("bignum") {
                8
            } else {
                1
            };
            match parse_size(size, unit, arguments) {
                Some(size) if !self.sizes.contains(&(name.to_owned(), size.clone())) => {
                    self.sizes.push((name.to_owned(), size));
                }
                Some(_) => {}
                None if !self.unread.iter().any(|unread| unread == name) => {
                    self.unread.push(name.to_owned());
                }
                None => {}
            }
        }
        for hypothesis in hypotheses(statement) {
            let words: Vec<&str> = hypothesis
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .collect();
            if !words.iter().any(|word| is_argument(word)) || words.contains(&"aligned") {
                continue;
            }
            if hypothesis.contains("nonoverlapping") {
                match pairs(hypothesis) {
                    Some(pairs) => {
                        let both = pairs
                            .into_iter()
                            .filter(|(a, b)| is_argument(a) && is_argument(b));
                        self.disjoint.extend(both);
                    }
                    None => self.has_other_condition = true,
                }
            } else if let Some(bound) = bound(hypothesis).filter(|b| is_argument(&b.length)) {
                self.bounds.push(bound);
            } else {
                self.has_other_condition = true;
            }
        }
        self.bounds.dedup();
        self.disjoint.sort();
        self.disjoint.dedup();
    }
}

/// Returns the base and the size of the pair `text` opens with, if the base is a name.
fn region(text: &str) -> Option<(&str, &str)> {
    let end = closing(text)?;
    let (name, size) = text.get(1..end)?.split_once(',')?;
    let name = name.trim();
    let is_name = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    is_name.then_some((name, size.trim()))
}

/// Returns the offset of the bracket closing the one `text` opens with.
fn closing(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (at, c) in text.char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

fn number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn parse_size(text: &str, unit: u64, arguments: &[String]) -> Option<Size> {
    let mut size = Size {
        bytes: unit,
        lengths: Vec::new(),
    };
    for factor in text.split('*').map(str::trim) {
        if let Some(name) = factor.strip_prefix("val ") {
            let name = name.trim();
            if !arguments.iter().any(|argument| argument == name) {
                return None;
            }
            size.lengths.push(name.to_owned());
        } else {
            size.bytes = size.bytes.checked_mul(number(factor)?)?;
        }
    }
    size.lengths.sort();
    Some(size)
}

/// Returns the conjuncts the theorem assumes before `ensures`.
fn hypotheses(statement: &str) -> Vec<&str> {
    let Some((before, _)) = statement.split_once("ensures") else {
        return Vec::new();
    };
    let Some(assumed) = before.trim_end().strip_suffix("==>") else {
        return Vec::new();
    };
    let assumed = assumed.split_once('.').map_or(assumed, |(_, rest)| rest);
    let mut conjuncts = Vec::new();
    let (mut depth, mut start) = (0usize, 0);
    for (at, c) in assumed.char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            '/' if depth == 0
                && assumed
                    .get(at..)
                    .is_some_and(|rest| rest.starts_with("/\\")) =>
            {
                conjuncts.push(assumed.get(start..at).unwrap_or_default().trim());
                start = at + 2;
            }
            _ => {}
        }
    }
    conjuncts.push(assumed.get(start..).unwrap_or_default().trim());
    conjuncts
}

/// Returns the base of each region at the start of `text`, and the text after them.
fn bases(text: &str) -> Option<(Vec<String>, &str)> {
    let text = text.trim_start();
    let end = closing(text)?;
    let (group, rest) = (text.get(..=end)?, text.get(end + 1..)?);
    let items: Vec<&str> = match group.strip_prefix('[') {
        Some(list) => list.strip_suffix(']')?.split(';').map(str::trim).collect(),
        None => vec![group],
    };
    let base = |item: &&str| {
        closing(item).filter(|end| end + 1 == item.len())?;
        let (base, _) = item.get(1..)?.split_once(',')?;
        Some(base.trim().to_owned())
    };
    let bases: Option<Vec<String>> = items.iter().map(base).collect();
    Some((bases?, rest))
}

/// Returns the pairs of bases a hypothesis with `nonoverlapping` keeps apart.
fn pairs(hypothesis: &str) -> Option<Vec<(String, String)>> {
    let mut text = hypothesis;
    while let Some(inner) = text.strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
        if closing(text) != Some(text.len() - 1) {
            break;
        }
        text = inner.trim();
    }
    let text = text
        .rsplit_once("\\/")
        .map_or(text, |(_, rest)| rest)
        .trim();
    let (left, rest) = if let Some(rest) = text.strip_prefix("ALLPAIRS nonoverlapping") {
        bases(rest)?
    } else if let Some(rest) = text.strip_prefix("ALL") {
        let rest = rest.trim_start();
        let end = closing(rest)?;
        let single = rest.get(1..end)?.trim().strip_prefix("nonoverlapping")?;
        let (left, nothing) = bases(single)?;
        if !nothing.trim().is_empty() {
            return None;
        }
        (left, rest.get(end + 1..)?)
    } else {
        bases(text.strip_prefix("nonoverlapping")?)?
    };
    let (right, rest) = bases(rest)?;
    if !rest.trim().is_empty() {
        return None;
    }
    let cross = |a: &String| {
        right
            .iter()
            .map(|b| (a.clone().min(b.clone()), a.clone().max(b.clone())))
            .collect::<Vec<_>>()
    };
    Some(left.iter().flat_map(cross).collect())
}

fn bound(hypothesis: &str) -> Option<Bound> {
    let words: Vec<&str> = hypothesis.split_whitespace().collect();
    let value = |words: &[&str]| match words {
        [value] => number(value),
        ["2", "EXP", exponent] => 1u64.checked_shl(exponent.parse().ok()?),
        _ => None,
    };
    let (length, relation, value) = match words.as_slice() {
        ["val", length, "<", rest @ ..] => (length, Relation::Less, value(rest)?),
        ["val", length, "<=", rest @ ..] => (length, Relation::AtMost, value(rest)?),
        [count, "<=", "val", length] => (length, Relation::AtLeast, number(count)?),
        [count, "divides", "val", length] => (length, Relation::MultipleOf, number(count)?),
        _ => return None,
    };
    Some(Bound {
        length: (*length).to_owned(),
        relation,
        value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(statement: &str, arguments: &[&str]) -> Regions {
        let arguments: Vec<String> = arguments.iter().map(|name| (*name).to_owned()).collect();
        let mut regions = Regions::default();
        regions.read(statement, &arguments);
        regions
    }

    fn size(bytes: u64, lengths: &[&str]) -> Size {
        Size {
            bytes,
            lengths: lengths.iter().map(|name| (*name).to_owned()).collect(),
        }
    }

    const MODINV: &str = "!k z x a y b w pc stackpointer returnaddress.
        aligned 16 stackpointer /\\
        nonoverlapping (w,8 * 3 * val k) (z,8 * val k) /\\
        ALLPAIRS nonoverlapping
         [(w,8 * 3 * val k); (z,8 * val k); (word_sub stackpointer (word 32),32)]
         [(word pc,0x4ec); (x,8 * val k); (y,8 * val k)] /\\
        val k < 2 EXP 57
        ==> ensures arm
             (\\s. C_ARGUMENTS [k;z;x;y;w] s /\\ bignum_from_memory(x,val k) s = a)
             (\\s. (coprime(a,b) ==> bignum_from_memory(z,val k) s < b))";

    #[test]
    fn sizes_in_bytes_and_in_words_of_one_pointer_agree() {
        let regions = read(MODINV, &["k", "z", "x", "y", "w"]);
        let expected = [
            ("w", size(24, &["k"])),
            ("z", size(8, &["k"])),
            ("x", size(8, &["k"])),
            ("y", size(8, &["k"])),
        ];
        let expected: Vec<(String, Size)> = expected
            .into_iter()
            .map(|(name, size)| (name.to_owned(), size))
            .collect();
        assert_eq!(regions.sizes, expected);
        assert!(regions.unread.is_empty() && !regions.has_other_condition);
    }

    #[test]
    fn bound_and_disjoint_pairs_come_from_the_hypotheses_only() {
        let regions = read(MODINV, &["k", "z", "x", "y", "w"]);
        let bound = Bound {
            length: "k".to_owned(),
            relation: Relation::Less,
            value: 1 << 57,
        };
        assert_eq!(regions.bounds, [bound]);
        let pairs = [("w", "x"), ("w", "y"), ("w", "z"), ("x", "z"), ("y", "z")];
        let pairs: Vec<(String, String)> = pairs
            .into_iter()
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .collect();
        assert_eq!(regions.disjoint, pairs);
    }

    #[test]
    fn alternative_of_equal_pointers_is_read_as_a_disjoint_pair() {
        let statement = "!p z m x. nonoverlapping (word pc,0xe0) (z,8 * val p) /\\
            (x = z \\/ nonoverlapping(x,8 * val m) (z,8 * val p))
            ==> ensures arm (\\s. C_ARGUMENTS [p;z;m;x] s)";
        let regions = read(statement, &["p", "z", "m", "x"]);
        assert_eq!(regions.disjoint, [("x".to_owned(), "z".to_owned())]);
        assert!(!regions.has_other_condition);
    }

    #[test]
    fn list_form_pairs_the_single_region_with_each_of_the_list() {
        let statement =
            "!k z t a. ALL (nonoverlapping (t,24 * val k)) [(z,8 * val k); (a,8 * val k)]
            ==> ensures arm (\\s. C_ARGUMENTS [k;z;a;t] s)";
        let regions = read(statement, &["k", "z", "a", "t"]);
        let pairs = [
            ("a".to_owned(), "t".to_owned()),
            ("t".to_owned(), "z".to_owned()),
        ];
        assert_eq!(regions.disjoint, pairs);
        assert!(regions.sizes.contains(&("t".to_owned(), size(24, &["k"]))));
    }

    #[test]
    fn product_of_two_lengths_is_a_size() {
        let statement = "!z table height width. nonoverlapping (z, 8 * val width) (table, 8 * val height * val width)
            ==> ensures arm (\\s. C_ARGUMENTS [z; table; height; width] s)";
        let regions = read(statement, &["z", "table", "height", "width"]);
        let table = ("table".to_owned(), size(8, &["height", "width"]));
        assert!(regions.sizes.contains(&table));
    }

    #[test]
    fn condition_between_arguments_is_another_condition() {
        let statement = "!z idx height. val idx < val height ==> ensures arm (\\s. C_ARGUMENTS [z; idx; height] s)";
        assert!(read(statement, &["z", "idx", "height"]).has_other_condition);
    }

    #[test]
    fn size_with_an_unknown_factor_is_unread() {
        let statement = "!z k. ensures arm (\\s. bignum_from_memory (z,val k + 1) s = a)";
        let regions = read(statement, &["z", "k"]);
        assert_eq!(regions.unread, ["z"]);
        assert!(regions.sizes.is_empty());
    }

    #[test]
    fn conditions_after_ensures_are_not_hypotheses() {
        let statement =
            "!z k a. ensures arm (\\s. C_ARGUMENTS [k;z] s) (\\s. val k < 5 /\\ (z,8 * val k) = a)";
        let regions = read(statement, &["k", "z"]);
        assert!(regions.bounds.is_empty() && !regions.has_other_condition);
    }

    #[test]
    fn divisibility_and_minimum_are_bounds() {
        let statement =
            "!z k. 8 divides val k /\\ 16 <= val k ==> ensures arm (\\s. C_ARGUMENTS [k;z] s)";
        let relations: Vec<(Relation, u64)> = read(statement, &["k", "z"])
            .bounds
            .iter()
            .map(|bound| (bound.relation, bound.value))
            .collect();
        assert_eq!(
            relations,
            [(Relation::MultipleOf, 8), (Relation::AtLeast, 16)]
        );
    }
}
