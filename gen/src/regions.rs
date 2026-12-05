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
    /// The pointer arguments with a region whose size was not understood, with that size in
    /// bytes as the theorem writes it.
    pub(crate) unread: Vec<(String, String)>,
    pub(crate) bounds: Vec<Bound>,
    /// The pairs of arguments whose regions must not overlap.
    pub(crate) disjoint: Vec<(String, String)>,
    /// The pairs of arguments that must be the same pointer or not overlap.
    pub(crate) same_or_disjoint: Vec<(String, String)>,
    /// The hypotheses on arguments of a form not listed above, as the theorem writes them.
    pub(crate) other: Vec<String>,
}

impl Regions {
    /// Returns whether the size of a region of the argument `name` was not understood.
    pub(crate) fn is_unread(&self, name: &str) -> bool {
        self.unread.iter().any(|(unread, _)| unread == name)
    }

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
                None => {
                    let bytes = if unit == 1 {
                        size.to_owned()
                    } else {
                        format!("{unit} * ({size})")
                    };
                    let entry = (name.to_owned(), bytes);
                    if !self.unread.contains(&entry) {
                        self.unread.push(entry);
                    }
                }
            }
        }
        for hypothesis in hypotheses(statement) {
            let words: Vec<&str> = hypothesis
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .collect();
            if !words.iter().any(|word| is_argument(word)) || words.contains(&"aligned") {
                continue;
            }
            let text: Vec<&str> = hypothesis.split_whitespace().collect();
            let text = text.join(" ");
            if hypothesis.contains("nonoverlapping") {
                match pairs(hypothesis) {
                    Some((pairs, is_same_allowed)) => {
                        let both = pairs
                            .into_iter()
                            .filter(|(a, b)| is_argument(a) && is_argument(b));
                        if is_same_allowed {
                            self.same_or_disjoint.extend(both);
                        } else {
                            self.disjoint.extend(both);
                        }
                    }
                    None => self.other.push(text),
                }
            } else if let Some(bound) = bound(hypothesis).filter(|b| is_argument(&b.length)) {
                self.bounds.push(bound);
            } else {
                self.other.push(text);
            }
        }
        self.bounds.dedup();
        for pairs in [&mut self.disjoint, &mut self.same_or_disjoint] {
            pairs.sort();
            pairs.dedup();
        }
        self.other.dedup();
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

/// Returns the argument a region `item` starts at, or an empty name for another address.
fn base(item: &str) -> String {
    let item = item.trim();
    let is_wrapped = item.starts_with('(') && closing(item) == Some(item.len().saturating_sub(1));
    let inner = if is_wrapped {
        item.get(1..item.len().saturating_sub(1))
            .unwrap_or_default()
    } else {
        item
    };
    let mut depth = 0usize;
    let comma = inner.char_indices().find(|(_, c)| {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        *c == ',' && depth == 0
    });
    let head = comma.map_or(inner, |(at, _)| inner.get(..at).unwrap_or_default());
    let head = head.trim();
    let head = head.strip_prefix("val ").unwrap_or(head).trim();
    let name = head.split(':').next().unwrap_or_default().trim();
    let is_name = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if is_name {
        name.to_owned()
    } else {
        String::new()
    }
}

/// Returns the base of each region at the start of `text`, and the text after them.
fn bases(text: &str) -> Option<(Vec<String>, &str)> {
    let text = text.trim_start();
    let end = closing(text)?;
    let (group, rest) = (text.get(..=end)?, text.get(end + 1..)?);
    let bases = match group.strip_prefix('[') {
        Some(list) => list.strip_suffix(']')?.split(';').map(base).collect(),
        None => vec![base(group)],
    };
    Some((bases, rest))
}

/// Returns the pairs of bases a hypothesis with `nonoverlapping` keeps apart, and whether it
/// accepts equal pointers in their place.
fn pairs(hypothesis: &str) -> Option<(Vec<(String, String)>, bool)> {
    let mut text = hypothesis;
    while let Some(inner) = text.strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
        if closing(text) != Some(text.len() - 1) {
            break;
        }
        text = inner.trim();
    }
    let (text, is_same_allowed) = match text.rsplit_once("\\/") {
        Some((equal, rest)) if equal.contains('=') && !equal.contains("nonoverlapping") => {
            (rest.trim(), true)
        }
        Some(_) => return None,
        None => (text, false),
    };
    let modulo = "nonoverlapping_modulo (2 EXP 64)";
    let ordered = |a: &String, b: &String| (a.clone().min(b.clone()), a.clone().max(b.clone()));
    if let Some(rest) = text.strip_prefix("PAIRWISE") {
        let rest = rest.trim_start();
        let wrapped = format!("({modulo})");
        let rest = rest
            .strip_prefix(wrapped.as_str())
            .or_else(|| rest.strip_prefix("nonoverlapping"))?;
        let (items, rest) = bases(rest)?;
        if !rest.trim().is_empty() {
            return None;
        }
        let mut pairs = Vec::new();
        for (at, a) in items.iter().enumerate() {
            pairs.extend(items.iter().skip(at + 1).map(|b| ordered(a, b)));
        }
        return Some((pairs, is_same_allowed));
    }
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
    } else if let Some(rest) = text.strip_prefix(modulo) {
        bases(rest)?
    } else {
        bases(text.strip_prefix("nonoverlapping")?)?
    };
    let (right, rest) = bases(rest)?;
    if !rest.trim().is_empty() {
        return None;
    }
    let cross = |a: &String| right.iter().map(|b| ordered(a, b)).collect::<Vec<_>>();
    Some((left.iter().flat_map(cross).collect(), is_same_allowed))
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
        [count, "<=", "val", length] | ["val", length, ">=", count] => {
            (length, Relation::AtLeast, number(count)?)
        }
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
        assert!(regions.unread.is_empty() && regions.other.is_empty());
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
    fn alternative_of_equal_pointers_is_kept_apart_from_strict_pairs() {
        let statement = "!p z m x. nonoverlapping (word pc,0xe0) (z,8 * val p) /\\
            (x = z \\/ nonoverlapping(x,8 * val m) (z,8 * val p))
            ==> ensures arm (\\s. C_ARGUMENTS [p;z;m;x] s)";
        let regions = read(statement, &["p", "z", "m", "x"]);
        assert_eq!(regions.same_or_disjoint, [("x".to_owned(), "z".to_owned())]);
        assert!(regions.disjoint.is_empty() && regions.other.is_empty());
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
    fn pairwise_modular_and_unparenthesized_lists_give_pairs_of_arguments() {
        let owned = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect()
        };
        let statement = "!o t i. PAIRWISE nonoverlapping [(o, 16 * val n); (t, 16); (i, 16); (word_sub stackpointer (word 128), 128)] /\\
            nonoverlapping_modulo (2 EXP 64) (val t, 16) (val (word_sub stackpointer (word 0x60)), 0x70)
            ==> ensures arm (\\s. C_ARGUMENTS [o;t;i;n] s)";
        let regions = read(statement, &["o", "t", "i", "n"]);
        assert_eq!(
            regions.disjoint,
            owned(&[("i", "o"), ("i", "t"), ("o", "t")])
        );
        assert!(regions.other.is_empty());
        let statement = "!z x a. ALL (nonoverlapping (word_sub stackpointer (word 32),32)) [word pc,0x1e4; z,8 * 4; x,8 * 4] /\\
            PAIRWISE (nonoverlapping_modulo (2 EXP 64)) [(pc, LENGTH f_mc); (val a, 200); (val x, 192)] /\\ val z >= 16
            ==> ensures arm (\\s. C_ARGUMENTS [z;x;a] s)";
        let regions = read(statement, &["z", "x", "a"]);
        assert_eq!(regions.disjoint, owned(&[("a", "x")]));
        assert!(regions.other.is_empty() && regions.bounds.len() == 1);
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
        assert_eq!(
            read(statement, &["z", "idx", "height"]).other,
            ["val idx < val height"]
        );
    }

    #[test]
    fn size_with_an_unknown_factor_is_unread() {
        let statement = "!z k. ensures arm (\\s. bignum_from_memory (z,val k + 1) s = a)";
        let regions = read(statement, &["z", "k"]);
        assert_eq!(
            regions.unread,
            [("z".to_owned(), "8 * (val k + 1)".to_owned())]
        );
        assert!(regions.sizes.is_empty());
    }

    #[test]
    fn conditions_after_ensures_are_not_hypotheses() {
        let statement =
            "!z k a. ensures arm (\\s. C_ARGUMENTS [k;z] s) (\\s. val k < 5 /\\ (z,8 * val k) = a)";
        let regions = read(statement, &["k", "z"]);
        assert!(regions.bounds.is_empty() && regions.other.is_empty());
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
