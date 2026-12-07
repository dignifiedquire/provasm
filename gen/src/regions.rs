//! Reads the memory regions and the conditions on lengths a subroutine theorem states.

use crate::{
    proof::Statement,
    term::{Form, Term},
};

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
    /// The conditions on the values the initial state holds, as the theorem writes them.
    ///
    /// The theorem states nothing, memory safety included, for a state not meeting them.
    pub(crate) values: Vec<String>,
    /// The conditions under which the theorem states a result, as it writes them.
    pub(crate) results: Vec<String>,
}

impl Regions {
    /// Returns whether the size of a region of the argument `name` was not understood.
    pub(crate) fn is_unread(&self, name: &str) -> bool {
        self.unread.iter().any(|(unread, _)| unread == name)
    }

    /// Adds what `statement` states about `arguments`.
    pub(crate) fn read(&mut self, statement: &Statement, arguments: &[String]) {
        let is_argument = |name: &str| arguments.iter().any(|argument| argument == name);
        for region in regions(&statement.term) {
            let Form::Infix(",", base, size) = &region.pair.form else {
                continue;
            };
            let Some(name) = base.name().filter(|name| is_argument(name)) else {
                continue;
            };
            let parsed = region
                .unit
                .and_then(|unit| parse_size(size, unit, arguments));
            match parsed {
                Some(size) if !self.sizes.contains(&(name.to_owned(), size.clone())) => {
                    self.sizes.push((name.to_owned(), size));
                }
                Some(_) => {}
                None => {
                    let bytes = match region.unit {
                        Some(1) => statement.source(size).to_owned(),
                        Some(unit) => format!("{unit} * ({})", statement.source(size)),
                        None => statement.text(region.within),
                    };
                    let entry = (name.to_owned(), bytes);
                    if !self.unread.contains(&entry) {
                        self.unread.push(entry);
                    }
                }
            }
        }
        let parts = Parts::of(&statement.term);
        for condition in value_conditions(statement, &parts, &is_argument) {
            if !self.values.contains(&condition) {
                self.values.push(condition);
            }
        }
        for condition in result_conditions(statement, &parts) {
            if !self.results.contains(&condition) {
                self.results.push(condition);
            }
        }
        for term in &parts.hypotheses {
            let hypothesis = statement.source(term);
            let words: Vec<&str> = hypothesis
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .collect();
            if !words.iter().any(|word| is_argument(word)) || words.contains(&"aligned") {
                continue;
            }
            let text: Vec<&str> = hypothesis.split_whitespace().collect();
            let text = text.join(" ");
            if hypothesis.contains("nonoverlapping") {
                // A region at an offset from an argument has no pair of whole arguments, so
                // the hypothesis stays among the others.
                let is_offset = |base: &String| {
                    let names = base.strip_prefix(OFFSET).unwrap_or_default();
                    names.split(' ').any(&is_argument)
                };
                let found = pairs(term)
                    .filter(|(pairs, _)| !pairs.iter().any(|(a, b)| is_offset(a) || is_offset(b)));
                if let Some((pairs, is_same_allowed)) = found {
                    let both = pairs
                        .into_iter()
                        .filter(|(a, b)| is_argument(a) && is_argument(b));
                    if is_same_allowed {
                        self.same_or_disjoint.extend(both);
                    } else {
                        self.disjoint.extend(both);
                    }
                    continue;
                }
            } else if let Some(bound) = bound(hypothesis).filter(|b| is_argument(&b.length)) {
                if !self.bounds.contains(&bound) {
                    self.bounds.push(bound);
                }
                continue;
            }
            if !self.other.contains(&text) {
                self.other.push(text);
            }
        }
        for pairs in [&mut self.disjoint, &mut self.same_or_disjoint] {
            pairs.sort();
            pairs.dedup();
        }
    }
}

/// A pair in parentheses that may give the region of a pointer.
struct Region<'t> {
    pair: &'t Term,
    /// The application taking the pair, or the pair outside one.
    within: &'t Term,
    /// The bytes a unit of the size stands for, if the application is a known form.
    unit: Option<u64>,
}

/// Returns each pair in parentheses in `term`.
fn regions(term: &Term) -> Vec<Region<'_>> {
    let mut regions = Vec::new();
    add_regions(term, term, None, &mut regions);
    regions
}

fn add_regions<'t>(
    term: &'t Term,
    within: &'t Term,
    unit: Option<u64>,
    regions: &mut Vec<Region<'t>>,
) {
    if term.is_parenthesized && matches!(term.form, Form::Infix(",", ..)) {
        regions.push(Region {
            pair: term,
            within,
            unit,
        });
    }
    match &term.form {
        Form::Apply(function, argument) => {
            let unit = function.application().0.name().and_then(bytes_per_unit);
            add_regions(function, function, None, regions);
            add_regions(argument, term, unit, regions);
        }
        Form::List(items) => {
            for item in items {
                add_regions(item, within, unit, regions);
            }
        }
        _ => {
            for child in term.children() {
                add_regions(child, child, None, regions);
            }
        }
    }
}

/// Returns the bytes a unit of the size of a region `function` takes stands for, if known.
fn bytes_per_unit(function: &str) -> Option<u64> {
    match function {
        "bytes"
        | "bytelist"
        | "nonoverlapping"
        | "nonoverlapping_modulo"
        | "ALL"
        | "ALLPAIRS"
        | "PAIRWISE" => Some(1),
        "bignum" | "bignum_from_memory" => Some(8),
        "bignum_pair_from_memory" => Some(16),
        "bignum_triple_from_memory" => Some(24),
        "bignum_quadruple_from_memory" | "bignum_pairpair_from_memory" => Some(32),
        // The unit of `wordlist_from_memory` is the width of the words of its list.
        _ => None,
    }
}

/// The hypotheses of a statement and the conjuncts of the states it relates.
struct Parts<'t> {
    /// The variables the statement quantifies universally.
    variables: Vec<&'t str>,
    hypotheses: Vec<&'t Term>,
    precondition: Vec<&'t Term>,
    postcondition: Vec<&'t Term>,
}

impl<'t> Parts<'t> {
    /// Returns the parts of `statement`, none if it does not end in `ensures`.
    fn of(statement: &'t Term) -> Self {
        let mut body = statement;
        while let Form::Binder("!" | "forall" | "?" | "exists", _, inner) = &body.form {
            body = inner;
        }
        let mut hypotheses = Vec::new();
        while let Form::Infix("==>", assumed, rest) = &body.form {
            hypotheses.extend(assumed.conjuncts());
            body = rest;
        }
        let (function, arguments) = body.application();
        if function.name() != Some("ensures") {
            return Self {
                variables: Vec::new(),
                hypotheses: Vec::new(),
                precondition: Vec::new(),
                postcondition: Vec::new(),
            };
        }
        let state = |at: usize| {
            let Some(condition) = arguments.get(at) else {
                return Vec::new();
            };
            match &condition.form {
                Form::Binder("\\", _, body) => clauses(body),
                _ => clauses(condition),
            }
        };
        Self {
            variables: statement.universal_variables(),
            hypotheses,
            precondition: state(1),
            postcondition: state(2),
        }
    }
}

fn number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Returns the conjuncts of a state, those in the body of a `let` included.
fn clauses(state: &Term) -> Vec<&Term> {
    let mut clauses = Vec::new();
    for conjunct in state.conjuncts() {
        match &conjunct.form {
            Form::Let(_, body) => clauses.extend(self::clauses(body)),
            _ => clauses.push(conjunct),
        }
    }
    clauses
}

/// Returns the size a product of numbers and lengths gives, in bytes of `unit`.
fn parse_size(term: &Term, unit: u64, arguments: &[String]) -> Option<Size> {
    let mut size = Size {
        bytes: unit,
        lengths: Vec::new(),
    };
    for factor in factors(term) {
        if factor.is_parenthesized {
            return None;
        }
        match factor.application() {
            (function, operands) if function.name() == Some("val") => {
                let [length] = operands.as_slice() else {
                    return None;
                };
                let name = length.name()?;
                if !arguments.iter().any(|argument| argument == name) {
                    return None;
                }
                size.lengths.push(name.to_owned());
            }
            (count, operands) if operands.is_empty() => {
                size.bytes = size.bytes.checked_mul(number(count.name()?)?)?;
            }
            _ => return None,
        }
    }
    size.lengths.sort();
    Some(size)
}

/// Returns the factors of a product written without parentheses.
fn factors(term: &Term) -> Vec<&Term> {
    match &term.form {
        Form::Infix("*", left, right) if !term.is_parenthesized => {
            let mut all = factors(left);
            all.extend(factors(right));
            all
        }
        _ => vec![term],
    }
}

/// Returns whether `conjunct` of a precondition only names what the initial state holds, in
/// `variables` the statement quantifies.
fn is_binding(conjunct: &Term, variables: &[&str]) -> bool {
    let machine = [
        "C_ARGUMENTS",
        "WINDOWS_C_ARGUMENTS",
        "aligned_bytes_loaded",
        "bytes_loaded",
        // These two name what the memory holds at the start.
        "byte_list_at",
        "set_key_schedule",
    ];
    // The calling conventions clear the direction flag `DF` at every call.
    let registers = ["PC", "SP", "RSP", "RIP", "X30", "events", "DF"];
    match &conjunct.form {
        Form::Binder("!" | "forall", bound, body) => {
            let mut body = body.as_ref();
            while let Form::Infix("==>", _, result) = &body.form {
                body = result;
            }
            let mut variables = variables.to_vec();
            variables.extend(names(bound));
            is_binding(body, &variables)
        }
        Form::Infix("=" | "<=>", holder, value) => {
            let holder = match &holder.form {
                Form::Typed(holder, _) => holder,
                _ => holder,
            };
            let (function, operands) = holder.application();
            let is_register = match (function.name(), operands.as_slice()) {
                (Some("read"), [register, _]) => register
                    .name()
                    .is_some_and(|name| registers.contains(&name)),
                _ => false,
            };
            let is_state = operands.last().is_some_and(|last| last.name() == Some("s"));
            // Some x86 theorems leave `returnaddress` free. HOL Light quantifies a free variable.
            let is_return_address = value.name() == Some("returnaddress");
            is_register || is_state && (is_return_address || is_made_of(value, variables))
        }
        _ => {
            let (function, _) = conjunct.application();
            function.name().is_some_and(|name| machine.contains(&name))
        }
    }
}

/// Returns whether `value` is built of `variables` and `num_of_wordlist` by application and
/// pairing alone.
fn is_made_of(value: &Term, variables: &[&str]) -> bool {
    match &value.form {
        Form::Name(name) => name == "num_of_wordlist" || variables.contains(&name.as_str()),
        Form::Apply(first, second) | Form::Infix(",", first, second) => {
            is_made_of(first, variables) && is_made_of(second, variables)
        }
        _ => false,
    }
}

/// Returns whether `condition` only bounds an index a quantifier counts with: `i < 16` in
/// `forall i. i < 16 ==> ...`.
fn is_index_range(condition: &Term, indices: &[&str]) -> bool {
    let Form::Infix("<", index, _) = &condition.form else {
        return false;
    };
    index.name().is_some_and(|name| indices.contains(&name))
}

/// Returns the names `variables` of a binder bind.
fn names(variables: &[Term]) -> Vec<&str> {
    variables.iter().filter_map(Term::variable_name).collect()
}

/// Returns the conditions under which the final state of `statement` holds a stated result.
fn result_conditions(statement: &Statement, parts: &Parts<'_>) -> Vec<String> {
    let mut conditions = Vec::new();
    for conjunct in &parts.postcondition {
        // The parentheses of the conjunct itself group nothing, so they cannot end the chain.
        let (mut rest, mut indices, mut is_conjunct) = match &conjunct.form {
            Form::Binder("!" | "forall", variables, body) => {
                (body.as_ref(), names(variables), false)
            }
            _ => (*conjunct, Vec::new(), true),
        };
        // A result may sit behind several conditions in a row: `A ==> B ==> result`. A
        // quantifier without brackets reaches over the conditions after it, so they stay joined.
        let mut open = String::new();
        loop {
            if rest.is_parenthesized && !is_conjunct {
                break;
            }
            is_conjunct = false;
            let (assumed, condition, next) = match &rest.form {
                Form::Infix("==>", assumed, result) => (assumed, statement.text(assumed), result),
                Form::Binder("!" | "forall", variables, body) => {
                    let Form::Infix("==>", assumed, result) = &body.form else {
                        break;
                    };
                    indices.extend(names(variables));
                    let start = rest.span.start;
                    let text = statement.text_between(start, assumed.span.end);
                    (assumed, text, result)
                }
                _ => break,
            };
            rest = next;
            if condition.is_empty() || is_index_range(assumed, &indices) {
                continue;
            }
            let is_open = condition.starts_with("forall ") || condition.starts_with('!');
            if is_open || !open.is_empty() {
                if !open.is_empty() {
                    open.push_str(" ==> ");
                }
                open.push_str(&condition);
            } else {
                conditions.push(condition);
            }
        }
        if !open.is_empty() {
            conditions.push(open);
        }
    }
    conditions
}

/// Returns the conditions `statement` puts on values before the routine runs.
fn value_conditions(
    statement: &Statement,
    parts: &Parts<'_>,
    is_argument: &impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut conditions = Vec::new();
    for term in &parts.hypotheses {
        let hypothesis = statement.source(term);
        let mut words = hypothesis.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        let is_about_layout = hypothesis.contains("nonoverlapping")
            || hypothesis.contains("within_bounds")
            || hypothesis.contains("aligned")
            || hypothesis.trim_start().starts_with("LENGTH ");
        if !is_about_layout && !words.any(is_argument) && !hypothesis.trim().is_empty() {
            conditions.push(statement.text(term));
        }
    }
    for term in &parts.precondition {
        let conjunct = statement.text(term);
        if !conjunct.is_empty() && !is_binding(term, &parts.variables) {
            conditions.push(conjunct);
        }
    }
    conditions
}

/// Returns the variable `term` names, through `val` and a type.
fn pointer(term: &Term) -> Option<&str> {
    let (function, operands) = term.application();
    let term = match (function.name(), operands.as_slice()) {
        (Some("val"), [value]) => *value,
        _ => term,
    };
    let term = match &term.form {
        Form::Typed(inner, _) => inner,
        _ => term,
    };
    let is_plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
    term.name().filter(|name| name.chars().all(is_plain))
}

/// The mark [`bases`] puts before the names of an address other than a plain pointer.
const OFFSET: char = '?';

/// Returns the pointer each region of `regions` starts at, or [`OFFSET`] and the names in its
/// address. `regions` is a list or a single region.
fn bases(regions: &Term) -> Vec<String> {
    let base = |region: &Term| {
        let start = match &region.form {
            Form::Infix(",", start, _) => start,
            _ => region,
        };
        match pointer(start) {
            Some(name) => name.to_owned(),
            // The names of another address follow the mark, so a region at an offset from an
            // argument is not lost.
            None => {
                let names: Vec<&str> = start
                    .subterms()
                    .into_iter()
                    .filter_map(Term::name)
                    .collect();
                format!("{OFFSET}{}", names.join(" "))
            }
        }
    };
    match &regions.form {
        Form::List(items) => items.iter().map(base).collect(),
        _ => vec![base(regions)],
    }
}

/// Returns the regions `term` applies `nonoverlapping` to, if it is that relation.
fn disjoint_regions(term: &Term) -> Option<Vec<&Term>> {
    let (function, mut operands) = term.application();
    match function.name()? {
        "nonoverlapping" => Some(operands),
        "nonoverlapping_modulo" => {
            let Form::Infix("EXP", two, exponent) = &operands.first()?.form else {
                return None;
            };
            if two.name() != Some("2") || exponent.name() != Some("64") {
                return None;
            }
            operands.remove(0);
            Some(operands)
        }
        _ => None,
    }
}

/// Returns the pairs of pointers a hypothesis with `nonoverlapping` keeps apart, and whether it
/// accepts equal pointers in their place.
fn pairs(hypothesis: &Term) -> Option<(Vec<(String, String)>, bool)> {
    let (equal, apart) = match &hypothesis.form {
        Form::Infix("\\/", equal, apart) => (Some(equal), apart.as_ref()),
        _ => (None, hypothesis),
    };
    let ordered = |a: &String, b: &String| (a.clone().min(b.clone()), a.clone().max(b.clone()));
    let cross = |left: &Term, right: &Term| {
        let right = bases(right);
        let left = bases(left);
        let pairs = left
            .iter()
            .flat_map(|a| right.iter().map(|b| ordered(a, b)));
        pairs.collect::<Vec<_>>()
    };
    let (function, operands) = apart.application();
    let relation = |at: usize| disjoint_regions(operands.get(at)?);
    let pairs = match (function.name(), operands.as_slice()) {
        (Some("PAIRWISE"), [_, list]) if relation(0)?.is_empty() => {
            let items = bases(list);
            let mut pairs = Vec::new();
            for (at, a) in items.iter().enumerate() {
                pairs.extend(items.iter().skip(at + 1).map(|b| ordered(a, b)));
            }
            pairs
        }
        (Some("ALLPAIRS"), [_, left, right]) if relation(0)?.is_empty() => cross(left, right),
        (Some("ALL"), [_, list]) => match relation(0)?.as_slice() {
            [region] => cross(region, list),
            _ => return None,
        },
        _ => match disjoint_regions(apart)?.as_slice() {
            [left, right] => cross(left, right),
            _ => return None,
        },
    };
    let Some(equal) = equal else {
        return Some((pairs, false));
    };
    // An equality of other pointers would leave this pair free to overlap.
    let Form::Infix("=", a, b) = &equal.form else {
        return None;
    };
    let pair = ordered(&pointer(a)?.to_owned(), &pointer(b)?.to_owned());
    (pairs == [pair]).then_some((pairs, true))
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
        let statement = Statement::parse(statement).expect("the statement parses");
        let mut regions = Regions::default();
        regions.read(&statement, &arguments);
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
    fn overlap_with_a_region_at_an_offset_from_an_argument_is_another_condition() {
        let statement = "!z x. nonoverlapping (word_add z (word 32),32) (x,8 * 4) /\\
            nonoverlapping (word_sub stackpointer (word 64),64) (x,8 * 4)
            ==> ensures arm (\\s. C_ARGUMENTS [z;x] s)";
        let regions = read(statement, &["z", "x"]);
        assert!(regions.disjoint.is_empty() && regions.same_or_disjoint.is_empty());
        assert_eq!(
            regions.other,
            ["nonoverlapping (word_add z (word 32),32) (x,8 * 4)"]
        );
    }

    #[test]
    fn alternative_of_equal_pointers_naming_another_pair_is_another_condition() {
        let statement = "!p z m x y. (y = z \\/ nonoverlapping(x,8 * val m) (z,8 * val p))
            ==> ensures arm (\\s. C_ARGUMENTS [p;z;m;x;y] s)";
        let regions = read(statement, &["p", "z", "m", "x", "y"]);
        assert!(regions.same_or_disjoint.is_empty() && regions.disjoint.is_empty());
        assert_eq!(
            regions.other,
            ["(y = z \\/ nonoverlapping(x,8 * val m) (z,8 * val p))"]
        );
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
        let statement = "!out t i. PAIRWISE nonoverlapping [(out, 16 * val n); (t, 16); (i, 16); (word_sub stackpointer (word 128), 128)] /\\
            nonoverlapping_modulo (2 EXP 64) (val t, 16) (val (word_sub stackpointer (word 0x60)), 0x70)
            ==> ensures arm (\\s. C_ARGUMENTS [out;t;i;n] s)";
        let regions = read(statement, &["out", "t", "i", "n"]);
        assert_eq!(
            regions.disjoint,
            owned(&[("i", "out"), ("i", "t"), ("out", "t")])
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
    fn precondition_naming_the_memory_puts_no_condition_on_values() {
        let statement = "!z x a l v pc. nonoverlapping (word pc,8) (z,32) /\\ LENGTH l = 4
            ==> ensures arm (\\s. aligned_bytes_loaded s (word pc) f_mc /\\ read PC s = word pc /\\
                C_ARGUMENTS [z; x] s /\\ bignum_from_memory (x,4) s = a /\\
                read (memory :> bytes(x, 32)) s = num_of_wordlist l /\\
                (forall i. i < 256 ==> read(memory :> bytes16(word_add x (word(2 * i)))) s = v i))
              (\\s. a < 5 ==> bignum_from_memory (z,4) s = a)";
        assert!(read(statement, &["z", "x"]).values.is_empty());
    }

    #[test]
    fn bound_on_a_stored_value_and_fixed_contents_are_conditions_on_values() {
        let statement = "!z x a n pc. a < n
            ==> ensures arm (\\s. C_ARGUMENTS [z; x] s /\\ bignum_from_memory (x,4) s = a /\\
                (forall i. i < 256 ==> abs(ival(v i)) <= &8191) /\\
                wordlist_from_memory(x,4) s = MAP (iword: int -> 16 word) qdata /\\
                read (memory :> bytes32 (word_add x (word 240))) s = word 14)
              (\\s. bignum_from_memory (z,4) s = a)";
        let values = read(statement, &["z", "x"]).values;
        assert_eq!(values.len(), 4, "{values:?}");
    }

    #[test]
    fn memory_holding_a_constant_is_a_condition_on_values() {
        let statement = "!z t rc pc. nonoverlapping (word pc,8) (z,32)
            ==> ensures arm (\\s. C_ARGUMENTS [z; t] s /\\ bignum_from_memory (z,4) s = rc /\\
                read (memory :> bytes(t,64)) s = round_constants)
              (\\s. T)";
        assert_eq!(
            read(statement, &["z", "t"]).values,
            ["read (memory :> bytes(t,64)) s = round_constants"]
        );
    }

    #[test]
    fn chained_conditions_are_all_kept_and_index_ranges_are_dropped() {
        let statement = "!a. T ==> ensures x86 (\\s. C_ARGUMENTS [a] s) (\\s. (LENGTH l = 256 ==> (forall i. i < LENGTH l ==> val(EL i l) < 3329) ==> read a s = x) /\\ (forall i. i < 16 ==> forall j. j < 8 ==> abs(ival(f i j)) <= &2 pow 12 ==> read b s = y) /\\ (forall i. i < 256 ==> read c s = z))";
        let conditions = read(statement, &["a"]).results;
        let expected = [
            "LENGTH l = 256",
            "(forall i. i < LENGTH l ==> val(EL i l) < 3329)",
            "abs(ival(f i j)) <= &2 pow 12",
        ];
        assert_eq!(conditions, expected);
    }

    #[test]
    fn condition_before_a_stated_result_is_kept_as_the_theorem_writes_it() {
        let statement = "!z x a pc. nonoverlapping (word pc,8) (z,32)
            ==> ensures arm (\\s. C_ARGUMENTS [z; x] s /\\ bignum_from_memory (x,4) s = a)
              (\\s. read PC s = returnaddress /\\
                   (a < p_256 ==> bignum_from_memory (z,4) s = (2 * a) MOD p_256) /\\
                   !P1 P2. represents P1 t1 /\\ (P1 = P2 ==> P2 = NONE)
                           ==> represents (group_mul g P1 P2) (z,4))
              (MAYCHANGE [PC])";
        let expected = ["a < p_256", "represents P1 t1 /\\ (P1 = P2 ==> P2 = NONE)"];
        assert_eq!(read(statement, &["z", "x"]).results, expected);
    }

    #[test]
    fn hypotheses_two_statements_share_are_listed_once() {
        let statement = Statement::parse(
            "!z idx height width. val idx < val height /\\ 8 * val width < 2 EXP 64 /\\
            val height < 2 EXP 32 /\\ 2 <= val width
            ==> ensures arm (\\s. C_ARGUMENTS [z; idx; height; width] s)",
        )
        .expect("the statement parses");
        let arguments = ["z", "idx", "height", "width"].map(str::to_owned);
        let mut regions = Regions::default();
        regions.read(&statement, &arguments);
        regions.read(&statement, &arguments);
        assert_eq!(
            regions.other,
            ["val idx < val height", "8 * val width < 2 EXP 64"]
        );
        assert_eq!(regions.bounds.len(), 2);
    }

    #[test]
    fn comment_in_a_statement_is_not_a_condition() {
        let statement = "!z pc. nonoverlapping (word pc,8) (z,32)
            ==> ensures arm (\\s. // Assert that f is loaded at PC
                aligned_bytes_loaded s (word pc) f_mc /\\
                // f takes one argument
                C_ARGUMENTS [z] s)
              (\\s. bignum_from_memory (z,4) s = 0)";
        assert_eq!(read(statement, &["z"]).values, Vec::<String>::new());
    }

    #[test]
    fn range_of_a_quantified_index_is_no_condition_whatever_its_limit() {
        let statement = "!z l k a p pc. nonoverlapping (word pc,8) (z,32)
            ==> ensures arm (\\s. C_ARGUMENTS [z; k] s)
              (\\s. let n = LENGTH l in
                    (forall i. i < n ==> read (memory :> bytes32 (word_add z (word i))) s = EL i l) /\\
                    (!i. i < val k DIV 128 ==> read (memory :> bytes8 (word_add z (word i))) s = word 0) /\\
                    (a < p ==> bignum_from_memory (z,4) s = a))";
        assert_eq!(read(statement, &["z", "k"]).results, ["a < p"]);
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
    fn region_of_several_bignums_takes_the_words_of_all_of_them() {
        let statement = "!p t q. ensures arm
            (\\s. C_ARGUMENTS [p; t; q] s /\\ bignum_pair_from_memory (p,4) s = a /\\
                 bignum_triple_from_memory (t,4) s = b /\\ bignum_pairpair_from_memory (q,4) s = c)
            (\\s. T)";
        let regions = read(statement, &["p", "t", "q"]);
        let expected = [("p", 64), ("t", 96), ("q", 128)]
            .map(|(name, bytes)| (name.to_owned(), size(bytes, &[])));
        assert_eq!(regions.sizes, expected);
    }

    #[test]
    fn region_in_a_form_of_unknown_unit_is_unread() {
        let statement = "!k t. ensures arm
            (\\s. C_ARGUMENTS [k; t] s /\\ wordlist_from_memory(k,11) s = rk /\\ frobnicate (t,8) s)
            (\\s. T)";
        let regions = read(statement, &["k", "t"]);
        let expected = [
            ("k", "wordlist_from_memory(k,11)"),
            ("t", "frobnicate (t,8)"),
        ]
        .map(|(name, written)| (name.to_owned(), written.to_owned()));
        assert_eq!(regions.unread, expected);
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
