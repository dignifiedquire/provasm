//! Parses HOL Light terms, grouping them as HOL Light does.

use core::ops::Range;

use winnow::{
    Result,
    ascii::multispace0,
    combinator::{Infix, alt, eof, expression, opt, preceded, repeat, separated, terminated},
    error::ContextError,
    prelude::*,
    stream::{LocatingSlice, Stream, TokenSlice},
    token::{any, none_of, one_of, take_till, take_while},
};

const SYMBOLS: &str = "\\!@#$%^&*-+|<=>/?~.:";
const RESERVED: [&str; 21] = [
    "(", ")", "[", "]", "{", "}", ":", ";", ".", "|", "let", "in", "and", "if", "then", "else",
    "match", "with", "function", "->", "when",
];
const BINDERS: [&str; 10] = [
    "!",
    "?",
    "?!",
    "@",
    "\\",
    "lambda",
    "minimal",
    "forall",
    "exists",
    "existsunique",
];
const PREFIXES: [&str; 4] = ["~", "--", "mod", "~~"];
/// The type operators taking arguments, written after them.
const CONSTRUCTORS: [&str; 3] = ["list", "ring", "word"];

/// A term with the bytes of its text in the statement.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Term {
    pub(crate) form: Form,
    /// The bytes of the term, its parentheses included.
    pub(crate) span: Range<usize>,
    pub(crate) is_parenthesized: bool,
}

impl Term {
    /// Returns the term `text` writes, or why it does not parse.
    pub(crate) fn parse(text: &str) -> core::result::Result<Self, String> {
        let tokens = tokens
            .parse(LocatingSlice::new(text))
            .map_err(|error| format!("cannot read a token at byte {}", error.offset()))?;
        let stream = Tokens::new(&tokens);
        terminated(term, eof).parse(stream).map_err(|error| {
            let rest = tokens.get(error.offset()..).unwrap_or_default();
            let words: Vec<&str> = rest.iter().take(12).map(|token| token.text).collect();
            format!("cannot parse from `{}`", words.join(" "))
        })
    }

    /// Returns the name the term is, if it is a single name.
    pub(crate) fn name(&self) -> Option<&str> {
        match &self.form {
            Form::Name(name) => Some(name),
            _ => None,
        }
    }

    /// Returns the name the term is, through a type: `x` for `x:int64`.
    pub(crate) fn variable_name(&self) -> Option<&str> {
        match &self.form {
            Form::Typed(term, _) => term.name(),
            _ => self.name(),
        }
    }

    /// Returns the variables the universal quantifiers at the start of the term bind.
    pub(crate) fn universal_variables(&self) -> Vec<&str> {
        let mut variables = Vec::new();
        let mut term = self;
        while let Form::Binder("!" | "forall", bound, body) = &term.form {
            variables.extend(bound.iter().filter_map(Self::variable_name));
            term = body;
        }
        variables
    }

    /// Returns the function of an application and its arguments in order, or the term and none.
    pub(crate) fn application(&self) -> (&Self, Vec<&Self>) {
        let mut function = self;
        let mut arguments = Vec::new();
        while let Form::Apply(inner, argument) = &function.form {
            arguments.push(argument.as_ref());
            function = inner;
        }
        arguments.reverse();
        (function, arguments)
    }

    /// Returns the conjuncts of the term, counting a conjunction in parentheses as one.
    pub(crate) fn conjuncts(&self) -> Vec<&Self> {
        match &self.form {
            Form::Infix("/\\", left, right) if !self.is_parenthesized => {
                let mut conjuncts = left.conjuncts();
                conjuncts.extend(right.conjuncts());
                conjuncts
            }
            _ => vec![self],
        }
    }

    /// Returns the terms directly inside this one, in the order of their text.
    pub(crate) fn children(&self) -> Vec<&Self> {
        match &self.form {
            Form::Name(_) => Vec::new(),
            Form::Apply(first, second) | Form::Infix(_, first, second) => vec![first, second],
            Form::Binder(_, variables, body) => variables
                .iter()
                .chain(core::iter::once(body.as_ref()))
                .collect(),
            Form::Typed(term, _) => vec![term],
            Form::List(items) => items.iter().collect(),
            Form::Cond(condition, when, otherwise) => vec![condition, when, otherwise],
            Form::Let(equations, body) => equations
                .iter()
                .chain(core::iter::once(body.as_ref()))
                .collect(),
        }
    }

    /// Returns this term and every term inside it, each before the terms inside it.
    pub(crate) fn subterms(&self) -> Vec<&Self> {
        let mut subterms = vec![self];
        for child in self.children() {
            subterms.extend(child.subterms());
        }
        subterms
    }

    fn new(form: Form, span: Range<usize>) -> Self {
        Self {
            form,
            span,
            is_parenthesized: false,
        }
    }

    fn apply(function: Self, argument: Self) -> Self {
        let span = function.span.start..argument.span.end;
        Self::new(Form::Apply(Box::new(function), Box::new(argument)), span)
    }

    fn infix(operator: &'static str, left: Self, right: Self) -> Self {
        let span = left.span.start..right.span.end;
        Self::new(Form::Infix(operator, Box::new(left), Box::new(right)), span)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Form {
    /// A variable, a constant or a numeral.
    Name(String),
    Apply(Box<Term>, Box<Term>),
    Infix(&'static str, Box<Term>, Box<Term>),
    Binder(&'static str, Vec<Term>, Box<Term>),
    Typed(Box<Term>, Type),
    List(Vec<Term>),
    Cond(Box<Term>, Box<Term>, Box<Term>),
    /// Equations binding names, and the term they hold in.
    Let(Vec<Term>, Box<Term>),
}

/// A type, an operator applied to its arguments.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Type {
    pub(crate) name: String,
    pub(crate) arguments: Vec<Type>,
}

#[derive(Clone, Debug, PartialEq)]
struct Token<'s> {
    text: &'s str,
    span: Range<usize>,
}

type Tokens<'i> = TokenSlice<'i, Token<'i>>;

/// Returns the infix operator `name` at twice its HOL Light power.
#[rustfmt::skip]
fn infix<'i>(name: &str) -> Option<Infix<Tokens<'i>, Term, ContextError>> {
    use Infix::{Left, Right};
    macro_rules! operators {
        ($($text:literal => $assoc:ident($power:literal),)*) => {
            match name {
                $($text => Some($assoc(2 * $power, |_, left, right| Ok(Term::infix($text, left, right)))),)*
                _ => None,
            }
        };
    }
    // winnow takes a right operand at one below its operator's power, so every power is doubled.
    // s2n-bignum declares the operators in the last row. HOL Light declares the rest.
    operators! {
        "<=>" => Right(2), "==>" => Right(4), "\\/" => Right(6), "/\\" => Right(8),
        "==" => Right(10), "===" => Right(10), "treal_eq" => Right(10), "IN" => Right(11),
        "<" => Right(12), "<<" => Right(12), "<<<" => Right(12), "<<=" => Right(12),
        "<=" => Right(12), "<=_c" => Right(12), "<_c" => Right(12), "=" => Right(12),
        "=_c" => Right(12), ">" => Right(12), ">=" => Right(12), ">=_c" => Right(12),
        ">_c" => Right(12), "HAS_SIZE" => Right(12), "PSUBSET" => Right(12),
        "SUBSET" => Right(12), "divides" => Right(12), "has_inf" => Right(12),
        "has_sup" => Right(12), "inseg" => Right(12), "isomorphic_group" => Right(12),
        "isomorphic_ring" => Right(12), "normal_subgroup_of" => Right(12),
        "permutes" => Right(12), "subfield_of" => Right(12), "subgroup_of" => Right(12),
        "subring_of" => Right(12), "treal_le" => Right(12), "," => Right(14),
        ".." => Right(15), "+" => Right(16), "++" => Right(16), "+_c" => Right(16),
        "UNION" => Right(16), "treal_add" => Right(16), "-" => Left(18), "DIFF" => Left(18),
        "*" => Right(20), "**" => Right(20), "*_c" => Right(20), "INTER" => Right(20),
        "INTERSECTION_OF" => Right(20), "UNION_OF" => Right(20), "treal_mul" => Right(20),
        "DELETE" => Left(21), "INSERT" => Right(21), "/" => Left(22), "CROSS" => Right(22),
        "DIV" => Left(22), "MOD" => Left(22), "PCROSS" => Right(22), "div" => Left(22),
        "rem" => Left(22), "EXP" => Left(24), "^_c" => Left(24), "pow" => Left(24),
        "zpow" => Left(24), "$" => Left(25), "o" => Right(26), ":>" => Right(28),
        "subsumed" => Right(12), ",," => Right(13), "&&" => Right(13), "^^" => Right(13),
        "||" => Right(13), ":=" => Right(14), ">>=" => Right(14), "|->" => Right(20),
    }
}

fn is_alphanumeric(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '\''
}

fn is_symbol(c: char) -> bool {
    SYMBOLS.contains(c)
}

/// Returns the tokens of a term, as the lexer of HOL Light splits them.
fn tokens<'s>(i: &mut LocatingSlice<&'s str>) -> Result<Vec<Token<'s>>> {
    let mut tokens = Vec::new();
    loop {
        multispace0.parse_next(i)?;
        if i.eof_offset() == 0 {
            return Ok(tokens);
        }
        let (text, span) = token.with_span().parse_next(i)?;
        if text == "//" {
            take_till(0.., '\n').parse_next(i)?;
        } else {
            tokens.push(Token { text, span });
        }
    }
}

fn token<'s>(i: &mut LocatingSlice<&'s str>) -> Result<&'s str> {
    let escape = ('\\', any).void();
    let character = alt((escape, none_of(['\\', '"']).void()));
    let string = ('"', repeat::<_, _, (), _, _>(0.., character), '"').take();
    let bracket = one_of(['(', ')', '[', ']', '{', '}']).take();
    let separators = take_while(1.., [',', ';']);
    alt((string, bracket, separators, identifier)).parse_next(i)
}

/// Returns the longest run of letters or of symbols, with any parts joined by underscores.
fn identifier<'s>(i: &mut LocatingSlice<&'s str>) -> Result<&'s str> {
    let run = || alt((take_while(1.., is_alphanumeric), take_while(1.., is_symbol)));
    let underscores = || (take_while(1.., '_'), opt(run())).take();
    (
        alt((underscores(), run())),
        repeat::<_, _, (), _, _>(0.., underscores()),
    )
        .take()
        .parse_next(i)
}

fn keyword<'i>(expected: &'static str) -> impl Parser<Tokens<'i>, &'i Token<'i>, ContextError> {
    any.verify(move |token: &&Token<'_>| token.text == expected)
}

fn is_name(text: &str) -> bool {
    !RESERVED.contains(&text)
        && !BINDERS.contains(&text)
        && !PREFIXES.contains(&text)
        && !text.starts_with('"')
        && infix(text).is_none()
}

/// Returns the whole term at the start of `i`, its infix operators grouped by their powers.
fn term(i: &mut Tokens<'_>) -> Result<Term> {
    expression(application_with_type)
        .infix(any.verify_map(|token: &Token<'_>| infix(token.text)))
        .parse_next(i)
}

fn application_with_type(i: &mut Tokens<'_>) -> Result<Term> {
    let application = application(i)?;
    annotate(application, i)
}

/// Returns `subject` with the type a `:` after it gives, if one does.
fn annotate(subject: Term, i: &mut Tokens<'_>) -> Result<Term> {
    let annotation = opt(preceded(keyword(":"), hol_type.with_taken())).parse_next(i)?;
    let Some((ty, slice)) = annotation else {
        return Ok(subject);
    };
    let end = slice
        .last()
        .map_or(subject.span.end, |token| token.span.end);
    let span = subject.span.start..end;
    Ok(Term::new(Form::Typed(Box::new(subject), ty), span))
}

/// Returns a prefix operator applied to the application after it, or an application.
fn application(i: &mut Tokens<'_>) -> Result<Term> {
    let prefix = |token: &Token<'_>| {
        let operator = PREFIXES.iter().find(|prefix| **prefix == token.text)?;
        Some(Term::new(
            Form::Name((*operator).to_owned()),
            token.span.clone(),
        ))
    };
    if let Some(operator) = opt(any.verify_map(prefix)).parse_next(i)? {
        let operand = application(i)?;
        return Ok(Term::apply(operator, operand));
    }
    let function = binder_term(i)?;
    let arguments: Vec<Term> = repeat(0.., binder_term).parse_next(i)?;
    Ok(arguments.into_iter().fold(function, Term::apply))
}

fn binder_term(i: &mut Tokens<'_>) -> Result<Term> {
    alt((let_in, abstraction, atom)).parse_next(i)
}

/// Returns `let` equations joined by `and`, with the term after `in`.
fn let_in(i: &mut Tokens<'_>) -> Result<Term> {
    let start = keyword("let").parse_next(i)?.span.start;
    let equations: Vec<Term> = separated(1.., term, keyword("and")).parse_next(i)?;
    keyword("in").parse_next(i)?;
    let body = term(i)?;
    let span = start..body.span.end;
    Ok(Term::new(Form::Let(equations, Box::new(body)), span))
}

/// Returns a binder with its variables and the longest body after them.
fn abstraction(i: &mut Tokens<'_>) -> Result<Term> {
    let binder = |token: &Token<'_>| {
        let binder = BINDERS.iter().find(|binder| **binder == token.text)?;
        Some((*binder, token.span.start))
    };
    let (binder, start) = any.verify_map(binder).parse_next(i)?;
    let variables: Vec<Term> = repeat(1.., atom_with_type).parse_next(i)?;
    keyword(".").parse_next(i)?;
    let body = term(i)?;
    let span = start..body.span.end;
    Ok(Term::new(
        Form::Binder(binder, variables, Box::new(body)),
        span,
    ))
}

fn atom_with_type(i: &mut Tokens<'_>) -> Result<Term> {
    let atom = atom(i)?;
    annotate(atom, i)
}

fn atom(i: &mut Tokens<'_>) -> Result<Term> {
    alt((parentheses, if_then_else, list, name)).parse_next(i)
}

/// Returns the term in parentheses, or the operator they name, spanning the parentheses.
fn parentheses(i: &mut Tokens<'_>) -> Result<Term> {
    let operator = any.verify_map(|token: &Token<'_>| {
        let is_operator = !RESERVED.contains(&token.text) && !token.text.starts_with('"');
        is_operator.then(|| Form::Name(token.text.to_owned()))
    });
    let inner = alt((
        terminated(operator, keyword(")")),
        terminated(term, keyword(")")).map(|term| term.form),
    ));
    let ((open, form), slice) = (keyword("("), inner).with_taken().parse_next(i)?;
    let end = slice.last().map_or(open.span.end, |token| token.span.end);
    let mut term = Term::new(form, open.span.start..end);
    term.is_parenthesized = true;
    Ok(term)
}

fn if_then_else(i: &mut Tokens<'_>) -> Result<Term> {
    let start = keyword("if").parse_next(i)?.span.start;
    let condition = term(i)?;
    keyword("then").parse_next(i)?;
    let when = term(i)?;
    keyword("else").parse_next(i)?;
    let otherwise = term(i)?;
    let span = start..otherwise.span.end;
    let form = Form::Cond(Box::new(condition), Box::new(when), Box::new(otherwise));
    Ok(Term::new(form, span))
}

fn list(i: &mut Tokens<'_>) -> Result<Term> {
    let start = keyword("[").parse_next(i)?.span.start;
    let items: Vec<Term> = separated(0.., term, keyword(";")).parse_next(i)?;
    let end = keyword("]").parse_next(i)?.span.end;
    Ok(Term::new(Form::List(items), start..end))
}

fn name(i: &mut Tokens<'_>) -> Result<Term> {
    any.verify_map(|token: &Token<'_>| {
        let form = Form::Name(token.text.to_owned());
        is_name(token.text).then(|| Term::new(form, token.span.clone()))
    })
    .parse_next(i)
}

/// Returns a type, `->` binding loosest, then `+`, then `#`.
fn hol_type(i: &mut Tokens<'_>) -> Result<Type> {
    let left = binary_type(i, "+", "sum", |i| {
        binary_type(i, "#", "prod", type_application)
    })?;
    if opt(keyword("->")).parse_next(i)?.is_none() {
        return Ok(left);
    }
    let right = hol_type(i)?;
    Ok(Type {
        name: "fun".to_owned(),
        arguments: vec![left, right],
    })
}

/// Returns `operand`, or `operand operator rest` as the type `name` of both, right associative.
fn binary_type(
    i: &mut Tokens<'_>,
    operator: &'static str,
    name: &str,
    operand: fn(&mut Tokens<'_>) -> Result<Type>,
) -> Result<Type> {
    let left = operand(i)?;
    if opt(keyword(operator)).parse_next(i)?.is_none() {
        return Ok(left);
    }
    let right = binary_type(i, operator, name, operand)?;
    Ok(Type {
        name: name.to_owned(),
        arguments: vec![left, right],
    })
}

/// Returns a type atom, or the arguments in parentheses with the operator after them.
fn type_application(i: &mut Tokens<'_>) -> Result<Type> {
    let atom = any.verify_map(|token: &Token<'_>| {
        is_name(token.text).then(|| Type {
            name: token.text.to_owned(),
            arguments: Vec::new(),
        })
    });
    let list = (
        keyword("("),
        separated(1.., hol_type, keyword(",")),
        keyword(")"),
    );
    let arguments = alt((list.map(|(_, types, _)| types), atom.map(|ty| vec![ty])));
    let constructor = any.verify_map(|token: &Token<'_>| {
        let constructor = CONSTRUCTORS.iter().find(|c| **c == token.text)?;
        Some((*constructor).to_owned())
    });
    let (mut arguments, constructor): (Vec<Type>, _) =
        (arguments, opt(constructor)).parse_next(i)?;
    match (arguments.len(), constructor) {
        (1, None) => Ok(arguments.remove(0)),
        (_, Some(name)) => Ok(Type { name, arguments }),
        _ => Err(ContextError::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(term: &Term) -> String {
        match &term.form {
            Form::Name(name) => name.clone(),
            Form::Apply(function, argument) => format!("({} {})", shape(function), shape(argument)),
            Form::Infix(operator, left, right) => {
                format!("[{} {operator} {}]", shape(left), shape(right))
            }
            Form::Binder(binder, variables, body) => {
                let variables: Vec<String> = variables.iter().map(shape).collect();
                format!("<{binder} {}. {}>", variables.join(" "), shape(body))
            }
            Form::Typed(term, ty) => format!("{}:{}", shape(term), ty.name),
            Form::List(items) => {
                let items: Vec<String> = items.iter().map(shape).collect();
                format!("[{}]", items.join("; "))
            }
            Form::Cond(condition, when, otherwise) => {
                format!(
                    "if {} then {} else {}",
                    shape(condition),
                    shape(when),
                    shape(otherwise)
                )
            }
            Form::Let(equations, body) => {
                let equations: Vec<String> = equations.iter().map(shape).collect();
                format!("let {} in {}", equations.join(" and "), shape(body))
            }
        }
    }

    fn shape_of(text: &str) -> String {
        shape(&Term::parse(text).expect("the text parses"))
    }

    #[test]
    fn implication_binds_looser_than_conjunction_and_both_group_to_the_right() {
        assert_eq!(shape_of("a /\\ b ==> c ==> d"), "[[a /\\ b] ==> [c ==> d]]");
        assert_eq!(shape_of("a \\/ b /\\ c"), "[a \\/ [b /\\ c]]");
    }

    #[test]
    fn application_binds_tighter_than_every_operator() {
        assert_eq!(
            shape_of("read (memory :> bytes64 sp) s = word pc"),
            "[((read [memory :> (bytes64 sp)]) s) = (word pc)]"
        );
    }

    #[test]
    fn prefix_applies_to_the_whole_application_after_it() {
        assert_eq!(shape_of("~ f x = y"), "[(~ (f x)) = y]");
        assert_eq!(shape_of("-- &1 * x"), "[(-- (& 1)) * x]");
    }

    #[test]
    fn binder_body_reaches_as_far_as_it_can() {
        assert_eq!(
            shape_of("a /\\ !x. p x ==> q"),
            "[a /\\ <! x. [(p x) ==> q]>]"
        );
        assert_eq!(shape_of("f \\s. g s"), "(f <\\ s. (g s)>)");
    }

    #[test]
    fn tuple_comma_binds_tighter_than_the_sequence_operator() {
        assert_eq!(shape_of("a, b ,, c"), "[[a , b] ,, c]");
        assert_eq!(shape_of("8 * 3 * val k"), "[8 * [3 * (val k)]]");
        assert_eq!(shape_of("x - y - z"), "[[x - y] - z]");
    }

    #[test]
    fn types_attach_to_the_application_and_to_binder_variables() {
        assert_eq!(
            shape_of("forall a (bound:int32). C_ARGUMENTS [a; word_zx bound] s"),
            "<forall a bound:int32. ((C_ARGUMENTS [a; (word_zx bound)]) s)>"
        );
        assert_eq!(
            shape_of("num_of_wordlist (MAP word_zx (permute_list l):(12 word)list)"),
            "(num_of_wordlist ((MAP word_zx) (permute_list l)):list)"
        );
    }

    #[test]
    fn universal_variables_are_those_of_the_leading_quantifiers_only() {
        let term =
            Term::parse("!a (b:int64). forall c. ?d. !e. P a b c d e").expect("the text parses");
        assert_eq!(term.universal_variables(), ["a", "b", "c"]);
    }

    #[test]
    fn let_body_reaches_as_far_as_it_can() {
        assert_eq!(
            shape_of("p /\\ let n = LENGTH l in n <= 256 /\\ q"),
            "[p /\\ let [n = (LENGTH l)] in [[n <= 256] /\\ q]]"
        );
    }

    #[test]
    fn span_of_a_parenthesized_term_takes_in_its_parentheses() {
        let text = "a /\\ (b \\/ c)";
        let Form::Infix(_, _, right) = Term::parse(text).expect("the text parses").form else {
            panic!("the text is a conjunction");
        };
        assert_eq!(text.get(right.span.clone()), Some("(b \\/ c)"));
    }

    #[test]
    fn symbols_and_separators_run_together_into_one_token() {
        assert_eq!(shape_of("x:>y"), "[x :> y]");
        assert_eq!(shape_of("(+_c)"), "+_c");
        assert_eq!(shape_of("--&1"), "(--& 1)");
    }

    #[test]
    fn comment_runs_to_the_end_of_its_line() {
        assert_eq!(shape_of("a /\\ // a note /\\ b\n c"), "[a /\\ c]");
    }

    #[test]
    fn unknown_type_operator_and_trailing_text_do_not_parse() {
        assert!(Term::parse("x:num foo").is_err());
        assert!(Term::parse("f x )").is_err());
    }
}
