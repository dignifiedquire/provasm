//! A C preprocessor for the subset the s2n-bignum sources use.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use crate::error::{Error, Result, read};

/// The widest indentation of a comment describing the code below it.
const MAX_COMMENT_INDENT: usize = 16;

const MAX_INCLUDE_DEPTH: usize = 16;
/// The preprocessor directives this module does not carry out.
const DIRECTIVES: [&str; 8] = [
    "assert",
    "ident",
    "import",
    "include_next",
    "line",
    "pragma",
    "unassert",
    "warning",
];

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Ident(String),
    Other(String),
}

impl Token {
    fn text(&self) -> &str {
        match self {
            Self::Ident(text) | Self::Other(text) => text,
        }
    }

    fn is_space(&self) -> bool {
        matches!(self, Self::Other(text) if text.chars().all(char::is_whitespace))
    }

    fn is(&self, text: &str) -> bool {
        matches!(self, Self::Other(other) if other == text)
    }
}

#[derive(Clone, Debug)]
struct Macro {
    params: Option<Vec<String>>,
    body: Vec<Token>,
}

struct Branch {
    is_parent_active: bool,
    was_taken: bool,
    is_active: bool,
}

struct Position<'a> {
    file: &'a str,
    line: usize,
}

impl Position<'_> {
    fn error(&self, message: impl Into<String>) -> Error {
        Error::Source {
            file: self.file.to_owned(),
            line: self.line,
            message: message.into(),
        }
    }
}

/// Expands includes, conditionals and macros of an assembly source.
pub(crate) struct Preprocessor {
    include_dir: PathBuf,
    macros: HashMap<String, Macro>,
    /// Whether a comment on a line of its own in the file given to `run` stays in the output.
    keeps_comments: bool,
}

impl Preprocessor {
    pub(crate) fn new(include_dir: &Path, defines: &[(&str, &str)]) -> Self {
        let macros = defines
            .iter()
            .map(|(name, value)| {
                let body = tokenize(value);
                ((*name).to_owned(), Macro { params: None, body })
            })
            .collect();
        Self {
            include_dir: include_dir.to_owned(),
            macros,
            keeps_comments: false,
        }
    }

    /// Keeps each `//` comment standing on a line of its own in the file given to `run`.
    pub(crate) fn keep_comments(mut self) -> Self {
        self.keeps_comments = true;
        self
    }

    /// Returns the lines of `path` that remain after preprocessing.
    pub(crate) fn run(&mut self, path: &Path) -> Result<Vec<String>> {
        let mut lines = Vec::new();
        self.file(path, 0, &mut lines)?;
        Ok(lines)
    }

    fn file(&mut self, path: &Path, depth: usize, lines: &mut Vec<String>) -> Result<()> {
        let name = path.display().to_string();
        if depth > MAX_INCLUDE_DEPTH {
            return Err(Error::unsupported(name, "includes nest too deeply"));
        }
        let keeps_comments = self.keeps_comments && depth == 0;
        let text = strip_comments(&read(path)?.replace("\\\n", ""), keeps_comments);
        let mut branches: Vec<Branch> = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let position = Position {
                file: &name,
                line: index + 1,
            };
            let is_active = branches.last().is_none_or(|branch| branch.is_active);
            match line.trim_start().strip_prefix('#') {
                Some(directive) => {
                    self.directive(directive, is_active, &mut branches, depth, lines, &position)?;
                }
                None if is_active && line.trim_start().starts_with("//") => {
                    // A comment far to the right, or one holding a second comment, is a
                    // scheduling diagram or disabled code of an optimizer.
                    let indent = line.len() - line.trim_start().len();
                    let text = line.trim();
                    let is_nested = text.get(2..).is_some_and(|rest| rest.contains("//"));
                    if indent <= MAX_COMMENT_INDENT && !is_nested {
                        lines.push(text.to_owned());
                    }
                }
                None if is_active => {
                    let expanded = self.expand(&tokenize(line), &mut Vec::new(), &position)?;
                    lines.push(expanded.iter().map(Token::text).collect());
                }
                None => {}
            }
        }
        if branches.is_empty() {
            Ok(())
        } else {
            Err(Error::unsupported(name, "a conditional is not closed"))
        }
    }

    fn directive(
        &mut self,
        directive: &str,
        is_active: bool,
        branches: &mut Vec<Branch>,
        depth: usize,
        lines: &mut Vec<String>,
        position: &Position<'_>,
    ) -> Result<()> {
        let directive = directive.trim_start();
        let split = directive
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(directive.len());
        let (keyword, argument) = directive.split_at(split);
        let argument = argument.trim();
        match keyword {
            "if" | "ifdef" | "ifndef" => {
                let condition = is_active
                    && match keyword {
                        "if" => self.evaluate(argument, position)?,
                        "ifdef" => self.macros.contains_key(argument),
                        _ => !self.macros.contains_key(argument),
                    };
                branches.push(Branch {
                    is_parent_active: is_active,
                    was_taken: condition,
                    is_active: condition,
                });
            }
            "elif" | "else" => {
                let Some(branch) = branches.last_mut() else {
                    return Err(position.error(format!("#{keyword} without #if")));
                };
                let is_candidate = branch.is_parent_active && !branch.was_taken;
                let condition = match keyword {
                    "elif" if is_candidate => self.evaluate(argument, position)?,
                    "elif" => false,
                    _ => is_candidate,
                };
                branch.is_active = condition;
                branch.was_taken |= condition;
            }
            "endif" => {
                if branches.pop().is_none() {
                    return Err(position.error("#endif without #if"));
                }
            }
            _ if !is_active => {}
            "define" => self.define(argument, position)?,
            "undef" => {
                self.macros.remove(argument);
            }
            "include" => {
                let quoted = argument
                    .strip_prefix('"')
                    .and_then(|rest| rest.strip_suffix('"'));
                let bracketed = argument
                    .strip_prefix('<')
                    .and_then(|rest| rest.strip_suffix('>'));
                let Some(file) = quoted.or(bracketed) else {
                    return Err(position.error(format!("unsupported include {argument}")));
                };
                let path = self.include_dir.join(file);
                self.file(&path, depth + 1, lines)?;
            }
            "error" => return Err(position.error(format!("#error {argument}"))),
            _ if DIRECTIVES.contains(&keyword) => {
                return Err(position.error(format!("unsupported directive #{keyword}")));
            }
            // The compiler passes any other `#` line on, and the assembler reads a comment.
            _ => {}
        }
        Ok(())
    }

    fn define(&mut self, argument: &str, position: &Position<'_>) -> Result<()> {
        let split = argument
            .find(|c: char| !is_ident_char(c))
            .unwrap_or(argument.len());
        let (name, rest) = argument.split_at(split);
        if name.is_empty() {
            return Err(position.error("#define without a name"));
        }
        let (params, body) = match rest.strip_prefix('(') {
            Some(rest) => {
                let Some((params, body)) = rest.split_once(')') else {
                    return Err(position.error("unterminated macro parameters"));
                };
                let params = params
                    .split(',')
                    .map(|param| param.trim().to_owned())
                    .filter(|param| !param.is_empty())
                    .collect();
                (Some(params), body)
            }
            None => (None, rest),
        };
        let body = tokenize(body.trim());
        self.macros.insert(name.to_owned(), Macro { params, body });
        Ok(())
    }

    fn evaluate(&self, expression: &str, position: &Position<'_>) -> Result<bool> {
        let mut resolved = Vec::new();
        let mut tokens = tokenize(expression).into_iter().peekable();
        while let Some(token) = tokens.next() {
            if token != Token::Ident("defined".to_owned()) {
                resolved.push(token);
                continue;
            }
            let operand: Vec<Token> = tokens
                .by_ref()
                .skip_while(|token| token.is_space() || token.is("("))
                .take(1)
                .collect();
            let Some(Token::Ident(name)) = operand.first() else {
                return Err(position.error("defined without a name"));
            };
            let value = if self.macros.contains_key(name) {
                "1"
            } else {
                "0"
            };
            resolved.push(Token::Other(value.to_owned()));
            if tokens.peek().is_some_and(|token| token.is(")")) {
                tokens.next();
            }
        }
        let expanded = self.expand(&resolved, &mut Vec::new(), position)?;
        let mut parser = Expression::new(&expanded);
        let value = parser.or().map_err(|message| position.error(message))?;
        if parser.is_finished() {
            Ok(value != 0)
        } else {
            Err(position.error(format!("unsupported condition {expression}")))
        }
    }

    fn expand(
        &self,
        tokens: &[Token],
        hidden: &mut Vec<String>,
        position: &Position<'_>,
    ) -> Result<Vec<Token>> {
        let mut expanded = Vec::new();
        let mut rest = tokens;
        while let Some((token, tail)) = rest.split_first() {
            rest = tail;
            let Token::Ident(name) = token else {
                expanded.push(token.clone());
                continue;
            };
            let Some(definition) = self.macros.get(name).filter(|_| !hidden.contains(name)) else {
                expanded.push(token.clone());
                continue;
            };
            let body = match &definition.params {
                None => definition.body.clone(),
                Some(params) => {
                    let Some((arguments, tail)) = arguments(rest) else {
                        expanded.push(token.clone());
                        continue;
                    };
                    rest = tail;
                    if arguments.len() != params.len() {
                        return Err(position.error(format!("wrong argument count for {name}")));
                    }
                    let mut bound = HashMap::new();
                    for (param, argument) in params.iter().zip(arguments) {
                        let expanded = self.expand(&argument, hidden, position)?;
                        bound.insert(param, (argument, expanded));
                    }
                    let mut body = Vec::new();
                    for (at, token) in definition.body.iter().enumerate() {
                        match token {
                            Token::Ident(ident) if bound.contains_key(ident) => {
                                // An operand of `##` is pasted as written, before expansion.
                                let is_pasted = is_paste_operand(&definition.body, at);
                                let values = bound
                                    .get(ident)
                                    .map(|(raw, expanded)| if is_pasted { raw } else { expanded });
                                body.extend(values.into_iter().flatten().cloned());
                            }
                            _ => body.push(token.clone()),
                        }
                    }
                    paste(body)
                }
            };
            if body
                .windows(2)
                .any(|pair| pair.iter().all(|token| token.is("#")))
            {
                return Err(position.error(format!("token pasting in {name} is not supported")));
            }
            hidden.push(name.clone());
            expanded.extend(self.expand(&body, hidden, position)?);
            hidden.pop();
        }
        Ok(expanded)
    }
}

/// Returns the offset of the `##` next to the token at `at`, looking `back` or ahead.
fn paste_operator(tokens: &[Token], at: usize, back: bool) -> Option<usize> {
    let mut at = at;
    loop {
        at = if back { at.checked_sub(1)? } else { at + 1 };
        let token = tokens.get(at)?;
        if !token.is_space() {
            let other = if back { at.checked_sub(1)? } else { at + 1 };
            let is_operator = token.is("#") && tokens.get(other)?.is("#");
            return is_operator.then_some(at.min(other));
        }
    }
}

fn is_paste_operand(tokens: &[Token], at: usize) -> bool {
    paste_operator(tokens, at, true).is_some() || paste_operator(tokens, at, false).is_some()
}

/// Joins the tokens on both sides of each `##` in `tokens`.
fn paste(mut tokens: Vec<Token>) -> Vec<Token> {
    let operator = |tokens: &[Token]| {
        let mut pairs = tokens.windows(2);
        pairs.position(|pair| pair.iter().all(|token| token.is("#")))
    };
    while let Some(at) = operator(&tokens) {
        let before = tokens.get(..at).unwrap_or_default();
        let after = tokens.get(at + 2..).unwrap_or_default();
        let left = before.iter().rposition(|token| !token.is_space());
        let right = after.iter().position(|token| !token.is_space());
        let (Some(left), Some(right)) = (left, right) else {
            break;
        };
        let right = at + 2 + right;
        let joined = [left, right].map(|side| tokens.get(side).map_or("", Token::text));
        let joined = tokenize(&joined.concat());
        tokens.splice(left..=right, joined);
    }
    tokens
}

/// Splits a parenthesized argument list off the front of `tokens`.
fn arguments(tokens: &[Token]) -> Option<(Vec<Vec<Token>>, &[Token])> {
    let start = tokens.iter().position(|token| !token.is_space())?;
    let mut rest = tokens.get(start..)?;
    if !rest.first()?.is("(") {
        return None;
    }
    rest = rest.get(1..)?;
    let mut arguments = vec![Vec::new()];
    let mut depth = 0usize;
    while let Some((token, tail)) = rest.split_first() {
        rest = tail;
        if token.is(")") && depth == 0 {
            for argument in &mut arguments {
                trim(argument);
            }
            if arguments.len() == 1 && arguments.first().is_some_and(Vec::is_empty) {
                arguments.clear();
            }
            return Some((arguments, rest));
        }
        if token.is(",") && depth == 0 {
            arguments.push(Vec::new());
            continue;
        }
        if token.is("(") {
            depth += 1;
        } else if token.is(")") {
            depth -= 1;
        }
        if let Some(argument) = arguments.last_mut() {
            argument.push(token.clone());
        }
    }
    None
}

fn trim(tokens: &mut Vec<Token>) {
    while tokens.last().is_some_and(Token::is_space) {
        tokens.pop();
    }
    let leading = tokens.iter().take_while(|token| token.is_space()).count();
    tokens.drain(..leading);
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn tokenize(text: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(first) = chars.next() {
        let mut token = String::from(first);
        let mut take_while = |token: &mut String, keep: fn(char) -> bool| {
            while let Some(next) = chars.next_if(|c| keep(*c)) {
                token.push(next);
            }
        };
        if first.is_ascii_alphabetic() || first == '_' {
            take_while(&mut token, is_ident_char);
            tokens.push(Token::Ident(token));
            continue;
        }
        if first.is_ascii_digit() {
            take_while(&mut token, |c| is_ident_char(c) || c == '.');
        } else if first.is_whitespace() {
            take_while(&mut token, char::is_whitespace);
        } else if first == '"' {
            for next in chars.by_ref() {
                token.push(next);
                if next == '"' {
                    break;
                }
            }
        }
        tokens.push(Token::Other(token));
    }
    tokens
}

/// Removes the comments of `text`, except the `//` ones on a line of their own if asked to.
fn strip_comments(text: &str, keeps_lines: bool) -> String {
    let mut stripped = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut is_blank_so_far = true;
    while let Some(c) = chars.next() {
        let is_kept = keeps_lines && is_blank_so_far;
        is_blank_so_far = c == '\n' || (is_blank_so_far && c.is_whitespace());
        match c {
            '"' => {
                stripped.push(c);
                for next in chars.by_ref() {
                    stripped.push(next);
                    if next == '"' || next == '\n' {
                        break;
                    }
                }
            }
            '/' if chars.next_if_eq(&'/').is_some() => {
                if is_kept {
                    stripped.push_str("//");
                }
                while let Some(next) = chars.next_if(|next| *next != '\n') {
                    if is_kept {
                        stripped.push(next);
                    }
                }
            }
            '/' if chars.next_if_eq(&'*').is_some() => {
                stripped.push(' ');
                let mut previous = ' ';
                for next in chars.by_ref() {
                    if previous == '*' && next == '/' {
                        break;
                    }
                    if next == '\n' {
                        stripped.push(next);
                    }
                    previous = next;
                }
            }
            _ => stripped.push(c),
        }
    }
    stripped
}

struct Expression {
    tokens: Vec<String>,
    position: usize,
}

type Value = core::result::Result<i64, String>;

impl Expression {
    fn new(tokens: &[Token]) -> Self {
        let mut merged: Vec<String> = Vec::new();
        for token in tokens.iter().filter(|token| !token.is_space()) {
            let text = token.text();
            let is_pair = merged.last().is_some_and(|previous| {
                matches!(
                    (previous.as_str(), text),
                    ("|", "|") | ("&", "&") | ("=", "=") | ("!", "=") | ("<", "=") | (">", "=")
                )
            });
            match merged.last_mut() {
                Some(previous) if is_pair => previous.push_str(text),
                _ => merged.push(text.to_owned()),
            }
        }
        Self {
            tokens: merged,
            position: 0,
        }
    }

    fn is_finished(&self) -> bool {
        self.position == self.tokens.len()
    }

    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.position).map(String::as_str)
    }

    fn take(&mut self, operators: &[&str]) -> Option<String> {
        let operator = self
            .peek()
            .filter(|token| operators.contains(token))?
            .to_owned();
        self.position += 1;
        Some(operator)
    }

    fn or(&mut self) -> Value {
        let mut value = self.and()?;
        while self.take(&["||"]).is_some() {
            let right = self.and()?;
            value = i64::from(value != 0 || right != 0);
        }
        Ok(value)
    }

    fn and(&mut self) -> Value {
        let mut value = self.comparison()?;
        while self.take(&["&&"]).is_some() {
            let right = self.comparison()?;
            value = i64::from(value != 0 && right != 0);
        }
        Ok(value)
    }

    fn comparison(&mut self) -> Value {
        let mut value = self.unary()?;
        while let Some(operator) = self.take(&["==", "!=", "<", ">", "<=", ">="]) {
            let right = self.unary()?;
            value = i64::from(match operator.as_str() {
                "==" => value == right,
                "!=" => value != right,
                "<" => value < right,
                ">" => value > right,
                "<=" => value <= right,
                _ => value >= right,
            });
        }
        Ok(value)
    }

    fn unary(&mut self) -> Value {
        if self.take(&["!"]).is_some() {
            return Ok(i64::from(self.unary()? == 0));
        }
        if self.take(&["("]).is_some() {
            let value = self.or()?;
            return match self.take(&[")"]) {
                Some(_) => Ok(value),
                None => Err("missing ) in a condition".to_owned()),
            };
        }
        let Some(token) = self.peek().map(str::to_owned) else {
            return Err("a condition ends early".to_owned());
        };
        self.position += 1;
        if token.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return Ok(0);
        }
        let digits = token.trim_end_matches(['u', 'U', 'l', 'L']);
        let parsed = match digits
            .strip_prefix("0x")
            .or_else(|| digits.strip_prefix("0X"))
        {
            Some(hex) => i64::from_str_radix(hex, 16),
            None => digits.parse(),
        };
        parsed.map_err(|_| format!("unsupported token {token} in a condition"))
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::fs;

    use super::*;

    fn setup_source(source: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("provasm-gen-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("defs.h"),
            "#define TWO(a, b) a ; b\n#define REG x0\n",
        )
        .unwrap();
        fs::write(dir.join("source.S"), source).unwrap();
        dir
    }

    fn preprocess(source: &str, defines: &[(&str, &str)]) -> Result<Vec<String>> {
        let dir = setup_source(source);
        let path = dir.join("source.S");
        let lines = Preprocessor::new(&dir, defines).run(&path);
        lines.map(|lines| {
            lines
                .iter()
                .map(|line| line.trim().to_owned())
                .filter(|line| !line.is_empty())
                .collect()
        })
    }

    #[test]
    fn object_macro_replaces_whole_identifiers_only() {
        let lines = preprocess("#define d0 x4\nldp d0, d01, [x1] // d0\n", &[]).unwrap();
        assert_eq!(lines, ["ldp x4, d01, [x1]"]);
    }

    #[test]
    fn function_macro_keeps_hash_before_an_immediate() {
        let source = "#define DEC(n) sub sp, sp, #(n+0)\nDEC(64)\n";
        assert_eq!(preprocess(source, &[]).unwrap(), ["sub sp, sp, #(64+0)"]);
    }

    #[test]
    fn included_macros_expand_recursively() {
        let source = "#include \"defs.h\"\nTWO(br REG, ret)\n";
        assert_eq!(preprocess(source, &[]).unwrap(), ["br x0 ; ret"]);
    }

    #[test]
    fn conditionals_select_one_branch() {
        let source = "#if WINDOWS_ABI\npush rdi\n#elif defined(__linux__) && !defined(__APPLE__)\nnop\n#else\nhlt\n#endif\n";
        let defines = [("WINDOWS_ABI", "0"), ("__linux__", "1")];
        assert_eq!(preprocess(source, &defines).unwrap(), ["nop"]);
    }

    #[test]
    fn inactive_branch_ignores_errors_and_defines() {
        let source = "#ifdef MISSING\n#error no\n#define x0 x9\n#endif\nmov x0, x1\n";
        assert_eq!(preprocess(source, &[]).unwrap(), ["mov x0, x1"]);
    }

    #[test]
    fn version_comparison_with_suffix_is_evaluated() {
        let source = "#if !defined(V) || V < 199901L\nold\n#else\nnew\n#endif\n";
        assert_eq!(preprocess(source, &[("V", "199901L")]).unwrap(), ["new"]);
    }

    #[test]
    fn comment_on_its_own_line_is_kept_only_on_request() {
        let source = "// Step one\n        mov x0, x1 // trailing\n    // Step two\n#if 0\n// inactive\n#endif\n";
        let dir = setup_source(source);
        let path = dir.join("source.S");
        let kept = Preprocessor::new(&dir, &[]).keep_comments().run(&path);
        let trimmed: Vec<String> = kept
            .unwrap()
            .iter()
            .map(|line| line.trim().to_owned())
            .collect();
        assert_eq!(trimmed, ["// Step one", "mov x0, x1", "// Step two"]);
        assert_eq!(preprocess(source, &[]).unwrap(), ["mov x0, x1"]);
    }

    #[test]
    fn optimizer_diagram_is_not_kept_as_a_comment() {
        let far = " ".repeat(MAX_COMMENT_INDENT + 1);
        let source = format!("// add x0, x1 // ..*..\n{far}// Instructions: 45\n// Add row 1\n");
        let dir = setup_source(&source);
        let kept = Preprocessor::new(&dir, &[])
            .keep_comments()
            .run(&dir.join("source.S"));
        assert_eq!(kept.unwrap(), ["// Add row 1"]);
    }

    #[test]
    fn block_comment_is_removed_and_strings_are_kept() {
        let source = ".section .note.GNU-stack,\"\",%progbits /* note */\n";
        let lines = preprocess(source, &[]).unwrap();
        assert_eq!(lines, [".section .note.GNU-stack,\"\",%progbits"]);
    }

    #[test]
    fn pasted_arguments_join_as_written_and_the_result_is_expanded() {
        let source =
            "#define rk0q v18\n#define i 7\n#define load(i) ldr rk##i##q, [key, i]\nload(0)\n";
        assert_eq!(preprocess(source, &[]).unwrap(), ["ldr v18, [key, 0]"]);
        let source = "#define ZERO 0\n#define reg(n) x ## n\nreg(ZERO)\n";
        assert_eq!(preprocess(source, &[]).unwrap(), ["xZERO"]);
    }

    #[test]
    fn token_pasting_outside_a_macro_with_arguments_is_refused() {
        let source = "#define SYM _##f\nSYM:\n";
        assert!(preprocess(source, &[]).is_err());
    }

    #[test]
    fn hash_line_of_no_directive_is_dropped_as_an_assembler_comment() {
        let lines = preprocess("nop\n# Some aliasing here\nret\n", &[]).unwrap();
        assert_eq!(lines, ["nop", "ret"]);
        assert!(preprocess("#pragma once\nnop\n", &[]).is_err());
    }

    #[test]
    fn unclosed_conditional_is_refused() {
        assert!(preprocess("#if 1\nnop\n", &[]).is_err());
    }
}
