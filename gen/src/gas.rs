//! Assembler-level processing: statements, macros, directives and labels.

use std::collections::HashMap;

use crate::error::{Error, Result};

mod expression;

const MAX_MACRO_DEPTH: usize = 32;

const UNSUPPORTED: [&str; 5] = [".endr", ".irpc", ".equ", ".altmacro", ".purgem"];

/// A single routine reduced to the statements a naked function needs.
#[derive(Debug, PartialEq)]
pub(crate) struct Routine {
    pub(crate) symbol: String,
    /// The other exported labels at the address of the entry.
    pub(crate) aliases: Vec<String>,
    pub(crate) statements: Vec<String>,
    pub(crate) data: Option<Data>,
}

/// The read-only words a source defines after its code.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Data {
    pub(crate) symbol: String,
    pub(crate) words: Vec<u64>,
}

struct Macro {
    params: Vec<(String, Option<String>)>,
    /// Whether the last parameter takes every remaining argument.
    is_variadic: bool,
    /// The variables of the `.irp` loops in the body.
    loops: Vec<String>,
    body: Vec<String>,
}

/// Returns whether `statement` is a comment kept from the source.
pub(crate) fn is_comment(statement: &str) -> bool {
    statement.starts_with("//")
}

/// Splits preprocessed lines into trimmed, non-empty statements, with a comment line as one.
pub(crate) fn statements(lines: &[String]) -> Vec<String> {
    let pieces = |line: &'_ String| -> Vec<String> {
        let parts: Vec<&str> = if is_comment(line) {
            vec![line]
        } else {
            line.split(';').collect()
        };
        let squeezed = |part: &&str| part.split_whitespace().collect::<Vec<_>>().join(" ");
        parts.iter().map(squeezed).collect()
    };
    lines
        .iter()
        .flat_map(pieces)
        .filter(|statement| !statement.is_empty())
        .collect()
}

/// Expands `.macro` definitions and `.if` blocks.
pub(crate) fn expand_macros(statements: &[String], context: &str) -> Result<Vec<String>> {
    let mut macros = HashMap::new();
    let mut body = Vec::new();
    let mut rest = statements.iter();
    while let Some(statement) = rest.next() {
        let Some(header) = statement.strip_prefix(".macro ") else {
            body.push(statement.clone());
            continue;
        };
        let (name, params) = header.trim().split_once(' ').unwrap_or((header.trim(), ""));
        let is_variadic = params.trim_end().ends_with(":vararg");
        let params = params
            .split([',', ' '])
            .filter(|param| !param.is_empty())
            .map(|param| param.strip_suffix(":vararg").unwrap_or(param))
            .map(|param| match param.split_once('=') {
                Some((name, default)) => (name.to_owned(), Some(default.to_owned())),
                None => (param.to_owned(), None),
            })
            .collect();
        let definition: Vec<String> = rest
            .by_ref()
            .take_while(|statement| statement.as_str() != ".endm")
            .filter(|statement| !is_comment(statement))
            .cloned()
            .collect();
        if definition
            .iter()
            .any(|statement| statement.starts_with(".macro "))
        {
            return Err(Error::unsupported(
                context,
                format!("nested macro in {name}"),
            ));
        }
        let loops = definition
            .iter()
            .filter_map(|statement| statement.strip_prefix(".irp "))
            .filter_map(|operands| operands.split(',').next())
            .map(|variable| variable.trim().to_owned())
            .collect();
        macros.insert(
            name.to_owned(),
            Macro {
                params,
                is_variadic,
                loops,
                body: definition,
            },
        );
    }
    let mut expansion = Expansion {
        macros: &macros,
        symbols: HashMap::new(),
        registers: HashMap::new(),
        expansions: 0,
        context,
        statements: Vec::new(),
    };
    expansion.run(&body, 0)?;
    Ok(expansion.statements)
}

/// An `.if` block being read.
struct Condition {
    is_outer_active: bool,
    has_taken: bool,
    is_active: bool,
}

/// The state of the assembler while it reads statements in order.
struct Expansion<'a> {
    macros: &'a HashMap<String, Macro>,
    /// The values given by `.set`.
    symbols: HashMap<String, i64>,
    /// The registers given a second name by `.set`.
    registers: HashMap<String, String>,
    /// The number of macros expanded so far, the value of `\@`.
    expansions: usize,
    context: &'a str,
    statements: Vec<String>,
}

impl Expansion<'_> {
    fn unsupported(&self, message: String) -> Error {
        Error::unsupported(self.context, message)
    }

    fn value(&self, expression: &str) -> Result<i64> {
        expression::value(expression, &self.symbols)
            .ok_or_else(|| self.unsupported(format!("expression {expression}")))
    }

    fn run(&mut self, statements: &[String], depth: usize) -> Result<()> {
        if depth > MAX_MACRO_DEPTH {
            return Err(self.unsupported("macros nest too deeply".to_owned()));
        }
        let mut conditions: Vec<Condition> = Vec::new();
        let mut rest = statements.iter();
        while let Some(statement) = rest.next() {
            let (word, operands) = statement.split_once(' ').unwrap_or((statement, ""));
            let is_active = conditions
                .last()
                .is_none_or(|condition| condition.is_active);
            match word {
                ".if" => {
                    let is_true = is_active && self.value(operands)? != 0;
                    conditions.push(Condition {
                        is_outer_active: is_active,
                        has_taken: is_true,
                        is_active: is_true,
                    });
                }
                ".elseif" | ".else" => {
                    let Some(mut condition) = conditions.pop() else {
                        return Err(self.unsupported(format!("{word} without .if")));
                    };
                    let is_open = condition.is_outer_active && !condition.has_taken;
                    condition.is_active =
                        is_open && (word == ".else" || self.value(operands)? != 0);
                    condition.has_taken |= condition.is_active;
                    conditions.push(condition);
                }
                ".endif" => {
                    if conditions.pop().is_none() {
                        return Err(self.unsupported(".endif without .if".to_owned()));
                    }
                }
                ".rep" | ".rept" | ".irp" => {
                    let mut nesting = 1usize;
                    let mut block = Vec::new();
                    for inner in rest.by_ref() {
                        let word = inner.split(' ').next().unwrap_or_default();
                        nesting += usize::from(matches!(word, ".rep" | ".rept" | ".irp"));
                        nesting -= usize::from(word == ".endr");
                        if nesting == 0 {
                            break;
                        }
                        if !is_comment(inner) {
                            block.push(inner.clone());
                        }
                    }
                    if nesting != 0 {
                        return Err(self.unsupported("a .rep is not closed".to_owned()));
                    }
                    if is_active && word == ".irp" {
                        let (variable, values) = operands.split_once(',').unwrap_or((operands, ""));
                        let variable = format!("\\{}", variable.trim());
                        for value in operand_list(values) {
                            let block: Vec<String> = block
                                .iter()
                                .map(|statement| replace_argument(statement, &variable, &value))
                                .collect();
                            self.run(&block, depth + 1)?;
                        }
                    } else if is_active {
                        for _ in 0..self.value(operands)? {
                            self.run(&block, depth + 1)?;
                        }
                    }
                }
                _ if !is_active => {}
                _ if is_comment(statement) => self.statements.push(statement.clone()),
                ".set" => {
                    let Some((name, expression)) = operands.split_once(',') else {
                        return Err(self.unsupported(format!("directive {statement}")));
                    };
                    let name = name.trim().to_owned();
                    // The GNU assembler for x86_64 reads the rest of a line after ` # ` as a comment.
                    let expression = expression.split(" # ").next().unwrap_or(expression);
                    let register = expression::rename(expression.trim(), &self.registers);
                    if is_register(&register) {
                        self.symbols.remove(&name);
                        self.registers.insert(name, register);
                    } else {
                        let value = self.value(expression)?;
                        self.registers.remove(&name);
                        self.symbols.insert(name, value);
                    }
                }
                _ if UNSUPPORTED.contains(&word) => {
                    return Err(self.unsupported(format!("directive {word}")));
                }
                _ => match self.macros.get(word) {
                    Some(definition) => {
                        let count = self.expansions;
                        self.expansions += 1;
                        let body = substitute(word, definition, operands, count, self.context)?;
                        self.run(&body, depth + 1)?;
                    }
                    None => {
                        let statement = expression::resolve(statement, &self.symbols);
                        let statement = expression::rename(&statement, &self.registers);
                        self.statements.push(statement);
                    }
                },
            }
        }
        if conditions.is_empty() {
            Ok(())
        } else {
            Err(self.unsupported("an .if is not closed".to_owned()))
        }
    }
}

/// Returns whether `text` is an `x86_64` register in AT&T syntax.
fn is_register(text: &str) -> bool {
    let name = text.strip_prefix('%').unwrap_or_default();
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Replaces the loop variable `variable`, with its backslash, by `value` in `statement`.
fn replace_argument(statement: &str, variable: &str, value: &str) -> String {
    let mut replaced = String::new();
    let mut rest = statement;
    while let Some(at) = rest.find(variable) {
        let (before, after) = rest.split_at(at);
        let after = after.get(variable.len()..).unwrap_or_default();
        replaced.push_str(before);
        if after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            replaced.push_str(variable);
        } else {
            replaced.push_str(value);
        }
        rest = after;
    }
    replaced.push_str(rest);
    replaced
}

fn substitute(
    name: &str,
    definition: &Macro,
    operands: &str,
    count: usize,
    context: &str,
) -> Result<Vec<String>> {
    let mut arguments = operand_list(operands);
    if definition.is_variadic && arguments.len() > definition.params.len() {
        let rest = arguments.split_off(definition.params.len().saturating_sub(1));
        arguments.push(rest.join(","));
    }
    if arguments.len() > definition.params.len() {
        return Err(Error::unsupported(
            context,
            format!("too many arguments for {name}"),
        ));
    }
    // An argument may name its parameter, as in `tmp=%xmm0`.
    let keyword = |argument: &String| {
        let (param, value) = argument.split_once('=')?;
        let is_param = definition.params.iter().any(|(name, _)| name == param);
        is_param.then(|| (param.to_owned(), value.to_owned()))
    };
    let named: HashMap<String, String> = arguments.iter().filter_map(keyword).collect();
    arguments.retain(|argument| keyword(argument).is_none());
    let mut bound = HashMap::new();
    for (index, (param, default)) in definition.params.iter().enumerate() {
        let argument = arguments.get(index).filter(|argument| !argument.is_empty());
        let argument = named.get(param).or(argument);
        let Some(value) = argument.or(default.as_ref()) else {
            return Err(Error::unsupported(
                context,
                format!("{name} lacks argument {param}"),
            ));
        };
        bound.insert(param.as_str(), value.as_str());
    }
    definition
        .body
        .iter()
        .map(|statement| {
            let mut pieces = statement.split('\\');
            let mut substituted = pieces.next().unwrap_or_default().to_owned();
            for piece in pieces {
                let split = piece
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(piece.len());
                let (param, tail) = piece.split_at(split);
                if let Some(tail) = tail.strip_prefix('@').filter(|_| param.is_empty()) {
                    substituted.push_str(&count.to_string());
                    substituted.push_str(tail);
                } else if let Some(tail) = tail.strip_prefix("()").filter(|_| param.is_empty()) {
                    substituted.push_str(tail);
                } else if let Some(value) = bound.get(param) {
                    substituted.push_str(value);
                    substituted.push_str(tail);
                } else if definition.loops.iter().any(|variable| variable == param) {
                    substituted.push('\\');
                    substituted.push_str(piece);
                } else {
                    let message = format!("unknown macro argument \\{param} in {name}");
                    return Err(Error::unsupported(context, message));
                }
            }
            Ok(substituted)
        })
        .collect()
}

/// Splits operands at the commas outside brackets and parentheses.
pub(crate) fn operand_list(operands: &str) -> Vec<String> {
    let mut list = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    for c in operands.chars() {
        match c {
            ',' if depth == 0 => {
                list.push(current.trim().to_owned());
                current.clear();
                continue;
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        current.push(c);
    }
    if !current.trim().is_empty() || !list.is_empty() {
        list.push(current.trim().to_owned());
    }
    list
}

fn is_label_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$')
}

pub(crate) fn label(statement: &str) -> Option<(&str, &str)> {
    let (name, rest) = statement.split_once(':')?;
    let is_name = !name.is_empty()
        && name.chars().all(is_label_char)
        && !name.starts_with(|c: char| c.is_ascii_digit());
    is_name.then_some((name, rest.trim()))
}

fn word(text: &str) -> Option<u64> {
    let text = text.trim();
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Reduces a whole source file to the body of its one exported routine.
pub(crate) fn routine(statements: &[String], context: &str) -> Result<Routine> {
    let unsupported = |message: String| Error::unsupported(context, message);
    let mut exported = Vec::new();
    let mut symbol = None;
    let mut aliases = Vec::new();
    let mut entry = 0;
    let mut body: Vec<String> = Vec::new();
    let mut data: Option<Data> = None;
    let mut is_note = false;
    let mut is_finished = false;
    let mut is_data = false;
    for statement in statements {
        let (word, operands) = statement.split_once(' ').unwrap_or((statement, ""));
        if is_note {
            is_note = word != ".popsection";
            continue;
        }
        let is_trailer = operands.starts_with(".note.GNU-stack");
        if is_comment(statement) {
            if symbol.is_some() && !is_finished {
                body.push(statement.clone());
            }
            continue;
        }
        let code = body.iter().filter(|kept| !is_comment(kept)).count();
        match word {
            ".pushsection" => is_note = true,
            ".globl" | ".global" => exported.push(operands.trim().to_owned()),
            ".hidden" | ".type" | ".size" | ".intel_syntax" => {}
            _ if word.starts_with(".cfi_") => {}
            ".section" if is_trailer => is_finished = true,
            ".section" if is_finished && !is_data && operands.trim() == ".rodata" => is_data = true,
            ".quad" if is_data => {
                let Some(data) = &mut data else {
                    return Err(unsupported("data before its label".to_owned()));
                };
                for item in operands.split(',') {
                    let value =
                        self::word(item).ok_or_else(|| unsupported(format!("data item {item}")))?;
                    data.words.push(value);
                }
            }
            _ if is_data => match label(statement) {
                Some((name, "")) if data.is_none() => {
                    data = Some(Data {
                        symbol: name.to_owned(),
                        words: Vec::new(),
                    });
                }
                _ => return Err(unsupported(format!("in the data: {statement}"))),
            },
            ".arch" | ".arch_extension" | ".cpu" => body.push(statement.clone()),
            ".text" | ".align" | ".balign" | ".p2align" if symbol.is_none() => {}
            ".section" | ".text" | ".data" | ".bss" => {
                return Err(unsupported(format!("section change {statement}")));
            }
            _ if is_finished => {
                return Err(unsupported(format!("code after the end: {statement}")));
            }
            _ => match label(statement) {
                Some((name, rest)) if exported.iter().any(|export| export == name) => {
                    if !rest.is_empty() || (symbol.is_some() && code != entry) {
                        return Err(unsupported("more than one entry point".to_owned()));
                    }
                    match &symbol {
                        Some(_) => aliases.push(name.to_owned()),
                        None => {
                            symbol = Some(name.to_owned());
                            entry = code;
                        }
                    }
                }
                _ if symbol.is_none() => {
                    return Err(unsupported(format!("before the entry: {statement}")));
                }
                Some((name, rest)) => {
                    body.push(format!("{name}:"));
                    if !rest.is_empty() {
                        body.push(rest.to_owned());
                    }
                }
                None => body.push(statement.clone()),
            },
        }
    }
    let Some(symbol) = symbol else {
        return Err(unsupported("no exported entry point".to_owned()));
    };
    let statements = numeric_labels(&body, context)?;
    Ok(Routine {
        symbol,
        aliases,
        statements,
        data,
    })
}

/// Label numbers that no assembler reads as a binary literal.
fn label_numbers() -> impl Iterator<Item = usize> {
    (2..).filter(|number| number.to_string().chars().any(|digit| digit > '1'))
}

pub(crate) fn numeric_labels(body: &[String], context: &str) -> Result<Vec<String>> {
    let mut definitions = HashMap::new();
    let mut numbers = label_numbers();
    for (index, statement) in body.iter().enumerate() {
        if is_comment(statement) {
            continue;
        }
        if let Some((name, _)) = label(statement) {
            let number = numbers.next().unwrap_or_default();
            if definitions.insert(name, (index, number)).is_some() {
                return Err(Error::unsupported(
                    context,
                    format!("label {name} is defined twice"),
                ));
            }
        } else if statement.ends_with(':') {
            return Err(Error::unsupported(context, format!("label {statement}")));
        }
    }
    let renamed = body
        .iter()
        .enumerate()
        .map(|(index, statement)| {
            if is_comment(statement) {
                return statement.clone();
            }
            if let Some((name, _)) = label(statement) {
                let number = definitions.get(name).map_or(0, |(_, number)| *number);
                return format!("{number}:");
            }
            let mut renamed = String::new();
            let mut word = String::new();
            for c in statement.chars().chain([' ']) {
                if is_label_char(c) {
                    word.push(c);
                    continue;
                }
                match definitions.get(word.as_str()) {
                    Some((definition, number)) => {
                        let direction = if *definition > index { 'f' } else { 'b' };
                        renamed.push_str(&format!("{number}{direction}"));
                    }
                    None => renamed.push_str(&word),
                }
                word.clear();
                renamed.push(c);
            }
            renamed.trim_end().to_owned()
        })
        .collect();
    Ok(renamed)
}

fn vector_register(operand: &str) -> Option<u32> {
    let number = operand
        .strip_prefix("ymm")
        .or_else(|| operand.strip_prefix("xmm"))?;
    number.parse().ok()
}

/// Forces the three-byte VEX prefix where LLVM would swap two sources to shorten it.
pub(crate) fn force_vex3(statement: &str) -> String {
    if is_comment(statement) {
        return statement.to_owned();
    }
    // The proofs cover the GNU assembler's encoding, and that assembler keeps the operand order.
    let (mnemonic, operands) = statement.split_once(' ').unwrap_or((statement, ""));
    let registers: Option<Vec<u32>> = operand_list(operands)
        .iter()
        .map(|operand| vector_register(operand))
        .collect();
    match registers.as_deref() {
        Some([_, first, second]) if mnemonic.starts_with('v') && *first < 8 && *second >= 8 => {
            format!("{{vex3}} {statement}")
        }
        _ => statement.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::to_owned).collect()
    }

    fn reduce(text: &str) -> Result<Routine> {
        let expanded = expand_macros(&statements(&lines(text)), "test")?;
        routine(&expanded, "test")
    }

    #[test]
    fn statements_split_at_semicolons_and_normalize_spaces() {
        let split = statements(&lines("  ret ;   .cfi_endproc\n\n\tmov   x0,  x1\n"));
        assert_eq!(split, ["ret", ".cfi_endproc", "mov x0, x1"]);
    }

    #[test]
    fn comment_is_one_statement_and_stays_in_the_body_after_the_entry() {
        let source = "// before; dropped\n.globl f\nf:\n// step: uses done\nb done\n.macro m\n// inside\nnop\n.endm\nm\ndone:\nret\n";
        let routine = reduce(source).unwrap();
        assert_eq!(routine.symbol, "f");
        assert_eq!(
            routine.statements,
            ["// step: uses done", "b 2f", "nop", "2:", "ret"]
        );
    }

    #[test]
    fn comment_between_two_entry_labels_keeps_the_alias() {
        let source = ".globl f\n.globl g\nf:\n// same code\ng:\nret\n";
        let routine = reduce(source).unwrap();
        assert_eq!(routine.aliases, ["g"]);
        assert_eq!(routine.statements, ["// same code", "ret"]);
    }

    #[test]
    fn macro_arguments_and_defaults_are_substituted() {
        let source = ".macro bfly l,h,z=ymm1\nvpmuldq ymm13,\\h,\\z\nvpaddd \\l,\\l,\\h\n.endm\nbfly ymm4,ymm8\nbfly ymm5,ymm9,ymm2\n";
        let expanded = expand_macros(&statements(&lines(source)), "test").unwrap();
        assert_eq!(
            expanded,
            [
                "vpmuldq ymm13,ymm8,ymm1",
                "vpaddd ymm4,ymm4,ymm8",
                "vpmuldq ymm13,ymm9,ymm2",
                "vpaddd ymm5,ymm5,ymm9"
            ]
        );
    }

    #[test]
    fn macro_condition_selects_by_argument() {
        let source =
            ".macro m flip,a\n.if \\flip\nadd \\a\n.else\nsub \\a\n.endif\n.endm\nm 1,x\nm 0,y\n";
        let expanded = expand_macros(&statements(&lines(source)), "test").unwrap();
        assert_eq!(expanded, ["add x", "sub y"]);
    }

    #[test]
    fn unknown_macro_argument_is_refused() {
        let source = ".macro m a\nadd \\b\n.endm\nm 1\n";
        assert!(expand_macros(&statements(&lines(source)), "test").is_err());
    }

    fn expand(text: &str) -> Result<Vec<String>> {
        expand_macros(&statements(&lines(text)), "test")
    }

    #[test]
    fn repeat_block_is_expanded_with_the_counter_it_sets() {
        let source = ".set I, 1\n.rep 2+1\nmov rax, [rdi+8*I]\n.set I, (I+1)\n.endr\n";
        let expected = [
            "mov rax, [rdi+8*1]",
            "mov rax, [rdi+8*2]",
            "mov rax, [rdi+8*3]",
        ];
        assert_eq!(expand(source).unwrap(), expected);
    }

    #[test]
    fn repeat_count_may_come_from_a_macro_argument() {
        let source = ".macro m n\n.rep \\n\nnop\n.endr\n.endm\nm 2\nm 0\n";
        assert_eq!(expand(source).unwrap(), ["nop", "nop"]);
    }

    #[test]
    fn loop_over_a_list_substitutes_each_value() {
        let source = ".macro m r\n.irp i, 0,1\nmov \\i*8(\\r), %xmm\\i\n.endr\n.endm\nm %rdi\n";
        assert_eq!(
            expand(source).unwrap(),
            ["mov 0*8(%rdi), %xmm0", "mov 1*8(%rdi), %xmm1"]
        );
        assert!(expand(".macro m\nmov \\j, %rax\n.irp i, 0\n.endr\n.endm\nm\n").is_err());
    }

    #[test]
    fn variadic_parameter_takes_the_remaining_arguments() {
        let source = ".macro m key, vecs:vararg\n.irp i, \\vecs\naesenc \\key, %xmm\\i\n.endr\n.endm\nm %xmm9, 0,1\n";
        assert_eq!(
            expand(source).unwrap(),
            ["aesenc %xmm9, %xmm0", "aesenc %xmm9, %xmm1"]
        );
    }

    #[test]
    fn expansion_counter_makes_the_labels_of_each_expansion_distinct() {
        let source = ".macro m\njmp .Ldone\\@\n.Ldone\\@:\n.endm\nm\nm\n";
        assert_eq!(
            expand(source).unwrap(),
            ["jmp .Ldone0", ".Ldone0:", "jmp .Ldone1", ".Ldone1:"]
        );
    }

    #[test]
    fn argument_naming_its_parameter_is_bound_to_it() {
        let source = ".macro m mem, reg, tmp\nmovdqu \\mem, \\tmp\npxor \\tmp, \\reg\n.endm\nm (%rdi), %xmm1, tmp=%xmm0\n";
        assert_eq!(
            expand(source).unwrap(),
            ["movdqu (%rdi), %xmm0", "pxor %xmm0, %xmm1"]
        );
    }

    #[test]
    fn symbol_set_to_a_register_stands_for_it_until_it_is_set_again() {
        let source = ".set KEY, %rdi\n.set TMP, KEY # alias\nmov 16(KEY), TMP\n.set KEY, %rsi\n.set N, 2\nmov N(KEY), TMP\n.if !N\nnop\n.endif\n";
        assert_eq!(
            expand(source).unwrap(),
            ["mov 16(%rdi), %rdi", "mov 2(%rsi), %rdi"]
        );
        assert!(expand(".set KEY, 8(%rdi)\n").is_err());
    }

    #[test]
    fn only_the_first_true_branch_of_a_chain_is_kept() {
        let chain = |i: u8| {
            let source = format!(
                ".set i, {i}\n.if (i == 0)\na\n.elseif (i < 2)\nb\n.elseif (i < 3)\nc\n.else\nd\n.endif\n"
            );
            expand(&source).unwrap()
        };
        assert_eq!(
            [chain(0), chain(1), chain(2), chain(3)],
            [["a"], ["b"], ["c"], ["d"]]
        );
    }

    #[test]
    fn directives_in_a_branch_not_taken_have_no_effect() {
        let source = ".set i, 1\n.if 0\n.set i, 2\n.rep 3\nnop\n.endr\n.if unknown\n.endif\n.endif\nmov x0, i\n";
        assert_eq!(expand(source).unwrap(), ["mov x0, 1"]);
    }

    #[test]
    fn unclosed_repeat_and_unknown_symbol_are_refused() {
        assert!(expand(".rep 4\nnop\n").is_err());
        assert!(expand(".rep N\nnop\n.endr\n").is_err());
        assert!(expand(".if N\n.endif\n").is_err());
        assert!(expand(".endr\n").is_err());
    }

    #[test]
    fn routine_keeps_code_and_drops_symbol_and_unwind_directives() {
        let source = ".globl f\n.type f, %function\n.text\n.balign 4\nf:\n.cfi_startproc\nsub sp, sp, #(64+0) ; .cfi_adjust_cfa_offset 64\nret ; .cfi_endproc\n.size f, .-f\n.section .note.GNU-stack,\"\",%progbits\n";
        let reduced = reduce(source).unwrap();
        assert_eq!(reduced.symbol, "f");
        assert_eq!(reduced.statements, ["sub sp, sp, #(64+0)", "ret"]);
    }

    #[test]
    fn routine_drops_the_property_note_of_the_header() {
        let source =
            ".pushsection .note.gnu.property, \"a\"\n.long 4\n.popsection\n.globl f\nf:\nret\n";
        assert_eq!(reduce(source).unwrap().statements, ["ret"]);
    }

    #[test]
    fn architecture_extension_before_the_entry_is_kept() {
        let source =
            ".globl f\n.arch armv8.4-a+sha3\nf:\neor3 v0.16b, v1.16b, v2.16b, v3.16b\nret\n";
        let reduced = reduce(source).unwrap();
        assert_eq!(reduced.statements.first().unwrap(), ".arch armv8.4-a+sha3");
    }

    #[test]
    fn alignment_inside_the_routine_is_kept() {
        let source = ".globl f\n.balign 4\nf:\nb Lend\n.balign 16\nLend:\nret\n";
        let reduced = reduce(source).unwrap();
        assert_eq!(reduced.statements, ["b 2f", ".balign 16", "2:", "ret"]);
    }

    #[test]
    fn labels_become_numbers_with_direction() {
        let source = ".globl f\nf:\nLloop:\nsubs x1, x1, #1\nbne Lloop\ncbz x0, Ldone\nb Lloop\nLdone: ret\n";
        let reduced = reduce(source).unwrap();
        assert_eq!(
            reduced.statements,
            [
                "2:",
                "subs x1, x1, #1",
                "bne 2b",
                "cbz x0, 3f",
                "b 2b",
                "3:",
                "ret"
            ]
        );
    }

    #[test]
    fn label_numbers_skip_binary_looking_values() {
        let numbers: Vec<usize> = label_numbers().take(10).collect();
        assert_eq!(numbers, [2, 3, 4, 5, 6, 7, 8, 9, 12, 13]);
    }

    #[test]
    fn data_after_the_code_is_collected_under_its_label() {
        let source = ".globl f\nf:\nadrp x1, f_constant\nret\n.section .note.GNU-stack,\"\",%progbits\n.section .rodata\n.type f_constant, %object\nf_constant:\n.quad 0x10\n.quad 2, 3\n";
        let reduced = reduce(source).unwrap();
        assert_eq!(reduced.statements, ["adrp x1, f_constant", "ret"]);
        let data = reduced.data.unwrap();
        assert_eq!(data.symbol, "f_constant");
        assert_eq!(data.words, [16, 2, 3]);
    }

    #[test]
    fn data_of_an_unread_form_is_refused() {
        let end = ".globl f\nf:\nret\n.section .note.GNU-stack,\"\",%progbits\n.section .rodata\n";
        assert!(reduce(&format!("{end}.quad 1\n")).is_err());
        assert!(reduce(&format!("{end}t:\n.byte 1\n")).is_err());
        assert!(reduce(&format!("{end}t:\n.quad 1\nu:\n.quad 2\n")).is_err());
        assert!(reduce(&format!("{end}t:\n.quad 1+1\n")).is_err());
        assert!(reduce(".globl f\nf:\nret\n.section .rodata\nt:\n.quad 1\n").is_err());
    }

    #[test]
    fn exported_label_at_the_entry_is_an_alias() {
        let reduced = reduce(".globl f\n.globl g\nf:\ng:\nret\n").unwrap();
        assert_eq!(reduced.symbol, "f");
        assert_eq!(reduced.aliases, ["g"]);
    }

    #[test]
    fn second_entry_point_is_refused() {
        assert!(reduce(".globl f\n.globl g\nf:\nret\ng:\nret\n").is_err());
    }

    #[test]
    fn vex3_is_forced_only_where_llvm_would_swap_sources() {
        assert_eq!(
            force_vex3("vpaddd ymm4, ymm4, ymm8"),
            "{vex3} vpaddd ymm4, ymm4, ymm8"
        );
        assert_eq!(
            force_vex3("vpaddd ymm4, ymm8, ymm4"),
            "vpaddd ymm4, ymm8, ymm4"
        );
        assert_eq!(
            force_vex3("vpaddd ymm4, ymm9, ymm8"),
            "vpaddd ymm4, ymm9, ymm8"
        );
        assert_eq!(force_vex3("vmovdqa ymm8, ymm1"), "vmovdqa ymm8, ymm1");
        assert_eq!(
            force_vex3("vpaddd ymm4, ymm4, [rsi + 32]"),
            "vpaddd ymm4, ymm4, [rsi + 32]"
        );
        assert_eq!(force_vex3("add rax, rbx"), "add rax, rbx");
    }
}
