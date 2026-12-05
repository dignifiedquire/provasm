//! Integer expressions of assembler directives.

use std::collections::HashMap;

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Returns `statement` with each symbol replaced by its value.
pub(super) fn resolve(statement: &str, symbols: &HashMap<String, i64>) -> String {
    if symbols.is_empty() {
        return statement.to_owned();
    }
    let mut resolved = String::new();
    let mut word = String::new();
    for c in statement.chars().chain([' ']) {
        if is_name_char(c) {
            word.push(c);
            continue;
        }
        match symbols.get(&word) {
            Some(value) => resolved.push_str(&value.to_string()),
            None => resolved.push_str(&word),
        }
        word.clear();
        resolved.push(c);
    }
    resolved.pop();
    resolved
}

/// Returns the value of `expression`, with -1 for a true comparison as in the GNU assembler.
/// Returns `statement` with each whole word of `registers` replaced by its register.
pub(super) fn rename(statement: &str, registers: &HashMap<String, String>) -> String {
    if registers.is_empty() {
        return statement.to_owned();
    }
    let mut renamed = String::new();
    let mut word = String::new();
    for c in statement.chars().chain([' ']) {
        if is_name_char(c) {
            word.push(c);
            continue;
        }
        match registers.get(&word) {
            Some(register) => renamed.push_str(register),
            None => renamed.push_str(&word),
        }
        word.clear();
        renamed.push(c);
    }
    renamed.pop();
    renamed
}

pub(super) fn value(expression: &str, symbols: &HashMap<String, i64>) -> Option<i64> {
    let mut tokens = Vec::new();
    let mut chars = expression.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_whitespace() {
            continue;
        }
        let mut token = String::from(c);
        if is_name_char(c) {
            while let Some(next) = chars.next_if(|next| is_name_char(*next)) {
                token.push(next);
            }
        } else if matches!(c, '=' | '!' | '<' | '>') && chars.next_if_eq(&'=').is_some() {
            token.push('=');
        }
        tokens.push(token);
    }
    let mut parser = Parser {
        tokens: &tokens,
        symbols,
    };
    let value = parser.comparison()?;
    parser.tokens.is_empty().then_some(value)
}

struct Parser<'a> {
    tokens: &'a [String],
    symbols: &'a HashMap<String, i64>,
}

impl Parser<'_> {
    fn next_if(&mut self, expected: &[&str]) -> Option<String> {
        let (first, rest) = self.tokens.split_first()?;
        let found = expected.contains(&first.as_str()).then(|| first.clone())?;
        self.tokens = rest;
        Some(found)
    }

    fn comparison(&mut self) -> Option<i64> {
        let left = self.sum()?;
        let Some(operator) = self.next_if(&["==", "!=", "<", ">", "<=", ">="]) else {
            return Some(left);
        };
        let right = self.sum()?;
        let is_true = match operator.as_str() {
            "==" => left == right,
            "!=" => left != right,
            "<" => left < right,
            ">" => left > right,
            "<=" => left <= right,
            _ => left >= right,
        };
        Some(-i64::from(is_true))
    }

    fn sum(&mut self) -> Option<i64> {
        let mut value = self.product()?;
        while let Some(operator) = self.next_if(&["+", "-"]) {
            let right = self.product()?;
            value = match operator.as_str() {
                "+" => value.checked_add(right)?,
                _ => value.checked_sub(right)?,
            };
        }
        Some(value)
    }

    fn product(&mut self) -> Option<i64> {
        let mut value = self.atom()?;
        while let Some(operator) = self.next_if(&["*", "/", "%"]) {
            let right = self.atom()?;
            value = match operator.as_str() {
                "*" => value.checked_mul(right)?,
                "/" => value.checked_div(right)?,
                _ => value.checked_rem(right)?,
            };
        }
        Some(value)
    }

    fn atom(&mut self) -> Option<i64> {
        let (first, rest) = self.tokens.split_first()?;
        self.tokens = rest;
        match first.as_str() {
            "(" => {
                let value = self.comparison()?;
                self.next_if(&[")"]).map(|_| value)
            }
            "-" => self.atom()?.checked_neg(),
            "!" => Some(i64::from(self.atom()? == 0)),
            token => match token.strip_prefix("0x") {
                Some(hex) => i64::from_str_radix(hex, 16).ok(),
                None => token
                    .parse()
                    .ok()
                    .or_else(|| self.symbols.get(token).copied()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symbols() -> HashMap<String, i64> {
        HashMap::from([("I".to_owned(), 9), ("K".to_owned(), 16)])
    }

    #[test]
    fn arithmetic_follows_the_usual_precedence() {
        let value = |expression| value(expression, &symbols());
        assert_eq!(value("1 + 2 * 3"), Some(7));
        assert_eq!(value("(1 + 2) * 3"), Some(9));
        assert_eq!(value("(I+1)"), Some(10));
        assert_eq!(value("K-1"), Some(15));
        assert_eq!(value("0x10 / 3 - -1"), Some(6));
    }

    #[test]
    fn true_comparison_is_minus_one() {
        let value = |expression| value(expression, &symbols());
        assert_eq!(value("((1 + 8) % 8 == 1)"), Some(-1));
        assert_eq!(value("(I< 9)"), Some(0));
        assert_eq!(value("I != 0"), Some(-1));
        assert_eq!(value("I >= 9"), Some(-1));
    }

    #[test]
    fn unknown_symbol_or_malformed_expression_has_no_value() {
        let value = |expression| value(expression, &symbols());
        assert_eq!(value("J + 1"), None);
        assert_eq!(value("(1 + 2"), None);
        assert_eq!(value("1 2"), None);
        assert_eq!(value("1 / 0"), None);
        assert_eq!(value(""), None);
    }

    #[test]
    fn symbols_in_a_statement_are_replaced_as_whole_words() {
        let resolved = resolve("mov rax, [rdi+8*I]", &symbols());
        assert_eq!(resolved, "mov rax, [rdi+8*9]");
        assert_eq!(resolve("mov KI, I", &symbols()), "mov KI, 9");
    }
}
