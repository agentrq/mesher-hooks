// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Shell-style globs as Go's `path.Match` reads them: `*` is any run of
//! characters but `/`, `?` one character but `/`, `[a-z]` and `[^a-z]` a
//! class of characters, `\` makes the next one literal. A malformed pattern
//! matches nothing.

/// One piece of a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// `*`.
    Star,
    /// `?`.
    One,
    /// A character as is.
    Literal(char),
    /// `[...]`: whether it is negated, and its ranges.
    Class(bool, Vec<(char, char)>),
}

/// Whether `name` matches `pattern`, as Go's `path.Match` says.
#[must_use]
pub(crate) fn matches(pattern: &str, name: &str) -> bool {
    let Some(tokens) = parse(pattern) else {
        return false;
    };
    let name: Vec<char> = name.chars().collect();
    // memo[t * (n + 1) + c]: whether tokens[t..] match name[c..].
    let mut memo = vec![None; (tokens.len() + 1) * (name.len() + 1)];
    match_from(&tokens, &name, 0, 0, &mut memo)
}

fn match_from(
    tokens: &[Token],
    name: &[char],
    t: usize,
    c: usize,
    memo: &mut [Option<bool>],
) -> bool {
    let key = t * (name.len() + 1) + c;
    if let Some(known) = memo[key] {
        return known;
    }
    let found = match tokens.get(t) {
        None => c == name.len(),
        Some(Token::Star) => {
            match_from(tokens, name, t + 1, c, memo)
                || (name.get(c).is_some_and(|&ch| ch != '/')
                    && match_from(tokens, name, t, c + 1, memo))
        }
        Some(token) => {
            name.get(c).is_some_and(|&ch| single(token, ch))
                && match_from(tokens, name, t + 1, c + 1, memo)
        }
    };
    memo[key] = Some(found);
    found
}

/// Whether the one-character `token` matches `ch`.
fn single(token: &Token, ch: char) -> bool {
    match token {
        // `match_from` takes a star itself.
        Token::One | Token::Star => ch != '/',
        Token::Literal(literal) => *literal == ch,
        Token::Class(negated, ranges) => {
            ch != '/' && ranges.iter().any(|&(lo, hi)| lo <= ch && ch <= hi) != *negated
        }
    }
}

/// The pieces of `pattern`; nothing when it is malformed.
fn parse(pattern: &str) -> Option<Vec<Token>> {
    let mut chars = pattern.chars().peekable();
    let mut tokens = Vec::new();
    while let Some(ch) = chars.next() {
        tokens.push(match ch {
            '*' => Token::Star,
            '?' => Token::One,
            '\\' => Token::Literal(chars.next()?),
            '[' => {
                let negated = chars.next_if_eq(&'^').is_some();
                let mut ranges = Vec::new();
                loop {
                    if !ranges.is_empty() && chars.next_if_eq(&']').is_some() {
                        break;
                    }
                    let lo = class_char(&mut chars)?;
                    // A range from high to low is no error: it holds nothing.
                    let hi = if chars.next_if_eq(&'-').is_some() {
                        class_char(&mut chars)?
                    } else {
                        lo
                    };
                    ranges.push((lo, hi));
                }
                Token::Class(negated, ranges)
            }
            other => Token::Literal(other),
        });
    }
    Some(tokens)
}

/// One character of a class, `\` escaping it; nothing for a bare `-` or `]`
/// or the pattern's end.
fn class_char(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<char> {
    match chars.next()? {
        '-' | ']' => None,
        '\\' => chars.next(),
        ch => Some(ch),
    }
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn globs_match_as_go_path_match_does() {
        for (pattern, name, want) in [
            ("main", "main", true),
            ("main", "mainline", false),
            ("release/*", "release/1.2", true),
            ("release/*", "release/1/2", false),
            ("release/*", "release/", true),
            ("*", "", true),
            ("*", "a/b", false),
            ("*/*", "a/b", true),
            ("a*b*c", "axxbyyc", true),
            ("a*b*c", "axxbyy", false),
            // Many stars on a name that does not match: each state once.
            ("*a*a*a*a*a*b", &"a".repeat(64), false),
            ("a?c", "abc", true),
            ("a?c", "a/c", false),
            ("a?c", "ac", false),
            ("[a-c]x", "bx", true),
            ("[a-c]x", "dx", false),
            ("[^a-c]x", "dx", true),
            ("[^a-c]x", "ax", false),
            ("[^a]", "/", false),
            ("[z-a]", "a", false),
            ("[^z-a]x", "bx", true),
            ("[ab]", "b", true),
            ("[\\]]", "]", true),
            ("[x\\-]", "-", true),
            ("\\*", "*", true),
            ("\\*", "a", false),
            ("é*", "équipe", true),
            ("agentrq/*", "agentrq/agentrq", true),
        ] {
            assert_eq!(matches(pattern, name), want, "{pattern} ~ {name}");
        }
    }

    #[test]
    fn a_malformed_pattern_matches_nothing() {
        for pattern in ["[", "[]", "[a", "[a-", "[-a]", "\\", "[\\", "a[b"] {
            assert!(!matches(pattern, "a"), "{pattern}");
            assert!(!matches(pattern, pattern), "{pattern}");
        }
    }
}
