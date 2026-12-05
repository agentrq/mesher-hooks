// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Go's string functions the hook relies on, giving Go 1.27's results,
//! whose Unicode tables are older than Rust's and differ from its case
//! mappings in a few letters.

use std::borrow::Cow;

/// `s` in lower case as Go's `strings.ToLower` makes it: each character on
/// its own, by its one-character mapping (Rust's `str::to_lowercase` also
/// makes a final `Σ` a `ς`, and `İ` two characters).
pub(crate) fn lower(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\u{130}' => 'i',
            c if newer(c) => c,
            c => single(c.to_lowercase()).unwrap_or(c),
        })
        .collect()
}

/// Whether `a` and `b` are equal in any case, as Go's `strings.EqualFold`
/// says: character by character, under Unicode's simple case folding.
pub(crate) fn equal_fold(a: &str, b: &str) -> bool {
    a.chars().map(fold).eq(b.chars().map(fold))
}

/// `c`'s simple case folding as Go's tables have it: the lower case of its
/// upper case, where each is one character (so `ſ`, `ς` and the Kelvin sign
/// fold as Go does), but for the letters whose folding Go's tables have and
/// Rust's case mappings do not, or the other way round.
fn fold(c: char) -> char {
    match c {
        // Go folds `ı` with neither `i` nor `I`.
        '\u{131}' => return c,
        // Go folds each with the other: one has an upper case of three
        // characters, the other of two.
        '\u{1fd3}' => return '\u{390}',
        '\u{1fe3}' => return '\u{3b0}',
        '\u{fb05}' => return '\u{fb06}',
        _ => {}
    }
    let upper = single(c.to_uppercase()).unwrap_or(c);
    if newer(upper) {
        return c;
    }
    single(upper.to_lowercase()).unwrap_or(upper)
}

/// Whether `c` is a capital letter Unicode added after Go's tables (16.0
/// and 17.0), which Go gives no case: neither it nor its small letter
/// changes.
fn newer(c: char) -> bool {
    matches!(c, '\u{a7dd}' | '\u{a7e2}' | '\u{ab6c}' | '\u{ab6d}')
        || ('\u{1df40}'..='\u{1df7f}').contains(&c)
}

/// The one character of a case mapping, or none when it makes more.
fn single(mut chars: impl Iterator<Item = char>) -> Option<char> {
    let first = chars.next();
    chars.next().map_or(first, |_| None)
}

/// `s` shortened to at most `n` bytes, on a character boundary, with `more`
/// added when it is.
pub(crate) fn cut<'a>(s: &'a str, n: usize, more: &str) -> Cow<'a, str> {
    if s.len() <= n {
        return Cow::Borrowed(s);
    }
    let mut n = n;
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    Cow::Owned(format!("{}{more}", &s[..n]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_is_one_character_each() {
        assert_eq!(lower("ABC-İΣ"), "abc-iσ");
        assert_eq!(lower("ΑΣ"), "ασ");
        // Capitals Go's tables do not have yet stay as they are.
        assert_eq!(lower("\u{a7dd}\u{1df40}Ꞔ"), "\u{a7dd}\u{1df40}ꞔ");
    }

    #[test]
    fn equal_fold_folds_simply() {
        assert!(equal_fold("AgentRQ", "agentrq"));
        assert!(equal_fold("ſ", "S"));
        assert!(equal_fold("ς", "Σ"));
        assert!(equal_fold("\u{212a}", "k"));
        assert!(equal_fold("ß", "ẞ"));
        assert!(!equal_fold("ß", "ss"));
        assert!(!equal_fold("İ", "i"));
        assert!(!equal_fold("ab", "a"));
        // Where Go's tables and Rust's case mappings part.
        assert!(!equal_fold("ı", "i"));
        assert!(!equal_fold("ı", "I"));
        assert!(equal_fold("\u{390}", "\u{1fd3}"));
        assert!(equal_fold("\u{3b0}", "\u{1fe3}"));
        assert!(equal_fold("\u{fb05}", "\u{fb06}"));
        assert!(!equal_fold("\u{a7dd}", "\u{277}"));
        assert!(!equal_fold("\u{1df40}", "\u{1df41}"));
    }

    #[test]
    fn cut_stays_on_characters() {
        assert_eq!(cut("aé", 2, "…"), "a…");
        assert_eq!(cut("abc", 3, "…"), "abc");
        assert_eq!(cut("éé", 1, ""), "");
        assert_eq!(cut("abcd", 2, ""), "ab");
    }
}
