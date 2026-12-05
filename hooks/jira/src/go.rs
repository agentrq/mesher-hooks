// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Go's string functions the hook relies on, giving Go's results.

use std::borrow::Cow;

/// `s` in lower case as Go's `strings.ToLower` makes it: each character on
/// its own, by its one-character mapping (Rust's `str::to_lowercase` also
/// makes a final `Σ` a `ς`, and `İ` two characters).
pub(crate) fn lower(s: &str) -> String {
    s.chars()
        .flat_map(|c| if c == '\u{130}' { 'i' } else { c }.to_lowercase())
        .collect()
}

/// Whether `a` and `b` are equal in any case, as Go's `strings.EqualFold`
/// says: character by character, under Unicode's simple case folding.
pub(crate) fn equal_fold(a: &str, b: &str) -> bool {
    a.chars().map(fold).eq(b.chars().map(fold))
}

/// `c`'s simple case folding: the lower case of its upper case, where each
/// is one character (so `ſ`, `ς` and the Kelvin sign fold as Go does).
fn fold(c: char) -> char {
    let upper = single(c.to_uppercase()).unwrap_or(c);
    single(upper.to_lowercase()).unwrap_or(upper)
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
    }

    #[test]
    fn cut_stays_on_characters() {
        assert_eq!(cut("aé", 2, "…"), "a…");
        assert_eq!(cut("abc", 3, "…"), "abc");
        assert_eq!(cut("éé", 1, ""), "");
        assert_eq!(cut("abcd", 2, ""), "ab");
    }
}
