// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Go's `%q` of a string (`strconv.Quote`): in double quotes, with `"` and
//! `\` backslashed, and every rune Go does not call printable escaped.

use std::fmt::Write as _;

use crate::printable::{ASTRAL, BMP};

/// `text` as Go's `%q` writes it.
pub(crate) fn quote(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => {
                quoted.push('\\');
                quoted.push(c);
            }
            c if printable(c) => quoted.push(c),
            '\u{7}' => quoted.push_str("\\a"),
            '\u{8}' => quoted.push_str("\\b"),
            '\u{c}' => quoted.push_str("\\f"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            '\u{b}' => quoted.push_str("\\v"),
            '\0'..='\u{1f}' | '\u{7f}' => {
                let _ = write!(quoted, "\\x{:02x}", u32::from(c));
            }
            '\u{80}'..='\u{ffff}' => {
                let _ = write!(quoted, "\\u{:04x}", u32::from(c));
            }
            _ => {
                let _ = write!(quoted, "\\U{:08x}", u32::from(c));
            }
        }
    }
    quoted.push('"');
    quoted
}

/// Whether Go's `strconv.IsPrint` calls `c` printable.
fn printable(c: char) -> bool {
    let rune = u32::from(c);
    if rune < 0x80 {
        return (0x20..0x7f).contains(&rune);
    }
    match u16::try_from(rune) {
        Ok(rune) => within(BMP, rune),
        Err(_) => within(ASTRAL, rune),
    }
}

/// Whether one of `runs`, in order, holds `c`.
fn within<T: Ord + Copy>(runs: &[(T, T)], c: T) -> bool {
    let next = runs.partition_point(|&(_, last)| last < c);
    runs.get(next).is_some_and(|&(first, _)| first <= c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_as_go_does() {
        // What Go 1.27's strconv.Quote gives.
        assert_eq!(quote(""), r#""""#);
        assert_eq!(
            quote("a\"b\\c\n\u{1}\u{7f}\u{a0}\u{200b}😀\u{e000}\u{378}é\u{2028} \u{ad}"),
            r#""a\"b\\c\n\x01\x7f\u00a0\u200b😀\ue000\u0378é\u2028 \u00ad""#
        );
        assert_eq!(
            quote("\u{7}\u{8}\u{c}\r\t\u{b}\u{1f}\u{85}\u{fffd}\u{61c}\u{f0000}\u{1fffe}\u{3000}"),
            r#""\a\b\f\r\t\v\x1f\u0085�\u061c\U000f0000\U0001fffe\u3000""#
        );
    }

    #[test]
    fn knows_the_printable_runes() {
        for c in [
            'a',
            ' ',
            '~',
            '¡',
            'ͷ',
            '\u{fffd}',
            '𐀀',
            '\u{1f600}',
            '\u{3134a}',
        ] {
            assert!(printable(c), "{c:?}");
        }
        for c in [
            '\0',
            '\u{7f}',
            '\u{80}',
            '\u{a0}',
            '\u{ad}',
            '\u{ffff}',
            '\u{10ffff}',
        ] {
            assert!(!printable(c), "{c:?}");
        }
    }
}
