// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Every string field of a test struct, by folded name.
#[derive(Debug, Default)]
struct Any {
    s: String,
    id: String,
    raw: String,
    list: Strings,
}

impl Fields for Any {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "S" => d.string(&mut self.s),
            "ID" => d.id(&mut self.id),
            "RAW" => d.raw(&mut self.raw),
            "LIST" => d.strings(&mut self.list),
            _ => return false,
        }
        true
    }
}

#[test]
fn checks_syntax_as_go_does() {
    for json in [
        "{}",
        " \t\r\n{ } ",
        "null",
        "true",
        "false",
        "0",
        "-0",
        "1.5e3",
        "1E+5",
        "-0.0e-00",
        r#""\"\\\/\b\f\n\r\t\u00aF""#,
        "\"\u{7f}\u{fffd}\"",
        r#"[1, "a", true, false, null, {}, [], {"a": [{"b": {}}]}]"#,
        r#"{"a": 1, "b": [ ], "c": { "d" : "e" }}"#,
    ] {
        assert!(valid(json), "{json}");
    }
    for json in [
        "",
        "   ",
        "\u{c}{}",
        "\u{a0}{}",
        "\u{feff}{}",
        "{} x",
        "{}}",
        "x",
        "tru",
        "nulL",
        "-",
        "01",
        "-01",
        "1.",
        ".5",
        "1e",
        "1e+",
        "+1",
        r#""a"#,
        "\"a\tb\"",
        "\"\0\"",
        r#""\x""#,
        r#""\u12G4""#,
        r#""\u12"#,
        "[1,]",
        "[1 2]",
        "[",
        "{,}",
        r#"{"a":1,}"#,
        r#"{"a" 1}"#,
        "{a:1}",
        r#"{"a":}"#,
        r#"{"a":1 "b":2}"#,
        r#"{"a":1]"#,
    ] {
        assert!(!valid(json), "{json}");
    }
}

#[test]
fn nests_at_most_10000_deep() {
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    assert!(valid(&nested(MAX_DEPTH)));
    assert!(!valid(&nested(MAX_DEPTH + 1)));
    let deep = format!(r#"{{"s":"a","x":{},"id":1}}"#, nested(MAX_DEPTH - 1));
    let (any, ok) = unmarshal::<Any>(&deep);
    assert!(ok);
    assert_eq!((any.s.as_str(), any.id.as_str()), ("a", "1"));
}

#[test]
fn reads_bytes_that_are_not_utf8_as_go_does() {
    assert!(matches!(lossy(b"ok"), Cow::Borrowed("ok")));
    assert_eq!(
        lossy(b"a\xffb\xe2\x82c\xf0\x9f\x98"),
        "a\u{fffd}b\u{fffd}\u{fffd}c\u{fffd}\u{fffd}\u{fffd}"
    );
}

#[test]
fn undoes_escapes_as_go_does() {
    assert_eq!(unquote("plain"), "plain");
    assert_eq!(
        unquote(r#"\"\\\/\b\f\n\r\t\u0041\u00e9"#),
        "\"\\/\u{8}\u{c}\n\r\t\u{41}é"
    );
    assert_eq!(unquote(r"\ud83d\ude00!"), "😀!");
    // A lone or misplaced surrogate is U+FFFD; what follows it is read anew.
    assert_eq!(
        unquote(r"\ud800\ud800\udc00\udc00\ud800x\ud800\u0041"),
        "\u{fffd}\u{10000}\u{fffd}\u{fffd}x\u{fffd}A"
    );
}

#[test]
fn folds_names_as_go_does() {
    assert_eq!(fold("web_Url").as_deref(), Some("WEB_URL"));
    assert_eq!(fold("ſlug\u{212a}").as_deref(), Some("SLUGK"));
    assert_eq!(fold("İd"), None);
    assert_eq!(fold("ıd"), None);
}

#[test]
fn decodes_values_as_go_does() {
    let json = r#"{"S":"a","s":null,"ID":"x","id":-1.5E+3,"RAW":{"a": [1, "]"]},"unknown":{"s":"b"},"List":["a","b"]}"#;
    let (any, ok) = unmarshal::<Any>(json);
    assert!(ok);
    assert_eq!(any.s, "a");
    assert_eq!(any.id, "-1.5E+3");
    assert_eq!(any.raw, r#"{"a": [1, "]"]}"#);
    assert_eq!(any.list.as_slice(), ["a", "b"]);

    // An id keeps what it had for a value that is neither string nor number.
    for value in ["true", "false", "{}", r#"["1"]"#] {
        let (any, ok) = unmarshal::<Any>(&format!(r#"{{"id":"x","id":{value}}}"#));
        assert!(ok);
        assert_eq!(any.id, "x", "{value}");
    }
    let (any, _) = unmarshal::<Any>(r#"{"id":"x","id":null}"#);
    assert_eq!(any.id, "");

    // A value of the wrong type is an error, and the rest is still read.
    for json in [
        r#"{"s":1,"id":"y"}"#,
        r#"{"s":[1, {"a": "b"}],"id":"y"}"#,
        r#"{"s":{"a":"b"},"id":"y"}"#,
        r#"{"list":{},"id":"y"}"#,
        r#"{"list":[1],"id":"y"}"#,
    ] {
        let (any, ok) = unmarshal::<Any>(json);
        assert!(!ok, "{json}");
        assert_eq!(any.id, "y", "{json}");
    }
    for json in ["[]", "1", r#""s""#, "true"] {
        assert!(!unmarshal::<Any>(json).1, "{json}");
    }
    let (any, ok) = unmarshal::<Any>("null");
    assert!(ok);
    assert_eq!(any.s, "");
    let (any, ok) = unmarshal::<Any>("{,}");
    assert!(!ok);
    assert_eq!(any.s, "");
}
