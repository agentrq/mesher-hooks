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

/// A struct with a Go int and a slice of structs.
#[derive(Debug, Default)]
struct Outer {
    n: i64,
    items: Slice<Any>,
}

impl Fields for Outer {
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool {
        match name {
            "N" => d.int(&mut self.n),
            "ITEMS" => d.slice(&mut self.items, Decoder::object),
            _ => return false,
        }
        true
    }
}

#[test]
fn decodes_ints_as_go_does() {
    for (value, want) in [
        ("7", 7),
        ("-0", 0),
        ("9223372036854775807", i64::MAX),
        ("-9223372036854775808", i64::MIN),
    ] {
        let (outer, ok) = unmarshal::<Outer>(&format!(r#"{{"n":{value}}}"#));
        assert!(ok, "{value}");
        assert_eq!(outer.n, want, "{value}");
    }
    // null leaves it; anything else is an error and leaves it too.
    let (outer, ok) = unmarshal::<Outer>(r#"{"n":3,"n":null}"#);
    assert!(ok);
    assert_eq!(outer.n, 3);
    for value in [
        "9223372036854775808",
        "1.0",
        "1e2",
        "-0.0",
        r#""1""#,
        "true",
        "[]",
        "{}",
    ] {
        let (outer, ok) = unmarshal::<Outer>(&format!(r#"{{"n":3,"n":{value}}}"#));
        assert!(!ok, "{value}");
        assert_eq!(outer.n, 3, "{value}");
    }
}

#[test]
fn decodes_slices_into_what_an_earlier_one_left() {
    let s = |outer: &Outer| -> Vec<(String, String)> {
        outer
            .items
            .as_slice()
            .iter()
            .map(|a| (a.s.clone(), a.id.clone()))
            .collect()
    };
    let pair = |s: &str, id: &str| (s.to_owned(), id.to_owned());
    // A later array decodes into the elements an earlier one left: a null
    // element keeps one, an object merges into it, past its length too.
    let (outer, ok) = unmarshal::<Outer>(
        r#"{"items":[{"s":"a","id":"1"},{"s":"b"},{"s":"c"}],"items":[null,{"id":"2"}],
            "Items":[{"s":"x"},null,null]}"#,
    );
    assert!(ok);
    assert_eq!(s(&outer), [pair("x", "1"), pair("b", "2"), pair("c", "")]);
    // An empty array, or null, forgets them.
    for empty in ["[]", "null"] {
        let json = format!(r#"{{"items":[{{"s":"a"}}],"items":{empty},"items":[null]}}"#);
        let (outer, ok) = unmarshal::<Outer>(&json);
        assert!(ok, "{empty}");
        assert_eq!(s(&outer), [pair("", "")], "{empty}");
    }
    // An element of the wrong type is an error, and is still an element.
    let (outer, ok) = unmarshal::<Outer>(r#"{"items":[1,{"s":"a"}]}"#);
    assert!(!ok);
    assert_eq!(s(&outer), [pair("", ""), pair("a", "")]);
    assert!(!unmarshal::<Outer>(r#"{"items":{}}"#).1);
    assert!(Slice::<Any>::default().as_slice().is_empty());
}

#[test]
fn decodes_any_value() {
    let mut s = String::new();
    assert!(decode(r#" "aé" "#, |d| d.string(&mut s)));
    assert_eq!(s, "aé");
    assert!(decode("null", |d| d.string(&mut s)));
    assert_eq!(s, "aé");
    assert!(!decode("{}", |d| d.string(&mut s)));
    assert!(!decode("", |d| d.string(&mut s)));
    assert!(!decode(r#""a" "b""#, |d| d.string(&mut s)));
}

#[test]
fn a_lenient_read_fails_nothing() {
    let mut s = String::from("kept");
    assert!(decode("{}", |d| d.lenient(|d| d.string(&mut s))));
    assert_eq!(s, "kept");
    assert!(decode(r#" "b" "#, |d| d.lenient(|d| d.string(&mut s))));
    assert_eq!(s, "b");
    // A failure before it still counts.
    let mut items = Strings::default();
    let mut first = true;
    assert!(!decode(r#"[{}, "c"]"#, |d| {
        d.slice(&mut items, |d, s| {
            if std::mem::take(&mut first) {
                d.string(s);
            } else {
                d.lenient(|d| d.string(s));
            }
        });
    }));
    assert_eq!(items.as_slice(), ["", "c"]);
}

/// What [`Outer`] reads, nested in itself.
static OUTER: Shape = Shape::Struct(&[
    ("N", Shape::Int),
    ("S", Shape::String),
    ("RAW", Shape::Raw),
    ("ITEMS", Shape::Slice(&OUTER)),
]);

#[test]
fn checks_shapes_as_go_decodes_them() {
    let check = |json: &str| decode(json, |d| d.check(&OUTER));
    for json in [
        "null",
        "{}",
        r#"{"n":1,"N":null,"s":"a","S":null,"raw":{"x":[1,true]},"items":null,"unknown":[{"n":"x"}]}"#,
        r#"{"items":[null,{},{"items":[{"n":-5,"items":[]}]}]}"#,
        r#"{ "items" : [ { "s" : "a" } , { "ſ" : "b" } ] , "n" : 2 }"#,
    ] {
        assert!(check(json), "{json}");
    }
    for json in [
        "[]",
        "1",
        r#"{"n":1.5}"#,
        r#"{"n":"1"}"#,
        r#"{"s":1}"#,
        r#"{"items":{}}"#,
        r#"{"items":[1]}"#,
        r#"{"items":[{"items":[{"s":[]}]}]}"#,
        r#"{"ſ":1}"#,
    ] {
        assert!(!check(json), "{json}");
    }
    // Deeper than the stack would take, were it read by recursion.
    let depth = MAX_DEPTH / 2 - 1;
    let deep = |inner: &str| {
        format!(
            "{}{inner}{}",
            r#"{"items":["#.repeat(depth),
            "]}".repeat(depth)
        )
    };
    assert!(check(&deep(r#"{"n":1}"#)));
    assert!(!check(&deep(r#"{"n":true}"#)));
    // What follows a checked value is still decoded.
    let mut s = String::new();
    let ok = decode(r#"[{"n":"x"},"after"]"#, |d| {
        d.at += 1;
        d.check(&OUTER);
        d.at += 1;
        d.string(&mut s);
    });
    assert!(!ok);
    assert_eq!(s, "after");
}
