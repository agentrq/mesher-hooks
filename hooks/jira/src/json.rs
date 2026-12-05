// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Go's `encoding/json` rules for decoding into a struct, for serde's
//! `deserialize_with`: a missing field or `null` is the zero value, a value
//! of the wrong type fails the whole decoding, and a struct is read only from
//! an object (serde would also read one from an array).

use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, Unexpected, Visitor};

/// A Go struct read from JSON: from an object, or none from `null`.
struct Object<T>(Option<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        input
            .deserialize_any(ObjectVisitor(PhantomData))
            .map(Object)
    }
}

/// Reads an [`Object`].
struct ObjectVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
    type Value = Option<T>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("an object or null")
    }

    fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        T::deserialize(MapAccessDeserializer::new(map)).map(Some)
    }
}

/// Reads a Go integer (`int`, `int64`): an integer literal, or 0 from `null`.
struct Int;

impl Visitor<'_> for Int {
    type Value = i64;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("an integer or null")
    }

    fn visit_unit<E: Error>(self) -> Result<i64, E> {
        Ok(0)
    }

    fn visit_i64<E: Error>(self, value: i64) -> Result<i64, E> {
        Ok(value)
    }

    fn visit_u64<E: Error>(self, value: u64) -> Result<i64, E> {
        i64::try_from(value).map_err(|_| E::invalid_value(Unexpected::Unsigned(value), &self))
    }

    /// `serde_json` reads the integer literal `-0` as the float -0.0, which Go
    /// takes as 0. (It cannot tell `-0.0` from it, which Go refuses.)
    fn visit_f64<E: Error>(self, value: f64) -> Result<i64, E> {
        if value.to_bits() == (-0.0f64).to_bits() {
            Ok(0)
        } else {
            Err(E::invalid_type(Unexpected::Float(value), &self))
        }
    }
}

/// A Go `string` field.
pub(crate) fn string<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    Option::<String>::deserialize(input).map(Option::unwrap_or_default)
}

/// A Go `[]string` field; a `null` item is "".
pub(crate) fn strings<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<String>, D::Error> {
    Option::<Vec<Option<String>>>::deserialize(input).map(|items| {
        items
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect()
    })
}

/// A Go `int` or `int64` field.
pub(crate) fn int<'de, D: Deserializer<'de>>(input: D) -> Result<i64, D::Error> {
    input.deserialize_any(Int)
}

/// A Go `*struct` field.
pub(crate) fn object<'de, D, T>(input: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Object::deserialize(input).map(|object| object.0)
}

/// A Go `struct` field (not a pointer): `null` is the zero struct.
pub(crate) fn object_or_default<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    object(input).map(Option::unwrap_or_default)
}

/// A Go `[]struct` field; a `null` item is the zero struct.
pub(crate) fn objects<'de, D, T>(input: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Option::<Vec<Object<T>>>::deserialize(input).map(|items| {
        items
            .unwrap_or_default()
            .into_iter()
            .map(|item| item.0.unwrap_or_default())
            .collect()
    })
}

/// The length of a Go `[]json.RawMessage` field: an array of anything.
pub(crate) fn count<'de, D: Deserializer<'de>>(input: D) -> Result<usize, D::Error> {
    Option::<Vec<IgnoredAny>>::deserialize(input).map(|items| items.map_or(0, |items| items.len()))
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::{Value, from_str, json};

    #[derive(Debug, Default, PartialEq, Deserialize)]
    #[serde(default)]
    struct Inner {
        #[serde(deserialize_with = "super::string")]
        s: String,
    }

    #[derive(Debug, Default, PartialEq, Deserialize)]
    #[serde(default)]
    struct Outer {
        #[serde(deserialize_with = "super::string")]
        s: String,
        #[serde(deserialize_with = "super::strings")]
        list: Vec<String>,
        #[serde(deserialize_with = "super::int")]
        n: i64,
        #[serde(deserialize_with = "super::object")]
        pointer: Option<Inner>,
        #[serde(deserialize_with = "super::object_or_default")]
        value: Inner,
        #[serde(deserialize_with = "super::objects")]
        items: Vec<Inner>,
        #[serde(deserialize_with = "super::count")]
        raw: usize,
    }

    fn read(json: &str) -> Result<Outer, String> {
        super::object_or_default::<_, Outer>(&mut serde_json::Deserializer::from_str(json))
            .map_err(|e| e.to_string())
    }

    #[test]
    fn null_and_missing_are_zero() {
        assert_eq!(read("null"), Ok(Outer::default()));
        assert_eq!(read("{}"), Ok(Outer::default()));
        let all_null = r#"{"s":null,"list":null,"n":null,"pointer":null,"value":null,"items":null,"raw":null}"#;
        assert_eq!(read(all_null), Ok(Outer::default()));
    }

    #[test]
    fn values_are_read() {
        let outer = read(
            r#"{"s":"a","list":["x",null],"n":-7,"pointer":{"s":"p"},"value":{"s":"v"},
                "items":[{"s":"i"},null],"raw":[1,null,{}],"unknown":[1]}"#,
        )
        .unwrap();
        let inner = |s: &str| Inner { s: s.to_owned() };
        assert_eq!(
            outer,
            Outer {
                s: "a".into(),
                list: vec!["x".into(), String::new()],
                n: -7,
                pointer: Some(inner("p")),
                value: inner("v"),
                items: vec![inner("i"), Inner::default()],
                raw: 3,
            }
        );
        assert_eq!(read(r#"{"n":9223372036854775807}"#).unwrap().n, i64::MAX);
        assert_eq!(read(r#"{"n":-0}"#).unwrap().n, 0);
    }

    #[test]
    fn a_wrong_type_fails_it_all() {
        for json in [
            r#"{"s":1}"#,
            r#"{"list":"x"}"#,
            r#"{"list":[1]}"#,
            r#"{"n":"1"}"#,
            r#"{"n":1.5}"#,
            r#"{"n":1e2}"#,
            r#"{"items":[[]]}"#,
            r#"{"raw":{}}"#,
            "[]",
        ] {
            assert!(read(json).is_err(), "{json} was read");
        }
        let error = read(r#"{"pointer":["s"]}"#).unwrap_err();
        assert!(error.contains("expected an object or null"), "{error}");
        let error = read(r#"{"n":9223372036854775808}"#).unwrap_err();
        assert!(error.contains("expected an integer or null"), "{error}");
        let error = read(r#"{"n":true}"#).unwrap_err();
        assert!(error.contains("expected an integer or null"), "{error}");
    }

    #[test]
    fn a_value_reads_like_text() {
        let value: Value = from_str(r#"{"s":"a","n":2}"#).unwrap();
        let outer: Option<Outer> = super::object(&value).unwrap();
        assert_eq!(outer.map(|o| (o.s, o.n)), Some(("a".into(), 2)));
        assert_eq!(super::int(&json!(null)).unwrap(), 0);
    }
}
