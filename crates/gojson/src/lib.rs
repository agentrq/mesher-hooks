// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Go's `json.Unmarshal` into a struct, as Go 1.27 does it, for a hook to
//! read a body exactly as the Go hook it was ported from did:
//!
//! - a byte that is not part of valid UTF-8, and a `\u` escape of a lone
//!   surrogate, read as U+FFFD;
//! - a key names a field in any case (`ACTION` is `action`, `ſ` is `s`), and
//!   a later key wins over an earlier one;
//! - an object decodes into what an earlier key of the same name left, so
//!   their fields merge, and an array into the elements an earlier one left;
//!   `null` leaves a value as it was, and makes a pointer or slice nil;
//! - a value of the wrong type is an error, but the rest is still decoded;
//! - containers nest at most 10000 deep.
//!
//! A struct is a type that implements [`Fields`]; [`unmarshal`] decodes one.

use std::borrow::Cow;

/// The deepest Go's decoder nests objects and arrays.
pub const MAX_DEPTH: usize = 10_000;

/// A Go struct that JSON decodes into.
pub trait Fields {
    /// Decodes the value at `d` into the field whose name folds to `name`
    /// (upper case: [`fold`]); false when there is no such field.
    fn field(&mut self, name: &str, d: &mut Decoder<'_>) -> bool;
}

/// A Go slice, with the elements past its length that a longer earlier
/// value left in its backing array: Go decodes a later value into them.
#[derive(Debug)]
pub struct Slice<T> {
    items: Vec<T>,
    len: usize,
}

impl<T> Default for Slice<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            len: 0,
        }
    }
}

impl<T> Slice<T> {
    /// The elements.
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.items[..self.len]
    }
}

/// A Go `[]string`.
pub type Strings = Slice<String>;

/// The shape of a Go value, for [`Decoder::check`] to tell whether a value
/// decodes into it without keeping it.
#[derive(Debug)]
pub enum Shape {
    /// A `string`.
    String,
    /// An `int` or `int64`.
    Int,
    /// A `json.RawMessage`: any value.
    Raw,
    /// A struct, or a pointer to one: its fields by folded name.
    Struct(&'static [(&'static str, Shape)]),
    /// A slice of the shape.
    Slice(&'static Shape),
}

/// `bytes` as text the way Go's decoder reads it: each byte that is not part
/// of valid UTF-8 becomes U+FFFD. One outside a string is still not JSON.
#[must_use]
pub fn lossy(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Cow::Borrowed(text);
    }
    let mut text = String::with_capacity(bytes.len() + 8);
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        for _ in chunk.invalid() {
            text.push(char::REPLACEMENT_CHARACTER);
        }
    }
    Cow::Owned(text)
}

/// `json` decoded into a `T` as Go's `json.Unmarshal` does it, and whether
/// Go would have returned no error. Not JSON at all decodes nothing.
#[must_use]
pub fn unmarshal<T: Fields + Default>(json: &str) -> (T, bool) {
    let mut value = T::default();
    let ok = decode(json, |d| d.object(&mut value));
    (value, ok)
}

/// Runs `read` on the value `json` holds, such as [`Decoder::string`] for
/// Go's `json.Unmarshal` into a string, and says whether Go would have
/// returned no error. Not JSON at all reads nothing.
pub fn decode(json: &str, read: impl FnOnce(&mut Decoder<'_>)) -> bool {
    if !valid(json) {
        return false;
    }
    let mut d = Decoder {
        text: json,
        at: 0,
        failed: false,
    };
    read(&mut d);
    !d.failed
}

/// `key` folded as Go folds a JSON name to find its field: ASCII letters
/// upper case, `ſ` as `S` and the Kelvin sign as `K`; nothing when another
/// rune leaves it no field's name, all of which are ASCII.
#[must_use]
pub fn fold(key: &str) -> Option<String> {
    key.chars()
        .map(|c| match c {
            '\u{17f}' => Some('S'),
            '\u{212a}' => Some('K'),
            c if c.is_ascii() => Some(c.to_ascii_uppercase()),
            _ => None,
        })
        .collect()
}

/// Whether `text` is one JSON value, as Go's scanner checks it.
fn valid(text: &str) -> bool {
    let mut s = Scanner {
        bytes: text.as_bytes(),
        at: 0,
    };
    // The closing byte of each open container.
    let mut open: Vec<u8> = Vec::new();
    loop {
        s.space();
        let ok = match s.peek() {
            first @ (b'{' | b'[') => {
                if open.len() == MAX_DEPTH {
                    return false;
                }
                s.at += 1;
                s.space();
                let close = if first == b'{' { b'}' } else { b']' };
                if !s.eat(close) {
                    open.push(close);
                    if close == b'}' && !s.key() {
                        return false;
                    }
                    continue;
                }
                true
            }
            b'"' => s.string(),
            b't' => s.word(b"true"),
            b'f' => s.word(b"false"),
            b'n' => s.word(b"null"),
            _ => s.number(),
        };
        if !ok {
            return false;
        }
        // After a value: the next one in its container, or the end of it.
        loop {
            s.space();
            let Some(&close) = open.last() else {
                return s.at == s.bytes.len();
            };
            if s.eat(b',') {
                if close == b'}' && !s.key() {
                    return false;
                }
                break;
            }
            if !s.eat(close) {
                return false;
            }
            open.pop();
        }
    }
}

/// A cursor checking JSON syntax.
struct Scanner<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Scanner<'_> {
    /// The next byte; 0, which is never valid there, at the end.
    fn peek(&self) -> u8 {
        self.bytes.get(self.at).copied().unwrap_or(0)
    }

    fn eat(&mut self, byte: u8) -> bool {
        let ate = self.peek() == byte;
        self.at += usize::from(ate);
        ate
    }

    fn space(&mut self) {
        while matches!(self.peek(), b' ' | b'\t' | b'\n' | b'\r') {
            self.at += 1;
        }
    }

    /// An object's key and its colon.
    fn key(&mut self) -> bool {
        self.space();
        if !(self.peek() == b'"' && self.string()) {
            return false;
        }
        self.space();
        self.eat(b':')
    }

    fn word(&mut self, word: &[u8]) -> bool {
        let ok = self.bytes[self.at..].starts_with(word);
        self.at += word.len();
        ok
    }

    fn string(&mut self) -> bool {
        self.at += 1;
        loop {
            match self.peek() {
                b'"' => {
                    self.at += 1;
                    return true;
                }
                b'\\' => {
                    self.at += 1;
                    match self.peek() {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.at += 1,
                        b'u' => {
                            self.at += 1;
                            for _ in 0..4 {
                                if !self.peek().is_ascii_hexdigit() {
                                    return false;
                                }
                                self.at += 1;
                            }
                        }
                        _ => return false,
                    }
                }
                0..=0x1f => return false,
                _ => self.at += 1,
            }
        }
    }

    fn digits(&mut self) -> bool {
        let start = self.at;
        while self.peek().is_ascii_digit() {
            self.at += 1;
        }
        self.at > start
    }

    fn number(&mut self) -> bool {
        self.eat(b'-');
        if !(self.eat(b'0') || (matches!(self.peek(), b'1'..=b'9') && self.digits())) {
            return false;
        }
        if self.eat(b'.') && !self.digits() {
            return false;
        }
        if matches!(self.peek(), b'e' | b'E') {
            self.at += 1;
            let _ = self.eat(b'+') || self.eat(b'-');
            return self.digits();
        }
        true
    }
}

/// A cursor decoding JSON that [`valid`] passed into Go values, noting a
/// value of the wrong type as Go's error and going on.
#[derive(Debug)]
pub struct Decoder<'a> {
    text: &'a str,
    at: usize,
    failed: bool,
}

/// A container [`Decoder::check`] is in.
enum Open {
    /// A struct's fields.
    Struct(&'static [(&'static str, Shape)]),
    /// A slice's elements.
    Slice(&'static Shape),
}

impl<'a> Decoder<'a> {
    fn peek(&self) -> u8 {
        self.text.as_bytes().get(self.at).copied().unwrap_or(0)
    }

    fn space(&mut self) {
        while matches!(self.peek(), b' ' | b'\t' | b'\n' | b'\r') {
            self.at += 1;
        }
    }

    /// The first byte of the next value.
    fn next(&mut self) -> u8 {
        self.space();
        self.peek()
    }

    /// Past the next value, whatever it is, without nesting deeper on the
    /// stack: what Go does with a key no field has.
    pub fn skip(&mut self) {
        let mut depth = 0usize;
        loop {
            match self.next() {
                b'"' => self.skip_string(),
                b'{' | b'[' => {
                    depth += 1;
                    self.at += 1;
                }
                b'}' | b']' => {
                    depth -= 1;
                    self.at += 1;
                }
                b',' | b':' => self.at += 1,
                _ => {
                    while matches!(self.peek(), b'0'..=b'9' | b'a'..=b'z' | b'E' | b'+' | b'-' | b'.')
                    {
                        self.at += 1;
                    }
                }
            }
            if depth == 0 {
                return;
            }
        }
    }

    fn skip_string(&mut self) {
        self.at += 1;
        loop {
            match self.peek() {
                b'"' => break,
                b'\\' => self.at += 2,
                _ => self.at += 1,
            }
        }
        self.at += 1;
    }

    /// The next value as it is written.
    fn raw_text(&mut self) -> &'a str {
        self.space();
        let start = self.at;
        self.skip();
        &self.text[start..self.at]
    }

    /// The string that starts here.
    fn read_string(&mut self) -> String {
        let start = self.at + 1;
        self.skip_string();
        unquote(&self.text[start..self.at - 1])
    }

    /// Notes Go's error for a value of the wrong type, and goes past it.
    fn wrong(&mut self) {
        self.failed = true;
        self.skip();
    }

    /// A Go `string`.
    pub fn string(&mut self, into: &mut String) {
        match self.next() {
            b'"' => *into = self.read_string(),
            b'n' => self.skip(),
            _ => self.wrong(),
        }
    }

    /// A Go `int` or `int64`: a number written as an integer in its range,
    /// without a fraction or an exponent.
    pub fn int(&mut self, into: &mut i64) {
        match self.next() {
            b'-' | b'0'..=b'9' => match self.raw_text().parse() {
                Ok(n) => *into = n,
                Err(_) => self.failed = true,
            },
            b'n' => self.skip(),
            _ => self.wrong(),
        }
    }

    /// A string whose `UnmarshalJSON` takes a string, or a number as it is
    /// written; `null` empties it, and another value leaves it.
    pub fn id(&mut self, into: &mut String) {
        match self.next() {
            b'"' => *into = self.read_string(),
            b'n' => {
                into.clear();
                self.skip();
            }
            b'-' | b'0'..=b'9' => self.raw_text().clone_into(into),
            _ => self.skip(),
        }
    }

    /// The next value read by `read`, where a value of the wrong type fails
    /// nothing: kept as far as it decoded, as Go leaves a key no field has.
    /// For what a hook reads beyond the Go hook it was ported from, so that a
    /// body Go took is never refused for it.
    pub fn lenient(&mut self, read: impl FnOnce(&mut Self)) {
        let failed = self.failed;
        read(self);
        self.failed = failed;
    }

    /// A `json.RawMessage`: the value as it is written.
    pub fn raw(&mut self, into: &mut String) {
        self.raw_text().clone_into(into);
    }

    /// A struct, merged into what is there.
    pub fn object<T: Fields>(&mut self, into: &mut T) {
        match self.next() {
            b'{' => self.at += 1,
            b'n' => return self.skip(),
            _ => return self.wrong(),
        }
        loop {
            if self.next() == b'}' {
                self.at += 1;
                return;
            }
            let key = self.read_string();
            self.space();
            self.at += 1;
            if !fold(&key).is_some_and(|name| into.field(&name, self)) {
                self.skip();
            }
            if self.next() == b',' {
                self.at += 1;
            }
        }
    }

    /// A pointer to a struct: `null` makes it nil.
    pub fn pointer<T: Fields + Default>(&mut self, into: &mut Option<T>) {
        if self.next() == b'n' {
            *into = None;
            self.skip();
        } else {
            self.object(into.get_or_insert_with(T::default));
        }
    }

    /// A `*string`: `null` makes it nil.
    pub fn string_pointer(&mut self, into: &mut Option<String>) {
        if self.next() == b'n' {
            *into = None;
            self.skip();
        } else {
            self.string(into.get_or_insert_with(String::new));
        }
    }

    /// A slice, decoded into the backing array an earlier value left: `each`
    /// decodes one element into what is there.
    pub fn slice<T: Default>(
        &mut self,
        into: &mut Slice<T>,
        mut each: impl FnMut(&mut Self, &mut T),
    ) {
        match self.next() {
            b'[' => self.at += 1,
            b'n' => {
                *into = Slice::default();
                return self.skip();
            }
            _ => return self.wrong(),
        }
        let mut len = 0;
        loop {
            if self.next() == b']' {
                self.at += 1;
                break;
            }
            if len == into.items.len() {
                into.items.push(T::default());
            }
            each(self, &mut into.items[len]);
            len += 1;
            if self.next() == b',' {
                self.at += 1;
            }
        }
        into.len = len;
        if len == 0 {
            into.items.clear();
        }
    }

    /// A `[]string`.
    pub fn strings(&mut self, into: &mut Strings) {
        self.slice(into, Self::string);
    }

    /// Notes Go's error when the next value would not decode into `shape`,
    /// and goes past it, keeping nothing: for a value nested too deep to
    /// keep, which this checks without nesting deeper on the stack.
    pub fn check(&mut self, shape: &'static Shape) {
        let mut open: Vec<Open> = Vec::new();
        let mut shape = shape;
        loop {
            match (shape, self.next()) {
                (Shape::Raw, _) | (_, b'n') => self.skip(),
                (Shape::String, b'"') => self.skip_string(),
                (Shape::Int, b'-' | b'0'..=b'9') => self.int(&mut 0),
                (Shape::Struct(fields), b'{') => {
                    self.at += 1;
                    open.push(Open::Struct(fields));
                }
                (Shape::Slice(item), b'[') => {
                    self.at += 1;
                    open.push(Open::Slice(item));
                }
                _ => self.wrong(),
            }
            // The next value in the innermost container, past the ends of
            // those it ends.
            shape = loop {
                let Some(container) = open.last() else {
                    return;
                };
                match (self.next(), container) {
                    (b',', _) => self.at += 1,
                    (b'}' | b']', _) => {
                        self.at += 1;
                        open.pop();
                    }
                    (_, &Open::Slice(item)) => break item,
                    (_, &Open::Struct(fields)) => {
                        let key = fold(&self.read_string());
                        self.space();
                        self.at += 1;
                        match fields
                            .iter()
                            .find(|(name, _)| key.as_deref() == Some(*name))
                        {
                            Some((_, field)) => break field,
                            None => self.skip(),
                        }
                    }
                }
            };
        }
    }
}

/// The text of a JSON string between its quotes, which [`valid`] passed,
/// with its escapes undone as Go does: a `\u` escape of a surrogate that is
/// not the first of a pair is U+FFFD.
fn unquote(quoted: &str) -> String {
    let mut text = String::with_capacity(quoted.len());
    let mut rest = quoted;
    while let Some(at) = rest.find('\\') {
        text.push_str(&rest[..at]);
        let escape = &rest[at + 1..];
        let (c, len) = match escape.as_bytes()[0] {
            b'b' => ('\u{8}', 1),
            b'f' => ('\u{c}', 1),
            b'n' => ('\n', 1),
            b'r' => ('\r', 1),
            b't' => ('\t', 1),
            b'u' => {
                let first = hex4(&escape[1..]);
                let second = escape[5..].strip_prefix("\\u").map_or(0, hex4);
                if (0xd800..0xdc00).contains(&first) && (0xdc00..0xe000).contains(&second) {
                    let pair = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                    (char::from_u32(pair).unwrap_or_default(), 11)
                } else {
                    (
                        char::from_u32(first).unwrap_or(char::REPLACEMENT_CHARACTER),
                        5,
                    )
                }
            }
            other => (char::from(other), 1),
        };
        text.push(c);
        rest = &escape[len..];
    }
    text.push_str(rest);
    text
}

/// The four hex digits `text` starts with.
fn hex4(text: &str) -> u32 {
    u32::from_str_radix(&text[..4], 16).unwrap_or_default()
}

#[cfg(test)]
mod tests;
