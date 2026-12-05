// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The part of Go's `net/url` the hook uses: whether `url.Parse` takes a
//! text as an http(s) URL with a host, and writing a page's URL on that host
//! as `URL.String` does.

use crate::go;

/// An http(s) URL's scheme and host, as Go's `url.Parse` reads them.
#[derive(Debug)]
pub(crate) struct Site {
    /// `http` or `https`.
    scheme: String,
    /// The host and port, unescaped: bytes, since `%FF` is no character.
    host: Vec<u8>,
}

impl Site {
    /// The host without its port or brackets, in lower case, as Go's
    /// `strings.ToLower(u.Hostname())` gives it.
    pub(crate) fn hostname(&self) -> String {
        let host = String::from_utf8_lossy(&self.host);
        let mut name: &str = &host;
        if let Some(colon) = name.rfind(':')
            && valid_port(&name[colon..])
        {
            name = &name[..colon];
        }
        if let Some(inner) = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
            name = inner;
        }
        go::lower(name)
    }

    /// The URL of `path` on this site, escaped as Go's `URL.String` does.
    pub(crate) fn url(&self, path: &str) -> String {
        format!(
            "{}://{}{}",
            self.scheme,
            escape(&self.host, keep_in_host),
            escape(path.as_bytes(), keep_in_path)
        )
    }
}

/// `raw` as Go's `url.Parse` reads it, when it is an http(s) URL with a
/// host: none when Go's fails, or gives another scheme or no host.
pub(crate) fn site(raw: &str) -> Option<Site> {
    let (url, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    if url.bytes().any(|c| c < 0x20 || c == 0x7f) {
        return None;
    }
    let (scheme, rest) = scheme(url)?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let rest = rest.split_once('?').map_or(rest, |(rest, _)| rest);
    // Without "//", Go reads no host: an opaque URL, or only a path.
    let authority = rest.strip_prefix("//")?;
    let (authority, path) = authority.split_at(authority.find('/').unwrap_or(authority.len()));
    let host = authority_host(authority)?;
    let valid = !host.is_empty()
        && unescape(path, Mode::Other).is_some()
        && unescape(fragment, Mode::Other).is_some();
    valid.then_some(Site { scheme, host })
}

/// A URL's scheme and the rest, as Go's `getScheme` splits it; none when it
/// has none (or, as Go refuses it, starts with `:`).
fn scheme(raw: &str) -> Option<(&str, &str)> {
    for (i, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if i > 0 => {}
            b':' if i > 0 => return Some((&raw[..i], &raw[i + 1..])),
            _ => return None,
        }
    }
    None
}

/// The host of an authority (`user:password@host:port`), as Go's
/// `parseAuthority` reads it.
fn authority_host(authority: &str) -> Option<Vec<u8>> {
    let (userinfo, host) = match authority.rfind('@') {
        Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
        None => (None, authority),
    };
    let host = parse_host(host)?;
    if let Some(userinfo) = userinfo {
        let valid = userinfo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._:~!$&'()*+,;=%@".contains(c));
        if !valid || unescape(userinfo, Mode::Other).is_none() {
            return None;
        }
    }
    Some(host)
}

/// A host and port, as Go's `parseHost` reads it: in brackets an IPv6
/// address with an optional zone, else a name or IPv4 address with one
/// colon at most, before the port.
fn parse_host(host: &str) -> Option<Vec<u8>> {
    match host.rfind('[') {
        None => {}
        Some(0) => return parse_literal(host),
        // Go: "invalid IP-literal".
        Some(_) => return None,
    }
    if let Some(colon) = host.find(':')
        && !valid_port(&host[colon..])
    {
        return None;
    }
    unescape(host, Mode::Host)
}

/// A host in brackets and its port, as Go's `parseHost` reads it: the
/// address unescaped, and its zone, after "%25", which may escape what a
/// host may not, must make an IPv6 address Go's `netip.ParseAddr` takes.
fn parse_literal(host: &str) -> Option<Vec<u8>> {
    let close = host.rfind(']')?;
    let (literal, port) = (&host[1..close], &host[close + 1..]);
    if !valid_port(port) {
        return None;
    }
    let (address, zone) = literal.split_at(literal.find("%25").unwrap_or(literal.len()));
    let mut out = Vec::with_capacity(host.len());
    out.push(b'[');
    out.extend(unescape(address, Mode::Host)?);
    out.extend(unescape(zone, Mode::Zone)?);
    if !ipv6(&out[1..]) {
        return None;
    }
    out.push(b']');
    out.extend_from_slice(port.as_bytes());
    Some(out)
}

/// Whether Go's `netip.ParseAddr` takes `s` as an IPv6 address, with an
/// optional zone after `%`. It reads an IPv4 address, which brackets may
/// not hold, when a `.` comes before any `:`.
fn ipv6(s: &[u8]) -> bool {
    if s.iter().find(|&&c| matches!(c, b'.' | b':' | b'%')) != Some(&b':') {
        return false;
    }
    let mut s = match s.iter().position(|&c| c == b'%') {
        // The zone may be anything but empty.
        Some(at) if at + 1 == s.len() => return false,
        Some(at) => &s[..at],
        None => s,
    };
    // The 16-bit fields read, and whether a "::" stood for some.
    let mut fields = 0;
    let mut ellipsis = false;
    if let Some(rest) = s.strip_prefix(b"::") {
        if rest.is_empty() {
            return true;
        }
        ellipsis = true;
        s = rest;
    }
    while fields < 8 {
        let digits = s.iter().take_while(|c| c.is_ascii_hexdigit()).count();
        if !(1..=4).contains(&digits) {
            return false;
        }
        if s.get(digits) == Some(&b'.') {
            // An IPv4 address, as the last two fields.
            if !(ellipsis || fields == 6) || fields > 6 || !ipv4(s) {
                return false;
            }
            fields += 2;
            s = &[];
            break;
        }
        fields += 1;
        s = &s[digits..];
        match s {
            [] => break,
            [b':', b':', rest @ ..] if !ellipsis => {
                ellipsis = true;
                s = rest;
                if s.is_empty() {
                    break;
                }
            }
            // A colon and the next field: not the end, nor a second "::".
            [b':', rest @ ..] if rest.first().is_some_and(|&c| c != b':') => s = rest,
            _ => return false,
        }
    }
    // A "::" stands for one field at least.
    s.is_empty() && (fields < 8) == ellipsis
}

/// Whether `s` is four decimal numbers to 255, without leading zeros,
/// joined by dots, as Go's `netip` reads the end of an IPv6 address.
fn ipv4(s: &[u8]) -> bool {
    let mut parts = 0;
    s.split(|&c| c == b'.').all(|part| {
        parts += 1;
        match part {
            [b'0'] => true,
            [b'1'..=b'9', rest @ ..] if rest.len() < 3 && rest.iter().all(u8::is_ascii_digit) => {
                part.iter().fold(0u32, |n, &c| n * 10 + u32::from(c - b'0')) <= 255
            }
            _ => false,
        }
    }) && parts == 4
}

/// Whether `port` is empty, or `:` and digits.
fn valid_port(port: &str) -> bool {
    port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|digits| digits.bytes().all(|c| c.is_ascii_digit()))
}

/// What part of a URL Go's `unescape` reads, which says what it refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A host: only a byte past ASCII, or `%`, may be escaped.
    Host,
    /// An IPv6 address's zone.
    Zone,
    /// A path, fragment or user: any escape that is well formed.
    Other,
}

/// `s` with its `%XX` escapes decoded, or none when Go's `unescape` refuses
/// it in `mode`.
fn unescape(s: &str, mode: Mode) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c != b'%' {
            if mode != Mode::Other && c < 0x80 && !keep_in_host(c) {
                return None;
            }
            out.push(c);
            i += 1;
            continue;
        }
        let hi = bytes.get(i + 1).copied().and_then(unhex)?;
        let lo = bytes.get(i + 2).copied().and_then(unhex)?;
        let byte = hi << 4 | lo;
        let percent = &bytes[i..i + 3] == b"%25";
        let refused = match mode {
            Mode::Host => hi < 8 && !percent,
            Mode::Zone => !percent && byte != b' ' && !keep_in_host(byte),
            Mode::Other => false,
        };
        if refused {
            return None;
        }
        out.push(byte);
        i += 3;
    }
    Some(out)
}

/// The value of a hex digit.
fn unhex(c: u8) -> Option<u8> {
    char::from(c)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// Whether a host keeps `c` as it is, unescaped (Go's `shouldEscape` with
/// `encodeHost`, negated).
fn keep_in_host(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"-_.~!$&'()*+,;=:[]<>\"".contains(&c)
}

/// Whether a path keeps `c` as it is (Go's `shouldEscape` with
/// `encodePath`, negated).
fn keep_in_path(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&c)
}

/// `bytes` with each one `keep` does not keep written `%XX`.
fn escape(bytes: &[u8], keep: fn(u8) -> bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &c in bytes {
        if keep(c) {
            out.push(char::from(c));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(c >> 4)]));
            out.push(char::from(HEX[usize::from(c & 0xf)]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::site;

    /// The page `/browse/K-1` on `raw`'s site, or "" when it is none.
    fn page(raw: &str) -> String {
        site(raw).map_or_default(|s| s.url("/browse/K-1"))
    }

    #[test]
    fn http_urls_with_a_host() {
        for (raw, want) in [
            (
                "https://acme.atlassian.net",
                "https://acme.atlassian.net/browse/K-1",
            ),
            (
                "HTTP://Jira.Local:8080/x?y#z",
                "http://Jira.Local:8080/browse/K-1",
            ),
            (
                "https://user:p%41ss@acme.net:/",
                "https://acme.net:/browse/K-1",
            ),
            ("https://caf%C3%A9.net", "https://caf%C3%A9.net/browse/K-1"),
            ("https://café.net", "https://caf%C3%A9.net/browse/K-1"),
            (
                "https://a!$&'()*+,;=<>\"b",
                "https://a!$&'()*+,;=<>\"b/browse/K-1",
            ),
            ("https://%ff", "https://%FF/browse/K-1"),
            ("https://[::1]:443/", "https://[::1]:443/browse/K-1"),
            (
                "https://[fe80::1%25en0]",
                "https://[fe80::1%25en0]/browse/K-1",
            ),
            (
                "https://[fe80::1%25%41%20]",
                "https://[fe80::1%25A%20]/browse/K-1",
            ),
            ("https://x#ctl\u{1}", "https://x/browse/K-1"),
            ("https://a%25b", "https://a%25b/browse/K-1"),
            ("https://x?only", "https://x/browse/K-1"),
            ("https://a/b", "https://a/browse/K-1"),
            ("https://[::1%25é]", "https://[::1%25%C3%A9]/browse/K-1"),
            // Every IPv6 address Go's netip takes.
            ("https://[::]", "https://[::]/browse/K-1"),
            (
                "https://[1:2:3:4:5:6:7::]",
                "https://[1:2:3:4:5:6:7::]/browse/K-1",
            ),
            (
                "https://[::2:3:4:5:6:7:8]",
                "https://[::2:3:4:5:6:7:8]/browse/K-1",
            ),
            (
                "https://[1:2:3:4:5:6:7:8]",
                "https://[1:2:3:4:5:6:7:8]/browse/K-1",
            ),
            (
                "https://[FFFF:0abc::1]",
                "https://[FFFF:0abc::1]/browse/K-1",
            ),
            (
                "https://[::ffff:1.2.3.4]",
                "https://[::ffff:1.2.3.4]/browse/K-1",
            ),
            (
                "https://[1:2:3:4:5:6:0.0.0.0]",
                "https://[1:2:3:4:5:6:0.0.0.0]/browse/K-1",
            ),
            (
                "https://[1::255.255.255.255]",
                "https://[1::255.255.255.255]/browse/K-1",
            ),
            ("https://[a::b%25z%20]", "https://[a::b%25z%20]/browse/K-1"),
        ] {
            assert_eq!(page(raw), want, "{raw}");
        }
    }

    #[test]
    fn what_go_refuses_or_has_no_host() {
        for raw in [
            "",
            "acme.net",
            "/rest/api",
            ":x",
            "1https://x",
            "javascript:alert(1)",
            "ftp://x",
            "https:x",
            "https:/x",
            "https://",
            "https:///x",
            "https://x\ty",
            "https://x\u{7f}",
            "https://%zz",
            "https://%4",
            "https://%41",
            "https://a b",
            "https://x/%zz",
            "https://x#%zz",
            "https://us er@x",
            "https://usér@x",
            "https://u%zz@x",
            "https://x:80:80",
            "https://::1",
            "https://x:8a",
            "https://[::1",
            "https://[::1]x",
            "https://[1.2.3.4]",
            "https://[::1%25]",
            "https://[::1%25a/b]",
            "https://[::1%25%2f]",
            "https://[::1%25%C3%A9]",
            // A bracket anywhere but first.
            "https://a[b",
            "https://x[",
            "https://[::1][::1]",
            // What Go's netip refuses.
            "https://[]",
            "https://[x]",
            "https://[:1]",
            "https://[1:]",
            "https://[:::]",
            "https://[1:::2]",
            "https://[1::2::3]",
            "https://[00000::]",
            "https://[1:2:3:4:5:6:7]",
            "https://[1:2:3:4:5:6:7:8:9]",
            "https://[1:2:3:4:5:6:7:8::]",
            "https://[::1:2:3:4:5:6:7:8]",
            "https://[::%C3%A9]",
            "https://[%3A%3A1]",
            "https://[::1%41]",
            "https://[%25x]",
            "https://[1.2.3.4]",
            "https://[1:2:3:4:5:6:7:1.2.3.4]",
            "https://[1:2:3:4:1.2.3.4]",
            "https://[::1.2.3]",
            "https://[::1.2.3.4.5]",
            "https://[::01.2.3.4]",
            "https://[::256.0.0.0]",
            "https://[::1000.0.0.0]",
            "https://[::1..2.3]",
            "https://[::1.2.3.]",
            "https://[::a.2.3.4]",
        ] {
            assert!(site(raw).is_none(), "{raw} was taken");
        }
    }

    #[test]
    fn hostnames() {
        for (raw, want) in [
            ("https://ATL-PAAS.NET:8080/x", "atl-paas.net"),
            ("https://[::1]:80", "::1"),
            ("https://[::1]", "::1"),
            ("https://x:", "x"),
            ("https://%ff.atl-paas.net", "\u{fffd}.atl-paas.net"),
        ] {
            assert_eq!(site(raw).unwrap().hostname(), want, "{raw}");
        }
    }

    #[test]
    fn paths_are_escaped() {
        let site = site("https://x").unwrap();
        assert_eq!(
            site.url("/browse/a b?c#d%é$&+,/:;=@-_.~"),
            "https://x/browse/a%20b%3Fc%23d%25%C3%A9$&+,/:;=@-_.~"
        );
    }
}
