// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The part of Go's `net/url` the hook uses: whether `url.Parse` takes a
//! text as an http(s) URL with a host, and writing a page's URL on that host
//! as `URL.String` does.

use std::net::Ipv6Addr;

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
    if !host.starts_with('[') {
        if let Some(colon) = host.find(':')
            && !valid_port(&host[colon..])
        {
            return None;
        }
        return unescape(host, Mode::Host);
    }
    let close = host.rfind(']')?;
    let (literal, port) = (&host[1..close], &host[close + 1..]);
    if !valid_port(port) {
        return None;
    }
    // A zone, after "%25", may escape what a host may not.
    let (address, zone) = literal.split_at(literal.find("%25").unwrap_or(literal.len()));
    if address.parse::<Ipv6Addr>().is_err() || zone == "%25" {
        return None;
    }
    let zone = unescape(zone, Mode::Zone)?;
    let mut out = Vec::with_capacity(host.len());
    out.push(b'[');
    out.extend_from_slice(address.as_bytes());
    out.extend_from_slice(&zone);
    out.push(b']');
    out.extend_from_slice(port.as_bytes());
    Some(out)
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
