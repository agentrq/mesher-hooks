// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Whether a request came from a Stripe webhook endpoint, as "Verify webhook
//! signatures manually" on <https://docs.stripe.com/webhooks.md> says:
//!
//! 1. Split `Stripe-Signature` on `,`, and each element on `=` into a
//!    prefix and a value. Keep `t`, the timestamp in Unix seconds, and every
//!    `v1`; discard every other element (the sandbox's fake `v0`, the debug
//!    `secret`, `destination` and `payload`, anything new), in any order.
//! 2. `signed_payload` is the timestamp, `.`, and the body unmodified.
//! 3. The expected signature is the HMAC-SHA256 of `signed_payload` under
//!    the endpoint's signing secret (`whsec_…`, as is), in hex.
//! 4. Compare it in constant time with every `v1`: one must match (while a
//!    secret is rolled, Stripe signs with each active secret). Then the
//!    timestamp must be within [`TOLERANCE`] of the host's time: Stripe's
//!    libraries' default, five minutes, against replays.

use mesher_hook_sdk::{Request, equal, hmac_sha256_hex};

/// How far the signed timestamp may be from the host's time, in seconds.
pub(crate) const TOLERANCE: i64 = 5 * 60;

/// `Ok` when `request` carries a signature of its body under `secret` the way
/// Stripe signs it, at `now` (RFC 3339), else why not.
pub(crate) fn check(secret: &str, request: &Request, now: &str) -> Result<(), &'static str> {
    if secret.is_empty() {
        return Err("no signing secret is set");
    }
    let header = request
        .header("stripe-signature")
        .ok_or("Stripe-Signature is missing")?;
    let mut timestamp = None;
    let mut signatures = Vec::new();
    for element in header.split(',') {
        match element.split_once('=') {
            Some(("t", t)) => {
                timestamp.get_or_insert(t);
            }
            Some(("v1", signature)) => signatures.push(signature),
            _ => {}
        }
    }
    let timestamp = timestamp.ok_or("Stripe-Signature has no t= timestamp")?;
    let sent = digits(timestamp).ok_or("the Stripe-Signature timestamp is not a Unix time")?;
    if signatures.is_empty() {
        return Err("Stripe-Signature has no v1 signature");
    }
    let mut signed_payload = Vec::with_capacity(timestamp.len() + 1 + request.body.len());
    signed_payload.extend_from_slice(timestamp.as_bytes());
    signed_payload.push(b'.');
    signed_payload.extend_from_slice(&request.body);
    let expected = hmac_sha256_hex(secret.as_bytes(), &signed_payload);
    if !signatures
        .iter()
        .any(|signature| equal(expected.as_bytes(), signature.as_bytes()))
    {
        return Err(
            "Stripe-Signature has no v1 signature of its timestamp and the body under the signing secret",
        );
    }
    let now = rfc3339_seconds(now)
        .ok_or("the host gave no time to check the Stripe-Signature timestamp")?;
    if (now - sent).abs() > TOLERANCE {
        return Err("the Stripe-Signature timestamp is more than 5 minutes from now");
    }
    Ok(())
}

/// The Unix time of an RFC 3339 date-time such as `2026-12-08T09:59:06Z` or
/// `2026-12-08T10:59:06.123+01:00`, in whole seconds.
pub(crate) fn rfc3339_seconds(text: &str) -> Option<i64> {
    let at = |range: std::ops::Range<usize>| text.get(range).and_then(digits);
    let sep =
        |index: usize, want: &[u8]| text.as_bytes().get(index).is_some_and(|b| want.contains(b));
    if !(sep(4, b"-") && sep(7, b"-") && sep(10, b"Tt ") && sep(13, b":") && sep(16, b":")) {
        return None;
    }
    let (year, month, day) = (at(0..4)?, at(5..7)?, at(8..10)?);
    let (hour, minute, second) = (at(11..13)?, at(14..16)?, at(17..19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut rest = text.get(19..)?;
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction
            .find(|c: char| !c.is_ascii_digit())
            .filter(|&end| end > 0)?;
        rest = &fraction[end..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ => {
            let sign = match rest.get(..1)? {
                "+" => 1,
                "-" => -1,
                _ => return None,
            };
            if rest.len() != 6 || rest.get(3..4)? != ":" {
                return None;
            }
            let (hours, minutes) = (digits(rest.get(1..3)?)?, digits(rest.get(4..6)?)?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            sign * (hours * 3600 + minutes * 60)
        }
    };
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

/// `text` as a number, when it is one to eighteen ASCII digits.
fn digits(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 18 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Days from 1970-01-01 to the proleptic Gregorian date `year-month-day`
/// (Howard Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The UTC date and time of the Unix time `seconds`, as
/// `2023-04-23 23:59:59 UTC` (Howard Hinnant's `civil_from_days`).
pub(crate) fn utc(seconds: i64) -> String {
    let (days, second) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        second / 3600,
        second % 3600 / 60,
        second % 60
    )
}

#[cfg(test)]
mod tests {
    use super::{days_from_civil, digits, rfc3339_seconds, utc};

    #[test]
    fn rfc3339_times_are_read() {
        for (text, want) in [
            ("1970-01-01T00:00:00Z", Some(0)),
            ("2023-04-13T21:02:03Z", Some(1_681_419_723)),
            ("2023-04-13t21:02:03z", Some(1_681_419_723)),
            ("2023-04-13 21:02:03Z", Some(1_681_419_723)),
            ("2023-04-13T21:02:03.123456789Z", Some(1_681_419_723)),
            ("2023-04-13T23:32:03+02:30", Some(1_681_419_723)),
            ("2023-04-13T19:02:03-02:00", Some(1_681_419_723)),
            ("2024-02-29T00:00:00Z", Some(1_709_164_800)),
            ("1969-12-31T23:59:59Z", Some(-1)),
            ("", None),
            ("2023-04-13", None),
            ("2023-04-13T21:02:03", None),
            ("2023-04-13T21:02:03.Z", None),
            ("2023-04-13T21:02:03.5", None),
            ("2023-04-13T21:02:03+0200", None),
            ("2023-04-13T21:02:03+02-00", None),
            ("2023-04-13T21:02:03*02:00", None),
            ("2023-04-13T21:02:03+24:00", None),
            ("2023-04-13T21:02:03+02:60", None),
            ("2023-04-13T21:02:03+0x:00", None),
            ("2023/04/13T21:02:03Z", None),
            ("2023-13-13T21:02:03Z", None),
            ("2023-00-13T21:02:03Z", None),
            ("2023-04-32T21:02:03Z", None),
            ("2023-04-00T21:02:03Z", None),
            ("2023-04-13T24:02:03Z", None),
            ("2023-04-13T21:60:03Z", None),
            ("2023-04-13T21:02:61Z", None),
            ("2023-04-1xT21:02:03Z", None),
            ("2023-04-13T21:02:0", None),
            ("2023-04-13T21:02:03é", None),
            ("20é3-04-13T21:02:03Z", None),
        ] {
            assert_eq!(rfc3339_seconds(text), want, "{text}");
        }
    }

    #[test]
    fn unix_times_are_digits_only() {
        assert_eq!(digits("1492774588"), Some(1_492_774_588));
        for text in ["", "-1", "+1", "1.5", " 1", "1234567890123456789"] {
            assert_eq!(digits(text), None, "{text}");
        }
    }

    #[test]
    fn civil_days_count_from_the_epoch() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(1600, 1, 1), -135_140);
    }

    #[test]
    fn unix_times_are_written_in_utc() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        // The dispute example's `evidence_details.due_by`.
        assert_eq!(utc(1_682_294_399), "2023-04-23 23:59:59 UTC");
        assert_eq!(utc(1_709_164_800), "2024-02-29 00:00:00 UTC");
        assert_eq!(utc(-1), "1969-12-31 23:59:59 UTC");
        for seconds in [-86_400 * 400 * 366, 951_782_400, 4_102_444_800] {
            let text = utc(seconds);
            let rfc = format!("{}T{}Z", &text[..10], &text[11..19]);
            assert_eq!(rfc3339_seconds(&rfc), Some(seconds), "{text}");
        }
    }
}
