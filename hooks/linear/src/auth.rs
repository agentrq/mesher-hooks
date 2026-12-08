// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Whether a request came from a Linear webhook, as
//! <https://linear.app/developers/webhooks.md#securing-webhooks> says:
//! `Linear-Signature` is the hex HMAC-SHA256 of the raw body under the
//! webhook's signing secret, and the body's `webhookTimestamp`, the Unix time
//! in milliseconds when Linear sent it, should be within a minute of the time
//! the receiver sees it, against replays. The timestamp is inside the signed
//! body, so it cannot be changed without breaking the signature. Linear's own
//! SDK (`LinearWebhookClient.verify` in
//! <https://github.com/linear/linear/blob/master/packages/sdk/src/webhooks/client.ts>)
//! rejects the same way: a wrong signature, a missing or non-numeric
//! timestamp, or one more than [`TOLERANCE`] away.

use mesher_hook_sdk::{Request, valid_hmac_sha256};

/// How far `webhookTimestamp` may be from the host's time, in milliseconds.
pub(crate) const TOLERANCE: f64 = 60_000.0;

/// `Ok` when `request` carries the signature of its body under `secret` the
/// way Linear signs it, else why not.
pub(crate) fn check(secret: &str, request: &Request) -> Result<(), &'static str> {
    if secret.is_empty() {
        return Err("no secret is set");
    }
    let signature = request
        .header("linear-signature")
        .ok_or("Linear-Signature is missing")?;
    if !valid_hmac_sha256(secret.as_bytes(), &request.body, signature.trim()) {
        return Err("Linear-Signature is not the HMAC-SHA256 of the body under the secret");
    }
    Ok(())
}

/// `Ok` when `sent`, the body's `webhookTimestamp`, is within [`TOLERANCE`]
/// of `now` (RFC 3339), else why not.
pub(crate) fn fresh(sent: Option<f64>, now: &str) -> Result<(), &'static str> {
    let sent = sent
        .filter(|sent| sent.is_finite())
        .ok_or("the body has no webhookTimestamp")?;
    let now = rfc3339_millis(now).ok_or("the host gave no time to check webhookTimestamp")?;
    // Milliseconds since 1970 stay far below 2^53, where an f64 is exact.
    #[expect(clippy::cast_precision_loss, reason = "exact below 2^53")]
    let now = now as f64;
    if (now - sent).abs() > TOLERANCE {
        return Err("webhookTimestamp is more than a minute from now");
    }
    Ok(())
}

/// The Unix time of an RFC 3339 date-time such as `2026-12-08T09:59:06Z` or
/// `2026-12-08T10:59:06.123+01:00`, in whole milliseconds.
pub(crate) fn rfc3339_millis(text: &str) -> Option<i64> {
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
    let mut millis = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction
            .find(|c: char| !c.is_ascii_digit())
            .filter(|&end| end > 0)?;
        // The first three digits, as milliseconds: `.5` is 500.
        millis = fraction[..end]
            .bytes()
            .chain(std::iter::repeat(b'0'))
            .take(3)
            .fold(0, |n, b| n * 10 + i64::from(b - b'0'));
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
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second - offset;
    Some(seconds * 1000 + millis)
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

#[cfg(test)]
mod tests {
    use super::{days_from_civil, digits, fresh, rfc3339_millis};

    #[test]
    fn rfc3339_times_are_read() {
        for (text, want) in [
            ("1970-01-01T00:00:00Z", Some(0)),
            ("2023-02-10T19:22:20.508Z", Some(1_676_056_940_508)),
            ("2023-02-10t19:22:20.508z", Some(1_676_056_940_508)),
            ("2023-02-10 19:22:20.508Z", Some(1_676_056_940_508)),
            ("2023-02-10T19:22:20.5Z", Some(1_676_056_940_500)),
            ("2023-02-10T19:22:20.508999999Z", Some(1_676_056_940_508)),
            ("2023-02-10T19:22:20Z", Some(1_676_056_940_000)),
            ("2023-02-10T21:52:20+02:30", Some(1_676_056_940_000)),
            ("2023-02-10T17:22:20-02:00", Some(1_676_056_940_000)),
            ("2024-02-29T00:00:00Z", Some(1_709_164_800_000)),
            ("1969-12-31T23:59:59Z", Some(-1000)),
            ("", None),
            ("2023-02-10", None),
            ("2023-02-10T19:22:20", None),
            ("2023-02-10T19:22:20.Z", None),
            ("2023-02-10T19:22:20.5", None),
            ("2023-02-10T19:22:20+0200", None),
            ("2023-02-10T19:22:20+02-00", None),
            ("2023-02-10T19:22:20*02:00", None),
            ("2023-02-10T19:22:20+24:00", None),
            ("2023-02-10T19:22:20+02:60", None),
            ("2023-02-10T19:22:20+0x:00", None),
            ("2023/02/10T19:22:20Z", None),
            ("2023-13-10T19:22:20Z", None),
            ("2023-00-10T19:22:20Z", None),
            ("2023-02-32T19:22:20Z", None),
            ("2023-02-00T19:22:20Z", None),
            ("2023-02-10T24:22:20Z", None),
            ("2023-02-10T19:60:20Z", None),
            ("2023-02-10T19:22:61Z", None),
            ("2023-02-1xT19:22:20Z", None),
            ("2023-02-10T19:22:2", None),
            ("2023-02-10T19:22:20é", None),
            ("20é3-02-10T19:22:20Z", None),
        ] {
            assert_eq!(rfc3339_millis(text), want, "{text}");
        }
    }

    #[test]
    fn unix_times_are_digits_only() {
        assert_eq!(digits("1676056940"), Some(1_676_056_940));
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
    fn the_timestamp_is_within_a_minute() {
        let sent = Some(1_676_056_940_508.0);
        for now in [
            "2023-02-10T19:22:20.508Z",
            "2023-02-10T19:23:20.508Z",
            "2023-02-10T19:21:20.508Z",
        ] {
            assert_eq!(fresh(sent, now), Ok(()), "{now}");
        }
        for now in ["2023-02-10T19:23:20.509Z", "2023-02-10T19:21:20.507Z"] {
            assert_eq!(
                fresh(sent, now),
                Err("webhookTimestamp is more than a minute from now"),
                "{now}"
            );
        }
        for sent in [None, Some(f64::NAN), Some(f64::INFINITY)] {
            assert_eq!(
                fresh(sent, "2023-02-10T19:22:20Z"),
                Err("the body has no webhookTimestamp")
            );
        }
        assert_eq!(
            fresh(Some(1.0), "yesterday"),
            Err("the host gave no time to check webhookTimestamp")
        );
    }
}
