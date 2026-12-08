// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Netlify hook: for a site's deploy notification of the kind "HTTP POST
//! request" (Project configuration → Notifications → Deploy notifications),
//! with a JWS secret token. It takes a request whose `X-Webhook-Signature`
//! is a JSON Web Signature signed HS256 with that secret, issued by
//! `netlify`, whose `sha256` claim is the hex SHA-256 of the raw body, and
//! writes one event an agent can act on: a deploy failed or succeeded, or
//! the site was locked to a deploy or unlocked. Each says what happened in a
//! few lines, has a subject and answers the questions an agent asks first.
//! A registration may watch some sites or branches only; anything else is
//! accepted and writes nothing.
//!
//! Netlify sends no event name: the body is the deploy, and each
//! notification is made for one event. So the hook URL of each notification
//! says which event it is, with `&event=deploy.failed`, `deploy.succeeded`,
//! `deploy.locked` or `deploy.unlocked` added to its end.
//!
//! Everything it reads is in Netlify's documentation:
//!
//! - <https://docs.netlify.com/deploy/deploy-notifications/>: the deploy
//!   events (Deploy succeeded, Deploy failed, Deploy locked, Deploy
//!   unlocked), "HTTP Post Request": the body is "a JSON representation of
//!   the object relevant to the event", and "Payload signature": the
//!   `X-Webhook-Signature` JWS with the claims `iss` (always `netlify`) and
//!   `sha256`, checked as its examples do with a JWT library (`HS256` only,
//!   issuer `netlify`; such a library also refuses a token past its `exp`
//!   or before its `nbf`).
//! - <https://open-api.netlify.com/>, definition `deploy`: the deploy's
//!   `id`, `site_id`, `name`, `state`, `url`, `ssl_url`, `admin_url`,
//!   `deploy_url`, `deploy_ssl_url`, `error_message`, `branch`,
//!   `commit_ref`, `commit_url`, `title`, `context` and `updated_at`.
//! - <https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/>,
//!   "Get deploy": an example deploy.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Why a request is refused when it carries no JWS signed HS256.
const MALFORMED: &str = "X-Webhook-Signature is not a JWS signed HS256";
/// Why a request is refused when its signature does not match.
const NOT_SIGNED: &str = "X-Webhook-Signature does not match the JWS secret token";
/// Why a request is refused when the token was not issued by Netlify.
const NOT_NETLIFY: &str = "X-Webhook-Signature is not issued by netlify";
/// Why a request is refused when the body is not the one signed.
const BODY_CHANGED: &str = "X-Webhook-Signature's sha256 is not the body's";
/// Why a request is refused when its token has expired.
const EXPIRED: &str = "X-Webhook-Signature has expired";
/// Why a request is refused when its token is not valid yet.
const NOT_YET: &str = "X-Webhook-Signature is not valid yet";
/// Why a request is refused when its URL does not say which event it is.
const NO_EVENT: &str =
    "the hook URL needs &event=deploy.failed, deploy.succeeded, deploy.locked or deploy.unlocked";

/// The events, by the `event` query parameter that names them: the one
/// the notification's hook URL ends with.
const EVENTS: [(&str, &str); 4] = [
    ("deploy.failed", "A deploy failed: it did not complete"),
    (
        "deploy.succeeded",
        "A deploy succeeded: it is uploaded to Netlify's CDN",
    ),
    (
        "deploy.locked",
        "The site was locked to a published deploy: auto publishing stopped",
    ),
    (
        "deploy.unlocked",
        "The site's deploys were unlocked: auto publishing resumed",
    ),
];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    let mut manifest = Manifest::new("netlify", env!("CARGO_PKG_VERSION"))
        .description(
            "Deploys failed and succeeded, sites locked and unlocked. Checks X-Webhook-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "JWS secret token of the deploy notifications (HTTP POST request); end each one's URL with &event=deploy.failed, deploy.succeeded, deploy.locked or deploy.unlocked",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "sites",
                "Site names or ids (empty is every site)",
                InputType::String,
            )
            .placeholder("my-site, 0d3a9d2f-ef94-4380-93df-27ee400e2048"),
        )
        .input(
            Input::array(
                "branches",
                "Branches deployed (empty is every branch)",
                InputType::String,
            )
            .placeholder("main"),
        );
    for (name, description) in EVENTS {
        manifest = manifest.event(name, description);
    }
    manifest
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    let token = request.header("x-webhook-signature").unwrap_or_default();
    if let Err(reason) = verify(secret.as_bytes(), token, &request.body, &input.now) {
        return Output::reject(reason);
    }
    let event = request.query("event").unwrap_or_default();
    if !EVENTS.iter().any(|(name, _)| *name == event) {
        return Output::reject(NO_EVENT);
    }
    let Ok(deploy) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    match to_event(input, event, &deploy) {
        Some(event) => Output::accept(vec![event]),
        // A site or branch not watched.
        None => Output::accept(Vec::new()),
    }
}

/// Whether `token` is a JWS of the claims `iss` `netlify` and `sha256` the
/// hex SHA-256 of `body`, signed HS256 under `secret`, and in its time
/// (`exp`, `nbf`) at `now`; else why not. The signature and the body's
/// digest are compared in constant time; an empty secret never matches.
fn verify(secret: &[u8], token: &str, body: &[u8], now: &str) -> Result<(), &'static str> {
    let (signed, signature) = token.rsplit_once('.').ok_or(MALFORMED)?;
    let (header, claims) = signed.split_once('.').ok_or(MALFORMED)?;
    let header = decode_json(header).ok_or(MALFORMED)?;
    if header.get("alg").and_then(Value::as_str) != Some("HS256") {
        return Err(MALFORMED);
    }
    let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| MALFORMED)?;
    if secret.is_empty() || !equal(&hmac_sha256(secret, signed.as_bytes()), &signature) {
        return Err(NOT_SIGNED);
    }
    let claims = decode_json(claims).ok_or(MALFORMED)?;
    if text(&claims, "/iss") != "netlify" {
        return Err(NOT_NETLIFY);
    }
    if !equal(
        sha256_hex(body).as_bytes(),
        text(&claims, "/sha256").as_bytes(),
    ) {
        return Err(BODY_CHANGED);
    }
    let now = unix_seconds(now);
    if let Some(exp) = claims.get("exp") {
        let exp = exp.as_f64().ok_or(MALFORMED)?;
        if now.is_none_or(|now| now >= exp) {
            return Err(EXPIRED);
        }
    }
    if let Some(nbf) = claims.get("nbf") {
        let nbf = nbf.as_f64().ok_or(MALFORMED)?;
        if now.is_none_or(|now| nbf > now) {
            return Err(NOT_YET);
        }
    }
    Ok(())
}

/// The JSON in a base64url part of a JWS.
fn decode_json(part: &str) -> Option<Value> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
}

/// The HMAC-SHA256 of `message` under `key`.
fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

/// The SHA-256 of `data` in lowercase hex, as Node's
/// `createHash("sha256").update(buffer).digest("hex")` writes it.
fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(data) {
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0xf)]));
    }
    hex
}

/// The seconds since the Unix epoch of an RFC 3339 time such as
/// `2026-12-08T16:29:05.5Z` or `…+03:00`, fractions dropped; nothing when it
/// is not one.
fn unix_seconds(time: &str) -> Option<f64> {
    let field = |at: usize, len: usize| {
        let digits = time.get(at..at + len)?;
        digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse::<i64>().ok())?
    };
    let separators = [(4, b'-'), (7, b'-'), (13, b':'), (16, b':')];
    if !separators
        .iter()
        .all(|&(at, c)| time.as_bytes().get(at) == Some(&c))
        || !matches!(time.as_bytes().get(10), Some(b'T' | b't' | b' '))
    {
        return None;
    }
    let (year, month, day) = (field(0, 4)?, field(5, 2)?, field(8, 2)?);
    let (hour, minute, second) = (field(11, 2)?, field(14, 2)?, field(17, 2)?);
    let mut rest = time.get(19..)?;
    if let Some(fraction) = rest.strip_prefix('.') {
        rest = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let offset = match rest.as_bytes() {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let minutes = field(time.len() - 5, 2)? * 60 + field(time.len() - 2, 2)?;
            if *sign == b'+' { minutes } else { -minutes }
        }
        _ => return None,
    };
    // Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's
    // `days_from_civil`).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second - offset * 60;
    // Exact: a time this hook sees is far below 2^53 seconds.
    #[expect(clippy::cast_precision_loss, reason = "far below 2^53")]
    Some(seconds as f64)
}

/// The event a deploy stands for, if its site and branch are watched.
fn to_event(input: &HandleInput, name: &str, deploy: &Value) -> Option<EventOut> {
    let site_id = text(deploy, "/site_id");
    let site = match text(deploy, "/name") {
        "" => site_id,
        name => name,
    };
    let branch = text(deploy, "/branch");
    let sites = input.input_strs("sites");
    let branches = input.input_strs("branches");
    if !(sites.is_empty() || sites.contains(&site) || sites.contains(&site_id))
        || !(branches.is_empty() || branches.contains(&branch))
    {
        return None;
    }
    let id = text(deploy, "/id");
    let what = match name {
        "deploy.failed" => format!("Netlify deploy of {site} failed"),
        "deploy.succeeded" => format!("Netlify deploy of {site} succeeded"),
        "deploy.locked" => format!("Netlify site {site} was locked to a deploy"),
        _ => format!("Netlify site {site} was unlocked"),
    };
    let error = text(deploy, "/error_message");
    let deploy_url = first(deploy, &["/deploy_ssl_url", "/deploy_url"]);
    let site_url = first(deploy, &["/ssl_url", "/url"]);
    let admin = text(deploy, "/admin_url");
    let mut payload = what.clone();
    for (label, value) in [
        ("Error", error),
        ("Title", text(deploy, "/title")),
        ("Branch", branch),
        ("Commit", text(deploy, "/commit_ref")),
        ("Commit URL", text(deploy, "/commit_url")),
        ("Context", text(deploy, "/context")),
        ("State", text(deploy, "/state")),
        ("Deploy URL", deploy_url),
        ("Site URL", site_url),
        ("Admin", admin),
    ] {
        if !value.is_empty() {
            payload.extend(["\n", label, ": ", value]);
        }
    }
    let mut event = EventOut::new(name, Value::String(payload))
        // A site locked, unlocked and locked again: each a new event.
        .dedup_key(format!("{id}/{name}/{}", text(deploy, "/updated_at")))
        .subject(&what);
    for (q, a) in [
        ("Which site?", site),
        ("What is the site id?", site_id),
        ("What is the deploy id?", id),
        ("Which branch?", branch),
        ("Which commit?", text(deploy, "/commit_ref")),
        ("Why did it fail?", error),
        ("Where is the deploy?", deploy_url),
        ("Where is the site?", site_url),
        ("Where is it administered?", admin),
    ] {
        if !a.is_empty() {
            event = event.faq(q, a);
        }
    }
    Some(event)
}

/// The first of `pointers` in `value` that is a non-empty string.
fn first<'a>(value: &'a Value, pointers: &[&str]) -> &'a str {
    pointers
        .iter()
        .map(|p| text(value, p))
        .find(|t| !t.is_empty())
        .unwrap_or_default()
}

/// The string at `pointer` in `value`; empty when it is missing or not a
/// string.
fn text<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
