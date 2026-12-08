// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";
const NOW: &str = "2026-12-08T16:29:05Z";
/// [`NOW`] in seconds since the Unix epoch.
const NOW_SECONDS: i64 = 1_796_747_345;
/// The same, as the hook reads it.
const NOW_F64: f64 = 1_796_747_345.0;

/// The deploy of the docs' "Get deploy" example, byte for byte.
const DOCS_DEPLOY: &str = include_str!("../tests/fixtures/deploy.json");
/// The JWS the docs' Node example (`jsonwebtoken` 9.0.3, `jwt.sign({ iss:
/// "netlify", sha256 }, "your signature secret", { noTimestamp: true })`)
/// makes for [`DOCS_DEPLOY`], and its `validateSignature` takes.
const DOCS_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJuZXRsaWZ5Iiwic2hhMjU2IjoiNjk4MjZhODM5MzIxMWNjMjExMDQ0NDUwZmMwZWYxYmY3ZDkwMjYxMzFiN2RlOTczOTI3OGIxYjcyNDJhYTQ4OCJ9.d-DCrH6Ev0iu56SsDbPzzkTNc204glgNm5ChJr0Jo84";
/// The same with `iat` 1700000000 and `exp` 1700000300, which that
/// `validateSignature` refuses: "jwt expired".
const DOCS_EXPIRED_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJuZXRsaWZ5Iiwic2hhMjU2IjoiNjk4MjZhODM5MzIxMWNjMjExMDQ0NDUwZmMwZWYxYmY3ZDkwMjYxMzFiN2RlOTczOTI3OGIxYjcyNDJhYTQ4OCIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoxNzAwMDAwMzAwfQ.mziqXpQb5NiO_kzyavmKQRGHa-7Mvoxoa6e9iBt5JqA";

/// A JWS of `claims` with the header `header`, signed HS256 under `secret`.
fn jws(header: &Value, claims: &Value, secret: &str) -> String {
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = URL_SAFE_NO_PAD.encode(hmac_sha256(secret.as_bytes(), signed.as_bytes()));
    format!("{signed}.{signature}")
}

/// The token Netlify sends for `body` under [`SECRET`].
fn token(body: &str) -> String {
    jws(
        &json!({"alg": "HS256", "typ": "JWT"}),
        &json!({"iss": "netlify", "sha256": sha256_hex(body.as_bytes())}),
        SECRET,
    )
}

/// A request with `body`, `X-Webhook-Signature` `token` and the query
/// `event`, to a registration with [`SECRET`] that watches `sites` and
/// `branches` (none: every one).
fn request(
    body: &str,
    token: &str,
    event: Option<&str>,
    sites: &[&str],
    branches: &[&str],
) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("secret".into(), json!(SECRET));
    if !sites.is_empty() {
        inputs.insert("sites".into(), json!(sites));
    }
    if !branches.is_empty() {
        inputs.insert("branches".into(), json!(branches));
    }
    let mut query = std::collections::BTreeMap::new();
    if let Some(event) = event {
        query.insert("event".to_owned(), vec![event.to_owned()]);
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            query,
            headers: [("x-webhook-signature".to_owned(), vec![token.to_owned()])].into(),
            body: body.as_bytes().to_vec(),
        },
        inputs,
        now: NOW.into(),
    }
}

/// A signed delivery of the event `event` for `body`, to a registration
/// that watches every site and branch.
fn delivery(event: &str, body: &str) -> HandleInput {
    request(body, &token(body), Some(event), &[], &[])
}

/// A deploy with every field of the API's `deploy` definition the hook
/// reads, valued like the docs' examples.
fn deploy() -> String {
    json!({
        "id": "52465f435803544542000001",
        "site_id": "0d3a9d2f-ef94-4380-93df-27ee400e2048",
        "user_id": "51f60d2d5803545326000005",
        "build_id": "52465f435803544542000002",
        "state": "error",
        "name": "synergy",
        "url": "http://www.example.com",
        "ssl_url": "https://www.example.com",
        "admin_url": "https://api.netlify.com/sites/synergy",
        "deploy_url": "http://52465f435803544542000001.some-site.netlify.app",
        "deploy_ssl_url": "https://52465f435803544542000001.some-site.netlify.app",
        "screenshot_url": null,
        "error_message": "Build script returned non-zero exit code: 2",
        "branch": "main",
        "commit_ref": "8a0a1b2c3d4e5f60718293a4b5c6d7e8f9012345",
        "commit_url": "https://github.com/acme/synergy/commit/8a0a1b2c3d4e5f60718293a4b5c6d7e8f9012345",
        "skipped": false,
        "created_at": "2013-09-17T05:13:08Z",
        "updated_at": "2013-09-17T05:13:19Z",
        "title": "Fix the header",
        "context": "production",
        "locked": false,
    })
    .to_string()
}

/// The single event of an accepted request, which the manifest must declare.
fn one(output: Output) -> EventOut {
    assert!(output.accept, "{output:?}");
    let [event] = <[EventOut; 1]>::try_from(output.events).unwrap();
    assert!(
        manifest().events.iter().any(|e| e.name == event.name),
        "{} is not in the manifest",
        event.name
    );
    event
}

fn none(output: &Output) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, "");
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

fn faq(pairs: &[(&str, &str)]) -> Vec<Faq> {
    pairs
        .iter()
        .map(|(q, a)| Faq {
            q: (*q).into(),
            a: (*a).into(),
        })
        .collect()
}

#[test]
fn declares_its_inputs_and_events() {
    let mut manifest = serde_json::to_value(manifest()).unwrap();
    let icon = manifest["icon"].take();
    assert!(
        icon.as_str()
            .unwrap()
            .starts_with("data:image/svg+xml;base64,")
    );
    assert_eq!(
        manifest,
        json!({
            "abiVersion": 1, "name": "netlify", "version": env!("CARGO_PKG_VERSION"), "icon": null,
            "description": "Deploys failed and succeeded, sites locked and unlocked. Checks X-Webhook-Signature.",
            "inputs": [
                {"name": "secret", "label": "JWS secret token of the deploy notifications (HTTP POST request); end each one's URL with &event=deploy.failed, deploy.succeeded, deploy.locked or deploy.unlocked", "type": "string", "secret": true, "required": true},
                {"name": "sites", "label": "Site names or ids (empty is every site)", "placeholder": "my-site, 0d3a9d2f-ef94-4380-93df-27ee400e2048", "type": "array", "items": "string"},
                {"name": "branches", "label": "Branches deployed (empty is every branch)", "placeholder": "main", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "deploy.failed", "description": "A deploy failed: it did not complete"},
                {"name": "deploy.succeeded", "description": "A deploy succeeded: it is uploaded to Netlify's CDN"},
                {"name": "deploy.locked", "description": "The site was locked to a published deploy: auto publishing stopped"},
                {"name": "deploy.unlocked", "description": "The site's deploys were unlocked: auto publishing resumed"},
            ],
        })
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn takes_the_docs_example_signed_by_the_docs_node_code() {
    let mut input = request(DOCS_DEPLOY, DOCS_TOKEN, Some("deploy.succeeded"), &[], &[]);
    input
        .inputs
        .insert("secret".into(), json!("your signature secret"));
    let event = one(handle(&input));
    assert_eq!(event.name, "deploy.succeeded");
    assert_eq!(event.subject, "Netlify deploy of synergy succeeded");
    assert_eq!(
        event.payload,
        json!(
            "Netlify deploy of synergy succeeded\nState: old\n\
             Deploy URL: http://52465f435803544542000001.some-site.netlify.app\n\
             Site URL: http://www.example.com\nAdmin: https://api.netlify.com/sites/synergy"
        )
    );
    assert_eq!(
        event.dedup_key,
        "52465f435803544542000001/deploy.succeeded/2013-09-17T05:13:19Z"
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which site?", "synergy"),
            ("What is the deploy id?", "52465f435803544542000001"),
            (
                "Where is the deploy?",
                "http://52465f435803544542000001.some-site.netlify.app"
            ),
            ("Where is the site?", "http://www.example.com"),
            (
                "Where is it administered?",
                "https://api.netlify.com/sites/synergy"
            ),
        ])
    );
}

#[test]
fn refuses_the_docs_example_once_its_token_expired() {
    let mut input = request(
        DOCS_DEPLOY,
        DOCS_EXPIRED_TOKEN,
        Some("deploy.succeeded"),
        &[],
        &[],
    );
    input
        .inputs
        .insert("secret".into(), json!("your signature secret"));
    rejected(&handle(&input), EXPIRED);
}

#[test]
fn a_failed_deploy_says_why() {
    let event = one(handle(&delivery("deploy.failed", &deploy())));
    assert_eq!(event.name, "deploy.failed");
    assert_eq!(event.subject, "Netlify deploy of synergy failed");
    assert_eq!(
        event.payload,
        json!(
            "Netlify deploy of synergy failed\n\
             Error: Build script returned non-zero exit code: 2\n\
             Title: Fix the header\nBranch: main\n\
             Commit: 8a0a1b2c3d4e5f60718293a4b5c6d7e8f9012345\n\
             Commit URL: https://github.com/acme/synergy/commit/8a0a1b2c3d4e5f60718293a4b5c6d7e8f9012345\n\
             Context: production\nState: error\n\
             Deploy URL: https://52465f435803544542000001.some-site.netlify.app\n\
             Site URL: https://www.example.com\nAdmin: https://api.netlify.com/sites/synergy"
        )
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which site?", "synergy"),
            (
                "What is the site id?",
                "0d3a9d2f-ef94-4380-93df-27ee400e2048"
            ),
            ("What is the deploy id?", "52465f435803544542000001"),
            ("Which branch?", "main"),
            ("Which commit?", "8a0a1b2c3d4e5f60718293a4b5c6d7e8f9012345"),
            (
                "Why did it fail?",
                "Build script returned non-zero exit code: 2"
            ),
            (
                "Where is the deploy?",
                "https://52465f435803544542000001.some-site.netlify.app"
            ),
            ("Where is the site?", "https://www.example.com"),
            (
                "Where is it administered?",
                "https://api.netlify.com/sites/synergy"
            ),
        ])
    );
}

#[test]
fn locks_and_unlocks_are_events_each_time() {
    let locked = one(handle(&delivery("deploy.locked", &deploy())));
    assert_eq!(
        locked.subject,
        "Netlify site synergy was locked to a deploy"
    );
    let unlocked = one(handle(&delivery("deploy.unlocked", &deploy())));
    assert_eq!(unlocked.subject, "Netlify site synergy was unlocked");
    let mut later: Value = serde_json::from_str(&deploy()).unwrap();
    later["updated_at"] = json!("2013-09-18T05:13:19Z");
    let again = one(handle(&delivery("deploy.locked", &later.to_string())));
    assert_ne!(locked.dedup_key, unlocked.dedup_key);
    assert_ne!(locked.dedup_key, again.dedup_key);
}

#[test]
fn a_deploy_without_a_name_is_told_by_its_site_id() {
    let body = json!({"id": "d1", "site_id": "0d3a9d2f-ef94-4380-93df-27ee400e2048"}).to_string();
    let event = one(handle(&delivery("deploy.succeeded", &body)));
    assert_eq!(
        event.subject,
        "Netlify deploy of 0d3a9d2f-ef94-4380-93df-27ee400e2048 succeeded"
    );
}

#[test]
fn watches_some_sites_and_branches_only() {
    let body = deploy();
    let token = token(&body);
    let with = |sites: &[&str], branches: &[&str]| {
        handle(&request(
            &body,
            &token,
            Some("deploy.failed"),
            sites,
            branches,
        ))
    };
    one(with(&["synergy"], &[]));
    one(with(&["0d3a9d2f-ef94-4380-93df-27ee400e2048"], &["main"]));
    none(&with(&["other"], &[]));
    none(&with(&[], &["develop"]));
}

#[test]
fn needs_the_event_in_its_url() {
    let body = deploy();
    rejected(
        &handle(&request(&body, &token(&body), None, &[], &[])),
        NO_EVENT,
    );
    rejected(&handle(&delivery("deploy.started", &body)), NO_EVENT);
}

#[test]
fn refuses_a_body_that_is_not_json() {
    rejected(
        &handle(&delivery("deploy.failed", "{")),
        "the body is not JSON",
    );
}

#[test]
fn refuses_what_is_not_an_hs256_jws() {
    let body = deploy();
    let claims = json!({"iss": "netlify", "sha256": sha256_hex(body.as_bytes())});
    let signed = token(&body);
    let (unsigned, _) = signed.rsplit_once('.').unwrap();
    for token in [
        String::new(),
        "a.b".to_owned(),
        format!("!.{unsigned}"),
        jws(&json!({"alg": "none"}), &claims, SECRET),
        jws(&json!({"alg": "HS512"}), &claims, SECRET),
        jws(&json!("HS256"), &claims, SECRET),
        format!("{unsigned}.!"),
        format!("{signed}="),
    ] {
        let mut input = delivery("deploy.failed", &body);
        input
            .request
            .headers
            .insert("x-webhook-signature".into(), vec![token.clone()]);
        rejected(&handle(&input), MALFORMED);
    }
    let mut input = delivery("deploy.failed", &body);
    input.request.headers.clear();
    rejected(&handle(&input), MALFORMED);
}

#[test]
fn refuses_another_secret_or_none() {
    let body = deploy();
    let mut input = delivery("deploy.failed", &body);
    input.inputs.insert("secret".into(), json!("other"));
    rejected(&handle(&input), NOT_SIGNED);
    input.inputs.remove("secret");
    rejected(&handle(&input), NOT_SIGNED);
    // Signed under the empty secret, which never matches.
    let header = json!({"alg": "HS256"});
    let claims = json!({"iss": "netlify", "sha256": sha256_hex(body.as_bytes())});
    input.inputs.insert("secret".into(), json!(""));
    input.request.headers.insert(
        "x-webhook-signature".into(),
        vec![jws(&header, &claims, "")],
    );
    rejected(&handle(&input), NOT_SIGNED);
}

/// A delivery of [`deploy`] whose token carries `claims`.
fn claimed(claims: &Value) -> Output {
    let body = deploy();
    let token = jws(&json!({"alg": "HS256", "typ": "JWT"}), claims, SECRET);
    handle(&request(&body, &token, Some("deploy.failed"), &[], &[]))
}

#[test]
fn checks_the_claims() {
    let sha256 = sha256_hex(deploy().as_bytes());
    // Signed claims that are not JSON.
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#);
    let signed = format!("{header}.{}", URL_SAFE_NO_PAD.encode("{"));
    let token = format!(
        "{signed}.{}",
        URL_SAFE_NO_PAD.encode(hmac_sha256(SECRET.as_bytes(), signed.as_bytes()))
    );
    rejected(
        &handle(&request(&deploy(), &token, Some("deploy.failed"), &[], &[])),
        MALFORMED,
    );
    rejected(&claimed(&json!({"sha256": sha256})), NOT_NETLIFY);
    rejected(
        &claimed(&json!({"iss": "Netlify", "sha256": sha256})),
        NOT_NETLIFY,
    );
    rejected(&claimed(&json!({"iss": "netlify"})), BODY_CHANGED);
    rejected(
        &claimed(&json!({"iss": "netlify", "sha256": sha256.to_uppercase()})),
        BODY_CHANGED,
    );
    rejected(
        &claimed(&json!({"iss": "netlify", "sha256": sha256_hex(b"{}")})),
        BODY_CHANGED,
    );
}

#[test]
fn checks_exp_and_nbf_against_now() {
    let sha256 = sha256_hex(deploy().as_bytes());
    let at = |exp: Value, nbf: Value| {
        let mut claims = json!({"iss": "netlify", "sha256": sha256});
        if !exp.is_null() {
            claims["exp"] = exp;
        }
        if !nbf.is_null() {
            claims["nbf"] = nbf;
        }
        claimed(&claims)
    };
    one(at(json!(NOW_SECONDS + 1), json!(NOW_SECONDS)));
    one(at(json!(NOW_F64 + 0.5), Value::Null));
    rejected(&at(json!(NOW_SECONDS), Value::Null), EXPIRED);
    rejected(&at(Value::Null, json!(NOW_SECONDS + 1)), NOT_YET);
    rejected(&at(json!("soon"), Value::Null), MALFORMED);
    rejected(&at(Value::Null, json!("soon")), MALFORMED);
    // Without the time, no token with one is taken.
    let claims = json!({"iss": "netlify", "sha256": sha256, "nbf": 0});
    let body = deploy();
    let token = jws(&json!({"alg": "HS256"}), &claims, SECRET);
    let mut input = request(&body, &token, Some("deploy.failed"), &[], &[]);
    input.now = String::new();
    rejected(&handle(&input), NOT_YET);
}

#[test]
fn reads_rfc_3339_times() {
    let seconds = |time| unix_seconds(time);
    assert_eq!(seconds(NOW), Some(NOW_F64));
    assert_eq!(seconds("2026-12-08t16:29:05.123456z"), Some(NOW_F64));
    assert_eq!(seconds("2026-12-08T19:29:05+03:00"), Some(NOW_F64));
    assert_eq!(seconds("2026-12-08 13:29:05-03:00"), Some(NOW_F64));
    assert_eq!(seconds("2024-02-29T23:59:59Z"), Some(1_709_251_199.0));
    assert_eq!(seconds("2000-01-01T00:00:00Z"), Some(946_684_800.0));
    assert_eq!(seconds("1969-12-31T23:59:59Z"), Some(-1.0));
    for bad in [
        "",
        "2026-12-08",
        "2026/12/08T16:29:05Z",
        "2026-12-08X16:29:05Z",
        "2026-12-08T16:29:5xZ",
        "+026-12-08T16:29:05Z",
        "2026-12-08T16:29:05",
        "2026-12-08T16:29:05+0300",
        "2026-12-08T16:29:05+03:x0",
    ] {
        assert_eq!(seconds(bad), None, "{bad}");
    }
}
