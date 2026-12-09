// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};
use sha2::Sha256;

use super::*;

/// The `signing_secret` of the Platform Webhooks page's examples, a plain
/// string.
const SECRET: &str = "your-signing-secret";

/// When the tests' deliveries were signed, and the host's time then.
const SIGNED: &str = "1767225600";
const NOW: &str = "2026-01-01T00:00:00Z";

/// The two envelope examples of Supabase's documentation, as they are: a
/// project paused for inactivity (Platform Webhooks page) and one paused by
/// a user (Platform Webhook Events page).
const PAUSED: &str = include_str!("../testdata/envelope_paused.json");
const PAUSED_BY_USER: &str = include_str!("../testdata/envelope_paused_by_user.json");

/// The payload examples of the Platform Webhook Events page, as they are.
const CREATED: &str = include_str!("../testdata/created.json");
const RESTORED: &str = include_str!("../testdata/restored.json");
const STATUS_CHANGED: &str = include_str!("../testdata/status_changed.json");
const BRANCH_CREATED: &str = include_str!("../testdata/branch_created.json");
const BRANCH_REMOVED: &str = include_str!("../testdata/branch_removed.json");
const PROJECT_SECRET_API_KEY: &str = include_str!("../testdata/project_secret_api_key.json");
const PROJECT_SECRET_PAT: &str = include_str!("../testdata/project_secret_pat.json");
const ORGANIZATION_SECRET: &str = include_str!("../testdata/organization_secret.json");

const ID: &str = "01941e0e-e04e-7e43-b8e5-c4d79862b8df";
const USER: &str = "6cf38595-f5ff-43ca-ba0f-84617bbe192e";

/// The delivery of event `kind` with `payload` (one of the page's payload
/// examples), in the envelope of the Platform Webhooks page's example:
/// its `id`, `timestamp`, `organization_slug` and `project_ref`.
fn envelope(kind: &str, payload: &str) -> String {
    let mut fields: Map<String, Value> = serde_json::from_str(payload).unwrap();
    fields.insert("organization_slug".into(), json!("my-org"));
    fields.insert("project_ref".into(), json!("abcdefghijklmnoprstu"));
    json!({
        "id": ID,
        "type": kind,
        "timestamp": "2025-01-01T12:00:00.000Z",
        "payload": fields,
    })
    .to_string()
}

/// `v1,` and the base64 HMAC-SHA256 of `id.timestamp.body` under `key`.
fn signature(key: &[u8], id: &str, timestamp: &str, body: &str) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    mac.update(format!("{id}.{timestamp}.{body}").as_bytes());
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}

/// A request with `headers` to a registration with `inputs`, at `now`.
fn delivery(headers: &[(&str, &str)], body: &str, inputs: &Value, now: &str) -> HandleInput {
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_ascii_lowercase(), vec![(*value).to_owned()]))
                .collect(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs: inputs.as_object().cloned().unwrap_or_default(),
        now: now.into(),
    }
}

/// `body` signed with [`SECRET`] as Supabase signs it, to a registration
/// with `inputs` (and the secret).
fn send_with(body: &str, inputs: &Value) -> Output {
    let id = serde_json::from_str::<Value>(body).map_or_default(|v| text(&v, &["id"]));
    let signed = signature(SECRET.as_bytes(), &id, SIGNED, body);
    let mut all = inputs.clone();
    all["secret"] = json!(SECRET);
    handle(&delivery(
        &[
            ("webhook-id", &id),
            ("webhook-timestamp", SIGNED),
            ("webhook-signature", &signed),
        ],
        body,
        &all,
        NOW,
    ))
}

fn send(body: &str) -> Output {
    send_with(body, &json!({}))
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
            q: (*q).to_owned(),
            a: (*a).to_owned(),
        })
        .collect()
}

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "supabase");
    assert_eq!(manifest.version, "1.0.0");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("secret", true, true), ("projects", false, false)]);
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "project.paused",
            "project.restored",
            "project.unhealthy",
            "project.recovered",
            "branch.created",
            "branch.removed",
            "secret.leaked"
        ]
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_icon_is_safe() {
    let svg = include_str!("../icon.svg");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    for bad in ["<script", " href", "url(", " on", "<style"] {
        assert!(!svg.contains(bad), "{bad}");
    }
}

#[test]
fn takes_the_signature_of_the_standard_webhooks_libraries() {
    // Signed by `standardwebhooks` 1.4.2 (npm), `new Webhook(SECRET,
    // { format: 'raw' }).sign(id, 2026-01-01T00:00:00Z, body)`: a plain
    // string secret.
    let signed = "v1,HJHck0zDKx3jBg87/srUINdL1nDopkNlq4tGYBsssEY=";
    let headers = [
        ("webhook-id", ID),
        ("webhook-timestamp", SIGNED),
        ("webhook-signature", signed),
    ];
    let inputs = json!({"secret": SECRET});
    let event = one(handle(&delivery(&headers, PAUSED, &inputs, NOW)));
    assert_eq!(event.name, "project.paused");
    // The Standard Webhooks specification's own vector
    // (`test_sign_function`): a `whsec_` base64 secret. Its body is no
    // Supabase event, so nothing is written.
    let headers = [
        ("webhook-id", "msg_p5jXN8AQM9LWM0D4loKWxJek"),
        ("webhook-timestamp", "1614265330"),
        (
            "webhook-signature",
            "v1,bm9ldHU= v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
        ),
    ];
    let inputs = json!({"secret": "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"});
    none(&handle(&delivery(
        &headers,
        r#"{"test": 2432232314}"#,
        &inputs,
        "2021-02-25T15:02:10Z",
    )));
}

#[test]
fn refuses_what_is_not_signed_right() {
    let signed = signature(SECRET.as_bytes(), ID, SIGNED, PAUSED);
    let inputs = json!({"secret": SECRET});
    let with = |headers: &[(&str, &str)], secret: &str, now: &str| {
        handle(&delivery(headers, PAUSED, &json!({"secret": secret}), now))
    };
    let all = [
        ("webhook-id", ID),
        ("webhook-timestamp", SIGNED),
        ("webhook-signature", signed.as_str()),
    ];
    for (output, reason) in [
        (with(&all, "", NOW), "the signing secret is empty"),
        (
            with(&all, "whsec_!!", NOW),
            "the signing secret starts with whsec_ but is not base64",
        ),
        (with(&all[..2], SECRET, NOW), "webhook-signature is missing"),
        (with(&all[1..], SECRET, NOW), "webhook-id is missing"),
        (
            with(&[all[0], all[2]], SECRET, NOW),
            "webhook-timestamp is missing",
        ),
        (
            with(
                &[all[0], ("webhook-timestamp", "soon"), all[2]],
                SECRET,
                NOW,
            ),
            "webhook-timestamp is not a Unix time",
        ),
        (
            with(&all, SECRET, ""),
            "the host gave no time to check webhook-timestamp",
        ),
        (
            with(&all, SECRET, "2026-01-01T00:05:01Z"),
            "webhook-timestamp is more than 5 minutes from now",
        ),
        (
            with(&all, SECRET, "2025-12-31T23:54:59Z"),
            "webhook-timestamp is more than 5 minutes from now",
        ),
        (
            with(&all, "another-secret", NOW),
            "webhook-signature does not match the signing secret",
        ),
        (
            with(
                &[all[0], all[1], ("webhook-signature", "v2,abc")],
                SECRET,
                NOW,
            ),
            "webhook-signature does not match the signing secret",
        ),
    ] {
        rejected(&output, reason);
    }
    let at_the_edge = handle(&delivery(&all, PAUSED, &inputs, "2026-01-01T00:05:00Z"));
    assert!(at_the_edge.accept);
}

#[test]
fn refuses_a_signed_body_that_is_not_json() {
    let signed = signature(SECRET.as_bytes(), ID, SIGNED, "nope");
    let headers = [
        ("webhook-id", ID),
        ("webhook-timestamp", SIGNED),
        ("webhook-signature", signed.as_str()),
    ];
    rejected(
        &handle(&delivery(&headers, "nope", &json!({"secret": SECRET}), NOW)),
        "the body is not JSON",
    );
}

#[test]
fn a_project_paused_for_inactivity() {
    let event = one(send(PAUSED));
    assert_eq!(event.name, "project.paused");
    assert_eq!(
        event.subject,
        "Supabase: project abcdefghijklmnoprstu paused (inactivity)"
    );
    assert_eq!(event.dedup_key, ID);
    assert_eq!(
        event.payload,
        "Supabase project abcdefghijklmnoprstu paused (inactivity)\n\
         Type: v1.project.paused\n\
         Organization: my-org\n\
         Project: abcdefghijklmnoprstu\n\
         At: 2025-01-01T12:00:00.000Z\n\
         Why was it paused: inactivity"
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which organization?", "my-org"),
            ("Which project?", "abcdefghijklmnoprstu"),
            ("Who did it?", "Supabase (no user)"),
            ("Why was it paused?", "inactivity"),
        ])
    );
}

#[test]
fn a_project_paused_by_a_user() {
    let event = one(send(PAUSED_BY_USER));
    assert_eq!(event.name, "project.paused");
    assert_eq!(event.subject, "Supabase: project your-project-ref paused");
    assert_eq!(event.dedup_key, "019f3c9c-c758-766d-acb2-94eb089b3f69");
    assert_eq!(
        event.payload,
        format!(
            "Supabase project your-project-ref paused\n\
             Type: v1.project.paused\n\
             Organization: your-org-slug\n\
             Project: your-project-ref\n\
             By: {USER}\n\
             At: 2026-07-07T12:45:35.449Z"
        )
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which organization?", "your-org-slug"),
            ("Which project?", "your-project-ref"),
            ("Who did it?", USER),
        ])
    );
}

#[test]
fn a_project_restored() {
    let event = one(send(&envelope("v1.project.restored", RESTORED)));
    assert_eq!(event.name, "project.restored");
    assert_eq!(
        event.subject,
        "Supabase: project abcdefghijklmnoprstu restored"
    );
}

#[test]
fn a_project_that_turns_unhealthy_or_fails() {
    for status in UNHEALTHY {
        let payload =
            json!({"previous_status": "ACTIVE_HEALTHY", "current_status": status, "actor": null});
        let event = one(send(&envelope(
            "v1.project.status.changed",
            &payload.to_string(),
        )));
        assert_eq!(event.name, "project.unhealthy");
        assert_eq!(
            event.subject,
            format!("Supabase: project abcdefghijklmnoprstu is {status}")
        );
        assert!(event.faq.contains(&Faq {
            q: "What is its status?".into(),
            a: status.into()
        }));
        assert!(event.payload.as_str().unwrap().ends_with(&format!(
            "What is its status: {status}\nWhat was it: ACTIVE_HEALTHY"
        )));
    }
}

#[test]
fn a_project_that_recovers() {
    let payload = json!({"previous_status": "ACTIVE_UNHEALTHY", "current_status": "ACTIVE_HEALTHY", "actor": null});
    let event = one(send(&envelope(
        "v1.project.status.changed",
        &payload.to_string(),
    )));
    assert_eq!(event.name, "project.recovered");
    assert_eq!(
        event.subject,
        "Supabase: project abcdefghijklmnoprstu recovered from ACTIVE_UNHEALTHY"
    );
}

#[test]
fn ordinary_status_changes_write_nothing() {
    // The page's example: back to healthy after a restart.
    none(&send(&envelope(
        "v1.project.status.changed",
        STATUS_CHANGED,
    )));
    let payload = json!({"previous_status": "ACTIVE_HEALTHY", "current_status": "UPGRADING"});
    none(&send(&envelope(
        "v1.project.status.changed",
        &payload.to_string(),
    )));
    // A retried restore ends RESTORING -> ACTIVE_HEALTHY: the delivery can't
    // tell it from a normal restore, so it is no `project.recovered`.
    let payload = json!({"previous_status": "RESTORING", "current_status": "ACTIVE_HEALTHY"});
    none(&send(&envelope(
        "v1.project.status.changed",
        &payload.to_string(),
    )));
}

#[test]
fn preview_branches_created_and_removed() {
    for (kind, payload, name, verb) in [
        (
            "v1.project.branch.created",
            BRANCH_CREATED,
            "branch.created",
            "created in",
        ),
        (
            "v1.project.branch.removed",
            BRANCH_REMOVED,
            "branch.removed",
            "removed from",
        ),
    ] {
        let event = one(send(&envelope(kind, payload)));
        assert_eq!(event.name, name);
        assert_eq!(
            event.subject,
            format!("Supabase: branch feature/login {verb} abcdefghijklmnoprstu")
        );
        assert_eq!(
            event.faq,
            faq(&[
                ("Which organization?", "my-org"),
                ("Which project?", "abcdefghijklmnoprstu"),
                ("Who did it?", USER),
                ("Which branch?", "feature/login"),
                ("What is its ref?", "abcdefghijklmnoprstu"),
                ("Which Git branch?", "feature/login"),
                ("Is it the default branch?", "false"),
            ])
        );
    }
}

#[test]
fn a_leaked_secret_api_key() {
    let event = one(send(&envelope(
        "v1.project.secrets.leaked",
        PROJECT_SECRET_API_KEY,
    )));
    assert_eq!(event.name, "secret.leaked");
    assert_eq!(
        event.subject,
        "Supabase: secret API Key (sb_secret_abcd) leaked and revoked"
    );
    assert_eq!(
        event.payload,
        "Supabase secret API Key (sb_secret_abcd) leaked and revoked\n\
         Type: v1.project.secrets.leaked\n\
         Organization: my-org\n\
         Project: abcdefghijklmnoprstu\n\
         At: 2025-01-01T12:00:00.000Z\n\
         What kind of secret: secret_api_key\n\
         What is it called: API Key\n\
         What does it start with: sb_secret_abcd\n\
         Where was it found: https://github.com/some-organization/some-repository"
    );
}

#[test]
fn a_leaked_personal_access_token() {
    let event = one(send(&envelope(
        "v1.project.secrets.leaked",
        PROJECT_SECRET_PAT,
    )));
    assert_eq!(event.name, "secret.leaked");
    assert!(event.faq.contains(&Faq {
        q: "Whose token is it?".into(),
        a: USER.into()
    }));
    assert!(!event.faq.iter().any(|f| f.q == "Where was it found?"));
}

#[test]
fn an_organization_event_names_no_project() {
    let mut body: Value = serde_json::from_str(&envelope(
        "v1.organization.secrets.leaked",
        ORGANIZATION_SECRET,
    ))
    .unwrap();
    body["payload"]["project_ref"] = Value::Null;
    let body = body.to_string();
    let event = one(send(&body));
    assert_eq!(event.name, "secret.leaked");
    assert_eq!(
        event.subject,
        "Supabase: secret My token (sbp_fc12345abcde) leaked and revoked"
    );
    assert!(!event.faq.iter().any(|f| f.q == "Which project?"));
    // It names no project, so a project filter lets it through.
    one(send_with(&body, &json!({"projects": ["someone-else"]})));
}

#[test]
fn a_registration_may_watch_some_projects() {
    let body = envelope("v1.project.restored", RESTORED);
    none(&send_with(&body, &json!({"projects": ["someone-else"]})));
    one(send_with(
        &body,
        &json!({"projects": ["someone-else", " abcdefghijklmnoprstu "]}),
    ));
}

#[test]
fn a_test_event_says_so() {
    let mut payload: Value = serde_json::from_str(RESTORED).unwrap();
    payload["is_test"] = json!(true);
    let event = one(send(&envelope("v1.project.restored", &payload.to_string())));
    assert_eq!(
        event.subject,
        "Test: Supabase: project abcdefghijklmnoprstu restored"
    );
    assert!(
        event
            .payload
            .as_str()
            .unwrap()
            .starts_with("Test: Supabase")
    );
    assert_eq!(event.faq.last().unwrap().a, "yes");
}

#[test]
fn other_events_and_versions_write_nothing() {
    none(&send(&envelope("v1.project.created", CREATED)));
    none(&send(&envelope("v2.project.paused", RESTORED)));
    none(&send("[]"));
    none(&send(r#"{"id": "x", "type": 7}"#));
}

#[test]
fn without_an_id_in_the_body_the_header_is_the_dedup_key() {
    let mut body: Value = serde_json::from_str(PAUSED).unwrap();
    body.as_object_mut().unwrap().remove("id");
    let body = body.to_string();
    let signed = signature(SECRET.as_bytes(), "h-1", SIGNED, &body);
    let headers = [
        ("webhook-id", "h-1"),
        ("webhook-timestamp", SIGNED),
        ("webhook-signature", signed.as_str()),
    ];
    let event = one(handle(&delivery(
        &headers,
        &body,
        &json!({"secret": SECRET}),
        NOW,
    )));
    assert_eq!(event.dedup_key, "h-1");
}

#[test]
fn a_missing_payload_and_reason_leave_their_lines_out() {
    let body = json!({"id": "p", "type": "v1.project.paused"}).to_string();
    let event = one(send(&body));
    assert_eq!(
        event.subject,
        "Supabase: project of the organization paused"
    );
    assert_eq!(
        event.payload,
        "Supabase project of the organization paused\nType: v1.project.paused"
    );
}

#[test]
fn numbers_and_booleans_are_written_out() {
    let value = json!({"a": 1, "b": true, "c": [1], "d": " x "});
    assert_eq!(text(&value, &["a"]), "1");
    assert_eq!(text(&value, &["b"]), "true");
    assert_eq!(text(&value, &["c"]), "");
    assert_eq!(text(&value, &["d"]), "x");
    assert_eq!(text(&value, &["e", "f"]), "");
}
