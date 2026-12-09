// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::json;

use super::*;

const SECRET: &str = "s3cret";

/// The example payloads of Cloudflare's webhook payload schema reference,
/// cut from the page as they are: the envelope every notification follows,
/// and three of its examples by alert type.
const SCHEMA: &str = include_str!("../testdata/schema.json");
const HEALTH_CHECK: &str = include_str!("../testdata/health_check.json");
const DDOS_L7: &str = include_str!("../testdata/ddos_l7.json");
const WORKERS_OBSERVABILITY: &str = include_str!("../testdata/workers_observability.json");

/// The body a destination's **Save and Test** sends, from Cloudflare's
/// "Configure webhooks" page.
const TEST_MESSAGE: &str = include_str!("../testdata/test_message.json");

const NO_SECRET: &str = "cf-webhook-auth does not match the secret";

/// A request with `headers` to a registration whose secret is `secret`.
fn delivery(headers: &[(&str, &str)], body: impl AsRef<[u8]>, secret: &str) -> HandleInput {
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
            body: body.as_ref().to_vec(),
            ..Request::default()
        },
        inputs: [("secret".to_owned(), json!(secret))].into_iter().collect(),
        now: String::new(),
    }
}

fn send(body: impl AsRef<[u8]>) -> Output {
    handle(&delivery(&[(SECRET_HEADER, SECRET)], body, SECRET))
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

/// `body` as JSON with `changes` over it (a `null` removes the field).
fn changed(body: &str, changes: &Value) -> String {
    let mut value: Value = serde_json::from_str(body).unwrap();
    for (key, change) in changes.as_object().unwrap() {
        if change.is_null() {
            value.as_object_mut().unwrap().remove(key);
        } else {
            value[key] = change.clone();
        }
    }
    value.to_string()
}

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "cloudflare");
    assert_eq!(manifest.version, "1.0.0");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("secret", true, true)]);
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    let listed: Vec<_> = EVENTS.iter().map(|(_, name, ..)| *name).collect();
    assert_eq!(events, listed);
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
fn refuses_a_request_without_the_secret() {
    for headers in [
        &[][..],
        &[(SECRET_HEADER, "wrong")],
        &[(SECRET_HEADER, "s3cret ")],
        &[("cf-webhook-auth-x", SECRET)],
    ] {
        rejected(&handle(&delivery(headers, HEALTH_CHECK, SECRET)), NO_SECRET);
    }
}

#[test]
fn an_empty_secret_never_matches() {
    rejected(
        &handle(&delivery(&[(SECRET_HEADER, "")], HEALTH_CHECK, "")),
        NO_SECRET,
    );
    rejected(&handle(&delivery(&[], HEALTH_CHECK, "")), NO_SECRET);
}

#[test]
fn refuses_a_body_that_is_not_json() {
    rejected(&send("not json"), "the body is not JSON");
}

#[test]
fn the_test_message_writes_nothing() {
    none(&send(TEST_MESSAGE));
}

#[test]
fn alert_types_it_does_not_read_write_nothing() {
    none(&send(DDOS_L7));
    none(&send(WORKERS_OBSERVABILITY));
    none(&send(SCHEMA));
    none(&send("[]"));
    none(&send(changed(HEALTH_CHECK, &json!({"alert_type": 7}))));
}

#[test]
fn a_health_check_status_change() {
    let event = one(send(HEALTH_CHECK));
    assert_eq!(event.name, "health_check.changed");
    assert_eq!(
        event.subject,
        "Cloudflare health check: The description of my Cloudflare notification."
    );
    assert_eq!(
        event.dedup_key,
        format!(
            "health_check_status_notification/000eaa907ed24e78946d3a93adb2ae57/ALERT_STATE_EVENT_START/1136214245/{}",
            digest("The description of my Cloudflare notification.")
        )
    );
    assert_eq!(
        event.payload,
        "The description of my Cloudflare notification.\n\
         Notification: Example Cloudflare Notification\n\
         Alert type: health_check_status_notification\n\
         State: started\n\
         At: 2006-01-02T15:04:05Z\n\
         Account: 9035f53656c247e895c5a6939ae8a0e0\n\
         actual_code: 0\n\
         expected_codes: string\n\
         health_check_id: string\n\
         name: string\n\
         preview: false\n\
         reason: string\n\
         severity: string\n\
         state_correlation_id: string\n\
         state_event: string\n\
         status: string\n\
         time: string"
    );
    assert_eq!(
        event.faq,
        faq(&[
            (
                "What happened?",
                "The description of my Cloudflare notification."
            ),
            ("Which notification?", "Example Cloudflare Notification"),
            ("Which alert type?", "health_check_status_notification"),
            ("Which health check?", "string"),
            ("What is its status?", "string"),
            ("Why?", "string"),
            ("Which account?", "9035f53656c247e895c5a6939ae8a0e0"),
            (
                "Which notification policy id?",
                "749b911ea5d04344a58e45edd099b328"
            ),
            (
                "Which alert does it belong to?",
                "000eaa907ed24e78946d3a93adb2ae57"
            ),
        ])
    );
}

#[test]
fn each_alert_type_it_reads_writes_its_event() {
    for (kind, name, label, _) in EVENTS {
        let body = changed(
            SCHEMA,
            &json!({"alert_type": kind, "alert_event": END, "text": "Down."}),
        );
        let event = one(send(body));
        assert_eq!(event.name, name);
        assert_eq!(event.subject, format!("Cloudflare {label} ended: Down."));
        assert_eq!(
            event.dedup_key,
            format!("{kind}/string/{END}/1136214245/{}", digest("Down."))
        );
        assert_eq!(
            event.payload,
            format!(
                "Down.\n\
                 Notification: string\n\
                 Alert type: {kind}\n\
                 State: ended\n\
                 At: 2006-01-02T15:04:05Z\n\
                 Account: string"
            )
        );
        let asked: Vec<_> = event.faq.iter().map(|f| f.q.as_str()).collect();
        assert_eq!(
            asked,
            [
                "What happened?",
                "Which notification?",
                "Which alert type?",
                "Has it ended?",
                "Which account?",
                "Which notification policy id?",
                "Which alert does it belong to?",
            ]
        );
        assert_eq!(event.faq[3].a, "yes");
    }
}

#[test]
fn only_what_the_notification_says_is_written() {
    let body = json!({"alert_type": "tunnel_health_event", "name": "Tunnels", "ts": "soon"});
    let event = one(send(body.to_string()));
    assert_eq!(event.subject, "Cloudflare tunnel health");
    assert_eq!(event.dedup_key, "");
    assert_eq!(
        event.payload,
        "A Cloudflare tunnel health notification\n\
         Notification: Tunnels\n\
         Alert type: tunnel_health_event"
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which notification?", "Tunnels"),
            ("Which alert type?", "tunnel_health_event"),
        ])
    );
    let ended = json!({"alert_type": "incident_alert", "alert_event": END});
    let event = one(send(ended.to_string()));
    assert_eq!(event.subject, "Cloudflare incident ended");
    assert_eq!(
        event.payload,
        "A Cloudflare incident notification ended\n\
         Alert type: incident_alert\n\
         State: ended"
    );
}

#[test]
fn an_other_alert_event_is_written_as_it_comes() {
    let body = changed(
        HEALTH_CHECK,
        &json!({"alert_event": "ALERT_STATE_EVENT_OTHER"}),
    );
    let event = one(send(body));
    assert!(
        event
            .payload
            .as_str()
            .unwrap()
            .contains("\nState: ALERT_STATE_EVENT_OTHER\n")
    );
    assert!(!event.subject.contains("ended"));
}

#[test]
fn data_values_are_one_line_each_and_cut() {
    let long = "x".repeat(MAX_VALUE + 1);
    let body = changed(
        HEALTH_CHECK,
        &json!({
            "policy_name": null,
            "data": {"reason": "two\n lines", "list": [1, "a"], "long": long}
        }),
    );
    let event = one(send(body));
    let cut = format!("long: {}…", "x".repeat(MAX_VALUE - 1));
    for want in [cut.as_str(), "list: [1,\"a\"]", "reason: two lines"] {
        assert!(
            event
                .payload
                .as_str()
                .unwrap()
                .lines()
                .any(|line| line == want),
            "{want}: {}",
            event.payload
        );
    }
    assert!(event.faq.contains(&Faq {
        q: "Why?".into(),
        a: "two lines".into()
    }));
    assert!(event.faq.contains(&Faq {
        q: "Which notification?".into(),
        a: "Example Cloudflare Notification".into()
    }));
    let at = format!("{}…", "x".repeat(MAX_VALUE - 1));
    assert_eq!(line(&json!("x".repeat(MAX_VALUE))), "x".repeat(MAX_VALUE));
    assert_eq!(line(&json!(long)), at);
}

#[test]
fn a_long_text_makes_a_cut_subject() {
    let text =
        "An incident affecting Cloudflare Pages builds in all regions was resolved after an hour";
    let body = changed(
        HEALTH_CHECK,
        &json!({"alert_type": "incident_alert", "text": text}),
    );
    let event = one(send(body));
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject(&format!("Cloudflare incident: {text}"))
    );
    assert!(event.subject.ends_with('…'));
}

#[test]
fn times_are_written_in_utc() {
    assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
    assert_eq!(rfc3339(-1), "1969-12-31T23:59:59Z");
    assert_eq!(rfc3339(1_136_214_245), "2006-01-02T15:04:05Z");
    assert_eq!(rfc3339(1_719_792_000), "2024-07-01T00:00:00Z");
    assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
}

/// Two notifications of one alert in the same second are two events; the
/// same notification sent twice is one; without `ts`, no key.
#[test]
fn the_key_tells_notifications_of_one_alert_apart() {
    let key = |text: &str| {
        one(send(changed(
            SCHEMA,
            &json!({"alert_type": "pages_event_alert", "text": text}),
        )))
        .dedup_key
    };
    assert_ne!(key("Deployment started"), key("Deployment failed"));
    assert_eq!(key("Deployment failed"), key("Deployment failed"));
    assert_eq!(digest("Down.").len(), 16);
    let no_ts = changed(
        SCHEMA,
        &json!({"alert_type": "pages_event_alert", "ts": null}),
    );
    assert_eq!(one(send(no_ts)).dedup_key, "");
}
