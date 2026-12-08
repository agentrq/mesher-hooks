// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";
const NOT_JSON: &str = "the body is not JSON";

/// A delivery signed with [`SECRET`], to a registration that watches
/// `projects` and `targets` (none: every one).
fn delivery(body: impl AsRef<[u8]>, projects: &[&str], targets: &[&str]) -> HandleInput {
    let body = body.as_ref();
    let mut inputs = Map::new();
    inputs.insert("secret".into(), json!(SECRET));
    if !projects.is_empty() {
        inputs.insert("projects".into(), json!(projects));
    }
    if !targets.is_empty() {
        inputs.insert("targets".into(), json!(targets));
    }
    let signature = hmac_sha1_hex(SECRET.as_bytes(), body);
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: [("x-vercel-signature".to_owned(), vec![signature])].into(),
            body: body.to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
}

/// A delivery of the event `kind` with every field the docs list for the
/// deployment events (webhooks-api, "Supported Event Types"), in the
/// envelope of the docs' example (webhooks, "Events"), with `target`.
fn deployment(kind: &str, target: &Value) -> String {
    json!({
        "id": "uev_7Nx0Q8Vh2bT0dVqH3fJ9mUeA",
        "type": kind,
        "createdAt": 1_700_000_000_000_u64,
        "payload": {
            "team": {"id": "team_4FWx5KQoEZnN0NcHxF5kGx3Y"},
            "user": {"id": "uRzJwK5r5p9aHk0mL2qN7tVe"},
            "deployment": {
                "id": "dpl_2vYgW7yV5H3hXq8n3kQ9fJm1",
                "meta": {},
                "url": "my-app-k3j2h1g0f.vercel.app",
                "name": "my-app",
            },
            "links": {
                "deployment": "https://vercel.com/acme/my-app/2vYgW7yV5H3hXq8n3kQ9fJm1",
                "project": "https://vercel.com/acme/my-app",
            },
            "target": target,
            "project": {"id": "prj_12HKQaOmR5t5Uy6vdcQsNIiZgHGB"},
            "plan": "pro",
            "regions": ["iad1"],
        },
        "region": "iad1",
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
            "abiVersion": 1, "name": "vercel", "version": env!("CARGO_PKG_VERSION"), "icon": null,
            "description": "Deployments failed, succeeded, ready, canceled and promoted. Checks x-vercel-signature.",
            "inputs": [
                {"name": "secret", "label": "Secret shown when the account webhook was created, or the integration's Integration Secret", "type": "string", "secret": true, "fromProvider": true, "required": true},
                {"name": "projects", "label": "Project names or ids (empty is every project)", "placeholder": "my-app, prj_12HKQaOmR5t5Uy6vdcQsNIiZgHGB", "type": "array", "items": "string"},
                {"name": "targets", "label": "Targets: production, staging or preview, a deployment with no target (empty is every target)", "placeholder": "production", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "deployment.failed", "description": "A deployment failed"},
                {"name": "deployment.succeeded", "description": "A deployment succeeded: it is ready and its blocking checks passed"},
                {"name": "deployment.ready", "description": "A deployment was built; the integration's checks run next"},
                {"name": "deployment.canceled", "description": "A deployment was canceled"},
                {"name": "deployment.promoted", "description": "A deployment was promoted to serve production traffic"},
            ],
        })
    );
}

// RFC 2202, test case 2: the algorithm is HMAC-SHA1, in lowercase hex.
#[test]
fn signs_with_hmac_sha1() {
    assert_eq!(
        hmac_sha1_hex(b"Jefe", b"what do ya want for nothing?"),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
}

#[test]
fn the_signature_is_checked() {
    let body = deployment("deployment.error", &json!("production"));

    let mut input = delivery(&body, &[], &[]);
    input.request.body = br#"{"changed":true}"#.to_vec();
    rejected(&handle(&input), NOT_SIGNED);

    let mut input = delivery(&body, &[], &[]);
    input
        .request
        .headers
        .insert("x-vercel-signature".into(), vec!["not hex".into()]);
    rejected(&handle(&input), NOT_SIGNED);

    let mut input = delivery(&body, &[], &[]);
    input.request.headers.remove("x-vercel-signature");
    rejected(&handle(&input), NOT_SIGNED);

    let mut input = delivery(&body, &[], &[]);
    input.inputs.insert("secret".into(), json!("other"));
    rejected(&handle(&input), NOT_SIGNED);

    // An empty secret never matches, not even a signature made with it.
    let mut input = delivery(&body, &[], &[]);
    input.inputs.insert("secret".into(), json!(""));
    let empty = hmac_sha1_hex(b"", body.as_bytes());
    input
        .request
        .headers
        .insert("x-vercel-signature".into(), vec![empty]);
    rejected(&handle(&input), NOT_SIGNED);

    // The hex in capitals is the same signature.
    let mut input = delivery(&body, &[], &[]);
    let upper = hmac_sha1_hex(SECRET.as_bytes(), body.as_bytes()).to_ascii_uppercase();
    input
        .request
        .headers
        .insert("x-vercel-signature".into(), vec![upper]);
    assert_eq!(one(handle(&input)).name, "deployment.failed");

    rejected(&handle(&delivery("not json", &[], &[])), NOT_JSON);
}

#[test]
fn a_failed_deployment() {
    let event = one(handle(&delivery(
        deployment("deployment.error", &json!("production")),
        &[],
        &[],
    )));
    assert_eq!(
        event,
        EventOut {
            name: "deployment.failed".into(),
            dedup_key: "uev_7Nx0Q8Vh2bT0dVqH3fJ9mUeA".into(),
            subject: "Vercel my-app production deployment failed".into(),
            payload: json!(
                "Vercel production deployment of my-app failed\n\
                 URL: my-app-k3j2h1g0f.vercel.app\n\
                 Inspect: https://vercel.com/acme/my-app/2vYgW7yV5H3hXq8n3kQ9fJm1\n\
                 Project: https://vercel.com/acme/my-app"
            ),
            faq: faq(&[
                ("Which project?", "my-app"),
                (
                    "What is the project id?",
                    "prj_12HKQaOmR5t5Uy6vdcQsNIiZgHGB"
                ),
                ("Which target?", "production"),
                ("What is the deployment id?", "dpl_2vYgW7yV5H3hXq8n3kQ9fJm1"),
                ("Where is the deployment?", "my-app-k3j2h1g0f.vercel.app"),
                (
                    "Where can it be inspected?",
                    "https://vercel.com/acme/my-app/2vYgW7yV5H3hXq8n3kQ9fJm1"
                ),
            ]),
        }
    );
}

#[test]
fn every_deployment_event() {
    for (kind, name, subject) in [
        (
            "deployment.succeeded",
            "deployment.succeeded",
            "Vercel my-app staging deployment succeeded",
        ),
        (
            "deployment.ready",
            "deployment.ready",
            "Vercel my-app staging deployment is built, checks next",
        ),
        (
            "deployment.canceled",
            "deployment.canceled",
            "Vercel my-app staging deployment was canceled",
        ),
        (
            "deployment.promoted",
            "deployment.promoted",
            "Vercel my-app staging deployment was promoted",
        ),
    ] {
        let event = one(handle(&delivery(
            deployment(kind, &json!("staging")),
            &[],
            &[],
        )));
        assert_eq!(
            (event.name.as_str(), event.subject.as_str()),
            (name, subject)
        );
    }
}

#[test]
fn a_deployment_with_no_target_is_a_preview() {
    for target in [Value::Null, json!(""), json!(7)] {
        let event = one(handle(&delivery(
            deployment("deployment.succeeded", &target),
            &[],
            &[],
        )));
        assert_eq!(event.subject, "Vercel my-app preview deployment succeeded");
        assert!(event.faq.contains(&Faq {
            q: "Which target?".into(),
            a: "preview".into()
        }));
    }
}

// The docs list no target for deployment.promoted: it is a production
// deployment put on production traffic.
#[test]
fn a_promotion_with_no_target_is_production() {
    let mut body: Value =
        serde_json::from_str(&deployment("deployment.promoted", &Value::Null)).unwrap();
    body["payload"].as_object_mut().unwrap().remove("target");
    let event = one(handle(&delivery(body.to_string(), &[], &["production"])));
    assert_eq!(
        event.subject,
        "Vercel my-app production deployment was promoted"
    );
}

#[test]
fn only_watched_projects() {
    let body = deployment("deployment.error", &json!("production"));
    for projects in [
        &["my-app"][..],
        &["prj_12HKQaOmR5t5Uy6vdcQsNIiZgHGB"],
        &["web", "my-app"],
    ] {
        one(handle(&delivery(&body, projects, &[])));
    }
    none(&handle(&delivery(&body, &["web"], &[])));
    // The project's id by name when the deployment has none.
    let mut bare: Value = serde_json::from_str(&body).unwrap();
    bare["payload"]["deployment"]
        .as_object_mut()
        .unwrap()
        .remove("name");
    let event = one(handle(&delivery(
        bare.to_string(),
        &["prj_12HKQaOmR5t5Uy6vdcQsNIiZgHGB"],
        &[],
    )));
    assert_eq!(
        event.subject,
        "Vercel prj_12HKQaOmR5t5Uy6vdcQsNIiZgHGB production deployment failed"
    );
}

#[test]
fn only_watched_targets() {
    let production = deployment("deployment.error", &json!("production"));
    let preview = deployment("deployment.error", &Value::Null);
    one(handle(&delivery(&production, &[], &["Production"])));
    one(handle(&delivery(&preview, &[], &["staging", "preview"])));
    none(&handle(&delivery(&production, &[], &["preview"])));
    none(&handle(&delivery(&preview, &["my-app"], &["production"])));
}

#[test]
fn a_delivery_without_details_says_what_it_can() {
    let body =
        json!({"type": "deployment.canceled", "payload": {"deployment": {"name": "my-app"}}});
    let event = one(handle(&delivery(body.to_string(), &[], &[])));
    assert_eq!(
        event,
        EventOut {
            name: "deployment.canceled".into(),
            dedup_key: String::new(),
            subject: "Vercel my-app preview deployment was canceled".into(),
            payload: json!("Vercel preview deployment of my-app was canceled"),
            faq: faq(&[("Which project?", "my-app"), ("Which target?", "preview")]),
        }
    );
    // No payload at all.
    let event = one(handle(&delivery(
        r#"{"type":"deployment.error"}"#,
        &[],
        &[],
    )));
    assert_eq!(event.subject, "Vercel preview deployment failed");
}

#[test]
fn other_events_write_nothing() {
    // The docs' own envelope example.
    let example = r#"{
  "id": "<eventId>",
  "type": "<event-type>",
  "createdAt": 1700000000000,
  "payload": {},
  "region": "<RegionId>"
}"#;
    none(&handle(&delivery(example, &[], &[])));
    for kind in [
        "deployment.created",
        "deployment.rollback",
        "deployment.check-rerequested",
        "deployment-error",
        "project.created",
    ] {
        none(&handle(&delivery(
            deployment(kind, &json!("production")),
            &[],
            &[],
        )));
    }
    none(&handle(&delivery("[]", &[], &[])));
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}
