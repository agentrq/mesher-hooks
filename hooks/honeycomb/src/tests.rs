// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";
const DELIVERY: &str = "d-1";

/// The payloads rendered by Go's `text/template` (with `toJson` as
/// `json.Marshal`) from the example values of Honeycomb's variables tables.
const TRIGGER: &str = include_str!("../testdata/trigger.json");
const BUDGET_RATE: &str = include_str!("../testdata/slo_budget_rate.json");
const EXHAUSTION_TIME: &str = include_str!("../testdata/slo_exhaustion_time.json");

const TRIGGER_URL: &str = "https://ui.honeycomb.test/rebel-alliance/environments/test/datasets/falcon/triggers/4a77775a78666350356b48";
const RESULT_URL: &str = "https://ui.honeycomb.test/rebel-alliance/environments/test/datasets/falcon/result/4656626d79/a/6e694854a6241";
const BURN_URL: &str = "https://ui.honeycomb.test/rebel-alliance/environments/test/datasets/falcon/slos/burn_alerts/55376e5245627151337a";
const SLO_URL: &str = "https://ui.honeycomb.test/rebel-alliance/environments/test/datasets/falcon/slo/6a373935455846566a4844";

/// A request with `headers` to a registration with `inputs` (and the token
/// [`TOKEN`]).
fn delivery(headers: &[(&str, &str)], body: impl AsRef<[u8]>, inputs: &Value) -> HandleInput {
    let mut all = Map::new();
    all.insert("token".into(), json!(TOKEN));
    all.extend(inputs.as_object().cloned().unwrap_or_default());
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
        inputs: all,
        now: String::new(),
    }
}

fn send(body: impl AsRef<[u8]>, inputs: &Value) -> Output {
    handle(&delivery(
        &[(TOKEN_HEADER, TOKEN), (DELIVERY_HEADER, DELIVERY)],
        body,
        inputs,
    ))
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

/// `body` as JSON with `changes` over it.
fn changed(body: &str, changes: &Value) -> String {
    let mut value: Value = serde_json::from_str(body).unwrap();
    for (key, change) in changes.as_object().unwrap() {
        value[key] = change.clone();
    }
    value.to_string()
}

const NO_TOKEN: &str = "X-Honeycomb-Webhook-Token does not match the token";

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "honeycomb");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(
        inputs,
        [
            ("token", true, true),
            ("names", false, false),
            ("datasets", false, false)
        ]
    );
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "trigger.fired",
            "trigger.resolved",
            "slo.burning",
            "slo.recovered"
        ]
    );
}

#[test]
fn the_readme_gives_the_templates() {
    let lines = |text: &str| text.lines().map(str::trim).collect::<Vec<_>>().join("\n");
    let readme = lines(include_str!("../README.md"));
    for template in [
        TRIGGER_TEMPLATE,
        BUDGET_RATE_TEMPLATE,
        EXHAUSTION_TIME_TEMPLATE,
    ] {
        assert!(readme.contains(&lines(template)), "{template}");
    }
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
fn a_trigger_that_fired() {
    let event = one(send(TRIGGER, &json!({})));
    assert_eq!(event.name, "trigger.fired");
    assert_eq!(
        event.subject,
        "Test: Honeycomb: Deflector Shield Overload fired"
    );
    assert_eq!(event.dedup_key, DELIVERY);
    assert_eq!(
        event.payload,
        format!(
            "Test: Honeycomb trigger Deflector Shield Overload fired\n\
             Summary: TEST: Triggered: Rear Deflector Shield Overload\n\
             Details: test environment:\nCurrently less than or equal to threshold value (less than or equal to) for location: rear (value 0), location: port (value 0)\n\
             Description: One or more deflector shields are overloaded. Consider diverting power from other shields to compensate. See YT-1300 Operations Manual page 167 for diagnostics.\n\
             Environment: test\n\
             Datasets: test\n\
             At: 2024-11-21T16:40:22.896871538Z\n\
             Result: {RESULT_URL}\n\
             Trigger: {TRIGGER_URL}"
        )
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which alert?", "Deflector Shield Overload"),
            ("What is its id?", "JwwZxfcP5kH"),
            (
                "What happened?",
                "TEST: Triggered: Rear Deflector Shield Overload"
            ),
            ("Which environment?", "test"),
            ("Which datasets?", "test"),
            ("Where are the results?", RESULT_URL),
            ("Where is the alert?", TRIGGER_URL),
            ("Which firing?", "c0fd570f-e920-4022-96d2-39e7df3e0621"),
            ("Is it a test?", "yes"),
        ])
    );
}

#[test]
fn a_trigger_that_resolved() {
    let body = changed(TRIGGER, &json!({"status": "OK", "is_test": false}));
    let event = one(send(body, &json!({})));
    assert_eq!(event.name, "trigger.resolved");
    assert_eq!(
        event.subject,
        "Honeycomb: Deflector Shield Overload resolved"
    );
    assert!(
        event
            .payload
            .as_str()
            .unwrap()
            .starts_with("Honeycomb trigger Deflector Shield Overload resolved\n")
    );
    assert!(!event.faq.iter().any(|f| f.q == "Is it a test?"));
}

#[test]
fn slo_burn_alerts() {
    let event = one(send(BUDGET_RATE, &json!({})));
    assert_eq!(event.name, "slo.burning");
    assert_eq!(
        event.subject,
        "Test: Honeycomb: Diagnostics Check Errors is burning its error budget"
    );
    let payload = event.payload.as_str().unwrap();
    assert!(payload.starts_with(
        "Test: Honeycomb SLO (budget rate burn alert) Diagnostics Check Errors is burning its error budget\n\
         Summary: Triggered: Diagnostics Check Errors budget rate is above 5%\n"
    ), "{payload}");
    assert!(payload.ends_with(&format!("\nBurn alert: {BURN_URL}\nSLO: {SLO_URL}")));
    assert!(event.faq.contains(&faq(&[("Which SLO?", SLO_URL)])[0]));

    let event = one(send(EXHAUSTION_TIME, &json!({})));
    assert_eq!(event.name, "slo.burning");
    assert!(event.payload.as_str().unwrap().starts_with(
        "Test: Honeycomb SLO (exhaustion time burn alert) Diagnostics Check Errors is burning"
    ));

    let event = one(send(
        changed(EXHAUSTION_TIME, &json!({"status": "OK"})),
        &json!({}),
    ));
    assert_eq!(event.name, "slo.recovered");
    assert_eq!(
        event.subject,
        "Test: Honeycomb: Diagnostics Check Errors recovered"
    );
}

#[test]
fn without_a_delivery_id_the_firing_is_the_key() {
    let output = handle(&delivery(&[(TOKEN_HEADER, TOKEN)], TRIGGER, &json!({})));
    assert_eq!(
        one(output).dedup_key,
        "c0fd570f-e920-4022-96d2-39e7df3e0621/TRIGGERED"
    );
    let output = handle(&delivery(
        &[(TOKEN_HEADER, TOKEN)],
        r#"{"kind": "trigger", "status": "OK", "id": 7}"#,
        &json!({}),
    ));
    let event = one(output);
    assert_eq!(event.dedup_key, "");
    assert_eq!(event.subject, "Honeycomb trigger resolved");
    assert_eq!(event.payload, "A Honeycomb trigger resolved");
    assert_eq!(event.faq, faq(&[("What is its id?", "7")]));
}

#[test]
fn other_kinds_and_statuses_write_nothing() {
    for changes in [
        json!({"status": "PENDING"}),
        json!({"kind": "anomaly"}),
        json!({"kind": 1}),
    ] {
        none(&send(changed(TRIGGER, &changes), &json!({})));
    }
    none(&send("{}", &json!({})));
    none(&send("[]", &json!({})));
}

#[test]
fn names_and_datasets_narrow_the_alerts() {
    let takes = |inputs: Value| !send(TRIGGER, &inputs).events.is_empty();
    assert!(takes(json!({"names": [], "datasets": []})));
    assert!(takes(
        json!({"names": ["Other", " Deflector Shield Overload "]})
    ));
    assert!(!takes(json!({"names": ["deflector shield overload"]})));
    assert!(takes(json!({"datasets": ["prod", " test "]})));
    assert!(!takes(json!({"datasets": ["prod"]})));
    // Datasets that are not a list of names match nothing.
    none(&send(
        changed(TRIGGER, &json!({"datasets": "test"})),
        &json!({"datasets": ["test"]}),
    ));
}

#[test]
fn the_token_is_checked() {
    for headers in [
        &[][..],
        &[(TOKEN_HEADER, "")],
        &[(TOKEN_HEADER, "t0ken2")],
        &[(TOKEN_HEADER, "T0KEN")],
        &[("Authorization", TOKEN)],
    ] {
        rejected(&handle(&delivery(headers, TRIGGER, &json!({}))), NO_TOKEN);
    }
    rejected(
        &handle(&delivery(
            &[(TOKEN_HEADER, "")],
            TRIGGER,
            &json!({"token": ""}),
        )),
        NO_TOKEN,
    );
}

#[test]
fn a_body_that_is_not_json_is_refused() {
    rejected(
        &send("alert!", &json!({})),
        "the body is not JSON: give the webhook the hook's payloads",
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn hook_json_setup_shows_exactly_the_payload_template() {
    assert_eq!(
        hook_file::setup_templates(env!("CARGO_MANIFEST_DIR")),
        [
            TRIGGER_TEMPLATE,
            BUDGET_RATE_TEMPLATE,
            EXHAUSTION_TIME_TEMPLATE
        ]
    );
}
