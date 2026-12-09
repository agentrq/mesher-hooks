// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";

// The two examples of Statuspage's "Enable webhook notifications" page, as
// it gives them.
const COMPONENT_UPDATE: &str = include_str!("../fixtures/component_update.json");
const INCIDENT_UPDATE: &str = include_str!("../fixtures/incident_update.json");

/// A delivery whose URL has the token `sent`, to a registration with the
/// token [`TOKEN`].
fn delivery(sent: Option<&str>, body: impl AsRef<[u8]>) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("token".into(), json!(TOKEN));
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            query: sent
                .map(|token| (TOKEN_PARAM.to_owned(), vec![token.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_ref().to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
}

fn send(body: &str) -> Output {
    handle(&delivery(Some(TOKEN), body))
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

fn ignored(output: &Output, reason: &str) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, reason);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

const NO_TOKEN: &str = "the URL's token parameter does not match the token";

fn faq(pairs: &[(&str, &str)]) -> Vec<Faq> {
    pairs
        .iter()
        .map(|(q, a)| Faq {
            q: (*q).to_owned(),
            a: (*a).to_owned(),
        })
        .collect()
}

/// `body` with `change` applied to its JSON.
fn changed(body: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(body).unwrap();
    change(&mut value);
    value.to_string()
}

/// The incident example with its status set to `status`.
fn incident(status: &str) -> String {
    changed(INCIDENT_UPDATE, |v| v["incident"]["status"] = json!(status))
}

#[test]
fn the_manifest_declares_the_token_and_the_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "statuspage");
    assert_eq!(manifest.version, "1.0.0");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let [token] = <[Input; 1]>::try_from(manifest.inputs).unwrap();
    assert!(token.name == "token" && token.secret && token.required);
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "incident.updated",
            "incident.resolved",
            "maintenance.started",
            "maintenance.completed",
            "component.degraded",
            "component.recovered",
        ]
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn a_request_without_the_token_is_rejected() {
    rejected(&handle(&delivery(None, COMPONENT_UPDATE)), NO_TOKEN);
    rejected(
        &handle(&delivery(Some("wrong"), COMPONENT_UPDATE)),
        NO_TOKEN,
    );
    rejected(&handle(&delivery(Some(""), COMPONENT_UPDATE)), NO_TOKEN);
    let mut unset = delivery(Some(""), COMPONENT_UPDATE);
    unset.inputs.insert("token".into(), json!(""));
    rejected(&handle(&unset), NO_TOKEN);
}

#[test]
fn a_body_that_is_not_a_notification_is_turned_away() {
    rejected(&send("not json"), "the body is not JSON");
    ignored(
        &send(r#"{"page": 1}"#),
        "the body is not a Statuspage notification",
    );
    ignored(
        &send(r#"{"incident": {"status": 1}}"#),
        "the body is not a Statuspage notification",
    );
    ignored(
        &send(r#"{"page": {"id": "p"}}"#),
        "the body is neither a component nor an incident update",
    );
}

#[test]
fn the_component_example_is_a_recovery() {
    let event = one(send(COMPONENT_UPDATE));
    assert_eq!(event.name, "component.recovered");
    assert_eq!(
        event.subject,
        "Statuspage component Some Component is operational again"
    );
    assert_eq!(
        event.payload,
        "Statuspage component Some Component is operational again\n\
         Status: major outage → operational\n\
         At: 2013-05-29T21:32:28Z\n\
         Page: Partial System Outage"
    );
    assert_eq!(event.dedup_key, "component_update/k7730b5v92bv");
    assert_eq!(
        event.faq,
        faq(&[
            ("Which component?", "rb5wq1dczvbm"),
            ("What was its status before?", "major outage"),
            ("Which page?", "j2mfxwj97wnj"),
        ])
    );
}

#[test]
fn a_component_turning_worse_is_degraded() {
    for status in ["degraded_performance", "partial_outage", "major_outage"] {
        let body = changed(COMPONENT_UPDATE, |v| {
            v["component_update"]["old_status"] = json!("operational");
            v["component_update"]["new_status"] = json!(status);
        });
        let event = one(send(&body));
        assert_eq!(event.name, "component.degraded");
        let words = status.replace('_', " ");
        assert_eq!(
            event.subject,
            format!("Statuspage component Some Component is {words}")
        );
        assert!(
            event
                .payload
                .as_str()
                .unwrap()
                .contains(&format!("Status: operational → {words}")),
            "{event:?}"
        );
    }
}

#[test]
fn other_component_changes_write_nothing() {
    for (old, new) in [
        ("operational", "under_maintenance"),
        ("under_maintenance", "operational"),
        ("operational", "operational"),
        ("", ""),
    ] {
        let body = changed(COMPONENT_UPDATE, |v| {
            v["component_update"]["old_status"] = json!(old);
            v["component_update"]["new_status"] = json!(new);
        });
        none(&send(&body));
    }
}

#[test]
fn a_bare_component_update_is_named_by_its_ids() {
    let body = json!({
        "component_update": { "new_status": "major_outage", "component_id": "c1" },
        "component": { "id": "c2", "name": " " },
    })
    .to_string();
    let event = one(send(&body));
    assert_eq!(event.subject, "Statuspage component c1 is major outage");
    assert_eq!(
        event.payload,
        "Statuspage component c1 is major outage\nStatus:  → major outage"
    );
    assert_eq!(event.dedup_key, "component/c1//major_outage");
    assert_eq!(event.faq, faq(&[("Which component?", "c1")]));

    let body = json!({
        "component_update": { "new_status": "partial_outage", "created_at": "t" },
        "component": { "id": "c2" },
    })
    .to_string();
    let event = one(send(&body));
    assert_eq!(event.subject, "Statuspage component c2 is partial outage");
    assert_eq!(event.dedup_key, "component/c2/t/partial_outage");
}

#[test]
fn the_incident_example_is_an_update_with_its_newest_text() {
    let event = one(send(INCIDENT_UPDATE));
    assert_eq!(event.name, "incident.updated");
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject("Statuspage incident updated: monitoring: Virginia Is Down")
    );
    assert_eq!(
        event.payload,
        "Statuspage incident updated: monitoring: Virginia Is Down\n\
         Impact: critical\n\
         Update: A fix has been implemented and we are monitoring the results.\n\
         Link: http://j.mp/18zyDQx\n\
         Page: Major System Outage"
    );
    assert_eq!(
        event.dedup_key,
        "incident/lbkhbwn21v5q/monitoring/drfcwbnpxnr6"
    );
    assert_eq!(
        event.faq,
        faq(&[
            ("Which incident?", "lbkhbwn21v5q"),
            ("What is its impact?", "critical"),
            ("Where is it shown?", "http://j.mp/18zyDQx"),
            ("Which page?", "j2mfxwj97wnj"),
        ])
    );
    for status in ["investigating", "identified"] {
        let event = one(send(&incident(status)));
        assert_eq!(event.name, "incident.updated");
        assert!(event.subject.contains(&format!("updated: {status}")));
    }
}

#[test]
fn the_newest_update_is_found_in_any_order() {
    let body = changed(INCIDENT_UPDATE, |v| {
        let updates = v["incident"]["incident_updates"].as_array_mut().unwrap();
        updates.reverse();
    });
    let event = one(send(&body));
    assert_eq!(
        event.dedup_key,
        "incident/lbkhbwn21v5q/monitoring/drfcwbnpxnr6"
    );

    // Times that can't be read: the first listed, as the docs list them.
    let body = changed(INCIDENT_UPDATE, |v| {
        for update in v["incident"]["incident_updates"].as_array_mut().unwrap() {
            update["created_at"] = json!("yesterday");
        }
    });
    let event = one(send(&body));
    assert_eq!(
        event.dedup_key,
        "incident/lbkhbwn21v5q/monitoring/drfcwbnpxnr6"
    );
    let body = changed(&body, |v| {
        v["incident"]["incident_updates"][2]["created_at"] = json!("2013-05-29T15:08:51-06:00");
    });
    let event = one(send(&body));
    assert_eq!(
        event.dedup_key,
        "incident/lbkhbwn21v5q/monitoring/qbbsfhy5s9kk"
    );
}

#[test]
fn incident_and_maintenance_statuses_choose_the_event() {
    for (status, name, subject) in [
        (
            "resolved",
            "incident.resolved",
            "Statuspage incident resolved: Virginia Is Down",
        ),
        (
            "in_progress",
            "maintenance.started",
            "Statuspage maintenance started: Virginia Is Down",
        ),
        (
            "completed",
            "maintenance.completed",
            "Statuspage maintenance completed: Virginia Is Down",
        ),
    ] {
        let event = one(send(&incident(status)));
        assert_eq!(event.name, name);
        assert_eq!(event.subject, subject);
        assert_eq!(
            event.dedup_key,
            format!("incident/lbkhbwn21v5q/{status}/drfcwbnpxnr6")
        );
    }
    for status in ["scheduled", "verifying", "postmortem", ""] {
        none(&send(&incident(status)));
    }
}

#[test]
fn a_further_update_on_the_same_status_does_not_start_or_resolve_again() {
    // Each update has its own `status` (the docs' example): a newest update
    // and the one before it both `in_progress` is a further update on a
    // maintenance already started.
    for (status, name) in [
        ("resolved", "incident.resolved"),
        ("in_progress", "maintenance.started"),
        ("completed", "maintenance.completed"),
    ] {
        let first = changed(&incident(status), |v| {
            v["incident"]["incident_updates"][0]["status"] = json!(status);
        });
        assert_eq!(one(send(&first)).name, name);
        let further = changed(&first, |v| {
            v["incident"]["incident_updates"][1]["status"] = json!(status);
        });
        none(&send(&further));
    }
    // An open incident's further updates are each news.
    let further = changed(INCIDENT_UPDATE, |v| {
        v["incident"]["incident_updates"][1]["status"] = json!("monitoring");
    });
    assert_eq!(one(send(&further)).name, "incident.updated");
}

#[test]
fn a_bare_incident_still_makes_an_event() {
    let event = one(send(r#"{"incident": {"id": "i1", "status": "resolved"}}"#));
    assert_eq!(event.subject, "Statuspage incident resolved");
    assert_eq!(event.payload, "Statuspage incident resolved");
    assert_eq!(event.dedup_key, "incident/i1/resolved/");
    assert_eq!(event.faq, faq(&[("Which incident?", "i1")]));
}
