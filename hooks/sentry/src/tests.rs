// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

/// A delivery of `resource` signed with [`SECRET`], to a registration that
/// watches `projects` (none: every one).
fn delivery(resource: &str, body: impl AsRef<[u8]>, projects: &[&str]) -> HandleInput {
    let body = body.as_ref();
    let mut inputs = Map::new();
    inputs.insert("clientSecret".into(), json!(SECRET));
    if !projects.is_empty() {
        inputs.insert("projects".into(), json!(projects));
    }
    let headers = [
        ("sentry-hook-resource", resource.to_owned()),
        ("request-id", "r-1".to_owned()),
        (
            "sentry-hook-signature",
            hmac_sha256_hex(SECRET.as_bytes(), body),
        ),
    ];
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers
                .into_iter()
                .map(|(name, value)| (name.to_owned(), vec![value]))
                .collect(),
            body: body.to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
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

fn text(event: &EventOut) -> &str {
    event.payload.as_str().unwrap()
}

const NOT_SIGNED: &str = "Sentry-Hook-Signature does not match the client secret";
const NOT_JSON: &str = "the body is not JSON";

#[test]
fn declares_what_the_go_hook_does() {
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
            "abiVersion": 1, "name": "sentry", "version": "1.1.0", "icon": null,
            "description": "Issues, errors, issue and metric alerts, and comments. Checks Sentry-Hook-Signature.",
            "inputs": [
                {"name": "clientSecret", "label": "Client secret of the Sentry integration", "type": "string", "secret": true, "fromProvider": true, "required": true},
                {"name": "projects", "label": "Project slugs (empty is every project)", "placeholder": "backend, web", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "issue.created", "description": "A new issue was created"},
                {"name": "issue.unresolved", "description": "A resolved or archived issue came back"},
                {"name": "issue.assigned", "description": "An issue was assigned"},
                {"name": "issue.resolved", "description": "An issue was resolved"},
                {"name": "issue.archived", "description": "An issue was archived"},
                {"name": "error.created", "description": "An error event was received"},
                {"name": "alert.triggered", "description": "An issue alert rule fired"},
                {"name": "metric_alert.critical", "description": "A metric alert went critical"},
                {"name": "metric_alert.warning", "description": "A metric alert went to warning"},
                {"name": "metric_alert.resolved", "description": "A metric alert was resolved"},
                {"name": "comment.created", "description": "A comment was added to an issue"},
            ],
        })
    );
}

// Go's TestTheSignatureIsChecked.
#[test]
fn the_signature_is_checked() {
    let mut input = delivery("installation", "{}", &[]);
    input.request.body = br#"{"changed":true}"#.to_vec();
    rejected(&handle(&input), NOT_SIGNED);

    let mut input = delivery("installation", "{}", &[]);
    input
        .request
        .headers
        .insert("sentry-hook-signature".into(), vec!["not hex".into()]);
    rejected(&handle(&input), NOT_SIGNED);

    let mut input = delivery("installation", "{}", &[]);
    input.request.headers.remove("sentry-hook-signature");
    rejected(&handle(&input), NOT_SIGNED);

    let mut input = delivery("installation", "{}", &[]);
    input.inputs.insert("clientSecret".into(), json!("other"));
    rejected(&handle(&input), NOT_SIGNED);

    rejected(&handle(&delivery("issue", "not json", &[])), NOT_JSON);
    none(&handle(&delivery(
        "installation",
        r#"{"action":"created","data":{"installation":{"uuid":"u"}}}"#,
        &[],
    )));
}

#[test]
fn a_secret_must_be_a_string_and_the_signature_hex_in_any_case() {
    let mut input = delivery("installation", "{}", &[]);
    input.inputs.insert("clientSecret".into(), json!(5));
    rejected(&handle(&input), NOT_SIGNED);
    input.inputs.insert("clientSecret".into(), json!(""));
    rejected(&handle(&input), NOT_SIGNED);

    let mut input = delivery("installation", "{}", &[]);
    let upper = hmac_sha256_hex(SECRET.as_bytes(), b"{}").to_uppercase();
    input
        .request
        .headers
        .insert("sentry-hook-signature".into(), vec![upper]);
    none(&handle(&input));
}

fn issue(action: &str, assigned_to: &str) -> String {
    format!(
        r#"{{"action":"{action}","actor":{{"type":"application","id":"sentry","name":"Sentry"}},"data":{{"issue":{{"id":"1234567890","shortId":"PYTHON-Y","title":"ZeroDivisionError: division by zero","culprit":"app.views in index","level":"fatal","count":"3","userCount":2,"web_url":"https://acme.sentry.io/issues/1234567890/","project":{{"id":"1","slug":"python"}},"assignedTo":{assigned_to}}}}}}}"#
    )
}

// Go's TestIssues.
#[test]
fn issues() {
    let e = one(handle(&delivery("issue", issue("created", "null"), &[])));
    assert_eq!(e.name, "issue.created");
    assert_eq!(
        text(&e),
        "Sentry issue PYTHON-Y created in python: ZeroDivisionError: division by zero\nCulprit: app.views in index\nLevel: fatal, 3 event(s), 2 user(s)\nhttps://acme.sentry.io/issues/1234567890/"
    );
    assert_eq!(e.dedup_key, "r-1");
    assert_eq!(
        e.faq,
        [
            Faq {
                q: "Which project?".into(),
                a: "python".into()
            },
            Faq {
                q: "Which issue?".into(),
                a: "https://acme.sentry.io/issues/1234567890/".into()
            },
            Faq {
                q: "What is the issue id?".into(),
                a: "1234567890".into()
            },
        ]
    );
    assert_eq!(
        e.subject,
        "Sentry PYTHON-Y: ZeroDivisionError: division by zero"
    );

    for (action, verb) in [
        ("resolved", "resolved"),
        ("archived", "archived"),
        ("unresolved", "unresolved again"),
    ] {
        let e = one(handle(&delivery("issue", issue(action, "null"), &[])));
        assert_eq!(e.name, format!("issue.{action}"));
        assert!(text(&e).starts_with(&format!("Sentry issue PYTHON-Y {verb} in python")));
    }

    for (to, want) in [
        (
            r#"{"type":"user","id":"7","name":"Ada Lovelace","email":"ada@example.com"}"#,
            "assigned to Ada Lovelace",
        ),
        (
            r#"{"type":"user","id":"7","email":"ada@example.com"}"#,
            "assigned to ada@example.com",
        ),
        (
            r#"{"type":"team","id":"3","name":"backend"}"#,
            "assigned to backend",
        ),
        (r#""7""#, "assigned in"),
        ("null", "assigned in"),
    ] {
        let e = one(handle(&delivery("issue", issue("assigned", to), &[])));
        assert_eq!(e.name, "issue.assigned");
        assert!(text(&e).contains(&format!("PYTHON-Y {want}")), "{to}");
    }

    let long = issue("created", "null").replacen(
        "ZeroDivisionError: division by zero",
        &"x".repeat(100),
        1,
    );
    let subject = one(handle(&delivery("issue", long, &[]))).subject;
    assert!(subject.starts_with("Sentry PYTHON-Y: xxx") && subject.ends_with('…'));
    assert_eq!(subject.chars().count(), MAX_SUBJECT_LENGTH);

    let e = one(handle(&delivery("issue", issue("ignored", "null"), &[])));
    assert_eq!(e.name, "issue.archived");
    assert!(text(&e).starts_with("Sentry issue PYTHON-Y archived in python"));

    none(&handle(&delivery("issue", issue("deleted", "null"), &[])));
    none(&handle(&delivery(
        "issue",
        r#"{"action":"created","data":{}}"#,
        &[],
    )));
    none(&handle(&delivery(
        "issue",
        issue("created", "null"),
        &["web"],
    )));
    one(handle(&delivery(
        "issue",
        issue("created", "null"),
        &["web", "python"],
    )));
}

fn error_event(issue_id: &str, url: &str) -> String {
    format!(
        r#"{{"event_id":"bb78c1407cea4519aa397afc059c793d","issue_id":{issue_id},"title":"ReferenceError: blooopy is not defined","culprit":"?(runner)","level":"error","url":"{url}","web_url":"https://sentry.io/organizations/acme/issues/1170820242/events/bb78c1407cea4519aa397afc059c793d/"}}"#
    )
}

const EVENT_URL: &str =
    "https://sentry.io/api/0/projects/acme/front-end/events/bb78c1407cea4519aa397afc059c793d/";

// Go's TestErrors.
#[test]
fn errors() {
    let body = format!(
        r#"{{"action":"created","data":{{"error":{}}}}}"#,
        error_event(r#""1170820242""#, EVENT_URL)
    );
    let e = one(handle(&delivery("error", &body, &[])));
    assert_eq!(e.name, "error.created");
    assert_eq!(
        text(&e),
        "Sentry error in front-end: ReferenceError: blooopy is not defined\nCulprit: ?(runner)\nLevel: error\nhttps://sentry.io/organizations/acme/issues/1170820242/events/bb78c1407cea4519aa397afc059c793d/"
    );
    assert_eq!(e.dedup_key, "r-1");
    let answers: Vec<_> = e.faq.iter().map(|faq| faq.a.as_str()).collect();
    assert_eq!(
        answers,
        [
            "front-end",
            "https://sentry.io/organizations/acme/issues/1170820242/events/bb78c1407cea4519aa397afc059c793d/",
            "1170820242",
            "bb78c1407cea4519aa397afc059c793d",
        ]
    );
    assert_eq!(
        e.subject,
        "Sentry error: ReferenceError: blooopy is not defined"
    );

    for (raw, want) in [
        ("1170820242", "1170820242"),
        (r#""a\/b""#, "a/b"),
        (r#"{"a":1}"#, ""),
        ("null", ""),
    ] {
        let e = one(handle(&delivery(
            "error",
            body.replacen(r#""1170820242""#, raw, 1),
            &[],
        )));
        assert_eq!(e.faq[2].a, want, "the issue id {raw}");
    }

    one(handle(&delivery("error", &body, &["front-end"])));
    none(&handle(&delivery("error", &body, &["backend"])));
    none(&handle(&delivery(
        "error",
        body.replacen(r#""created""#, r#""updated""#, 1),
        &[],
    )));
    for url in ["", "https://sentry.io/api/0/projects/acme"] {
        let body = format!(
            r#"{{"action":"created","data":{{"error":{}}}}}"#,
            error_event(r#""1""#, url)
        );
        assert_eq!(one(handle(&delivery("error", &body, &[]))).faq[0].a, "");
        none(&handle(&delivery("error", &body, &["front-end"])));
    }
}

// Go's TestIssueAlerts.
#[test]
fn issue_alerts() {
    let body = format!(
        r#"{{"action":"triggered","data":{{"event":{},"triggered_rule":"Very Important Alert!"}}}}"#,
        error_event(r#""1170820242""#, EVENT_URL)
    );
    let e = one(handle(&delivery("event_alert", &body, &[])));
    assert_eq!(e.name, "alert.triggered");
    assert!(
        text(&e).starts_with(
            r#"Sentry alert "Very Important Alert!" fired in front-end: ReferenceError"#
        )
    );
    assert_eq!(e.faq.len(), 5);
    assert_eq!(e.faq[4].a, "Very Important Alert!");
    assert_eq!(
        e.subject,
        "Sentry alert Very Important Alert!: ReferenceError: blooopy is not defined"
    );
    none(&handle(&delivery("event_alert", &body, &["backend"])));
    none(&handle(&delivery(
        "event_alert",
        r#"{"action":"triggered","data":{}}"#,
        &[],
    )));
}

#[test]
fn an_alert_rule_is_quoted_as_go_quotes_it() {
    let body = r#"{"action":"triggered","data":{"event":{"title":"t"},"triggered_rule":"a\"b\n\u00a0😀"}}"#;
    let e = one(handle(&delivery("event_alert", body, &[])));
    assert_eq!(
        text(&e),
        "Sentry alert \"a\\\"b\\n\\u00a0😀\" fired in : t\nCulprit: \nLevel: \n"
    );
    assert_eq!(e.subject, "Sentry alert a\"b 😀: t");
}

fn metric_alert(action: &str) -> String {
    format!(
        r#"{{"action":"{action}","data":{{"description_title":"Critical: Too many errors","description_text":"1000 events in the last 10 minutes\nFilter: level:error","web_url":"https://sentry.io/organizations/acme/alerts/1/","metric_alert":{{"id":"4","title":"Sacred Marmot","status":2,"alert_rule":{{"id":"7","name":"Too many errors","projects":["web","api"]}}}}}}}}"#
    )
}

// Go's TestMetricAlerts.
#[test]
fn metric_alerts() {
    let e = one(handle(&delivery(
        "metric_alert",
        metric_alert("critical"),
        &[],
    )));
    assert_eq!(e.name, "metric_alert.critical");
    assert_eq!(
        text(&e),
        "Critical: Too many errors\n1000 events in the last 10 minutes\nFilter: level:error\nProjects: web, api\nhttps://sentry.io/organizations/acme/alerts/1/"
    );
    let answers: Vec<_> = e.faq.iter().map(|faq| faq.a.as_str()).collect();
    assert_eq!(
        answers,
        [
            "Too many errors",
            "web, api",
            "https://sentry.io/organizations/acme/alerts/1/"
        ]
    );
    assert_eq!(e.subject, "Sentry metric alert critical: Too many errors");
    for action in ["warning", "resolved"] {
        let e = one(handle(&delivery("metric_alert", metric_alert(action), &[])));
        assert_eq!(e.name, format!("metric_alert.{action}"));
    }
    one(handle(&delivery(
        "metric_alert",
        metric_alert("critical"),
        &["api"],
    )));
    none(&handle(&delivery(
        "metric_alert",
        metric_alert("critical"),
        &["backend"],
    )));
    none(&handle(&delivery(
        "metric_alert",
        metric_alert("triggered"),
        &[],
    )));
    none(&handle(&delivery(
        "metric_alert",
        r#"{"action":"critical","data":{}}"#,
        &[],
    )));
}

fn comment(action: &str) -> String {
    format!(
        r#"{{"action":"{action}","actor":{{"type":"user","id":1,"name":"colleen"}},"data":{{"comment":"can an agent look at this?","project_slug":"sentry","comment_id":1234,"issue_id":100,"timestamp":"2022-03-02T21:51:44.118160Z"}}}}"#
    )
}

// Go's TestComments.
#[test]
fn comments() {
    let e = one(handle(&delivery("comment", comment("created"), &[])));
    assert_eq!(e.name, "comment.created");
    assert_eq!(
        text(&e),
        "colleen commented on Sentry issue 100 in sentry:\ncan an agent look at this?"
    );
    assert_eq!(e.faq.len(), 2);
    assert_eq!(e.faq[0].a, "sentry");
    assert_eq!(e.faq[1].a, "100");
    assert_eq!(e.subject, "Sentry comment on sentry issue 100");

    let nameless = comment("created").replacen(r#""name":"colleen""#, r#""name":"""#, 1);
    let e = one(handle(&delivery("comment", nameless, &[])));
    assert!(text(&e).starts_with("Someone commented on"));

    none(&handle(&delivery("comment", comment("updated"), &[])));
    none(&handle(&delivery("comment", comment("created"), &["web"])));
    none(&handle(&delivery(
        "comment",
        r#"{"action":"created","data":{"issue_id":100}}"#,
        &[],
    )));
}

#[test]
fn projects_are_read_as_go_reads_a_list_of_strings() {
    let body = format!(
        r#"{{"action":"created","data":{{"error":{}}}}}"#,
        error_event(r#""1""#, "")
    );
    // Not a string is an empty slug, which an event with none matches.
    for projects in [json!(["x", 1]), json!(["x", null]), json!(["x", {}])] {
        let mut input = delivery("error", &body, &[]);
        input.inputs.insert("projects".into(), projects);
        one(handle(&input));
    }
    let event = body.replacen(r#""url":"""#, r#""url":"/projects/a/b/""#, 1);
    let mut input = delivery("error", event, &[]);
    input.inputs.insert("projects".into(), json!(["x", 1]));
    none(&handle(&input));
    // Not a list watches every project.
    let mut input = delivery("error", &body, &[]);
    input.inputs.insert("projects".into(), json!("x"));
    one(handle(&input));
}

#[test]
fn bodies_are_read_as_go_reads_them() {
    // Names in any case, ſ for s; a later key wins, and objects merge.
    let body = r#"{"ACTION":"created","Data":{"ISSUE":{"ſhortId":"S","title":"a","Title":"b","project":{"ſlug":"x"}},"issue":{"culprit":"c","İd":"1","web-url":"w"}}}"#;
    let e = one(handle(&delivery("issue", body, &[])));
    assert_eq!(e.subject, "Sentry S: b");
    assert_eq!(
        text(&e),
        "Sentry issue S created in x: b\nCulprit: c\nLevel: ,  event(s),  user(s)\n"
    );
    // Keys of no field are skipped, however deep their values.
    let body =
        r#"{"action":"created","x":{"y":[1,{"z":"]}"}]},"data":{"error":{"title":"t","x":[[]]}}}"#;
    let e = one(handle(&delivery("error", body, &[])));
    assert_eq!(e.subject, "Sentry error: t");
    // null leaves a string as it was, and makes a pointer nil.
    none(&handle(&delivery(
        "issue",
        r#"{"action":"created","data":{"issue":{"title":"x"},"issue":null}}"#,
        &[],
    )));
    let body = r#"{"action":"created","action":null,"actor":{"name":"a"},"actor":null,"data":{"comment":"x","project_slug":"s","issue_id":"7"}}"#;
    let e = one(handle(&delivery("comment", body, &[])));
    assert_eq!(text(&e), "a commented on Sentry issue 7 in s:\nx");
    none(&handle(&delivery(
        "comment",
        r#"{"action":"created","data":{"comment":"x","comment":null}}"#,
        &[],
    )));
    // A number id as it is written; null empties an id.
    let body = issue("created", "null").replacen(
        r#""count":"3""#,
        r#""count":1.5e3,"Count":"5","count":null"#,
        1,
    );
    let e = one(handle(&delivery("issue", body, &[])));
    assert!(text(&e).contains("Level: fatal,  event(s), 2 user(s)"));
    // The last assignee wins whole; a field of the wrong type is skipped.
    let to = r#"{"name":"a"},"assignedTo":{"name":5,"email":"e"}"#;
    let e = one(handle(&delivery("issue", issue("assigned", to), &[])));
    assert!(text(&e).contains("PYTHON-Y assigned to e in"));
    // Bytes that are not UTF-8, and lone surrogates, are U+FFFD.
    let body = b"{\"action\":\"created\",\"data\":{\"issue\":{\"title\":\"a\xffb\\ud800c\\udc00d\\ud800\\ud800\\udc00e\xe2\x82f\"}}}";
    let e = one(handle(&delivery("issue", body, &[])));
    assert_eq!(
        e.subject,
        "Sentry : a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}\u{10000}e\u{fffd}\u{fffd}f"
    );
    // A body of null is nothing; another value, or a value of the wrong
    // type, is not JSON.
    none(&handle(&delivery("issue", " null ", &[])));
    for body in [
        "[]",
        r#""x""#,
        "",
        r#"{"action":5}"#,
        r#"{"action":"created","actor":[]}"#,
        r#"{"action":"created","data":5}"#,
        r#"{"action":"created","data":{"issue":5}}"#,
        r#"{"action":"created","data":{"comment":"x","comment":5}}"#,
        r#"{"action":"created","data":{"issue":{"level":40}}}"#,
        r#"{"action":"created","data":{"metric_alert":{"alert_rule":{"projects":"a"}}}}"#,
        r#"{"action":"created","data":{"metric_alert":{"alert_rule":{"projects":["a",1]}}}}"#,
        "{\"action\":\"created\"}\u{ff}",
    ] {
        rejected(&handle(&delivery("issue", body, &[])), NOT_JSON);
    }
}

#[test]
fn a_later_list_of_projects_decodes_into_what_an_earlier_one_left() {
    let rule =
        |projects: &str| format!(r#""metric_alert":{{"alert_rule":{{"projects":{projects}}}}}"#);
    let alert = |rules: &[&str]| {
        let rules: Vec<_> = rules.iter().map(|projects| rule(projects)).collect();
        format!(r#"{{"action":"critical","data":{{{}}}}}"#, rules.join(","))
    };
    for (rules, want) in [
        (
            &[
                r#"["a","b","c"]"#,
                r#"["x"]"#,
                r#"["y",null]"#,
                "[null,null,null,null]",
            ][..],
            "y, b, c, ",
        ),
        (&[r#"["a","b"]"#, "[]", "[null,null]"], ", "),
        (&[r#"["a","b"]"#, "null", "[null]"], ""),
    ] {
        let e = one(handle(&delivery("metric_alert", alert(rules), &[])));
        assert_eq!(e.faq[1].a, want, "{rules:?}");
    }
    none(&handle(&delivery("metric_alert", alert(&["[]"]), &["a"])));
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}
