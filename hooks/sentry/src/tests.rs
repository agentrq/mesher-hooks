// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

// The fixtures are Sentry's own examples, from
// <https://github.com/getsentry/sentry-docs/tree/master/docs/integrations/integration-platform/webhooks>
// (served at docs.sentry.io/organization/integrations/integration-platform/webhooks/):
// `seer.*.json` are `seer.mdx`'s, under their headings, and
// `activity_alert.triggered.json` is `activity-alerts.mdx`'s, as they are;
// `comment.updated.json` is `comments.mdx`'s with its `action` `updated`,
// one of the actions the page lists; `issue.regressed.json` and
// `issue.escalating.json` are `issues.mdx`'s with `action` `unresolved` and
// the `substatus` the page says such an issue has.
const REGRESSED: &str = include_str!("../fixtures/issue.regressed.json");
const ESCALATING: &str = include_str!("../fixtures/issue.escalating.json");
const COMMENT_UPDATED: &str = include_str!("../fixtures/comment.updated.json");
const ACTIVITY: &str = include_str!("../fixtures/activity_alert.triggered.json");
const ROOT_CAUSE: &str = include_str!("../fixtures/seer.root_cause_completed.json");
const SOLUTION: &str = include_str!("../fixtures/seer.solution_completed.json");
const PR_CREATED: &str = include_str!("../fixtures/seer.pr_created.json");
const STOPPED: &str = include_str!("../fixtures/seer.stopped.json");
const ERRORED: &str = include_str!("../fixtures/seer.errored.json");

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
            "abiVersion": 1, "name": "sentry", "version": "1.2.1", "icon": null,
            "description": "Issues, errors, issue, metric and activity alerts, comments and Seer runs. Checks Sentry-Hook-Signature.",
            "inputs": [
                {"name": "clientSecret", "label": "Client secret of the Sentry integration", "type": "string", "secret": true, "fromProvider": true, "required": true},
                {"name": "projects", "label": "Project slugs (empty is every project; Seer runs name none, so a registration with projects takes none)", "placeholder": "backend, web", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "issue.created", "description": "A new issue was created"},
                {"name": "issue.unresolved", "description": "A resolved or archived issue came back"},
                {"name": "issue.regressed", "description": "A resolved issue came back (also sent as issue.unresolved)"},
                {"name": "issue.escalating", "description": "An archived issue is escalating (also sent as issue.unresolved)"},
                {"name": "issue.assigned", "description": "An issue was assigned"},
                {"name": "issue.resolved", "description": "An issue was resolved"},
                {"name": "issue.archived", "description": "An issue was archived"},
                {"name": "error.created", "description": "An error event was received"},
                {"name": "alert.triggered", "description": "An issue alert rule fired"},
                {"name": "metric_alert.critical", "description": "A metric alert went critical"},
                {"name": "metric_alert.warning", "description": "A metric alert went to warning"},
                {"name": "metric_alert.resolved", "description": "A metric alert was resolved"},
                {"name": "comment.created", "description": "A comment was added to an issue"},
                {"name": "comment.updated", "description": "A comment on an issue was edited"},
                {"name": "activity_alert.triggered", "description": "An alert on issue activity fired, such as Seer finding a root cause"},
                {"name": "seer.root_cause_completed", "description": "Seer found the root cause of an issue"},
                {"name": "seer.solution_completed", "description": "Seer proposed a fix for an issue"},
                {"name": "seer.pr_created", "description": "Seer opened pull requests with a fix"},
                {"name": "seer.stopped", "description": "A Seer run stopped early, saying what to do about it"},
                {"name": "seer.errored", "description": "A Seer run failed"},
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

    none(&handle(&delivery("comment", comment("deleted"), &[])));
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

/// The events of an accepted request, each of which the manifest declares.
fn all(output: Output) -> Vec<EventOut> {
    assert!(output.accept, "{output:?}");
    for event in &output.events {
        assert!(
            manifest().events.iter().any(|e| e.name == event.name),
            "{} is not in the manifest",
            event.name
        );
    }
    output.events
}

fn faqs(pairs: &[(&str, &str)]) -> Vec<Faq> {
    pairs
        .iter()
        .map(|(q, a)| Faq {
            q: (*q).into(),
            a: (*a).into(),
        })
        .collect()
}

const ISSUE_TITLE: &str =
    "Error generated with event_id: 495d375a-1df6-45c0-9890-34dae8e1b6a4(Priority: HIGH)";

#[test]
fn a_regression_is_also_unresolved() {
    let [unresolved, regressed] =
        <[EventOut; 2]>::try_from(all(handle(&delivery("issue", REGRESSED, &[])))).unwrap();
    assert_eq!(unresolved.name, "issue.unresolved");
    assert_eq!(unresolved.dedup_key, "r-1");
    assert_eq!(regressed.name, "issue.regressed");
    assert_eq!(regressed.dedup_key, "r-1/issue.regressed");
    assert_eq!(
        text(&regressed),
        format!(
            "Sentry issue PYTHON-Y regressed in python: {ISSUE_TITLE}\n\
             Culprit: test-transaction-0-41e49cd3-7252-441f-8d27-63a9ad697b0a\n\
             Level: fatal, 3 event(s), 3 user(s)\n\
             https://example-org.sentry.io/issues/1234567890/"
        )
    );
    assert_eq!(
        regressed.subject,
        mesher_hook_sdk::subject(&format!("Sentry PYTHON-Y regressed: {ISSUE_TITLE}"))
    );
    assert_eq!(
        regressed.faq,
        faqs(&[
            ("Which project?", "python"),
            (
                "Which issue?",
                "https://example-org.sentry.io/issues/1234567890/"
            ),
            ("What is the issue id?", "1234567890"),
        ])
    );
    // Projects narrow both.
    none(&handle(&delivery("issue", REGRESSED, &["web"])));
    assert_eq!(
        all(handle(&delivery("issue", REGRESSED, &["python"]))).len(),
        2
    );
    // No Request-ID: no key, rather than one every delivery shares.
    let mut input = delivery("issue", REGRESSED, &[]);
    input.request.headers.remove("request-id");
    let keys: Vec<String> = all(handle(&input))
        .into_iter()
        .map(|e| e.dedup_key)
        .collect();
    assert_eq!(keys, ["", ""]);
}

#[test]
fn an_escalation_is_also_unresolved() {
    let events = all(handle(&delivery("issue", ESCALATING, &[])));
    let names: Vec<&str> = events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["issue.unresolved", "issue.escalating"]);
    assert!(text(&events[1]).starts_with("Sentry issue PYTHON-Y escalating in python: "));
    // Another substatus, or another action with this one, is only itself.
    let ongoing = ESCALATING.replace("\"escalating\"", "\"ongoing\"");
    assert_eq!(
        one(handle(&delivery("issue", ongoing, &[]))).name,
        "issue.unresolved"
    );
    let resolved = ESCALATING.replace("\"action\": \"unresolved\"", "\"action\": \"resolved\"");
    assert_eq!(
        one(handle(&delivery("issue", resolved, &[]))).name,
        "issue.resolved"
    );
}

#[test]
fn a_comment_edited() {
    let e = one(handle(&delivery("comment", COMMENT_UPDATED, &[])));
    assert_eq!(e.name, "comment.updated");
    assert_eq!(
        text(&e),
        "colleen edited a comment on Sentry issue 100 in sentry:\nadding a comment"
    );
    assert_eq!(e.subject, "Sentry comment edited on sentry issue 100");
    assert_eq!(
        e.faq,
        faqs(&[
            ("Which project?", "sentry"),
            ("What is the issue id?", "100")
        ])
    );
    none(&handle(&delivery("comment", COMMENT_UPDATED, &["web"])));
}

#[test]
fn a_long_comment_is_cut() {
    let long = format!("{}é", "x".repeat(MAX_TEXT - 1));
    let body = json!({"action": "created", "actor": {"name": "colleen"}, "data": {"comment": long, "project_slug": "sentry", "issue_id": 100}});
    let e = one(handle(&delivery("comment", body.to_string(), &[])));
    let want = format!(
        "colleen commented on Sentry issue 100 in sentry:\n{}{CUT}",
        "x".repeat(MAX_TEXT - 1)
    );
    assert_eq!(text(&e), want);
    // One that fits is whole.
    let fits = "y".repeat(MAX_TEXT);
    let body = json!({"action": "created", "data": {"comment": fits, "project_slug": "sentry", "issue_id": 100}});
    assert!(text(&one(handle(&delivery("comment", body.to_string(), &[])))).ends_with(&fits));
}

#[test]
fn an_activity_alert() {
    let e = one(handle(&delivery("activity_alert", ACTIVITY, &[])));
    assert_eq!(e.name, "activity_alert.triggered");
    assert_eq!(e.dedup_key, "r-1");
    assert_eq!(
        text(&e),
        "Sentry activity alert \"I'm keeping an eye on Seer 👀\" fired in error-gen: seer_root_cause_completed\n\
         Issue ERROR-GEN-R: TypeError: you aren't my type\n\
         Synthetic test error deliberately fired by error-generator.sentry.dev in a batch of 24 against the error-gen project\n\
         https://sentry.io/organizations/acme/issues/43/\n\
         Alert: https://sentry.io/organizations/acme/monitors/alerts/10/"
    );
    assert_eq!(
        e.subject,
        "Sentry ERROR-GEN-R seer_root_cause_completed: TypeError: you aren't my type"
    );
    assert_eq!(
        e.faq,
        faqs(&[
            ("Which project?", "error-gen"),
            (
                "Which issue?",
                "https://sentry.io/organizations/acme/issues/43/"
            ),
            ("What is the issue id?", "43"),
            ("Which alert rule?", "I'm keeping an eye on Seer 👀"),
            ("What happened?", "seer_root_cause_completed"),
        ])
    );
    none(&handle(&delivery("activity_alert", ACTIVITY, &["web"])));
    one(handle(&delivery(
        "activity_alert",
        ACTIVITY,
        &["error-gen"],
    )));
    // A web_url is the alert's page; pull requests are listed; no alert.
    let mut body: Value = serde_json::from_str(ACTIVITY).unwrap();
    body["data"]["alert"]["web_url"] = json!("https://acme.sentry.io/alerts/10/");
    body["data"]["activity"] = json!({"type": "seer_pr_created", "details": {"pull_requests": [{"repo_name": "acme/web", "url": "https://github.com/acme/web/pull/7"}]}});
    let e = one(handle(&delivery("activity_alert", body.to_string(), &[])));
    assert!(
        text(&e).ends_with(
            "Issue ERROR-GEN-R: TypeError: you aren't my type\n\
             Pull request: acme/web https://github.com/acme/web/pull/7\n\
             https://sentry.io/organizations/acme/issues/43/\n\
             Alert: https://acme.sentry.io/alerts/10/"
        ),
        "{}",
        text(&e)
    );
    body["data"]["alert"] = json!(null);
    let e = one(handle(&delivery("activity_alert", body.to_string(), &[])));
    assert!(text(&e).starts_with("Sentry activity alert fired in error-gen"));
    assert!(text(&e).ends_with("/issues/43/"));
    // No issue or no activity: nothing to say.
    body["data"]["activity"] = json!(null);
    none(&handle(&delivery("activity_alert", body.to_string(), &[])));
}

#[test]
fn seer_runs() {
    // A Seer run names no project: a registration narrowed to some takes
    // none.
    none(&handle(&delivery("seer", ROOT_CAUSE, &["web"])));
    let e = one(handle(&delivery("seer", ROOT_CAUSE, &[])));
    assert_eq!(e.name, "seer.root_cause_completed");
    assert_eq!(
        e.subject,
        "Sentry Seer found the root cause of issue 1170820242"
    );
    assert_eq!(
        text(&e),
        "Sentry Seer found the root cause of issue 1170820242\n\
         Root cause: A `TypeError` is thrown in `sendWelcomeEmail` because `getUser` can return `null`, but the result is used without a null check.\n\
         Repository: owner/repo\n\
         Seer run: 12345"
    );
    assert_eq!(
        e.faq,
        faqs(&[
            ("What is the issue id?", "1170820242"),
            ("Which Seer run?", "12345")
        ])
    );
    assert_eq!(e.dedup_key, "r-1");

    let e = one(handle(&delivery("seer", SOLUTION, &[])));
    assert_eq!(e.name, "seer.solution_completed");
    assert_eq!(
        text(&e),
        "Sentry Seer proposed a fix for issue 1170820242\n\
         Fix: Guard against a missing user in `sendWelcomeEmail` by returning early when `getUser` returns `null`.\n\
         1. Add a null check\n\
         2. Log the missing user\n\
         Seer run: 12345"
    );

    let e = one(handle(&delivery("seer", PR_CREATED, &[])));
    assert_eq!(e.name, "seer.pr_created");
    assert_eq!(
        e.subject,
        "Sentry Seer opened pull requests for issue 1170820242"
    );
    assert_eq!(
        text(&e),
        "Sentry Seer opened pull requests for issue 1170820242\n\
         Pull request: my-app https://github.com/owner/repo/pull/123\n\
         Seer run: 12345"
    );
    assert_eq!(
        e.faq,
        faqs(&[
            ("What is the issue id?", "1170820242"),
            ("Which Seer run?", "12345"),
            (
                "Which pull requests?",
                "https://github.com/owner/repo/pull/123"
            ),
        ])
    );

    let e = one(handle(&delivery("seer", STOPPED, &[])));
    assert_eq!(e.name, "seer.stopped");
    assert_eq!(
        text(&e),
        "Sentry Seer stopped early on issue 1170820242\n\
         Reason: The DATABASE_URL environment variable isn't set in the runtime environment.\n\
         Suggestion: Set DATABASE_URL in the deployment or runtime environment.\n\
         Seer run: 12345"
    );

    let e = one(handle(&delivery("seer", ERRORED, &[])));
    assert_eq!(e.name, "seer.errored");
    assert_eq!(
        text(&e),
        "Sentry Seer failed on issue 1170820242\nReason: timeout\nSeer run: 12345"
    );
    let unknown = ERRORED.replace("\"timeout\"", "null");
    assert!(text(&one(handle(&delivery("seer", unknown, &[])))).contains("\nReason: unknown\n"));

    // A completed step without its result says nothing.
    for (body, field) in [
        (ROOT_CAUSE, "root_cause"),
        (SOLUTION, "solution"),
        (STOPPED, "stop"),
    ] {
        let mut body: Value = serde_json::from_str(body).unwrap();
        body["data"][field] = json!(null);
        none(&handle(&delivery("seer", body.to_string(), &[])));
    }
    // A PR without a link is not listed.
    let bare = PR_CREATED.replace("\"https://github.com/owner/repo/pull/123\"", "\"\"");
    let e = one(handle(&delivery("seer", bare, &[])));
    assert_eq!(e.faq.len(), 2);
    assert!(!text(&e).contains("Pull request"), "{}", text(&e));
}

#[test]
fn unmapped_events_write_nothing() {
    for action in [
        "root_cause_started",
        "solution_started",
        "coding_started",
        "coding_completed",
        "pr_ready_for_review",
        "pr_iteration_started",
    ] {
        let body = ROOT_CAUSE.replace("\"root_cause_completed\"", &format!("\"{action}\""));
        none(&handle(&delivery("seer", body, &[])));
    }
    for (resource, body) in [
        ("installation", ACTIVITY),
        ("preprod_artifact", ROOT_CAUSE),
        (
            "activity_alert",
            &COMMENT_UPDATED.replace("\"updated\"", "\"triggered\""),
        ),
        ("seer", ACTIVITY),
        ("issue", &REGRESSED.replace("\"unresolved\"", "\"deleted\"")),
    ] {
        none(&handle(&delivery(resource, body, &[])));
    }
    let resolved = ACTIVITY.replace("\"triggered\"", "\"resolved\"");
    none(&handle(&delivery("activity_alert", resolved, &[])));
}

#[test]
fn unknown_fields_are_skipped() {
    let body = json!({"action": "triggered", "data": {
        "issue": {"shortId": "A-1", "project": {"slug": "web"}},
        "activity": {"x": 1, "type": "t", "details": {"x": 1, "pull_requests": [{"repo_name": "linkless"}, {"x": 1, "url": "u"}]}},
        "solution": {"x": 1, "steps": [{"x": 1}]},
        "stop": {"x": 1},
    }});
    let e = one(handle(&delivery("activity_alert", body.to_string(), &[])));
    // No alert, no repository name: neither is quoted empty.
    assert!(
        text(&e).starts_with("Sentry activity alert fired in web: t\n"),
        "{}",
        text(&e)
    );
    assert!(text(&e).ends_with("\nPull request: u"), "{}", text(&e));
    // A pull request without a link is not listed.
    assert!(!text(&e).contains("linkless"), "{}", text(&e));
    assert!(e.faq.iter().all(|f| f.q != "Which alert rule?"));
    let mut seer = body;
    seer["action"] = json!("solution_completed");
    assert_eq!(
        text(&one(handle(&delivery("seer", seer.to_string(), &[])))),
        "Sentry Seer proposed a fix for issue "
    );
    seer["action"] = json!("stopped");
    one(handle(&delivery("seer", seer.to_string(), &[])));
}

#[test]
fn fields_the_go_hook_skips_fail_nothing() {
    // A regression whose fields of this hook's own have other shapes: the
    // Go hook skips them, so the delivery is still taken, as `unresolved`.
    let mut body: Value = serde_json::from_str(REGRESSED).unwrap();
    body["data"]["issue"]["substatus"] = json!(5);
    for (field, value) in [
        ("activity", json!("a")),
        ("alert", json!(1)),
        ("root_cause", json!([])),
        ("solution", json!(true)),
        ("pull_requests", json!({})),
        ("stop", json!("s")),
        ("failure_reason", json!({})),
    ] {
        body["data"][field] = value;
    }
    let e = one(handle(&delivery("issue", body.to_string(), &[])));
    assert_eq!(e.name, "issue.unresolved");
}
