// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Faq, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "It's a Secret to Everybody";

/// A request with `body` and `headers`, for the registration's inputs.
fn request(body: &str, headers: &[(&str, &str)]) -> HandleInput {
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), vec![(*value).to_owned()]))
                .collect(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs: inputs(),
        now: String::new(),
    }
}

/// A Jira admin webhook's delivery, signed.
fn webhook(body: &str) -> HandleInput {
    let signature = format!(
        "sha256={}",
        hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes())
    );
    request(
        body,
        &[
            ("x-hub-signature", &signature),
            ("x-atlassian-webhook-identifier", "w-1"),
        ],
    )
}

/// An Automation rule's Send web request, with the bearer token.
fn automation(body: &str) -> HandleInput {
    request(body, &[("authorization", &format!("Bearer {SECRET}"))])
}

/// A registration's inputs: the secret, the assignee and who may act.
fn inputs() -> Map<String, Value> {
    let Value::Object(inputs) = json!({
        "webhookSecret": SECRET,
        "assignees": ["a-1"],
        "actors": ["u-1", "c-1"],
    }) else {
        unreachable!()
    };
    inputs
}

/// The registration's assignee, for a body's fields.
const MINE: &str = r#""assignee":{"accountId":"a-1"}"#;

const ISSUE: &str = r#"{"self":"https://acme.atlassian.net/rest/api/2/issue/10001","key":"ABC-7","fields":{"summary":"Login fails","description":"Steps:\n1. open","issuetype":{"name":"Bug"},"priority":{"name":"High"},"status":{"name":"To Do"},"project":{"key":"ABC","name":"Alpha"},"reporter":{"accountId":"r-1","displayName":"Rae"},"assignee":{"accountId":"a-1","displayName":"Ada"},"labels":["agentrq","web"]}}"#;

const ACTOR: &str = r#""user":{"accountId":"u-1","displayName":"Uma"}"#;

fn with(mut input: HandleInput, name: &str, values: &[&str]) -> HandleInput {
    input.inputs.insert(name.to_owned(), json!(values));
    input
}

fn set_header(input: &mut HandleInput, name: &str, value: &str) {
    input
        .request
        .headers
        .insert(name.to_owned(), vec![value.to_owned()]);
}

#[track_caller]
fn one(output: &Output) -> &EventOut {
    assert!(
        output.accept && output.events.len() == 1,
        "result = {output:?}, want one event"
    );
    let event = &output.events[0];
    assert!(
        manifest().events.iter().any(|e| e.name == event.name),
        "{} is not in the manifest",
        event.name
    );
    event
}

#[track_caller]
fn none(output: &Output) {
    assert!(
        output.accept && output.events.is_empty() && output.reason.is_empty(),
        "result = {output:?}, want accepted with no event"
    );
}

#[track_caller]
fn rejected(output: &Output, why: &str) {
    assert!(
        !output.accept && !output.reason.is_empty(),
        "{why} was accepted: {output:?}"
    );
}

/// An event's payload, which is text.
fn text(event: &EventOut) -> &str {
    event.payload.as_str().unwrap()
}

fn faq(q: &str, a: &str) -> Faq {
    Faq {
        q: q.into(),
        a: a.into(),
    }
}

// Atlassian's own example: this secret and body sign to this value.
#[test]
fn atlassians_signature_example() {
    assert!(valid_hmac_sha256(
        SECRET.as_bytes(),
        b"Hello World!",
        "a4771c39fbe90f317c7824e83ddef3caae9cb3d976c214ace1f2937e133263c9"
    ));
}

#[test]
fn the_secret_is_checked() {
    let body = format!(r#"{{"webhookEvent":"jira:issue_created",{ACTOR},"issue":{ISSUE}}}"#);

    let mut input = webhook(&body);
    input.request.body = body.replacen("Login", "Logout", 1).into_bytes();
    let output = handle(&input);
    rejected(&output, "a body that does not match its signature");
    assert_eq!(
        output.reason,
        "X-Hub-Signature does not match the webhook secret"
    );

    let mut input = webhook(&body);
    set_header(&mut input, "x-hub-signature", "sha1=abc");
    rejected(&handle(&input), "a signature without sha256=");

    // A signature is checked even when a token comes with it.
    let mut input = webhook(&body);
    set_header(&mut input, "x-hub-signature", "sha256=00");
    set_header(&mut input, "authorization", &format!("Bearer {SECRET}"));
    rejected(&handle(&input), "a wrong signature with the right token");

    let mut input = webhook(&body);
    input.inputs.insert("webhookSecret".into(), json!("other"));
    rejected(&handle(&input), "another secret");

    let mut input = automation(&body);
    set_header(&mut input, "authorization", "Bearer nope");
    let output = handle(&input);
    rejected(&output, "a wrong token");
    assert_eq!(
        output.reason,
        "neither an X-Hub-Signature nor an Authorization: Bearer header with the secret"
    );

    let mut input = automation(&body);
    set_header(&mut input, "authorization", SECRET);
    rejected(&handle(&input), "a token without Bearer");

    let mut input = automation(&body);
    input.request.headers.remove("authorization");
    rejected(&handle(&input), "a request with neither");

    // An empty signature header is no signature: the token is checked.
    let mut input = automation(&body);
    set_header(&mut input, "x-hub-signature", "");
    one(&handle(&input));

    let mut input = automation(&body);
    input.inputs.insert("webhookSecret".into(), json!(""));
    set_header(&mut input, "authorization", "Bearer ");
    let output = handle(&input);
    rejected(&output, "an empty secret");
    assert_eq!(output.reason, "the registration has no secret");

    let output = handle(&webhook("not json"));
    rejected(&output, "a body that is not JSON");
    assert_eq!(output.reason, "the body is not JSON");
    one(&handle(&webhook(&body)));
    one(&handle(&automation(&body)));
}

#[test]
fn issue_created() {
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_created",{ACTOR},"issue":{ISSUE}}}"#
    )));
    let e = one(&output);
    let want = "Jira issue ABC-7 created by Uma: Login fails\n\
        https://acme.atlassian.net/browse/ABC-7\n\
        Type: Bug · Priority: High · Status: To Do · Reporter: Rae · Assignee: Ada · Labels: agentrq, web\n\n\
        Description:\nSteps:\n1. open";
    assert_eq!(e.name, ISSUE_CREATED);
    assert_eq!(text(e), want);
    assert_eq!(e.dedup_key, "w-1");
    assert_eq!(e.subject, "Jira issue ABC-7: Login fails");
    assert_eq!(
        e.faq,
        [
            faq("Which Jira issue?", "ABC-7"),
            faq("Where is it?", "https://acme.atlassian.net/browse/ABC-7"),
            faq("Which Jira project?", "ABC"),
            faq("What type of issue?", "Bug"),
            faq("What is its status?", "To Do"),
        ]
    );
}

#[test]
fn issue_updated_says_what_changed() {
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_updated",{ACTOR},"issue":{ISSUE},"changelog":{{"items":[{{"field":"status","fromString":"To Do","toString":"In Progress"}},{{"field":"labels","fromString":"","toString":"agentrq"}}]}}}}"#
    )));
    // And the status's own event.
    assert_eq!(output.events.len(), 2, "{output:?}");
    let e = &output.events[0];
    assert_eq!(e.name, ISSUE_UPDATED);
    assert!(text(e).starts_with("Jira issue ABC-7 updated by Uma: Login fails\n"));
    assert!(text(e).contains(
        "\n\nChanged:\n- status: To Do → In Progress\n- labels: (none) → agentrq\n\nDescription:"
    ));

    let items = vec![r#"{"field":"x","fromString":"a","toString":"b"}"#; MAX_CHANGES + 3].join(",");
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_updated","user":{{"accountId":"u-1"}},"issue":{ISSUE},"changelog":{{"items":[{items}]}}}}"#
    )));
    let p = text(one(&output));
    assert_eq!(p.matches("\n- x: a → b").count(), MAX_CHANGES);
    assert!(p.contains("\n- and 3 more"), "{p}");
    assert!(p.starts_with("Jira issue ABC-7 updated: "), "{p}");

    // Exactly as many as are listed: no "more".
    let items = vec![r#"{"field":"x","fromString":"a","toString":"b"}"#; MAX_CHANGES].join(",");
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_updated",{ACTOR},"issue":{ISSUE},"changelog":{{"items":[{items}]}}}}"#
    )));
    assert!(!text(one(&output)).contains("more"));
    // An empty changelog lists nothing.
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_updated",{ACTOR},"issue":{ISSUE},"changelog":{{"items":[]}}}}"#
    )));
    assert!(!text(one(&output)).contains("Changed:"));
}

#[test]
fn comment_created() {
    let body = format!(
        r#"{{"webhookEvent":"comment_created","comment":{{"body":{{"type":"doc","version":1,"content":[{{"type":"paragraph","content":[{{"type":"text","text":"Can an agent take this?"}}]}}]}},"author":{{"accountId":"c-1","displayName":"Cy"}}}},"issue":{ISSUE}}}"#
    );
    let output = handle(&webhook(&body));
    let e = one(&output);
    let want = "Comment on Jira issue ABC-7 by Cy: Login fails\nhttps://acme.atlassian.net/browse/ABC-7\n\
        Type: Bug · Priority: High · Status: To Do · Reporter: Rae · Assignee: Ada · Labels: agentrq, web\n\n\
        Comment:\nCan an agent take this?";
    assert_eq!(e.name, COMMENT_CREATED);
    assert_eq!(text(e), want);

    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"comment_created","comment":{{"body":"","author":{{"accountId":"c-1"}}}},"issue":{{"key":"ABC-8","fields":{{"summary":"S",{MINE}}}}}}}"#
    )));
    let e = one(&output);
    assert_eq!(
        text(e),
        "Comment on Jira issue ABC-8: S",
        "an empty comment"
    );
    assert_eq!(e.subject, "Jira issue ABC-8: S");
}

#[test]
fn an_issue_without_a_key_has_no_subject() {
    assert_eq!(subject(&Issue::default(), ""), "");
}

#[test]
fn the_subject_names_the_issue_without_an_empty_summary() {
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"comment_created","comment":{{"body":"","author":{{"accountId":"c-1"}}}},"issue":{{"key":"ABC-9","fields":{{"summary":"  ",{MINE}}}}}}}"#
    )));
    assert_eq!(one(&output).subject, "Jira issue ABC-9");
}

#[test]
fn events_of_no_interest() {
    none(&handle(&webhook(&format!(
        r#"{{"webhookEvent":"comment_deleted",{ACTOR},"issue":{ISSUE}}}"#
    ))));
    none(&handle(&webhook(&format!(
        r#"{{"webhookEvent":"issuelink_created",{ACTOR},"issueLink":{{"id":1}}}}"#
    ))));
    none(&handle(&webhook(
        r#"{"webhookEvent":"jira:issue_created"}"#,
    )));
    none(&handle(&webhook(
        r#"{"webhookEvent":"jira:issue_created","issue":{"fields":{}}}"#,
    )));
    none(&handle(&automation("{}")));
    none(&handle(&automation("null")));
    none(&handle(&automation(r#"{"key":"ABC-7"}"#)));
    none(&handle(&automation(
        r#"{"issue":{"fields":{"summary":"no key"}}}"#,
    )));
    // "Work item data (Automation format)" is the bare issue, naming nobody
    // who acted.
    none(&handle(&automation(ISSUE)));
}

#[test]
fn automation_sends_an_issue() {
    // "Work item data (Jira format)" wraps the issue, with who ran the rule.
    let output = handle(&automation(&format!(
        r#"{{"timestamp":1,{ACTOR},"issue":{ISSUE}}}"#
    )));
    let e = one(&output);
    assert_eq!(e.name, ISSUE_SENT);
    assert!(text(e).starts_with(
        "Jira issue ABC-7 sent by Uma: Login fails\nhttps://acme.atlassian.net/browse/ABC-7\n"
    ));
    assert_eq!(e.dedup_key, "sent:ABC-7:0");
    assert!(text(e).ends_with("Description:\nSteps:\n1. open"));
}

/// An Automation rule's request for an issue of these fields, run by the
/// registration's actor.
fn sent(fields: &str) -> HandleInput {
    automation(&format!(
        r#"{{{ACTOR},"issue":{{"key":"ABC-1","fields":{{{fields}}}}}}}"#
    ))
}

#[test]
fn filters() {
    let created = || {
        webhook(&format!(
            r#"{{"webhookEvent":"jira:issue_created",{ACTOR},"issue":{ISSUE}}}"#
        ))
    };
    let summary = format!(r#""summary":"S",{MINE}"#);
    one(&handle(&with(created(), "projects", &["XYZ", "abc"])));
    none(&handle(&with(created(), "projects", &["XYZ"])));
    // Without a project field, the key's prefix is the project.
    one(&handle(&with(sent(&summary), "projects", &["ABC"])));
    none(&handle(&with(sent(&summary), "projects", &["AB"])));

    one(&handle(&with(created(), "labels", &["ops", "agentrq"])));
    one(&handle(&with(created(), "labels", &["AgentRQ"]))); // like a project key, in any case
    none(&handle(&with(created(), "labels", &["agent"])));
    none(&handle(&with(sent(MINE), "labels", &["agentrq"])));

    one(&handle(&with(created(), "assignees", &["z-9", "a-1"])));
    none(&handle(&with(created(), "assignees", &["Ada"]))); // never by name
    none(&handle(&with(created(), "assignees", &["u-1"]))); // who acted is not the assignee
    none(&handle(&with(
        sent(r#""assignee":null"#),
        "assignees",
        &["a-1"],
    )));
    none(&handle(&with(
        sent(r#""assignee":{"displayName":"Ada"}"#),
        "assignees",
        &["a-1"],
    )));

    one(&handle(&with(created(), "actors", &["u-1"])));
    none(&handle(&with(created(), "actors", &["Uma"]))); // never by name
    none(&handle(&with(created(), "actors", &["a-1"]))); // the assignee did not act
    let comment = format!(
        r#"{{"webhookEvent":"comment_created","comment":{{"body":"hi","author":{{"accountId":"c-1","displayName":"Cy"}}}},"issue":{{"key":"ABC-1","fields":{{{MINE}}}}}}}"#
    );
    one(&handle(&with(webhook(&comment), "actors", &["c-1"])));
    none(&handle(&with(
        webhook(&format!(
            r#"{{"webhookEvent":"comment_created","comment":{{"body":"hi"}},"issue":{{"key":"ABC-1","fields":{{{MINE}}}}}}}"#
        )),
        "actors",
        &["c-1"],
    )));
    none(&handle(&with(
        automation(&format!(
            r#"{{"issue":{{"key":"ABC-1","fields":{{{MINE}}}}}}}"#
        )),
        "actors",
        &["u-1"],
    )));

    let input = with(
        with(with(created(), "projects", &["ABC"]), "labels", &["web"]),
        "assignees",
        &["a-1"],
    );
    one(&handle(&with(input.clone(), "actors", &["u-1"])));
    none(&handle(&with(input, "actors", &["z-9"])));
}

// Go reads an item of a list that is not text as "": a filter of only such
// items is set, and passes nothing.
#[test]
fn a_list_item_that_is_not_text_is_empty() {
    let created = || {
        webhook(&format!(
            r#"{{"webhookEvent":"jira:issue_created",{ACTOR},"issue":{ISSUE}}}"#
        ))
    };
    let updated = webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_updated",{ACTOR},"issue":{ISSUE},"changelog":{{"items":[{{"field":"status"}}]}}}}"#
    ));
    let comment = webhook(&format!(
        r#"{{"webhookEvent":"comment_created","comment":{{"body":"x","author":{{"accountId":"c-1"}}}},"issue":{ISSUE}}}"#
    ));
    for (input, name) in [
        (created(), "projects"),
        (created(), "labels"),
        (updated, "fields"),
        (comment, "commentKeywords"),
    ] {
        let mut input = input;
        one(&handle(&input));
        input.inputs.insert(name.into(), json!([1, null]));
        none(&handle(&input));
    }
    // Not a list at all is no filter.
    let mut input = created();
    input.inputs.insert("projects".into(), json!("XYZ"));
    one(&handle(&input));
    // A text item among others counts.
    let mut input = created();
    input.inputs.insert("assignees".into(), json!([1, "a-1"]));
    one(&handle(&input));
}

// The server takes an empty list as set, so the hook refuses one: without
// assignees and actors, every issue Jira sends would pass.
#[test]
fn assignees_and_actors_are_required() {
    let body = format!(r#"{{"webhookEvent":"jira:issue_created",{ACTOR},"issue":{ISSUE}}}"#);
    for name in ["assignees", "actors"] {
        for value in [
            Some(json!([])),
            Some(json!([""])),
            Some(json!(null)),
            Some(json!([7])),
            None,
        ] {
            let mut input = webhook(&body);
            match &value {
                Some(value) => input.inputs.insert(name.into(), value.clone()),
                None => input.inputs.remove(name),
            };
            let output = handle(&input);
            assert!(!output.accept, "{name} {value:?}");
            assert_eq!(
                output.reason,
                format!("the registration's {name} is empty: give at least one Jira account id")
            );
        }
        assert!(
            manifest()
                .inputs
                .iter()
                .any(|input| input.name == name && input.required),
            "{name} is not required"
        );
    }
}

#[test]
fn dedup_key() {
    let mut input = webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_created",{ACTOR},"issue":{ISSUE}}}"#
    ));
    set_header(
        &mut input,
        "x-atlassian-webhook-identifier",
        &"x".repeat(256),
    );
    assert_eq!(
        one(&handle(&input)).dedup_key,
        "",
        "an over-long identifier was kept"
    );
    set_header(
        &mut input,
        "x-atlassian-webhook-identifier",
        &"x".repeat(255),
    );
    assert_eq!(one(&handle(&input)).dedup_key, "x".repeat(255));
}

fn issue(link: &str, key: &str) -> Issue {
    Issue {
        link: link.into(),
        key: key.into(),
        ..Issue::default()
    }
}

#[test]
fn the_link_comes_from_self() {
    for (link, want) in [
        (
            "https://acme.atlassian.net/rest/api/3/issue/1",
            "https://acme.atlassian.net/browse/ABC-7",
        ),
        (
            "http://jira.local:8080/rest/api/2/issue/1",
            "http://jira.local:8080/browse/ABC-7",
        ),
        ("javascript:alert(1)", ""),
        ("/rest/api/2/issue/1", ""),
        ("", ""),
        ("https://%zz", ""),
        // Atlassian's internal host, which an Automation rule's self names.
        (
            "https://jira-prod-eu-104-2.prod.atl-paas.net/rest/api/2/issue/1",
            "",
        ),
        ("https://ATL-PAAS.NET/rest/api/2/issue/1", ""),
        (
            "https://not-atl-paas.net/rest/api/2/issue/1",
            "https://not-atl-paas.net/browse/ABC-7",
        ),
    ] {
        assert_eq!(browse_url(&issue(link, "ABC-7"), ""), want, "self {link}");
    }
    assert_eq!(
        browse_url(
            &issue("https://acme.atlassian.net/x", ""),
            "https://acme.atlassian.net"
        ),
        "",
        "no key"
    );
    let output = handle(&automation(&format!(
        r#"{{"user":{{"accountId":"u-1"}},"issue":{{"key":"ABC-1","fields":{{"summary":"S",{MINE}}}}}}}"#
    )));
    let e = one(&output);
    assert_eq!(text(e), "Jira issue ABC-1 sent: S");
    assert_eq!(e.faq.len(), 2);
    assert_eq!(e.dedup_key, "");
}

// The registration's site names the issue's page whatever self says, since an
// Automation rule's self names Atlassian's internal host (#1663).
#[test]
fn the_site_names_the_link() {
    let internal = "https://jira-prod-eu-104-2.prod.atl-paas.net/rest/api/2/issue/1";
    for (site, want) in [
        (
            "https://acme.atlassian.net",
            "https://acme.atlassian.net/browse/ABC-7",
        ),
        (
            "  acme.atlassian.net  ",
            "https://acme.atlassian.net/browse/ABC-7",
        ),
        (
            "https://acme.atlassian.net/jira/your-work?x=1",
            "https://acme.atlassian.net/browse/ABC-7",
        ),
        (
            "http://jira.local:8080/",
            "http://jira.local:8080/browse/ABC-7",
        ),
        ("javascript:alert(1)", ""),
        ("https://", ""),
        ("", ""),
    ] {
        assert_eq!(
            browse_url(&issue(internal, "ABC-7"), site),
            want,
            "site {site:?}"
        );
    }
    assert_eq!(
        browse_url(
            &issue("https://other.atlassian.net/rest/api/2/issue/1", "ABC-7"),
            "acme.atlassian.net"
        ),
        "https://acme.atlassian.net/browse/ABC-7",
        "self beat the registration's site"
    );
    // A site that is no URL leaves the link to self.
    assert_eq!(
        browse_url(
            &issue("https://acme.atlassian.net/rest/api/2/issue/1", "ABC-7"),
            "javascript:alert(1)"
        ),
        "https://acme.atlassian.net/browse/ABC-7"
    );
    // A key is escaped as Go's URL.String escapes a path.
    assert_eq!(
        browse_url(&issue("https://x.net", "A B?"), ""),
        "https://x.net/browse/A%20B%3F"
    );

    let body = format!(
        r#"{{"timestamp":1,{ACTOR},"issue":{{"self":"{internal}","key":"ABC-7","fields":{{"summary":"S",{MINE}}}}}}}"#
    );
    let output = handle(&automation(&body));
    let e = one(&output);
    assert_eq!(text(e), "Jira issue ABC-7 sent by Uma: S");
    assert_eq!(e.faq.len(), 2, "an internal host's link was given");

    let mut input = automation(&body);
    input
        .inputs
        .insert("site".into(), json!("https://acme.atlassian.net"));
    let output = handle(&input);
    let e = one(&output);
    let link = "https://acme.atlassian.net/browse/ABC-7";
    assert_eq!(text(e), format!("Jira issue ABC-7 sent by Uma: S\n{link}"));
    assert_eq!(e.faq.len(), 3);
    assert_eq!(e.faq[1], faq("Where is it?", link));
}

#[test]
fn long_text_is_cut() {
    let long = "é".repeat(MAX_DESCRIPTION); // two bytes each
    let body = json!({"user": {"accountId": "u-1"}, "issue": {"key": "ABC-1",
        "fields": {"summary": "s".repeat(600), "description": long, "assignee": {"accountId": "a-1"}}}});
    let output = handle(&automation(&body.to_string()));
    let p = text(one(&output));
    let desc = &p[p.find("Description:\n").unwrap() + "Description:\n".len()..];
    assert!(desc.ends_with("\n… (cut; the rest is in Jira)"));
    assert!(desc.len() <= MAX_DESCRIPTION + 64);
    assert!(p.contains(&format!("{}\n", "s".repeat(512))));
    assert!(!p.contains(&"s".repeat(513)));
    assert_eq!(cut("aé", 2, "…"), "a…");
    assert_eq!(cut("abc", 3, "…"), "abc");

    let v = "v".repeat(MAX_VALUE + 1);
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_updated",{ACTOR},"issue":{{"key":"ABC-1","fields":{{{MINE},"status":{{"name":"{v}"}}}}}},"changelog":{{"items":[{{"field":"f","fromString":"{v}","toString":""}}]}}}}"#
    )));
    let p = text(one(&output));
    let short = &v[..MAX_VALUE];
    assert!(p.contains(&format!("Status: {short}…")), "{p}");
    assert!(p.contains(&format!("- f: {short}… → (none)")), "{p}");

    let comment = "c".repeat(MAX_COMMENT + 1);
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"comment_created","comment":{{"body":"{comment}","author":{{"accountId":"c-1"}}}},"issue":{{"key":"ABC-1","fields":{{{MINE}}}}}}}"#
    )));
    let p = text(one(&output));
    assert!(p.ends_with(&format!(
        "Comment:\n{}\n… (cut; the rest is in Jira)",
        &comment[..MAX_COMMENT]
    )));
}

// Jira sends a comment twice: as comment_created and as a jira:issue_updated
// of type issue_commented, changing nothing. Only the first starts a task.
#[test]
fn a_comment_is_one_event() {
    let comment = r#""comment":{"body":"hi","author":{"accountId":"c-1"}}"#;
    for kind in [
        "issue_commented",
        "issue_comment_edited",
        "issue_comment_deleted",
    ] {
        none(&handle(&webhook(&format!(
            r#"{{"webhookEvent":"jira:issue_updated","issue_event_type_name":"{kind}",{ACTOR},{comment},"issue":{ISSUE}}}"#
        ))));
    }
    one(&handle(&webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_updated","issue_event_type_name":"issue_generic",{ACTOR},"issue":{ISSUE}}}"#
    ))));
    one(&handle(&webhook(&format!(
        r#"{{"webhookEvent":"comment_created",{comment},"issue":{ISSUE}}}"#
    ))));
}

#[test]
fn issue_deleted() {
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_deleted",{ACTOR},"issue":{ISSUE}}}"#
    )));
    let e = one(&output);
    assert_eq!(e.name, ISSUE_DELETED);
    assert!(text(e).starts_with("Jira issue ABC-7 deleted by Uma: Login fails\n"));
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_deleted","user":{{"accountId":"u-1"}},"issue":{{"key":"ABC-1","fields":{{"summary":"S",{MINE}}}}}}}"#
    )));
    assert_eq!(text(one(&output)), "Jira issue ABC-1 deleted: S", "no name");
}

// An edited comment's actor is who edited it, not who wrote it.
#[test]
fn comment_updated() {
    let body = |editor: &str| {
        format!(
            r#"{{"webhookEvent":"comment_updated","comment":{{"body":"now with steps","author":{{"accountId":"z-9","displayName":"Zed"}},"updateAuthor":{editor}}},"issue":{{"key":"ABC-1","fields":{{"summary":"S",{MINE}}}}}}}"#
        )
    };
    let output = handle(&webhook(&body(r#"{"accountId":"c-1","displayName":"Cy"}"#)));
    let e = one(&output);
    assert_eq!(e.name, COMMENT_UPDATED);
    assert_eq!(
        text(e),
        "Comment on Jira issue ABC-1 edited by Cy: S\n\nComment:\nnow with steps"
    );
    let output = handle(&webhook(&body(r#"{"accountId":"c-1"}"#)));
    assert!(text(one(&output)).starts_with("Comment on Jira issue ABC-1 edited: S"));
    none(&handle(&with(
        webhook(&body(r#"{"accountId":"c-1"}"#)),
        "actors",
        &["z-9"],
    ))); // the author did not edit it
    none(&handle(&webhook(&body("null"))));
}

// An agent working in Jira as one of the actors must not start a task with
// its own comment or change.
#[test]
fn ignored_accounts_never_fire() {
    let comment = webhook(&format!(
        r#"{{"webhookEvent":"comment_created","comment":{{"body":"done","author":{{"accountId":"c-1"}}}},"issue":{ISSUE}}}"#
    ));
    none(&handle(&with(comment, "ignore", &["c-1"])));
    let updated = || {
        webhook(&format!(
            r#"{{"webhookEvent":"jira:issue_updated",{ACTOR},"issue":{ISSUE}}}"#
        ))
    };
    none(&handle(&with(updated(), "ignore", &["u-1"])));
    let edited = webhook(&format!(
        r#"{{"webhookEvent":"comment_updated","comment":{{"body":"x","author":{{"accountId":"c-1"}},"updateAuthor":{{"accountId":"g-1"}}}},"user":{{"accountId":"u-1"}},"issue":{ISSUE}}}"#
    ));
    none(&handle(&with(edited, "ignore", &["g-1"])));
    one(&handle(&with(updated(), "ignore", &["a-1", "c-1"])));
}

#[test]
fn changed_fields() {
    let updated = |fields: &[&str]| {
        let items: Vec<String> = fields
            .iter()
            .map(|f| format!(r#"{{"field":"{f}","fromString":"a","toString":"b"}}"#))
            .collect();
        webhook(&format!(
            r#"{{"webhookEvent":"jira:issue_updated",{ACTOR},"issue":{ISSUE},"changelog":{{"items":[{}]}}}}"#,
            items.join(",")
        ))
    };
    let output = handle(&with(
        updated(&["Rank", "status"]),
        "fields",
        &["assignee", "Status"],
    ));
    let names: Vec<&str> = output.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, [ISSUE_UPDATED, ISSUE_STATUS_CHANGED]);
    none(&handle(&with(
        updated(&["Rank", "Sprint"]),
        "fields",
        &["status"],
    )));
    none(&handle(&with(updated(&[]), "fields", &["status"])));
    none(&handle(&with(
        webhook(&format!(
            r#"{{"webhookEvent":"jira:issue_updated",{ACTOR},"issue":{ISSUE}}}"#
        )),
        "fields",
        &["status"],
    )));
    // Only updates have a changelog to filter.
    one(&handle(&with(
        webhook(&format!(
            r#"{{"webhookEvent":"jira:issue_created",{ACTOR},"issue":{ISSUE}}}"#
        )),
        "fields",
        &["status"],
    )));
}

#[test]
fn comment_keywords() {
    let comment = |event: &str, body: &str| {
        webhook(&format!(
            r#"{{"webhookEvent":"{event}","comment":{{"body":{body},"author":{{"accountId":"c-1"}},"updateAuthor":{{"accountId":"c-1"}}}},"issue":{ISSUE}}}"#
        ))
    };
    one(&handle(&with(
        comment("comment_created", r#""/Agent please look""#),
        "commentKeywords",
        &["", "/agent"],
    )));
    one(&handle(&with(
        comment("comment_updated", r#""ping @agent""#),
        "commentKeywords",
        &["/agent", "@AGENT"],
    )));
    let adf = r#"{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":"/agent fix it"}]}]}"#;
    one(&handle(&with(
        comment("comment_created", adf),
        "commentKeywords",
        &["/agent"],
    )));
    none(&handle(&with(
        comment("comment_created", r#""just a note""#),
        "commentKeywords",
        &["/agent"],
    )));
    none(&handle(&with(
        comment("comment_created", r#""anything""#),
        "commentKeywords",
        &[""],
    )));
    none(&handle(&with(
        webhook(&format!(
            r#"{{"webhookEvent":"comment_created",{ACTOR},"issue":{ISSUE}}}"#
        )),
        "commentKeywords",
        &["/agent"],
    )));
    // Only comments have words to look for.
    one(&handle(&with(
        webhook(&format!(
            r#"{{"webhookEvent":"jira:issue_created",{ACTOR},"issue":{ISSUE}}}"#
        )),
        "commentKeywords",
        &["/agent"],
    )));
}

// A comment's event without the comment, its actor being who acted, shows
// the issue's description as Go's does.
#[test]
fn a_comment_event_without_a_comment_shows_the_description() {
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"comment_created",{ACTOR},"issue":{ISSUE}}}"#
    )));
    let p = text(one(&output));
    assert!(
        p.starts_with("Comment on Jira issue ABC-7: Login fails\n"),
        "{p}"
    );
    assert!(p.ends_with("Description:\nSteps:\n1. open"), "{p}");
}

// A rule sends no identifier: a double click must still make one task.
#[test]
fn a_double_click_is_one_send() {
    let key = |ts: i64, issue_key: &str| {
        one(&handle(&automation(&format!(
            r#"{{"timestamp":{ts},{ACTOR},"issue":{{"key":"{issue_key}","fields":{{{MINE}}}}}}}"#
        ))))
        .dedup_key
        .clone()
    };
    let (a, b) = (
        key(1_700_000_000_100, "ABC-1"),
        key(1_700_000_004_900, "ABC-1"),
    );
    assert_eq!(a, b, "two clicks 5 s apart");
    assert_eq!(a, "sent:ABC-1:170000000");
    assert_ne!(
        key(1_700_000_000_100, "ABC-1"),
        key(1_700_000_000_100, "ABC-2"),
        "two issues share a key"
    );
    assert_ne!(
        key(1_700_000_000_100, "ABC-1"),
        key(1_700_000_010_100, "ABC-1"),
        "two sends 10 s apart share a key"
    );
    assert!(key(1, &"K".repeat(300)).len() <= 255);
    // No timestamp, or none after 1970, makes no key.
    assert_eq!(key(0, "ABC-1"), "");
    assert_eq!(key(-5, "ABC-1"), "");
    // A webhook's own identifier wins, and only a send gets a made-up key.
    let mut input = webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_created","timestamp":1,{ACTOR},"issue":{ISSUE}}}"#
    ));
    input
        .request
        .headers
        .remove("x-atlassian-webhook-identifier");
    assert_eq!(
        one(&handle(&input)).dedup_key,
        "",
        "a webhook without an identifier got a key"
    );
}

#[test]
fn parent_and_attachments() {
    let output = handle(&automation(&format!(
        r#"{{{ACTOR},"issue":{{"key":"ABC-2","fields":{{"summary":"S",{MINE},"parent":{{"key":"ABC-1","fields":{{"summary":"Epic one"}}}},"attachment":[{{"filename":"a.png"}},{{"filename":"b.log"}}]}}}}}}"#
    )));
    let e = one(&output);
    assert!(text(e).contains("Parent: ABC-1 (Epic one)"), "{}", text(e));
    assert!(text(e).contains("Attachments: 2 (see Jira)"), "{}", text(e));
    assert_eq!(e.faq.last(), Some(&faq("Which parent issue?", "ABC-1")));

    let output = handle(&automation(&format!(
        r#"{{{ACTOR},"issue":{{"key":"ABC-2","fields":{{{MINE},"parent":{{"key":"ABC-1"}}}}}}}}"#
    )));
    let p = text(one(&output));
    assert!(p.contains("Parent: ABC-1"), "{p}");
    assert!(!p.contains("ABC-1 ("), "{p}");
    assert!(!p.contains("Attachments"), "{p}");

    let output = handle(&automation(&format!(
        r#"{{{ACTOR},"issue":{{"key":"ABC-2","fields":{{{MINE},"parent":{{"key":""}}}}}}}}"#
    )));
    let e = one(&output);
    assert!(!text(e).contains("Parent"));
    assert_eq!(e.faq.len(), 2, "an empty parent");
}

// An issue whose key has no project and that has no project field names no
// project.
#[test]
fn a_key_without_a_project() {
    let output = handle(&automation(&format!(
        r#"{{{ACTOR},"issue":{{"key":"-1","fields":{{{MINE},"project":{{"key":""}}}}}}}}"#
    )));
    assert_eq!(one(&output).faq, [faq("Which Jira issue?", "-1")]);
}

// A body Go cannot decode into the payload is refused.
#[test]
fn a_body_of_the_wrong_shape_is_not_json() {
    for body in [
        "[]",
        r#"{"issue":"ABC-1"}"#,
        r#"{"issue":["ABC-1"]}"#,
        r#"{"timestamp":"1"}"#,
        r#"{"issue":{"fields":{"labels":"x"}}}"#,
        r#"{"issue":{"fields":{"attachment":{}}}}"#,
        r#"{"changelog":{"items":[1]}}"#,
    ] {
        let output = handle(&automation(body));
        assert_eq!(
            (output.accept, output.reason.as_str()),
            (false, "the body is not JSON"),
            "{body}"
        );
    }
    // Any value is read to 10000 levels, as Go reads it, and no deeper.
    let deep = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    none(&handle(&automation(&format!(r#"{{"x":{}}}"#, deep(9999)))));
    let output = handle(&automation(&format!(r#"{{"x":{}}}"#, deep(10_000))));
    assert_eq!(output.reason, "the body is not JSON");
    let output = handle(&automation(&format!(
        r#"{{{ACTOR},"issue":{{"key":"ABC-1","fields":{{{MINE},"description":{}}}}}}}"#,
        deep(9997)
    )));
    assert_eq!(text(one(&output)), "Jira issue ABC-1 sent by Uma: ");
    // A description that is no document is no description.
    let output = handle(&automation(&format!(
        r#"{{{ACTOR},"issue":{{"key":"ABC-1","fields":{{{MINE},"description":[1]}}}}}}"#
    )));
    assert_eq!(text(one(&output)), "Jira issue ABC-1 sent by Uma: ");
}

#[test]
fn the_manifest_is_the_go_hooks_and_more() {
    let manifest = manifest();
    assert_eq!(manifest.icon, svg_icon(include_str!("../icon.svg")));
    let mut json = serde_json::to_value(&manifest).unwrap();
    json.as_object_mut().unwrap().remove("icon");
    let ids = "5b10ac8d82e05b22cc7d4ef5";
    assert_eq!(
        json,
        json!({
            "abiVersion": 1,
            "name": "jira",
            "version": "1.5.1",
            "description": "Jira Cloud issues and comments, from an admin webhook (checks X-Hub-Signature) or an Automation rule's Send web request (checks a bearer token).",
            "inputs": [
                {"name": "webhookSecret", "label": "Secret (the webhook's secret, or the rule's Authorization: Bearer token)", "type": "string", "secret": true, "required": true},
                {"name": "assignees", "label": "Assignees: Jira account ids; the issue must be assigned to one", "placeholder": ids, "type": "array", "items": "string", "required": true},
                {"name": "actors", "label": "Actors: Jira account ids; one must have run the rule, changed the issue or commented", "placeholder": ids, "type": "array", "items": "string", "required": true},
                {"name": "projects", "label": "Project keys, such as ABC (empty is every project)", "placeholder": "ABC, OPS", "type": "array", "items": "string"},
                {"name": "labels", "label": "Labels; the issue must have one (empty is any issue)", "placeholder": "bug, backend", "type": "array", "items": "string"},
                {"name": "ignore", "label": "Ignore: Jira account ids whose own changes and comments never fire, such as the agent's", "placeholder": "712020:5c8f3d2a-9b1e-4c6d-8f7a-2e4b6d8a0c1f", "type": "array", "items": "string"},
                {"name": "fields", "label": "Changed fields; an update must change one (empty is any change)", "placeholder": "status, assignee", "type": "array", "items": "string"},
                {"name": "commentKeywords", "label": "Comment keywords; a comment must contain one (empty is any comment)", "placeholder": "/agent", "type": "array", "items": "string"},
                {"name": "site", "label": "Jira site, for the issue's link; an Automation rule's request does not name it", "placeholder": "https://acme.atlassian.net", "type": "string"},
            ],
            "events": [
                {"name": "jira.issue.sent", "description": "An Automation rule sent an issue, such as from a manual \"Send to AgentRQ\" action"},
                {"name": "jira.issue.created", "description": "An issue was created"},
                {"name": "jira.issue.updated", "description": "An issue was updated; the payload says what changed"},
                {"name": "jira.issue.deleted", "description": "An issue was deleted"},
                {"name": "jira.comment.created", "description": "A comment was added to an issue"},
                {"name": "jira.comment.updated", "description": "A comment on an issue was edited"},
                {"name": "jira.issue.assigned", "description": "An issue was assigned to someone (also sent as jira.issue.updated)"},
                {"name": "jira.issue.status_changed", "description": "An issue moved to another status, such as In Progress (also sent as jira.issue.updated)"},
                {"name": "jira.issue.priority_changed", "description": "An issue was given another priority (also sent as jira.issue.updated)"},
            ],
        })
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

// The fixtures are the docs' issue update example
// (<https://developer.atlassian.com/cloud/jira/platform/webhooks/>, "Webhook
// payload": its trailing commas dropped, the user's `accoundId` spelled
// `accountId` as Jira's users have it) with one change each in place of its
// two (summary, issuetype), and an assignee (the docs' user id, a made-up
// display name), whom the registration's required assignees name. The
// webhooks page shows no change of these fields; each is shaped as
// Atlassian's Jira events reference shows them
// (<https://developer.atlassian.com/platform/forge/events-reference/jira/>,
// "Issue updated" and "Issue assigned"): `field` and `fieldId` the field's
// own (`assignee`, `status`, `priority`); `fromString`/`toString` labels for
// status and priority (the values To Do, In Progress, Minor and Highest and
// their ids are made up); and an assignee's item verbatim from "Issue
// assigned" (`toString` null, the new account id in `to`), with the docs'
// user id for that page's. `issue_updated.status.json` also sets the issue's
// status, and `issue_updated.priority.json` its priority, to the new value.
const ASSIGNED: &str = include_str!("../fixtures/issue_updated.assignee.json");
const STATUS: &str = include_str!("../fixtures/issue_updated.status.json");
const PRIORITY: &str = include_str!("../fixtures/issue_updated.priority.json");

/// A registration of the docs' assignee and user.
fn docs(body: &str) -> HandleInput {
    let input = with(webhook(body), "assignees", &["5b10ac8d82e05b22cc7d4ef5"]);
    with(
        input,
        "actors",
        &["99:27935d01-92a7-4687-8272-a9b8d3b2ae2e"],
    )
}

/// The two events of an update with one change of its own: the update, then
/// the change's.
#[track_caller]
fn two(output: &Output) -> &EventOut {
    let names: Vec<&str> = output.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names.len(), 2, "{output:?}");
    assert_eq!(names[0], ISSUE_UPDATED);
    assert_eq!(output.events[0].dedup_key, "w-1");
    let event = &output.events[1];
    assert!(manifest().events.iter().any(|e| e.name == event.name));
    assert_eq!(event.dedup_key, format!("w-1/{}", event.name));
    event
}

#[test]
fn an_update_that_assigns() {
    let output = handle(&docs(ASSIGNED));
    let e = two(&output);
    assert_eq!(e.name, ISSUE_ASSIGNED);
    assert_eq!(
        e.subject,
        "Jira issue JRA-20002 assigned to Mia Krystof: I feel the need for speed"
    );
    assert_eq!(
        text(e),
        "Jira issue JRA-20002 assigned to Mia Krystof by Bryan Rollins [Atlassian]: I feel the need for speed\n\
         https://your-domain.atlassian.net/browse/JRA-20002\n\
         Priority: Minor · Assignee: Mia Krystof · Labels: UI, dialogue, move\n\
         \n\
         Changed:\n\
         - assignee: (none) → 5b10ac8d82e05b22cc7d4ef5\n\
         \n\
         Description:\n\
         Make the issue nav load 10x faster"
    );
    assert_eq!(
        e.faq,
        [
            faq("Which Jira issue?", "JRA-20002"),
            faq(
                "Where is it?",
                "https://your-domain.atlassian.net/browse/JRA-20002"
            ),
            faq("Which Jira project?", "JRA"),
        ]
    );
    // Reassigned: the raw ids, since an assignee has no labels.
    let reassigned = ASSIGNED.replace(r#""from": null"#, r#""from": "557058:old""#);
    assert_ne!(reassigned, ASSIGNED);
    assert!(
        text(two(&handle(&docs(&reassigned))))
            .contains("\n- assignee: 557058:old → 5b10ac8d82e05b22cc7d4ef5\n")
    );
    // A raw value or id of another type than Jira's string fails nothing:
    // the Go hook never read them.
    for (to, shown) in [("10001", "10001"), (r#"{"id": 1}"#, "(none)")] {
        let odd = ASSIGNED
            .replace(
                r#""to": "5b10ac8d82e05b22cc7d4ef5""#,
                &format!(r#""to": {to}"#),
            )
            .replace(r#""fieldId": "assignee""#, r#""fieldId": ["assignee"]"#);
        let output = handle(&docs(&odd));
        assert!(output.accept, "{output:?}");
        assert!(
            text(&output.events[0]).contains(&format!("\n- assignee: (none) → {shown}\n")),
            "{output:?}"
        );
    }
    // Unassigned: only the update.
    let unassigned = ASSIGNED.replace(r#""to": "5b10ac8d82e05b22cc7d4ef5""#, r#""to": null"#);
    assert_ne!(unassigned, ASSIGNED);
    assert_eq!(handle(&docs(&unassigned)).events.len(), 1);
    // An issue whose assignee has no name: the account id.
    let nameless = ASSIGNED.replace(r#""displayName": "Mia Krystof""#, r#""displayName": "  ""#);
    assert_ne!(nameless, ASSIGNED);
    assert_eq!(
        two(&handle(&docs(&nameless))).subject,
        "Jira issue JRA-20002 assigned to 5b10ac8d82e05b22cc7d4ef5: I feel the need …"
    );
    // A name in `toString` is taken as it is.
    let named = ASSIGNED.replace(r#""toString": null"#, r#""toString": "Mia K.""#);
    assert_ne!(named, ASSIGNED);
    assert!(
        two(&handle(&docs(&named)))
            .subject
            .contains("assigned to Mia K.:")
    );
}

#[test]
fn an_update_that_moves() {
    let output = handle(&docs(STATUS));
    let e = two(&output);
    assert_eq!(e.name, ISSUE_STATUS_CHANGED);
    assert_eq!(
        e.subject,
        "Jira issue JRA-20002 moved to In Progress: I feel the need for speed"
    );
    assert!(
        text(e).starts_with(
            "Jira issue JRA-20002 moved to In Progress by Bryan Rollins [Atlassian]: I feel the need for speed\n"
        ),
        "{}",
        text(e)
    );
    assert!(text(e).contains("\n- status: To Do → In Progress\n"));
    assert_eq!(
        e.faq.last().unwrap(),
        &faq("What is its status?", "In Progress")
    );
}

#[test]
fn an_update_that_reprioritizes() {
    let output = handle(&docs(PRIORITY));
    let e = two(&output);
    assert_eq!(e.name, ISSUE_PRIORITY_CHANGED);
    assert_eq!(
        e.subject,
        "Jira issue JRA-20002 set to priority Highest: I feel the need for speed"
    );
    assert!(text(e).contains("\nPriority: Highest · Assignee: Mia Krystof"));
}

#[test]
fn an_update_writes_each_of_its_changes() {
    let output = handle(&webhook(&format!(
        r#"{{"webhookEvent":"jira:issue_updated",{ACTOR},"issue":{ISSUE},"changelog":{{"items":[{{"field":"Priority","toString":"Low"}},{{"field":"Assignee","toString":"Ada"}},{{"field":"status","toString":"Done"}},{{"field":"status","toString":"Closed"}}]}}}}"#
    )));
    let subjects: Vec<&str> = output.events.iter().map(|e| e.subject.as_str()).collect();
    assert_eq!(
        subjects,
        [
            "Jira issue ABC-7: Login fails",
            "Jira issue ABC-7 assigned to Ada: Login fails",
            "Jira issue ABC-7 moved to Done: Login fails",
            "Jira issue ABC-7 set to priority Low: Login fails",
        ]
    );
}

#[test]
fn the_filters_hold_for_an_updates_changes() {
    for (name, values) in [
        ("projects", &["OPS"][..]),
        ("labels", &["docs"]),
        ("fields", &["summary"]),
        ("ignore", &["99:27935d01-92a7-4687-8272-a9b8d3b2ae2e"]),
        ("assignees", &["someone-else"]),
        ("actors", &["someone-else"]),
    ] {
        none(&handle(&with(docs(STATUS), name, values)));
    }
    let output = handle(&with(docs(STATUS), "fields", &["Status"]));
    assert_eq!(two(&output).name, ISSUE_STATUS_CHANGED);
    // An update of two fields, one of them taken: only that one's event.
    let both = format!(
        r#"{{"webhookEvent":"jira:issue_updated",{ACTOR},"issue":{ISSUE},"changelog":{{"items":[{{"field":"status","fieldId":"status","toString":"Done"}},{{"field":"assignee","fieldId":"assignee","to":"a-2"}}]}}}}"#
    );
    let names =
        |output: &Output| -> Vec<String> { output.events.iter().map(|e| e.name.clone()).collect() };
    assert_eq!(
        names(&handle(&with(webhook(&both), "fields", &["status"]))),
        [ISSUE_UPDATED, ISSUE_STATUS_CHANGED]
    );
    assert_eq!(
        names(&handle(&webhook(&both))),
        [ISSUE_UPDATED, ISSUE_ASSIGNED, ISSUE_STATUS_CHANGED]
    );
}

#[test]
fn a_custom_field_named_like_a_system_one_is_not_it() {
    // `field` is the name, which a custom field can share; `fieldId` is not.
    let custom = format!(
        r#"{{"webhookEvent":"jira:issue_updated",{ACTOR},"issue":{ISSUE},"changelog":{{"items":[{{"field":"Status","fieldId":"customfield_10050","toString":"Green"}}]}}}}"#
    );
    assert_eq!(handle(&webhook(&custom)).events.len(), 1);
}

#[test]
fn an_updates_changes_need_a_key_that_fits() {
    let mut input = docs(STATUS);
    set_header(
        &mut input,
        "x-atlassian-webhook-identifier",
        &"x".repeat(MAX_KEY),
    );
    let output = handle(&input);
    assert_eq!(output.events[0].dedup_key, "x".repeat(MAX_KEY));
    assert_eq!(output.events[1].dedup_key, "");
    // None at all.
    let mut input = docs(STATUS);
    input
        .request
        .headers
        .remove("x-atlassian-webhook-identifier");
    let output = handle(&input);
    assert_eq!(output.events.len(), 2);
    assert!(output.events.iter().all(|e| e.dedup_key.is_empty()));
}

#[test]
fn unmapped_events_write_nothing() {
    // Jira's other webhook events, a comment's update of its issue, and an
    // update of other fields than the ones with their own events.
    for event in [
        "issuelink_created",
        "worklog_created",
        "attachment_created",
        "comment_deleted",
        "sprint_started",
        "jira:version_released",
        "project_created",
    ] {
        let body = STATUS.replace("jira:issue_updated", event);
        none(&handle(&docs(&body)));
    }
    let commented = STATUS.replace("issue_generic", "issue_commented");
    none(&handle(&docs(&commented)));
    let other = STATUS
        .replace(r#""field": "status""#, r#""field": "summary""#)
        .replace(r#""fieldId": "status""#, r#""fieldId": "summary""#);
    let output = handle(&docs(&other));
    assert_eq!(one(&output).name, ISSUE_UPDATED);
}
