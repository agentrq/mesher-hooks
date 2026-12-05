// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The parts of a Jira webhook's or Automation rule's body the hook reads,
//! decoded by Go's rules (see [`crate::json`]).

use serde::Deserialize;
use serde_json::Value;

use crate::json::{count, int, object, object_or_default, objects, string, strings};

/// A Jira user.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Person {
    /// The account id, which names one person for good.
    #[serde(rename = "accountId", deserialize_with = "string")]
    pub(crate) account_id: String,
    /// The name shown, which anybody can change.
    #[serde(rename = "displayName", deserialize_with = "string")]
    pub(crate) display_name: String,
}

/// A project, issue type, priority or status.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Named {
    /// Its key, such as a project's `ABC`.
    #[serde(deserialize_with = "string")]
    pub(crate) key: String,
    /// Its name.
    #[serde(deserialize_with = "string")]
    pub(crate) name: String,
}

/// An issue.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Issue {
    /// Its REST API URL.
    #[serde(rename = "self", deserialize_with = "string")]
    pub(crate) link: String,
    /// Its key, such as `ABC-7`.
    #[serde(deserialize_with = "string")]
    pub(crate) key: String,
    /// Its fields.
    #[serde(deserialize_with = "object_or_default")]
    pub(crate) fields: Fields,
}

/// An issue's fields.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Fields {
    /// Its title.
    #[serde(deserialize_with = "string")]
    pub(crate) summary: String,
    /// Text (API v2) or an Atlassian document (v3).
    pub(crate) description: Value,
    /// Its type.
    #[serde(rename = "issuetype", deserialize_with = "object")]
    pub(crate) issue_type: Option<Named>,
    /// Its priority.
    #[serde(deserialize_with = "object")]
    pub(crate) priority: Option<Named>,
    /// Its status.
    #[serde(deserialize_with = "object")]
    pub(crate) status: Option<Named>,
    /// Its project.
    #[serde(deserialize_with = "object")]
    pub(crate) project: Option<Named>,
    /// Who reported it.
    #[serde(deserialize_with = "object")]
    pub(crate) reporter: Option<Person>,
    /// Who it is assigned to.
    #[serde(deserialize_with = "object")]
    pub(crate) assignee: Option<Person>,
    /// Its labels.
    #[serde(deserialize_with = "strings")]
    pub(crate) labels: Vec<String>,
    /// Its parent, such as an epic.
    #[serde(deserialize_with = "object")]
    pub(crate) parent: Option<Parent>,
    /// How many attachments it has.
    #[serde(rename = "attachment", deserialize_with = "count")]
    pub(crate) attachments: usize,
}

/// An issue's parent.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Parent {
    /// Its key.
    #[serde(deserialize_with = "string")]
    pub(crate) key: String,
    /// Its fields.
    #[serde(deserialize_with = "object_or_default")]
    pub(crate) fields: ParentFields,
}

/// The fields of an issue's parent the hook reads.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct ParentFields {
    /// Its title.
    #[serde(deserialize_with = "string")]
    pub(crate) summary: String,
}

/// A comment.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Comment {
    /// Text (API v2) or an Atlassian document (v3).
    pub(crate) body: Value,
    /// Who wrote it.
    #[serde(deserialize_with = "object")]
    pub(crate) author: Option<Person>,
    /// Who last edited it.
    #[serde(rename = "updateAuthor", deserialize_with = "object")]
    pub(crate) update_author: Option<Person>,
}

/// What an update changed.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Changelog {
    /// The changes.
    #[serde(deserialize_with = "objects")]
    pub(crate) items: Vec<Change>,
}

/// One field's change.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Change {
    /// The field.
    #[serde(deserialize_with = "string")]
    pub(crate) field: String,
    /// Its value before, as text.
    #[serde(rename = "fromString", deserialize_with = "string")]
    pub(crate) from: String,
    /// Its value after, as text.
    #[serde(rename = "toString", deserialize_with = "string")]
    pub(crate) to: String,
}

/// A webhook's body, or an Automation rule's "Work item data (Jira format)".
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Payload {
    /// The webhook event, such as `jira:issue_created`; none from a rule.
    #[serde(rename = "webhookEvent", deserialize_with = "string")]
    pub(crate) webhook_event: String,
    /// Jira's own name for what happened, such as `issue_commented` on the
    /// `jira:issue_updated` a comment also sends.
    #[serde(rename = "issue_event_type_name", deserialize_with = "string")]
    pub(crate) issue_event_type: String,
    /// When, in milliseconds since 1970.
    #[serde(deserialize_with = "int")]
    pub(crate) timestamp: i64,
    /// Who acted: changed the issue, or ran the rule.
    #[serde(deserialize_with = "object")]
    pub(crate) user: Option<Person>,
    /// The issue.
    #[serde(deserialize_with = "object")]
    pub(crate) issue: Option<Issue>,
    /// The comment, for a comment's event.
    #[serde(deserialize_with = "object")]
    pub(crate) comment: Option<Comment>,
    /// What an update changed.
    #[serde(deserialize_with = "object")]
    pub(crate) changelog: Option<Changelog>,
}

/// `body` decoded as Go's `json.Unmarshal` into the payload does it, or none
/// when Go's would fail: `null` is an empty payload.
pub(crate) fn parse(body: &[u8]) -> Option<Payload> {
    let mut input = serde_json::Deserializer::from_slice(body);
    let payload = object_or_default(&mut input).ok()?;
    input.end().ok()?;
    Some(payload)
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn a_body_is_one_object_or_null() {
        assert!(parse(b" null ").is_some_and(|p| p.issue.is_none()));
        assert!(parse(b"{} {}").is_none());
        assert!(parse(b"[]").is_none());
        assert!(parse(b"").is_none());
        let p = parse(br#"{"timestamp":-0,"issue":{"key":"A-1","fields":null}}"#).unwrap();
        assert_eq!(p.timestamp, 0);
        assert_eq!(p.issue.unwrap().key, "A-1");
    }
}
