// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Stripe hook: for a webhook endpoint (an event destination with the
//! snapshot payload) of a Stripe account. Stripe signs each delivery in
//! `Stripe-Signature` ([`auth`]); the hook takes only the few event types an
//! agent acts on (a failed payment, an invoice that could not be paid, a
//! dispute, an early fraud warning, a subscription's changes) and writes one
//! event for each, which says what happened in a few lines, has a subject and
//! answers the questions an agent asks first. The Stripe event's `id` keeps a
//! delivery sent twice from firing twice. Any other type is accepted and
//! writes nothing; a registration may take live mode events only.
//!
//! Stripe's documentation:
//! - <https://docs.stripe.com/webhooks.md>: creating the event destination,
//!   the signature, duplicate events, rolling secrets.
//! - <https://docs.stripe.com/api/events/object.md>: the event; and
//!   <https://docs.stripe.com/api/events/types.md>: the types taken here.
//! - The objects they carry: <https://docs.stripe.com/api/payment_intents/object.md>,
//!   <https://docs.stripe.com/api/invoices/object.md>,
//!   <https://docs.stripe.com/api/disputes/object.md>,
//!   <https://docs.stripe.com/api/radar/early_fraud_warnings/object.md>,
//!   <https://docs.stripe.com/api/subscriptions/object.md>.
//! - <https://docs.stripe.com/currencies.md>: amounts in minor units.

mod auth;

use mesher_hook_sdk::{EventOut, HandleInput, Input, Manifest, Output, svg_icon};
use serde_json::Value;

/// The Stripe event types the hook takes: the type, the event it writes,
/// and the event's description.
const EVENTS: [(&str, &str, &str); 10] = [
    (
        "payment_intent.payment_failed",
        "payment.failed",
        "A payment failed",
    ),
    (
        "invoice.payment_failed",
        "invoice.payment_failed",
        "An invoice payment attempt failed",
    ),
    (
        "invoice.payment_action_required",
        "invoice.payment_action_required",
        "An invoice payment needs the customer to act",
    ),
    (
        "charge.dispute.created",
        "dispute.created",
        "A customer disputed a charge",
    ),
    (
        "charge.dispute.closed",
        "dispute.closed",
        "A dispute was closed: won, lost or warning closed",
    ),
    (
        "radar.early_fraud_warning.created",
        "fraud_warning.created",
        "An early fraud warning was raised on a charge",
    ),
    (
        "customer.subscription.created",
        "subscription.created",
        "A subscription was created",
    ),
    (
        "customer.subscription.updated",
        "subscription.updated",
        "A subscription changed: plan, status, cancellation",
    ),
    (
        "customer.subscription.deleted",
        "subscription.canceled",
        "A subscription ended",
    ),
    (
        "customer.subscription.trial_will_end",
        "subscription.trial_ending",
        "A subscription's trial ends in three days, or ended early",
    ),
];

/// The zero-decimal currencies of <https://docs.stripe.com/currencies.md>:
/// their amounts are not in hundredths. Every other currency is two-decimal
/// ("unless otherwise specified"); UGX, which the list names too, is a
/// special case written with two decimals, as are ISK, HUF and TWD.
const ZERO_DECIMAL: [&str; 15] = [
    "bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "mga", "pyg", "rwf", "vnd", "vuv", "xaf",
    "xof", "xpf",
];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    let mut manifest = Manifest::new("stripe", env!("CARGO_PKG_VERSION"))
        .description(
            "Failed payments and invoices, disputes, early fraud warnings, subscription changes. \
             Checks Stripe-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Signing secret (whsec_…) of the webhook endpoint, an event destination with the Snapshot payload",
            )
            .secret()
            .required(),
        )
        .input(Input::boolean(
            "liveOnly",
            "Live mode events only (no sandbox or test mode events)",
        ));
    for (_, name, description) in EVENTS {
        manifest = manifest.event(name, description);
    }
    manifest
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(why) = auth::check(secret, &input.request, &input.now) {
        return Output::reject(why);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    if text(&body, &["object"]) != "event" {
        return Output::reject(
            "not a snapshot event: give the event destination the Snapshot payload, not Thin",
        );
    }
    let kind = text(&body, &["type"]);
    let Some(&(_, name, _)) = EVENTS.iter().find(|(stripe, _, _)| *stripe == kind) else {
        return Output::accept(Vec::new());
    };
    let live = body.get("livemode").and_then(Value::as_bool) == Some(true);
    let live_only = input.inputs.get("liveOnly").and_then(Value::as_bool) == Some(true);
    if live_only && !live {
        return Output::accept(Vec::new());
    }
    let object = body.pointer("/data/object").unwrap_or(&Value::Null);
    let built = match kind {
        "payment_intent.payment_failed" => payment_failed(object),
        "invoice.payment_failed" => invoice(object, "payment failed"),
        "invoice.payment_action_required" => invoice(object, "payment needs the customer to act"),
        "charge.dispute.created" | "charge.dispute.closed" => dispute(object, kind),
        "radar.early_fraud_warning.created" => fraud_warning(object),
        _ => subscription(object, kind, body.pointer("/data/previous_attributes")),
    };
    let mut lines = built.lines;
    lines.push(("Mode", (if live { "live" } else { "sandbox" }).to_owned()));
    lines.push(("Connected account", text(&body, &["account"]).to_owned()));
    lines.push(("Stripe event", format!("{kind} {}", text(&body, &["id"]))));
    let mut payload = built.what.clone();
    for (label, value) in &lines {
        if !value.is_empty() {
            payload.extend(["\n", label, ": ", value]);
        }
    }
    let mut event = EventOut::new(name, Value::String(payload)).subject(&built.what);
    if let Some(id) = body
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
    {
        event = event.dedup_key(id);
    }
    for (q, a) in built.faq {
        if !a.is_empty() {
            event = event.faq(q, a);
        }
    }
    Output::accept(vec![event])
}

/// An event's words: its first line, its other lines by label, and its
/// questions and answers (empty ones left out).
struct Built {
    what: String,
    lines: Vec<(&'static str, String)>,
    faq: Vec<(&'static str, String)>,
}

/// `payment_intent.payment_failed`.
fn payment_failed(intent: &Value) -> Built {
    let amount = money(intent, "amount");
    let error = |key| text(intent, &["last_payment_error", key]).to_owned();
    let (message, code, decline) = (error("message"), error("code"), error("decline_code"));
    let customer = text(intent, &["customer"]).to_owned();
    Built {
        what: join("Stripe payment failed", &[&amount, &message]),
        lines: vec![
            ("Payment intent", text(intent, &["id"]).to_owned()),
            ("Amount", amount.clone()),
            ("Customer", customer.clone()),
            ("Description", text(intent, &["description"]).to_owned()),
            ("Error", message.clone()),
            ("Error code", code.clone()),
            ("Decline code", decline.clone()),
            ("Status", text(intent, &["status"]).to_owned()),
        ],
        faq: vec![
            (
                "Which payment intent failed?",
                text(intent, &["id"]).to_owned(),
            ),
            ("How much was it?", amount),
            ("Which customer?", customer),
            ("Why did it fail?", message),
            ("What is the error code?", code),
            ("What did the card issuer decline it for?", decline),
        ],
    }
}

/// `invoice.payment_failed` and `invoice.payment_action_required`: the
/// invoice's payment `verb`.
fn invoice(invoice: &Value, verb: &str) -> Built {
    let id = text(invoice, &["id"]);
    let number = match text(invoice, &["number"]) {
        "" => id,
        number => number,
    };
    let customer = first(&[
        text(invoice, &["customer_name"]),
        text(invoice, &["customer_email"]),
        text(invoice, &["customer"]),
    ]);
    let amount = money(invoice, "amount_due");
    let subscription =
        text(invoice, &["parent", "subscription_details", "subscription"]).to_owned();
    let next = time(invoice, "next_payment_attempt");
    let url = text(invoice, &["hosted_invoice_url"]).to_owned();
    Built {
        what: join(
            &format!("Stripe invoice {number} {verb}"),
            &[customer, &amount],
        ),
        lines: vec![
            ("Invoice", id.to_owned()),
            ("Amount due", amount.clone()),
            ("Customer", text(invoice, &["customer"]).to_owned()),
            (
                "Customer name",
                text(invoice, &["customer_name"]).to_owned(),
            ),
            (
                "Customer email",
                text(invoice, &["customer_email"]).to_owned(),
            ),
            ("Subscription", subscription.clone()),
            ("Attempts", number_text(invoice, "attempt_count")),
            ("Next attempt", next.clone()),
            ("Invoice page", url.clone()),
        ],
        faq: vec![
            ("Which invoice?", id.to_owned()),
            ("Which customer?", customer.to_owned()),
            ("How much is due?", amount),
            ("Which subscription?", subscription),
            ("When is the next attempt?", next),
            ("Where can the customer pay it?", url),
        ],
    }
}

/// `charge.dispute.created` and `charge.dispute.closed`.
fn dispute(dispute: &Value, kind: &str) -> Built {
    let amount = money(dispute, "amount");
    let reason = text(dispute, &["reason"]).to_owned();
    let status = text(dispute, &["status"]).to_owned();
    let due = time(&dispute["evidence_details"], "due_by");
    let what = if kind == "charge.dispute.created" {
        join("Stripe dispute opened", &[&amount, &reason])
    } else {
        join(
            &format!("Stripe dispute closed ({status})"),
            &[&amount, &reason],
        )
    };
    Built {
        what,
        lines: vec![
            ("Dispute", text(dispute, &["id"]).to_owned()),
            ("Amount", amount.clone()),
            ("Reason", reason.clone()),
            ("Status", status.clone()),
            ("Charge", text(dispute, &["charge"]).to_owned()),
            (
                "Payment intent",
                text(dispute, &["payment_intent"]).to_owned(),
            ),
            ("Evidence due by", due.clone()),
        ],
        faq: vec![
            ("Which dispute?", text(dispute, &["id"]).to_owned()),
            (
                "Which charge is disputed?",
                text(dispute, &["charge"]).to_owned(),
            ),
            ("How much is disputed?", amount),
            ("Why did the customer dispute it?", reason),
            ("What is its status?", status),
            ("When is evidence due?", due),
        ],
    }
}

/// `radar.early_fraud_warning.created`.
fn fraud_warning(warning: &Value) -> Built {
    let charge = text(warning, &["charge"]).to_owned();
    let kind = text(warning, &["fraud_type"]).to_owned();
    let actionable = match warning.get("actionable").and_then(Value::as_bool) {
        Some(true) => "yes: the charge can still be refunded",
        Some(false) => "no",
        None => "",
    };
    Built {
        what: join("Stripe early fraud warning", &[&kind, &charge]),
        lines: vec![
            ("Warning", text(warning, &["id"]).to_owned()),
            ("Charge", charge.clone()),
            ("Fraud type", kind.clone()),
            ("Actionable", actionable.to_owned()),
        ],
        faq: vec![
            ("Which charge?", charge),
            ("What kind of fraud?", kind),
            ("Can it still be acted on?", actionable.to_owned()),
        ],
    }
}

/// The `customer.subscription.*` types.
fn subscription(subscription: &Value, kind: &str, previous: Option<&Value>) -> Built {
    let id = text(subscription, &["id"]);
    let status = text(subscription, &["status"]).to_owned();
    let was = previous.map_or("", |previous| text(previous, &["status"]));
    let mut changed: Vec<&str> = previous
        .and_then(Value::as_object)
        .map_or_default(|fields| fields.keys().map(String::as_str).collect());
    changed.sort_unstable();
    let changed = changed.join(", ");
    // The id last: a subject is cut at 76 characters.
    let what = match kind {
        "customer.subscription.created" => format!("Stripe subscription created ({status}): {id}"),
        "customer.subscription.updated" if !was.is_empty() && was != status => {
            format!("Stripe subscription now {status} (was {was}): {id}")
        }
        "customer.subscription.updated" if !changed.is_empty() => {
            format!("Stripe subscription updated ({changed}): {id}")
        }
        "customer.subscription.updated" => format!("Stripe subscription updated: {id}"),
        "customer.subscription.deleted" => format!("Stripe subscription ended ({status}): {id}"),
        _ => match time(subscription, "trial_end").as_str() {
            "" => format!("Stripe subscription trial ending: {id}"),
            end => format!("Stripe subscription trial ends {end}: {id}"),
        },
    };
    let prices: Vec<&str> = subscription
        .pointer("/items/data")
        .and_then(Value::as_array)
        .map_or_default(|items| {
            items
                .iter()
                .map(|item| text(item, &["price", "id"]))
                .filter(|price| !price.is_empty())
                .collect()
        });
    let prices = prices.join(", ");
    let cancels = match subscription
        .get("cancel_at_period_end")
        .and_then(Value::as_bool)
    {
        Some(true) => "yes".to_owned(),
        _ => time(subscription, "cancel_at"),
    };
    let reason = text(subscription, &["cancellation_details", "reason"]).to_owned();
    let customer = text(subscription, &["customer"]).to_owned();
    Built {
        what,
        lines: vec![
            ("Subscription", id.to_owned()),
            ("Customer", customer.clone()),
            ("Status", status.clone()),
            ("Was", was.to_owned()),
            ("Changed", changed.clone()),
            ("Prices", prices.clone()),
            ("Cancels at period end", cancels.clone()),
            ("Cancellation reason", reason.clone()),
            ("Trial ends", time(subscription, "trial_end")),
            (
                "Latest invoice",
                text(subscription, &["latest_invoice"]).to_owned(),
            ),
        ],
        faq: vec![
            ("Which subscription?", id.to_owned()),
            ("Which customer?", customer),
            ("What is its status?", status),
            ("What was its status before?", was.to_owned()),
            ("What changed?", changed),
            ("Which prices is it for?", prices),
            ("Will it cancel?", cancels),
            ("Why was it canceled?", reason),
        ],
    }
}

/// The string at `path` in `value`; empty when missing or not a string.
fn text<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    path.iter()
        .try_fold(value, |value, key| value.get(key))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The integer `key` of `value` as text; empty when it is not one.
fn number_text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_i64)
        .map_or_default(|number| number.to_string())
}

/// The Unix time `key` of `value` in UTC; empty when it is not one.
fn time(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_i64)
        .map_or_default(auth::utc)
}

/// The amount `key` of `object` in its `currency`, as `20.00 USD` (`500 JPY`
/// for a zero-decimal currency); empty without an amount.
fn money(object: &Value, key: &str) -> String {
    let Some(amount) = object.get(key).and_then(Value::as_i64) else {
        return String::new();
    };
    let currency = text(object, &["currency"]);
    let code = currency.to_ascii_uppercase();
    if ZERO_DECIMAL.contains(&currency.to_ascii_lowercase().as_str()) {
        return format!("{amount} {code}").trim_end().to_owned();
    }
    let sign = if amount < 0 { "-" } else { "" };
    let (whole, cents) = (amount.unsigned_abs() / 100, amount.unsigned_abs() % 100);
    format!("{sign}{whole}.{cents:02} {code}")
        .trim_end()
        .to_owned()
}

/// `head`, then `: ` and the non-empty `parts` joined by `, `.
fn join(head: &str, parts: &[&str]) -> String {
    let parts: Vec<&str> = parts
        .iter()
        .copied()
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        head.to_owned()
    } else {
        format!("{head}: {}", parts.join(", "))
    }
}

/// The first of `texts` that is not empty, or empty.
fn first<'a>(texts: &[&'a str]) -> &'a str {
    texts
        .iter()
        .copied()
        .find(|text| !text.is_empty())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
