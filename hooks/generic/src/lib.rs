// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The generic hook: for a sender that can add a header, not sign. It
//! takes a request that carries the registration's shared token, in
//! `Authorization: Bearer <token>` or in the header the registration names,
//! and passes its body on as one `received` event: as JSON when it is JSON,
//! else as text. A sender's `Idempotency-Key` or `X-Request-Id` keeps a
//! request sent twice from firing twice.

use mesher_hook_sdk::{EventOut, HandleInput, Input, Manifest, Output, equal, svg_icon};

/// The event every accepted request becomes.
pub const RECEIVED: &str = "received";

/// The headers a sender may name a request by, against duplicates.
const ID_HEADERS: [&str; 2] = ["idempotency-key", "x-request-id"];

/// The most bytes of a key against duplicates.
const MAX_KEY: usize = 255;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("generic", env!("CARGO_PKG_VERSION"))
        .description(
            "Any sender that can add a header: checks a shared token and passes the body on.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("token", "Shared token the sender sends")
                .secret()
                .required(),
        )
        .input(Input::string(
            "header",
            "Header that carries it as is (default: Authorization: Bearer <token>)",
        ))
        .event(
            RECEIVED,
            "A request with the right token came; its body is the payload",
        )
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    if token.is_empty() {
        return Output::reject("the registration has no token");
    }
    let request = &input.request;
    let given = match input.input_str("header").filter(|name| !name.is_empty()) {
        Some(name) => request.header(name),
        None => request
            .header("authorization")
            .and_then(|value| value.strip_prefix("Bearer ")),
    };
    if !given.is_some_and(|given| equal(given.trim().as_bytes(), token.as_bytes())) {
        return Output::reject("the token is missing or wrong");
    }
    let mut event = EventOut::new(RECEIVED, request.body_json());
    if let Some(key) = ID_HEADERS
        .iter()
        .find_map(|name| request.header(name))
        .filter(|key| !key.is_empty() && key.len() <= MAX_KEY)
    {
        event = event.dedup_key(key);
    }
    if let Some(kind) = request.header("content-type") {
        event = event.faq("What content type was the body?", kind);
    }
    Output::accept(vec![event])
}

#[cfg(test)]
mod tests;
