// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! Whether a request came from the hook's Azure DevOps subscription. Azure
//! DevOps does not sign service hook requests: the Web Hooks consumer's
//! `basicAuthCredentials` ("Standard HTTP authentication credentials",
//! required) is how it proves itself
//! (<https://learn.microsoft.com/en-us/azure/devops/service-hooks/consumers?view=azure-devops#webhooks>),
//! so the request must carry `Authorization: Basic` with base64 of
//! `username:password` (RFC 7617), both compared in constant time. The
//! consumer's `httpHeaders` are not used: the docs say anyone with access to
//! the subscription can read them.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mesher_hook_sdk::{Request, equal};

/// `Ok` when `request` carries `username` and `password` as HTTP Basic
/// credentials, else why not.
pub(crate) fn check(username: &str, password: &str, request: &Request) -> Result<(), &'static str> {
    if password.is_empty() {
        return Err("no password is set");
    }
    let header = request
        .header("authorization")
        .ok_or("Authorization is missing")?;
    let (scheme, credentials) = header.trim().split_once(' ').unwrap_or((header, ""));
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err("Authorization is not Basic");
    }
    let decoded = STANDARD
        .decode(credentials.trim())
        .map_err(|_| "the Basic credentials are not base64")?;
    let at = decoded
        .iter()
        .position(|&b| b == b':')
        .ok_or("the Basic credentials have no colon")?;
    let (user, pass) = (&decoded[..at], &decoded[at + 1..]);
    // Both compared, whichever is wrong.
    let user_ok = equal(user, username.as_bytes());
    let pass_ok = equal(pass, password.as_bytes());
    if user_ok & pass_ok {
        Ok(())
    } else {
        Err("the Basic credentials are not the hook's username and password")
    }
}
