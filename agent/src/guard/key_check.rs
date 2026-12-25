//! Whether the model's API still takes the API key. A run with an expired key gets no answer to
//! prove, and a provider loses its stake.

use super::aid::Aid;
use crate::settings::Settings;
use ai_passport::{ask_about_model, ApiProvider};
use anyhow::{bail, Context, Result};
use reqwest::StatusCode;
use serde_json::Value;
use std::time::Duration;

/// A round's window may be open already.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Asks the API about the AID's model, which costs nothing. An error only if the API refuses the
/// key or the model: a fault on the way says nothing about the key, and must not stop a run.
/// The answer doesn't say whether the account has credit left. Returns what came out, for a person.
pub(super) async fn check_with_api(s: &Settings, aid: &Aid, key: &str) -> Result<String> {
    let (host, model) = (&s.api_domain, &aid.model.model);
    let api = ApiProvider::builder()
        .kind(&s.model_provider)?
        .domain(host.clone())
        .port(s.api_port)
        .api_key(key.to_owned())
        .build()?;
    let answer = tokio::time::timeout(TIMEOUT, ask_about_model(&api, model)).await;
    let (status, body) = match answer.context("no answer in time").flatten() {
        Ok(answer) => answer,
        Err(e) => return Ok(format!("The API key is not tested: {host}: {e:#}")),
    };
    let body = serde_json::from_slice(&body).unwrap_or_default();
    match judge(status, &body, model) {
        Verdict::Works => Ok(format!("{host} takes the API key and has {model}.")),
        Verdict::Refused(why) => bail!(
            "{host} answers {status}: {why}. A run could not get an answer from {model}, and would lose the stake"
        ),
        Verdict::Unknown => Ok(format!("The API key is not tested: {host} answers {status}.")),
    }
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Works,
    Refused(&'static str),
    Unknown,
}

/// The API names its error. Without the name, a firewall or a server without this path can have
/// answered. A 403 is about this path, and a run uses another one. A 404 about the model names it.
fn judge(status: StatusCode, body: &Value, model: &str) -> Verdict {
    let error = &body["error"];
    let names_model = || error["message"].as_str().is_some_and(|m| m.contains(model));
    match (status.as_u16(), error["type"].as_str()) {
        (200, _) => Verdict::Works,
        (401, Some("authentication_error")) => {
            Verdict::Refused("the API key is wrong, expired or revoked")
        }
        (402, Some("billing_error")) => Verdict::Refused("the account has a billing problem"),
        (404, Some("not_found_error")) if names_model() => {
            Verdict::Refused("this API key has no such model")
        }
        _ => Verdict::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_a_refusal_stops_a_run() {
        let judge = |status: u16, body| judge(StatusCode::from_u16(status).unwrap(), &body, "m-1");
        assert_eq!(judge(200, json!({"id": "m"})), Verdict::Works);
        let error =
            |kind: &str| json!({"type": "error", "error": {"type": kind, "message": "model: m-1"}});
        for (status, kind) in [
            (401, "authentication_error"),
            (402, "billing_error"),
            (404, "not_found_error"),
        ] {
            assert!(matches!(judge(status, error(kind)), Verdict::Refused(_)));
            assert_eq!(judge(status, json!(null)), Verdict::Unknown, "{status}");
        }
        let path = json!({"error": {"type": "not_found_error", "message": "Not found"}});
        assert_eq!(judge(404, path), Verdict::Unknown);
        assert_eq!(judge(403, error("permission_error")), Verdict::Unknown);
        for status in [301, 429, 500, 529] {
            assert_eq!(judge(status, json!(null)), Verdict::Unknown, "{status}");
        }
    }
}
