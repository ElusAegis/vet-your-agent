//! Whether the model's API still takes the API key. A run with an expired key gets no answer to
//! prove, and a provider loses its stake.

use super::aid::Aid;
use crate::settings::Settings;
use ai_passport::extra_root_certs;
use anyhow::{bail, Context, Result};
use reqwest::{redirect, Certificate, Client, StatusCode, Url};
use serde_json::Value;
use std::time::Duration;

/// A round's window may be open already.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Asks the API about the AID's model, which costs nothing. An error only if the API refuses the
/// key or the model: a fault on the way says nothing about the key, and must not stop a run.
/// The answer doesn't say whether the account has credit left. Returns what came out, for a person.
pub(super) async fn check_with_api(s: &Settings, aid: &Aid, key: &str) -> Result<String> {
    let (host, model) = (&s.api_domain, &aid.model.model);
    let mut url = Url::parse(&format!("https://{host}:{}/v1/models", s.api_port))
        .context("the address of the model's API")?;
    if let Ok(mut path) = url.path_segments_mut() {
        path.push(model);
    }
    let (status, body) = match ask(url, key).await {
        Ok(answer) => answer,
        Err(e) => return Ok(format!("The API key is not tested: {host}: {e:#}")),
    };
    match judge(status, &body) {
        Verdict::Works => Ok(format!("{host} takes the API key and has {model}.")),
        Verdict::Refused(why) => bail!(
            "{host} answers {status}: {why}. A run could not get an answer from {model}, and would lose the stake"
        ),
        Verdict::Unknown => Ok(format!("The API key is not tested: {host} answers {status}.")),
    }
}

async fn ask(url: Url, key: &str) -> Result<(StatusCode, Value)> {
    // As a run connects: directly, and never to another host with the key.
    let mut client = Client::builder()
        .timeout(TIMEOUT)
        .no_proxy()
        .redirect(redirect::Policy::none());
    for der in extra_root_certs()? {
        client = client.add_root_certificate(Certificate::from_der(&der)?);
    }
    let answer = client
        .build()?
        .get(url)
        .header("x-api-key", key)
        .header("anthropic-version", "2023-06-01")
        .send()
        .await?;
    let status = answer.status();
    Ok((status, answer.json().await.unwrap_or_default()))
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Works,
    Refused(&'static str),
    Unknown,
}

fn judge(status: StatusCode, body: &Value) -> Verdict {
    match status {
        StatusCode::OK => Verdict::Works,
        StatusCode::UNAUTHORIZED => Verdict::Refused("the API key is wrong, expired or revoked"),
        StatusCode::PAYMENT_REQUIRED => Verdict::Refused("the account has a billing problem"),
        StatusCode::FORBIDDEN => Verdict::Refused("the API key may not use this"),
        // Any other 404 comes from a server without this path.
        StatusCode::NOT_FOUND if body["error"]["type"] == "not_found_error" => {
            Verdict::Refused("this API key has no such model")
        }
        _ => Verdict::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;
    use axum::{routing::get, Json, Router};
    use serde_json::json;

    #[test]
    fn only_a_refusal_stops_a_run() {
        let judge = |status: u16, body| judge(StatusCode::from_u16(status).unwrap(), &body);
        assert_eq!(judge(200, json!({"id": "m"})), Verdict::Works);
        for status in [401, 402, 403] {
            assert!(matches!(judge(status, json!(null)), Verdict::Refused(_)));
        }
        let missing = json!({"type": "error", "error": {"type": "not_found_error"}});
        assert!(matches!(judge(404, missing), Verdict::Refused(_)));
        for status in [301, 404, 429, 500, 529] {
            assert_eq!(judge(status, json!(null)), Verdict::Unknown, "{status}");
        }
    }

    #[tokio::test]
    async fn asks_with_the_key_and_follows_no_redirect() {
        let model = |headers: HeaderMap| async move {
            match headers.get("x-api-key").is_some_and(|k| k == "good") {
                true => (StatusCode::OK, Json(json!({"id": "m"}))),
                false => (StatusCode::UNAUTHORIZED, Json(json!({}))),
            }
        };
        let away = || async { axum::response::Redirect::temporary("/v1/models/m") };
        let app = Router::new()
            .route("/v1/models/m", get(model))
            .route("/away", get(away));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let ask =
            |path: &str, key: &'static str| ask(format!("{base}{path}").parse().unwrap(), key);
        assert_eq!(ask("/v1/models/m", "good").await.unwrap().0, 200);
        assert_eq!(ask("/v1/models/m", "old").await.unwrap().0, 401);
        assert_eq!(ask("/away", "good").await.unwrap().0, 307);
    }

    #[tokio::test]
    async fn no_error_shows_the_key() {
        let gone = "http://127.0.0.1:1/v1/models/m".parse().unwrap();
        let e = ask(gone, "very-secret").await.unwrap_err();
        assert!(!format!("{e:#} {e:?}").contains("very-secret"));
    }
}
