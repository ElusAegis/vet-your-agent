//! HTTP request handlers.

use crate::guard::{check_request, guard_reply, is_guard_request, system_text, GuardPolicy, Shape};
use crate::response::{extract_word_count, fixed_reply, generate_response};
use crate::types::{ChatChoice, ChatMessage, ChatRequest, ChatResponse, Model, ModelList, Usage};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;
use time::OffsetDateTime;
use tracing::debug;
use uuid::Uuid;

/// Application state shared across handlers.
#[derive(Clone)]
pub struct AppState {
    pub models: Arc<Vec<Model>>,
    pub guard_policy: GuardPolicy,
    /// See `Config::thinking`.
    pub thinking: bool,
}

/// GET /v1/models - List available models.
pub async fn list_models(State(state): State<AppState>) -> Json<ModelList> {
    Json(ModelList {
        object: "list",
        data: state.models.to_vec(),
    })
}

fn json_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("Content-Type", "application/json".parse().unwrap());
    headers
}

/// 400 in the route's error shape.
fn bad_request(shape: Shape, message: String) -> Response {
    let body = match shape {
        Shape::Anthropic => {
            json!({"type": "error", "error": {"type": "invalid_request_error", "message": message}})
        }
        Shape::OpenAi => json!({"error": {"type": "invalid_request_error", "message": message}}),
    };
    (StatusCode::BAD_REQUEST, json_headers(), Json(body)).into_response()
}

/// POST /v1/chat/completions - Generate a chat completion.
///
/// A GUARD request (see [`crate::guard`]) must have the v1.1 shape and is
/// answered with a deterministic ```` ```guard ```` block.
pub async fn chat_completions(State(state): State<AppState>, Json(raw): Json<Value>) -> Response {
    let created = OffsetDateTime::now_utc().unix_timestamp();
    let guard_text = if is_guard_request(&raw) {
        match check_request(&raw, Shape::OpenAi) {
            Ok(conv) => Some(guard_reply(system_text(&raw), &conv, &state.guard_policy)),
            Err(e) => return bad_request(Shape::OpenAi, e),
        }
    } else {
        None
    };
    let req: ChatRequest = if guard_text.is_some() {
        // Already checked; content may be a text block, which ChatRequest does not model.
        ChatRequest {
            model: raw["model"].as_str().unwrap_or("unknown").to_string(),
            messages: Vec::new(),
            max_tokens: raw["max_tokens"].as_u64().map(|t| t as u32),
        }
    } else {
        match serde_json::from_value(raw) {
            Ok(r) => r,
            Err(e) => return bad_request(Shape::OpenAi, format!("invalid request: {e}")),
        }
    };

    // Get the last user message
    let last_user_msg = req
        .messages
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .map(|m| m.content.as_str())
        .unwrap_or("<none>");

    debug!(
        model = %req.model,
        history_len = req.messages.len(),
        max_tokens = ?req.max_tokens,
        "request: {}",
        &last_user_msg[..last_user_msg.len().min(70)]
    );

    // Simulate processing time based on model
    tokio::time::sleep(std::time::Duration::from_millis(simulated_delay_ms(
        &req.model,
    )))
    .await;

    // Generate response based on word count request or use fixed reply
    let content = if let Some(text) = guard_text {
        text
    } else if let Some(word_count) = extract_word_count(last_user_msg) {
        debug!(
            "Generating response with {} words (max_tokens: {:?})",
            word_count, req.max_tokens
        );
        generate_response(word_count, req.max_tokens)
    } else {
        fixed_reply(&req.model, last_user_msg)
    };

    let completion_tokens = (content.len() / 4) as u32; // Rough estimate
    let prompt_tokens = req
        .messages
        .iter()
        .map(|m| m.content.len() / 4)
        .sum::<usize>() as u32;

    debug!(
        "reply length: {} bytes, {} words",
        content.len(),
        content.split_whitespace().count()
    );

    let resp = ChatResponse {
        id: format!("chatcmpl-{}", Uuid::new_v4()),
        object: "chat.completion",
        created,
        model: req.model.clone(),
        choices: vec![ChatChoice {
            index: 0,
            message: ChatMessage {
                role: "assistant".into(),
                content,
            },
            finish_reason: "stop",
        }],
        usage: Usage {
            prompt_tokens,
            completion_tokens,
            total_tokens: prompt_tokens + completion_tokens,
        },
    };

    let mut headers = json_headers();
    if let Ok(v) = req.model.parse() {
        headers.insert("OpenAI-Model", v);
    }
    (StatusCode::OK, headers, Json(resp)).into_response()
}

/// Simulated latency for a model id (`demo-*` models are slow on purpose).
fn simulated_delay_ms(model: &str) -> u64 {
    let base = match model {
        "demo-gpt-4.5" => 2000,
        "demo-gpt-4o-mini" => 1000,
        "demo-gpt-3.5-turbo" => 700,
        _ => 10,
    };
    base + (rand::random::<u64>() % (base / 2))
}

/// Text of an Anthropic message `content`: a string or an array of
/// `{"type": "text", "text": ...}` blocks.
fn anthropic_text(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(blocks) => blocks
            .iter()
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// POST /v1/messages - Anthropic Messages API shaped completion.
///
/// A GUARD request (a message with a `GUARD-CONTEXT` line) must have the
/// v1.1 shape (else 400) and is answered with a deterministic
/// ```` ```guard ```` block (see [`crate::guard`]); otherwise the same
/// word-count / fixed replies as `/v1/chat/completions`.
pub async fn messages(State(state): State<AppState>, Json(req): Json<Value>) -> Response {
    if crate::native::is_native(&req) {
        return native_messages(&state, &req).await;
    }
    let guard_user = if is_guard_request(&req) {
        match check_request(&req, Shape::Anthropic) {
            Ok(conv) => Some(conv),
            Err(e) => return bad_request(Shape::Anthropic, e),
        }
    } else {
        None
    };
    let model = req["model"].as_str().unwrap_or("unknown").to_string();
    let max_tokens = req["max_tokens"].as_u64().map(|t| t as u32);
    let msgs = req["messages"].as_array().cloned().unwrap_or_default();
    let user_texts: Vec<String> = msgs
        .iter()
        .filter(|m| m["role"] == "user")
        .map(|m| anthropic_text(&m["content"]))
        .collect();
    let last_user = user_texts.last().cloned().unwrap_or_default();

    debug!(
        model = %model,
        history_len = msgs.len(),
        system = req.get("system").is_some(),
        "anthropic request: {}",
        last_user.chars().take(70).collect::<String>()
    );

    tokio::time::sleep(std::time::Duration::from_millis(simulated_delay_ms(&model))).await;

    let text = if let Some(user) = &guard_user {
        guard_reply(system_text(&req), user, &state.guard_policy)
    } else if let Some(word_count) = extract_word_count(&last_user) {
        generate_response(word_count, max_tokens)
    } else {
        fixed_reply(&model, &last_user)
    };

    let mut content = vec![json!({"type": "text", "text": text})];
    if state.thinking {
        content.insert(
            0,
            json!({"type": "thinking", "thinking": "", "signature": "c3RhbmQtaW4="}),
        );
    }
    let input_tokens: usize = user_texts.iter().map(|t| t.len() / 4).sum();
    let resp = json!({
        "id": format!("msg_{}", Uuid::new_v4().simple()),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": "end_turn",
        "stop_sequence": null,
        "usage": {"input_tokens": input_tokens, "output_tokens": text.len() / 4},
    });

    (StatusCode::OK, json_headers(), Json(resp)).into_response()
}

/// POST /v1/messages with `tools`: the stand-in's guard reply as one `tool_use` block
/// (see [`crate::native`]).
async fn native_messages(state: &AppState, req: &Value) -> Response {
    let (system, conv) = match crate::native::legacy(req) {
        Ok(c) => c,
        Err(e) => return bad_request(Shape::Anthropic, e),
    };
    let model = req["model"].as_str().unwrap_or("unknown").to_string();
    tokio::time::sleep(std::time::Duration::from_millis(simulated_delay_ms(&model))).await;
    let text = guard_reply(&system, &conv, &state.guard_policy);
    let mut content = crate::native::content(&text, conv.len());
    // An AID whose decide tool asks for a reason gets one, as Claude gives it.
    let wants_reason =
        req["tools"].as_array().into_iter().flatten().any(|t| {
            t["name"] == "decide" && t["input_schema"]["properties"].get("reason").is_some()
        });
    for b in content.iter_mut().filter(|b| b["name"] == "decide") {
        if wants_reason {
            b["input"]["reason"] = json!("Stand-in: the first source settles the question.");
        }
    }
    let called = content.iter().any(|b| b["type"] == "tool_use");
    if state.thinking {
        content.insert(
            0,
            json!({"type": "thinking", "thinking": "", "signature": "c3RhbmQtaW4="}),
        );
    }
    let resp = json!({
        "id": format!("msg_{}", Uuid::new_v4().simple()),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": if called { "tool_use" } else { "end_turn" },
        "stop_sequence": null,
        "usage": {"input_tokens": conv.iter().map(|t| t.len() / 4).sum::<usize>(), "output_tokens": text.len() / 4},
    });
    (StatusCode::OK, json_headers(), Json(resp)).into_response()
}

/// POST /v1/messages/count_tokens - as the real API answers it, but only the
/// hold request of a committed session (guard `docs/SESSIONS.md` section 3).
pub async fn count_tokens(Json(req): Json<Value>) -> Response {
    let hello = json!([{"content": "Hello", "role": "user"}]);
    if req != json!({"messages": hello, "model": req["model"]}) || !req["model"].is_string() {
        return bad_request(Shape::Anthropic, "not a hold request".into());
    }
    let id = format!("req_{}", Uuid::new_v4().simple());
    ([("request-id", id)], Json(json!({"input_tokens": 8}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_the_hold_request_is_counted() {
        let hold = json!({"messages": [{"content": "Hello", "role": "user"}], "model": "m"});
        let ok = count_tokens(Json(hold.clone())).await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(ok.headers().contains_key("request-id"));
        for (key, value) in [("system", json!("s")), ("model", json!(null))] {
            let mut other = hold.clone();
            other[key] = value;
            let refused = count_tokens(Json(other)).await;
            assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        }
    }
}
