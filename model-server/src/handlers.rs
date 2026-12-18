//! HTTP request handlers.

use crate::guard::{guard_reply, has_guard_context, GuardPolicy};
use crate::response::{extract_word_count, fixed_reply, generate_response};
use crate::types::{ChatChoice, ChatMessage, ChatRequest, ChatResponse, Model, ModelList, Usage};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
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
}

/// GET /v1/models - List available models.
pub async fn list_models(State(state): State<AppState>) -> Json<ModelList> {
    Json(ModelList {
        object: "list",
        data: state.models.to_vec(),
    })
}

/// POST /v1/chat/completions - Generate a chat completion.
pub async fn chat_completions(
    Json(req): Json<ChatRequest>,
) -> (StatusCode, HeaderMap, Json<ChatResponse>) {
    let created = OffsetDateTime::now_utc().unix_timestamp();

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
    let content = if let Some(word_count) = extract_word_count(last_user_msg) {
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

    let mut headers = HeaderMap::new();
    headers.insert("Content-Type", "application/json".parse().unwrap());
    headers.insert("OpenAI-Model", req.model.parse().unwrap());
    (StatusCode::OK, headers, Json(resp))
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
/// If the first user message carries a `GUARD-CONTEXT` line the reply is a
/// deterministic ```` ```guard ```` block (see [`crate::guard`]); otherwise
/// the same word-count / fixed replies as `/v1/chat/completions`.
pub async fn messages(
    State(state): State<AppState>,
    Json(req): Json<Value>,
) -> (StatusCode, HeaderMap, Json<Value>) {
    let model = req["model"].as_str().unwrap_or("unknown").to_string();
    let max_tokens = req["max_tokens"].as_u64().map(|t| t as u32);
    let msgs = req["messages"].as_array().cloned().unwrap_or_default();
    let user_texts: Vec<String> = msgs
        .iter()
        .filter(|m| m["role"] == "user")
        .map(|m| anthropic_text(&m["content"]))
        .collect();
    let first_user = user_texts.first().cloned().unwrap_or_default();
    let last_user = user_texts.last().cloned().unwrap_or_default();

    debug!(
        model = %model,
        history_len = msgs.len(),
        system = req.get("system").is_some(),
        "anthropic request: {}",
        last_user.chars().take(70).collect::<String>()
    );

    tokio::time::sleep(std::time::Duration::from_millis(simulated_delay_ms(&model))).await;

    let text = if has_guard_context(&first_user) {
        guard_reply(&last_user, &state.guard_policy)
    } else if let Some(word_count) = extract_word_count(&last_user) {
        generate_response(word_count, max_tokens)
    } else {
        fixed_reply(&model, &last_user)
    };

    let input_tokens: usize = user_texts.iter().map(|t| t.len() / 4).sum();
    let resp = json!({
        "id": format!("msg_{}", Uuid::new_v4().simple()),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "stop_sequence": null,
        "usage": {"input_tokens": input_tokens, "output_tokens": text.len() / 4},
    });

    let mut headers = HeaderMap::new();
    headers.insert("Content-Type", "application/json".parse().unwrap());
    (StatusCode::OK, headers, Json(resp))
}
