//! Shared interaction logic for TLS-based provers.
//!
//! This module contains the core request/response handling that is shared
//! between [`TlsSingleShotProver`] and [`TlsPerMessageProver`].

use crate::config::ProveConfig;
use crate::providers::budget::ChannelBudget;
use crate::providers::message::ChatMessage;
use crate::providers::Provider;
use crate::ui::io_input::{get_new_user_message, notify_response};
use crate::ui::spinner::with_spinner_future;
use crate::utils::with_optional_timeout;
use crate::BYTES_PER_TOKEN;
use anyhow::{Context, Result};
use http_body_util::BodyExt;
use hyper::client::conn::http1::SendRequest;
use hyper::header::{ACCEPT_ENCODING, CONNECTION, CONTENT_TYPE, HOST};
use hyper::http::request;
use hyper::{Method, Request, StatusCode};
use serde_json::{json, Value};
use tracing::{debug, trace, warn};

/// Execute a single interaction round (user input -> model response).
///
/// # Arguments
/// * `request_sender` - The HTTP sender connected to the model API
/// * `config` - Prove configuration (domain, API key, model ID)
/// * `messages` - Accumulated conversation messages (modified in place)
/// * `close_connection` - Whether to send `Connection: close` header
/// * `budget` - Byte budget for tracking send/receive limits (includes shared overhead state)
/// * `commitment` - Value of a commit-first session, for `metadata.user_id`
///
/// # Returns
/// * `Ok(true)` - Stop the interaction loop (user typed "exit" or empty input)
/// * `Ok(false)` - Continue the interaction loop
pub async fn single_interaction_round(
    request_sender: &mut SendRequest<String>,
    config: &ProveConfig,
    messages: &mut Vec<ChatMessage>,
    close_connection: bool,
    budget: &mut ChannelBudget,
    commitment: Option<&[u8; 32]>,
) -> Result<bool> {
    // 1) Read user input (with budget info displayed)
    let Some(user_message) =
        get_new_user_message(budget, config, messages).context("failed to read user input")?
    else {
        return Ok(true);
    };

    // 2) Add user message to history
    messages.push(user_message);
    let user_messages_len: usize = serde_json::to_string(&messages)
        .expect("Failed to serialize messages to calculate their size")
        .len();

    // 4) Build request with budget-aware max_tokens
    let (request, request_total_len) =
        generate_request_with_limit(messages, config, close_connection, budget, commitment)
            .context("Error generating request")?;

    trace!("Request: {:?}", request);
    trace!("Sending request to Model's API...");

    // 6) Send request and get response (with optional timeout)
    let response_future = with_spinner_future(
        "processing...",
        get_response_with_sizes(request_sender, request, config, commitment.is_some()),
    );
    let (received_assistant_message, response_total_len): (ChatMessage, usize) =
        with_optional_timeout(response_future, config.request_timeout).await?;
    let assistant_message_len = serde_json::to_string(&received_assistant_message)
        .expect("Failed to serialize assistant message to calculate its size")
        .len();

    // 8) Record sent and received bytes with content size (updates overhead tracking)
    budget.record_sent(request_total_len, user_messages_len);
    budget.record_recv(response_total_len, assistant_message_len);

    // 10) Add assistant message to history
    notify_response(&received_assistant_message);
    messages.push(received_assistant_message);

    Ok(false)
}

/// Send request and parse response from the model API.
/// Returns (parsed_message, total_bytes). In a committed session a whole
/// reply without a readable message is an outcome too: an empty message.
async fn get_response_with_sizes(
    request_sender: &mut SendRequest<String>,
    request: Request<String>,
    config: &ProveConfig,
    committed: bool,
) -> Result<(ChatMessage, usize)> {
    let response = request_sender
        .send_request(request)
        .await
        .context("Request failed")?;

    trace!("Received response from Model: {:?}", response.status());

    if response.status() != StatusCode::OK {
        anyhow::bail!("Request failed with status: {}", response.status());
    }

    let headers = response.headers().clone();

    // Collect the response body (hyper removes any chunk framing)
    let payload = response
        .into_body()
        .collect()
        .await
        .context("Error reading response body")?
        .to_bytes();

    let total_len = ChannelBudget::calculate_response_size(&headers, &payload);

    let message = match read_message(&payload, config) {
        Err(e) if committed => {
            warn!("the reply holds no message: {e:#}");
            ChatMessage::assistant("")
        }
        message => message?,
    };

    Ok((message, total_len))
}

/// The body of a native tool-call request: `messages` as content blocks (a plain user message
/// becomes one text block; an assistant message is the reply's content array, byte for byte) and
/// the native members, with every key in sorted order.
fn native_body(
    mut body: Value,
    messages: &[ChatMessage],
    native: &crate::config::prove::NativeRequest,
) -> Result<String> {
    use crate::providers::message::{Blocks, ChatMessageRole};
    let placeholder = |i: usize| format!("\u{0}guard-raw-{i}\u{0}");
    let mut raws = Vec::new();
    let list = messages
        .iter()
        .map(|m| {
            let content = match (m.blocks(), m.role()) {
                (Some(Blocks::Json(v)), _) => v.clone(),
                (Some(Blocks::Raw(r)), _) => {
                    raws.push(r.clone());
                    Value::String(placeholder(raws.len() - 1))
                }
                (None, ChatMessageRole::User) => json!([{"text": m.content(), "type": "text"}]),
                (None, ChatMessageRole::Assistant) => {
                    anyhow::bail!("a native assistant message needs its raw content")
                }
            };
            Ok(json!({"content": content, "role": m.role()}))
        })
        .collect::<Result<Vec<_>>>()?;
    let obj = body.as_object_mut().context("the body is not an object")?;
    obj.insert("messages".into(), Value::Array(list));
    obj.insert("tools".into(), native.tools.clone());
    obj.insert("tool_choice".into(), native.tool_choice.clone());
    obj.insert("thinking".into(), native.thinking.clone());
    let mut text = body.to_string();
    for (i, raw) in raws.iter().enumerate() {
        let quoted = serde_json::to_string(&placeholder(i))?;
        anyhow::ensure!(
            text.matches(&quoted).count() == 1,
            "a raw placeholder is not unique"
        );
        text = text.replacen(&quoted, raw, 1);
    }
    Ok(text)
}

fn read_message(payload: &[u8], config: &ProveConfig) -> Result<ChatMessage> {
    // Native tool calls: the whole body; the caller reads the reply itself.
    if config.native.is_some() {
        let body = std::str::from_utf8(payload).context("the response body is not UTF-8")?;
        return Ok(ChatMessage::assistant(body));
    }
    let parsed: Value = serde_json::from_slice(payload).context("Error parsing the response")?;

    trace!(
        "Response: {}",
        serde_json::to_string_pretty(&parsed).context("Error pretty printing the response")?
    );

    config
        .provider
        .parse_chat_reply_message(&parsed)
        .context("Failed to parse assistant content from response")
}

/// Build an HTTP request for the model API with optional max_tokens limit.
fn generate_request_with_limit(
    messages: &[ChatMessage],
    config: &ProveConfig,
    close_connection: bool,
    budget: &ChannelBudget,
    commitment: Option<&[u8; 32]>,
) -> Result<(Request<String>, usize)> {
    // Calculate max_tokens from remaining receive budget
    let max_tokens = config.max_tokens.or_else(|| {
        if let Some(config_max) = config.max_response_bytes {
            Some(config_max)
        } else {
            budget.max_bytes_left_for_response()
        }
        .map(|bytes| bytes / BYTES_PER_TOKEN)
    });

    debug!("budget: max_tokens for response = {:?}", max_tokens);

    let mut json_body = config
        .provider
        .build_chat_body(&config.model_id, messages, max_tokens);
    if let Some(system) = &config.system_prompt {
        config.provider.apply_system_prompt(&mut json_body, system);
    }
    if let (Some(t), Some(obj)) = (&config.temperature, json_body.as_object_mut()) {
        obj.insert("temperature".to_string(), Value::Number(t.clone()));
    }

    // The keys of the body are sorted: this one goes between `messages` and `model`.
    if let (Some(value), Some(obj)) = (commitment, json_body.as_object_mut()) {
        obj.insert(
            "metadata".to_string(),
            json!({ "user_id": hex::encode(value) }),
        );
    }

    let body = match &config.native {
        Some(native) => native_body(json_body, messages, native)?,
        None => json_body.to_string(),
    };

    let request = request_head(config, close_connection)
        .body(body)
        .context("Error building the request")?;

    // Get total length of the request and check against budget
    let total_len = ChannelBudget::calculate_request_size(&request);
    budget
        .check_request_fits(total_len)
        .context("Request exceeds available budget")?;

    Ok((request, total_len))
}

fn request_head(config: &ProveConfig, close_connection: bool) -> request::Builder {
    let chat_endpoint = config.provider.chat_endpoint();

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(chat_endpoint)
        .header(HOST, config.provider.domain.as_str())
        .header(ACCEPT_ENCODING, "identity")
        .header(
            CONNECTION,
            if close_connection {
                "close"
            } else {
                "keep-alive"
            },
        )
        .header(CONTENT_TYPE, "application/json");

    for (name, value) in config.provider.chat_headers() {
        builder = builder.header(name, value);
    }

    builder
}

/// What fixes the hold request of a committed session: the request that will
/// follow it, as hyper writes it, but only the model in its body.
pub fn pinned_head(config: &ProveConfig) -> Result<Vec<u8>> {
    let body = json!({"model": config.model_id}).to_string();
    let request = request_head(config, true).body(())?;
    let mut bytes = format!("POST {} HTTP/1.1\r\n", request.uri()).into_bytes();
    for (name, value) in request.headers() {
        bytes.extend([name.as_str().as_bytes(), b": ", value.as_bytes(), b"\r\n"].concat());
    }
    bytes.extend(format!("content-length: {}\r\n\r\n{body}", body.len()).into_bytes());
    Ok(bytes)
}
