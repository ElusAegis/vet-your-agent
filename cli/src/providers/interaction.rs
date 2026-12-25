//! The request/response round that all provers share.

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
    let Some(user_message) =
        get_new_user_message(budget, config, messages).context("failed to read user input")?
    else {
        return Ok(true);
    };

    messages.push(user_message);
    let user_messages_len: usize = serde_json::to_string(&messages)
        .expect("Failed to serialize messages to calculate their size")
        .len();

    let (request, request_total_len) =
        generate_request_with_limit(messages, config, close_connection, budget, commitment)
            .context("Error generating request")?;

    trace!("Request: {:?}", request);
    trace!("Sending request to Model's API...");

    let response_future = with_spinner_future(
        "processing...",
        get_response_with_sizes(request_sender, request, config, commitment.is_some()),
    );
    let (received_assistant_message, response_total_len): (ChatMessage, usize) =
        with_optional_timeout(response_future, config.request_timeout).await?;
    let assistant_message_len = serde_json::to_string(&received_assistant_message)
        .expect("Failed to serialize assistant message to calculate its size")
        .len();

    // This also updates the overhead estimates.
    budget.record_sent(request_total_len, user_messages_len);
    budget.record_recv(response_total_len, assistant_message_len);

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

    let status = response.status();
    if status != StatusCode::OK {
        // It says why. Reading it also leaves the connection usable.
        let body = response.into_body().collect().await;
        let body = body.map(|b| b.to_bytes()).unwrap_or_default();
        let reason: String = String::from_utf8_lossy(&body).chars().take(500).collect();
        anyhow::bail!("Request failed with status: {status}: {reason}");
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

    let request = build_request(messages, config, close_connection, max_tokens, commitment)?;

    // Get total length of the request and check against budget
    let total_len = ChannelBudget::calculate_request_size(&request);
    budget
        .check_request_fits(total_len)
        .context("Request exceeds available budget")?;

    Ok((request, total_len))
}

/// The request for `messages`, as [`single_interaction_round`] sends it.
fn build_request(
    messages: &[ChatMessage],
    config: &ProveConfig,
    close_connection: bool,
    max_tokens: Option<u32>,
    commitment: Option<&[u8; 32]>,
) -> Result<Request<String>> {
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

    request_head(config, close_connection)
        .body(body)
        .context("Error building the request")
}

/// The bytes the request for `messages` takes on the wire: request line, headers including the
/// `content-length` the HTTP client adds, and body; the larger of the two `connection` values.
/// Needs a fixed `max_tokens`. With `commitment`, the body carries a commit-first session's value
/// (always 64 hex digits, so any value gives the same length).
pub fn request_len(
    config: &ProveConfig,
    messages: &[ChatMessage],
    commitment: bool,
) -> Result<usize> {
    let max_tokens = config
        .max_tokens
        .context("an exact request size needs a fixed max_tokens")?;
    let value = [0u8; 32];
    let commitment = commitment.then_some(&value);
    let mut len = 0;
    for close in [false, true] {
        let request = build_request(messages, config, close, Some(max_tokens), commitment)?;
        let body = request.body().len();
        let content_length = "content-length: \r\n".len() + body.to_string().len();
        len = len.max(ChannelBudget::calculate_request_size(&request) + content_length);
    }
    Ok(len)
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
    // Keep the API key out of the logs, which show requests with `Debug`.
    if let Some(headers) = builder.headers_mut() {
        for name in config.provider.request_censor_headers() {
            if let Some(value) = headers.get_mut(*name) {
                value.set_sensitive(true);
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::prove::NativeRequest;
    use crate::providers::message::ChatMessage;
    use crate::ApiProvider;
    use hyper_util::rt::TokioIo;
    use tokio::io::AsyncReadExt;

    fn native_config() -> ProveConfig {
        let provider = ApiProvider::builder()
            .domain("api.anthropic.com")
            .api_key("sk-test")
            .build()
            .unwrap();
        let mut config = ProveConfig::builder()
            .provider(provider)
            .model_id("claude-haiku-5-5")
            .max_tokens(1024u32)
            .system_prompt("You are a reviewer. \"Quoted\" rules\nand lines.")
            .build()
            .unwrap();
        config.native = Some(NativeRequest {
            tools: json!([{"name": "fetch", "input_schema": {"type": "object"}}]),
            tool_choice: json!({"type": "any"}),
            thinking: json!({"type": "disabled"}),
        });
        config
    }

    /// A conversation after three long reads: results full of characters that grow when escaped.
    fn three_reads() -> Vec<ChatMessage> {
        let long = "<p>\"post\"</p>\n\u{1}é".repeat(600);
        let mut messages = vec![ChatMessage::user(
            "Slot context: x\nMemory and readings:\nEnd of readings.",
        )];
        for i in 0..3 {
            let echo = format!(
                r#"[{{"text":"Reading source {i}.","type":"text"}},{{"id":"toolu_{i}","input":{{"pointer":"","url":"https://example.org/{i}"}},"name":"fetch","type":"tool_use"}}]"#
            );
            messages.push(ChatMessage::assistant_raw(echo));
            messages.push(ChatMessage::user_blocks(json!([
                {"content": long, "tool_use_id": format!("toolu_{i}"), "type": "tool_result"},
                {"text": "continue", "type": "text"}
            ])));
        }
        messages
    }

    /// The bytes hyper writes for `request`.
    async fn wire_bytes(request: Request<String>) -> usize {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        tokio::spawn(conn);
        tokio::spawn(async move { sender.send_request(request).await });
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 1 << 16];
        loop {
            let n = tokio::time::timeout(
                std::time::Duration::from_millis(300),
                server.read(&mut chunk),
            )
            .await
            .map_or(0, |r| r.unwrap());
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        buf.len()
    }

    #[test]
    fn debug_output_hides_the_api_key() {
        for kind in ["anthropic", "openai", "redpill"] {
            let provider = ApiProvider::builder()
                .kind(kind)
                .unwrap()
                .domain("api.example")
                .api_key("sk-test")
                .build()
                .unwrap();
            assert!(!format!("{provider:?}").contains("sk-test"));

            let mut config = native_config();
            config.provider = provider;
            config.native = None;
            let messages = [ChatMessage::user("hi")];
            let request = build_request(&messages, &config, true, None, None).unwrap();
            let shown = format!("{request:?}");
            assert!(shown.contains("Sensitive"), "{shown}");
            assert!(!shown.contains("sk-test"), "{shown}");
        }
    }

    #[tokio::test]
    async fn request_len_is_the_bytes_sent() {
        let config = native_config();
        let messages = three_reads();
        let value = [7u8; 32];
        for close in [false, true] {
            let request =
                build_request(&messages, &config, close, config.max_tokens, Some(&value)).unwrap();
            let sent = wire_bytes(request).await;
            let len = request_len(&config, &messages, true).unwrap();
            assert!(len >= sent, "estimate {len} under the {sent} bytes sent");
            assert!(len - sent <= 8, "estimate {len} vs {sent} bytes sent");
        }
        // Without a commitment the body has no metadata.
        let plain = request_len(&config, &messages, false).unwrap();
        assert_eq!(
            request_len(&config, &messages, true).unwrap() - plain,
            r#","metadata":{"user_id":""}"#.len() + 64
        );
    }
}
