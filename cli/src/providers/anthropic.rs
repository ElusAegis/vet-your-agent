use super::budget::{ExpectedChannelOverhead, CHUNK_FRAMING_OVERHEAD};
use super::{ChatMessage, Provider};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

#[derive(Debug, Clone, Default)]
pub struct Anthropic;

impl Anthropic {
    const API_VERSION: &'static str = "2023-06-01";

    /// Maximum tokens allowed for chat completion
    pub(crate) const MAX_TOKENS: u32 = 1024 * 10;

    /// Anthropic's response overhead (responses are chunked)
    const RESPONSE_OVERHEAD: usize = 1500 + CHUNK_FRAMING_OVERHEAD;

    /// Anthropic's request overhead
    const REQUEST_OVERHEAD: usize = 370;
}

impl Provider for Anthropic {
    fn chat_endpoint(&self) -> &'static str {
        "/v1/messages"
    }

    fn chat_headers_with_key(&self, api_key: &str) -> Vec<(&'static str, String)> {
        vec![
            ("x-api-key", api_key.to_string()),
            ("anthropic-version", Self::API_VERSION.to_string()),
        ]
    }

    fn build_chat_body(
        &self,
        model_id: &str,
        messages: &[ChatMessage],
        max_tokens: Option<u32>,
    ) -> Value {
        json!({
            "model": model_id,
            "max_tokens": max_tokens.unwrap_or(Self::MAX_TOKENS),
            "messages": messages,
            "stream": false,
        })
    }

    fn apply_system_prompt(&self, body: &mut Value, system: &str) {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("system".to_string(), json!(system));
        }
    }

    /// Joins the `text` blocks with a newline and skips the others: with
    /// thinking on, a reply starts with a `thinking` block.
    fn parse_chat_reply_message(&self, response: &Value) -> Result<ChatMessage> {
        let blocks = response["content"]
            .as_array()
            .context("Anthropic response has no content array")?;
        let texts = blocks
            .iter()
            .filter(|b| b["type"] == "text")
            .map(|b| {
                b["text"]
                    .as_str()
                    .context("Anthropic text block has no text")
            })
            .collect::<Result<Vec<_>>>()?;
        if texts.is_empty() {
            bail!(
                "Anthropic response has no text block (stop_reason {}); if it is max_tokens, raise max_tokens",
                response["stop_reason"]
            );
        }
        Ok(ChatMessage::assistant(texts.join("\n")))
    }

    fn models_headers_with_key(&self, api_key: &str) -> Vec<(&'static str, String)> {
        vec![
            ("x-api-key", api_key.to_string()),
            ("anthropic-version", Self::API_VERSION.to_string()),
        ]
    }

    fn request_censor_headers(&self) -> &'static [&'static str] {
        &["x-api-key"]
    }

    fn response_censor_headers(&self) -> &'static [&'static str] {
        &[
            // Common
            "request-id",
            "cf-ray",
            "server-timing",
            "report-to",
            // Anthropic-specific
            "anthropic-ratelimit-requests-reset",
            "anthropic-ratelimit-tokens-reset",
            "x-kong-request-id",
        ]
    }

    fn expected_overhead(&self) -> ExpectedChannelOverhead {
        ExpectedChannelOverhead::new(Some(Self::REQUEST_OVERHEAD), Some(Self::RESPONSE_OVERHEAD))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: Value) -> Result<String> {
        let response = json!({"content": content, "stop_reason": "max_tokens"});
        Anthropic
            .parse_chat_reply_message(&response)
            .map(|m| m.content().to_string())
    }

    #[test]
    fn reply_is_the_text_blocks() {
        let thinking = json!({"type": "thinking", "thinking": "", "signature": "c2ln"});
        let text = |t: &str| json!({"type": "text", "text": t});
        assert_eq!(parse(json!([text("a")])).unwrap(), "a");
        assert_eq!(parse(json!([thinking, text("a")])).unwrap(), "a");
        assert_eq!(
            parse(json!([thinking, text("a"), text("b")])).unwrap(),
            "a\nb"
        );
        let err = parse(json!([thinking])).unwrap_err().to_string();
        assert!(err.contains("max_tokens"), "{err}");
        assert!(parse(json!([])).is_err());
        assert!(parse(Value::Null).is_err());
    }
}
