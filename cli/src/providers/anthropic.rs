use super::budget::ExpectedChannelOverhead;
use super::{ChatMessage, Provider};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

#[derive(Debug, Clone, Default)]
pub struct Anthropic;

impl Anthropic {
    const API_VERSION: &'static str = "2023-06-01";

    /// Maximum tokens allowed for chat completion
    pub(crate) const MAX_TOKENS: u32 = 1024 * 10;

    /// Anthropic's response overhead
    const RESPONSE_OVERHEAD: usize = 1500;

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

    /// The `\n`-joined text of all `text` blocks, as the guard attester reads
    /// a reply; other blocks (`thinking`, ..) are skipped.
    fn parse_chat_reply_message(&self, response: &Value) -> Result<ChatMessage> {
        let blocks = response["content"]
            .as_array()
            .context("Anthropic response has no content array")?;
        let texts = blocks
            .iter()
            .filter(|b| b["type"] == "text")
            .map(|b| b["text"].as_str().context("text block without text"))
            .collect::<Result<Vec<_>>>()?;
        ensure!(!texts.is_empty(), "Anthropic response has no text block");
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

    #[test]
    fn reply_joins_all_text_blocks() {
        let reply = |content: Value| {
            Anthropic
                .parse_chat_reply_message(&json!({ "content": content }))
                .map(|m| m.content().to_string())
        };
        let thinking = json!({"type": "thinking", "thinking": "hm", "signature": "s"});
        let text = |t: &str| json!({"type": "text", "text": t});
        assert_eq!(reply(json!([text("a")])).unwrap(), "a");
        assert_eq!(
            reply(json!([thinking, text("a"), text("b")])).unwrap(),
            "a\nb"
        );
        for bad in [json!([]), json!([thinking]), json!([{"type": "text"}])] {
            assert!(reply(bad.clone()).is_err(), "{bad}");
        }
    }
}
