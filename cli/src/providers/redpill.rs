use super::{Anthropic, ChatMessage, Provider, Unknown};
use serde_json::Value;

/// Red Pill (Phala) - OpenAI-compatible, but Claude models need a `max_tokens`
#[derive(Debug, Clone, Default)]
pub struct Redpill;

impl Provider for Redpill {
    fn build_chat_body(
        &self,
        model_id: &str,
        messages: &[ChatMessage],
        max_tokens: Option<u32>,
    ) -> Value {
        // Claude models need a max_tokens.
        let claude = model_id.to_lowercase().contains("claude");
        let max_tokens = max_tokens.or(claude.then_some(Anthropic::MAX_TOKENS));
        Unknown.build_chat_body(model_id, messages, max_tokens)
    }

    fn models_headers_with_key(&self, _api_key: &str) -> Vec<(&'static str, String)> {
        vec![]
    }

    fn response_censor_headers(&self) -> &'static [&'static str] {
        &["date", "cf-ray", "x-request-id", "set-cookie"]
    }
}
