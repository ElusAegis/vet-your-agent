mod anthropic;
pub mod budget;
mod custom;
mod fireworks;
pub mod interaction;
pub mod message;
mod mistral;
mod redpill;
mod unknown;

use ambassador::{delegatable_trait, Delegate};
pub use anthropic::Anthropic;
use anyhow::Result;
pub use budget::ExpectedChannelOverhead;
use custom::Custom;
use derive_builder::Builder;
use dialoguer::console::style;
use enum_dispatch::enum_dispatch;
pub use fireworks::Fireworks;
pub use message::ChatMessage;
pub use mistral::Mistral;
pub use redpill::Redpill;
use serde_json::{json, Value};
use std::fmt;
use strum::IntoStaticStr;
use tracing::info;
pub use unknown::Unknown;

#[delegatable_trait]
#[enum_dispatch]
pub trait Provider {
    /// Endpoint path for chat/message completions (default: OpenAI-style)
    fn chat_endpoint(&self) -> &'static str {
        "/v1/chat/completions"
    }

    /// Provider-specific headers for chat/messages endpoint (default: Bearer token)
    fn chat_headers_with_key(&self, api_key: &str) -> Vec<(&'static str, String)> {
        vec![("Authorization", format!("Bearer {}", api_key))]
    }

    /// Build the request body with an optional max_tokens limit.
    ///
    /// Default implementation calls `build_chat_body` and merges `max_tokens` if provided.
    /// Providers can override for custom behavior.
    fn build_chat_body(
        &self,
        model_id: &str,
        messages: &[ChatMessage],
        max_tokens: Option<u32>,
    ) -> Value {
        let mut body = json!({
            "model": model_id,
            "messages": messages,
        });

        if let Some(tokens) = max_tokens {
            if let Some(obj) = body.as_object_mut() {
                obj.insert("max_tokens".to_string(), json!(tokens));
            }
        }
        body
    }

    /// Attach a system prompt to a request body built by [`Provider::build_chat_body`].
    ///
    /// Default (OpenAI-style): prepend a `{"role": "system"}` message.
    /// Anthropic overrides this to set the top-level `system` field.
    fn apply_system_prompt(&self, body: &mut Value, system: &str) {
        if let Some(messages) = body.get_mut("messages").and_then(Value::as_array_mut) {
            messages.insert(0, json!({"role": "system", "content": system}));
        }
    }

    /// Parse the assistant's content from the response (default: OpenAI-style)
    fn parse_chat_reply_message(&self, response: &Value) -> Result<ChatMessage> {
        let message = response["choices"][0]["message"]
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("Failed to parse assistant message from response"))?;

        let content = message
            .get("content")
            .and_then(|c| c.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing content in assistant message"))?;

        Ok(ChatMessage::assistant(content))
    }

    /// Endpoint path for listing available models (default: OpenAI-style)
    fn models_endpoint(&self) -> &'static str {
        "/v1/models"
    }

    /// Provider-specific headers for models endpoint (default: those of the chat endpoint)
    fn models_headers_with_key(&self, api_key: &str) -> Vec<(&'static str, String)> {
        self.chat_headers_with_key(api_key)
    }

    /// Request headers to censor for privacy (default: authorization)
    fn request_censor_headers(&self) -> &'static [&'static str] {
        &["authorization"]
    }

    /// Response headers to censor for privacy
    fn response_censor_headers(&self) -> &'static [&'static str];

    /// Expected HTTP overhead for capacity planning.
    ///
    /// Returns expected overhead values. Fields set to `None` use conservative defaults.
    /// Providers with known overhead characteristics can return specific values.
    ///
    /// If observed overhead differs significantly from expected, a warning is logged.
    fn expected_overhead(&self) -> ExpectedChannelOverhead {
        ExpectedChannelOverhead::default()
    }
}

#[derive(Clone, Builder, Delegate)]
#[delegate(Provider, target = "provider")]
pub struct ApiProvider {
    /// The domain of the provider hosting the model API
    /// Also used to auto-detect the provider.
    #[builder(setter(custom))]
    pub(crate) domain: String,
    /// The port of the provider hosting the model API
    #[builder(setter(into), default = "443")]
    pub(crate) port: u16,
    /// The provider of the model API (auto-derived from domain)
    /// Use `ApiProviderBuilder::domain` to set this field automatically.
    #[builder(setter(custom))]
    provider: ApiProviderInner,
    /// The API key for authentication with the model API
    #[builder(setter(into))]
    pub(crate) api_key: String,
}

impl fmt::Debug for ApiProvider {
    /// Without the API key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiProvider")
            .field("domain", &self.domain)
            .field("port", &self.port)
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

impl ApiProvider {
    pub fn builder() -> ApiProviderBuilder {
        ApiProviderBuilder::default()
    }

    pub fn chat_headers(&self) -> Vec<(&'static str, String)> {
        self.chat_headers_with_key(&self.api_key)
    }

    pub fn models_headers(&self) -> Vec<(&'static str, String)> {
        self.models_headers_with_key(&self.api_key)
    }

    /// Get the provider name (e.g., "anthropic", "fireworks", "unknown").
    pub fn provider_name(&self) -> &'static str {
        (&self.provider).into()
    }
}

impl ApiProviderBuilder {
    /// Set the API domain. Unless [`ApiProviderBuilder::kind`] is also called
    /// (before or after), the provider is auto-detected from the domain.
    pub fn domain(mut self, domain: impl Into<String>) -> Self {
        let domain_str = domain.into();
        if self.provider.is_none() {
            self.provider = Some(ApiProviderInner::from_domain(&domain_str));
        }
        self.domain = Some(domain_str);
        self
    }

    /// Force the provider API flavour instead of detecting it from the domain:
    /// `anthropic`, `openai` (alias `unknown`), `custom`, `fireworks`, `mistral`,
    /// `redpill`; `auto` or an empty string keeps domain detection.
    pub fn kind(mut self, kind: &str) -> anyhow::Result<Self> {
        let inner = match kind.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => return Ok(self),
            "anthropic" => Anthropic.into(),
            "openai" | "unknown" | "openai-compatible" => Unknown.into(),
            "custom" | "model-server" => Custom.into(),
            "fireworks" => Fireworks.into(),
            "mistral" => Mistral.into(),
            "redpill" | "red-pill" => Redpill.into(),
            other => anyhow::bail!(
                "unknown model provider '{other}'; expected one of: auto, anthropic, openai, custom, fireworks, mistral, redpill"
            ),
        };
        self.provider = Some(inner);
        Ok(self)
    }
}

#[enum_dispatch(Provider)]
#[derive(Debug, Clone, IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
enum ApiProviderInner {
    Unknown,
    Custom,
    Anthropic,
    Fireworks,
    Mistral,
    Redpill,
}

impl ApiProviderInner {
    /// Detect the appropriate provider based on domain
    fn from_domain(domain: &str) -> Self {
        if domain.contains("anthropic") {
            Anthropic.into()
        } else if domain.contains("fireworks") {
            Fireworks.into()
        } else if domain.contains("mistral") {
            Mistral.into()
        } else if domain.contains("red-pill") {
            Redpill.into()
        } else {
            info!(target: "plain",
                "{} {} {}",
                style("⚠").yellow().bold(),
                style(format!("Unknown provider for domain '{}'", domain)).yellow(),
                style("· Using OpenAI-compatible defaults").dim()
            );
            info!(target: "plain",
                "{}",
                style("  If this fails, name the API with --model-provider.").dim()
            );
            Unknown.into()
        }
    }
}
