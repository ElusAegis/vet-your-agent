use crate::cli::ProveArgs;
use crate::config::load::api_domain::load_api_domain;
use crate::config::load::api_key::load_api_key;
use crate::config::load::api_port::load_api_port;
use crate::config::load::model_id::load_model_id;
use crate::providers::Provider;
use crate::tlsn::disclosure::Disclosure;
use crate::ApiProvider;
use anyhow::Context;
use derive_builder::Builder;
use dialoguer::console::style;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::info;

#[derive(Builder, Clone)]
pub struct ProveConfig {
    /// API Provider
    pub provider: ApiProvider,
    /// The ID of the model
    #[builder(setter(into))]
    pub model_id: String,
    /// Max bytes for the model response
    #[builder(setter(into), default)]
    pub max_response_bytes: Option<u32>,
    /// Max bytes for the model request
    #[builder(setter(into), default)]
    pub max_request_bytes: Option<u32>,
    /// Expected number of message exchanges (user + assistant pairs).
    #[builder(setter(into), default)]
    pub expected_exchanges: Option<u32>,
    /// Timeout for each API request. None means no timeout.
    #[builder(setter(into), default)]
    pub request_timeout: Option<Duration>,
    /// System prompt sent with every request (Anthropic: top-level `system`
    /// field; OpenAI-style: a leading `system` message). None sends none.
    #[builder(setter(into, strip_option), default)]
    pub system_prompt: Option<String>,
    /// Directory where proofs/attestations are written (default: `proofs`).
    #[builder(setter(into, strip_option), default)]
    pub proofs_dir: Option<PathBuf>,
    /// Fixed `max_tokens` for every request. None derives it from the
    /// response byte budget.
    #[builder(setter(into, strip_option), default)]
    pub max_tokens: Option<u32>,
    /// `temperature` sent with every request (the JSON number as given).
    /// None sends none.
    #[builder(setter(into, strip_option), default)]
    pub temperature: Option<serde_json::Number>,
    /// What the TLSNotary presentation discloses.
    #[builder(default)]
    pub disclosure: Disclosure,
    /// Messages sent before the first new one (GUARD trace v2 loop steps:
    /// the conversation so far). Single-shot prover only.
    #[builder(default)]
    pub history: Vec<crate::providers::message::ChatMessage>,
    /// Native tool calls (Anthropic Messages): the members sent beside the
    /// system prompt, and messages as content blocks. None sends plain text.
    #[builder(setter(into, strip_option), default)]
    pub native: Option<NativeRequest>,
    /// The bytes the one request of the session takes, as sent (head and body), when the caller
    /// built it in advance ([`crate::providers::interaction::request_len`]). With one exchange the
    /// send capacity is then exactly this, with no estimate and no buffer, and the receive capacity
    /// is sized for the response alone.
    #[builder(setter(into, strip_option), default)]
    pub send_bytes: Option<usize>,
}

/// The members of a native tool-call request, as sent (GUARD `docs/TOOL-CALLS.md`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct NativeRequest {
    pub tools: serde_json::Value,
    pub tool_choice: serde_json::Value,
    pub thinking: serde_json::Value,
}

impl ProveConfigBuilder {}

/// Default directory for proofs and attestations.
pub const DEFAULT_PROOFS_DIR: &str = "proofs";

impl ProveConfig {
    /// Directory where proofs are written.
    pub fn proofs_dir(&self) -> &Path {
        self.proofs_dir
            .as_deref()
            .unwrap_or(Path::new(DEFAULT_PROOFS_DIR))
    }

    pub fn builder() -> ProveConfigBuilder {
        ProveConfigBuilder::default()
    }

    /// Load model configuration from args and environment
    pub(crate) async fn from_args(args: &ProveArgs) -> anyhow::Result<ProveConfig> {
        let _ = dotenvy::from_filename(&args.env_file);

        let api_domain = load_api_domain().context("Failed to load API domain")?;
        let api_key = load_api_key().context("Failed to load API key")?;
        let api_port = load_api_port().context("Failed to load API port")?;

        let api_provider = ApiProvider::builder()
            .kind(&args.model_provider)?
            .domain(api_domain.clone())
            .port(api_port)
            .api_key(api_key.clone())
            .build()
            .context("Failed to build ApiProvider")?;

        let model_id = match &args.model_id {
            Some(id) => id.clone(),
            None => load_model_id(&api_provider)
                .await
                .context("Failed to select model")?,
        };

        if args.model_chat_route.is_some() {
            anyhow::bail!("Custom chat routes are not supported in this version");
        }

        if args.model_list_route.is_some() {
            anyhow::bail!("Custom model list routes are not supported in this version");
        }

        let config = Self::builder()
            .provider(api_provider)
            .model_id(model_id)
            .build()
            .context("Failed to build ProveConfig")?;

        Self::print_config_summary(&config)?;

        Ok(config)
    }

    fn print_config_summary(config: &ProveConfig) -> anyhow::Result<()> {
        let check = || style("✔").green().bold();

        let kv = |k: &str, v: &str| {
            format!(
                "{} {} {}",
                check(),
                style(k).bold(),
                style(format!("· {}", v)).dim()
            )
        };

        info!(target: "plain",
            "{}",
            kv(
                "Model Inference API",
                &format!(
                    "{}:{}{}",
                    config.provider.domain,
                    config.provider.port,
                    config.provider.chat_endpoint(),
                ),
            )
        );

        info!(target: "plain", "{}", kv("Model ID", &config.model_id));

        info!(target: "plain",
            "{} {} {}\n\n",
            style("✔").blue(),
            style("Configuration complete").bold(),
            style("✔").blue()
        );

        Ok(())
    }
}
