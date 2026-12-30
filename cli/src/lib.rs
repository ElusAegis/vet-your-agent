mod app;
mod cli;
mod config;
pub mod drand;
mod eip2537;
pub mod encoding;
pub mod eth;
pub mod fetch;
pub mod http_response;
mod prover;
mod providers;
mod tlsn;
mod ui;
pub mod utils;
mod verify;

pub use app::run;
pub use cli::parse_network_setting;
pub use config::notary::{NotaryConfig, NotaryMode, DEFAULT_NOTARY_DOMAIN, DEFAULT_NOTARY_PORT};
pub use config::prove::NativeRequest;
pub use config::ProveConfig;

pub use prover::capacity::MAX_BYTES_PER_TOKEN;
pub use prover::{
    ask_about_model, AgentProver, AttestedResponse, DirectProver, Prover, ProverKind, ProxyConfig,
    ProxyProver, TlsPerMessageProver, TlsSingleShotProver, DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT,
};
pub use providers::{
    budget::ChannelBudget, budget::BYTES_PER_TOKEN, interaction::request_len, message::ChatMessage,
    ApiProvider, Provider,
};
pub use tlsn::disclosure::Disclosure;
pub use tlsn::{commit, notarise, setup};
pub use verify::{inspect_presentation, PresentationSummary};

/// Verifier-as-notary implementation shared by the ephemeral notary and the
/// standalone `notary` binary.
pub mod notary {
    pub use crate::tlsn::connection::{session_config, MAX_STREAMS_LIMIT};
    pub use crate::tlsn::notary::{
        notarize, NotaryPolicy, NotarySignature, DEFAULT_MAX_STREAMS, DEFAULT_SESSION_TIMEOUT,
        DEFAULT_SETUP_TIMEOUT,
    };
    pub use crate::tlsn::roots::{root_store, EXTRA_ROOT_CA_ENV};
    pub use crate::tlsn::NotaryIo;
}
pub use ::tlsn::config::tls_commit::mpc::NetworkSetting;
pub use ui::io_input::{with_input_source, InputSource, StdinInputSource, VecInputSource};
