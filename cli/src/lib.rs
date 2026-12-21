mod app;
mod cli;
mod config;
pub mod fetch;
mod prover;
mod providers;
mod tlsn;
mod ui;
pub mod utils;
mod verify;

pub use app::run;
pub use config::notary::{ClientAcks, GuardSession, GuardStep, NotaryConfig, NotaryMode};
pub use config::ProveConfig;

pub use prover::{
    AgentProver, AttestedResponse, DirectProver, Prover, ProverKind, ProxyConfig, ProxyProver,
    TlsPerMessageProver, TlsSingleShotProver,
};
pub use providers::{
    budget::ChannelBudget, budget::BYTES_PER_TOKEN, message::ChatMessage, ApiProvider, Provider,
};
pub use tlsn::disclosure::Disclosure;
pub use tlsn::{disclosure, notarise, replay, save_proof, session_label, setup};
pub use verify::{inspect_presentation, presentation_client_random, PresentationSummary};
/// Verifier-as-notary implementation shared by the ephemeral notary and the
/// standalone `notary` binary.
pub mod notary {
    pub use crate::tlsn::notary::{notarize, notarize_guard, NotaryPolicy, NotarySignature};
    pub use crate::tlsn::roots::{root_store, EXTRA_ROOT_CA_ENV};
    pub use crate::tlsn::NotaryIo;
}
pub use ::tlsn::config::tls_commit::mpc::NetworkSetting;
pub use ui::io_input::{with_input_source, InputSource, StdinInputSource, VecInputSource};
