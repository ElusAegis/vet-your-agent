//! VeriTrade agent as a library: the GUARD-mode building blocks (menu, AID, context, envelope), the portfolio and
//! the tools, shared by the `agent` binary and the TEE agent (`tee-agent`, guard.tee.v1).

pub mod cli;
pub mod config;
pub mod core;
pub mod guard;
pub mod portfolio;
pub mod settings;
pub mod tools;
pub mod utils;

use crate::settings::Settings;
use ai_passport::{
    AgentProver, DirectProver, ProverKind, ProxyProver, TlsPerMessageProver, TlsSingleShotProver,
};

/// The prover for the model call, from the resolved settings.
pub fn build_prover(s: &Settings) -> anyhow::Result<AgentProver> {
    Ok(match s.prover {
        ProverKind::Direct => AgentProver::Direct(DirectProver::new()),
        ProverKind::Proxy => AgentProver::Proxy(ProxyProver::new(s.proxy.clone())),
        ProverKind::TlsSingleShot => {
            AgentProver::TlsSingleShot(TlsSingleShotProver::new(s.notary.clone()))
        }
        ProverKind::TlsPerMessage => {
            AgentProver::TlsPerMessage(TlsPerMessageProver::new(s.notary.clone()))
        }
    })
}
