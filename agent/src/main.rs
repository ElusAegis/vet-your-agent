//! VeriTrade - Autonomous AI Trading Agent
//!
//! An AI-powered portfolio manager that analyzes market data and makes
//! trading decisions. Supports multiple attestation modes for verifiable
//! execution.
//!
//! # Usage
//!
//! ```bash
//! # Run with default settings (1 round, direct prover)
//! cargo run -p agent
//!
//! # Run with custom settings
//! cargo run -p agent -- --rounds 3 --round-delay 60
//!
//! # Run with TLS notarization (requires notary server)
//! cargo run -p agent -- --prover tls-single
//! ```
//!
//! # Configuration
//!
//! `agent.toml` (or `--config`), overridden by environment variables and
//! flags (`agent --help`); see `agent/agent.example.toml`. The API key is read
//! only from `MODEL_API_KEY`.
//!
//! # GUARD mode
//!
//! `agent --mode guard` answers one question per slot, for an account and an
//! agent described by an AID, with a TLSNotary presentation per step and a
//! manifest; see [`guard`] and `docs/AGENT.md`.

mod cli;
mod config;
mod core;
mod guard;
mod portfolio;
mod settings;
mod tools;
mod utils;

use crate::cli::AgentArgs;
use crate::config::AgentConfig;
use crate::core::input_source::AgentInputSource;
use crate::settings::{Mode, Settings};
use crate::tools::coingecko::CoinGeckoTool;
use crate::tools::polymarket::PolymarketTool;
use crate::tools::portfolio::PortfolioTool;
use crate::tools::Tool;
use crate::utils::logging::init_logging;
use ai_passport::{
    with_input_source, AgentProver, ApiProvider, DirectProver, ProveConfig, Prover, ProverKind,
    ProxyProver, TlsPerMessageProver, TlsSingleShotProver,
};
use anyhow::Context;
use clap::Parser;
use std::env;
use std::sync::Arc;
use tracing::info;

const KIB: usize = 1024;

/// The prover for the model call, from the resolved settings.
pub(crate) fn build_prover(s: &Settings) -> anyhow::Result<AgentProver> {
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

/// The enabled data tools, in a fixed order.
fn build_tools(s: &Settings) -> Vec<Arc<dyn Tool>> {
    let mut tools: Vec<Arc<dyn Tool>> = Vec::new();
    if s.has_tool("portfolio") {
        tools.push(Arc::new(PortfolioTool::new()));
    }
    if s.has_tool("coingecko") {
        tools.push(Arc::new(CoinGeckoTool::new()));
    }
    if s.has_tool("polymarket") {
        tools.push(Arc::new(PolymarketTool::new(
            s.polymarket_limit,
            s.polymarket_random_page,
        )));
    }
    tools
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load .env file
    let _ = dotenvy::from_filename(".env");

    // Parse CLI arguments first (this handles --help, etc.)
    let args = AgentArgs::parse();

    init_logging();

    let (file, file_path) = AgentConfig::load(args.config.as_deref())?;
    let s = Settings::resolve(&args, &file, file_path.as_deref())?;
    if args.print_plan {
        return guard::print_plan(&s).await;
    }
    if args.check_link {
        return guard::link::check(&s).await;
    }

    info!("═══════════════════════════════════════════════════════════════");
    info!(
        "  VeriTrade - Autonomous AI Trading Agent ({:?} mode)",
        s.mode
    );
    info!("═══════════════════════════════════════════════════════════════");
    if let Some(p) = &file_path {
        info!("Config: {}", p.display());
    }
    info!(
        "  API: {}:{} ({})",
        s.api_domain, s.api_port, s.model_provider
    );
    info!("  Prover: {:?}", s.prover);
    if matches!(
        s.prover,
        ProverKind::TlsSingleShot | ProverKind::TlsPerMessage
    ) {
        info!(
            "  Notary: {:?} {}:{} ({:?})",
            s.notary.mode, s.notary.domain, s.notary.port, s.notary.signature
        );
    }
    info!("  Rounds: {}", s.rounds);
    info!("  Tools: {:?} (attestation: {:?})", s.tools, s.tool_mode);

    match s.mode {
        Mode::Guard => {
            let manifests = guard::run(&s).await?;
            for m in manifests {
                println!("{}", m.display());
            }
        }
        Mode::Trade => run_trade(&s, build_tools(&s)).await?,
    }

    info!("Agent completed successfully.");
    Ok(())
}

/// The original free-form trading loop (JSON trade decisions, simulated execution).
async fn run_trade(s: &Settings, tools: Vec<Arc<dyn Tool>>) -> anyhow::Result<()> {
    let api_key = env::var("MODEL_API_KEY")
        .ok() // an error could show the key
        .context("MODEL_API_KEY not set. Please set it to your LLM provider API key.")?;

    // Build API provider (auto-detects provider type from domain unless set)
    let api_provider = ApiProvider::builder()
        .kind(&s.model_provider)?
        .domain(s.api_domain.clone())
        .port(s.api_port)
        .api_key(api_key)
        .build()
        .context("Failed to build ApiProvider")?;

    let model_id = s.model_id.clone().unwrap_or_else(|| {
        if s.api_domain.contains("anthropic") {
            "claude-sonnet-4-20250514".to_string()
        } else {
            "gpt-4o".to_string()
        }
    });
    info!("  Model: {}", model_id);

    let mut builder = ProveConfig::builder();
    builder
        .provider(api_provider)
        .model_id(model_id)
        .expected_exchanges(s.rounds as u32)
        .max_request_bytes(5 * KIB as u32)
        .max_response_bytes(3 * KIB as u32);
    if let Some(dir) = &s.proofs_dir {
        builder.proofs_dir(dir.clone());
    }
    let prove_config = builder.build().context("Failed to build ProveConfig")?;

    let portfolio = s.portfolio.load(&s.assets).await?;
    info!(
        "Initial portfolio value: ${:.2}",
        portfolio.total_value_usd()
    );

    let input_source = AgentInputSource::new(
        portfolio,
        tools,
        s.rounds,
        s.tool_mode.clone(),
        s.round_delay,
    );

    let prover = build_prover(s)?;
    let proofs = with_input_source(input_source, prover.run(&prove_config)).await?;
    for p in proofs {
        info!("Proof: {}", p.display());
    }
    Ok(())
}
