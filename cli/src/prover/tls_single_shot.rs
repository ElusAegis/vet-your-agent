//! TLS Single-Shot Prover
//!
//! Establishes a single TLS connection for the entire conversation and produces
//! one proof at the end containing all exchanges.
//!
//! **Best for**: Short conversations where you want an atomic proof of the full exchange.
//!
//! **Trade-off**: Sent bytes grow O(n²) due to conversation history being re-sent with each request.

use super::capacity::estimate_single_shot_capacity;
use super::Prover;
use crate::config::notary::NotaryConfig;
use crate::config::ProveConfig;
use crate::providers::budget::ChannelBudget;
use crate::providers::interaction::{pinned_head, single_interaction_round};
use crate::providers::Provider;
use crate::tlsn::commit::hold;
use crate::tlsn::disclosure::{request_disclosure_ranges, Disclosure};
use crate::tlsn::notarise::notarise_session;
use crate::tlsn::save_proof::{proof_path, save_ranges, save_to_file};
use crate::tlsn::setup::{connect_early, setup_from, CommittedConnection};
use crate::ui::spinner::with_spinner_future;
use crate::ui::user_messages::display_proofs;
use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tracing::debug;

/// Configuration for TLS Single-Shot proving.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsSingleShotProver {
    /// Notary configuration (server, budgets, etc.)
    pub notary: NotaryConfig,
}

impl TlsSingleShotProver {
    /// Create a new TLS Single-Shot prover with the given configuration.
    pub fn new(notary: NotaryConfig) -> Self {
        Self { notary }
    }

    /// The notary configuration of a session with room for `config`, and the
    /// budget of its channel.
    fn session_config(&self, config: &ProveConfig) -> Result<(NotaryConfig, ChannelBudget)> {
        let mut optimal_notary = estimate_single_shot_capacity(&self.notary, config)
            .context("Error estimating single-shot capacity")?;

        anyhow::ensure!(
            optimal_notary.commit.is_none()
                || (config.expected_exchanges == Some(1)
                    && config.disclosure == Disclosure::AllButAuthHeader),
            "a committed session holds exactly one request and hides only the API key"
        );

        // Create budget for tracking actual usage during the session
        let budget = ChannelBudget::from_config(&optimal_notary, config);
        if optimal_notary.commit.is_some() {
            hold::add(&mut optimal_notary, &pinned_head(config)?)?;
        }
        Ok((optimal_notary, budget))
    }

    /// Opens the connection of a committed session and commits to it, before
    /// its request is known. `config` is as for [`Self::run_from`], with a
    /// request at least as long as the one to come.
    pub async fn connect_early(&self, config: &ProveConfig) -> Result<CommittedConnection> {
        let (notary, _) = self.session_config(config)?;
        connect_early(&notary, &config.provider.domain, config.provider.port).await
    }

    /// As [`Prover::run`], on the connection `early` if there is one.
    pub async fn run_from(
        &self,
        config: &ProveConfig,
        early: Option<CommittedConnection>,
    ) -> Result<Vec<PathBuf>> {
        // 1) Estimate optimal capacity using provider's expected overhead
        let (optimal_notary, mut budget) = self.session_config(config)?;

        // 2) Setup TLS connection and prover with sized capacity
        let (prover_session, mut request_sender) = with_spinner_future(
            "Please wait while the system is setup...",
            setup_from(
                &optimal_notary,
                &config.provider.domain,
                config.provider.port,
                early,
            ),
        )
        .await?;

        let commitment = prover_session.committed.as_ref().map(|c| c.value);

        // 3) Interaction loop
        let mut all_messages = config.history.clone();
        let mut exchange_count = 0u32;

        loop {
            exchange_count += 1;

            // Close connection on the last expected exchange to enable defer_decryption optimization
            let is_last_exchange = config
                .expected_exchanges
                .map(|expected| exchange_count >= expected)
                .unwrap_or(false);

            let was_stopped = single_interaction_round(
                &mut request_sender,
                config,
                &mut all_messages,
                is_last_exchange,
                &mut budget,
                commitment.as_ref(),
            )
            .await?;

            if was_stopped || is_last_exchange {
                drop(request_sender);
                break;
            }
        }

        // 4) Notarize the session
        debug!("Notarizing the session...");
        let (attestation, secrets) = with_spinner_future(
            "Generating a cryptographic proof of the conversation...",
            notarise_session(
                prover_session,
                config.disclosure,
                config.provider.request_censor_headers(),
            ),
        )
        .await
        .context("Error notarizing the session")?;

        // 5) Save the proof
        let name = format!("tls_{}_single_shot", config.model_id);
        let file_path = if commitment.is_some() {
            let auth_headers = config.provider.request_censor_headers();
            let (sent, recv) = request_disclosure_ranges(secrets.transcript(), auth_headers)?;
            let path = proof_path(config.proofs_dir(), &name);
            save_ranges(&path, &attestation, &secrets, &sent, &recv)?;
            path
        } else {
            save_to_file(
                config.proofs_dir(),
                &name,
                &attestation,
                &config.provider,
                &secrets,
                config.disclosure,
            )?
        };

        let file_paths = vec![file_path];

        // 6) Display success
        display_proofs(&file_paths);

        Ok(file_paths)
    }
}

#[async_trait]
impl Prover for TlsSingleShotProver {
    async fn run(&self, config: &ProveConfig) -> Result<Vec<PathBuf>> {
        self.run_from(config, None).await
    }
}
