//! `[guard] sessions = "committed"`: commit-first sessions (guard
//! `docs/SESSIONS.md`). The host gets each connection signed before it sends
//! the request; the notary is any TLSNotary notary, and no session is
//! labelled. The slot is the account's duty in the provider pool.

use super::context::GuardContext;
use super::fetchloop::http_body;
use super::required;
use super::DEFAULT_HOST_KEY_ENV;
use crate::settings::Settings;
use ai_passport::commit::{check_sent_request, read_duty, CommitSession, Duty};
use ai_passport::fetch::check_complete;
use ai_passport::session_label::{hex0x, parse_address, ChainView, RpcChainView};
use ai_passport::session_label::{SessionLabel, SessionSigner};
use ai_passport::PresentationSummary;
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) struct Committed {
    pool: [u8; 20],
    signers: Vec<String>,
    threshold: usize,
    /// The account's operator in the pool.
    pub operator: Arc<SessionSigner>,
}

impl Committed {
    pub fn from_settings(s: &Settings) -> Result<Option<Self>> {
        let g = &s.guard;
        if g.sessions.is_none() {
            ensure!(
                g.signers.is_none() && g.threshold.is_none() && g.pool.is_none(),
                "[guard] signers, threshold and pool need sessions = \"committed\""
            );
            return Ok(None);
        }
        ensure!(
            !s.notary_session_label && s.client_acks.is_none(),
            "committed sessions run without a session label: remove [notary] session_label"
        );
        let signers = required(&g.signers, "signers")?.clone();
        let threshold = *required(&g.threshold, "threshold")?;
        ensure!(
            threshold > 0 && threshold <= signers.len(),
            "[guard] threshold = {threshold} with {} signer(s)",
            signers.len()
        );
        let var = g.host_key_env.as_deref().unwrap_or(DEFAULT_HOST_KEY_ENV);
        Ok(Some(Self {
            pool: parse_address(required(&g.pool, "pool")?).context("[guard] pool")?,
            signers,
            threshold,
            operator: Arc::new(
                SessionSigner::from_env(var)
                    .context("committed sessions need the key of the account's operator")?,
            ),
        }))
    }

    /// The duty for `label`; an error if there is none.
    pub async fn duty(&self, rpc_url: &str, label: &SessionLabel) -> Result<Duty> {
        let chain = RpcChainView::new(rpc_url)?;
        let block = chain.block_number().await?;
        let duty = read_duty(&chain, &self.pool, &label.account, block)
            .await?
            .with_context(|| {
                format!(
                    "{} owes no answer in the pool: no session opened",
                    hex0x(&label.account)
                )
            })?;
        ensure!(
            duty.slot == label.slot,
            "the duty is slot {}, not {}",
            duty.slot,
            label.slot
        );
        Ok(duty)
    }

    /// Notary step `step` of the slot, run in `dir`.
    pub fn session(
        &self,
        label: SessionLabel,
        block_number: u64,
        step: u32,
        dir: &Path,
    ) -> CommitSession {
        CommitSession {
            label,
            block_number,
            step,
            operator: self.operator.clone(),
            signers: self.signers.clone(),
            threshold: self.threshold,
            dir: dir.to_path_buf(),
        }
    }
}

/// A slot that is drawn again has another block, so another directory.
pub(super) fn slot_dir(out_dir: &Path, duty: &Duty) -> PathBuf {
    out_dir.join(format!("slot-{}-block-{}", duty.slot, duty.block_number))
}

/// The context line must name the duty, or no proof of the slot counts.
pub(super) fn check_context(duty: &Duty, block: u64, not_before: u64, deadline: u64) -> Result<()> {
    ensure!(
        (duty.block_number, duty.time, duty.deadline) == (block, not_before, deadline),
        "aid.trace.context gives block {block}, time {not_before} and deadline {deadline}, but the duty has \
         {}, {} and {}: no session opened",
        duty.block_number,
        duty.time,
        duty.deadline
    );
    Ok(())
}

/// What an importer would refuse in step `n`'s presentation.
pub(super) fn step_problems(dir: &Path, n: u32, sum: &PresentationSummary) -> Vec<String> {
    let mut p = Vec::new();
    let file = dir.join(format!("commitment-{n}.json"));
    let checked = sum
        .server_key
        .context("no server identity in the presentation")
        .and_then(|key| check_sent_request(&file, &key, &sum.sent));
    if let Err(e) = checked {
        p.push(format!("notary step {n}: {e:#}"));
    }
    if !sum.guard_sessions.is_empty() || !sum.guard_steps.is_empty() {
        p.push(format!("notary step {n}: unexpected GUARD extension"));
    }
    p
}

/// The model's reply as the proof reads it: empty (so void) unless the model
/// ended it itself. An error if the reply may have been cut on the way: then
/// it is no answer at all.
pub(super) fn finished_reply(reply: String, recv: &[u8]) -> Result<String> {
    let body = http_body(recv).unwrap_or_default();
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let ended = v["stop_reason"] == "end_turn" || v["choices"][0]["finish_reason"] == "stop";
    if ended && !reply.is_empty() {
        return Ok(reply);
    }
    check_complete(recv).context("the model's reply is not whole")?;
    Ok(String::new())
}

/// Tells how a slot ended without a decision.
pub(super) fn log_void(ctx: &GuardContext, why: &str) {
    tracing::warn!("  slot {} is void, no action: {why}", ctx.slot);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn response(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn unfinished_replies_are_empty_and_cut_ones_errors() {
        let read = |body: &str| finished_reply("text".into(), &response(body));
        let anthropic = |why: &str| json!({ "stop_reason": why }).to_string();
        let openai = json!({"choices": [{"finish_reason": "stop"}]}).to_string();
        assert_eq!(read(&anthropic("end_turn")).unwrap(), "text");
        assert_eq!(read(&openai).unwrap(), "text");
        for body in [&anthropic("max_tokens"), "Service page", "{}"] {
            assert_eq!(read(body).unwrap(), "");
        }
        let whole = response(&anthropic("max_tokens"));
        assert!(finished_reply("text".into(), &whole[..whole.len() - 1]).is_err());
    }

    #[test]
    fn settings_are_all_or_nothing() {
        let var = "GUARD_TEST_COMMITTED_KEY";
        std::env::set_var(var, format!("0x{}", "48".repeat(32)));
        let read = |notary: &str, guard: &str| {
            let toml = format!(
                "mode = \"guard\"\n[notary]\n{notary}\n[guard]\nhost_key_env = \"{var}\"\n{guard}"
            );
            let file = crate::config::AgentConfig::parse(&toml).unwrap();
            let s = Settings::resolve(&Default::default(), &file, None).unwrap();
            Committed::from_settings(&s).map(|c| c.map(|c| c.threshold))
        };
        let pool = format!(
            "pool = \"0x{}\"\nsigners = [\"http://a\", \"http://b\"]\n",
            "a2".repeat(20)
        );
        let on = format!("sessions = \"committed\"\n{pool}");
        assert_eq!(read("", "").unwrap(), None);
        assert_eq!(read("", &format!("{on}threshold = 2")).unwrap(), Some(2));
        assert!(read("", &format!("{pool}threshold = 2")).is_err());
        assert!(read("", &on).is_err());
        for t in [0, 3] {
            assert!(read("", &format!("{on}threshold = {t}")).is_err());
        }
        let labelled = "session_label = true";
        assert!(read(labelled, &format!("{on}threshold = 2")).is_err());
    }

    #[test]
    fn context_must_be_the_duty() {
        let duty = Duty {
            slot: 7,
            block_number: 90,
            time: 1000,
            deadline: 1600,
        };
        check_context(&duty, 90, 1000, 1600).unwrap();
        for (b, t, d) in [(91, 1000, 1600), (90, 1001, 1600), (90, 1000, 1700)] {
            assert!(check_context(&duty, b, t, d).is_err());
        }
        let dir = slot_dir(Path::new("out"), &duty);
        assert_eq!(dir, Path::new("out/slot-7-block-90"));
    }
}
