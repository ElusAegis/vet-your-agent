//! Commit-first sessions (guard
//! `docs/SESSIONS.md`). The host commits to each connection on L1 before it
//! sends the request; the notary is any TLSNotary notary, and no session is
//! labelled. The slot is the account's duty in the provider pool.

use super::aid::AidCommitment;
use super::context::GuardContext;
use super::native::{Reply, ToolTable};
use super::pace::{Limits, Took};
use super::required;
use super::DEFAULT_HOST_KEY_ENV;
use crate::settings::Settings;
use ai_passport::commit::events::EventLog;
use ai_passport::commit::random::{connect_drand, Random, Source};
use ai_passport::commit::session::{
    read_duty, read_operator, CommitSession, Committer, Duty, LastCommitment, SlotClock,
};
use ai_passport::commit::{evidence_file, Evidence};
use ai_passport::encoding::{hex0x, parse_address};
use ai_passport::eth::{RpcChainView, SessionSigner};
use ai_passport::fetch::check_complete;
use ai_passport::PresentationSummary;
use anyhow::{ensure, Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_SLOT_SECS: u64 = 12;
const DEFAULT_CONNECT_LEAD_SECS: u64 = 3;
const DEFAULT_SETTLE_SECS: u64 = 4;
const DEFAULT_MIN_PRIORITY_FEE_GWEI: u64 = 2;
/// From a commitment to the attestation: the random value, the reply and the
/// notary's work.
const STEP_SECS: u64 = 72;

/// The `[guard]` settings of committed sessions.
#[derive(Debug)]
struct Options {
    pool: [u8; 20],
    session_log: [u8; 20],
    clock: SlotClock,
    proving_secs: u64,
    min_priority_fee: u64,
}

impl Options {
    /// `rules`: of the AID.
    fn read(s: &Settings, rules: AidCommitment) -> Result<Self> {
        let g = &s.guard;
        let address = |v: &Option<String>, key: &'static str| {
            parse_address(required(v, key)?).with_context(|| format!("[guard] {key}"))
        };
        let clock = clock(s)?;
        if rules.random == Random::Drand {
            required(&g.drand_url, "drand_url")?;
            required(&g.drand_chain_hash, "drand_chain_hash")?;
        }
        let gwei = g
            .min_priority_fee_gwei
            .unwrap_or(DEFAULT_MIN_PRIORITY_FEE_GWEI);
        Ok(Self {
            pool: address(&g.pool, "pool")?,
            session_log: address(&g.session_log, "session_log")?,
            clock,
            // The contract takes nothing but a proof, so there is no default.
            proving_secs: *required(&g.zk_proving_secs, "zk_proving_secs").context(
                "set [guard] zk_proving_secs to the seconds that one proof takes on your machine, such as 900: \
                 without it a round could start too late to be proven",
            )?,
            min_priority_fee: gwei
                .checked_mul(1_000_000_000)
                .context("[guard] min_priority_fee_gwei")?,
        })
    }
}

/// The `[guard]` settings of the slots.
pub(super) fn clock(s: &Settings) -> Result<SlotClock> {
    let g = &s.guard;
    let clock = SlotClock {
        genesis: *required(&g.slot_genesis, "slot_genesis")?,
        slot_secs: g.slot_secs.unwrap_or(DEFAULT_SLOT_SECS),
        lead_secs: g.connect_lead_secs.unwrap_or(DEFAULT_CONNECT_LEAD_SECS),
        settle_secs: g.settle_secs.unwrap_or(DEFAULT_SETTLE_SECS),
    };
    ensure!(
        (1..=clock.slot_secs).contains(&clock.lead_secs),
        "[guard] connect_lead_secs = {} is not between 1 and slot_secs = {}",
        clock.lead_secs,
        clock.slot_secs
    );
    ensure!(
        clock.settle_secs < clock.slot_secs,
        "[guard] settle_secs = {} is not less than slot_secs = {}",
        clock.settle_secs,
        clock.slot_secs
    );
    Ok(clock)
}

pub(super) struct Committed {
    pool: [u8; 20],
    rules: AidCommitment,
    /// Kept free at the end of the window, for the proof.
    proving_secs: u64,
    pub committer: Arc<Committer>,
}

impl Committed {
    pub async fn from_settings(s: &Settings, rules: AidCommitment) -> Result<Self> {
        let o = Options::read(s, rules)?;
        let g = &s.guard;
        let source = match rules.random {
            Random::Beacon => Source::Beacon,
            Random::Blockhash => Source::Blockhash,
            Random::Drand => {
                let url = required(&g.drand_url, "drand_url")?;
                let hash = required(&g.drand_chain_hash, "drand_chain_hash")?;
                let drand = connect_drand(url, hash, s.allow_test_beacon).await;
                drand.context("[guard] drand_url")?
            }
        };
        let var = g.host_key_env.as_deref().unwrap_or(DEFAULT_HOST_KEY_ENV);
        let operator = SessionSigner::from_env(var)
            .context("committed sessions need the key of the account's operator")?;
        let account = required(&g.account, "account")?;
        Ok(Self {
            pool: o.pool,
            rules,
            proving_secs: o.proving_secs,
            committer: Arc::new(Committer {
                chain_id: *required(&g.chain_id, "chain_id")?,
                account: parse_address(account).context("[guard] account")?,
                operator: Arc::new(operator),
                session_log: o.session_log,
                rpc: RpcChainView::new(required(&g.rpc_url, "rpc_url")?)?,
                source,
                clock: o.clock,
                min_priority_fee: o.min_priority_fee,
                events: EventLog::default(),
                last_commitment: LastCommitment::default(),
            }),
        })
    }

    /// The account's duty, which must be for `slot`; an error if there is
    /// none.
    pub async fn duty(&self, slot: u64) -> Result<Duty> {
        let c = &self.committer;
        let account = hex0x(&c.account);
        let block = c.rpc.block_number().await?;
        let duty = read_duty(&c.rpc, &self.pool, &c.account, block)
            .await?
            .with_context(|| format!("{account} owes no answer in the pool: no session opened"))?;
        ensure!(
            duty.slot == slot,
            "the duty is slot {}, not {slot}",
            duty.slot
        );
        let operator = read_operator(&c.rpc, &self.pool, &c.account, block).await?;
        ensure!(
            operator == c.operator.address,
            "the operator of {account} is {}, but the key is that of {}",
            hex0x(&operator),
            hex0x(&c.operator.address)
        );
        Ok(duty)
    }

    /// Whether the next connection can wait for its request: only a hold
    /// request keeps it open.
    pub fn can_connect_early(&self) -> bool {
        self.rules.random.from_next_block()
    }

    /// What bounds the time between two steps.
    pub fn limits(&self) -> Limits {
        Limits {
            random: self.rules.random,
            step_secs: u64::from(self.rules.step_secs),
            clock: self.committer.clock,
        }
    }

    /// How long `step` in `dir` took, whose answer is proven now.
    pub fn took(&self, step: u32, dir: &Path) -> Result<Took> {
        let evidence = Evidence::read(&dir.join(evidence_file(step)))?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let clock = &self.committer.clock;
        Ok(Took::new(
            evidence.slot_time,
            &evidence.timings,
            clock,
            now.as_secs_f64(),
        ))
    }

    /// Notary step `step` of `duty`, run in `dir`.
    pub fn session(&self, duty: &Duty, step: u32, dir: &Path) -> Result<CommitSession> {
        // As `SessionLog.commit` counts it.
        let window_end = match step.checked_sub(1) {
            None => duty.time + u64::from(self.rules.first_step_secs),
            Some(previous) => {
                let previous = Evidence::read(&dir.join(evidence_file(previous)))?;
                self.window_after(previous.slot_time)
            }
        };
        Ok(self.session_until(window_end, duty, step, dir))
    }

    /// When the window ends of the step after one that is committed at `slot_time`.
    fn window_after(&self, slot_time: u64) -> u64 {
        slot_time + u64::from(self.rules.step_secs)
    }

    /// As [`Self::session`], as soon as the step before is committed, which
    /// may still be running.
    pub async fn early_session(&self, duty: &Duty, step: u32, dir: &Path) -> Result<CommitSession> {
        let previous = step.checked_sub(1).context("no step comes before")?;
        let last = &self.committer.last_commitment;
        let window_end = self.window_after(last.wait_for(duty.question, previous).await);
        Ok(self.session_until(window_end, duty, step, dir))
    }

    fn session_until(&self, window_end: u64, duty: &Duty, step: u32, dir: &Path) -> CommitSession {
        let deadline = duty.deadline.saturating_sub(self.proving_secs + STEP_SECS);
        CommitSession {
            committer: self.committer.clone(),
            question: duty.question,
            step,
            last_slot_time: window_end.min(deadline),
            dir: dir.to_path_buf(),
            hold: None,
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
        "the AID's run.startFrom gives block {block}, time {not_before} and deadline {deadline}, but the duty has \
         {}, {} and {}: no session opened",
        duty.block_number,
        duty.time,
        duty.deadline
    );
    Ok(())
}

/// Checks notary step `n` against its commitment and leaves the pinned
/// request and its reply in `sum`, for everything after. Returns what an
/// importer would refuse.
pub(super) fn take_value(dir: &Path, n: u32, sum: &mut PresentationSummary) -> Vec<String> {
    let evidence = Evidence::read(&dir.join(evidence_file(n)));
    let checked = evidence.and_then(|e| e.take_out(sum));
    checked
        .err()
        .map(|e| format!("{e:#}"))
        .into_iter()
        .collect()
}

/// The model's reply as the proof reads it. An error if the reply may have been cut on the way:
/// then it is no answer at all. `body` is the whole response body; one that is not JSON is void
/// only once the response is shown whole.
pub(super) fn finished_native(body: &str, recv: &[u8], tools: &ToolTable) -> Result<Reply> {
    if !super::native::finished(body) {
        check_complete(recv).context("the model's reply is not whole")?;
    }
    Ok(super::native::read(body, tools))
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
    fn unfinished_replies_are_void_and_cut_ones_errors() {
        let read = |body: &str, recv: &[u8]| finished_native(body, recv, &ToolTable::default());
        let page = "Service page";
        let whole = response(page);
        for body in [page, "{}"] {
            let reply = read(body, &response(body)).unwrap();
            assert!(matches!(reply, Reply::Void(_)), "{body}");
        }
        assert!(read(page, &whole[..whole.len() - 1]).is_err());
    }

    #[test]
    fn settings_are_all_or_nothing() {
        let rules = |random| AidCommitment {
            random: serde_json::from_value(json!(random)).unwrap(),
            first_step_secs: 120,
            step_secs: 90,
        };
        let read_with = |random, guard: &str| {
            let toml = format!("mode = \"guard\"\n[guard]\n{guard}");
            let file = crate::config::AgentConfig::parse(&toml).unwrap();
            let s = Settings::resolve(&Default::default(), &file, None).unwrap();
            Options::read(&s, rules(random))
        };
        let read = |guard: &str| read_with("drand", guard);
        assert!(read("").is_err());
        let pool = format!("pool = \"0x{}\"", "a2".repeat(20));
        let log = format!("session_log = \"0x{}\"", "a5".repeat(20));
        let lines = [
            &pool,
            &log,
            "slot_genesis = 1606824023",
            "zk_proving_secs = 900",
            "drand_url = \"https://api.drand.sh\"",
            "drand_chain_hash = \"52db\"",
        ];
        let all = lines.join("\n");
        let o = read(&all).unwrap();
        let c = o.clock;
        assert_eq!((c.slot_secs, c.lead_secs, c.settle_secs), (12, 3, 4));
        for random in ["beacon", "blockhash"] {
            let without_drand = lines[..4].join("\n");
            assert!(read_with(random, &without_drand).is_ok());
        }
        assert_eq!(o.min_priority_fee, 2_000_000_000);
        for left_out in 0..lines.len() {
            let mut some = lines.to_vec();
            some.remove(left_out);
            assert!(read(&some.join("\n")).is_err(), "{}", lines[left_out]);
        }
        for lead in [0, 13] {
            assert!(read(&format!("{all}\nconnect_lead_secs = {lead}")).is_err());
        }
        assert!(read(&format!("{all}\nsettle_secs = 12")).is_err());
    }

    #[test]
    fn context_must_be_the_duty() {
        let duty = Duty {
            question: Default::default(),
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
