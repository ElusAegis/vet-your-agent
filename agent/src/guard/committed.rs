//! `[guard] sessions = "committed"`: commit-first sessions (guard
//! `docs/SESSIONS.md`). The host commits to each connection on L1 before it
//! sends the request; the notary is any TLSNotary notary, and no session is
//! labelled. The slot is the account's duty in the provider pool.
//!
//! With `every = "run"` there is one commitment, to the connection that carries
//! all model calls (section 9 there). Its presentation exists only once the run
//! is over, so its checks come last.

use super::aid::{AidCommitment, AidDoc, AID_VERSION_COMMITTED};
use super::context::GuardContext;
use super::fetchloop::http_body;
use super::required;
use super::DEFAULT_HOST_KEY_ENV;
use crate::settings::Settings;
use ai_passport::commit::events::EventLog;
use ai_passport::commit::random::{connect_drand, BeaconNode, Random, Source};
use ai_passport::commit::run::{
    model_calls, ModelCall, RunConnection, RunLimits, SharedRun, RUN_FILE,
};
use ai_passport::commit::session::{
    read_duty, read_operator, CommitSession, Committer, Duty, SlotClock,
};
use ai_passport::commit::{evidence_file, page_evidence_file, Evidence, PageEvidence};
use ai_passport::fetch::check_complete;
use ai_passport::session_label::{hex0x, parse_address, ChainView, RpcChainView, SessionSigner};
use ai_passport::{
    inspect_presentation, NotaryConfig, PresentationSummary, ProveConfig, BYTES_PER_TOKEN,
};
use anyhow::{ensure, Context, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{info, warn};

const DEFAULT_SLOT_SECS: u64 = 12;
const DEFAULT_CONNECT_LEAD_SECS: u64 = 3;
const DEFAULT_SETTLE_SECS: u64 = 4;
const DEFAULT_MIN_PRIORITY_FEE_GWEI: u64 = 2;
/// From a commitment to the attestation: the random value, the reply and the
/// notary's work.
const STEP_SECS: u64 = 60;

/// The `[guard]` settings of committed sessions.
#[derive(Debug)]
struct Options {
    pool: [u8; 20],
    session_log: [u8; 20],
    rules: AidCommitment,
    clock: SlotClock,
    min_priority_fee: u64,
}

impl Options {
    /// `rules`: of the AID.
    fn read(s: &Settings, rules: Option<AidCommitment>) -> Result<Option<Self>> {
        let g = &s.guard;
        if g.sessions.is_none() {
            ensure!(
                rules.is_none(),
                "an AID with commitment needs [guard] sessions = \"committed\""
            );
            ensure!(
                g.pool.is_none() && g.session_log.is_none(),
                "[guard] pool and session_log need sessions = \"committed\""
            );
            return Ok(None);
        }
        ensure!(
            !s.notary_session_label && s.client_acks.is_none(),
            "committed sessions run without a session label: remove [notary] session_label"
        );
        let rules = rules.with_context(|| {
            format!("committed sessions need a {AID_VERSION_COMMITTED} AID with commitment")
        })?;
        let address = |v: &Option<String>, key: &'static str| {
            parse_address(required(v, key)?).with_context(|| format!("[guard] {key}"))
        };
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
        if rules.random == Random::Drand {
            required(&g.drand_url, "drand_url")?;
            required(&g.drand_chain_hash, "drand_chain_hash")?;
        }
        let gwei = g
            .min_priority_fee_gwei
            .unwrap_or(DEFAULT_MIN_PRIORITY_FEE_GWEI);
        Ok(Some(Self {
            pool: address(&g.pool, "pool")?,
            session_log: address(&g.session_log, "session_log")?,
            rules,
            clock,
            min_priority_fee: gwei
                .checked_mul(1_000_000_000)
                .context("[guard] min_priority_fee_gwei")?,
        }))
    }
}

pub(super) struct Committed {
    pool: [u8; 20],
    rules: AidCommitment,
    /// Kept free at the end of the window, for the proof.
    proving_secs: u64,
    pub committer: Arc<Committer>,
}

/// Bytes of a model request without its key and its messages, at most.
const REQUEST_HEAD: usize = 512;
/// Of the hold request or an announcement, without the key.
const COUNT_REQUEST: usize = 512;
/// Of a reply without the model's text. 1.2 to 1.6 KB on api.anthropic.com.
const REPLY_HEAD: usize = 2048;
/// Of a `GUARD-RESULT` message without the result.
const RESULT_FRAME: usize = 256;
/// Between agent and notary, per byte of [`RunLimits`]: 10.6 to 10.9 MB per KiB
/// measured, sent and received alike.
const TRAFFIC_PER_BYTE: usize = 11_000;

/// The most that the model connection of a run can carry within the limits of
/// `aid`: `maxSteps` model calls, each with all of the conversation before it.
/// A page in place of a model call needs less. `first`: a model call with the
/// system prompt and the first user message, as sent. JSON escapes at most
/// double the results of pages and tools.
fn run_limits(aid: &AidDoc, first: usize, key: usize) -> RunLimits {
    let (steps, pages, result) = match &aid.fetch {
        Some(f) => (f.max_steps, f.max_fetches_per_slot, f.max_result_bytes),
        None => (1, 0, 0),
    };
    let steps = steps as usize;
    let pages = (pages as usize).min((steps - 1) / 2);
    let text = aid.model.max_tokens as usize * BYTES_PER_TOKEN as usize;
    let grows = text + 2 * result as usize + RESULT_FRAME;
    RunLimits {
        sent: COUNT_REQUEST + key + steps * (first + key) + steps * (steps - 1) / 2 * grows,
        received: REPLY_HEAD + steps * (REPLY_HEAD + text),
        requests: 1 + steps + pages,
    }
}

impl Committed {
    pub async fn from_settings(s: &Settings, rules: Option<AidCommitment>) -> Result<Option<Self>> {
        let Some(o) = Options::read(s, rules)? else {
            return Ok(None);
        };
        let g = &s.guard;
        let source = match o.rules.random {
            Random::Beacon => {
                let node = g.beacon_url.as_deref().map(BeaconNode::new);
                Source::Beacon(node.transpose().context("[guard] beacon_url")?)
            }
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
        Ok(Some(Self {
            pool: o.pool,
            rules: o.rules,
            proving_secs: g.zk_proving_secs.unwrap_or(0),
            committer: Arc::new(Committer {
                chain_id: *required(&g.chain_id, "chain_id")?,
                account: parse_address(account).context("[guard] account")?,
                operator: Arc::new(operator),
                session_log: o.session_log,
                rpc: RpcChainView::new(required(&g.rpc_url, "rpc_url")?)?,
                source,
                clock: o.clock,
                min_priority_fee: o.min_priority_fee,
                events: EventLog::new(g.event_log.clone()),
            }),
        }))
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

    /// Adds what notary step `step` took from a page to the event log.
    pub fn log_page(&self, step: u32, extract: &Value, result: &str) {
        let data = page_value(extract, result);
        let events = &self.committer.events;
        events.log("value", json!({"step": step, "data": data}));
    }

    /// Notary step `step` of `duty`, run in `dir`.
    pub fn session(&self, duty: &Duty, step: u32, dir: &Path) -> Result<CommitSession> {
        // As `SessionLog.commit` counts it.
        let window_end = match step.checked_sub(1) {
            None => duty.time + u64::from(self.rules.first_step_secs),
            Some(previous) => {
                let previous = Evidence::read(&dir.join(evidence_file(previous)))?;
                previous.slot_time + u64::from(self.rules.step_secs)
            }
        };
        let deadline = duty.deadline.saturating_sub(self.proving_secs + STEP_SECS);
        Ok(CommitSession {
            committer: self.committer.clone(),
            question: duty.question,
            step,
            last_slot_time: window_end.min(deadline),
            dir: dir.to_path_buf(),
            hold: None,
            run: None,
        })
    }

    pub fn whole_run(&self) -> bool {
        self.rules.whole_run()
    }

    /// Opens the model connection of a run and commits to it. `config` is the
    /// first model call, with the message `user`; `nc` limits what the
    /// connection may carry.
    pub async fn open_run(
        &self,
        duty: &Duty,
        dir: &Path,
        nc: &NotaryConfig,
        aid: &AidDoc,
        config: &ProveConfig,
        user: &str,
    ) -> Result<SharedRun> {
        let mut nc = nc.clone();
        nc.commit = Some(self.session(duty, 0, dir)?);
        // As JSON: escapes make text longer.
        let system = json!([config.system_prompt, user]).to_string();
        let key = std::env::var("MODEL_API_KEY").map_or(0, |k| k.len());
        let needed = run_limits(aid, REQUEST_HEAD + system.len(), key);
        let limits = RunLimits {
            sent: needed.sent.min(nc.max_total_sent),
            received: needed.received.min(nc.max_total_recv),
            ..needed
        };
        info!(
            "  one connection for the run: room for {} bytes sent and {} received in {} requests, about {} MB of \
             traffic with the notary before it is opened",
            limits.sent,
            limits.received,
            limits.requests,
            (limits.sent + limits.received) * TRAFFIC_PER_BYTE / 1_000_000
        );
        if limits != needed {
            warn!(
                "  the AID allows runs of {} bytes sent and {} received, but [notary] max_sent_kib and max_recv_kib \
                 end them earlier: a longer run fails after its commitment",
                needed.sent, needed.received
            );
        }
        let run = RunConnection::open(&nc, config, limits, self.rules.step_secs).await?;
        Ok(Arc::new(Mutex::new(run)))
    }

    /// Page step `step`, to be announced on the model connection `run`.
    pub fn page_session(
        &self,
        duty: &Duty,
        step: u32,
        dir: &Path,
        run: &SharedRun,
    ) -> CommitSession {
        CommitSession {
            committer: self.committer.clone(),
            question: duty.question,
            step,
            // Nothing of it goes on chain.
            last_slot_time: 0,
            dir: dir.to_path_buf(),
            hold: None,
            run: Some(run.clone()),
        }
    }
}

/// Ends a run and returns its model calls, each as the presentation of a
/// session of its own would show it. `pages`: the notary steps of its pages.
pub(super) async fn finish_run(
    run: SharedRun,
    dir: &Path,
    auth_headers: &[&str],
    pages: &[u32],
) -> Result<Vec<PresentationSummary>> {
    let run = Arc::into_inner(run).context("the run still has an open page")?;
    let file = dir.join(RUN_FILE);
    run.into_inner().finish(auth_headers, &file).await?;
    model_calls(&inspect_presentation(&file)?, dir, pages)
        .with_context(|| format!("checking {}", file.display()))
}

/// What the open connection of a run shows of a model call. Nothing is signed
/// yet, so all that the notary says is empty.
pub(super) fn unsigned(call: &ModelCall) -> PresentationSummary {
    PresentationSummary {
        notary_key: Vec::new(),
        signature_alg: String::new(),
        server_name: String::new(),
        time: 0,
        sent: call.sent.clone(),
        recv: call.recv.clone(),
        sent_disclosed: Vec::new(),
        recv_disclosed: Vec::new(),
        guard_sessions: Vec::new(),
        guard_steps: Vec::new(),
        client_random: None,
        handshake: None,
        attestation_hash: [0; 32],
    }
}

/// The longest page value in the event log; a longer one is cut in the middle.
const MAX_LOGGED: usize = 4000;

/// `text` of a page without payment addresses and emails: people read the
/// event log, and the page is somebody else's.
fn cleaned(text: &str) -> String {
    let address = Regex::new(r"\b0x[0-9a-fA-F]{40}\b").expect("a valid pattern");
    let email = Regex::new(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+").expect("a valid pattern");
    let text = address.replace_all(text, "[address removed]");
    email.replace_all(&text, "[email removed]").into_owned()
}

/// `data` of a `value` event: what the agent took from a page.
fn page_value(extract: &Value, result: &str) -> Value {
    let text = match serde_json::from_str(result) {
        Ok(Value::String(text)) => cleaned(&text),
        _ => cleaned(result),
    };
    let chars: Vec<char> = text.chars().collect();
    let mut data = json!({"pointer": extract.to_string(), "value": text});
    if chars.len() > MAX_LOGGED {
        let half = MAX_LOGGED / 2;
        let part = |c: &[char]| c.iter().collect::<String>();
        let ends = [part(&chars[..half]), part(&chars[chars.len() - half..])];
        data["value"] = ends.join(" [...] ").into();
        data["cut"] = true.into();
        data["fullLength"] = chars.len().into();
    }
    data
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

/// Checks notary step `n` against its commitment and leaves the pinned
/// request and its reply in `sum`, for everything after. Returns what an
/// importer would refuse. `of_run`: it is a page of a run.
pub(super) fn take_value(
    dir: &Path,
    n: u32,
    of_run: bool,
    sum: &mut PresentationSummary,
) -> Vec<String> {
    let mut p = Vec::new();
    let taken = match of_run {
        true => PageEvidence::read(&dir.join(page_evidence_file(n))).and_then(|e| e.take_out(sum)),
        false => Evidence::read(&dir.join(evidence_file(n))).and_then(|e| e.take_out(sum)),
    };
    if let Err(e) = taken {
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
    fn run_limits_cover_the_longest_run_of_the_aid() {
        let mut aid: AidDoc = serde_json::from_value(json!({
            "version": "guard-aid/1.2", "name": "a", "systemPromptSha256": "", "notaryKeys": [],
            "model": {"server": "s", "path": "/", "model": "m", "temperature": 0, "maxTokens": 300,
                "authHeaderValueLength": 10},
            "freshness": {"maxStalenessSecs": 1, "maxDecisionAgeSecs": 1}, "actions": {"targets": []},
            "fetch": {"allow": ["h"], "maxFetchesPerSlot": 3, "maxSteps": 5, "maxResponseBytes": 4096,
                "maxResultBytes": 1000, "extract": ["json"], "disclose": "full"},
        }))
        .unwrap();
        // Each model call holds all replies and results before it.
        let grows = 300 * 7 + 2 * 1000 + RESULT_FRAME;
        let limits = RunLimits {
            sent: COUNT_REQUEST + 100 + 5 * (4000 + 100) + (1 + 2 + 3 + 4) * grows,
            received: REPLY_HEAD + 5 * (REPLY_HEAD + 300 * 7),
            // The hold request, five model calls, two announcements.
            requests: 8,
        };
        assert_eq!(run_limits(&aid, 4000, 100), limits);
        aid.fetch = None;
        let one = run_limits(&aid, 4000, 100);
        assert_eq!((one.requests, one.sent), (2, COUNT_REQUEST + 4200));
    }

    #[test]
    fn settings_are_all_or_nothing() {
        let rules = |random| {
            serde_json::from_value(json!({
                "type": "ethereum", "every": "step", "random": random, "firstStepSecs": 120, "stepSecs": 90,
            }))
            .unwrap()
        };
        let read_with = |rules, notary: &str, guard: &str| {
            let toml = format!("mode = \"guard\"\n[notary]\n{notary}\n[guard]\n{guard}");
            let file = crate::config::AgentConfig::parse(&toml).unwrap();
            let s = Settings::resolve(&Default::default(), &file, None).unwrap();
            Options::read(&s, rules)
        };
        let read = |notary: &str, guard: &str| read_with(Some(rules("drand")), notary, guard);
        assert!(read_with(None, "", "").unwrap().is_none());
        assert!(read("", "").is_err());
        let pool = format!("pool = \"0x{}\"", "a2".repeat(20));
        assert!(read_with(None, "", &pool).is_err());
        let log = format!("session_log = \"0x{}\"", "a5".repeat(20));
        let lines = [
            "sessions = \"committed\"",
            &pool,
            &log,
            "slot_genesis = 1606824023",
            "drand_url = \"https://api.drand.sh\"",
            "drand_chain_hash = \"52db\"",
        ];
        let all = lines.join("\n");
        let o = read("", &all).unwrap().unwrap();
        let c = o.clock;
        assert_eq!((c.slot_secs, c.lead_secs, c.settle_secs), (12, 3, 4));
        assert!(read_with(None, "", &all).is_err());
        for random in ["beacon", "blockhash"] {
            let without_drand = lines[..4].join("\n");
            assert!(read_with(Some(rules(random)), "", &without_drand).is_ok());
        }
        assert_eq!(o.min_priority_fee, 2_000_000_000);
        for left_out in 0..lines.len() {
            let mut some = lines.to_vec();
            some.remove(left_out);
            assert!(read("", &some.join("\n")).is_err(), "{}", lines[left_out]);
        }
        for lead in [0, 13] {
            assert!(read("", &format!("{all}\nconnect_lead_secs = {lead}")).is_err());
        }
        assert!(read("", &format!("{all}\nsettle_secs = 12")).is_err());
        assert!(read("session_label = true", &all).is_err());
    }

    #[test]
    fn logged_page_values_are_cleaned_and_cut() {
        let extract = json!({"json": "/body"});
        let who = format!("\"pay 0x{} or a.b@mail.example\"", "Ab".repeat(20));
        let data = page_value(&extract, &who);
        assert_eq!(data["value"], "pay [address removed] or [email removed]");
        assert_eq!(data["pointer"], r#"{"json":"/body"}"#);
        assert_eq!(page_value(&extract, "2500.5")["value"], "2500.5");
        let long = page_value(&extract, &"é".repeat(MAX_LOGGED + 1));
        assert_eq!(
            (&long["cut"], &long["fullLength"]),
            (&json!(true), &json!(MAX_LOGGED + 1))
        );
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
