//! GUARD mode: one authenticated decision per slot, emitted as a GUARD action
//! envelope (see `docs/guard-trading.md` and the shared `guard-action-spec`,
//! v1.1).
//!
//! Per slot the agent
//! 1. takes the slot from the account's `nextSlot()` (or `--slot` offline) and
//!    a freshness block (RPC `latest`, or given offline), picks `notBefore` /
//!    `deadline` within the AID's freshness bounds and builds the
//!    `GUARD-CONTEXT` line (`... blockNumber=<n> inputCommitment=<keccak256(abi.encode(n, hash))>`);
//! 2. loads the portfolio, reads the pool prices (`[market]`) and runs the
//!    enabled tools (prices, markets);
//! 3. enumerates the permitted swaps on the configured venue as complete intents,
//!    keeping only `(target, selector)` pairs in `aid.actions.calls`;
//! 4. sends one request in one TLS session: `system` = the AID's exact system
//!    prompt, `model`, `temperature`, `max_tokens` from the AID, and exactly
//!    one user message = context line + data + menu;
//! 5. proves it with `tls-single`, disclosing every byte except the auth
//!    header value, and re-checks the presentation as the attester will;
//! 6. extracts the single ```` ```guard ```` block, requires it to be one of
//!    the offered candidates (or `noAction`), and writes
//!    `<out_dir>/slot-<slot>/manifest.json` next to the presentation.

pub mod actions;
pub mod aid;
pub mod aid2;
mod committed;
pub mod context;
pub mod envelope;
pub mod eth;
pub mod fetchloop;
pub mod link;
pub mod market;
pub mod native;
pub mod request;
mod run_file;
mod sites;
pub mod trace;

use crate::guard::actions::{build_menu, check_menu_params, Asset, Candidate, MenuParams, Venue};
use crate::guard::aid::{sha256_hex, Aid};
use crate::guard::committed::Committed;
use crate::guard::context::{
    check_chain_id, check_plain_sender, check_session_time, fetch_block, fetch_latest_block,
    fetch_next_slot, plan_window, Block, GuardContext,
};
use crate::guard::envelope::Envelope;
use crate::guard::eth::{hex0x, selector, Address};
use crate::guard::market::{Market, MarketData};
use crate::guard::request::{presentation_problems, response_usage, ApiShape};
use crate::guard::trace::{HostText, MemoryStore, TraceInputs, TraceOutcome, TracePlan};
use crate::portfolio::PortfolioState;
use crate::settings::Settings;
use crate::tools::{Tool, ToolOutput};
use ai_passport::commit::hold;
use ai_passport::commit::session::read_asker;
use ai_passport::session_label::client_acks::ClientAckBundle;
use ai_passport::session_label::drand::QUICKNET_PERIOD;
use ai_passport::session_label::{
    self, ChainInfo, ChainView, RpcChainView, SessionBudget, SessionExtension, SessionLabel,
    SessionSigner, SessionStart, REPLY_TIMEOUT,
};
use ai_passport::{
    inspect_presentation, with_input_source, AgentProver, ChannelBudget, ChatMessage, Disclosure,
    GuardSession, InputSource, NotaryMode, PresentationSummary, ProveConfig, Prover, ProverKind,
    Provider, TlsSingleShotProver, BYTES_PER_TOKEN, MAX_BYTES_PER_TOKEN,
};
use anyhow::{bail, ensure, Context, Result};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

pub const MANIFEST_VERSION: &str = "vet-guard-manifest/1.1";

/// Compressed public key of TLSNotary's public test fixture key, which the
/// in-process (ephemeral) notary signs with (`cli/fixtures/ephemeral_notary.pub`).
/// Anyone can sign with it, so GUARD mode refuses it unless
/// `--insecure-test-notary`.
pub const TEST_NOTARY_PUBKEY: &str =
    "0x037b48f19c139b6888fb5e383a4d72c2335186fd5858e7ae743ab4bf8e071b06e7";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

fn same_key(a: &str, b: &str) -> bool {
    a.trim()
        .trim_start_matches("0x")
        .eq_ignore_ascii_case(b.trim().trim_start_matches("0x"))
}

/// Sends one prepared message and captures the reply.
struct OneShot {
    message: Option<ChatMessage>,
    reply: Arc<Mutex<Option<String>>>,
}

impl InputSource for OneShot {
    fn next_message(
        &mut self,
        _: &ChannelBudget,
        _: &ProveConfig,
        _: &[ChatMessage],
    ) -> Result<Option<ChatMessage>> {
        Ok(self.message.take())
    }

    fn on_response(&mut self, reply: &ChatMessage) {
        *self.reply.lock().unwrap() = Some(reply.content().to_string());
    }
}

/// Native requests: sizes the session's send capacity to the bytes of its one request, built in
/// advance from `messages` (the history and the new message), instead of an estimate. The estimate
/// counted the history twice and added a buffer: 84.7 KB for a 54.8 KB request after three
/// full-size page reads, over the notary's 64 KiB, and the slot was void.
pub(crate) fn exact_send(
    config: &mut ProveConfig,
    messages: &[ChatMessage],
    commit: bool,
) -> Result<()> {
    if config.native.is_some() {
        let len = ai_passport::request_len(config, messages, commit)?;
        info!("  model request {len} bytes, the session's send capacity");
        config.send_bytes = Some(len);
    }
    Ok(())
}

/// Everything fixed across slots.
struct Run<'a> {
    s: &'a Settings,
    /// The sessionHost key (session label on), or the operator's (committed
    /// sessions).
    host_key: Option<Arc<SessionSigner>>,
    committed: Option<Committed>,
    aid: Aid,
    aid_path: PathBuf,
    system_prompt: String,
    model_id: String,
    assets: Vec<Asset>,
    menu: MenuParams,
    /// `[market]`, when configured.
    market: Option<Market>,
    out_dir: PathBuf,
    /// After a failed run, how long to wait before re-polling the feed
    /// ([`REPLY_TIMEOUT`]; shorter in tests).
    repoll_after: std::time::Duration,
    /// Trace v1 (the AID has a `trace` section).
    trace: Option<TraceSetup>,
    /// `aid.trace.hostText = "none"`: the user message is the context line and
    /// the trace block, nothing else.
    fixed_prompt: bool,
}

/// Trace v1 settings fixed across slots (guard docs/TRACE.md).
struct TraceSetup {
    plan: TracePlan,
    verifier: Address,
    rpc_url: String,
    witnesses: Vec<String>,
    logs_from_block: u64,
    store: MemoryStore,
    /// The sessionHost key that signs `/observe` requests (oracle steps).
    host_key: Option<Arc<SessionSigner>>,
}

fn required<'a, T>(v: &'a Option<T>, name: &str) -> Result<&'a T> {
    v.as_ref()
        .with_context(|| format!("GUARD mode needs `{name}` (agent.toml [guard] or flag)"))
}

/// Trace v1 setup: with an AID `trace` section, the TraceVerifier, an RPC
/// endpoint and the plan for the account are required.
fn trace_setup(
    s: &Settings,
    aid: &Aid,
    out_dir: &Path,
    host_key: Option<Arc<SessionSigner>>,
) -> Result<Option<TraceSetup>> {
    let g = &s.guard;
    let Some(t) = &aid.doc.trace else {
        if g.trace_verifier.is_some() {
            warn!("trace_verifier is set but the AID has no trace section: running untraced");
        }
        return Ok(None);
    };
    let verifier = Address::parse(g.trace_verifier.as_deref().context(
        "the AID has a trace section: give the TraceVerifier (--trace-verifier or [guard] trace_verifier)",
    )?)
    .context("trace_verifier")?;
    let rpc_url = g
        .rpc_url
        .clone()
        .context("trace mode reads the chain: give --rpc-url")?;
    if g.block_number.is_some() {
        bail!(
            "trace mode pins the latest block over RPC; drop the offline block (block_number, ...)"
        );
    }
    let account = Address::parse(required(&g.account, "account")?)?;
    let plan = t.plan(&account).context("aid.trace")?;
    let witnesses = g.observe_witnesses.clone().unwrap_or_default();
    let oracles = plan
        .steps
        .iter()
        .filter(|s| matches!(s.kind, trace::StepKind::Oracle(_)))
        .count();
    if oracles > 0 && witnesses.is_empty() {
        bail!("aid.trace has {oracles} oracle step(s): give the witnesses' URLs (--observe-witness, repeatable)");
    }
    // Witnesses answer only /observe requests signed by the account's
    // sessionHost (hostSignature), so oracle steps need its key.
    let host_key = match (oracles, host_key) {
        (0, k) => k,
        (_, Some(k)) => Some(k),
        (_, None) => {
            let var = g.host_key_env.as_deref().unwrap_or(DEFAULT_HOST_KEY_ENV);
            let key = SessionSigner::from_env(var).with_context(|| {
                format!(
                    "aid.trace has {oracles} oracle step(s): the witnesses need /observe requests signed by \
                     the account's sessionHost key (${var})"
                )
            })?;
            info!(
                "  session host {} (signs /observe requests)",
                hex0x(&key.address)
            );
            Some(Arc::new(key))
        }
    };
    info!(
        "  trace v1: verifier {}, planHash {}, {} step(s), memory up to {} bytes, {} witness URL(s)",
        verifier.to_hex(),
        hex0x(&plan.hash),
        plan.steps.len(),
        plan.max_memory_bytes,
        witnesses.len()
    );
    Ok(Some(TraceSetup {
        plan,
        verifier,
        rpc_url,
        witnesses,
        logs_from_block: g.trace_logs_from_block.unwrap_or(0),
        store: MemoryStore::new(out_dir.join("memory")),
        host_key,
    }))
}

/// The AID and its system prompt, ready for the account of `s`. An AID of 1.1 holds only the hash of its prompt, and
/// printing its plan needs no prompt.
async fn load_aid(s: &Settings) -> Result<(Aid, Option<String>)> {
    let g = &s.guard;
    let mut aid = Aid::load(required(&g.aid, "aid")?, s.model_id.as_deref())?;
    let prompt = match (&aid.doc.session, &g.system_prompt) {
        (Some(session), None) => Some(session.system_prompt.clone()),
        (Some(_), Some(_)) => bail!("the AID has the system prompt: remove [guard] system_prompt"),
        (None, Some(path)) => Some(
            std::fs::read_to_string(path)
                .with_context(|| format!("reading system prompt {}", path.display()))?,
        ),
        (None, None) => None,
    };
    if let Some(prompt) = &prompt {
        aid.check_system_prompt(prompt)?;
    }
    if let Some(trace) = aid.doc.trace.as_mut().filter(|trace| trace.needs_asker()) {
        trace.set_asker(&asker(s).await?);
    }
    Ok((aid, prompt))
}

/// The contract that the account answers to, as the provider pool has it.
async fn asker(s: &Settings) -> Result<Address> {
    let g = &s.guard;
    let pool = Address::parse(required(&g.pool, "pool")?).context("[guard] pool")?;
    let account = Address::parse(required(&g.account, "account")?)?;
    let chain = RpcChainView::new(required(&g.rpc_url, "rpc_url")?)?;
    let block = chain.block_number().await?;
    let asker = read_asker(&chain, &pool.0, &account.0, block).await?;
    ensure!(
        asker != [0; 20],
        "the AID reads the contract that asks, and {} answers to none in the pool",
        account.to_hex()
    );
    Ok(Address(asker))
}

/// `--print-plan`: the AID trace plan for `[guard] account` as JSON (plan
/// hash for `TraceVerifier.configure`, toolIds, step inputs). With
/// `MODEL_API_KEY` set it also checks that the AID allows a key of its length.
pub async fn print_plan(s: &Settings) -> Result<()> {
    let (aid, prompt) = load_aid(s).await?;
    let t = aid
        .doc
        .trace
        .as_ref()
        .context("the AID has no trace section")?;
    if let Ok(key) = std::env::var("MODEL_API_KEY") {
        aid.doc.model.check_key(&key)?;
    }
    if let (Some(_), Some(prompt)) = (&aid.doc.session, &prompt) {
        sizes(&aid.doc, prompt, s)?;
    }
    let account = Address::parse(required(&s.guard.account, "account")?)?;
    let mut d = t.plan(&account).context("aid.trace")?.describe(&account);
    d["aidHash"] = json!(aid.hash_hex());
    println!("{}", serde_json::to_string_pretty(&d)?);
    Ok(())
}

/// The largest model request that an AID allows, and the room for its reply.
#[derive(Debug)]
struct Sizes {
    request: usize,
    reply: usize,
}

/// Whether the connections that a committed-session AID allows fit what the
/// notary takes. The slot checks its own bytes again, but by then the host is
/// drawn and has a stake at risk, so `--print-plan` checks before it joins.
/// The first request is built as in a slot, with the longest text that each
/// reading, the note and the slot's own numbers can have. `None` for an AID
/// without committed sessions.
fn sizes(doc: &aid::AidDoc, system_prompt: &str, s: &Settings) -> Result<Option<Sizes>> {
    let (Some(session), Some(trace)) = (&doc.session, &doc.trace) else {
        return Ok(None);
    };
    let plan = trace.plan(&Address([0xff; 20])).context("aid.trace")?;
    let user = format!("{}\n\n{}", GuardContext::longest().line(), plan.longest());
    let user = native::neutral(&user, &session.tools.readings)?;
    let key = "k".repeat(doc.model.auth_header_value_length.unwrap_or(256) as usize);
    let messages = [ChatMessage::user(&user)];
    let (config, ..) = model_config(
        s,
        &doc.model,
        system_prompt,
        key,
        Path::new(""),
        Vec::new(),
        &user,
    )?;
    let first = ai_passport::request_len(&config, &messages, true)?;
    let room = s.notary.max_total_sent.saturating_sub(fetchloop::HOLD_ROOM);
    let worst = match &doc.fetch {
        Some(fetch) => fetch.worst_request(first, !session.tools.local.is_empty()),
        None => first,
    };
    ensure!(
        worst <= room,
        "this AID allows a request to the model of up to {worst} bytes, and the notary takes {room}: \
         the AID needs a lower allResultsBytes, resultBytes, maxCalls or maxSteps, or the notary a higher max_sent_kib"
    );
    let (request, page) = doc.fetch.as_ref().map_or((0, 0), |f| {
        (f.max_request_bytes as usize, f.max_response_bytes as usize)
    });
    ensure!(
        request <= room,
        "this AID allows a page request of {request} bytes, and the notary takes {room}"
    );
    // The room for a reply that `estimate_single_shot_capacity` makes: the head, then the usual
    // bytes per token and a fifth more, or the most that a token takes.
    let tokens = doc.model.max_tokens as usize;
    let usual = tokens * BYTES_PER_TOKEN as usize;
    let reply = ((2048 + usual.max(s.max_response_bytes as usize)) * 6 / 5)
        .max(2048 + tokens * MAX_BYTES_PER_TOKEN);
    let largest = reply.max(page);
    let room = s.notary.max_total_recv.saturating_sub(hold::MAX_REPLY);
    ensure!(
        largest <= room,
        "this AID allows a reply or page of about {largest} bytes, and the notary takes {room} \
         (max_recv_kib less {} for the hold request): the AID needs a lower max_tokens or \
         pageBytes, or [model] a lower max_response_kib",
        hold::MAX_REPLY
    );
    Ok(Some(Sizes {
        request: worst.max(request),
        reply: largest,
    }))
}

/// The checked `[market]`, if configured. Refuses a second price source.
fn market(s: &Settings, assets: &[Asset], traced: bool) -> Result<Option<Market>> {
    let Some(cfg) = &s.market else {
        return Ok(None);
    };
    if traced {
        bail!("[market] is host data and the AID has a trace section: the model would not see it; remove [market]");
    }
    if s.has_tool("coingecko") {
        bail!("[market] and the coingecko tool both set prices; remove coingecko from [tools] enabled");
    }
    Market::from_config(cfg, s.guard.rpc_url.as_deref(), assets).map(Some)
}

/// Refuse the public test notary unless explicitly allowed (spec v1.1 rule 9).
fn check_notary_policy(s: &Settings, aid: &Aid) -> Result<()> {
    if s.insecure_test_notary {
        warn!("--insecure-test-notary: accepting TLSNotary's public test key; anyone can forge such presentations");
        return Ok(());
    }
    if matches!(s.notary.mode, NotaryMode::Ephemeral) {
        bail!(
            "GUARD mode refuses the ephemeral notary (it signs with TLSNotary's public test key {TEST_NOTARY_PUBKEY}); \
             run a notary with your own key (`notary --signing-key ...`, notary mode remote/remote_non_tls) \
             or pass --insecure-test-notary for local tests"
        );
    }
    if aid
        .doc
        .notary_keys
        .iter()
        .any(|k| same_key(k, TEST_NOTARY_PUBKEY))
    {
        bail!("aid.notaryKeys lists TLSNotary's public test key; refusing without --insecure-test-notary");
    }
    Ok(())
}

/// The session label needs TLS to the notary: over plaintext an on-path
/// attacker can forward the host's signed SessionRequest first, run its own
/// session under the host's label and burn the slot (the host gets slashed).
fn check_session_transport(s: &Settings) -> Result<()> {
    if s.notary_session_label && matches!(s.notary.mode, NotaryMode::RemoteNonTLS) {
        if !s.allow_plaintext_notary {
            bail!(
                "the session label needs TLS to the notary ([notary] mode = \"remote\"): over plaintext \
                 an on-path attacker can replay the host's signed SessionRequest first, run its own session \
                 under the host's label and burn the slot (the host gets slashed); \
                 --allow-plaintext-notary allows it for local tests"
            );
        }
        warn!("--allow-plaintext-notary: session label over a PLAINTEXT notary connection (local tests only)");
    }
    Ok(())
}

/// The session time budget (spec v1.2 K): round age + session time <=
/// `--max-session-age`.
fn session_budget(s: &Settings) -> SessionBudget {
    SessionBudget {
        max_session_age: s.max_session_age,
        expected_session_secs: s.expected_session_secs,
    }
}

/// With the session label: refuse to start when the budget cannot hold (no
/// slot would be requested anyway; the prover checks again per slot).
fn check_session_budget(s: &Settings) -> Result<()> {
    if s.notary_session_label {
        let period = s.drand_chain.as_ref().map_or(QUICKNET_PERIOD, |c| c.period);
        session_budget(s).check(period)?;
    }
    Ok(())
}

/// The drand chain must not be the public local test beacon (anyone can
/// sign its rounds) unless `--allow-test-beacon` / `[notary]
/// allow_test_beacon` says so (tests and demos).
fn check_drand_chain(s: &Settings) -> Result<()> {
    if let Some(chain) = &s.drand_chain {
        chain.check_test_beacon(
            s.allow_test_beacon,
            "--allow-test-beacon ([notary] allow_test_beacon)",
        )?;
    }
    Ok(())
}

/// With the session label and a feed: the notary's actual round-age bound
/// (`drandMaxAgeSecs` on `/stats`, which an operator can raise with
/// `--drand-max-age-secs`) must fit the budget too. A feed that cannot be read
/// only warns (the default 2-period check above still holds).
async fn check_notary_round_age(s: &Settings) -> Result<()> {
    let (true, Some(feed)) = (s.notary_session_label, &s.notary_session_feed) else {
        return Ok(());
    };
    let url = format!("{}/stats", feed.trim_end_matches('/'));
    let stats: Result<serde_json::Value> = async {
        Ok(reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }
    .await;
    match stats.map(|v| v["drandMaxAgeSecs"].as_u64()) {
        Ok(Some(age)) => session_budget(s)
            .check_round_age(age)
            .with_context(|| format!("the notary's {url} reports drandMaxAgeSecs {age}")),
        Ok(None) => Ok(()),
        Err(e) => {
            warn!("GET {url}: {e:#}; the notary's drand round-age bound is not checked against the budget");
            Ok(())
        }
    }
}

/// Run GUARD mode for `settings.rounds` consecutive slots.
pub async fn run(s: &Settings, tools: &[Arc<dyn Tool>]) -> Result<Vec<PathBuf>> {
    let g = &s.guard;
    let aid_path = required(&g.aid, "aid")?.clone();
    let (aid, system_prompt) = load_aid(s).await?;
    let system_prompt = system_prompt.context("[guard] system_prompt is required for this AID")?;
    if let Some(session) = &aid.doc.session {
        let ours = *required(&g.chain_id, "chain_id")?;
        ensure!(
            session.chain_id == ours,
            "the AID is for chain {}, [guard] chain_id is {ours}",
            session.chain_id
        );
    }
    sizes(&aid.doc, &system_prompt, s)?;

    if !matches!(s.prover, ProverKind::TlsSingleShot) {
        bail!(
            "GUARD mode needs prover tls-single (one request per TLS session), got {:?}",
            s.prover
        );
    }
    check_notary_policy(s, &aid)?;
    if s.notary_session_label && matches!(s.notary.mode, NotaryMode::Ephemeral) {
        bail!(
            "the session label needs a remote notary run with --session-log, not the ephemeral one"
        );
    }
    check_session_transport(s)?;
    check_session_budget(s)?;
    check_drand_chain(s)?;
    check_notary_round_age(s).await?;
    // Session label v1.1: the host (the account's sessionHost) signs each
    // SessionRequest; without its key the notary refuses every session.
    let host_key = match s.notary_session_label {
        true => {
            let var = g.host_key_env.as_deref().unwrap_or(DEFAULT_HOST_KEY_ENV);
            let key = SessionSigner::from_env(var)
                .context("the session label needs the account's sessionHost key")?;
            info!("  session host {}", hex0x(&key.address));
            Some(Arc::new(key))
        }
        false => None,
    };
    let committed =
        Committed::from_settings(s, aid.doc.session.as_ref().map(|s| s.commitment)).await?;
    let host_key = host_key.or_else(|| committed.as_ref().map(|c| c.committer.operator.clone()));

    let model_id = match &s.model_id {
        Some(m) if m != &aid.doc.model.model => {
            bail!(
                "model '{m}' differs from aid.model.model '{}'",
                aid.doc.model.model
            )
        }
        _ => aid.doc.model.model.clone(),
    };
    if s.api_domain != aid.doc.model.server {
        bail!(
            "model API domain '{}' differs from aid.model.server '{}'",
            s.api_domain,
            aid.doc.model.server
        );
    }

    // With `trace.hostText = "none"` the permitted actions are listed in the
    // pinned system prompt: no menu, no portfolio, no assets.
    let fixed_prompt = aid
        .doc
        .trace
        .as_ref()
        .is_some_and(|t| t.host_text == HostText::None);
    let target = Address::parse(required(&g.target, "target")?)?;
    let account = Address::parse(required(&g.account, "account")?)?;
    let venue = Venue::from_config(g.venue.as_deref(), g.pool_fee, account)?;
    let signature = venue.signature();
    if !fixed_prompt && !aid.allows_call(&target, selector(signature)) {
        bail!(
            "aid.actions does not permit {signature} (selector {}) on target {}",
            hex0x(&selector(signature)),
            target.to_hex()
        );
    }

    let assets = s
        .assets
        .iter()
        .filter_map(|a| {
            a.address.as_ref().map(|addr| {
                Ok(Asset {
                    symbol: a.symbol.clone(),
                    address: Address::parse(addr)
                        .with_context(|| format!("asset {} address", a.symbol))?,
                    decimals: a.decimals,
                })
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if !fixed_prompt && assets.len() < 2 {
        bail!("GUARD mode needs at least two [[portfolio.assets]] with addresses");
    }

    let mut run = Run {
        s,
        host_key,
        committed,
        repoll_after: REPLY_TIMEOUT,
        aid_path,
        system_prompt,
        model_id,
        market: market(s, &assets, aid.doc.trace.is_some())?,
        assets,
        menu: MenuParams {
            target,
            venue,
            gas_limit: g.gas_limit.unwrap_or(200_000),
            fractions_bps: g.fractions_bps.clone().unwrap_or_else(|| vec![2500, 5000]),
            slippage_bps: g.slippage_bps.unwrap_or(100),
            policy: aid.swap_policy.clone(),
        },
        out_dir: g
            .out_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("guard-out")),
        trace: None,
        fixed_prompt,
        aid,
    };
    run.trace = trace_setup(s, &run.aid, &run.out_dir, run.host_key.clone())?;

    if !fixed_prompt {
        check_menu_params(&run.menu, &run.assets).context("checking the [guard] trade menu")?;
    }
    match &run.aid.swap_policy {
        _ if fixed_prompt => info!("  no host text: the actions are in the pinned system prompt"),
        Some(p) => info!(
            "  swap policy: {} token(s), maxFractionBps {}, maxSlippageBps {}",
            p.tokens.len(),
            p.max_fraction_bps,
            p.max_slippage_bps
        ),
        None => warn!("aid.actions.swapPolicy is absent: trade sizes are bounded only by [guard] fractions_bps / slippage_bps"),
    }
    info!(
        "GUARD mode: aid {} (aidHash {})",
        run.aid_path.display(),
        run.aid.hash_hex()
    );
    for t in &run.aid.doc.tools {
        info!("  AID tool {} (proof: {})", t.name, t.proof);
        if t.proof == "tee-proxy"
            && matches!(s.tool_mode, crate::tools::ToolAttestationMode::Direct)
        {
            warn!(
                "  AID declares {} via tee-proxy but tools run in direct mode",
                t.name
            );
        }
    }
    if run.aid.doc.notary_keys.is_empty() {
        warn!("aid.notaryKeys is empty: no attester will accept these presentations");
    }
    // Audit V7-6: an excuse for a failed delivery needs a plain sending key:
    // `[guard] delivery_address` if set, else the sessionHost key's address.
    let sender = match &g.delivery_address {
        Some(d) => Some((
            "[guard] delivery_address",
            Address::parse(d).context("[guard] delivery_address")?.0,
        )),
        None => run
            .host_key
            .as_ref()
            .map(|k| ("the sessionHost key", k.address)),
    };
    if let Some(url) = &g.rpc_url {
        check_chain_id(url, *required(&g.chain_id, "chain_id")?).await?;
        if let Some((who, addr)) = &sender {
            check_plain_sender(url, who, addr).await?;
        }
    } else if sender.is_some() {
        warn!(
            "without rpc_url the delivery key is not checked to be a plain key (DeliveryNotDirect)"
        );
    }

    let mut manifests = Vec::new();
    for i in 0..s.rounds {
        if i > 0 {
            if let Some(d) = s.round_delay {
                info!("Waiting {d:?} before the next slot...");
                tokio::time::sleep(d).await;
            }
        }
        let slot = match (g.slot, &g.rpc_url) {
            (Some(first), url) => {
                let slot = first + i as u64;
                if let Some(url) = url {
                    match fetch_next_slot(url, &account).await {
                        Ok(n) if n != slot => warn!(
                            "--slot {slot} differs from the account's nextSlot() {n}; the attester will refuse it online"
                        ),
                        Ok(_) => {}
                        Err(e) => warn!("could not read nextSlot(): {e:#}"),
                    }
                }
                slot
            }
            (None, Some(url)) => {
                let n = fetch_next_slot(url, &account).await?;
                info!("account nextSlot() = {n}");
                n
            }
            (None, None) => bail!(
                "GUARD mode needs rpc_url (slot from the account's nextSlot()) or an explicit --slot"
            ),
        };
        let done = run.slot(slot, tools).await;
        if done.is_err() {
            run.failed();
        }
        manifests.push(done?);
    }
    Ok(manifests)
}

/// [`Run::model_config`] for any run of this AID. `run` refuses a model other than the AID's.
fn model_config(
    s: &Settings,
    aid_model: &aid::AidModel,
    system_prompt: &str,
    api_key: String,
    proofs_dir: &Path,
    history: Vec<ChatMessage>,
    user: &str,
) -> Result<(ProveConfig, Vec<&'static str>, ApiShape)> {
    aid_model.check_key(&api_key)?;
    let provider = ai_passport::ApiProvider::builder()
        .kind(&s.model_provider)?
        .domain(s.api_domain.clone())
        .port(s.api_port)
        .api_key(api_key)
        .build()?;
    if provider.chat_endpoint() != aid_model.path {
        bail!(
            "provider '{}' posts to {} but aid.model.path is {} (set [model] provider)",
            provider.provider_name(),
            provider.chat_endpoint(),
            aid_model.path
        );
    }
    let shape = if provider.chat_endpoint() == "/v1/messages" {
        ApiShape::Anthropic
    } else {
        ApiShape::OpenAi
    };
    let auth_headers = provider.request_censor_headers().to_vec();
    // Native requests: the send capacity is the exact request ([`exact_send`]).
    let history_len = serde_json::to_string(&history)?.len();
    let mut config = ProveConfig::builder()
        .provider(provider)
        .model_id(aid_model.model.clone())
        .system_prompt(system_prompt.to_owned())
        .proofs_dir(proofs_dir.to_path_buf())
        .expected_exchanges(1u32)
        .max_tokens(aid_model.max_tokens)
        .temperature(aid_model.temperature.clone())
        .disclosure(Disclosure::AllButAuthHeader)
        .max_request_bytes(
            s.max_request_bytes
                .unwrap_or(0)
                .max((history_len + user.len() + system_prompt.len()) as u32 + 4096),
        )
        .max_response_bytes(
            s.max_response_bytes
                .max(aid_model.max_tokens.saturating_mul(BYTES_PER_TOKEN)),
        )
        .history(history)
        .build()?;
    config.native = aid_model.native.clone();
    Ok((config, auth_headers, shape))
}

impl Run<'_> {
    /// The notarised model call's configuration: one exchange, `history`
    /// (trace v2 loop steps: the conversation so far) then `user`, proofs
    /// written into `proofs_dir`.
    fn model_config(
        &self,
        proofs_dir: &Path,
        history: Vec<ChatMessage>,
        user: &str,
    ) -> Result<(ProveConfig, Vec<&'static str>, ApiShape)> {
        let api_key = std::env::var("MODEL_API_KEY").context("MODEL_API_KEY not set")?;
        model_config(
            self.s,
            &self.aid.doc.model,
            &self.system_prompt,
            api_key,
            proofs_dir,
            history,
            user,
        )
    }

    /// The GUARD session settings for `label` (None without a host key).
    fn guard_session(&self, label: SessionLabel, slot_dir: &Path) -> Option<GuardSession> {
        let s = self.s;
        Some(GuardSession {
            label,
            host_key: self.host_key.clone()?,
            start_dir: Some(slot_dir.to_path_buf()),
            allow_plaintext: s.allow_plaintext_notary,
            drand_chain: s.drand_chain.clone(),
            allow_test_beacon: s.allow_test_beacon,
            budget: session_budget(s),
            client_acks: s.client_acks.clone(),
            step: None,
        })
    }

    /// The tools of a session AID; empty for any other.
    fn tool_table(&self) -> &native::ToolTable {
        static NONE: std::sync::LazyLock<native::ToolTable> =
            std::sync::LazyLock::new(Default::default);
        self.aid.doc.session.as_ref().map_or(&NONE, |s| &s.tools)
    }

    async fn block(&self) -> Result<Block> {
        let g = &self.s.guard;
        match (g.block_number, &g.block_hash, g.block_timestamp, &g.rpc_url) {
            (Some(n), Some(h), Some(t), _) => Block::new(n, h, t),
            (_, _, _, Some(url)) => fetch_latest_block(url).await,
            _ => bail!("GUARD mode needs rpc_url or an offline block (block_number, block_hash, block_timestamp)"),
        }
    }

    async fn slot(&self, slot: u64, tools: &[Arc<dyn Tool>]) -> Result<PathBuf> {
        let s = self.s;
        let g = &s.guard;
        let aid_model = &self.aid.doc.model;
        let freshness = &self.aid.doc.freshness;
        let duty = match &self.committed {
            Some(c) => Some(c.duty(slot).await?),
            None => None,
        };
        let slot_dir = match &duty {
            Some(d) => committed::slot_dir(&self.out_dir, d),
            None => self.out_dir.join(format!("slot-{slot}")),
        };
        let manifest_path = slot_dir.join("manifest.json");
        if s.abandon_slot {
            // Decided or not: the outcome was not submitted and cannot be.
            return self.abandon(&slot_dir, &self.own_label(slot)?, true).await;
        }
        if let Some(p) = self.v4_preflight(&slot_dir, slot).await? {
            return Ok(p);
        }
        if manifest_path.exists() {
            if !s.force {
                bail!(
                    "{} exists: slot {slot} was already decided (submit it so nextSlot() advances; the attester accepts one outcome per slot; --force to overwrite)",
                    manifest_path.display()
                );
            }
            if duty.is_some() {
                bail!("--force: the steps of slot {slot} are committed to their connections; they cannot run again");
            }
            // v1.4: the slot's one signed request lives in the slot directory;
            // moving it aside would let this run sign a second (slashable).
            if s.client_acks.is_some()
                && slot_dir
                    .join(ai_passport::session_label::client_acks::request_file_name(
                        &self.own_label(slot)?,
                    ))
                    .exists()
            {
                bail!(
                    "--force: slot {slot} holds a signed v1.4 request; a second attempt for the slot is \
                     slashable (reportHostRecount). Submit the decided outcome, or abandon the slot"
                );
            }
            // Keep everything (the notary's SessionStart in particular: it is
            // evidence for reportAbort): move the old slot directory aside.
            let aside = self.out_dir.join(format!(
                "slot-{slot}.replaced-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()
            ));
            std::fs::rename(&slot_dir, &aside)
                .with_context(|| format!("moving {} aside", slot_dir.display()))?;
            warn!(
                "--force: the earlier slot {slot} output was moved to {}",
                aside.display()
            );
        }

        info!("═══ GUARD slot {slot} ═══");
        if self.aid.doc.fetch.is_some() && s.client_acks.is_some() {
            bail!("trace v2 (aid.fetch) does not run with v1.4 client acks: its steps are admitted by the v1.5 notary");
        }
        let pinned = match &self.trace {
            Some(t) => t.plan.pinned_context(&t.rpc_url).await?.map(|p| (t, p)),
            None => None,
        };
        let (block, not_before, deadline) = match pinned {
            Some((t, (number, time))) => {
                let deadline = time + freshness.max_decision_age_secs;
                if now() + MIN_PINNED_SECS_LEFT > deadline {
                    bail!(
                        "slot {slot}: too late to decide (deadline {deadline}), no session opened"
                    );
                }
                (fetch_block(&t.rpc_url, number).await?, time, deadline)
            }
            None => {
                let block = self.block().await?;
                let (not_before, deadline) =
                    plan_window(block.timestamp, now(), freshness, g.validity_secs)?;
                (block, not_before, deadline)
            }
        };
        if let Some(d) = &duty {
            if self.trace.is_none() {
                bail!(
                    "committed sessions need an AID with trace.context: the duty's block and time"
                );
            }
            committed::check_context(d, block.number, not_before, deadline)?;
        }
        // Audit A1 (recheck 2): whether the account proves its slots with SP1,
        // from the account itself, traced or not.
        let zk_slot = match &g.rpc_url {
            Some(url) => {
                let account = Address::parse(required(&g.account, "account")?)?;
                trace::account_uses_zk_slot(url, &account, &self.aid.hash, block.number)
                    .await
                    .with_context(|| format!("slot {slot}: the account's verifier"))?
            }
            // Offline block: no chain to read; a traced slot is checked below.
            None => false,
        };
        crate::guard::context::check_proving_room(now(), deadline, zk_slot, g.zk_proving_secs)
            .with_context(|| format!("slot {slot}"))?;
        let mut ctx = GuardContext::new(
            *required(&g.chain_id, "chain_id")?,
            required(&g.account, "account")?,
            required(&g.identity_registry, "identity_registry")?,
            required(&g.agent_id, "agent_id")?,
            self.aid.hash,
            slot,
            not_before,
            deadline,
            block,
        )?;

        // Portfolio + tools
        let mut portfolio = s.portfolio.load(&s.assets).await?;
        let market = match &self.market {
            Some(m) => Some(m.read(ctx.block.number).await?),
            None => None,
        };
        if let Some(m) = &market {
            m.apply(&mut portfolio);
        }
        let mut outputs = Vec::new();
        for tool in tools.iter().filter(|_| !self.fixed_prompt) {
            info!("  Fetching {}...", tool.name());
            let out = tool
                .fetch(&s.tool_mode, &portfolio)
                .await
                .with_context(|| format!("tool {}", tool.name()))?;
            apply_prices(&mut portfolio, &out);
            outputs.push(out);
        }
        for a in &self.assets {
            let price = portfolio.get(&a.symbol).map_or(0.0, |p| p.price_usd);
            portfolio.ensure_asset(&a.symbol, price);
        }
        let before = portfolio.clone();
        let candidates: Vec<Candidate> = match self.fixed_prompt {
            true => Vec::new(),
            false => build_menu(&portfolio, &self.assets, &self.menu)?
                .into_iter()
                .filter(|c| self.aid.allows_intent(&c.intent.target, &c.intent.data))
                .collect(),
        };
        // Trace v1: memory, reads at the pinned block, witness observations;
        // traceHead in the context line, the rendered block in the message.
        let prepared = match &self.trace {
            Some(t) => {
                let account = Address::parse(&ctx.account)?;
                let x = TraceInputs {
                    rpc_url: &t.rpc_url,
                    verifier: t.verifier,
                    chain_id: ctx.chain_id,
                    account,
                    slot,
                    aid_hash: self.aid.hash,
                    block: ctx.block.number,
                    not_before: ctx.not_before,
                    deadline: ctx.deadline,
                    store: &t.store,
                    witnesses: &t.witnesses,
                    logs_from_block: t.logs_from_block,
                    http: reqwest::Client::new(),
                    host_key: t.host_key.as_deref(),
                };
                let p = trace::prepare(&t.plan, &x)
                    .await
                    .with_context(|| format!("trace for slot {slot}"))?;
                // Audit A1: the window check above needs the proving time.
                if p.zk_slot && g.zk_proving_secs.is_none() {
                    bail!(
                        "slot {slot}: the account's verifier is a ZkSlotVerifier, so the slot needs an SP1 proof \
                         before its deadline; set [guard] zk_proving_secs to the proving time of the machine that \
                         proves (no session opened)"
                    );
                }
                ctx.input_commitment = hex0x(&p.trace_head);
                let bundle = p.bundle(ctx.chain_id, &account, slot, &self.aid.hash, &t.verifier);
                let path = p.write_bundle(&slot_dir, &bundle)?;
                info!(
                    "  trace head {} ({} steps), bundle {}",
                    ctx.input_commitment,
                    p.plan.steps.len(),
                    path.display()
                );
                Some(p)
            }
            None => None,
        };
        let user = match &prepared {
            Some(p) if self.fixed_prompt => {
                let extra = host_text_override(
                    std::env::var(HOST_TEXT_OVERRIDE_ENV).ok().as_deref(),
                    s.insecure_test_notary,
                );
                format!("{}\n\n{}{extra}", ctx.line(), p.rendered)
            }
            Some(p) => {
                build_traced_user_message(&ctx, &p.rendered, p.max_memory_bytes, &candidates)
            }
            None => build_user_message(&ctx, market.as_ref(), &outputs, &candidates),
        };
        // Trace v2: how to call fetches and tools. Native tool calls: the tool definitions say
        // it, and the first message uses neutral labels.
        let native = aid_model.native.is_some();
        let user = match &self.aid.doc.fetch {
            _ if native => native::neutral(&user, &self.tool_table().readings)?,
            Some(f) if !self.fixed_prompt => format!(
                "{}\n\n{}",
                user.trim_end(),
                fetchloop::loop_instructions(f, &fetchloop::loop_tools(&self.aid.doc.tools)?)
            ),
            _ => user,
        };
        info!(
            "  {} candidate actions, request message {} bytes",
            candidates.len(),
            user.len()
        );

        if let (Some(duty), Some(p)) = (&duty, &prepared) {
            // An old note can still be in the request when the limit is 0.
            self.start_run_file(duty, &slot_dir, &user, &p.memory, p.max_memory_bytes > 0);
        }

        // Prove the model call
        let (mut config, auth_headers, shape) = self.model_config(&slot_dir, Vec::new(), &user)?;
        let reply = Arc::new(Mutex::new(None));
        let source = OneShot {
            message: Some(ChatMessage::user(&user)),
            reply: reply.clone(),
        };
        // Session label v1: the notary admits only the first session started
        // for (chainId, account, slot), and signs that it started.
        let own_label = SessionLabel {
            chain_id: ctx.chain_id,
            account: Address::parse(&ctx.account)?.0,
            slot,
        };
        let label = match s.notary_session_label {
            true => Some(
                label_override(
                    std::env::var(LABEL_OVERRIDE_ENV).ok().as_deref(),
                    s.insecure_test_notary,
                )?
                .unwrap_or(own_label),
            ),
            false => None,
        };
        let prover = match label.and_then(|l| self.guard_session(l, &slot_dir)) {
            Some(g) => {
                info!("  session label {}", g.label);
                let mut notary = s.notary.clone();
                notary.guard_session = Some(g);
                AgentProver::TlsSingleShot(TlsSingleShotProver::new(notary))
            }
            None => match (&self.committed, &duty) {
                (Some(c), Some(duty)) => {
                    let mut notary = s.notary.clone();
                    notary.commit = Some(c.session(duty, 0, &slot_dir)?);
                    AgentProver::TlsSingleShot(TlsSingleShotProver::new(notary))
                }
                _ => crate::build_prover(s)?,
            },
        };
        if let AgentProver::TlsSingleShot(p) = &prover {
            exact_send(
                &mut config,
                &[ChatMessage::user(&user)],
                p.notary.commit.is_some(),
            )?;
            // No input the AID allows may take a later request past the notary's limit: the slot
            // would be void, and a page author could cause it. [`check_sizes`] checks the longest
            // first request before the host joins; here it is known exactly.
            if let (Some(first), Some(fetch)) = (config.send_bytes, &self.aid.doc.fetch) {
                let worst = fetch.worst_request(first, !self.tool_table().local.is_empty());
                let room = p.notary.max_total_sent.saturating_sub(fetchloop::HOLD_ROOM);
                anyhow::ensure!(
                    worst <= room,
                    "this AID allows a request of up to {worst} bytes, over the {room} the notary \
                     takes (max_sent_kib less {} for the hold request): lower fetch.maxResultBytes \
                     or fetch.maxFetchesPerSlot, or raise [notary] max_sent_kib",
                    fetchloop::HOLD_ROOM
                );
            }
        }
        let t_model = std::time::Instant::now();
        let presentations = match with_input_source(source, prover.run(&config)).await {
            Ok(p) => p,
            Err(e) => {
                match (label, &self.host_key, &s.client_acks) {
                    (Some(label), Some(hk), None) => {
                        self.after_failed_session(&slot_dir, &label, &hk.address, &e)
                            .await
                    }
                    (Some(label), Some(_), Some(c)) if c.reuse.is_none() => {
                        self.after_failed_client_acks(&slot_dir, &label, &e).await
                    }
                    _ => {}
                }
                return Err(e);
            }
        };
        let model_notary_ms = t_model.elapsed().as_millis() as u64;
        let reply = reply
            .lock()
            .unwrap()
            .take()
            .context("the model returned no reply")?;
        let [presentation] = presentations.as_slice() else {
            bail!(
                "expected one presentation for slot {slot}, got {}",
                presentations.len()
            );
        };

        // Re-check the presentation the way the attester will (spec v1.1 rules 2, 3, 5, 7).
        let mut problems = Vec::new();
        let mut summary = inspect_presentation(presentation)
            .with_context(|| format!("checking {}", presentation.display()))?;
        if self.committed.is_some() {
            problems.extend(committed::take_value(&slot_dir, 0, &mut summary));
        }
        fetchloop::append_model_call(&slot_dir, 0, &reply, &summary.recv);
        let mut end = self.model_replied(0, &summary.recv);
        let notary_key = hex0x(&summary.notary_key);
        if !self
            .aid
            .doc
            .notary_keys
            .iter()
            .any(|k| same_key(k, &notary_key))
        {
            problems.push(format!("notary key {notary_key} is not in aid.notaryKeys"));
        }
        if same_key(&notary_key, TEST_NOTARY_PUBKEY) && !s.insecure_test_notary {
            problems.push("presentation is signed by TLSNotary's public test key".into());
        }
        if summary.server_name != aid_model.server {
            problems.push(format!(
                "presentation server {} is not aid.model.server {}",
                summary.server_name, aid_model.server
            ));
        }
        problems.extend(presentation_problems(
            &summary,
            &auth_headers,
            &aid_model.path,
            shape,
            aid_model,
            &self.system_prompt,
            &user,
        ));
        problems.extend(check_session_time(&ctx, summary.time, freshness));
        let native0 = match native {
            true => Some(committed::finished_native(
                &reply,
                &summary.recv,
                self.tool_table(),
            )?),
            false => None,
        };
        let reply = match (&native0, &self.committed) {
            (Some(read), _) => read.text.clone(),
            (None, Some(_)) => committed::finished_reply(reply, &summary.recv)?,
            (None, None) => reply,
        };
        // v1.4: the host's ack bundle instead of a notary SessionStart.
        let client_acks = match (label, &s.client_acks) {
            (Some(label), Some(_)) => {
                let host = self.host_key.as_ref().context("host key")?.address;
                let c = check_client_acks(
                    &slot_dir,
                    &label,
                    &host,
                    &summary,
                    s.drand_chain.as_ref(),
                    s.allow_test_beacon,
                    s.max_session_age,
                )?;
                problems.extend(c.problems.iter().cloned());
                if label != own_label {
                    problems.push(format!(
                        "session label {label} is not this slot's ({own_label}): an attester refuses it"
                    ));
                }
                Some(c)
            }
            _ => None,
        };
        let session_start = match label.filter(|_| s.client_acks.is_none()) {
            Some(label) => {
                let host = self.host_key.as_ref().context("host key")?.address;
                // The prover saved it on admission; if that failed, the feed has it.
                if !slot_dir.join(label.session_start_file()).exists() {
                    warn!("  no saved SessionStart for {label}: asking the notary's feed");
                    self.fetch_start(&slot_dir, &label, &host)
                        .await?
                        .with_context(|| format!("the notary's feed has no start for {label}"))?;
                }
                let checked = check_session_start(
                    &slot_dir,
                    &label,
                    &host,
                    &summary,
                    s.drand_chain.as_ref(),
                    s.allow_test_beacon,
                    s.max_session_age,
                )?;
                problems.extend(checked.problems.iter().cloned());
                if label != own_label {
                    problems.push(format!(
                        "session label {label} is not this slot's ({own_label}): an attester refuses it"
                    ));
                }
                Some(checked)
            }
            None => None,
        };

        // Trace v2: the loop of notarised model calls, fetches and local
        // tools, until a reply carries the ```guard block.
        let mut presentations = presentations.clone();
        let mut reply = reply;
        let t_loop = std::time::Instant::now();
        let looped = match (&self.aid.doc.fetch, &prepared, &self.trace) {
            (Some(_), Some(p), Some(t)) => {
                let p0 = presentations[0].clone();
                let out = self
                    .run_loop(fetchloop::LoopInput {
                        slot_dir: &slot_dir,
                        ctx: &ctx,
                        duty: duty.as_ref(),
                        label,
                        start: session_start.as_ref().map(|c| c.start.clone()),
                        user0: &user,
                        reply0: reply.clone(),
                        native0: native0.clone(),
                        presentation0: &p0,
                        summary0: &summary,
                        model_ms0: model_notary_ms,
                        prefix_steps: p.plan.steps.len() as u32,
                        block: p.block,
                        rpc_url: &t.rpc_url,
                    })
                    .await
                    .with_context(|| format!("trace v2 loop of slot {slot}"))?;
                problems.extend(out.problems.iter().cloned());
                reply = out.reply.clone();
                end = out.end.clone().or(end);
                presentations.extend(out.presentations.iter().skip(1).cloned());
                let root = fetchloop::trace_root(&p.trace_head, &out.steps);
                Some((out, root))
            }
            (Some(_), _, _) => bail!("aid.fetch (trace v2) needs the trace setup"),
            _ => None,
        };
        let loop_ms = t_loop.elapsed().as_millis() as u64;

        // Trace v1: memory written by the reply and the outcome's commitment
        // (v2: over the loop's traceRoot).
        let trace_outcome = |memory: Option<&str>| {
            prepared.as_ref().map(|p| {
                TraceOutcome::from_reply(
                    looped.as_ref().map_or(&p.trace_head, |(_, root)| root),
                    &p.mem_root_prev,
                    memory,
                    // The slot program knows only the fixed limit. The contract drops a note over
                    // the account's own limit, and the answer still counts.
                    match self.committed {
                        Some(_) => trace::MAX_MEMORY_BYTES,
                        None => p.max_memory_bytes,
                    },
                )
            })
        };
        // Decode and check the envelope
        let decision = match looped.as_ref().and_then(|(lo, _)| lo.void.as_ref()) {
            Some(why) => Err(anyhow::anyhow!("{why}")),
            None => Envelope::from_reply_with_memory(&reply, prepared.is_some())
                .with_context(|| format!("model reply for slot {slot}:\n{reply}")),
        }
        .map(|(envelope, text, memory)| (envelope, text, trace_outcome(memory.as_deref())));
        // Committed sessions: a whole reply without a valid decision is an
        // outcome too, the void slot. It takes no action and writes no memory.
        let (envelope, block_text, traced) = match (decision, &self.committed) {
            (Ok((_, _, Some(o))), Some(_)) if !o.problems.is_empty() => {
                committed::log_void(&ctx, &o.problems.join("; "));
                (None, String::new(), trace_outcome(None))
            }
            (Err(e), Some(_)) => {
                committed::log_void(&ctx, &format!("{e:#}"));
                (None, String::new(), trace_outcome(None))
            }
            (decision, _) => {
                let (envelope, text, traced) = decision?;
                (Some(envelope), text, traced)
            }
        };
        let void = envelope.is_none();
        let full = looped.as_ref().is_some_and(|(lo, _)| {
            lo.void
                .as_ref()
                .is_some_and(|v| v.contains(fetchloop::NO_ROOM))
        });
        let why_void = void.then_some(match full {
            true => run_file::NO_ROOM,
            false => run_file::NO_DECISION,
        });
        if let (None, Some(p), Some(t), Some(_)) =
            (&looped, &prepared, &self.trace, &self.committed)
        {
            let account = Address::parse(&ctx.account)?;
            let mut b = p.bundle(ctx.chain_id, &account, slot, &self.aid.hash, &t.verifier);
            b["void"] = json!(void);
            p.write_bundle(&slot_dir, &b)?;
        }
        if let (Some((lo, root)), Some(p), Some(t)) = (&looped, &prepared, &self.trace) {
            let account = Address::parse(&ctx.account)?;
            let mut b = p.bundle(ctx.chain_id, &account, slot, &self.aid.hash, &t.verifier);
            if self.committed.is_some() {
                b["void"] = json!(void);
            }
            b["version"] = json!(fetchloop::LOOP_VERSION);
            b["loop"] = json!(lo
                .steps
                .iter()
                .map(fetchloop::bundle_entry)
                .collect::<Vec<_>>());
            b["traceRoot"] = json!(hex0x(root));
            let path = p.write_bundle(&slot_dir, &b)?;
            info!(
                "  trace root {} ({} loop steps), bundle {}",
                hex0x(root),
                lo.steps.len(),
                path.display()
            );
        }
        if let Some(o) = &traced {
            problems.extend(o.problems.iter().cloned());
        }
        let chosen: Option<&Candidate> = envelope
            .as_ref()
            .and_then(Envelope::intent)
            .and_then(|i| candidates.iter().find(|c| &c.intent == i));
        if let Some(intent) = envelope.as_ref().and_then(Envelope::intent) {
            if !self.aid.allows_intent(&intent.target, &intent.data) {
                problems.push(format!(
                    "intent (target {}, data {}..) is not permitted by aid.actions",
                    intent.target,
                    &intent.data[..intent.data.len().min(10)]
                ));
            }
            if chosen.is_none() && !self.fixed_prompt {
                problems.push("intent is not one of the offered candidates".to_string());
            }
            if chosen.is_some_and(|c| c.min_out == "0") {
                problems.push("intent swaps with minOut = 0".to_string());
            }
        }
        let accepted = problems.is_empty();

        // Apply to the simulated portfolio
        let mut after = before.clone();
        if let (Some(c), true, true) = (chosen, accepted, s.portfolio.is_simulated()) {
            let price_in = before.get(&c.token_in).map_or(0.0, |p| p.price_usd);
            let decimals = self
                .assets
                .iter()
                .find(|a| a.symbol == c.token_in)
                .map_or(18, |a| a.decimals);
            let usd = c.amount_in.parse::<f64>()? / 10f64.powi(decimals as i32) * price_in;
            after.execute_swap(&c.token_in, &c.token_out, usd)?;
            s.portfolio.save(&after)?;
        }

        let rel = |p: &Path| p.strip_prefix(&slot_dir).unwrap_or(p).display().to_string();
        let manifest = json!({
            "version": MANIFEST_VERSION,
            "slot": slot,
            "accepted": accepted,
            "problems": problems,
            "guardContextLine": ctx.line(),
            "context": ctx,
            "aid": {
                "path": self.aid_path.display().to_string(),
                "aidHash": self.aid.hash_hex(),
                "name": self.aid.doc.name,
                "notaryKeys": self.aid.doc.notary_keys,
                "freshness": {
                    "maxStalenessSecs": freshness.max_staleness_secs,
                    "maxDecisionAgeSecs": freshness.max_decision_age_secs,
                },
            },
            "model": {
                "server": self.s.api_domain, "port": self.s.api_port, "path": aid_model.path,
                "model": self.model_id, "temperature": aid_model.temperature, "maxTokens": aid_model.max_tokens,
            },
            "systemPromptSha256": sha256_hex(self.system_prompt.as_bytes()),
            "prover": format!("{:?}", s.prover),
            "notary": {
                "key": notary_key,
                "signatureAlg": summary.signature_alg,
                "sessionTime": summary.time,
                "insecureTestNotary": s.insecure_test_notary,
            },
            // Notary-signed EIP-712 SessionStart (session label v1): what a
            // watcher passes to reportAbort(slot, startedAt, signature) if
            // this outcome never lands on-chain.
            // v1.2: the notary's drand round and nonce, the TLS client random
            // derived from them (it is in the presentation's server identity
            // proof), and the notary's finishedAt (guard.session.v2).
            "sessionStart": session_start.as_ref().map(|c| {
                let st = &c.start;
                let e = st.entropy.as_ref();
                json!({
                    "chainId": st.started.label.chain_id,
                    "account": hex0x(&st.started.label.account),
                    "slot": st.started.label.slot,
                    "host": hex0x(&st.started.host),
                    "startedAt": st.started.started_at,
                    "signature": st.signature,
                    "notary": st.notary,
                    "file": st.label().session_start_file(),
                    "drandRound": e.map(|e| e.drand_round),
                    "drandSignature": e.map(|e| hex0x(&e.drand_signature)),
                    "nonce": e.map(|e| hex0x(&e.nonce)),
                    "clientRandom": e.map(|e| hex0x(&e.client_random)),
                    "finishedAt": c.ext.map(|x| x.finished_at),
                    "roundTime": c.round_time,
                    "drandChain": s.drand_chain.as_ref().map(|i| i.hash.clone()),
                    // v1.3: the witness quorum (acks, digest, SessionStartV3
                    // signature) and the tool seed (drand signature, nonce
                    // and the witnesses' shares; v1.2's without witnesses).
                    "witnessed": st.witnessed.as_ref().map(|w| json!({
                        "witnesses": w.witnesses.iter().map(|a| hex0x(&a.witness)).collect::<Vec<_>>(),
                        "witnessDigest": hex0x(&w.witness_digest),
                        "signatureV3": w.signature_v3,
                    })),
                    "toolSeed": st.tool_seed().ok().map(|x| hex0x(&x)),
                })
            }),
            // v1.4: the host's ack bundle (what the attesters check, and the
            // evidence for reportClientAckAbort if this outcome never lands).
            "clientAcks": client_acks.as_ref().map(|c| json!({
                "file": ClientAckBundle::file_name(&c.bundle.request.label()),
                "attemptNonce": hex0x(&c.bundle.request.attempt_nonce),
                "targets": c.bundle.request.targets.iter().map(|t| hex0x(t)).collect::<Vec<_>>(),
                "drandRound": c.bundle.request.drand_round,
                "issuedAt": c.bundle.request.issued_at,
                "ackDigest": hex0x(&c.bundle.ack_digest),
                "clientRandom": hex0x(&c.bundle.client_random),
                "roundTime": c.round_time,
            })),
            "presentations": presentations.iter().map(|p| rel(p)).collect::<Vec<_>>(),
            "guardBlock": block_text,
            "envelope": envelope,
            "chosenCandidate": chosen.map(|c| c.id.clone()),
            "candidates": candidates,
            "portfolioBefore": before,
            "portfolioAfter": after,
            "market": market,
            "usage": response_usage(&summary.recv),
            "modelReply": reply,
            "createdAt": now(),
        });
        let mut manifest = manifest;
        if self.committed.is_some() {
            manifest["void"] = json!(void);
        }
        if let (Some(p), Some(o), Some(t)) = (&prepared, &traced, &self.trace) {
            manifest["trace"] = json!({
                "version": trace::TRACE_VERSION,
                "traceVerifier": t.verifier.to_hex(),
                "planHash": hex0x(&p.plan.hash),
                "blockNumber": p.block,
                "traceHead": hex0x(&p.trace_head),
                "memRootPrev": hex0x(&p.mem_root_prev),
                "memoryWritten": o.memory_written,
                "newMemory": o.new_memory,
                "memRootNew": hex0x(&o.mem_root_new),
                "inputCommitment": hex0x(&o.input_commitment),
                "maxMemoryBytes": p.max_memory_bytes,
                "bundle": trace::BUNDLE_FILE,
                // Wall time per phase (ms): chain side of the trace (config, memory, chain.read steps),
                // the witnesses' /observe rounds, and the notarised model call (session start, MPC-TLS,
                // presentation).
                "timingsMs": {
                    "chain": p.chain_ms,
                    "observe": p.observe_ms,
                    "modelNotary": model_notary_ms,
                },
            });
            // Trace v2: the loop (per entry: kind, name, status, notary
            // step, wall time) and its root.
            if let Some((lo, root)) = &looped {
                manifest["trace"]["version"] = json!(fetchloop::LOOP_VERSION);
                manifest["trace"]["traceRoot"] = json!(hex0x(root));
                manifest["trace"]["loop"] = json!(lo
                    .steps
                    .iter()
                    .map(|st| json!({
                        "index": st.index,
                        "kind": fetchloop::kind_name(st.kind),
                        "name": st.name,
                        "status": st.result.as_ref().map(|_| if st.ok { "ok" } else { "error" }),
                        "result": st.result,
                        "step": st.notary_step,
                        "ms": st.record.get("ms"),
                        "usage": st.record.get("usage"),
                    }))
                    .collect::<Vec<_>>());
                manifest["trace"]["timingsMs"]["loop"] = json!(loop_ms);
            }
        }
        std::fs::create_dir_all(&slot_dir)?;
        std::fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
        if !accepted && client_acks.is_some() && label == Some(own_label) {
            // v1.4: a rejected outcome cannot be recorded; left open, the
            // complete attempt is reportable after abortGrace. Abandon it so
            // that nextSlot advances (the notary's receipt of this session
            // makes it slashable either way: reportAbandonedUse).
            if s.auto_abandon {
                warn!("  {own_label}: the outcome is rejected; abandoning the slot");
                if let Err(e) = self.abandon(&slot_dir, &own_label, true).await {
                    warn!("  {own_label}: abandoning failed: {e:#}");
                }
            } else {
                warn!("  {own_label}: rejected outcome NOT abandoned (--no-abandon)");
            }
        }
        self.ended(end, why_void, accepted);
        if !accepted {
            bail!(
                "slot {slot} rejected ({}): {}",
                manifest_path.display(),
                problems.join("; ")
            );
        }
        // Trace v1: keep the new memory text (content-addressed: it is used
        // only once the outcome lands and memoryRoot(account) points at it).
        if let (Some(o), Some(t)) = (&traced, &self.trace) {
            if let Some(m) = &o.new_memory {
                if let Some(p) = t.store.save(&Address::parse(&ctx.account)?, m)? {
                    info!(
                        "  memory for the next slot: {} (root {})",
                        p.display(),
                        hex0x(&o.mem_root_new)
                    );
                }
            }
        }
        info!(
            "  slot {slot}: {} -> {}",
            chosen.map_or_else(
                || match &envelope {
                    Some(Envelope::NoAction { reason, .. }) => format!("no action ({reason})"),
                    Some(Envelope::Intent { .. }) => "unmatched intent".into(),
                    None => "void".into(),
                },
                |c| format!("{} {}", c.id, c.description)
            ),
            manifest_path.display()
        );
        Ok(manifest_path)
    }
}

impl Run<'_> {
    /// After a failed run with a session label: say whether the slot was
    /// started (and so is burnt), and keep its SessionStart.
    /// - A refusal other than "slot already started" is definite: nothing
    ///   was started by this run.
    /// - "slot already started": the start may be OURS (an earlier run whose
    ///   reply was lost, or whose process died): fetch it from the feed.
    /// - Anything else (a dropped connection or a timeout around the GRD1
    ///   reply, a failure after admission) may have started the session: ask
    ///   the feed. "Not on the feed" is TENTATIVE: the notary may still be
    ///   inserting it. The notary never inserts later than ADMIT_DEADLINE
    ///   (20 s) after reading the preamble, so the agent re-polls once
    ///   REPLY_TIMEOUT (30 s) later, and only then says "not started".
    ///
    /// An admitted session that fails cannot be retried and becomes
    /// reportable after abortGrace (the host bond is slashed) unless the
    /// account's root calls skipSlots.
    async fn after_failed_session(
        &self,
        slot_dir: &Path,
        label: &SessionLabel,
        host: &[u8; 20],
        err: &anyhow::Error,
    ) {
        let text = format!("{err:#}");
        let refused = text.contains(&format!("notary refused GUARD session {label}"));
        if refused && !text.contains(session_label::ALREADY_STARTED) {
            return; // definite: not started by this run
        }
        let path = slot_dir.join(label.session_start_file());
        let found = if path.exists() {
            Some(path)
        } else {
            self.poll_feed(slot_dir, label, host, !refused).await
        };
        match found {
            Some(p) => warn!(
                "  session {label} was ADMITTED and then failed: the slot is burnt and cannot be retried. \
                 Keep {} (the notary-signed SessionStart). Once abortGrace has passed anyone can \
                 reportAbort it and the host bond is slashed, unless the account's root calls skipSlots.",
                p.display()
            ),
            None if refused => warn!(
                "  {label} was started, but its start is not on the feed (or the feed is not \
                 configured / not ours): check the notary's session feed"
            ),
            None => {}
        }
    }

    /// This slot's own label (no test override).
    fn own_label(&self, slot: u64) -> Result<SessionLabel> {
        let g = &self.s.guard;
        Ok(SessionLabel {
            chain_id: *required(&g.chain_id, "chain_id")?,
            account: Address::parse(required(&g.account, "account")?)?.0,
            slot,
        })
    }

    /// v1.4: abandon `label` (`client_acks::abandon_attempt`); returns the
    /// abandon file.
    async fn abandon(
        &self,
        slot_dir: &Path,
        label: &SessionLabel,
        held_complete: bool,
    ) -> Result<PathBuf> {
        use ai_passport::session_label::client_acks::{
            abandon_attempt, abandon_file_name, ClientAckClient,
        };
        let c = self
            .s
            .client_acks
            .as_ref()
            .context("abandoning a slot needs [notary] ack_mode = \"client\"")?;
        let hk = self.host_key.as_ref().context("the host key")?;
        let client = ClientAckClient::new(c.witnesses.clone(), c.timeout)?;
        let rpc = session_label::RpcChainView::new(&c.rpc_url)?;
        let rec = abandon_attempt(slot_dir, label, hk, &client, Some(&rpc), held_complete).await?;
        let p = slot_dir.join(abandon_file_name(label));
        warn!(
            "  {label} ABANDONED (abandonSlot {}): {} target(s) counted the attempt; record {}",
            rec.tx.as_deref().unwrap_or("not sent"),
            rec.counted_by.len(),
            p.display()
        );
        Ok(p)
    }

    /// v1.4, before running a slot: a slot this host already abandoned is
    /// not run; its saved `abandonSlot` is RESENT while `nextSlot == slot`
    /// (a lost, stuck or underfunded transaction would strand the slot). A
    /// saved complete bundle too old for the attesters' `--max-session-age`
    /// is abandoned instead of run (no outcome of it can be accepted).
    /// `Some(abandon file)` when the slot is not to be run.
    async fn v4_preflight(&self, slot_dir: &Path, slot: u64) -> Result<Option<PathBuf>> {
        use ai_passport::session_label::client_acks::{abandon_file_name, ClientAckBundle};
        let s = self.s;
        if s.client_acks.as_ref().is_none_or(|c| c.reuse.is_some()) || !s.notary_session_label {
            return Ok(None);
        }
        let label = self.own_label(slot)?;
        if slot_dir.join(abandon_file_name(&label)).exists() {
            return self.abandon(slot_dir, &label, true).await.map(Some);
        }
        if let Some(b) = ClientAckBundle::load(slot_dir, &label)? {
            let age = now().saturating_sub(b.request.issued_at);
            if age >= s.max_session_age {
                warn!(
                    "  {label}: the saved complete attempt is {age} s old (issuedAt {}), past the attesters' \
                     max session age ({} s): no outcome of it can be accepted",
                    b.request.issued_at, s.max_session_age
                );
                if !s.auto_abandon {
                    bail!("{label}: stale complete attempt NOT abandoned (--no-abandon)");
                }
                self.abandon(slot_dir, &label, true).await?;
                bail!("{label}: stale complete attempt abandoned");
            }
        }
        Ok(None)
    }

    /// v1.4, after a failed run: an incomplete attempt (the signed request
    /// saved, no complete bundle) is abandoned at once (never retried). A
    /// complete one whose client random the notary refused (already used,
    /// or no valid HostUse) is abandoned too: it can never run again. Any
    /// other failure of a complete attempt may be retried with the same
    /// bundle (a notary that already accepted its client random refuses the
    /// retry, which then abandons).
    async fn after_failed_client_acks(
        &self,
        slot_dir: &Path,
        label: &SessionLabel,
        err: &anyhow::Error,
    ) {
        use ai_passport::session_label::client_acks::{
            abandon_file_name, request_file_name, ClientAckBundle,
        };
        if slot_dir.join(ClientAckBundle::file_name(label)).exists() {
            let text = format!("{err:#}");
            let refused = text.contains("notary refused the client random")
                || text.contains(ai_passport::replay::REPLAYED);
            if !refused {
                warn!(
                    "  {label}: the attempt is complete and saved ({}); rerun to retry the notary session with \
                     the same acks (a notary that already accepted its client random refuses the retry: the \
                     agent then abandons the slot)",
                    ClientAckBundle::file_name(label)
                );
                return;
            }
            if !self.s.auto_abandon {
                warn!(
                    "  {label}: client random refused by the notary; NOT abandoned (--no-abandon)"
                );
                return;
            }
            warn!("  {label}: the notary refused the attempt's client random; abandoning the slot");
            if let Err(e) = self.abandon(slot_dir, label, true).await {
                warn!("  {label}: abandoning failed: {e:#}");
            }
            return;
        }
        if !slot_dir.join(request_file_name(label)).exists()
            || slot_dir.join(abandon_file_name(label)).exists()
        {
            return;
        }
        if !self.s.auto_abandon {
            warn!("  {label}: incomplete attempt NOT abandoned (--no-abandon)");
            return;
        }
        if let Err(e) = self.abandon(slot_dir, label, false).await {
            warn!("  {label}: abandoning the incomplete attempt failed: {e:#}");
        }
    }

    /// Look for `label`'s start on the feed (see [`poll_start`]).
    async fn poll_feed(
        &self,
        slot_dir: &Path,
        label: &SessionLabel,
        host: &[u8; 20],
        tentative: bool,
    ) -> Option<PathBuf> {
        self.s.notary_session_feed.as_ref()?;
        match poll_start(
            || self.fetch_start(slot_dir, label, host),
            tentative,
            self.repoll_after,
        )
        .await
        {
            Ok(Some(p)) => Some(p),
            Ok(None) => {
                if tentative {
                    info!("  the notary's feed has no start for {label}: the slot was not started");
                }
                None
            }
            Err(e) => {
                warn!(
                    "  could not tell whether {label} was started ({e:#}); check the notary's \
                     session feed before retrying"
                );
                None
            }
        }
    }

    /// Ask the notary's feed (`[notary] session_feed`) for `label`'s start;
    /// check it (label, host, signed by a key in aid.notaryKeys) and save it
    /// in `slot_dir`. `Ok(None)`: not started, or no feed configured.
    async fn fetch_start(
        &self,
        slot_dir: &Path,
        label: &SessionLabel,
        host: &[u8; 20],
    ) -> Result<Option<PathBuf>> {
        let Some(feed) = &self.s.notary_session_feed else {
            return Ok(None);
        };
        let url = format!(
            "{}/sessions/{}/{}/{}",
            feed.trim_end_matches('/'),
            label.chain_id,
            hex0x(&label.account),
            label.slot
        );
        let resp = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let start: SessionStart = resp
            .error_for_status()
            .with_context(|| format!("GET {url}"))?
            .json()
            .await
            .with_context(|| format!("decoding {url}"))?;
        if start.label() != *label || start.started.host != *host {
            bail!(
                "the feed's start {} is not ours ({label}, host {})",
                start.started,
                hex0x(host)
            );
        }
        if start.entropy.is_some() {
            start
                .checked_entropy()
                .context("the feed's start (clientRandom)")?;
        }
        let signer = start.recover_signer()?;
        let ours = self.aid.doc.notary_keys.iter().any(|k| {
            hex::decode(k.trim_start_matches("0x"))
                .ok()
                .and_then(|b| session_label::eth_address(&b).ok())
                == Some(signer)
        });
        if !ours {
            bail!(
                "the feed's start is signed by {}, not by a key in aid.notaryKeys",
                hex0x(&signer)
            );
        }
        let path = session_label::save_session_start(slot_dir, &start)?;
        info!(
            "  SessionStart for {label} fetched from the notary's feed: {}",
            path.display()
        );
        Ok(Some(path))
    }
}

/// Poll for a start with `fetch`. With `tentative` (the run may have been
/// admitted without hearing so), a miss is re-polled once after `wait`: the
/// notary inserts no later than ADMIT_DEADLINE after reading the preamble,
/// so after REPLY_TIMEOUT a miss is definite.
async fn poll_start<F, Fut>(
    mut fetch: F,
    tentative: bool,
    wait: std::time::Duration,
) -> Result<Option<PathBuf>>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Option<PathBuf>>>,
{
    if let Some(p) = fetch().await? {
        return Ok(Some(p));
    }
    if !tentative {
        return Ok(None);
    }
    info!(
        "  not on the notary's feed (yet): tentatively not started; re-polling in {} s",
        wait.as_secs()
    );
    tokio::time::sleep(wait).await;
    fetch().await
}

/// Adversarial testing only: `GUARD_HOST_TEXT_OVERRIDE=<text>` appends `<text>`
/// to the request although the AID says `trace.hostText = "none"`, i.e. what a
/// host with a patched binary could do to steer the model. Honoured only
/// together with `--insecure-test-notary`; an attester refuses the
/// presentation. Used by GUARD's arbitrator demo.
fn host_text_override(value: Option<&str>, insecure_test_notary: bool) -> String {
    match value {
        Some(t) if !t.is_empty() && insecure_test_notary => {
            warn!("  {HOST_TEXT_OVERRIDE_ENV}: adding host text to the request");
            format!("\n\n{t}")
        }
        Some(t) if !t.is_empty() => {
            warn!("  {HOST_TEXT_OVERRIDE_ENV} ignored: it is honoured only with --insecure-test-notary");
            String::new()
        }
        _ => String::new(),
    }
}

/// Adversarial testing only: `GUARD_SESSION_LABEL_OVERRIDE=<chainId>:<account>:<slot>`
/// makes the agent ask the notary for that label instead of its own, i.e. what
/// a host with a patched binary could do to get a second session for a slot
/// under a label nobody started yet. Honoured only together with
/// `--insecure-test-notary` (ignored, with a warning, otherwise). The agent
/// still flags the mismatch, and an attester refuses the presentation (its
/// label must equal the GUARD-CONTEXT's chainId, account and slot). Used by
/// GUARD's local demo.
fn label_override(value: Option<&str>, insecure_test_notary: bool) -> Result<Option<SessionLabel>> {
    match value {
        Some(v) if !v.is_empty() => {
            if !insecure_test_notary {
                warn!("  {LABEL_OVERRIDE_ENV} ignored: it is honoured only with --insecure-test-notary");
                return Ok(None);
            }
            let label: SessionLabel = v
                .parse()
                .with_context(|| format!("{LABEL_OVERRIDE_ENV}={v}"))?;
            warn!("  {LABEL_OVERRIDE_ENV}: asking the notary for {label}");
            Ok(Some(label))
        }
        _ => Ok(None),
    }
}

const LABEL_OVERRIDE_ENV: &str = "GUARD_SESSION_LABEL_OVERRIDE";
/// With `trace.context` the deadline is fixed by the chain: do not open a
/// session with less than this left to prove, attest and submit.
const MIN_PINNED_SECS_LEFT: u64 = 300;
const HOST_TEXT_OVERRIDE_ENV: &str = "GUARD_HOST_TEXT_OVERRIDE";
/// Default environment variable holding the sessionHost key (`[guard] host_key_env`).
pub const DEFAULT_HOST_KEY_ENV: &str = "GUARD_HOST_KEY";

/// What [`check_session_start`] found.
struct SessionCheck {
    start: SessionStart,
    /// The presentation's `guard.session.v2` (when exactly one).
    ext: Option<SessionExtension>,
    /// Time of the drand round (with a drand chain configured).
    round_time: Option<u64>,
    problems: Vec<String>,
}

/// The longest an admitted session may run, from its drand round's time to
/// the notary's finishedAt (spec v1.2 K: the attester's `--max-session-age`
/// default); `--max-session-age` / `[notary] max_session_age_secs` override it.
pub const MAX_SESSION_AGE_SECS: u64 = 60;

/// Read the SessionStart the prover saved and check it against the
/// presentation (spec v1.2 K, as an attester would): exactly one
/// `guard.session.v2` equal to ours (label, host, startedAt, drand round,
/// nonce), the TLS client random in the presentation's server identity proof
/// equal to the derivation, startedAt <= connection time <= finishedAt,
/// signed by the attestation's notary key; with `drand` also the drand
/// signature, roundTime(R) <= connection time and finishedAt - roundTime(R)
/// <= `max_age` (default [`MAX_SESSION_AGE_SECS`]), and `drand` must not be
/// the public local test beacon unless `allow_test_beacon`.
fn check_session_start(
    slot_dir: &Path,
    label: &SessionLabel,
    host: &[u8; 20],
    summary: &PresentationSummary,
    drand: Option<&ChainInfo>,
    allow_test_beacon: bool,
    max_age: u64,
) -> Result<SessionCheck> {
    let path = slot_dir.join(label.session_start_file());
    let start: SessionStart = serde_json::from_str(
        &std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?,
    )
    .with_context(|| format!("decoding {}", path.display()))?;
    let mut problems = Vec::new();
    if start.label() != *label {
        problems.push(format!(
            "SessionStart is for {}, not {label}",
            start.label()
        ));
    }
    if start.started.host != *host {
        problems.push(format!(
            "SessionStart is for host {}, not {}",
            hex0x(&start.started.host),
            hex0x(host)
        ));
    }
    let entropy = match start.checked_entropy() {
        Ok(e) => Some(*e),
        Err(e) => {
            problems.push(format!("{e:#}"));
            None
        }
    };
    if let Err(e) = start.checked_witnesses() {
        problems.push(format!("witness quorum: {e:#}"));
    }
    let ext = match summary.guard_sessions.as_slice() {
        [x] => Some(*x),
        v => {
            problems.push(format!(
                "presentation carries {} guard.session.v2 extensions, expected exactly one",
                v.len()
            ));
            None
        }
    };
    let mut round_time = None;
    if let (Some(x), Some(e)) = (&ext, &entropy) {
        if x.started != start.started
            || x.drand_round != e.drand_round
            || x.nonce != e.nonce
            || x.drand_signature != e.drand_signature
        {
            problems.push(format!(
                "presentation label {} (drand round {}) is not the SessionStart {} (drand round {})",
                x.started, x.drand_round, start.started, e.drand_round
            ));
        }
        match summary.client_random {
            Some(cr) if cr == x.client_random() => {}
            Some(cr) => problems.push(format!(
                "the TLS handshake's client random {} is not the session's {}",
                hex0x(&cr),
                hex0x(&x.client_random())
            )),
            None => {
                problems.push("presentation has no server identity proof (client random)".into())
            }
        }
        let t = summary.time;
        if !(x.started.started_at <= t && t <= x.finished_at) {
            problems.push(format!(
                "connection time {t} is not within startedAt {} .. finishedAt {}",
                x.started.started_at, x.finished_at
            ));
        }
        if let Some(chain) = drand {
            if chain.is_local_test_beacon() && !allow_test_beacon {
                problems.push(format!(
                    "drand chain {} is the public local test beacon: anyone can sign its rounds \
                     (--allow-test-beacon is for tests and demos only)",
                    chain.hash
                ));
            }
            match e.verify_drand(chain) {
                Ok(rt) => {
                    round_time = Some(rt);
                    if rt > t {
                        problems.push(format!(
                            "drand round {} (time {rt}) is after the connection time {t}",
                            e.drand_round
                        ));
                    }
                    if x.finished_at.saturating_sub(rt) > max_age {
                        problems.push(format!(
                            "session took {} s from drand round {} to finishedAt (max {max_age})",
                            x.finished_at.saturating_sub(rt),
                            e.drand_round
                        ));
                    }
                }
                Err(err) => problems.push(format!("drand round {}: {err:#}", e.drand_round)),
            }
        }
    }
    let signer = start.recover_signer()?;
    let notary = session_label::eth_address(&summary.notary_key)?;
    if signer != notary {
        problems.push(format!(
            "SessionStart signed by {}, not the attestation's notary {}",
            hex0x(&signer),
            hex0x(&notary)
        ));
    }
    Ok(SessionCheck {
        start,
        ext,
        round_time,
        problems,
    })
}

/// What [`check_client_acks`] found.
struct ClientAckCheck {
    bundle: ClientAckBundle,
    round_time: Option<u64>,
    problems: Vec<String>,
}

/// Session label v1.4: read the ack bundle the prover saved and check it
/// against the presentation as an attester would: label and host, every
/// target's count-1 ack with one attempt nonce, the client random recomputed
/// and equal to the TLS handshake's, no `guard.session` extension (a plain
/// notary adds none), and with `drand` the round's signature and
/// roundTime(R) <= connection time <= roundTime(R) + `max_age`.
fn check_client_acks(
    slot_dir: &Path,
    label: &SessionLabel,
    host: &[u8; 20],
    summary: &PresentationSummary,
    drand: Option<&ChainInfo>,
    allow_test_beacon: bool,
    max_age: u64,
) -> Result<ClientAckCheck> {
    let path = slot_dir.join(ClientAckBundle::file_name(label));
    let bundle: ClientAckBundle = serde_json::from_str(
        &std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?,
    )
    .with_context(|| format!("decoding {}", path.display()))?;
    let mut problems = Vec::new();
    if bundle.request.label() != *label || bundle.request.host != *host {
        problems.push(format!(
            "ack bundle is for {} host {}, not {label} host {}",
            bundle.request.label(),
            hex0x(&bundle.request.host),
            hex0x(host)
        ));
    }
    if let Err(e) = bundle.check_self() {
        problems.push(format!("ack bundle: {e:#}"));
    }
    if !summary.guard_sessions.is_empty() {
        problems.push("a v1.4 session carries a guard.session extension".into());
    }
    match summary.client_random {
        Some(cr) if cr == bundle.client_random => {}
        Some(cr) => problems.push(format!(
            "the TLS handshake's client random {} is not the acks' {}",
            hex0x(&cr),
            hex0x(&bundle.client_random)
        )),
        None => problems.push("presentation has no server identity proof (client random)".into()),
    }
    let mut round_time = None;
    if let Some(chain) = drand {
        if chain.is_local_test_beacon() && !allow_test_beacon {
            problems.push(format!(
                "drand chain {} is the public local test beacon (--allow-test-beacon: tests only)",
                chain.hash
            ));
        }
        match bundle.verify_drand(chain) {
            Ok(rt) => {
                round_time = Some(rt);
                let t = summary.time;
                if rt > t || t - rt > max_age {
                    problems.push(format!(
                        "connection time {t} is not within drand round time {rt} .. +{max_age} s"
                    ));
                }
            }
            Err(e) => problems.push(format!("drand round {}: {e:#}", bundle.request.drand_round)),
        }
    }
    Ok(ClientAckCheck {
        bundle,
        round_time,
        problems,
    })
}

/// Take prices from a price-feed tool output (`{"prices": [{"symbol", "price_usd"}]}`).
fn apply_prices(portfolio: &mut PortfolioState, out: &ToolOutput) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&out.data) else {
        return;
    };
    for p in v["prices"].as_array().into_iter().flatten() {
        if let (Some(sym), Some(price)) = (p["symbol"].as_str(), p["price_usd"].as_f64()) {
            portfolio.set_price(sym, price);
        }
    }
}

/// The first (and only) user message of a slot.
pub fn build_user_message(
    ctx: &GuardContext,
    market: Option<&MarketData>,
    outputs: &[ToolOutput],
    menu: &[Candidate],
) -> String {
    build_message(ctx, None, market, outputs, menu)
}

/// Trace v1: the user message with the rendered `GUARD-TRACE` block right
/// after the context line (one blank line before and after it), no host
/// tool data (the trace is the data), and the memory instructions.
pub fn build_traced_user_message(
    ctx: &GuardContext,
    rendered: &str,
    memory_max_bytes: u32,
    menu: &[Candidate],
) -> String {
    build_message(ctx, Some((rendered, memory_max_bytes)), None, &[], menu)
}

fn build_message(
    ctx: &GuardContext,
    trace: Option<(&str, u32)>,
    market: Option<&MarketData>,
    outputs: &[ToolOutput],
    menu: &[Candidate],
) -> String {
    let mut m = String::new();
    m.push_str(&ctx.line());
    m.push_str("\n\n");
    if let Some((block, _)) = trace {
        m.push_str(block);
        m.push_str("\n\n");
    }
    m.push_str(&format!(
        "Decide the action for slot {} (valid from {} until {}).\n\n",
        ctx.slot, ctx.not_before, ctx.deadline
    ));
    if let Some(market) = market {
        m.push_str(&market.prompt_section());
        m.push('\n');
    }
    for o in outputs {
        m.push_str(&format!("## {} data\n```json\n{}\n```\n\n", o.name, o.data));
    }
    m.push_str("## Permitted actions\n");
    if menu.is_empty() {
        m.push_str("(none this slot: answer with noAction)\n");
    }
    for c in menu {
        m.push_str(&format!("- {}: {}\n", c.id, c.description));
    }
    m.push_str(
        "\nTo take an action, copy the JSON of exactly one CANDIDATE line below, unchanged, into a single ```guard block. \
To do nothing, answer with a ```guard block containing {\"noAction\": true, \"reason\": \"<short reason>\"}. \
Write at most a few sentences of reasoning before the block and nothing after it.\n\n",
    );
    if let Some((_, max)) = trace {
        m.push_str(&format!(
            "Memory: the memory: line of the GUARD-TRACE block is the note you left in the previous slot. \
To leave a note for the next slot, add a \"memory\" string of at most {max} bytes (UTF-8) to the JSON in the guard block, \
next to \"intent\" or \"noAction\" (for example {{\"intent\": {{...}}, \"memory\": \"...\"}}); \
without it your memory stays as it is, and \"\" clears it.\n\n"
        ));
    }
    for c in menu {
        m.push_str(&format!("CANDIDATE {} {}\n", c.id, c.envelope_json()));
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::AgentArgs;
    use crate::config::AgentConfig;

    fn settings(args: AgentArgs, toml: &str) -> Settings {
        Settings::resolve(&args, &AgentConfig::parse(toml).unwrap(), None).unwrap()
    }

    #[test]
    fn refuses_the_test_notary_unless_insecure() {
        let aid = Aid::parse(include_str!("../../guard/aid.example.json")).unwrap();
        let eph = "[notary]\nmode = \"ephemeral\"\n";
        assert!(check_notary_policy(&settings(AgentArgs::default(), eph), &aid).is_err());
        let insecure = AgentArgs {
            insecure_test_notary: true,
            ..Default::default()
        };
        assert!(check_notary_policy(&settings(insecure, eph), &aid).is_ok());
        let remote = settings(AgentArgs::default(), "[notary]\nmode = \"remote\"\n");
        assert!(check_notary_policy(&remote, &aid).is_ok());
        let text = include_str!("../../guard/aid.example.json").replace(
            "0x<secp256k1 compressed pubkey hex of your notary>",
            TEST_NOTARY_PUBKEY,
        );
        assert!(check_notary_policy(&remote, &Aid::parse(&text).unwrap()).is_err());
    }

    #[test]
    fn a_provider_learns_before_it_joins_that_a_request_can_be_too_large() {
        let s = settings(AgentArgs::default(), "[notary]\nmode = \"remote\"\n");
        let check_sizes = |raw: &serde_json::Value| {
            let mut doc = Aid::parse(&raw.to_string()).unwrap().doc;
            doc.trace.as_mut().unwrap().set_asker(&Address([1; 20]));
            sizes(&doc, &doc.session.as_ref().unwrap().system_prompt, &s)
        };
        for (text, page) in [
            (guard_aid::examples::TRADING, "/tools/2/limits"),
            (guard_aid::examples::DAO, "/tools/1/limits"),
        ] {
            let check = |path: &str, new: serde_json::Value| {
                let mut raw: serde_json::Value = serde_json::from_str(text).unwrap();
                *raw.pointer_mut(path).unwrap() = new;
                if path.ends_with("/resultBytes") {
                    *raw.pointer_mut(&path.replace("/resultBytes", "/allResultsBytes"))
                        .unwrap() = json!(60_000);
                }
                check_sizes(&raw).map_err(|e| e.to_string())
            };
            check("/run/maxSteps", json!(7)).unwrap();
            for (path, new, why) in [
                ("/agent/models/0/max_tokens", json!(7400), "reply or page"),
                (
                    &*format!("{page}/pageBytes"),
                    json!(65_536),
                    "reply or page",
                ),
                (
                    &*format!("{page}/resultBytes"),
                    json!(20_000),
                    "a request to the model",
                ),
                (
                    &*format!("{page}/requestBytes"),
                    json!(70_000),
                    "a page request",
                ),
            ] {
                let e = check(path, new).unwrap_err();
                assert!(e.contains(why), "{path}: {e}");
            }
        }
        // A long member of the request counts too, and a reply at 16 bytes per token.
        let check = |path: &str, new: serde_json::Value| {
            let text = guard_aid::examples::DAO;
            let mut raw: serde_json::Value = serde_json::from_str(text).unwrap();
            *raw.pointer_mut(path).unwrap() = new;
            check_sizes(&raw)
        };
        check("/agent/models/0/model", json!("m".repeat(100))).unwrap();
        assert!(check("/agent/models/0/model", json!("m".repeat(5000))).is_err());
        let fits = (s.notary.max_total_recv - hold::MAX_REPLY - 2048) / MAX_BYTES_PER_TOKEN;
        check("/agent/models/0/max_tokens", json!(fits)).unwrap();
        assert!(check("/agent/models/0/max_tokens", json!(fits + 1)).is_err());
        // The trader's compute tool returns a value in one step, so its results count in full.
        let aid = Aid::parse(guard_aid::examples::TRADING).unwrap();
        assert!(!aid.doc.session.unwrap().tools.local.is_empty());
    }

    #[test]
    fn session_start_is_checked_against_the_presentation() {
        use ai_passport::session_label::drand::LOCAL_TEST_SECRET;
        use ai_passport::session_label::{
            save_session_start, LocalBeacon, SessionEntropy, StartedSession,
        };
        let dir = std::env::temp_dir().join(format!("guard-ss-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let label: SessionLabel = "31337:0x00000000000000000000000000000000000000a1:100"
            .parse()
            .unwrap();
        let host = SessionSigner::new(&[0x48; 32]).unwrap().address;
        let signer = SessionSigner::new(&[0x4e; 32]).unwrap();
        let t0 = 1_766_000_000;
        let started = StartedSession {
            label,
            host,
            started_at: t0,
        };
        let local = LocalBeacon::new(&LOCAL_TEST_SECRET, t0 - 30, 3).unwrap();
        let beacon = local
            .latest_at(t0)
            .unwrap()
            .verify(&local.info.verifier().unwrap())
            .unwrap();
        let entropy = SessionEntropy::new(&beacon, [7; 32], &started);
        let start = SessionStart {
            started,
            signature: hex0x(&signer.sign_start(&started).unwrap()),
            notary: hex0x(&signer.address),
            entropy: Some(entropy),
            witnessed: None,
        };
        save_session_start(&dir, &start).unwrap();
        let ext = start.extension_at(t0 + 20).unwrap();
        let mut summary = crate::guard::request::tests::summary("", 0..0);
        summary.notary_key = signer.public_key_sec1();
        summary.guard_sessions = vec![ext];
        summary.client_random = Some(entropy.client_random);
        summary.time = t0 + 2;
        let chain = Some(&local.info);
        let n = |s: &PresentationSummary, h: &[u8; 20], c: Option<&ChainInfo>| {
            check_session_start(&dir, &label, h, s, c, true, MAX_SESSION_AGE_SECS)
                .unwrap()
                .problems
        };
        let ok = check_session_start(
            &dir,
            &label,
            &host,
            &summary,
            chain,
            true,
            MAX_SESSION_AGE_SECS,
        )
        .unwrap();
        assert!(ok.problems.is_empty(), "{:?}", ok.problems);
        assert_eq!(ok.start.started.started_at, t0);
        // The same, but the public test beacon is not allowed.
        assert!(local.info.is_local_test_beacon());
        let p = check_session_start(
            &dir,
            &label,
            &host,
            &summary,
            chain,
            false,
            MAX_SESSION_AGE_SECS,
        )
        .unwrap()
        .problems;
        assert!(
            p.len() == 1 && p[0].contains("public local test beacon"),
            "{p:?}"
        );
        assert_eq!(
            ok.round_time,
            Some(local.info.round_time(entropy.drand_round))
        );
        // Another host than ours.
        assert_eq!(n(&summary, &[1; 20], chain).len(), 1);
        // The handshake used another client random.
        let mut s2 = summary.clone();
        s2.client_random = Some([9; 32]);
        let p = n(&s2, &host, chain);
        assert!(p.len() == 1 && p[0].contains("client random"), "{p:?}");
        // Connection outside startedAt..finishedAt.
        let mut s2 = summary.clone();
        s2.time = t0 + 21;
        assert_eq!(n(&s2, &host, chain).len(), 1);
        // A session that ran too long after its drand round.
        let mut s2 = summary.clone();
        s2.guard_sessions = vec![start.extension_at(t0 + MAX_SESSION_AGE_SECS + 1).unwrap()];
        let p = n(&s2, &host, chain);
        assert!(p.len() == 1 && p[0].contains("took"), "{p:?}");
        // ...accepted under a looser --max-session-age.
        assert!(check_session_start(
            &dir,
            &label,
            &host,
            &s2,
            chain,
            true,
            MAX_SESSION_AGE_SECS + 1
        )
        .unwrap()
        .problems
        .is_empty());
        // Without a drand chain, that is not checked.
        assert!(n(&s2, &host, None).is_empty());
        // A drand chain of another key: the round does not verify.
        let other = LocalBeacon::new(&[0x55; 32], t0 - 30, 3).unwrap();
        let p = n(&summary, &host, Some(&other.info));
        assert!(p.len() == 1 && p[0].contains("drand"), "{p:?}");
        // Wrong startedAt in the attestation; another notary key and no label.
        let mut s2 = summary.clone();
        let mut x = ext;
        x.started.started_at += 1;
        s2.guard_sessions = vec![x];
        assert!(!n(&s2, &host, chain).is_empty());
        s2.guard_sessions = vec![];
        s2.notary_key = SessionSigner::new(&[0x11; 32]).unwrap().public_key_sec1();
        assert_eq!(n(&s2, &host, chain).len(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Round-3 M-1: "not on the feed" right after a failure is tentative;
    /// the agent re-polls once after the reply timeout.
    #[tokio::test(start_paused = true)]
    async fn feed_miss_is_tentative_until_the_reply_timeout() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let late = || async {
            // Not there on the first poll, there on the second.
            Ok(match calls.fetch_add(1, Ordering::SeqCst) {
                0 => None,
                _ => Some(PathBuf::from("start.json")),
            })
        };
        let t = tokio::time::Instant::now();
        let r = poll_start(late, true, REPLY_TIMEOUT).await.unwrap();
        assert_eq!(r, Some(PathBuf::from("start.json")));
        assert_eq!(t.elapsed(), REPLY_TIMEOUT);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // A definite refusal ("slot already started"): one look, no wait.
        calls.store(0, Ordering::SeqCst);
        let t = tokio::time::Instant::now();
        assert_eq!(poll_start(late, false, REPLY_TIMEOUT).await.unwrap(), None);
        assert_eq!(t.elapsed(), std::time::Duration::ZERO);
        // Never there: None after the second poll.
        let never = || async { Ok(None) };
        assert_eq!(poll_start(never, true, REPLY_TIMEOUT).await.unwrap(), None);
    }

    #[test]
    fn traced_message_has_the_block_after_the_context_line() {
        use crate::guard::context::Block;
        let block = Block::new(
            7,
            "0x1111111111111111111111111111111111111111111111111111111111111111",
            1_700_000_000,
        )
        .unwrap();
        let mut ctx = GuardContext::new(
            31337,
            "0x00000000000000000000000000000000000000aa",
            "0x00000000000000000000000000000000000000bb",
            "1",
            [0x22; 32],
            4,
            1_700_000_000,
            1_700_000_600,
            block,
        )
        .unwrap();
        let out = ToolOutput {
            name: "coingecko".into(),
            data: "{}".into(),
            fetch_time_ms: 0,
        };
        let plain = build_user_message(&ctx, None, std::slice::from_ref(&out), &[]);
        assert!(plain.contains("## coingecko data"));
        assert!(!plain.contains("GUARD-TRACE") && !plain.contains("\"memory\""));
        ctx.input_commitment = hex0x(&[0x33; 32]);
        let rendered = "GUARD-TRACE-BEGIN v1\nmemory: \"\"\nstep 1 p = 1.000000\nGUARD-TRACE-END";
        let m = build_traced_user_message(&ctx, rendered, 1024, &[]);
        assert!(m.starts_with(&format!(
            "{}\n\n{rendered}\n\nDecide the action for slot 4",
            ctx.line()
        )));
        assert!(ctx.line().ends_with(&format!(
            "blockNumber=7 inputCommitment={}",
            hex0x(&[0x33; 32])
        )));
        assert_eq!(m.matches("GUARD-TRACE-BEGIN v1").count(), 1);
        assert!(!m.contains("## coingecko data"));
        assert!(m.contains("\"memory\" string of at most 1024 bytes"));
    }

    #[test]
    fn label_override_needs_the_insecure_test_notary_flag() {
        let v = Some("1:0x00000000000000000000000000000000000000a1:2");
        assert_eq!(label_override(v, false).unwrap(), None);
        assert_eq!(label_override(v, true).unwrap().map(|l| l.slot), Some(2));
        assert_eq!(label_override(None, true).unwrap(), None);
        assert_eq!(label_override(Some(""), true).unwrap(), None);
        assert!(label_override(Some("x"), true).is_err());
    }

    #[test]
    fn session_budget_is_checked_before_any_slot() {
        let toml = "mode = \"guard\"\n[notary]\nmode = \"remote\"\nsession_label = true\n\
                    [prover]\nkind = \"tls-single\"\n";
        // Defaults: 2 quicknet periods (6 s) + 20 s <= 60 s.
        let s = settings(AgentArgs::default(), toml);
        assert_eq!((s.max_session_age, s.expected_session_secs), (60, 20));
        check_session_budget(&s).unwrap();
        // A cross-continent estimate does not fit the attesters' 60 s.
        let slow = AgentArgs {
            expected_session_secs: Some(65),
            ..Default::default()
        };
        let e = check_session_budget(&settings(slow, toml)).unwrap_err();
        assert!(
            format!("{e:#}").contains("not requesting the slot"),
            "{e:#}"
        );
        // The config key, and a matching --max-session-age.
        let toml3 = "mode = \"guard\"\n[notary]\nmode = \"remote\"\nsession_label = true\n\
                     expected_session_secs = 50\nmax_session_age_secs = 56\n\
                     [prover]\nkind = \"tls-single\"\n";
        check_session_budget(&settings(AgentArgs::default(), toml3)).unwrap();
        // Without the session label nothing is requested: no budget.
        let off =
            "mode = \"guard\"\n[notary]\nmode = \"remote\"\n[prover]\nkind = \"tls-single\"\n";
        let slow = AgentArgs {
            expected_session_secs: Some(65),
            ..Default::default()
        };
        check_session_budget(&settings(slow, off)).unwrap();
    }

    #[test]
    fn test_beacon_needs_its_own_flag() {
        let dir = std::env::temp_dir().join(format!("guard-test-beacon-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let info = dir.join("drand.json");
        let local = ai_passport::session_label::LocalBeacon::new(
            &ai_passport::session_label::drand::LOCAL_TEST_SECRET,
            1,
            3,
        )
        .unwrap();
        std::fs::write(&info, serde_json::to_string(&local.info).unwrap()).unwrap();
        let toml = format!(
            "mode = \"guard\"\n[notary]\nmode = \"remote\"\nsession_label = true\n\
             drand_chain = {:?}\n[prover]\nkind = \"tls-single\"\n",
            info.display().to_string()
        );
        let e = check_drand_chain(&settings(AgentArgs::default(), &toml)).unwrap_err();
        assert!(
            format!("{e:#}").contains("public local test beacon"),
            "{e:#}"
        );
        let flag = AgentArgs {
            allow_test_beacon: true,
            ..Default::default()
        };
        check_drand_chain(&settings(flag, &toml)).unwrap();
        let key = toml.replace(
            "session_label = true\n",
            "session_label = true\nallow_test_beacon = true\n",
        );
        check_drand_chain(&settings(AgentArgs::default(), &key)).unwrap();
        // A chain of another key is fine without the flag.
        let other = ai_passport::session_label::LocalBeacon::new(&[0x55; 32], 1, 3).unwrap();
        std::fs::write(&info, serde_json::to_string(&other.info).unwrap()).unwrap();
        check_drand_chain(&settings(AgentArgs::default(), &toml)).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn session_label_over_plaintext_needs_its_own_flag() {
        let toml = "mode = \"guard\"\n[notary]\nmode = \"remote_non_tls\"\nsession_label = true\n\
                    [prover]\nkind = \"tls-single\"\n";
        let err = check_session_transport(&settings(AgentArgs::default(), toml)).unwrap_err();
        assert!(
            format!("{err:#}").contains("needs TLS to the notary"),
            "{err:#}"
        );
        // --insecure-test-notary (test key) no longer implies plaintext.
        let insecure = AgentArgs {
            insecure_test_notary: true,
            ..Default::default()
        };
        assert!(check_session_transport(&settings(insecure, toml)).is_err());
        let plaintext = AgentArgs {
            allow_plaintext_notary: true,
            ..Default::default()
        };
        assert!(check_session_transport(&settings(plaintext, toml)).is_ok());
        let tls = toml.replace("remote_non_tls", "remote");
        assert!(check_session_transport(&settings(AgentArgs::default(), &tls)).is_ok());
    }

    #[test]
    fn host_text_override_needs_the_test_flag() {
        assert_eq!(host_text_override(Some("x"), true), "\n\nx");
        assert_eq!(host_text_override(Some("x"), false), "");
        assert_eq!(host_text_override(None, true), "");
    }

    #[test]
    fn test_key_matches_the_fixture() {
        let pem = include_str!("../../../cli/fixtures/ephemeral_notary.pub");
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = base64_decode(&b64);
        assert_eq!(hex0x(&der[der.len() - 33..]), TEST_NOTARY_PUBKEY);
    }

    fn base64_decode(s: &str) -> Vec<u8> {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        let (mut buf, mut bits) = (0u32, 0);
        for c in s.bytes().filter(|&c| c != b'=') {
            buf = (buf << 6) | A.iter().position(|&a| a == c).unwrap() as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
            }
        }
        out
    }
}
