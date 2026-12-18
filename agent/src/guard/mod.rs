//! GUARD mode: one authenticated decision per slot, emitted as a GUARD action
//! envelope (see `docs/guard-trading.md` and the shared `guard-action-spec`).
//!
//! Per slot the agent
//! 1. takes a freshness block (RPC `latest`, or given offline) and builds the
//!    `GUARD-CONTEXT` line (`inputCommitment = keccak256(abi.encode(number, hash))`);
//! 2. loads the portfolio and runs the enabled tools (prices, markets);
//! 3. enumerates the permitted swaps on the mock DEX as complete intents;
//! 4. sends one request: `system` = the AID's exact system prompt, `model` =
//!    `aid.model.model`, first user message = context line + data + menu;
//! 5. proves the exchange with the configured prover (TLSNotary presentation);
//! 6. extracts the single ```` ```guard ```` block, checks it against the AID,
//!    and writes `<out_dir>/slot-<slot>/manifest.json` next to the presentation(s).

pub mod actions;
pub mod aid;
pub mod context;
pub mod envelope;
pub mod eth;

use crate::guard::actions::{build_menu, Asset, Candidate, MenuParams};
use crate::guard::aid::{sha256_hex, Aid};
use crate::guard::context::{check_chain_id, fetch_latest_block, Block, GuardContext};
use crate::guard::envelope::Envelope;
use crate::guard::eth::Address;
use crate::portfolio::PortfolioState;
use crate::settings::Settings;
use crate::tools::{Tool, ToolOutput};
use ai_passport::{
    with_input_source, ChannelBudget, ChatMessage, InputSource, ProveConfig, Prover, Provider,
};
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

pub const MANIFEST_VERSION: &str = "vet-guard-manifest/1";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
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

/// Everything fixed across slots.
struct Run<'a> {
    s: &'a Settings,
    aid: Aid,
    aid_path: PathBuf,
    system_prompt: String,
    model_id: String,
    assets: Vec<Asset>,
    menu: MenuParams,
    out_dir: PathBuf,
}

fn required<'a, T>(v: &'a Option<T>, name: &str) -> Result<&'a T> {
    v.as_ref()
        .with_context(|| format!("GUARD mode needs `{name}` (agent.toml [guard] or flag)"))
}

/// Run GUARD mode for `settings.rounds` consecutive slots.
pub async fn run(s: &Settings, tools: &[Arc<dyn Tool>]) -> Result<Vec<PathBuf>> {
    let g = &s.guard;
    let aid_path = required(&g.aid, "aid")?.clone();
    let aid = Aid::load(&aid_path)?;
    let sp_path = required(&g.system_prompt, "system_prompt")?;
    let system_prompt = std::fs::read_to_string(sp_path)
        .with_context(|| format!("reading system prompt {}", sp_path.display()))?;
    aid.check_system_prompt(&system_prompt)?;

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

    let target = Address::parse(required(&g.target, "target")?)?;
    if !aid.allows_target(&target) {
        bail!("target {} is not in aid.actions.targets", target.to_hex());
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
    if assets.len() < 2 {
        bail!("GUARD mode needs at least two [[portfolio.assets]] with addresses");
    }

    let run = Run {
        s,
        aid_path,
        system_prompt,
        model_id,
        assets,
        menu: MenuParams {
            target,
            gas_limit: g.gas_limit.unwrap_or(200_000),
            fractions_bps: g.fractions_bps.clone().unwrap_or_else(|| vec![2500, 5000]),
            slippage_bps: g.slippage_bps.unwrap_or(100),
        },
        out_dir: g
            .out_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("guard-out")),
        aid,
    };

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
    if let Some(url) = &g.rpc_url {
        check_chain_id(url, *required(&g.chain_id, "chain_id")?).await?;
    }

    let slot_seconds = g.slot_seconds.unwrap_or(3600).max(1);
    let first = g.slot.unwrap_or_else(|| now() / slot_seconds);
    let mut manifests = Vec::new();
    for i in 0..s.rounds {
        if i > 0 {
            if let Some(d) = s.round_delay {
                info!("Waiting {d:?} before the next slot...");
                tokio::time::sleep(d).await;
            }
        }
        manifests.push(run.slot(first + i as u64, tools).await?);
    }
    Ok(manifests)
}

impl Run<'_> {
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
        let slot_dir = self.out_dir.join(format!("slot-{slot}"));
        let manifest_path = slot_dir.join("manifest.json");
        if manifest_path.exists() {
            if !s.force {
                bail!(
                    "{} exists: slot {slot} was already decided (the attester accepts one outcome per slot; --force to overwrite)",
                    manifest_path.display()
                );
            }
            std::fs::remove_dir_all(&slot_dir)?;
        }

        info!("═══ GUARD slot {slot} ═══");
        let block = self.block().await?;
        let not_before = block.timestamp;
        let deadline = now().max(not_before) + g.validity_secs.unwrap_or(600);
        let ctx = GuardContext::new(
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
        let mut outputs = Vec::new();
        for tool in tools {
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
        let candidates = build_menu(&portfolio, &self.assets, &self.menu)?;
        let user = build_user_message(&ctx, &outputs, &candidates);
        info!(
            "  {} candidate actions, request message {} bytes",
            candidates.len(),
            user.len()
        );

        // Prove the model call
        let api_key = std::env::var("MODEL_API_KEY").context("MODEL_API_KEY not set")?;
        let provider = ai_passport::ApiProvider::builder()
            .kind(&s.model_provider)?
            .domain(s.api_domain.clone())
            .port(s.api_port)
            .api_key(api_key)
            .build()?;
        if provider.chat_endpoint() != self.aid.doc.model.path {
            bail!(
                "provider '{}' posts to {} but aid.model.path is {} (set [model] provider)",
                provider.provider_name(),
                provider.chat_endpoint(),
                self.aid.doc.model.path
            );
        }
        let config = ProveConfig::builder()
            .provider(provider)
            .model_id(self.model_id.clone())
            .system_prompt(self.system_prompt.clone())
            .proofs_dir(slot_dir.clone())
            .expected_exchanges(1u32)
            .max_request_bytes(s.max_request_bytes.max(user.len() as u32 + 4096))
            .max_response_bytes(s.max_response_bytes)
            .build()?;
        let reply = Arc::new(Mutex::new(None));
        let source = OneShot {
            message: Some(ChatMessage::user(user)),
            reply: reply.clone(),
        };
        let prover = crate::build_prover(s)?;
        let presentations = with_input_source(source, prover.run(&config)).await?;
        let reply = reply
            .lock()
            .unwrap()
            .take()
            .context("the model returned no reply")?;

        // Decode and check the envelope
        let (envelope, block_text) = Envelope::from_reply(&reply)
            .with_context(|| format!("model reply for slot {slot}:\n{reply}"))?;
        let chosen: Option<&Candidate> = envelope
            .intent()
            .and_then(|i| candidates.iter().find(|c| &c.intent == i));
        let mut problems = Vec::new();
        if let Some(intent) = envelope.intent() {
            let t = Address::parse(&intent.target)?;
            if !self.aid.allows_target(&t) {
                problems.push(format!("target {} not in aid.actions.targets", t.to_hex()));
            }
            if chosen.is_none() {
                problems.push("intent does not match any offered candidate".to_string());
            }
        }
        for p in &problems {
            warn!("slot {slot}: {p}");
        }

        // Apply to the simulated portfolio
        let mut after = before.clone();
        if let (Some(c), true) = (chosen, s.portfolio.is_simulated()) {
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

        let rel = |p: &Path| {
            p.strip_prefix(&self.out_dir)
                .unwrap_or(p)
                .display()
                .to_string()
        };
        let manifest = json!({
            "version": MANIFEST_VERSION,
            "slot": slot,
            "guardContextLine": ctx.line(),
            "context": ctx,
            "aid": {
                "path": self.aid_path.display().to_string(),
                "aidHash": self.aid.hash_hex(),
                "name": self.aid.doc.name,
                "notaryKeys": self.aid.doc.notary_keys,
            },
            "model": {"server": self.s.api_domain, "port": self.s.api_port, "path": self.aid.doc.model.path, "model": self.model_id},
            "systemPromptSha256": sha256_hex(self.system_prompt.as_bytes()),
            "prover": format!("{:?}", s.prover),
            "presentations": presentations.iter().map(|p| rel(p)).collect::<Vec<_>>(),
            "guardBlock": block_text,
            "envelope": envelope,
            "chosenCandidate": chosen.map(|c| c.id.clone()),
            "problems": problems,
            "candidates": candidates,
            "portfolioBefore": before,
            "portfolioAfter": after,
            "modelReply": reply,
            "createdAt": now(),
        });
        std::fs::create_dir_all(&slot_dir)?;
        std::fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
        info!(
            "  slot {slot}: {} -> {}",
            chosen.map_or_else(
                || match &envelope {
                    Envelope::NoAction { reason, .. } => format!("no action ({reason})"),
                    Envelope::Intent { .. } => "unmatched intent".into(),
                },
                |c| format!("{} {}", c.id, c.description)
            ),
            manifest_path.display()
        );
        Ok(manifest_path)
    }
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
    outputs: &[ToolOutput],
    menu: &[Candidate],
) -> String {
    let mut m = String::new();
    m.push_str(&ctx.line());
    m.push_str("\n\n");
    m.push_str(&format!(
        "Decide the action for slot {} (valid from {} until {}).\n\n",
        ctx.slot, ctx.not_before, ctx.deadline
    ));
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
    for c in menu {
        m.push_str(&format!("CANDIDATE {} {}\n", c.id, c.envelope_json()));
    }
    m
}
