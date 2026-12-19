//! The enclave: the trusted part of the TEE agent (guard.tee.v1).
//!
//! Per session it generates fresh keys (signing and encryption) and a quote binding them to the slot label and the
//! AID (`Begin`); then, once a quorum of witness admissions arrives (`Run`), it decrypts their entropy shares, mixes
//! them with the drand round into the session seed, reads its inputs from chain, builds the canonical prompt, makes
//! ONE model call, settles the decision (the model's pick, or a draw from the model's stated distribution with the
//! seed), signs the outcome and returns it only encrypted to the admitting witnesses. A session runs at most once;
//! its keys are dropped afterwards. The host sees ciphertexts and timings, never the outcome.

use crate::aid::{DecisionMode, TeeSection};
use crate::decision::{parse_candidates, parse_distribution, pick, SAMPLED_NO_ACTION_REASON};
use crate::sim::SimPlatform;
use crate::wire::{
    self, AdmitResponse, EnclaveHello, EscrowBundle, EscrowEntry, Inputs, Label, OutcomeBody,
    RevealedShare, SealedOutcome, ESCROW_PAD, VERSION,
};
use crate::{crypto, ITeeAccount, ITeeErc20, ITeeOracle};
use agent::guard::actions::{build_menu, Asset, MenuParams};
use agent::guard::aid::Aid as AgentAid;
use agent::guard::context::{Block, GuardContext};
use agent::guard::envelope::Envelope;
use agent::guard::eth::Address as AgentAddress;
use agent::portfolio::{PortfolioState, Position};
use ai_passport::session_label::ChainInfo;
use alloy::eips::{BlockId, BlockNumberOrTag};
use alloy::primitives::{Address, Bytes, B256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::signers::local::PrivateKeySigner;
use anyhow::{bail, ensure, Context, Result};
use k256::SecretKey;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Instant;

/// The line that asks the model for a stated distribution (the mock model server keys on it).
pub const DISTRIBUTION_FORMAT_LINE: &str = "ANSWER-FORMAT distribution";
/// Seconds kept between the deadline and the end of `maxDecisionAgeSecs` after the round.
pub const DEADLINE_MARGIN: u64 = 5;

/// Launch configuration of the enclave (part of the measured image on real hardware).
pub struct EnclaveConfig {
    pub platform: SimPlatform,
    /// drand chain the enclave verifies rounds under.
    pub drand: ChainInfo,
    pub rpc: String,
    /// Port of the model API (the host name is `aid.model.server`).
    pub model_port: u16,
    /// Extra CA certificate (PEM) for the model API (the local mock); none for a public API.
    pub model_ca: Option<Vec<u8>>,
    /// API key for the model provider. On hardware it is provisioned to the measured enclave (e.g. KMS with an
    /// attestation-bound policy), never seen by the host.
    pub api_key: String,
}

/// Host -> enclave.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum Request {
    Begin(BeginArgs),
    Run(RunArgs),
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginArgs {
    pub label: Label,
    /// The AID JSON text (its hash is bound into the quote; witnesses compare it to the account's pin).
    pub aid: String,
    pub system_prompt: String,
    pub drand_round: u64,
    pub drand_signature: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginReply {
    pub session: u64,
    pub aid_hash: B256,
    pub hello: EnclaveHello,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunArgs {
    pub session: u64,
    pub admissions: Vec<AdmitResponse>,
}

/// What the host learns from a run: ciphertexts and timings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunReply {
    pub bundle: EscrowBundle,
    pub inputs_ms: f64,
    pub model_ms: f64,
    pub total_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InfoReply {
    pub platform: String,
    pub measurement: B256,
    pub vendor: Address,
}

struct Session {
    label: Label,
    aid_text: String,
    aid: AgentAid,
    aid_hash: B256,
    tee: TeeSection,
    system_prompt: String,
    drand_round: u64,
    drand_signature: Bytes,
    randomness: [u8; 32],
    signer: PrivateKeySigner,
    enc_sk: SecretKey,
}

pub struct Enclave {
    cfg: EnclaveConfig,
    next: Mutex<u64>,
    sessions: Mutex<HashMap<u64, Session>>,
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

impl Enclave {
    pub fn new(cfg: EnclaveConfig) -> Self {
        Self {
            cfg,
            next: Mutex::new(0),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn info(&self) -> InfoReply {
        InfoReply {
            platform: wire::PLATFORM_SIM.into(),
            measurement: self.cfg.platform.measurement(),
            vendor: self.cfg.platform.vendor(),
        }
    }

    /// New session: fresh keys, quote over (label, aidHash, keys).
    pub fn begin(&self, a: BeginArgs) -> Result<BeginReply> {
        let aid = AgentAid::parse(&a.aid).context("AID")?;
        let tee = TeeSection::from_json(&a.aid)?;
        ensure!(
            tee.measurement == self.cfg.platform.measurement(),
            "aid.tee.measurement {} is not this enclave's {}",
            tee.measurement,
            self.cfg.platform.measurement()
        );
        aid.check_system_prompt(&a.system_prompt)?;
        let verifier = self.cfg.drand.verifier()?;
        verifier
            .verify(a.drand_round, &a.drand_signature)
            .context("drand round")?;
        let randomness: [u8; 32] = Sha256::digest(&a.drand_signature).into();
        let aid_hash = B256::from(aid.hash);
        let signer = PrivateKeySigner::random();
        let enc_sk = SecretKey::random(&mut OsRng);
        let enc_key = crypto::public_sec1(&enc_sk);
        let rd = wire::report_data(&a.label, aid_hash, signer.address(), &enc_key);
        let quote = self.cfg.platform.quote(rd)?;
        let hello = EnclaveHello {
            enclave: signer.address(),
            enc_key: enc_key.into(),
            quote,
        };
        let id = {
            let mut n = self.next.lock().expect("enclave counter");
            *n += 1;
            *n
        };
        self.sessions.lock().expect("enclave sessions").insert(
            id,
            Session {
                label: a.label,
                aid_text: a.aid,
                aid,
                aid_hash,
                tee,
                system_prompt: a.system_prompt,
                drand_round: a.drand_round,
                drand_signature: a.drand_signature,
                randomness,
                signer,
                enc_sk,
            },
        );
        Ok(BeginReply {
            session: id,
            aid_hash,
            hello,
        })
    }

    /// Run a session once. The session is removed before any work, so a failed run cannot be retried either.
    pub async fn run(&self, a: RunArgs) -> Result<RunReply> {
        let s = self
            .sessions
            .lock()
            .expect("enclave sessions")
            .remove(&a.session)
            .context("no such session (each session runs at most once)")?;
        let t0 = Instant::now();

        // 1. Admissions: a quorum of distinct aid.tee witnesses, for this label, round and enclave.
        let me = s.signer.address();
        let mut adm: BTreeMap<Address, (wire::Admission, B256)> = BTreeMap::new();
        for r in &a.admissions {
            let x = &r.admission;
            x.verify()?;
            ensure!(
                s.tee.is_witness(x.witness),
                "admission by {}, not an aid.tee witness",
                x.witness
            );
            ensure!(
                x.label == s.label && x.drand_round == s.drand_round && x.enclave == me,
                "admission by {} is for another session",
                x.witness
            );
            ensure!(
                !adm.contains_key(&x.witness),
                "two admissions by {}",
                x.witness
            );
            let share = crypto::open(&s.enc_sk, &r.encrypted_share).context("witness share")?;
            ensure!(share.len() == 32, "share must be 32 bytes");
            let share = B256::from_slice(&share);
            ensure!(
                wire::share_commit(me, share) == x.share_commit,
                "share of {} does not match its commitment",
                x.witness
            );
            adm.insert(x.witness, (x.clone(), share));
        }
        ensure!(
            adm.len() >= s.tee.threshold,
            "{} admissions, aid.tee.threshold is {}",
            adm.len(),
            s.tee.threshold
        );
        let shares: Vec<RevealedShare> = adm
            .iter()
            .map(|(w, (_, sh))| RevealedShare {
                witness: *w,
                share: *sh,
            })
            .collect();
        let seed = wire::seed(&s.label, s.randomness, &shares)?;

        // 2. Inputs from chain at one block.
        let t_in = Instant::now();
        let provider =
            ProviderBuilder::new().connect_http(self.cfg.rpc.parse().context("bad RPC URL")?);
        let chain_id = provider.get_chain_id().await.context("eth_chainId")?;
        ensure!(
            chain_id == s.label.chain_id,
            "RPC chain id {chain_id} != label {}",
            s.label.chain_id
        );
        // The last block at or before the round's time: the inputs are pinned to the round, so the host cannot
        // pick a market state after picking the round (witnesses check the same rule). First wait until the chain
        // is past the round time, so that block is settled (a later block with the same timestamp would make the
        // witnesses refuse).
        let round_time = self.cfg.drand.genesis_time + (s.drand_round - 1) * self.cfg.drand.period;
        let give_up =
            Instant::now() + std::time::Duration::from_secs(s.tee.max_session_age_secs / 2);
        loop {
            let head = provider
                .get_block_by_number(BlockNumberOrTag::Latest)
                .await
                .context("latest block")?
                .context("no latest block")?;
            if head.header.timestamp > round_time {
                break;
            }
            ensure!(
                Instant::now() < give_up,
                "the chain has no block after the round time {round_time} yet"
            );
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        let n = crate::block_at_or_before(&provider, round_time)
            .await?
            .with_context(|| format!("no block at or before the round time {round_time}"))?;
        let block = provider
            .get_block_by_number(BlockNumberOrTag::Number(n))
            .await
            .context("input block")?
            .context("missing input block")?;
        let (bn, bh, bts) = (
            block.header.number,
            block.header.hash,
            block.header.timestamp,
        );
        let at = BlockId::Number(BlockNumberOrTag::Number(bn));
        let cfg = ITeeAccount::new(s.label.account, &provider)
            .config()
            .block(at)
            .call()
            .await
            .context("account.config()")?;
        let oracle = ITeeOracle::new(s.tee.inputs.oracle, &provider);
        let (mut balances, mut prices, mut positions, mut assets) =
            (vec![], vec![], vec![], vec![]);
        for a in &s.tee.inputs.assets {
            let bal = ITeeErc20::new(a.address, &provider)
                .balanceOf(s.label.account)
                .block(at)
                .call()
                .await
                .with_context(|| format!("{}.balanceOf", a.symbol))?;
            let price = oracle
                .priceUsd(a.address)
                .block(at)
                .call()
                .await
                .with_context(|| format!("oracle.priceUsd({})", a.symbol))?;
            balances.push(bal.to_string());
            prices.push(price.to_string());
            positions.push(Position {
                symbol: a.symbol.clone(),
                amount: f64::from(bal) / 10f64.powi(a.decimals as i32),
                price_usd: f64::from(price) / 1e18,
            });
            assets.push(Asset {
                symbol: a.symbol.clone(),
                address: AgentAddress::parse(&a.address.to_string())?,
                decimals: a.decimals,
            });
        }
        let inputs_ms = ms(t_in);

        // 3. Context, menu, canonical prompt.
        let rt = ai_passport::session_label::drand::round_time(
            self.cfg.drand.genesis_time,
            self.cfg.drand.period,
            s.drand_round,
        );
        let deadline = rt + s.aid.doc.freshness.max_decision_age_secs - DEADLINE_MARGIN;
        let ctx = GuardContext::new(
            chain_id,
            &s.label.account.to_string(),
            &cfg.identityRegistry.to_string(),
            &cfg.agentId.to_string(),
            s.aid.hash,
            s.label.slot,
            bts,
            deadline,
            Block::new(bn, &bh.to_string(), bts)?,
        )?;
        let menu = build_menu(
            &PortfolioState::from_positions(positions),
            &assets,
            &MenuParams {
                target: AgentAddress::parse(&s.tee.menu.target.to_string())?,
                gas_limit: s.tee.menu.gas_limit,
                fractions_bps: s.tee.menu.fractions_bps.clone(),
                slippage_bps: s.tee.menu.slippage_bps,
                policy: s.aid.swap_policy.clone(),
            },
        )?;
        let user = user_message(&ctx, &s.tee, &balances, &prices, &menu, s.tee.decision);
        let m = &s.aid.doc.model;
        let request_body = json!({
            "model": m.model,
            "system": s.system_prompt,
            "messages": [{"role": "user", "content": user}],
            "max_tokens": m.max_tokens,
            "temperature": m.temperature,
            "stream": false,
        })
        .to_string();

        // 4. One model call, straight from the enclave (TLS ends here, not at the host).
        let t_model = Instant::now();
        let response_body = self.call_model(&s, &request_body).await?;
        let model_ms = ms(t_model);

        // 5. Decision.
        let text = anthropic_text(&response_body)?;
        let (envelope, draw) = match s.tee.decision {
            DecisionMode::Pick => {
                let (_, block) = Envelope::from_reply(&text)?;
                (serde_json::from_str::<Value>(&block)?, None)
            }
            DecisionMode::Sample => {
                let cands = parse_candidates(&user)?;
                let ids: Vec<String> = cands.iter().map(|(i, _)| i.clone()).collect();
                let weights = parse_distribution(&text, &ids)?;
                let d = wire::draw(seed);
                let i = pick(&weights, d);
                let env = if i == cands.len() {
                    json!({"noAction": true, "reason": SAMPLED_NO_ACTION_REASON})
                } else {
                    serde_json::from_str::<Value>(&cands[i].1)?
                };
                (env, Some(d))
            }
        };

        // 6. Sign, escrow to each admitting witness. Plaintext padded so its length says little.
        let body = OutcomeBody {
            version: VERSION.into(),
            label: s.label,
            aid_hash: s.aid_hash,
            drand_round: s.drand_round,
            drand_signature: s.drand_signature.clone(),
            enclave: me,
            admissions: adm.values().map(|(x, _)| x.clone()).collect(),
            shares,
            seed,
            inputs: Inputs {
                block_number: bn,
                block_hash: bh,
                block_timestamp: bts,
                balances,
                prices,
            },
            request_body,
            response_body,
            decision: s.tee.decision.as_str().into(),
            draw,
            envelope,
        };
        let body = serde_json::to_string(&body)?;
        let signature = wire::sign(&s.signer, wire::outcome_digest(body.as_bytes()))?;
        let mut plain = serde_json::to_string(&SealedOutcome { body, signature })?.into_bytes();
        let padded = plain.len().div_ceil(ESCROW_PAD).max(1) * ESCROW_PAD;
        plain.resize(padded, b' ');
        let mut entries = Vec::new();
        for (w, (x, _)) in &adm {
            entries.push(EscrowEntry {
                witness: *w,
                ciphertext: crypto::seal(&x.witness_enc_key, &plain)?.into(),
            });
        }
        let mut bundle = EscrowBundle {
            label: s.label,
            enclave: s.signer.address(),
            entries,
            signature: Default::default(),
        };
        bundle.signature = wire::sign(&s.signer, bundle.digest())?;
        let _ = &s.aid_text;
        Ok(RunReply {
            bundle,
            inputs_ms,
            model_ms,
            total_ms: ms(t0),
        })
    }

    async fn call_model(&self, s: &Session, body: &str) -> Result<String> {
        let m = &s.aid.doc.model;
        let mut b = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .no_proxy();
        if let Some(pem) = &self.cfg.model_ca {
            b = b.add_root_certificate(reqwest::Certificate::from_pem(pem).context("model CA")?);
        }
        let url = format!("https://{}:{}{}", m.server, self.cfg.model_port, m.path);
        let resp = b
            .build()?
            .post(&url)
            .header("content-type", "application/json")
            .header("x-api-key", &self.cfg.api_key)
            .header("anthropic-version", "2023-06-01")
            .body(body.to_string())
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            bail!(
                "model API answered {status}: {}",
                text.chars().take(300).collect::<String>()
            );
        }
        Ok(text)
    }
}

/// `\n`-joined text blocks of a Messages API response (the witness reads it the same way).
pub fn anthropic_text(body: &str) -> Result<String> {
    let v: Value = serde_json::from_str(body).context("response is not JSON")?;
    ensure!(
        v["type"] == "message",
        "response is not a Messages API message"
    );
    let blocks = v["content"].as_array().context("response has no content")?;
    let t: Vec<&str> = blocks
        .iter()
        .filter(|b| b["type"] == "text")
        .map(|b| b["text"].as_str().context("text block without text"))
        .collect::<Result<_>>()?;
    Ok(t.join("\n"))
}

/// The canonical user message: everything in it comes from chain state at one block, the AID and the slot.
pub fn user_message(
    ctx: &GuardContext,
    tee: &TeeSection,
    balances: &[String],
    prices: &[String],
    menu: &[agent::guard::actions::Candidate],
    mode: DecisionMode,
) -> String {
    let mut m = String::new();
    m.push_str(&ctx.line());
    m.push_str("\n\n");
    m.push_str(&format!(
        "Decide the action for slot {} (valid from {} until {}).\n\n",
        ctx.slot, ctx.not_before, ctx.deadline
    ));
    let assets: Vec<Value> = tee
        .inputs
        .assets
        .iter()
        .zip(balances.iter().zip(prices))
        .map(|(a, (b, p))| {
            json!({"symbol": a.symbol, "token": a.address.to_string(), "decimals": a.decimals,
                   "balanceRaw": b, "priceUsdE18": p})
        })
        .collect();
    m.push_str(&format!(
        "## On-chain inputs (block {})\n```json\n{}\n```\n\n",
        ctx.block.number,
        Value::Array(assets)
    ));
    m.push_str("## Permitted actions\n");
    if menu.is_empty() {
        m.push_str("(none this slot)\n");
    }
    for c in menu {
        m.push_str(&format!("- {}: {}\n", c.id, c.description));
    }
    match mode {
        DecisionMode::Pick => m.push_str(
            "\nTo take an action, copy the JSON of exactly one CANDIDATE line below, unchanged, into a single ```guard \
block. To do nothing, answer with a ```guard block containing {\"noAction\": true, \"reason\": \"<short reason>\"}. \
Write at most a few sentences of reasoning before the block and nothing after it.\n\n",
        ),
        DecisionMode::Sample => m.push_str(
            "\nDo not choose. State how likely you would be to choose each action: answer with a single \
```distribution block holding one JSON object that maps every candidate id below, and \"noAction\", to an integer \
weight in basis points; the weights must sum to 10000. One action is then drawn from your distribution with \
randomness neither you nor the operator can see. Write at most a few sentences of reasoning before the block and \
nothing after it.\n\n",
        ),
    }
    for c in menu {
        m.push_str(&format!("CANDIDATE {} {}\n", c.id, c.envelope_json()));
    }
    if mode == DecisionMode::Sample {
        m.push_str(DISTRIBUTION_FORMAT_LINE);
        m.push('\n');
    }
    m
}
