//! GUARD mode: an agent described by an Agent Identity Document
//! (`guard-aid/2`, [`aid`]) answers one question per slot, and every model
//! call and page that it uses is notarised over a connection that it committed
//! to on L1 first ([`committed`]).
//!
//! A slot ([`slot`]) reads the chain at the block that the duty names
//! ([`trace`]), asks the model ([`model_call`]), does what its replies ask for
//! ([`turns`]) until one ends the slot, and writes the presentations, the trace
//! bundle, the run file ([`run_file`]) and a manifest ([`manifest`]) into
//! `<out_dir>/slot-<slot>-block-<block>`. Guard's `docs/SESSIONS.md`,
//! `docs/AID.md` and `docs/TOOL-CALLS.md` say what a verifier takes.

pub mod aid;
mod checks;
mod committed;
pub mod context;
mod duplicate_keys;
mod end_tool;
pub mod eth;
pub mod fetch;
mod key_check;
pub mod link;
mod local;
mod manifest;
mod model_call;
pub mod native;
mod notebook;
mod numbers;
mod pace;
mod request;
pub mod rpc;
mod run_file;
mod sites;
mod slot;
mod step;
pub mod trace;
mod turns;

use crate::settings::Settings;
use ai_passport::commit::session::read_asker;
use ai_passport::eth::RpcChainView;
use ai_passport::ProverKind;
use aid::Aid;
use anyhow::{ensure, Context, Result};
use checks::Sizes;
use committed::Committed;
use context::Identity;
use eth::{canonical_u256_dec, hex0x, Address};
use notebook::NotebookStore;
use rpc::{check_chain_id, check_plain_sender, fetch_next_slot};
use serde::Serialize;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use trace::chain::AccountView;
use trace::memory::MemoryStore;
use trace::plan::TracePlan;
use tracing::{info, warn};

pub const DEFAULT_HOST_KEY_ENV: &str = "GUARD_HOST_KEY";

/// The call that a decision stands for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Intent {
    pub target: String,
    /// wei, decimal string
    pub value: String,
    /// hex calldata
    pub data: String,
    pub gas_limit: u64,
}

/// Everything fixed across slots.
struct Run<'a> {
    s: &'a Settings,
    committed: Arc<Committed>,
    aid: Aid,
    aid_path: PathBuf,
    identity: Identity,
    rpc_url: String,
    plan: TracePlan,
    /// The account's `CommittedSlotVerifier`.
    verifier: Address,
    store: MemoryStore,
    notebooks: NotebookStore,
    out_dir: PathBuf,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn required<'a, T>(v: &'a Option<T>, name: &str) -> Result<&'a T> {
    v.as_ref()
        .with_context(|| format!("GUARD mode needs `{name}` (agent.toml [guard] or flag)"))
}

fn address(v: &Option<String>, name: &str) -> Result<Address> {
    Address::parse(required(v, name)?).with_context(|| format!("[guard] {name}"))
}

/// The agent that the settings name and the largest connections that it
/// allows, if the notary takes them.
fn load_agent(s: &Settings) -> Result<(Aid, Sizes)> {
    let aid = Aid::load(required(&s.guard.aid, "aid")?, s.model_id.as_deref())?;
    let sizes = checks::check_sizes(&aid, s)?;
    Ok((aid, sizes))
}

/// The plan of the AID's reads for `[guard] account`.
async fn load_plan(s: &Settings, aid: &Aid) -> Result<TracePlan> {
    let account = address(&s.guard.account, "account")?;
    let asker = match aid.plan.needs_asker() {
        true => Some(asker(s, &account).await?),
        false => None,
    };
    aid.plan.for_account(&account, asker.as_ref())
}

/// The contract that the account answers to, as the provider pool has it.
async fn asker(s: &Settings, account: &Address) -> Result<Address> {
    let pool = address(&s.guard.pool, "pool")?;
    let chain = RpcChainView::new(required(&s.guard.rpc_url, "rpc_url")?)?;
    let block = chain.block_number().await?;
    let asker = Address(read_asker(&chain, &pool.0, &account.0, block).await?);
    ensure!(
        asker != Address::ZERO,
        "the AID reads the contract that asks, and {} answers to none in the pool",
        account.to_hex()
    );
    Ok(asker)
}

/// `--print-plan`: the plan of the AID's reads for `[guard] account` as JSON
/// (plan hash for the verifier's `configure`, toolIds, step inputs). With
/// `MODEL_API_KEY` set it also asks the model's API whether it takes the key, and with `rpc_url`
/// and `trace_verifier` it checks that the account's notebook is here: a lost one has to show
/// before the host joins a pool.
pub async fn print_plan(s: &Settings) -> Result<()> {
    let (aid, _) = load_agent(s)?;
    if std::env::var_os("MODEL_API_KEY").is_some() {
        checks::check_server(s, &aid)?;
        let tested = key_check::check_with_api(s, &aid, &aid::api_key()?).await?;
        eprintln!("{tested}");
    }
    let account = address(&s.guard.account, "account")?;
    check_notebook(s, &aid, account).await?;
    let mut plan = load_plan(s, &aid).await?.describe(&account);
    plan["aidHash"] = json!(aid.hash_hex());
    println!("{}", serde_json::to_string_pretty(&plan)?);
    Ok(())
}

async fn check_notebook(s: &Settings, aid: &Aid, account: Address) -> Result<()> {
    let g = &s.guard;
    let (Some(tools), Some(rpc_url), Some(_)) =
        (&aid.tools.notebook, &g.rpc_url, &g.trace_verifier)
    else {
        return Ok(());
    };
    let view = AccountView {
        rpc_url,
        account,
        aid_hash: aid.hash,
        block: RpcChainView::new(rpc_url)?.block_number().await?,
    };
    let verifier = address(&g.trace_verifier, "trace_verifier")?;
    let root = view.notebook_root(&verifier).await?.unwrap_or_default();
    notebooks(s).open(&account, &root, tools.bytes).map(|_| ())
}

fn out_dir(s: &Settings) -> &Path {
    s.guard.out_dir.as_deref().unwrap_or(Path::new("guard-out"))
}

fn notebooks(s: &Settings) -> NotebookStore {
    NotebookStore::new(out_dir(s).join("notebook"))
}

/// Run GUARD mode for `settings.rounds` consecutive slots.
pub async fn run(s: &Settings) -> Result<Vec<PathBuf>> {
    let run = Run::new(s).await?;
    run.check_delivery_key().await?;
    let mut manifests = Vec::new();
    for round in 0..s.rounds {
        if let (1.., Some(delay)) = (round, s.round_delay) {
            info!("Waiting {delay:?} before the next slot...");
            tokio::time::sleep(delay).await;
        }
        // Before the first commitment, a new key can still save the round.
        let tested = key_check::check_with_api(s, &run.aid, &aid::api_key()?).await?;
        info!("{tested}");
        let slot = run.next_slot(round as u64).await?;
        let done = run.slot(slot).await;
        if done.is_err() {
            run.failed();
        }
        manifests.push(done?);
    }
    Ok(manifests)
}

impl<'a> Run<'a> {
    async fn new(s: &'a Settings) -> Result<Self> {
        let g = &s.guard;
        let (aid, _) = load_agent(s)?;
        let chain_id = *required(&g.chain_id, "chain_id")?;
        ensure!(
            aid.chain_id == chain_id,
            "the AID is for chain {}, [guard] chain_id is {chain_id}",
            aid.chain_id
        );
        ensure!(
            matches!(s.prover, ProverKind::TlsSingleShot),
            "GUARD mode needs prover tls-single (one request per TLS session), got {:?}",
            s.prover
        );
        checks::check_notary_policy(s, &aid)?;
        checks::check_server(s, &aid)?;
        aid::api_key()?;
        let identity = Identity {
            chain_id,
            account: address(&g.account, "account")?,
            identity_registry: address(&g.identity_registry, "identity_registry")?,
            agent_id: canonical_u256_dec(required(&g.agent_id, "agent_id")?)
                .context("[guard] agent_id")?,
            aid_hash: aid.hash,
        };
        let verifier = address(&g.trace_verifier, "trace_verifier")?;
        let rpc_url = required(&g.rpc_url, "rpc_url")?.clone();
        let committed = Arc::new(Committed::from_settings(s, aid.commitment).await?);
        let plan = load_plan(s, &aid).await?;
        let aid_path = required(&g.aid, "aid")?.clone();
        info!(
            "GUARD mode: aid {} (aidHash {})",
            aid_path.display(),
            aid.hash_hex()
        );
        info!(
            "  verifier {}, planHash {}, {} read(s), memory up to {} bytes",
            verifier.to_hex(),
            hex0x(&plan.hash),
            plan.steps.len(),
            plan.max_memory_bytes
        );
        let out_dir = out_dir(s);
        Ok(Self {
            s,
            committed,
            aid,
            aid_path,
            identity,
            rpc_url,
            plan,
            verifier,
            store: MemoryStore::new(out_dir.join("memory")),
            notebooks: notebooks(s),
            out_dir: out_dir.to_path_buf(),
        })
    }

    /// An excuse for a failed delivery needs a plain sending key:
    /// `[guard] delivery_address` if set, else the operator's.
    async fn check_delivery_key(&self) -> Result<()> {
        let url = &self.rpc_url;
        check_chain_id(url, self.identity.chain_id).await?;
        match &self.s.guard.delivery_address {
            Some(sender) => {
                let name = "[guard] delivery_address";
                let sender = Address::parse(sender).context(name)?;
                check_plain_sender(url, name, &sender.0).await
            }
            None => {
                let operator = self.committed.committer.operator.address;
                check_plain_sender(url, "the operator's key", &operator).await
            }
        }
    }

    /// `--slot` and the ones after it, else what the account says.
    async fn next_slot(&self, round: u64) -> Result<u64> {
        let next = fetch_next_slot(&self.rpc_url, &self.identity.account).await;
        let Some(first) = self.s.guard.slot else {
            let next = next?;
            info!("account nextSlot() = {next}");
            return Ok(next);
        };
        let slot = first + round;
        match next {
            Ok(next) if next != slot => {
                warn!("--slot {slot} differs from the account's nextSlot() {next}");
            }
            Ok(_) => {}
            Err(e) => warn!("could not read nextSlot(): {e:#}"),
        }
        Ok(slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::AgentArgs;
    use crate::config::AgentConfig;

    #[test]
    fn the_example_config_names_an_agent() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("agent.example.toml");
        let (file, path) = AgentConfig::load(Some(&path)).unwrap();
        let s = Settings::resolve(&AgentArgs::default(), &file, path.as_deref()).unwrap();
        let (aid, _) = load_agent(&s).unwrap();
        checks::check_server(&s, &aid).unwrap();
        assert_eq!(s.guard.chain_id, Some(aid.chain_id));
    }
}
