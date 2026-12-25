//! The trace prefix of a slot (guard `docs/PROOF.md`): the memory and the
//! reads that the AID names, made at one pinned block, shown to the model and
//! bound by a hash chain that the account's verifier computes again.

pub mod chain;
pub mod format;
pub mod hash;
pub mod memory;
pub mod plan;

use super::eth::{hex0x, Address};
use super::rpc::eth_call_at;
use anyhow::{ensure, Context, Result};
use chain::AccountView;
use memory::{resolve_memory, MemoryLog, MemoryStore};
use plan::TracePlan;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tracing::{info, warn};

/// The trace prefix, as `--print-plan` and the first form of the bundle have it.
pub const PREFIX_VERSION: &str = "guard.trace.v1";
pub const BUNDLE_FILE: &str = "trace-bundle.json";
/// `chain.read`, the kind of every step of a plan.
pub const KIND_CHAIN_READ: u8 = 1;

/// The slot whose trace [`prepare`] makes.
#[derive(Clone, Copy)]
pub struct TraceInputs<'a> {
    /// The account at the pinned block (the GUARD-CONTEXT blockNumber).
    pub view: AccountView<'a>,
    pub verifier: Address,
    pub chain_id: u64,
    pub slot: u64,
    pub store: &'a MemoryStore,
    pub logs_from_block: u64,
}

/// A trace ready for the model call.
#[derive(Debug, Clone)]
pub struct PreparedTrace {
    pub plan: TracePlan,
    pub mem_root_prev: [u8; 32],
    pub memory: String,
    /// The return data of each read.
    pub seen: Vec<Vec<u8>>,
    pub trace_head: [u8; 32],
    pub rendered: String,
    /// The smaller limit of the AID's and the verifier's.
    pub max_memory_bytes: u32,
    /// Wall time of the chain reads, ms.
    pub chain_ms: u64,
    /// The account's verifier is a `ZkSlotVerifier`: the slot needs a proof.
    pub zk_slot: bool,
}

/// Run the plan at the pinned block.
pub async fn prepare(plan: &TracePlan, x: &TraceInputs<'_>) -> Result<PreparedTrace> {
    let started = Instant::now();
    let (view, verifier) = (x.view, &x.verifier);
    let config = view.verifier_config(verifier).await?;
    ensure!(
        config.inner != Address::ZERO,
        "the account {} has not configured TraceVerifier {} (config(account).inner is zero)",
        view.account.to_hex(),
        verifier.to_hex()
    );
    view.check_dust_allowances(plan, verifier, x.slot).await?;
    ensure!(
        config.plan_hash == plan.hash,
        "TraceVerifier pins planHash {} for the account, the AID's reads give {} \
         (configure the verifier with the plan from --print-plan)",
        hex0x(&config.plan_hash),
        hex0x(&plan.hash)
    );
    if config.max_memory_bytes != plan.max_memory_bytes {
        warn!(
            "  the AID's note of {} bytes differs from the verifier's maxMemoryBytes {}; using the smaller",
            plan.max_memory_bytes, config.max_memory_bytes
        );
    }
    let mem_root_prev = view.memory_root(verifier).await?;
    let log = MemoryLog {
        rpc_url: view.rpc_url,
        verifier,
        from_block: x.logs_from_block,
        to_block: view.block,
    };
    let memory = resolve_memory(log, &view.account, &mem_root_prev, x.store).await?;
    info!(
        "  trace: block {}, memory root {} ({} bytes)",
        view.block,
        hex0x(&mem_root_prev),
        memory.len()
    );
    let seen = read_steps(plan, &view).await?;
    let rendered = render(plan, &memory, &seen)?;
    let header = hash::header(
        x.chain_id,
        &view.account,
        x.slot,
        &view.aid_hash,
        &mem_root_prev,
    );
    Ok(PreparedTrace {
        plan: plan.clone(),
        mem_root_prev,
        memory,
        trace_head: head(header, plan, &seen),
        seen,
        rendered,
        max_memory_bytes: plan.max_memory_bytes.min(config.max_memory_bytes),
        chain_ms: started.elapsed().as_millis() as u64,
        zk_slot: config.zk_slot,
    })
}

async fn read_steps(plan: &TracePlan, view: &AccountView<'_>) -> Result<Vec<Vec<u8>>> {
    let mut seen = Vec::with_capacity(plan.steps.len());
    for step in &plan.steps {
        let read = eth_call_at(view.rpc_url, &step.target, &step.data, view.block).await;
        seen.push(read.with_context(|| format!("step {} {} (chain.read)", step.index, step.name))?);
    }
    Ok(seen)
}

/// The hash chain over the reads, from the header.
fn head(header: [u8; 32], plan: &TracePlan, seen: &[Vec<u8>]) -> [u8; 32] {
    plan.steps.iter().zip(seen).fold(header, |prev, (s, seen)| {
        let output = super::eth::keccak256(seen);
        hash::step_hash(
            &prev,
            s.index,
            KIND_CHAIN_READ,
            &s.tool_id,
            &s.input_hash,
            &output,
        )
    })
}

/// The block that the model reads (section 5).
fn render(plan: &TracePlan, memory: &str, seen: &[Vec<u8>]) -> Result<String> {
    let steps = plan.steps.iter().zip(seen);
    let steps = steps.map(|(s, seen)| Ok((s.index, &*s.name, s.render(seen)?)));
    let steps = steps.collect::<Result<Vec<_>>>()?;
    Ok(format::render_block(memory, steps))
}

impl PreparedTrace {
    /// `trace-bundle.json` (section 8) without the loop.
    pub fn bundle(&self, x: &TraceInputs<'_>) -> Value {
        let steps = self.plan.steps.iter().zip(&self.seen).map(|(s, seen)| {
            json!({
                "index": s.index, "name": s.name, "kind": "chain.read",
                "target": s.target.to_hex(), "data": hex0x(&s.data),
                "checkMask": s.check_mask.to_hex(), "signedMask": s.signed_mask.to_hex(),
                "toleranceBps": 0, "seen": hex0x(seen),
            })
        });
        json!({
            "version": PREFIX_VERSION,
            "chainId": x.chain_id,
            "account": x.view.account.to_hex(),
            "slot": x.slot,
            "aidHash": hex0x(&x.view.aid_hash),
            "traceVerifier": x.verifier.to_hex(),
            "blockNumber": x.view.block,
            "memRootPrev": hex0x(&self.mem_root_prev),
            "memory": self.memory,
            "steps": steps.collect::<Vec<_>>(),
            "traceHead": hex0x(&self.trace_head),
            "rendered": self.rendered,
        })
    }
}

/// Write the bundle into `slot_dir`.
pub fn write_bundle(slot_dir: &Path, bundle: &Value) -> Result<PathBuf> {
    std::fs::create_dir_all(slot_dir)
        .with_context(|| format!("creating {}", slot_dir.display()))?;
    let path = slot_dir.join(BUNDLE_FILE);
    std::fs::write(&path, serde_json::to_string_pretty(bundle)?)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// What the reply did to memory, and the outcome's `inputCommitment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceOutcome {
    /// The memory that the reply writes, if it writes one.
    pub new_memory: Option<String>,
    pub mem_root_new: [u8; 32],
    pub input_commitment: [u8; 32],
    pub problems: Vec<String>,
}

impl TraceOutcome {
    /// `head` is the end of the trace, `memory` what the reply writes.
    pub fn new(
        head: &[u8; 32],
        mem_root_prev: &[u8; 32],
        memory: Option<&str>,
        max_bytes: u32,
    ) -> Self {
        let root = memory.map_or(*mem_root_prev, |m| hash::mem_root(m.as_bytes()));
        Self {
            new_memory: memory.map(str::to_owned),
            mem_root_new: root,
            input_commitment: hash::commit(head, &root),
            problems: memory.map_or_else(Vec::new, |m| memory_problems(m, max_bytes)),
        }
    }
}

fn memory_problems(memory: &str, max_bytes: u32) -> Vec<String> {
    let mut problems = Vec::new();
    if memory.len() > max_bytes as usize {
        problems.push(format!(
            "the reply's memory is {} bytes, more than the {max_bytes} allowed",
            memory.len()
        ));
    }
    // The next slot renders it inside the block as a JSON string, which does
    // not escape the markers: the block would no longer occur exactly once
    // and every later slot would be refused. The proof has the same list.
    let markers = ["GUARD-TRACE-BEGIN", "GUARD-TRACE-END", "GUARD-CONTEXT"];
    if markers.iter().any(|marker| memory.contains(marker)) {
        problems.push(
            "the reply's memory contains a GUARD marker (it would break the next slots' block)"
                .to_owned(),
        );
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::eth::{encode_call, u128_word};
    use crate::guard::rpc::tests::{fake_node, Calls};
    use hash::mem_root;
    use plan::tests::{read, spec};
    use std::sync::Arc;

    #[test]
    fn outcome_of_a_memory() {
        let outcome = |memory: Option<&str>| TraceOutcome::new(&[1; 32], &[2; 32], memory, 32);
        let kept = outcome(None);
        assert_eq!(kept.mem_root_new, [2; 32]);
        assert_eq!(kept.input_commitment, hash::commit(&[1; 32], &[2; 32]));
        let new = outcome(Some("BASE=1"));
        assert_eq!(new.mem_root_new, mem_root(b"BASE=1"));
        assert_eq!(new.new_memory.as_deref(), Some("BASE=1"));
        assert_eq!(new.problems, Vec::<String>::new());
        assert_eq!(outcome(Some("")).mem_root_new, [0; 32]);
        for bad in ["x".repeat(33), "a GUARD-CONTEXT b".into()] {
            assert_eq!(outcome(Some(&bad)).problems.len(), 1, "{bad}");
        }
    }

    #[tokio::test]
    async fn prepare_reads_at_the_pinned_block_and_renders() {
        let dir = std::env::temp_dir().join(format!("guard-trace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = MemoryStore::new(&dir);
        let account = Address([0xaa; 20]);
        let (verifier, usdc) = (Address([0x7e; 20]), Address([0xc1; 20]));
        let plan = spec(vec![read("usdc_balance", usdc, &[(0, "units(6)")])]).unwrap();
        let plan = plan.for_account(&account, None).unwrap();

        let memory = "slot 3: saw price 2400.000000, did a1";
        let root = mem_root(memory.as_bytes());
        let calls = Calls::default();
        let answer = |to: Address, signature: &str, out: Vec<u8>| {
            let data = encode_call(signature, &[account.word()]);
            let key = (to.to_hex(), hex0x(&data));
            calls.lock().unwrap().insert(key, out);
        };
        let mut config = vec![Address([0x51; 20]).word(), plan.hash];
        config.extend([600, 512, 0, 0, 0].map(u128_word));
        answer(verifier, "config(address)", config.concat());
        answer(verifier, "memoryRoot(address)", root.to_vec());
        let balance = u128_word(2_500_000_000).to_vec();
        answer(usdc, "balanceOf(address)", balance.clone());
        // The memory is only on chain (no local copy): rebuilt from the log.
        let data = memory::tests::memory_written(memory.as_bytes());
        let logs = json!([
            {"blockNumber": "0x5", "logIndex": "0x0", "data": "0x00"},
            {"blockNumber": "0x9", "logIndex": "0x1", "data": hex0x(&data)}
        ]);
        let blocks = Arc::default();
        let node = fake_node(calls.clone(), logs, Arc::clone(&blocks)).await;
        let inputs = TraceInputs {
            view: AccountView {
                rpc_url: &node,
                account,
                aid_hash: [0x22; 32],
                block: 123,
            },
            verifier,
            chain_id: 31337,
            slot: 4,
            store: &store,
            logs_from_block: 0,
        };
        let p = prepare(&plan, &inputs).await.unwrap();
        assert_eq!((&*p.memory, p.mem_root_prev), (memory, root));
        assert_eq!((p.max_memory_bytes, p.zk_slot), (512, false));
        let blocks: Vec<String> = std::mem::take(&mut blocks.lock().unwrap());
        assert!(blocks.iter().all(|b| b == "0x7b"), "{blocks:?}");
        assert_eq!(
            p.rendered,
            format!(
                "GUARD-TRACE-BEGIN v1\nmemory: \"{memory}\"\n\
                 step 1 usdc_balance = 2500.000000\nGUARD-TRACE-END"
            )
        );
        // The memory is now in the local store.
        let stored = store.load(&account, &root).unwrap();
        assert_eq!(stored.as_deref(), Some(memory));
        let b = p.bundle(&inputs);
        assert_eq!(b["steps"][0]["seen"], hex0x(&balance));
        assert_eq!(b["steps"][0]["checkMask"], "0x1");
        assert_eq!(b["blockNumber"], 123);
        assert_eq!(b["traceHead"], hex0x(&p.trace_head));

        // A verifier that pins another plan is refused.
        let mut other = plan.clone();
        other.hash = [1; 32];
        let e = prepare(&other, &inputs).await.unwrap_err();
        assert!(e.to_string().contains("planHash"), "{e:#}");
        // A root whose memory is nowhere: a clear error.
        answer(verifier, "memoryRoot(address)", vec![9; 32]);
        let e = prepare(&plan, &inputs).await.unwrap_err();
        assert!(e.to_string().contains("MemoryWritten"), "{e:#}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
