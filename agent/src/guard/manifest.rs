//! `manifest.json`: what a slot decided and everything that it rests on.

use super::aid::sha256_hex;
use super::eth::hex0x;
use super::now;
use super::request::response_usage;
use super::slot::{Outcome, Slot};
use super::step::{LoopStep, StepResult, LOOP_VERSION};
use super::trace::BUNDLE_FILE;
use super::turns::Turns;
use crate::guard::aid::MODEL_PATH;
use serde_json::{json, Value};

pub const FILE: &str = "manifest.json";
const VERSION: &str = "vet-guard-manifest/1.1";

impl Slot<'_> {
    pub fn manifest(&self, turns: &Turns, outcome: &Outcome) -> Value {
        let (s, aid) = (self.run.s, &self.run.aid);
        let decision = outcome.decision.as_ref();
        let envelope = decision.map(|d| match &d.intent {
            Some(intent) => json!({"intent": intent}),
            None => json!({"noAction": true, "reason": ""}),
        });
        let presentations = turns.presentations.iter().map(|p| {
            let name = p.strip_prefix(&self.dir).unwrap_or(p);
            name.display().to_string()
        });
        let first = &turns.first;
        json!({
            "version": VERSION,
            "slot": self.ctx.slot,
            "accepted": turns.problems.is_empty(),
            "problems": turns.problems,
            "guardContextLine": self.ctx.line(),
            "context": self.ctx,
            "aid": {
                "path": self.run.aid_path.display().to_string(),
                "aidHash": aid.hash_hex(),
                "name": aid.name,
                "notaryKeys": aid.notary_keys,
                "freshness": {
                    "maxStalenessSecs": aid.deadline_secs,
                    "maxDecisionAgeSecs": aid.deadline_secs,
                },
            },
            "model": {
                "server": s.api_domain, "port": s.api_port, "path": MODEL_PATH,
                "model": aid.model.model, "temperature": aid.model.temperature,
                "maxTokens": aid.model.max_tokens,
            },
            "systemPromptSha256": sha256_hex(aid.system_prompt.as_bytes()),
            "prover": format!("{:?}", s.prover),
            "notary": {
                "key": hex0x(&first.notary_key),
                "signatureAlg": first.signature_alg,
                "sessionTime": first.time,
                "insecureTestNotary": s.insecure_test_notary,
            },
            // Of earlier versions of this file.
            "sessionStart": null, "clientAcks": null,
            "chosenCandidate": null, "candidates": [], "market": null,
            "presentations": presentations.collect::<Vec<_>>(),
            "guardBlock": decision.map(|d| d.text()).unwrap_or_default(),
            "envelope": envelope,
            "portfolioBefore": self.portfolio,
            "portfolioAfter": self.portfolio,
            "usage": response_usage(&first.recv),
            "modelReply": turns.reply.text(),
            "createdAt": now(),
            "void": decision.is_none(),
            "trace": self.trace_section(turns, outcome),
        })
    }

    fn trace_section(&self, turns: &Turns, outcome: &Outcome) -> Value {
        let (trace, end) = (&self.trace, &outcome.trace);
        let notebook = self.notebook_roots(turns, outcome);
        json!({
            "version": LOOP_VERSION,
            "traceVerifier": self.run.verifier.to_hex(),
            "planHash": hex0x(&trace.plan.hash),
            "blockNumber": self.ctx.block.number,
            "traceHead": hex0x(&trace.trace_head),
            "traceRoot": hex0x(&outcome.root),
            "memRootPrev": hex0x(&trace.mem_root_prev),
            "memoryWritten": end.new_memory.is_some(),
            "newMemory": end.new_memory,
            "memRootNew": hex0x(&end.mem_root_new),
            "inputCommitment": hex0x(&end.input_commitment),
            "notebook": notebook.map(|(prev, new)| json!({
                "rootPrev": hex0x(&prev), "rootNew": hex0x(&new),
            })),
            "maxMemoryBytes": trace.max_memory_bytes,
            "bundle": BUNDLE_FILE,
            // Wall time: the chain reads, the first model call, and what came after it.
            "timingsMs": {
                "chain": trace.chain_ms,
                "observe": 0,
                "modelNotary": turns.first_ms,
                "loop": turns.loop_ms,
            },
            "loop": turns.steps.iter().map(loop_entry).collect::<Vec<_>>(),
        })
    }
}

fn loop_entry(step: &LoopStep) -> Value {
    let result = step.result.as_ref();
    json!({
        "index": step.index,
        "kind": step.kind.name(),
        "name": step.name,
        "status": result.map(StepResult::status),
        "result": result.map(|r| &r.text),
        "step": step.notary_step,
        "ms": step.record.get("ms"),
        "usage": step.record.get("usage"),
    })
}
