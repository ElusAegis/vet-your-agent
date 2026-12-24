//! The steps of a slot after the reads: model calls, fetches and local tools,
//! as the trace hashes them and the bundle records them.

use super::eth::{hex0x, keccak256};
use super::request::{http_body, response_usage};
use super::trace::hash::{step_hash, tool_id};
use ai_passport::fetch::{traced_request, FetchUrl};
use ai_passport::PresentationSummary;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;
use tracing::warn;

/// The trace with a loop.
pub const LOOP_VERSION: &str = "guard.trace.v2";
/// The name of every model step.
pub const MODEL_STEP_NAME: &str = "model";
/// Reply and token usage of the slot's model calls, one line each, written as
/// they finish: a slot that fails later has no manifest, but its calls were paid.
pub const MODEL_CALLS_FILE: &str = "model-calls.jsonl";

/// The kind of a step, with its number in the trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Compute = 3,
    Zk = 4,
    Fetch = 5,
    Model = 6,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Compute => "compute",
            Self::Zk => "zk",
            Self::Fetch => "fetch",
            Self::Model => "model",
        }
    }
}

/// One entry of the loop.
#[derive(Debug, Clone)]
pub struct LoopStep {
    /// 1-based, after the reads.
    pub index: u32,
    pub kind: Kind,
    /// The tool, the host of a page, or [`MODEL_STEP_NAME`].
    pub name: String,
    /// What the model gets; `None` for its own calls.
    pub result: Option<StepResult>,
    pub input_hash: [u8; 32],
    pub output_hash: [u8; 32],
    /// The notarised step, if it is one.
    pub notary_step: Option<u32>,
    /// More members of the bundle entry.
    pub record: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepResult {
    pub ok: bool,
    pub text: String,
}

impl StepResult {
    pub fn status(&self) -> &'static str {
        if self.ok {
            "ok"
        } else {
            "error"
        }
    }
}

impl LoopStep {
    /// Notarised step `n`, the model call that `summary` shows.
    pub fn model(index: u32, n: u32, summary: &PresentationSummary, ms: u64) -> Result<Self> {
        let mut record = json!({"presentation": step_file(n), "ms": ms});
        if n > 0 {
            record["usage"] = json!(response_usage(&summary.recv));
        }
        Ok(Self {
            index,
            kind: Kind::Model,
            name: MODEL_STEP_NAME.into(),
            result: None,
            input_hash: keccak256(&http_body(&summary.sent).context("model request")?),
            output_hash: keccak256(&http_body(&summary.recv).context("model response")?),
            notary_step: Some(n),
            record,
        })
    }

    /// A fetch refused before any traffic with `error`: its input is the
    /// request it would have sent (the URL if that does not parse), and it is
    /// named by the host (`invalid` if none).
    pub fn refused_fetch(index: u32, url: &str, parsed: Option<&FetchUrl>, error: &str) -> Self {
        Self {
            index,
            kind: Kind::Fetch,
            name: parsed.map_or_else(|| "invalid".into(), |u| u.host.clone()),
            input_hash: match parsed {
                Some(u) => keccak256(&traced_request(u)),
                None => keccak256(url.as_bytes()),
            },
            output_hash: keccak256(error.as_bytes()),
            result: Some(StepResult {
                ok: false,
                text: error.into(),
            }),
            notary_step: None,
            record: json!({}),
        }
    }

    /// The step's entry in the bundle (attester `LoopEntry`).
    pub fn bundle_entry(&self) -> Value {
        let mut entry = json!({
            "index": self.index,
            "kind": self.kind.name(),
            "name": self.name,
            "toolId": hex0x(&tool_id(&self.name)),
            "inputHash": hex0x(&self.input_hash),
            "outputHash": hex0x(&self.output_hash),
        });
        if let Some(n) = self.notary_step {
            entry["step"] = json!(n);
        }
        if let Some(result) = &self.result {
            entry["status"] = json!(result.status());
            entry["result"] = json!(result.text);
        }
        for (key, value) in self.record.as_object().into_iter().flatten() {
            entry[key] = value.clone();
        }
        entry
    }
}

/// The trace root after `steps`, from the head of the reads.
pub fn trace_root(head: &[u8; 32], steps: &[LoopStep]) -> [u8; 32] {
    steps.iter().fold(*head, |prev, s| {
        step_hash(
            &prev,
            s.index,
            s.kind as u8,
            &tool_id(&s.name),
            &s.input_hash,
            &s.output_hash,
        )
    })
}

/// Only a record for the operator: a failed write is a warning.
pub fn append_model_call(slot_dir: &Path, step: u32, reply: &str, recv: &[u8]) {
    let path = slot_dir.join(MODEL_CALLS_FILE);
    let call = json!({"step": step, "usage": response_usage(recv), "reply": reply});
    let written = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut f| f.write_all(format!("{call}\n").as_bytes()));
    if let Err(e) = written {
        warn!("writing {}: {e}", path.display());
    }
}

/// The presentation file of notarised step `n` in the slot directory.
pub fn step_file(n: u32) -> String {
    format!("step-{n}.presentation.tlsn")
}

/// The private presentation file of fetch step `n`: it opens the full page,
/// so never publish it.
pub fn full_step_file(n: u32) -> String {
    format!("step-{n}.full.presentation.tlsn")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_passport::fetch::parse_https_url;

    #[test]
    fn a_model_step() {
        let summary = PresentationSummary {
            recv: b"HTTP/1.1 200 OK\r\n\r\n{\"usage\":{\"input_tokens\":1}}".to_vec(),
            ..crate::guard::request::tests::summary("POST / HTTP/1.1\r\n\r\n{}", 0..0)
        };
        let step = LoopStep::model(3, 0, &summary, 5).unwrap();
        assert_eq!(step.input_hash, keccak256(b"{}"));
        let entry = step.bundle_entry();
        let first = json!({"index": 3, "kind": "model", "name": "model", "step": 0, "ms": 5,
            "presentation": "step-0.presentation.tlsn", "toolId": hex0x(&keccak256(b"model")),
            "inputHash": hex0x(&step.input_hash), "outputHash": hex0x(&step.output_hash)});
        assert_eq!(entry, first);
        let next = LoopStep::model(4, 1, &summary, 5).unwrap().bundle_entry();
        assert_eq!(next["usage"], json!({"input_tokens": 1}));
        let root = step_hash(
            &[7; 32],
            3,
            6,
            &tool_id("model"),
            &step.input_hash,
            &step.output_hash,
        );
        assert_eq!(trace_root(&[7; 32], &[step]), root);
    }

    #[test]
    fn a_refused_fetch() {
        let url = "https://a.org/p";
        let parsed = parse_https_url(url).unwrap();
        let step = LoopStep::refused_fetch(4, url, Some(&parsed), "bad");
        assert_eq!(step.name, "a.org");
        assert_eq!(step.input_hash, keccak256(&traced_request(&parsed)));
        let entry = step.bundle_entry();
        assert_eq!(
            (&entry["status"], &entry["result"]),
            (&json!("error"), &json!("bad"))
        );
        assert_eq!(entry.get("step"), None);
        let step = LoopStep::refused_fetch(4, "nope", None, "bad url");
        assert_eq!(
            (&*step.name, step.input_hash),
            ("invalid", keccak256(b"nope"))
        );
    }
}
