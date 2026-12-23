//! Agent Identity Document (`guard-aid/1.1`, or `1.2` for committed sessions) and its hash.
//!
//! `aidHash = keccak256(JCS(aid))` with JCS = RFC 8785 canonical JSON.
//! The canonicaliser here covers the JSON an AID contains: objects, arrays,
//! strings, booleans, null, integers up to 2^53 and plain decimals such as a
//! `temperature` of `0.7` (non-integers whose shortest round-trip form needs
//! an exponent are rejected, since their RFC 8785 form needs the full
//! ECMAScript number printer), as are object keys outside the Basic
//! Multilingual Plane (UTF-16 vs UTF-8 ordering).

use super::actions::{AidSwapPolicy, SwapPolicy};
use super::eth::{from_hex0x, hex0x, keccak256, Address};
use ai_passport::commit::random::Random;
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Parsed AID plus its canonical hash.
#[derive(Debug, Clone)]
pub struct Aid {
    pub doc: AidDoc,
    pub hash: [u8; 32],
    /// Checked `actions.swapPolicy`, if present.
    pub swap_policy: Option<SwapPolicy>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidDoc {
    pub version: String,
    pub name: String,
    pub model: AidModel,
    pub system_prompt_sha256: String,
    #[serde(default)]
    pub tools: Vec<AidTool>,
    pub notary_keys: Vec<String>,
    pub freshness: AidFreshness,
    pub actions: AidActions,
    /// Trace v1 (guard docs/TRACE.md section 4): the tool plan and memory.
    #[serde(default)]
    pub trace: Option<super::trace::AidTrace>,
    /// Trace v2 (guard docs/FETCH.md section 3): the fetch policy of the
    /// model-driven loop. Present: the slot runs the loop.
    #[serde(default)]
    pub fetch: Option<super::fetchloop::AidFetch>,
    /// How each notarised step is committed on chain (guard docs/SESSIONS.md
    /// section 2). Only a `guard-aid/1.2` has it.
    #[serde(default)]
    pub commitment: Option<AidCommitment>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AidCommitment {
    #[serde(rename = "type")]
    kind: CommitmentKind,
    every: CommitmentUnit,
    pub random: Random,
    /// From the draw to the first commitment.
    pub first_step_secs: u32,
    /// From each commitment to the next. With one commitment for a run: from
    /// it to the first model reply, and from each model reply to the next.
    pub step_secs: u32,
}

/// Who fixes a commitment.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum CommitmentKind {
    Ethereum,
    Witnesses,
}

/// What gets a commitment of its own.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum CommitmentUnit {
    Step,
    Run,
}

impl AidCommitment {
    /// One commitment for the whole run: that of the model connection.
    pub fn whole_run(&self) -> bool {
        self.every == CommitmentUnit::Run
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.kind == CommitmentKind::Ethereum,
            "type \"witnesses\" is reserved, only \"ethereum\" works"
        );
        ensure!(
            self.first_step_secs > 0 && self.step_secs > 0,
            "firstStepSecs and stepSecs must be positive"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidModel {
    pub server: String,
    pub path: String,
    pub model: String,
    /// Sent as `temperature`, as written (the demo uses 0).
    pub temperature: serde_json::Number,
    /// Sent as `max_tokens`.
    pub max_tokens: u32,
    /// How many request bytes a slot proof hides: the API key's.
    pub auth_header_value_length: Option<u32>,
}

impl AidModel {
    /// Refuses a key that no slot proof can hide. A provider must know this
    /// before it joins: without a proof it loses its stake.
    pub fn check_key(&self, key: &str) -> Result<()> {
        // Other APIs put a word before the key.
        let pinned = self
            .auth_header_value_length
            .filter(|_| self.path == "/v1/messages");
        ensure!(
            pinned.is_none_or(|n| n as usize == key.len()),
            "MODEL_API_KEY has {} characters, but the AID works only with keys of {} (model.authHeaderValueLength)",
            key.len(),
            pinned.unwrap_or_default()
        );
        Ok(())
    }
}

/// Freshness bounds (spec v1.1 rule 5), relative to the committed block's
/// timestamp `ts` and the notarised session time `t`.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AidFreshness {
    pub max_staleness_secs: u64,
    pub max_decision_age_secs: u64,
}

/// A tool entry. v1.1 entries name the proof (`proof`); trace v2 local
/// tools carry a `kind` (`compute`: `target`, `selector`, `signature`;
/// `zk`: `verifier` + `circuit`), see [`super::fetchloop::LoopTool`].
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidTool {
    pub name: String,
    #[serde(default)]
    pub proof: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    /// `compute`: ABI signature, e.g. `pctChange(int256,int256)`.
    #[serde(default)]
    pub signature: Option<String>,
    /// `compute`: `0x` selector; must match `signature` if both are given.
    #[serde(default)]
    pub selector: Option<String>,
    /// How result words render for the model: `int` (compute default) or
    /// `fixed8` (zk default).
    #[serde(default)]
    pub result: Option<String>,
    #[serde(default)]
    pub verifier: Option<String>,
    #[serde(default)]
    pub circuit: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AidActions {
    /// Kept for compatibility; `calls` wins when present.
    #[serde(default)]
    pub targets: Vec<String>,
    /// Permitted `(target, selector)` pairs.
    #[serde(default)]
    pub calls: Option<Vec<AidCall>>,
    /// Optional swap bounds (tokens, per-token amountIn caps, slippage,
    /// fraction of balance); see `docs/guard-trading.md`.
    #[serde(default, rename = "swapPolicy")]
    pub swap_policy: Option<AidSwapPolicy>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AidCall {
    pub target: String,
    /// `0x` + 8 hex digits
    pub selector: String,
}

pub const AID_VERSION: &str = "guard-aid/1.1";
/// With `commitment`, and only with it.
pub const AID_VERSION_COMMITTED: &str = "guard-aid/1.2";

impl Aid {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading AID {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing AID {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let raw: Value = serde_json::from_str(text)?;
        let doc: AidDoc = serde_json::from_value(raw.clone())?;
        let (expected, field) = match &doc.commitment {
            Some(c) => {
                c.validate().context("aid.commitment")?;
                (AID_VERSION_COMMITTED, "with")
            }
            None => (AID_VERSION, "without"),
        };
        if doc.version != expected {
            bail!(
                "unsupported AID version '{}' (expected {expected} for an AID {field} commitment)",
                doc.version
            );
        }
        for t in &doc.actions.targets {
            Address::parse(t).with_context(|| format!("aid.actions.targets entry '{t}'"))?;
        }
        for c in doc.actions.calls.iter().flatten() {
            Address::parse(&c.target)
                .with_context(|| format!("aid.actions.calls target '{}'", c.target))?;
            parse_selector(&c.selector)
                .with_context(|| format!("aid.actions.calls selector '{}'", c.selector))?;
        }
        let m = &doc.model;
        if !m.temperature.as_f64().is_some_and(|t| t >= 0.0) {
            bail!("aid.model.temperature must be a number >= 0");
        }
        if m.max_tokens == 0 {
            bail!("aid.model.maxTokens must be positive");
        }
        let f = &doc.freshness;
        if f.max_staleness_secs == 0 || f.max_decision_age_secs == 0 {
            bail!("aid.freshness bounds must be positive");
        }
        if let Some(t) = &doc.trace {
            t.validate().context("aid.trace")?;
        }
        if let Some(f) = &doc.fetch {
            f.validate().context("aid.fetch")?;
            ensure!(
                doc.trace.is_some(),
                "aid.fetch (trace v2) needs the aid.trace section (memory, prefix steps)"
            );
            super::fetchloop::loop_tools(&doc.tools).context("aid.tools")?;
        }
        let swap_policy = doc
            .actions
            .swap_policy
            .as_ref()
            .map(SwapPolicy::from_aid)
            .transpose()?;
        let hash = keccak256(jcs(&raw)?.as_bytes());
        Ok(Self {
            doc,
            hash,
            swap_policy,
        })
    }

    pub fn hash_hex(&self) -> String {
        hex0x(&self.hash)
    }

    /// Is `target` one of `aid.actions.targets`?
    pub fn allows_target(&self, target: &Address) -> bool {
        self.doc
            .actions
            .targets
            .iter()
            .filter_map(|t| Address::parse(t).ok())
            .any(|t| &t == target)
    }

    /// May the agent call `selector` on `target`? With `actions.calls` the
    /// pair must be listed; without it (compatibility) any call to a target
    /// in `actions.targets` is allowed.
    pub fn allows_call(&self, target: &Address, selector: [u8; 4]) -> bool {
        match &self.doc.actions.calls {
            Some(calls) => calls.iter().any(|c| {
                Address::parse(&c.target).is_ok_and(|t| &t == target)
                    && parse_selector(&c.selector).is_ok_and(|s| s == selector)
            }),
            None => self.allows_target(target),
        }
    }

    /// [`Aid::allows_call`] for an intent's `target` and hex `data`.
    pub fn allows_intent(&self, target: &str, data: &str) -> bool {
        let (Ok(target), Ok(data)) = (Address::parse(target), from_hex0x(data)) else {
            return false;
        };
        match data.get(..4) {
            Some(sel) => self.allows_call(&target, sel.try_into().expect("4 bytes")),
            None => false,
        }
    }

    /// Check the exact system prompt bytes against `systemPromptSha256`.
    pub fn check_system_prompt(&self, prompt: &str) -> Result<()> {
        let got = sha256_hex(prompt.as_bytes());
        if !got.eq_ignore_ascii_case(self.doc.system_prompt_sha256.trim()) {
            bail!(
                "system prompt sha256 {got} does not match aid.systemPromptSha256 {}",
                self.doc.system_prompt_sha256
            );
        }
        Ok(())
    }
}

/// Parse a `0x` + 8 hex digit function selector.
pub fn parse_selector(s: &str) -> Result<[u8; 4]> {
    let b = from_hex0x(s)?;
    b.as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("selector must be 4 bytes, got {}", b.len()))
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex0x(&Sha256::digest(data))
}

/// RFC 8785 canonical JSON for the subset described in the module docs.
pub fn jcs(v: &Value) -> Result<String> {
    let mut out = String::new();
    write_jcs(v, &mut out)?;
    Ok(out)
}

fn write_jcs(v: &Value, out: &mut String) -> Result<()> {
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => out.push_str(&serde_json::to_string(v)?),
        Value::Number(n) => out.push_str(&jcs_number(n)?),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            if let Some(k) = keys.iter().find(|k| k.chars().any(|c| c as u32 > 0xFFFF)) {
                bail!("JCS: object key {k:?} outside the BMP is not supported");
            }
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k)?);
                out.push(':');
                write_jcs(&m[k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// RFC 8785 number form for integers up to 2^53 and plain decimals.
fn jcs_number(n: &serde_json::Number) -> Result<String> {
    const MAX: u64 = 1 << 53;
    if let Some(i) = n.as_i64() {
        if i.unsigned_abs() <= MAX {
            return Ok(i.to_string());
        }
    } else if let Some(u) = n.as_u64() {
        if u <= MAX {
            return Ok(u.to_string());
        }
    } else if let Some(f) = n.as_f64() {
        if f.fract() == 0.0 && f.abs() <= MAX as f64 {
            // ECMAScript prints integral doubles without a fraction (and -0 as 0).
            return Ok(format!("{}", f as i64));
        }
        // serde_json prints the shortest round-trip digits; without an
        // exponent that is also the ECMAScript form.
        let s = serde_json::to_string(n)?;
        if !s.contains(['e', 'E']) {
            return Ok(s);
        }
    }
    bail!("JCS: unsupported number {n} (integers with |n| <= 2^53 or plain decimals only)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A minimal v1.1 AID with `system_prompt_sha256` and `actions` spliced in.
    fn aid_text(sp: &str, actions: &str) -> String {
        format!(
            r#"{{"version":"guard-aid/1.1","name":"n",
            "model":{{"server":"s","path":"/v1/messages","model":"m","temperature":0,"maxTokens":1024}},
            "systemPromptSha256":"{sp}","tools":[],"notaryKeys":["0x02"],
            "freshness":{{"maxStalenessSecs":120,"maxDecisionAgeSecs":600}},
            "actions":{actions}}}"#
        )
    }

    #[test]
    fn commitment_goes_with_version_1_2() {
        let aid = aid_text("0x00", r#"{"targets":[]}"#);
        let parse = |version: &str, commitment: Value| {
            let mut v: Value = serde_json::from_str(&aid).unwrap();
            v["version"] = json!(version);
            if !commitment.is_null() {
                v["commitment"] = commitment;
            }
            Aid::parse(&v.to_string()).map_err(|e| format!("{e:#}"))
        };
        let good = json!({
            "type": "ethereum", "every": "step", "random": "beacon", "firstStepSecs": 120, "stepSecs": 90
        });
        let c = parse(AID_VERSION_COMMITTED, good.clone()).unwrap();
        let c = c.doc.commitment.unwrap();
        assert_eq!(
            (c.random, c.first_step_secs, c.step_secs),
            (Random::Beacon, 120, 90)
        );
        assert!(parse(AID_VERSION, Value::Null).is_ok());
        assert!(parse(AID_VERSION, good.clone()).is_err());
        assert!(parse(AID_VERSION_COMMITTED, Value::Null).is_err());
        assert!(!c.whole_run());
        let mut run = good.clone();
        run["every"] = json!("run");
        let run = parse(AID_VERSION_COMMITTED, run).unwrap();
        assert!(run.doc.commitment.unwrap().whole_run());
        for random in ["blockhash", "drand"] {
            let mut c = good.clone();
            c["random"] = json!(random);
            assert!(parse(AID_VERSION_COMMITTED, c).is_ok(), "{random}");
        }
        for (key, value, why) in [
            ("type", json!("witnesses"), "reserved"),
            ("every", json!("slot"), "unknown variant"),
            ("type", json!("solana"), "unknown variant"),
            ("random", json!("dice"), "unknown variant"),
            ("firstStepSecs", json!(0), "positive"),
            ("stepSecs", json!(-1), "invalid value"),
            ("seats", json!(3), "unknown field"),
        ] {
            let mut c = good.clone();
            c[key] = value;
            let e = parse(AID_VERSION_COMMITTED, c).unwrap_err();
            assert!(e.contains(why), "{key}: {e}");
        }
        for key in ["type", "every", "random", "firstStepSecs", "stepSecs"] {
            let mut c = good.clone();
            c.as_object_mut().unwrap().remove(key);
            let e = parse(AID_VERSION_COMMITTED, c).unwrap_err();
            assert!(e.contains("missing field"), "{key}: {e}");
        }
    }

    #[test]
    fn jcs_sorts_and_compacts() {
        let v = json!({"b": [1, {"z": null, "a": true}], "a": "x\u{0007}\"é", "c": -3});
        assert_eq!(
            jcs(&v).unwrap(),
            r#"{"a":"x\u0007\"é","b":[1,{"a":true,"z":null}],"c":-3}"#
        );
    }

    #[test]
    fn jcs_numbers() {
        let parse = |t: &str| jcs(&serde_json::from_str::<Value>(t).unwrap());
        assert_eq!(
            parse(r#"{"a":1.5,"b":0.0,"c":2.0,"d":0.7}"#).unwrap(),
            r#"{"a":1.5,"b":0,"c":2,"d":0.7}"#
        );
        assert_eq!(parse("-0.0").unwrap(), "0");
        assert!(parse("1e-7").is_err());
        assert!(parse("9007199254740993").is_err());
    }

    #[test]
    fn aid_hash_is_order_independent() {
        let a = aid_text(
            "0x00",
            r#"{"targets":["0x0000000000000000000000000000000000000001"]}"#,
        );
        let b = r#"{"actions":{"targets":["0x0000000000000000000000000000000000000001"]},"notaryKeys":["0x02"],"tools":[],
            "freshness":{"maxDecisionAgeSecs":600,"maxStalenessSecs":120},
            "systemPromptSha256":"0x00","model":{"maxTokens":1024,"path":"/v1/messages","temperature":0,"model":"m","server":"s"},"name":"n","version":"guard-aid/1.1"}"#;
        let (a, b) = (Aid::parse(&a).unwrap(), Aid::parse(b).unwrap());
        assert_eq!(a.hash, b.hash);
        assert_eq!(a.doc.model.max_tokens, 1024);
        assert_eq!(a.doc.freshness.max_staleness_secs, 120);
        let one = Address::parse("0x0000000000000000000000000000000000000001").unwrap();
        assert!(a.allows_target(&one));
        assert!(a.allows_call(&one, [1, 2, 3, 4]));
        assert!(!a
            .allows_target(&Address::parse("0x0000000000000000000000000000000000000002").unwrap()));
    }

    #[test]
    fn calls_win_over_targets() {
        let a = Aid::parse(&aid_text(
            "0x00",
            r#"{"targets":["0x0000000000000000000000000000000000000001"],
               "calls":[{"target":"0x0000000000000000000000000000000000000002","selector":"0xaabbccdd"}]}"#,
        ))
        .unwrap();
        let (one, two) = (
            Address::parse("0x0000000000000000000000000000000000000001").unwrap(),
            Address::parse("0x0000000000000000000000000000000000000002").unwrap(),
        );
        assert!(!a.allows_call(&one, [0xaa, 0xbb, 0xcc, 0xdd]));
        assert!(a.allows_call(&two, [0xaa, 0xbb, 0xcc, 0xdd]));
        assert!(!a.allows_call(&two, [0, 0, 0, 0]));
        assert!(a.allows_intent("0x0000000000000000000000000000000000000002", "0xaabbccdd00"));
        assert!(!a.allows_intent("0x0000000000000000000000000000000000000002", "0xaabbcc"));
        assert!(Aid::parse(&aid_text(
            "0x00",
            r#"{"calls":[{"target":"0x0000000000000000000000000000000000000002","selector":"0xaabb"}]}"#
        ))
        .is_err());
    }

    #[test]
    fn rejects_v1_and_missing_fields() {
        let v1 = aid_text("0x00", r#"{"targets":[]}"#).replace("guard-aid/1.1", "guard-aid/1");
        assert!(Aid::parse(&v1).is_err());
        let no_fresh = r#"{"version":"guard-aid/1.1","name":"n","model":{"server":"s","path":"/p","model":"m","temperature":0,"maxTokens":1},
            "systemPromptSha256":"0x00","notaryKeys":[],"actions":{"targets":[]}}"#;
        assert!(Aid::parse(no_fresh).is_err());
        let no_temp = aid_text("0x00", r#"{"targets":[]}"#).replace(r#""temperature":0,"#, "");
        assert!(Aid::parse(&no_temp).is_err());
    }

    #[test]
    fn trace_section_is_parsed_checked_and_hashed() {
        let plain = Aid::parse(&aid_text("0x00", r#"{"targets":[]}"#)).unwrap();
        assert!(plain.doc.trace.is_none());
        let trace = r#","trace":{"version":"guard.trace.v1","memory":{"maxBytes":1024},"steps":[
            {"name":"usdc_balance","kind":"chain.read","target":"0x00000000000000000000000000000000000000c1",
             "data":"0x70a08231<account>","toleranceBps":0,"words":[{"index":0,"format":"units(6)"}]}]}}"#;
        let text = aid_text("0x00", r#"{"targets":[]}"#);
        let with = format!("{}{trace}", &text[..text.len() - 1]);
        let a = Aid::parse(&with).unwrap();
        assert_eq!(a.doc.trace.as_ref().unwrap().steps.len(), 1);
        assert_ne!(a.hash, plain.hash);
        assert!(Aid::parse(&with.replace("units(6)", "units(x)")).is_err());
        let ex = Aid::parse(include_str!("../../guard/aid.trace.example.json")).unwrap();
        let plan = ex
            .doc
            .trace
            .as_ref()
            .unwrap()
            .plan(&Address::parse("0x00000000000000000000000000000000000000aa").unwrap())
            .unwrap();
        assert_eq!(plan.steps.len(), 3);
        assert_eq!(plan.max_memory_bytes, 1024);
        // Trace v2: the fetch section and the loop tools.
        let ex = Aid::parse(include_str!("../../guard/aid.fetch.example.json")).unwrap();
        let f = ex.doc.fetch.as_ref().unwrap();
        assert_eq!((f.max_steps, f.max_fetches_per_slot), (8, 4));
        let tools = super::super::fetchloop::loop_tools(&ex.doc.tools).unwrap();
        assert_eq!(tools.len(), 2);
        // A fetch section without a trace section is refused.
        let v: Value =
            serde_json::from_str(include_str!("../../guard/aid.fetch.example.json")).unwrap();
        let mut no_trace = v.clone();
        no_trace.as_object_mut().unwrap().remove("trace");
        assert!(Aid::parse(&no_trace.to_string()).is_err());
        let mut bad = v;
        bad["fetch"]["maxSteps"] = 17.into();
        assert!(Aid::parse(&bad.to_string()).is_err());
    }

    #[test]
    fn a_key_must_have_the_pinned_length() {
        let mut model: AidModel = serde_json::from_value(serde_json::json!({
            "server": "s", "path": "/v1/messages", "model": "m", "temperature": 0,
            "maxTokens": 1, "authHeaderValueLength": 3,
        }))
        .unwrap();
        model.check_key("key").unwrap();
        assert!(model.check_key("long key").is_err());
        model.auth_header_value_length = None;
        model.check_key("long key").unwrap();
    }

    #[test]
    fn system_prompt_check() {
        let h = sha256_hex(b"hello");
        let aid = Aid::parse(&aid_text(&h, r#"{"targets":[]}"#)).unwrap();
        aid.check_system_prompt("hello").unwrap();
        assert!(aid.check_system_prompt("hello ").is_err());
    }

    #[test]
    fn example_aid_permits_the_swap() {
        let aid = Aid::parse(include_str!("../../guard/aid.example.json")).unwrap();
        let dex = Address::parse("0x00000000000000000000000000000000000000d1").unwrap();
        let swap = crate::guard::eth::selector(crate::guard::actions::SWAP_SIGNATURE);
        assert_eq!(hex0x(&swap), "0xfe029156");
        assert!(aid.allows_call(&dex, swap));
        assert!(!aid.allows_call(&dex, [0xa9, 0x05, 0x9c, 0xbb])); // transfer
        assert_eq!(aid.doc.model.max_tokens, 1024);
        assert_eq!(aid.doc.model.temperature.as_u64(), Some(0));
        let p = aid.swap_policy.as_ref().expect("example has a swapPolicy");
        assert_eq!((p.max_fraction_bps, p.max_slippage_bps), (5000, 100));
    }

    #[test]
    fn swap_policy_is_parsed_and_hashed() {
        let actions = r#"{"calls":[{"target":"0x0000000000000000000000000000000000000002","selector":"0xfe029156"}],
            "swapPolicy":{"tokens":["0x00000000000000000000000000000000000000c1","0x00000000000000000000000000000000000000E1"],
              "maxAmountIn":{"0x00000000000000000000000000000000000000c1":"5000000000"},
              "maxSlippageBps":100,"maxFractionBps":5000}}"#;
        let with = Aid::parse(&aid_text("0x00", actions)).unwrap();
        let p = with.swap_policy.as_ref().unwrap();
        assert_eq!(p.tokens.len(), 2);
        let usdc = Address::parse("0x00000000000000000000000000000000000000c1").unwrap();
        let weth = Address::parse("0x00000000000000000000000000000000000000e1").unwrap();
        assert_eq!(p.max_amount_in(&usdc), Some(5_000_000_000));
        assert_eq!(p.max_amount_in(&weth), None);
        assert!(p.allows_token(&weth));
        // The policy is part of the hashed AID.
        let without = Aid::parse(&aid_text(
            "0x00",
            r#"{"calls":[{"target":"0x0000000000000000000000000000000000000002","selector":"0xfe029156"}]}"#,
        ))
        .unwrap();
        assert!(without.swap_policy.is_none());
        assert_ne!(with.hash, without.hash);
        let looser = Aid::parse(&aid_text("0x00", &actions.replace("5000}", "10000}"))).unwrap();
        assert_ne!(with.hash, looser.hash);
        // A malformed policy fails the AID.
        assert!(Aid::parse(&aid_text("0x00", &actions.replace("100,", "10000,"))).is_err());
    }
}
