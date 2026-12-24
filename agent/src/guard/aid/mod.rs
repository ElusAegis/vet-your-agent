//! `guard-aid/2`, the Agent Identity Document (guard `docs/AID.md`): the
//! agent, its tools, and the run that connects them. [`Aid::parse`] checks the
//! JSON ([`document`]) and turns it into what a slot works with: the model
//! call, the reads of the trace ([`PlanSpec`]), the fetch policy, and the
//! table that [`super::native`] reads replies with.
//!
//! `aidHash = keccak256(JCS(aid))`, see [`jcs`].
//!
//! Who relies on an AID checks it with guard's own tool, which refuses more
//! than this reader does. Here an AID is refused if this agent would run it
//! otherwise than it says.

mod document;
mod end_tool;
mod jcs;
mod tools;

use super::duplicate_keys::has_duplicate_keys;
use super::eth::{hex0x, keccak256};
use super::fetch::FetchPolicy;
use super::native::ToolTable;
use super::trace::plan::PlanSpec;
use ai_passport::commit::random::Random;
use ai_passport::NativeRequest;
use anyhow::{anyhow, ensure, Context, Result};
use document::{Document, Private, Run, Tool};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use tools::Parts;

pub const VERSION: &str = "guard-aid/2";
const API: &str = "anthropic-messages/2023-06-01";
/// Where the requests of [`API`] go.
pub const MODEL_PATH: &str = "/v1/messages";

/// A checked AID and its hash.
#[derive(Debug, Clone)]
pub struct Aid {
    pub name: String,
    /// The document as it was read, unless it is private.
    pub public: Option<Value>,
    pub hash: [u8; 32],
    /// The chain of the account.
    pub chain_id: u64,
    pub model: Model,
    pub system_prompt_sha256: String,
    /// Compressed secp256k1 keys in hex.
    pub notary_keys: Vec<String>,
    /// From the block that starts the run to the answer on chain.
    pub deadline_secs: u64,
    pub commitment: AidCommitment,
    pub plan: PlanSpec,
    pub fetch: FetchPolicy,
    /// How a reply calls the tools.
    pub tools: ToolTable,
}

/// The model call.
#[derive(Debug, Clone)]
pub struct Model {
    pub server: String,
    pub model: String,
    /// Sent as `temperature`, as written.
    pub temperature: serde_json::Number,
    /// Sent as `max_tokens`.
    pub max_tokens: u32,
    /// `tools`, `tool_choice` and `thinking` as sent (guard docs/TOOL-CALLS.md).
    pub native: NativeRequest,
    /// How many request bytes a slot proof hides: the API key's.
    pub api_key_bytes: usize,
}

/// How each notarised step is committed on chain (guard docs/SESSIONS.md
/// section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AidCommitment {
    pub random: Random,
    /// From the draw to the first commitment.
    pub first_step_secs: u32,
    /// From each commitment to the next.
    pub step_secs: u32,
}

impl Model {
    /// Refuses a key that no slot proof can hide. A provider must know this
    /// before it joins: without a proof it loses its stake.
    pub fn check_key(&self, key: &str) -> Result<()> {
        ensure!(
            self.api_key_bytes == key.len(),
            "MODEL_API_KEY has {} characters, but the AID works only with keys of {} (agent.apiKeyBytes)",
            key.len(),
            self.api_key_bytes
        );
        Ok(())
    }
}

impl Aid {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading AID {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing AID {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let raw: Value = serde_json::from_str(text)?;
        ensure!(
            raw["version"] == VERSION,
            "unsupported AID version {} (expected \"{VERSION}\")",
            raw["version"]
        );
        ensure!(
            !has_duplicate_keys(text),
            "the AID has a key twice in one object"
        );
        let document: Document =
            serde_path_to_error::deserialize(&raw).map_err(|e| match e.path().to_string() {
                // The error itself may quote the salt.
                path if path.starts_with("private") => anyhow!("{path} is not a salt"),
                path => anyhow!("{path}: {}", e.inner()),
            })?;
        let hash = keccak256(jcs::jcs(&raw)?.as_bytes());
        let public = document.private.is_none().then_some(raw);
        Self::read(document, public, hash)
    }

    fn read(document: Document, public: Option<Value>, hash: [u8; 32]) -> Result<Self> {
        let Document {
            _version: _,
            name,
            chain,
            agent,
            tools,
            run,
            private,
        } = document;
        ensure!(agent.api == API, "agent.api '{}' is not built", agent.api);
        ensure!(agent.proof == "notary", "agent.proof must be \"notary\"");
        let request = agent.request;
        let choice = request.tool_choice.kind;
        ensure!(
            choice == "any" || choice == "auto",
            "agent.request.tool_choice must be any or auto"
        );
        ensure!(
            request.temperature.as_f64().is_some_and(|t| t >= 0.0),
            "agent.request.temperature must be a number >= 0"
        );
        ensure!(
            request.max_tokens > 0,
            "agent.request.max_tokens must be positive"
        );
        let chain_id = chain.strip_prefix("eip155:").and_then(|id| id.parse().ok());
        let chain_id =
            chain_id.with_context(|| format!("chain '{chain}' is not eip155:<number>"))?;
        check_run(&run).context("run")?;
        if let Some(private) = private {
            check_private(&private, &tools)?;
        }
        let parts = Parts::read(tools, &run)?;
        Ok(Self {
            name,
            public,
            hash,
            chain_id,
            model: Model {
                server: agent.server,
                model: request.model,
                temperature: request.temperature,
                max_tokens: request.max_tokens,
                native: NativeRequest {
                    tools: parts.definitions.into(),
                    tool_choice: json!({"type": choice, "disable_parallel_tool_use": true}),
                    thinking: request.thinking,
                },
                api_key_bytes: agent.api_key_bytes as usize,
            },
            system_prompt_sha256: agent.system_prompt_sha256,
            notary_keys: run.notaries,
            deadline_secs: run.deadline_secs,
            commitment: AidCommitment {
                random: run.commit.random,
                first_step_secs: run.first_step_secs,
                step_secs: run.step_secs,
            },
            plan: parts.plan,
            fetch: parts.fetch,
            tools: parts.table,
        })
    }

    pub fn hash_hex(&self) -> String {
        hex0x(&self.hash)
    }

    /// Whether the AID names `key` (compressed, hex) as a notary's.
    pub fn trusts_notary(&self, key: &str) -> bool {
        self.notary_keys.iter().any(|k| same_key(k, key))
    }

    /// Check the exact system prompt bytes against `systemPromptSha256`.
    pub fn check_system_prompt(&self, prompt: &str) -> Result<()> {
        let got = sha256_hex(prompt.as_bytes());
        ensure!(
            got.eq_ignore_ascii_case(self.system_prompt_sha256.trim()),
            "system prompt sha256 {got} does not match the AID's agent.systemPromptSha256 {}",
            self.system_prompt_sha256
        );
        Ok(())
    }
}

fn check_run(run: &Run) -> Result<()> {
    let commit = &run.commit;
    ensure!(
        commit.kind == "ethereum",
        "commit.type '{}' is not built, only ethereum",
        commit.kind
    );
    ensure!(
        commit.every == "step",
        "commit.every '{}' is not built, only step",
        commit.every
    );
    ensure!(
        run.runs_per_question == 1 && run.calls_per_reply == 1,
        "runsPerQuestion and callsPerReply above 1 are not built"
    );
    ensure!(
        run.first_step_secs > 0 && run.step_secs > 0,
        "firstStepSecs and stepSecs must be positive"
    );
    ensure!(run.deadline_secs > 0, "deadlineSecs must be positive");
    Ok(())
}

/// Nothing of a private AID may go on chain, or be guessed from what does.
fn check_private(private: &Private, tools: &[Tool]) -> Result<()> {
    let salt = private.salt.strip_prefix("0x");
    let salt = salt.and_then(|s| hex::decode(s).ok());
    ensure!(
        salt.is_some_and(|b| b.len() == 32 && b != [0; 32]),
        "private.salt must be 32 random bytes in hex"
    );
    ensure!(
        tools
            .iter()
            .all(|t| t.does != "compute" || t.proof == Some(json!("inside"))),
        "a compute tool of a private AID needs the proof \"inside\""
    );
    Ok(())
}

/// Whether two hex keys are the same, with or without `0x`.
pub fn same_key(a: &str, b: &str) -> bool {
    a.trim()
        .trim_start_matches("0x")
        .eq_ignore_ascii_case(b.trim().trim_start_matches("0x"))
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex0x(&Sha256::digest(data))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::guard::end_tool::Hole;
    use crate::guard::eth::Address;
    use crate::guard::local::ToolKind;

    pub const TRADING: &str = include_str!("../../../guard/aid2.trading.json");
    pub const DAO: &str = include_str!("../../../guard/aid2.dao.json");

    /// Expected values: guard's `guard-session-host settings` on the same files.
    #[test]
    fn reads_the_aids_of_guard() {
        let account = Address::parse("0x00000000000000000000000000000000000000aa").unwrap();
        for (text, hash, plan) in [
            (
                TRADING,
                "0x6c50cd9fd288e40388eab769f806421d1683f5259ff5298950a8b18f6cde3b08",
                "0x506cae882c71a4a77100afcb412c3b89d43b3aecbb13e4c48177fb481daccbe8",
            ),
            (
                DAO,
                "0x30080f7cf8ccb43a330ab7a75907f47086f3ad9968843985f72cce8739bce56c",
                "0x87077bae52bf8d08dfe8da8b4849b9938bce8e36e0dedeca3442b9eb012943b7",
            ),
        ] {
            let aid = Aid::parse(text).unwrap();
            assert_eq!(aid.hash_hex(), hash);
            assert_eq!(hex0x(&aid.plan.for_account(&account).hash), plan);
        }
    }

    #[test]
    fn tools_become_the_table() {
        let aid = Aid::parse(TRADING).unwrap();
        let table = &aid.tools;
        assert_eq!(table.fetch.as_deref(), Some("read_page"));
        assert_eq!(table.local[0].args, ["before", "after"]);
        assert_eq!(table.readings[0].values, ["slot", "block", "time"]);
        assert_eq!(table.end.note.as_deref(), Some("note"));
        let buy = table.end.choices.iter().find(|c| c.word == "buy").unwrap();
        let buy = buy.intent.as_ref().unwrap();
        assert!(buy.data.starts_with("0xdf791e50") && buy.data.len() == 2 + 8 + 3 * 64);
        let native = &aid.model.native;
        assert_eq!(native.tools.as_array().unwrap().len(), 3);
        assert_eq!(native.tool_choice["disable_parallel_tool_use"], true);
        let dao = Aid::parse(DAO).unwrap();
        assert_eq!(dao.fetch.max_steps, 7);
        assert_eq!(dao.commitment.step_secs, 90);
    }

    fn changed(text: &str, changes: &[(&str, Value)]) -> Result<Aid> {
        let mut aid: Value = serde_json::from_str(text).unwrap();
        for (path, new) in changes {
            let (parent, member) = path.rsplit_once('/').unwrap();
            aid.pointer_mut(parent).unwrap()[member] = new.clone();
        }
        Aid::parse(&aid.to_string())
    }

    #[test]
    fn an_aid_may_allow_any_site_and_plain_text() {
        let any = ("/tools/1/limits/sites", json!(["*"]));
        let text = ("/tools/1/limits/formats", json!(["json", "text"]));
        let fetch = changed(DAO, &[any.clone(), text]).unwrap().fetch;
        assert_eq!(fetch.formats, ["json", "text"]);
        assert_eq!(fetch.links_from.as_deref(), Some("docket"));
        // Then the addresses must come from a start tool.
        let free = ("/tools/1/limits/linksFrom", json!("any"));
        assert!(changed(DAO, &[any, free]).is_err());
        let two = ("/tools/1/limits/pagesAtOnce", json!(2));
        assert!(changed(DAO, &[two]).is_err());
    }

    /// One call for every answer, with a number of the model in it.
    #[test]
    fn a_number_of_the_model_gets_a_word_of_the_call() {
        let share = json!({"type": "integer", "description": "The share in per cent."});
        let mut aid: Value = serde_json::from_str(DAO).unwrap();
        let tool = aid.pointer_mut("/tools/2").unwrap();
        let mut call = tool["choices"]["yes"].clone();
        call["args"] = json!(["<share>"]);
        tool.as_object_mut().unwrap().remove("choices");
        tool["call"] = call;
        tool["numbers"] = json!({"share": {"from": 1, "to": 100}});
        tool["definition"]["input_schema"]["properties"] = json!({"share": share});
        tool["definition"]["input_schema"]["required"] = json!(["share"]);
        let text = aid.to_string();
        let end = Aid::parse(&text).unwrap().tools.end;
        assert_eq!(end.choices[0].holes, [Hole { at: 4, number: 0 }]);
        assert_eq!(end.numbers[0].unit, 1);
        let data = &end.choices[0].intent.as_ref().unwrap().data;
        assert!(data.len() == 2 + 8 + 64 && data.ends_with(&"0".repeat(64)));
        for change in [
            ("/tools/2/numbers", json!({})),
            ("/tools/2/numbers/share", json!({"from": 2, "to": 1})),
            (
                "/tools/2/numbers/share",
                json!({"from": 1, "to": 2, "unit": "0"}),
            ),
            ("/tools/2/call/args", json!(["1"])),
        ] {
            assert!(
                changed(&text, std::slice::from_ref(&change)).is_err(),
                "{change:?}"
            );
        }
    }

    #[test]
    fn a_key_given_twice_is_refused_and_errors_name_the_place() {
        let twice = DAO.replacen("\"calls\": 3,", "\"calls\": 3, \"calls\": 9,", 1);
        let e = Aid::parse(&twice).unwrap_err();
        assert!(e.to_string().contains("twice"), "{e:#}");
        let e = changed(DAO, &[("/run/maxSteps", json!("7"))]).unwrap_err();
        assert!(e.to_string().contains("run.maxSteps"), "{e:#}");
    }

    /// The model is told what the AID says, word for word. guard's importer has
    /// the same test, so the proof pins what this agent sends.
    #[test]
    fn definitions_are_sent_as_they_stand() {
        for text in [TRADING, DAO] {
            let raw: Value = serde_json::from_str(text).unwrap();
            let tools = raw["tools"].as_array().unwrap().iter();
            let want: Vec<Value> = tools
                .filter_map(|tool| {
                    let mut definition = tool.get("definition")?.clone();
                    definition["name"] = tool["name"].clone();
                    Some(definition)
                })
                .collect();
            let aid = Aid::parse(text).unwrap();
            assert_eq!(aid.model.native.tools, Value::from(want));
        }
    }

    #[test]
    fn what_this_agent_would_not_do_is_refused() {
        let good: Value = serde_json::from_str(TRADING).unwrap();
        for (path, new, why) in [
            (
                "/version",
                json!("guard-aid/1.1"),
                "unsupported AID version",
            ),
            ("/run/commit/type", json!("witnesses"), "not built"),
            ("/run/commit/every", json!("run"), "not built"),
            ("/run/commit/random", json!("dice"), "unknown variant"),
            ("/run/runsPerQuestion", json!(2), "not built"),
            ("/run/callsPerReply", json!(4), "not built"),
            ("/run/stepSecs", json!(0), "positive"),
            ("/run/deadlineSecs", json!(0), "positive"),
            ("/run/maxSteps", json!(17), "maxSteps"),
            ("/run/startFrom", json!("read_page"), "no chain.read"),
            ("/agent/api", json!("x"), "not built"),
            ("/agent/proof", json!("tee"), "notary"),
            ("/agent/request/max_tokens", json!(0), "positive"),
            ("/agent/request/temperature", json!(-1), ">= 0"),
            ("/tools/0/when", json!("asked"), "not built"),
            ("/tools/0/name", json!("two words"), "1..=128 characters"),
            ("/tools/0/proof", json!("notary"), "does not go with"),
            ("/tools/0/call/function", json!("clock(bytes)"), "not built"),
            ("/tools/0/shows/1/word", json!(0), "listed twice"),
            ("/tools/0/shows/1/word", json!(300), "above 255"),
            ("/tools/0/shows/1/as", json!("units(x)"), "decimals"),
            ("/tools/1/name", json!("clock"), "two tools"),
            ("/tools/1/limits/bytes", json!(8193), "8192"),
            ("/tools/2/limits/sites", json!(["*"]), "names a start tool"),
            ("/tools/2/limits/linksFrom", json!("memory"), "neither"),
            (
                "/tools/3/call/args",
                json!(["before", "before"]),
                "each argument",
            ),
            (
                "/tools/3/call/function",
                json!("pctChange(uint256,uint256)"),
                "only (int256,...)",
            ),
            ("/tools/3/name", json!("model"), "not 'model'"),
            (
                "/tools/4/choices",
                json!({"buy": null}),
                "words of the enum",
            ),
            ("/tools/4/saves", json!({}), "need each other"),
            ("/chain", json!("mainnet"), "not eip155"),
            (
                "/tools/2/definition/input_schema/properties/url/description",
                Value::Null,
                "invalid type: null",
            ),
            (
                "/tools/2/definition/input_schema/additionalProperties",
                json!(true),
                "additionalProperties",
            ),
        ] {
            let mut aid = good.clone();
            if path == "/tools/0/name" {
                aid["run"]["startFrom"] = new.clone();
            }
            *aid.pointer_mut(path).unwrap() = new;
            let e = format!("{:#}", Aid::parse(&aid.to_string()).unwrap_err());
            assert!(e.contains(why), "{path}: {e}");
        }
        for path in [
            "",
            "/agent",
            "/agent/request",
            "/run",
            "/run/commit",
            "/tools/2",
            "/tools/2/limits",
        ] {
            let mut aid = good.clone();
            aid.pointer_mut(path).unwrap()["extra"] = json!(1);
            let e = format!("{:#}", Aid::parse(&aid.to_string()).unwrap_err());
            assert!(e.contains("unknown field `extra`"), "{path}: {e}");
        }
        for (path, member, value) in [
            ("/tools/0", "limits", json!({"bytes": 1})),
            ("/tools/1", "userAgent", json!("x")),
            ("/tools/0/call", "gas", json!(1)),
        ] {
            let mut aid = good.clone();
            aid.pointer_mut(path).unwrap()[member] = value;
            assert!(Aid::parse(&aid.to_string()).is_err(), "{path}/{member}");
        }
    }

    #[test]
    fn a_private_aid_computes_inside() {
        let mut aid: Value = serde_json::from_str(TRADING).unwrap();
        let salt = "5a".repeat(32);
        aid["private"] = json!({"salt": format!("0x{salt}")});
        let error = |aid: &Value| format!("{:#}", Aid::parse(&aid.to_string()).unwrap_err());
        assert!(error(&aid).contains("needs the proof \"inside\""));
        aid["tools"][3]["proof"] = json!("inside");
        assert!(error(&aid).contains("call.target"));
        let call = aid["tools"][3]["call"].as_object_mut().unwrap();
        call.remove("target");
        let read = Aid::parse(&aid.to_string()).unwrap();
        let tool = &read.tools.local[0];
        assert_eq!((&*tool.name, &tool.kind), ("pct_change", &ToolKind::Inside));
        // The hash covers the salt, and nothing else keeps it.
        assert_eq!(read.hash, keccak256(jcs::jcs(&aid).unwrap().as_bytes()));
        assert!(read.public.is_none() && !format!("{read:?}").contains(&salt));
        let mut other = aid.clone();
        other["tools"][3]["call"]["function"] = json!("sma(int256[])");
        assert!(error(&other).contains("only pctChange"));
        for bad in ["", "0x00", &format!("0x{}", "00".repeat(32))] {
            aid["private"]["salt"] = json!(bad);
            assert!(error(&aid).contains("32 random bytes"), "{bad}");
        }
        for bad in [json!(salt), json!({"salt": [salt]}), Value::Null] {
            aid["private"] = bad;
            let e = error(&aid);
            assert!(e.contains("not a salt") && !e.contains(&salt), "{e}");
        }
    }

    #[test]
    fn a_key_must_have_the_pinned_length() {
        let model = Aid::parse(TRADING).unwrap().model;
        model.check_key(&"k".repeat(model.api_key_bytes)).unwrap();
        assert!(model.check_key("key").is_err());
    }

    #[test]
    fn system_prompt_check() {
        let aid = Aid::parse(TRADING).unwrap();
        let prompt = include_str!("../../../guard/aid2.trading.prompt.txt");
        aid.check_system_prompt(prompt).unwrap();
        assert!(aid.check_system_prompt(&format!("{prompt} ")).is_err());
    }

    #[test]
    fn notary_keys_are_compared_as_hex() {
        assert!(same_key("0x02Ab", " 02aB"));
        assert!(!same_key("0x02ab", "0x02ac"));
    }
}
