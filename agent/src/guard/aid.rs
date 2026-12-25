//! What an agent does, from its Agent Identity Document (`guard-aid/2`, guard
//! `docs/AID.md`). The library `guard-aid` reads and checks the document, for
//! this agent as for everybody else. [`Aid`] is what a slot works with: the
//! model call, the reads of the trace ([`PlanSpec`]), the fetch policy, and
//! the table that [`super::native`] reads replies with.

use super::end_tool::{Choice, EndTool, Number};
use super::eth::{hex0x, Address, CallData};
use super::fetch::FetchPolicy;
use super::local::{LocalTool, ToolKind};
use super::native::{Readings, ToolTable};
use super::notebook::NotebookTools;
use super::trace::plan::{ContextWords, PlanSpec, ReadSpec};
use super::Intent;
use ai_passport::commit::random::Random;
use ai_passport::NativeRequest;
use anyhow::{anyhow, ensure, Context, Result};
use guard_aid::{
    Action, Compute, ComputeProof, Document, Fetch, Finish, LinksFrom, PageFormat, Read,
    ReadTarget, Tool,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Where the requests of an AID's one API go.
pub const MODEL_PATH: &str = "/v1/messages";

/// An agent with one of the models that its AID allows.
#[derive(Debug, Clone)]
pub struct Aid {
    pub name: String,
    /// The document, unless it is private.
    pub public: Option<Value>,
    /// Keccak-256 of the canonical document.
    pub hash: [u8; 32],
    /// The chain of the account.
    pub chain_id: u64,
    pub model: Model,
    pub system_prompt: String,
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

/// The API key from `MODEL_API_KEY`, checked. No error shows it: that of `std::env` would, if it is not UTF-8.
pub fn api_key() -> Result<String> {
    let key = std::env::var_os("MODEL_API_KEY").context("MODEL_API_KEY not set")?;
    let key = key
        .into_string()
        .map_err(|_| anyhow!("MODEL_API_KEY is not text"))?;
    check_key(&key)?;
    Ok(key)
}

/// Refuses an API key that no slot proof can hide. A provider must know this
/// before it joins: without a proof it loses its stake.
pub fn check_key(key: &str) -> Result<()> {
    let most = guard_aid::MAX_API_KEY_BYTES;
    ensure!(
        (1..=most as usize).contains(&key.len()),
        "MODEL_API_KEY has {} characters, but the proof works only with keys of 1 to {most}",
        key.len()
    );
    ensure!(
        key.bytes().all(|b| b.is_ascii_graphic()),
        "MODEL_API_KEY has a space, a line break or another character that no API key has"
    );
    Ok(())
}

impl Aid {
    /// Whether what a run writes on this machine can hold a prompt or a notebook that nobody else may see.
    pub const fn keeps_secrets(&self) -> bool {
        self.public.is_none() || self.tools.notebook.is_some()
    }

    /// `model`: the one to run, if the AID allows several.
    pub fn load(path: &Path, model: Option<&str>) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading AID {}", path.display()))?;
        Self::parse(&text, model).with_context(|| format!("parsing AID {}", path.display()))
    }

    pub fn parse(text: &str, model: Option<&str>) -> Result<Self> {
        let aid = guard_aid::Aid::parse(text)?;
        let doc = &aid.document;
        check_built(doc)?;
        let public = doc.private.is_none();
        let public = public.then(|| serde_json::from_str(&aid.canonical));
        let model = doc.model(model).map_err(|e| anyhow!(e))?;
        let proof = doc.notary_proof();
        Ok(Self {
            name: doc.name.clone(),
            public: public.transpose()?,
            hash: aid.hash,
            chain_id: doc.chain.0,
            model: Model {
                server: doc.agent.server.clone(),
                model: model.model.clone(),
                temperature: model.temperature.clone(),
                max_tokens: model.max_tokens,
                native: NativeRequest {
                    tools: doc.definitions(),
                    tool_choice: doc.tool_choice(model),
                    thinking: json!(model.thinking),
                },
            },
            system_prompt: doc.agent.system_prompt.clone(),
            notary_keys: proof.notaries.iter().map(|key| hex0x(&key.0)).collect(),
            deadline_secs: doc.run.deadline_secs.get(),
            commitment: AidCommitment {
                random: match proof.commit.with {
                    guard_aid::Random::Ethereum => Random::Beacon,
                    guard_aid::Random::EthereumBlockhash => Random::Blockhash,
                    guard_aid::Random::Drand => Random::Drand,
                },
                first_step_secs: doc.run.first_commit_secs.get(),
                step_secs: proof.commit.within_secs.get(),
            },
            plan: plan(doc)?,
            fetch: fetch_policy(doc)?,
            tools: ToolTable {
                fetch: doc.fetch().map(|fetch| fetch.name.clone()),
                user_agent: doc
                    .fetch()
                    .map_or_else(String::new, |f| f.user_agent.clone()),
                local: doc.computes().map(local_tool).collect::<Result<_>>()?,
                notebook: notebook(doc),
                end: end_tool(doc.finish())?,
                readings: doc.reads().map(readings).collect(),
            },
        })
    }

    pub fn hash_hex(&self) -> String {
        hex0x(&self.hash)
    }

    /// Whether the AID names `key` (compressed, hex) as a notary's.
    pub fn trusts_notary(&self, key: &str) -> bool {
        self.notary_keys.iter().any(|k| same_key(k, key))
    }
}

/// What this agent cannot run yet, though the proof can check it.
fn check_built(doc: &Document) -> Result<()> {
    let pages = doc.fetch().map_or(1, |fetch| fetch.limits.pages_at_once);
    ensure!(pages == 1, "limits.pagesAtOnce above 1 is not built");
    Ok(())
}

fn plan(doc: &Document) -> Result<PlanSpec> {
    let start = &doc.run.start_from;
    let tool = doc.reads().find(|tool| tool.name == *start);
    let word = |name: &str| {
        let shown = tool.and_then(|tool| tool.shows.iter().find(|s| s.name == name));
        let word = shown.map(|shown| shown.word);
        word.with_context(|| format!("run.startFrom '{start}' shows no {name}"))
    };
    let context = ContextWords {
        step: start.clone(),
        block_word: word("block")?,
        time_word: word("time")?,
    };
    let reads = doc.reads().map(read).collect::<Result<_>>()?;
    PlanSpec::new(reads, context, doc.note().map_or(0, |n| n.limits.bytes))
}

fn read(tool: &Read) -> Result<ReadSpec> {
    let (selector, words) = tool.call.data().map_err(|e| anyhow!(e))?;
    let mut data = CallData::new(selector);
    for word in words {
        match word {
            Some(word) => data.push(&word),
            None => data.push_account(),
        }
    }
    let shows = tool.shows.iter();
    let words = shows.map(|shown| Ok((shown.word, shown.format.parse()?)));
    Ok(ReadSpec {
        name: tool.name.clone(),
        target: match tool.call.target {
            ReadTarget::Contract(target) => Some(Address(target.0)),
            ReadTarget::Asker => None,
        },
        data,
        words: words.collect::<Result<_>>()?,
    })
}

fn readings(tool: &Read) -> Readings {
    Readings {
        step: tool.name.clone(),
        values: tool.shows.iter().map(|shown| shown.name.clone()).collect(),
    }
}

fn fetch_policy(doc: &Document) -> Result<FetchPolicy> {
    let mut policy = FetchPolicy::default();
    if let Some(Fetch { limits, .. }) = doc.fetch() {
        let format = |format: &PageFormat| match format {
            PageFormat::Json => "json".to_owned(),
            PageFormat::Text => "text".to_owned(),
        };
        policy = FetchPolicy {
            sites: limits.sites.clone(),
            links_from: match &limits.links_from {
                LinksFrom::Any => None,
                LinksFrom::Tool(name) => Some(name.clone()),
            },
            formats: limits.formats.iter().map(format).collect(),
            calls: limits.max_calls.into(),
            request_bytes: limits.request_bytes,
            page_bytes: limits.page_bytes,
            result_bytes: limits.result_bytes,
            all_results_bytes: limits.all_results_bytes,
            ..policy
        };
    }
    policy.max_steps = doc.run.max_steps.into();
    policy.validate()?;
    Ok(policy)
}

fn local_tool(tool: &Compute) -> Result<LocalTool> {
    let call = &tool.call;
    let target = || call.target.map(|t| Address(t.0)).context("call.target");
    let function = || call.function.as_deref().context("call.function");
    let tool = LocalTool {
        name: tool.name.clone(),
        args: call.args.clone(),
        kind: match &tool.proof {
            ComputeProof::Onchain => ToolKind::compute(target()?, function()?)?,
            ComputeProof::Circuit(circuit) => ToolKind::zk(target()?, circuit)?,
            ComputeProof::Program => ToolKind::inside(function()?)?,
        },
    };
    tool.check_name()?;
    Ok(tool)
}

fn notebook(doc: &Document) -> Option<NotebookTools> {
    let bytes = doc.notebook()?.limits.bytes as usize;
    // A checked document has one of each.
    let name = |wanted: fn(&Tool) -> bool| {
        let tool = doc.tools.iter().find(|tool| wanted(tool))?;
        Some(tool.name().to_owned())
    };
    Some(NotebookTools {
        append: name(|tool| matches!(tool, Tool::NotebookAppend(_)))?,
        replace: name(|tool| matches!(tool, Tool::NotebookReplace(_)))?,
        bytes,
    })
}

fn end_tool(tool: &Finish) -> Result<EndTool> {
    let numbers = tool.numbers.iter().map(|(arg, rule)| {
        Ok(Number {
            arg: arg.clone(),
            min: rule.from.into(),
            max: rule.to.into(),
            unit: rule.unit()?,
        })
    });
    let choice = |(word, action): (&str, Option<&Action>)| {
        let (mut intent, mut holes) = (None, Vec::new());
        if let Some(action) = action {
            let (data, places) = action.data(tool)?;
            holes = places;
            intent = Some(Intent {
                target: Address(action.target.0).to_hex(),
                value: "0".into(),
                data: hex0x(&data),
                gas_limit: action.gas_limit,
            });
        }
        let word = word.to_owned();
        Ok(Choice {
            word,
            intent,
            holes,
        })
    };
    let choices = tool.actions().into_iter().map(choice);
    Ok(EndTool {
        name: tool.name.clone(),
        args: tool.definition.input_schema.required.clone(),
        choice: tool.choice().unwrap_or_default().to_owned(),
        note: tool.saves.clone(),
        choices: choices
            .collect::<Result<_, String>>()
            .map_err(|e| anyhow!(e))?,
        numbers: numbers
            .collect::<Result<_, String>>()
            .map_err(|e| anyhow!(e))?,
    })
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
mod tests {
    use super::*;
    use guard_aid::examples::{DAO, TRADING, TRADING_PRIVATE};

    /// Expected values: guard's `guard-session-host settings` on the same files.
    #[test]
    fn reads_the_examples_as_guard_does() {
        let account = Address::parse("0x00000000000000000000000000000000000000aa").unwrap();
        let asker = Address::parse("0x00000000000000000000000000000000000000bb").unwrap();
        for (text, hash, plan) in [
            (
                TRADING,
                "0xf76154c0995e6ff591e8e67df54a3ff3eea7d474042d67d10f0a436f77d11f2e",
                "0x7020a3d57e7f23093236c03d36eb2592d168703c1dac2efc140319ffdea3b5dc",
            ),
            (
                DAO,
                "0xeaef9beaaf44c42a25f9e184a53ee3ac268c7f5411c56cd401e634a6d1eae8ef",
                "0xb3e11fb5a3e69f31a5eb48bb22a45bdb0ba9d94b734d5b8f34166298555e1148",
            ),
        ] {
            let aid = Aid::parse(text, None).unwrap();
            assert_eq!(aid.hash_hex(), hash);
            let asker = aid.plan.needs_asker().then_some(&asker);
            assert_eq!(
                hex0x(&aid.plan.for_account(&account, asker).unwrap().hash),
                plan
            );
        }
    }

    /// A real proof has taken 12 to 14 minutes. The agent must take the round also when it comes a minute late.
    #[test]
    fn the_examples_leave_room_for_a_real_proof() {
        use crate::guard::context::check_proving_room;
        for text in [TRADING, TRADING_PRIVATE, DAO] {
            let deadline = Aid::parse(text, None).unwrap().deadline_secs;
            check_proving_room(60, deadline, true, Some(900)).unwrap();
        }
    }

    #[test]
    fn tools_become_the_table() {
        let aid = Aid::parse(TRADING, None).unwrap();
        let table = &aid.tools;
        assert_eq!(table.fetch.as_deref(), Some("read_page"));
        assert_eq!(table.local[0].args, ["before", "after"]);
        let wallet = "slot usdc weth most_per_swap left_today block time";
        assert_eq!(table.readings[0].values.join(" "), wallet);
        assert_eq!(table.end.note.as_deref(), Some("note"));
        let buy = table.end.choices.iter().find(|c| c.word == "buy").unwrap();
        let buy = buy.intent.as_ref().unwrap();
        assert!(buy.data.starts_with("0xdf791e50") && buy.data.len() == 2 + 8 + 3 * 64);
        let native = &aid.model.native;
        assert_eq!(native.tools.as_array().unwrap().len(), 3);
        assert_eq!(native.tool_choice["disable_parallel_tool_use"], true);
        let dao = Aid::parse(DAO, None).unwrap();
        assert_eq!(dao.fetch.max_steps, 7);
        assert_eq!(dao.commitment.step_secs, 102);
    }

    fn changed(text: &str, changes: &[(&str, Value)]) -> Value {
        let mut aid: Value = serde_json::from_str(text).unwrap();
        for (path, new) in changes {
            let (parent, member) = path.rsplit_once('/').unwrap();
            aid.pointer_mut(parent).unwrap()[member] = new.clone();
        }
        aid
    }

    #[test]
    fn an_aid_may_allow_any_site_and_plain_text() {
        let any = ("/tools/1/limits/sites", json!(["*"]));
        let text = ("/tools/1/limits/formats", json!(["json", "text"]));
        let aid = changed(DAO, &[any, text]).to_string();
        let fetch = Aid::parse(&aid, None).unwrap().fetch;
        assert_eq!(fetch.formats, ["json", "text"]);
        assert_eq!(fetch.links_from.as_deref(), Some("proposal"));
        let two = changed(DAO, &[("/tools/1/limits/pagesAtOnce", json!(2))]);
        let e = Aid::parse(&two.to_string(), None).unwrap_err();
        assert!(e.to_string().contains("not built"), "{e}");
    }

    /// One call for every answer, with what the model gives in it.
    #[test]
    fn values_of_the_model_get_words_of_the_call() {
        let end = |text| Aid::parse(text, None).unwrap().tools.end;
        let holes = |end: &EndTool| {
            let holes = end.choices[0].holes.iter();
            let holes = holes.map(|h| (h.offset, h.arg.clone()));
            holes.collect::<Vec<_>>()
        };
        let dao = end(DAO);
        // One call for every answer, though Claude is told the words.
        assert_eq!((&*dao.choice, dao.choices.len()), ("", 1));
        assert_eq!(holes(&dao), [(4, "verdict".to_owned())]);

        let schema = "/tools/2/definition/input_schema";
        let scored = changed(
            DAO,
            &[
                (
                    &*format!("{schema}/properties"),
                    json!({"verdict": {"type": "string", "description": "d"}, "score": {"type": "integer", "description": "d"}}),
                ),
                (&*format!("{schema}/required"), json!(["verdict", "score"])),
                ("/tools/2/numbers", json!({"score": {"from": 0, "to": 100}})),
                ("/tools/2/call/function", json!("answer(bytes32,uint8)")),
                ("/tools/2/call/args", json!(["<verdict>", "<score>"])),
            ],
        )
        .to_string();
        let scored = end(&scored);
        assert_eq!(
            holes(&scored),
            [(4, "verdict".to_owned()), (36, "score".to_owned())]
        );
        assert_eq!((scored.numbers[0].max, scored.numbers[0].unit), (100, 1));
        let trading = end(TRADING);
        assert_eq!(holes(&trading)[0].0, 4 + 64);
        assert_eq!(trading.numbers[0].unit, 1_000_000);
    }

    #[test]
    fn a_private_aid_computes_inside_and_stays_private() {
        let secret = format!("0x{}", "5a".repeat(32));
        let mut aid = changed(TRADING, &[("/private", json!({"salt": secret}))]);
        let error = Aid::parse(&aid.to_string(), None).unwrap_err().to_string();
        assert!(error.contains("tools[3].proof"), "{error}");
        aid["tools"][3]["proof"] = json!({"type": "zk-program"});
        let call = aid["tools"][3]["call"].as_object_mut().unwrap();
        call.remove("target");
        let read = Aid::parse(&aid.to_string(), None).unwrap();
        assert_eq!(read.tools.local[0].kind, ToolKind::Inside);
        assert!(read.public.is_none());
        assert!(!format!("{read:?}").contains("5a5a"));
        // An error may be logged.
        aid["private"]["salt"] = json!(&secret[..60]);
        let error = format!("{:#}", Aid::parse(&aid.to_string(), None).unwrap_err());
        assert!(!error.contains("5a5a"), "{error}");
        assert!(Aid::parse(TRADING, None).unwrap().public.is_some());
    }

    #[test]
    fn a_private_aid_keeps_a_notebook() {
        let aid = Aid::parse(TRADING_PRIVATE, None).unwrap();
        let tools = aid.tools.notebook.as_ref().unwrap();
        let names = [&*tools.append, &*tools.replace];
        assert_eq!(names, ["notebook_append", "notebook_replace"]);
        assert_eq!((tools.bytes, &aid.tools.end.note), (1024, &None));
        assert!(aid.tools.local.iter().all(|t| !aid.tools.edits(&t.name)));
        let sent = aid.model.native.tools.as_array().unwrap();
        assert!(names.iter().all(|n| sent.iter().any(|t| t["name"] == *n)));
        assert!(Aid::parse(TRADING, None).unwrap().tools.notebook.is_none());
    }

    #[test]
    fn a_provider_picks_the_model_by_name() {
        let mut aid: Value = serde_json::from_str(DAO).unwrap();
        let models = aid["agent"]["models"].as_array_mut().unwrap();
        let mut other = models[0].clone();
        other["model"] = json!("claude-sonnet-5-5");
        models.push(other);
        let read = |model| Aid::parse(&aid.to_string(), model);
        assert!(read(None).is_err());
        let sonnet = read(Some("claude-sonnet-5-5")).unwrap();
        assert_eq!(sonnet.model.model, "claude-sonnet-5-5");
        assert!(read(Some("claude-opus-5-6")).is_err());
    }

    #[test]
    fn a_key_must_fit_what_the_proof_hides() {
        let key = |length| "k".repeat(length);
        for length in [1, 106, 108, 120] {
            check_key(&key(length)).unwrap();
        }
        for length in [0, 121, 192] {
            let e = check_key(&key(length)).unwrap_err().to_string();
            assert!(e.contains(&format!("has {length} characters")), "{e}");
        }
        for odd in [" ", "\n", "\r\nx:", "\t", "\0", "\u{7f}", "é"] {
            for key in [key(100) + odd, odd.to_owned() + &key(100)] {
                let e = check_key(&key).unwrap_err().to_string();
                assert!(e.contains("another character") && !e.contains("kk"), "{e}");
            }
        }
    }
}
