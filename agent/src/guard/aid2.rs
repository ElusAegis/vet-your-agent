//! `guard-aid/2`, the AID of committed sessions (guard `docs/AID.md`). The library `guard-aid` reads and checks it,
//! for this agent as for everybody else. [`lower`] turns it into the [`AidDoc`] that the rest of the agent works
//! with, and the table that [`super::native`] reads replies with.

use super::aid::{sha256_hex, AidCommitment, AidDoc, Session};
use super::eth::{hex0x, Address};
use super::fetchloop::PageRules;
use super::native::{Choice, EndTool, LocalTool, Number, Readings, ToolTable};
use super::trace::ACCOUNT_PLACEHOLDER;
use ai_passport::commit::random::Random;
use anyhow::{anyhow, ensure, Context, Result};
use guard_aid::{
    Compute, ComputeProof, Document, Fetch, Finish, LinksFrom, PageFormat, Read, ReadTarget,
};
use serde_json::{json, Value};

pub use guard_aid::VERSION;

/// The contract that the account answers to, in the target of a read. [`super::asker`] fills it in.
pub use guard_aid::ASKER as ASKER_PLACEHOLDER;

/// What this agent cannot run yet, though the proof can check it.
fn check_built(aid: &Document) -> Result<()> {
    let pages = aid.fetch().map_or(1, |fetch| fetch.limits.pages_at_once);
    ensure!(pages == 1, "limits.pagesAtOnce above 1 is not built");
    ensure!(
        aid.notebook().is_none(),
        "the agent's side of the notebook is not built"
    );
    Ok(())
}

/// The AID in the agent's own form, for the model with this name (`None`: the only one).
pub fn lower(aid: &Document, model: Option<&str>) -> Result<AidDoc> {
    check_built(aid)?;
    let model = aid.model(model).map_err(|e| anyhow!(e))?;
    let actions = Actions::new(aid.finish())?;
    let fetch = aid.fetch();
    let mut doc: AidDoc = serde_json::from_value(json!({
        "version": VERSION, "name": aid.name,
        "model": {
            "server": aid.agent.server, "path": "/v1/messages", "model": model.model,
            "temperature": model.temperature, "maxTokens": model.max_tokens,
            "authHeaderValueLength": guard_aid::API_KEY_BYTES,
            "native": {
                "tools": aid.definitions(), "thinking": model.thinking, "tool_choice": aid.tool_choice(model),
            },
        },
        "systemPromptSha256": sha256_hex(aid.agent.system_prompt.as_bytes()),
        "tools": aid.computes().map(loop_tool).collect::<Vec<_>>(),
        "notaryKeys": aid.notary_proof().notaries.iter().map(|key| hex0x(&key.0)).collect::<Vec<_>>(),
        "freshness": {"maxStalenessSecs": aid.run.deadline_secs, "maxDecisionAgeSecs": aid.run.deadline_secs},
        "actions": {"calls": actions.calls},
        "trace": {
            "version": "guard.trace.v1", "memory": {"maxBytes": aid.note().map_or(0, |note| note.limits.bytes)},
            "steps": aid.reads().map(step).collect::<Result<Vec<_>>>()?, "hostText": "none",
            "context": context(aid)?,
        },
        "fetch": pages(fetch, aid.run.max_steps),
    }))?;
    let links_from = fetch.and_then(|fetch| match &fetch.limits.links_from {
        LinksFrom::Any => None,
        LinksFrom::Tool(name) => Some(name.clone()),
    });
    if let Some(fetch) = &mut doc.fetch {
        fetch.pages = Some(PageRules { links_from });
    }
    let commit = aid.notary_proof().commit;
    doc.session = Some(Session {
        chain_id: aid.chain.0,
        system_prompt: aid.agent.system_prompt.clone(),
        commitment: AidCommitment {
            random: match commit.with {
                guard_aid::Random::Ethereum => Random::Beacon,
                guard_aid::Random::EthereumBlockhash => Random::Blockhash,
                guard_aid::Random::Drand => Random::Drand,
            },
            first_step_secs: aid.run.first_commit_secs.get(),
            step_secs: commit.within_secs.get(),
        },
        tools: ToolTable {
            fetch: fetch.map(|fetch| fetch.name.clone()),
            user_agent: fetch.map_or_else(String::new, |fetch| fetch.user_agent.clone()),
            local: aid.computes().map(local_tool).collect(),
            end: actions.end,
            readings: aid.reads().map(readings).collect(),
        },
    });
    Ok(doc)
}

fn readings(tool: &Read) -> Readings {
    Readings {
        step: tool.name.clone(),
        values: tool.shows.iter().map(|s| s.name.clone()).collect(),
    }
}

fn step(tool: &Read) -> Result<Value> {
    let (selector, words) = tool.call.data().map_err(|e| anyhow!(e))?;
    let mut data = hex0x(&selector);
    for word in words {
        data.push_str(&word.map_or_else(|| ACCOUNT_PLACEHOLDER.to_owned(), hex::encode));
    }
    let shows = tool.shows.iter();
    let words: Vec<_> = shows
        .map(|s| json!({"index": s.word, "format": s.format}))
        .collect();
    let target = match tool.call.target {
        ReadTarget::Contract(address) => hex0x(&address.0),
        ReadTarget::Asker => ASKER_PLACEHOLDER.to_owned(),
    };
    Ok(json!({
        "name": tool.name, "kind": "chain.read", "target": target, "data": data, "toleranceBps": 0, "words": words,
    }))
}

/// Where the block and the time of the run come from.
fn context(aid: &Document) -> Result<Value> {
    let start = &aid.run.start_from;
    let tool = aid.reads().find(|tool| tool.name == *start);
    let word = |name: &str| {
        let shown = tool.and_then(|tool| tool.shows.iter().find(|s| s.name == name));
        shown
            .map(|s| s.word)
            .with_context(|| format!("run.startFrom {start:?} shows no {name}"))
    };
    Ok(json!({"step": start, "blockWord": word("block")?, "timeWord": word("time")?}))
}

fn pages(fetch: Option<&Fetch>, max_steps: u8) -> Value {
    let Some(Fetch { limits, .. }) = fetch else {
        return json!({"allow": [], "maxFetchesPerSlot": 0, "maxSteps": max_steps});
    };
    let formats = limits.formats.iter().map(|format| match format {
        PageFormat::Json => "json",
        PageFormat::Text => "text",
    });
    json!({
        "allow": limits.sites, "disclose": "full", "extract": formats.collect::<Vec<_>>(),
        "urls": if limits.links_from == LinksFrom::Any { "any" } else { "trace" },
        "maxFetchesPerSlot": limits.max_calls, "maxRequestBytes": limits.request_bytes,
        "maxResponseBytes": limits.page_bytes, "maxResultBytes": limits.result_bytes,
        "allResultsBytes": limits.all_results_bytes, "maxSteps": max_steps,
    })
}

fn local_tool(tool: &Compute) -> LocalTool {
    LocalTool {
        name: tool.name.clone(),
        args: tool.call.args.clone(),
    }
}

fn loop_tool(tool: &Compute) -> Value {
    let target = tool.call.target.map(|target| hex0x(&target.0));
    match (&tool.proof, &tool.call.function) {
        (ComputeProof::Circuit(circuit), _) => {
            json!({"name": tool.name, "kind": "zk", "verifier": target, "circuit": circuit})
        }
        (ComputeProof::Program, function) => {
            json!({"name": tool.name, "kind": "inside", "signature": function})
        }
        (ComputeProof::Onchain, function) => json!({
            "name": tool.name, "kind": "compute", "target": target, "signature": function,
            "selector": function.as_ref().map(|function| hex0x(&guard_aid::selector(function))),
        }),
    }
}

/// What the tool that ends the run may do.
struct Actions {
    end: EndTool,
    calls: Vec<Value>,
}

impl Actions {
    fn new(tool: &Finish) -> Result<Self> {
        let numbers: Vec<_> = tool
            .numbers
            .iter()
            .map(|(arg, rule)| {
                Ok(Number {
                    arg: arg.clone(),
                    min: rule.from.into(),
                    max: rule.to.into(),
                    unit: rule.unit()?,
                })
            })
            .collect::<Result<_, String>>()
            .map_err(|e| anyhow!(e))?;
        let (mut choices, mut calls) = (Vec::new(), Vec::new());
        for (word, action) in tool.actions() {
            let mut choice = Choice {
                word: word.to_owned(),
                intent: None,
                holes: Vec::new(),
            };
            if let Some(action) = action {
                let (data, holes) = action.data(tool).map_err(|e| anyhow!(e))?;
                let target = Address(action.target.0).to_hex();
                calls.push(json!({"target": target, "selector": hex0x(&data[..4])}));
                choice.intent = Some(json!({
                    "target": target, "data": hex0x(&data), "value": "0", "gasLimit": action.gas_limit,
                }));
                let place = |name: &str| tool.values().position(|arg| arg == name);
                choice.holes = holes
                    .iter()
                    .filter_map(|hole| Some((hole.offset, place(&hole.arg)?)))
                    .collect();
            }
            choices.push(choice);
        }
        let end = EndTool {
            name: tool.name.clone(),
            args: tool.definition.input_schema.required.clone(),
            choice: tool.choice().unwrap_or_default().to_owned(),
            note: tool.saves.clone(),
            choices,
            numbers,
            hashes: tool.hashes.clone(),
        };
        Ok(Self { end, calls })
    }
}

#[cfg(test)]
mod tests {
    use super::super::aid::Aid;
    use super::*;
    use guard_aid::examples::{DAO, TRADING};

    /// Expected values: guard's `guard-session-host settings` on the same files.
    #[test]
    fn reads_the_examples_as_guard_does() {
        let account = Address::parse("0x00000000000000000000000000000000000000aa").unwrap();
        let asker = Address::parse("0x00000000000000000000000000000000000000bb").unwrap();
        for (text, hash, plan) in [
            (
                TRADING,
                "0x523f85ade689cfb93715959d404972a5e2c5c0e8a170f9b697729545c8aa2dbd",
                "0x7020a3d57e7f23093236c03d36eb2592d168703c1dac2efc140319ffdea3b5dc",
            ),
            (
                DAO,
                "0xba62e6e88829a3d3d128a3336f66fbe2f34a37df90e9ce3a16511b8eae234857",
                "0xb3e11fb5a3e69f31a5eb48bb22a45bdb0ba9d94b734d5b8f34166298555e1148",
            ),
        ] {
            let mut aid = Aid::parse(text).unwrap();
            assert_eq!(aid.hash_hex(), hash);
            let trace = aid.doc.trace.as_mut().unwrap();
            trace.set_asker(&asker);
            assert_eq!(hex0x(&trace.plan(&account).unwrap().hash), plan);
        }
    }

    #[test]
    fn tools_become_the_table() {
        let aid = Aid::parse(TRADING).unwrap();
        let session = aid.doc.session.as_ref().unwrap();
        let table = &session.tools;
        assert_eq!(table.fetch.as_deref(), Some("read_page"));
        assert_eq!(table.local[0].args, ["before", "after"]);
        assert_eq!(
            table.readings[0].values,
            [
                "slot",
                "usdc",
                "weth",
                "most_per_swap",
                "left_today",
                "block",
                "time"
            ]
        );
        assert_eq!(table.end.note.as_deref(), Some("note"));
        let buy = table.end.choices.iter().find(|c| c.word == "buy").unwrap();
        let buy = buy.intent.as_ref().unwrap();
        let data = buy["data"].as_str().unwrap();
        assert!(data.starts_with("0xdf791e50") && data.len() == 2 + 8 + 3 * 64);
        assert!(aid.allows_intent(buy["target"].as_str().unwrap(), data));
        let native = aid.doc.model.native.as_ref().unwrap();
        assert_eq!(native.tools.as_array().unwrap().len(), 3);
        assert_eq!(native.tool_choice["disable_parallel_tool_use"], true);
        aid.check_system_prompt(&session.system_prompt).unwrap();
        let dao = Aid::parse(DAO).unwrap();
        assert_eq!(dao.doc.fetch.unwrap().max_steps, 7);
        assert_eq!(dao.doc.session.unwrap().commitment.step_secs, 90);
    }

    /// Without the contract that asks there is no plan: a wrong one would lose the stake.
    #[test]
    fn the_asker_must_be_filled_in() {
        let mut aid = Aid::parse(DAO).unwrap();
        let trace = aid.doc.trace.as_mut().unwrap();
        assert!(trace.needs_asker());
        let account = Address([1; 20]);
        assert!(trace.plan(&account).is_err());
        trace.set_asker(&Address([2; 20]));
        assert!(!trace.needs_asker());
        let one = trace.plan(&account).unwrap();
        assert_eq!(trace.steps[0].target, Some(Address([2; 20]).to_hex()));
        assert_ne!(one.hash, trace.plan(&Address([3; 20])).unwrap().hash);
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
        let limits = "/tools/1/limits";
        let any = (&*format!("{limits}/sites"), json!(["*"]));
        let text = (&*format!("{limits}/formats"), json!(["json", "text"]));
        let aid = changed(DAO, &[any, text]).to_string();
        let fetch = Aid::parse(&aid).unwrap().doc.fetch.unwrap();
        assert_eq!(fetch.extract, ["json", "text"]);
        let from = fetch.pages.unwrap().links_from;
        assert_eq!(from.as_deref(), Some("proposal"));
        let two = (&*format!("{limits}/pagesAtOnce"), json!(2));
        let e = Aid::parse(&changed(DAO, &[two]).to_string()).unwrap_err();
        assert!(e.to_string().contains("not built"), "{e}");
    }

    /// What the model gives, as words of the call.
    #[test]
    fn a_number_of_the_model_gets_a_word_of_the_call() {
        let end = |text| Aid::parse(text).unwrap().doc.session.unwrap().tools.end;
        let dao = end(DAO);
        assert_eq!(
            (&*dao.choice, &dao.choices[0].holes[..]),
            ("", &[(4, 0)][..])
        );
        assert_eq!(dao.hashes, ["verdict"]);

        // First come the numbers, then the hashes.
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
        );
        let scored = scored.to_string();
        let scored = end(&scored);
        assert_eq!(scored.choices[0].holes, [(4, 1), (4 + 32, 0)]);
        assert_eq!((scored.numbers[0].max, scored.numbers[0].unit), (100, 1));
        let trading = end(TRADING);
        assert_eq!(trading.choices[0].holes, [(4 + 64, 0)]);
        assert_eq!(trading.numbers[0].unit, 1_000_000);
    }

    #[test]
    fn a_private_aid_computes_inside() {
        let salt = json!({"salt": format!("0x{}", "5a".repeat(32))});
        let mut aid = changed(TRADING, &[("/private", salt)]);
        let error = Aid::parse(&aid.to_string()).unwrap_err().to_string();
        assert!(error.contains("tools[3].proof"), "{error}");
        aid["tools"][3]["proof"] = json!({"type": "zk-program"});
        aid["tools"][3]["call"]
            .as_object_mut()
            .unwrap()
            .remove("target");
        let tools = Aid::parse(&aid.to_string()).unwrap().doc.tools;
        let tools = super::super::fetchloop::loop_tools(&tools).unwrap();
        assert_eq!(tools[0].name(), "pct_change");
        assert!(tools[0].describe().contains("kind=inside"));
    }

    #[test]
    fn a_provider_picks_the_model_by_name() {
        let mut aid: Value = serde_json::from_str(DAO).unwrap();
        let models = aid["agent"]["models"].as_array_mut().unwrap();
        let mut other = models[0].clone();
        other["model"] = json!("claude-sonnet-5-5");
        models.push(other);
        let text = aid.to_string();
        assert!(Aid::parse(&text).is_err());
        let aid = Aid::parse_for(&text, Some("claude-sonnet-5-5")).unwrap();
        assert_eq!(aid.doc.model.model, "claude-sonnet-5-5");
        assert!(Aid::parse_for(&text, Some("claude-opus-5-6")).is_err());
    }
}
