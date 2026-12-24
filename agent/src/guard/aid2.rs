//! `guard-aid/2`, the AID of committed sessions (guard `docs/AID.md`): the
//! agent, its tools, and the run that connects them. [`lower`] turns it into
//! the [`AidDoc`] that the rest of the agent works with, and the table that
//! [`super::native`] reads replies with.
//!
//! Who relies on an AID checks it with guard's own tool, which refuses more
//! than this reader does. Here an AID is refused if this agent would run it
//! otherwise than it says.

use super::aid::{AidCommitment, AidDoc, Session};
use super::eth::{hex0x, selector, Address};
use super::native::{Choice, EndTool, LocalTool, Readings, ToolTable};
use ai_passport::commit::random::Random;
use ai_passport::session_label::observe::dec_to_u256;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const VERSION: &str = "guard-aid/2";
const API: &str = "anthropic-messages/2023-06-01";
const ACCOUNT: &str = "<account>";
const MEMORY: &str = "memory";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: String,
    name: String,
    chain: String,
    agent: Agent,
    tools: Vec<Tool>,
    run: Run,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Agent {
    api: String,
    server: String,
    request: Request,
    api_key_bytes: u32,
    system_prompt_sha256: String,
    proof: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    model: String,
    max_tokens: u32,
    temperature: serde_json::Number,
    thinking: Value,
    tool_choice: ToolChoice,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolChoice {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Run {
    start_from: String,
    max_steps: u32,
    calls_per_reply: u32,
    commit: Commit,
    runs_per_question: u32,
    first_step_secs: u32,
    step_secs: u32,
    deadline_secs: u64,
    notaries: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    #[serde(rename = "type")]
    kind: String,
    every: String,
    random: Random,
}

/// The members of every kind of tool. `does` says which ones there must be.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Tool {
    name: String,
    when: String,
    does: String,
    proof: Option<Value>,
    definition: Option<Definition>,
    call: Option<Call>,
    shows: Option<Vec<Shown>>,
    limits: Option<Value>,
    user_agent: Option<String>,
    choices: Option<BTreeMap<String, Option<Call>>>,
    #[serde(default)]
    saves: BTreeMap<String, String>,
    /// For people.
    #[serde(rename = "ownerConfirms")]
    _owner_confirms: Option<String>,
}

/// What the model is told about a tool, as sent.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    description: String,
    input_schema: Schema,
}

/// A flat object of required strings, the only form that guard's proof reads.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Schema {
    #[serde(rename = "type")]
    kind: String,
    properties: BTreeMap<String, Argument>,
    required: Vec<String>,
    #[serde(rename = "additionalProperties")]
    additional: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Argument {
    #[serde(rename = "type")]
    kind: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    description: Option<String>,
    #[serde(
        rename = "enum",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    words: Option<Vec<String>>,
}

/// A member that may be absent, but not `null`: guard's tool would leave it
/// out of the pinned request.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(from: D) -> Result<Option<T>, D::Error> {
    T::deserialize(from).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    target: String,
    function: Option<String>,
    args: Vec<String>,
    gas: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Shown {
    name: String,
    word: u32,
    #[serde(rename = "as")]
    format: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FetchLimits {
    sites: Vec<String>,
    links_from: String,
    calls: u32,
    request_bytes: u32,
    page_bytes: u32,
    result_bytes: u32,
    all_results_bytes: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoteLimits {
    bytes: u32,
}

/// What the tools become.
#[derive(Default)]
struct Parts {
    steps: Vec<Value>,
    loop_tools: Vec<Value>,
    fetch: Option<Value>,
    max_memory: u32,
    calls: Vec<Value>,
    definitions: Vec<Value>,
    table: ToolTable,
}

/// The AID in the agent's own form. The caller keeps the hash of `raw`.
pub fn lower(raw: &Value) -> Result<AidDoc> {
    let Document {
        version,
        name,
        chain,
        agent,
        tools,
        run,
    } = serde_json::from_value(raw.clone())?;
    ensure!(version == VERSION, "AID version '{version}'");
    ensure!(agent.api == API, "agent.api '{}' is not built", agent.api);
    ensure!(agent.proof == "notary", "agent.proof must be \"notary\"");
    let choice = agent.request.tool_choice.kind;
    ensure!(
        choice == "any" || choice == "auto",
        "agent.request.tool_choice must be any or auto"
    );
    let chain_id = chain.strip_prefix("eip155:").and_then(|id| id.parse().ok());
    let chain_id = chain_id.with_context(|| format!("chain '{chain}' is not eip155:<number>"))?;
    run.check().context("run")?;
    let mut parts = Parts::default();
    for tool in tools {
        let name = tool.name.clone();
        parts
            .add(tool, &run)
            .with_context(|| format!("tool '{name}'"))?;
    }
    ensure!(!parts.table.end.name.is_empty(), "no tool ends the run");
    ensure!(
        parts.table.end.note.is_some() == (parts.max_memory > 0),
        "a note tool and the end tool's saves need each other"
    );
    let context = parts.context(&run.start_from)?;
    let mut fetch = parts
        .fetch
        .unwrap_or_else(|| json!({"allow": [], "maxFetchesPerSlot": 0}));
    fetch["maxSteps"] = json!(run.max_steps);
    let mut doc: AidDoc = serde_json::from_value(json!({
        "version": version, "name": name,
        "model": {
            "server": agent.server, "path": "/v1/messages", "model": agent.request.model,
            "temperature": agent.request.temperature, "maxTokens": agent.request.max_tokens,
            "authHeaderValueLength": agent.api_key_bytes,
            "native": {
                "tools": parts.definitions, "thinking": agent.request.thinking,
                "tool_choice": {"type": choice, "disable_parallel_tool_use": true},
            },
        },
        "systemPromptSha256": agent.system_prompt_sha256,
        "tools": parts.loop_tools, "notaryKeys": run.notaries,
        "freshness": {"maxStalenessSecs": run.deadline_secs, "maxDecisionAgeSecs": run.deadline_secs},
        "actions": {"calls": parts.calls},
        "trace": {
            "version": "guard.trace.v1", "memory": {"maxBytes": parts.max_memory},
            "steps": parts.steps, "hostText": "none", "context": context,
        },
        "fetch": fetch,
    }))?;
    doc.session = Some(Session {
        chain_id,
        commitment: AidCommitment {
            random: run.commit.random,
            first_step_secs: run.first_step_secs,
            step_secs: run.step_secs,
        },
        tools: parts.table,
    });
    Ok(doc)
}

impl Run {
    fn check(&self) -> Result<()> {
        let commit = &self.commit;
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
            self.runs_per_question == 1 && self.calls_per_reply == 1,
            "runsPerQuestion and callsPerReply above 1 are not built"
        );
        ensure!(
            self.first_step_secs > 0 && self.step_secs > 0,
            "firstStepSecs and stepSecs must be positive"
        );
        Ok(())
    }
}

impl Parts {
    fn add(&mut self, tool: Tool, run: &Run) -> Result<()> {
        ensure!(
            self.names().all(|name| name != tool.name),
            "two tools have this name"
        );
        let proof = tool.proof.clone().unwrap_or_default();
        let known = match (&*tool.does, &*tool.when) {
            ("chain.read" | "note", "start") => proof == "reread",
            ("web.fetch", "asked") => proof == "notary",
            ("compute", "asked") => proof == "rerun" || proof["zk"].is_string(),
            ("chain.call", "end") => proof.is_null(),
            (does, when) => bail!("a tool that does '{does}' at '{when}' is not built"),
        };
        ensure!(known, "proof {proof} does not go with '{}'", tool.does);
        tool.check_members()?;
        match &*tool.does {
            "chain.read" => self.read(tool),
            "note" => {
                let limits: NoteLimits = serde_json::from_value(tool.limits.unwrap_or_default())?;
                ensure!(tool.name == MEMORY, "the note must be called '{MEMORY}'");
                ensure!(limits.bytes > 0, "limits.bytes must be positive");
                self.max_memory = limits.bytes;
                Ok(())
            }
            "web.fetch" => self.fetch(tool, run),
            "compute" => self.compute(tool, &proof),
            _ => self.end(tool),
        }
    }

    /// The names that the tools so far have taken.
    fn names(&self) -> impl Iterator<Item = &str> {
        let table = &self.table;
        let readings = table.readings.iter().map(|r| &*r.step);
        let local = table.local.iter().map(|t| &*t.name);
        let memory = (self.max_memory > 0).then_some(MEMORY);
        let end = Some(&*table.end.name).filter(|name| !name.is_empty());
        let one = table.fetch.as_deref().into_iter().chain(end).chain(memory);
        readings.chain(local).chain(one)
    }

    fn read(&mut self, tool: Tool) -> Result<()> {
        let call = tool.call.context("call")?;
        let shows = tool.shows.context("shows")?;
        self.table.readings.push(Readings {
            step: tool.name.clone(),
            values: shows.iter().map(|s| s.name.clone()).collect(),
        });
        let words = shows.iter();
        let words: Vec<_> = words
            .map(|s| json!({"index": s.word, "format": s.format}))
            .collect();
        self.steps.push(json!({
            "name": tool.name, "kind": "chain.read", "target": call.target,
            "data": call.data(true)?, "toleranceBps": 0, "words": words,
        }));
        Ok(())
    }

    fn fetch(&mut self, tool: Tool, run: &Run) -> Result<()> {
        ensure!(self.fetch.is_none(), "there is one page tool already");
        let mut args = self.define(&tool)?;
        args.sort_unstable();
        ensure!(
            args == ["pointer", "url"],
            "its arguments must be url and pointer"
        );
        let limits: FetchLimits = serde_json::from_value(tool.limits.unwrap_or_default())?;
        ensure!(
            !limits.sites.iter().any(|site| site == "*"),
            "limits.sites must name the hosts"
        );
        ensure!(
            (1..=limits.all_results_bytes).contains(&limits.result_bytes),
            "limits.resultBytes is not 1 to limits.allResultsBytes"
        );
        let urls = match &*limits.links_from {
            "any" => "any",
            from if from == run.start_from => "trace",
            other => bail!("limits.linksFrom '{other}' is neither any nor run.startFrom"),
        };
        self.fetch = Some(json!({
            "allow": limits.sites, "urls": urls, "disclose": "full", "extract": ["json"],
            "maxFetchesPerSlot": limits.calls, "maxRequestBytes": limits.request_bytes,
            "maxResponseBytes": limits.page_bytes, "maxResultBytes": limits.result_bytes,
            "allResultsBytes": limits.all_results_bytes,
        }));
        self.table.user_agent = tool.user_agent.context("userAgent")?;
        self.table.fetch = Some(tool.name);
        Ok(())
    }

    fn compute(&mut self, tool: Tool, proof: &Value) -> Result<()> {
        let mut defined = self.define(&tool)?;
        let call = tool.call.context("call")?;
        let mut args = call.args.clone();
        args.sort_unstable();
        defined.sort_unstable();
        ensure!(args == defined, "call.args must name each argument once");
        self.loop_tools
            .push(match (proof["zk"].as_str(), &call.function) {
                (None, Some(function)) => json!({
                    "name": tool.name, "kind": "compute", "target": call.target,
                    "signature": function, "selector": hex0x(&selector(function)),
                }),
                (Some(circuit), None) => json!({
                    "name": tool.name, "kind": "zk", "verifier": call.target, "circuit": circuit,
                }),
                _ => bail!("call.function goes with the proof \"rerun\", and only with it"),
            });
        self.table.local.push(LocalTool {
            name: tool.name,
            args: call.args,
        });
        Ok(())
    }

    fn end(&mut self, tool: Tool) -> Result<()> {
        ensure!(
            self.table.end.name.is_empty(),
            "another tool ends the run already"
        );
        let args = self.define(&tool)?;
        let properties = &tool.definition.as_ref().context("definition")?.input_schema;
        let with_words: Vec<_> = args
            .iter()
            .filter_map(|arg| Some((arg, properties.properties[arg].words.as_ref()?)))
            .collect();
        let [(choice, words)] = with_words[..] else {
            bail!("exactly one argument must have an enum, the words of choices");
        };
        let actions = tool.choices.context("choices")?;
        ensure!(
            actions.len() == words.len() && words.iter().all(|w| actions.contains_key(w)),
            "choices must have the words of the enum of '{choice}'"
        );
        let mut choices = Vec::new();
        for (word, call) in actions {
            let intent = call
                .as_ref()
                .map(|call| self.intent(call))
                .transpose()
                .with_context(|| format!("choice '{word}'"))?;
            choices.push(Choice { word, intent });
        }
        let note = match tool.saves.iter().collect::<Vec<_>>()[..] {
            [] => None,
            [(arg, to)] if to == MEMORY && args.contains(arg) && arg != choice => Some(arg.clone()),
            _ => bail!("saves must be one free argument to '{MEMORY}'"),
        };
        self.table.end = EndTool {
            name: tool.name,
            choice: choice.clone(),
            args,
            note,
            choices,
        };
        Ok(())
    }

    fn intent(&mut self, call: &Call) -> Result<Value> {
        let (data, function) = (call.data(false)?, call.function.as_ref());
        self.calls.push(json!({
            "target": call.target, "selector": hex0x(&selector(function.context("function")?)),
        }));
        Ok(json!({
            "target": Address::parse(&call.target)?.to_hex(), "data": data,
            "value": "0",
            "gasLimit": call.gas.context("gas")?,
        }))
    }

    /// Adds what the model is told about `tool`; returns its arguments.
    fn define(&mut self, tool: &Tool) -> Result<Vec<String>> {
        let definition = tool.definition.as_ref().context("definition")?;
        let schema = &definition.input_schema;
        let (args, properties) = (schema.required.clone(), &schema.properties);
        ensure!(
            args.len() == properties.len() && properties.keys().all(|a| args.contains(a)),
            "definition: every argument must be required, once"
        );
        ensure!(
            schema.kind == "object"
                && !schema.additional
                && properties.values().all(|a| a.kind == "string"),
            "definition: only an object of strings, without additionalProperties"
        );
        let mut definition = json!(definition);
        definition["name"] = json!(tool.name);
        self.definitions.push(definition);
        Ok(args)
    }

    /// Where the block and the time of the run come from.
    fn context(&self, start: &str) -> Result<Value> {
        let mut readings = self.table.readings.iter().zip(&self.steps);
        let (names, step) = readings
            .find(|(r, _)| r.step == start)
            .with_context(|| format!("run.startFrom '{start}' is no chain.read tool"))?;
        let word = |name: &str| {
            let at = names.values.iter().position(|v| v == name);
            let at = at.with_context(|| format!("tool '{start}' shows no '{name}'"))?;
            anyhow::Ok(step["words"][at]["index"].clone())
        };
        Ok(json!({"step": start, "blockWord": word("block")?, "timeWord": word("time")?}))
    }
}

impl Tool {
    /// Refuses a member that this kind of tool would ignore.
    fn check_members(&self) -> Result<()> {
        let own: &[&str] = match &*self.does {
            "chain.read" => &["call", "shows"],
            "note" => &["limits"],
            "web.fetch" => &["definition", "limits", "userAgent"],
            "compute" => &["definition", "call"],
            _ => &["definition", "limits", "choices", "saves"],
        };
        for (member, there) in [
            ("definition", self.definition.is_some()),
            ("call", self.call.is_some()),
            ("shows", self.shows.is_some()),
            ("limits", self.limits.is_some()),
            ("userAgent", self.user_agent.is_some()),
            ("choices", self.choices.is_some()),
            ("saves", !self.saves.is_empty()),
        ] {
            ensure!(
                !there || own.contains(&member),
                "'{member}' does not go with '{}'",
                self.does
            );
        }
        let gas = self.call.as_ref().and_then(|call| call.gas);
        ensure!(gas.is_none(), "only a call of choices has gas");
        Ok(())
    }
}

impl Call {
    /// The call data. With `account`, `<account>` may stand for an address.
    fn data(&self, account: bool) -> Result<String> {
        let function = self.function.as_deref().context("function")?;
        let types = function
            .split_once('(')
            .and_then(|(_, rest)| rest.strip_suffix(')'))
            .with_context(|| format!("'{function}' is not a function signature"))?;
        let types: Vec<_> = types.split(',').filter(|t| !t.is_empty()).collect();
        ensure!(
            types.len() == self.args.len(),
            "{function}: wrong number of args"
        );
        let mut data = hex0x(&selector(function));
        for (kind, arg) in types.into_iter().zip(&self.args) {
            if account && kind == "address" && arg == ACCOUNT {
                data.push_str(ACCOUNT);
                continue;
            }
            let word = match kind {
                "address" => Address::parse(arg)?.word(),
                "bool" => {
                    let mut word = [0; 32];
                    word[31] = u8::from(arg.parse::<bool>()?);
                    word
                }
                _ if kind.starts_with("uint") => {
                    dec_to_u256(arg).with_context(|| format!("'{arg}' is not a {kind}"))?
                }
                _ => bail!("{function}: arguments of type {kind} are not built"),
            };
            data.push_str(&hex::encode(word));
        }
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::super::aid::Aid;
    use super::*;

    const TRADING: &str = include_str!("../../guard/aid2.trading.json");
    const DAO: &str = include_str!("../../guard/aid2.dao.json");

    /// Expected values: guard's `guard-session-host settings` on the same files.
    #[test]
    fn reads_the_aids_of_guard() {
        let account = Address::parse("0x00000000000000000000000000000000000000aa").unwrap();
        for (text, hash, plan) in [
            (
                TRADING,
                "0x797544d02bcd958fc649321415ffecd60b6d85d075f71ebc7c12c25fd9abf658",
                "0x506cae882c71a4a77100afcb412c3b89d43b3aecbb13e4c48177fb481daccbe8",
            ),
            (
                DAO,
                "0x6ddc536e3fc37f72e00b0e19e10197af85d8bdc61cfa96d1104a878ac9cc6a7e",
                "0x87077bae52bf8d08dfe8da8b4849b9938bce8e36e0dedeca3442b9eb012943b7",
            ),
        ] {
            let aid = Aid::parse(text).unwrap();
            assert_eq!(aid.hash_hex(), hash);
            let trace = aid.doc.trace.as_ref().unwrap();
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
        assert_eq!(table.readings[0].values, ["slot", "block", "time"]);
        assert_eq!(table.end.note.as_deref(), Some("note"));
        let buy = table.end.choices.iter().find(|c| c.word == "buy").unwrap();
        let buy = buy.intent.as_ref().unwrap();
        let data = buy["data"].as_str().unwrap();
        assert!(data.starts_with("0xdf791e50") && data.len() == 2 + 8 + 3 * 64);
        assert!(aid.allows_intent(buy["target"].as_str().unwrap(), data));
        let native = aid.doc.model.native.as_ref().unwrap();
        assert_eq!(native.tools.as_array().unwrap().len(), 3);
        assert_eq!(native.tool_choice["disable_parallel_tool_use"], true);
        let dao = Aid::parse(DAO).unwrap();
        assert_eq!(dao.doc.fetch.unwrap().max_steps, 7);
        assert_eq!(dao.doc.session.unwrap().commitment.step_secs, 90);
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
            assert_eq!(aid.doc.model.native.unwrap().tools, Value::from(want));
        }
    }

    #[test]
    fn what_this_agent_would_not_do_is_refused() {
        let good: Value = serde_json::from_str(TRADING).unwrap();
        for (path, new, why) in [
            ("/run/commit/type", json!("witnesses"), "not built"),
            ("/run/commit/every", json!("run"), "not built"),
            ("/run/commit/random", json!("dice"), "unknown variant"),
            ("/run/runsPerQuestion", json!(2), "not built"),
            ("/run/callsPerReply", json!(4), "not built"),
            ("/run/stepSecs", json!(0), "positive"),
            ("/run/startFrom", json!("read_page"), "no chain.read"),
            ("/agent/api", json!("x"), "not built"),
            ("/agent/proof", json!("tee"), "notary"),
            ("/tools/0/when", json!("asked"), "not built"),
            ("/tools/0/proof", json!("notary"), "does not go with"),
            ("/tools/0/call/function", json!("clock(bytes)"), "not built"),
            ("/tools/1/name", json!("clock"), "two tools"),
            ("/tools/2/limits/sites", json!(["*"]), "name the hosts"),
            ("/tools/2/limits/linksFrom", json!("memory"), "neither"),
            (
                "/tools/3/call/args",
                json!(["before", "before"]),
                "each argument",
            ),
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
}
