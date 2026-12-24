//! The `tools` of an AID, each turned into what the run uses it for.

use super::document::{Call, Definition, FetchLimits, NoteLimits, Run, Tool};
use crate::guard::eth::{hex0x, selector, Address, CallData};
use crate::guard::fetch::{FetchPolicy, Links};
use crate::guard::local::{LocalTool, ToolKind};
use crate::guard::native::{Choice, EndTool, Readings, ToolTable};
use crate::guard::numbers::uint_word;
use crate::guard::trace::plan::{ContextWords, PlanSpec, ReadSpec};
use crate::guard::Intent;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};

const ACCOUNT: &str = "<account>";
const MEMORY: &str = "memory";

/// What the tools become.
pub(super) struct Parts {
    pub plan: PlanSpec,
    pub fetch: FetchPolicy,
    pub table: ToolTable,
    /// What the model is told about the tools.
    pub definitions: Vec<Value>,
}

impl Parts {
    pub fn read(tools: Vec<Tool>, run: &Run) -> Result<Self> {
        let mut reader = Reader::default();
        for tool in tools {
            let name = tool.name.clone();
            reader
                .add(tool, run)
                .with_context(|| format!("tool '{name}'"))?;
        }
        ensure!(!reader.table.end.name.is_empty(), "no tool ends the run");
        ensure!(
            reader.table.end.note.is_some() == (reader.max_memory > 0),
            "a note tool and the end tool's saves need each other"
        );
        let context = reader.context(&run.start_from)?;
        let mut fetch = reader.fetch.unwrap_or_default();
        fetch.max_steps = run.max_steps;
        fetch.validate()?;
        Ok(Self {
            plan: PlanSpec::new(reader.reads, context, reader.max_memory)?,
            fetch,
            table: reader.table,
            definitions: reader.definitions,
        })
    }
}

#[derive(Default)]
struct Reader {
    reads: Vec<ReadSpec>,
    fetch: Option<FetchPolicy>,
    max_memory: u32,
    definitions: Vec<Value>,
    table: ToolTable,
}

impl Reader {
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
        let words = shows.iter().map(|shown| {
            let index = u8::try_from(shown.word).ok();
            let index = index.with_context(|| format!("word {} is above 255", shown.word))?;
            Ok((index, shown.format.parse()?))
        });
        self.reads.push(ReadSpec {
            name: tool.name.clone(),
            target: Address::parse(&call.target)?,
            data: call.data(true)?,
            words: words.collect::<Result<_>>()?,
        });
        self.table.readings.push(Readings {
            step: tool.name,
            values: shows.into_iter().map(|s| s.name).collect(),
        });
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
        let links = match &*limits.links_from {
            "any" => Links::Any,
            from if from == run.start_from => Links::Trace,
            other => bail!("limits.linksFrom '{other}' is neither any nor run.startFrom"),
        };
        self.fetch = Some(FetchPolicy {
            sites: limits.sites,
            links,
            calls: limits.calls,
            request_bytes: limits.request_bytes,
            page_bytes: limits.page_bytes,
            result_bytes: limits.result_bytes,
            all_results_bytes: limits.all_results_bytes,
            max_steps: run.max_steps,
        });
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
        let target = Address::parse(&call.target)?;
        let kind = match (proof["zk"].as_str(), &call.function) {
            (None, Some(function)) => ToolKind::compute(target, function)?,
            (Some(circuit), None) => ToolKind::zk(target, circuit)?,
            _ => bail!("call.function goes with the proof \"rerun\", and only with it"),
        };
        let tool = LocalTool {
            name: tool.name,
            args: call.args,
            kind,
        };
        tool.check_name()?;
        self.table.local.push(tool);
        Ok(())
    }

    fn end(&mut self, tool: Tool) -> Result<()> {
        ensure!(
            self.table.end.name.is_empty(),
            "another tool ends the run already"
        );
        let args = self.define(&tool)?;
        let schema = &tool.definition.as_ref().context("definition")?.input_schema;
        let with_words: Vec<_> = args
            .iter()
            .filter_map(|arg| Some((arg, schema.properties.get(arg)?.words.as_ref()?)))
            .collect();
        let [(choice, words)] = with_words[..] else {
            bail!("exactly one argument must have an enum, the words of choices");
        };
        let actions = tool.choices.context("choices")?;
        ensure!(
            actions.len() == words.len() && words.iter().all(|w| actions.contains_key(w)),
            "choices must have the words of the enum of '{choice}'"
        );
        let choices = actions.into_iter().map(|(word, call)| {
            let intent = call.as_ref().map(Call::intent).transpose();
            let intent = intent.with_context(|| format!("choice '{word}'"))?;
            Ok(Choice { word, intent })
        });
        let choices = choices.collect::<Result<_>>()?;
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

    /// Adds what the model is told about `tool`; returns its arguments.
    fn define(&mut self, tool: &Tool) -> Result<Vec<String>> {
        let definition = tool.definition.as_ref().context("definition")?;
        definition.check()?;
        let mut sent = json!(definition);
        sent["name"] = json!(tool.name);
        self.definitions.push(sent);
        Ok(definition.input_schema.required.clone())
    }

    /// Where the block and the time of the run come from.
    fn context(&self, start: &str) -> Result<ContextWords> {
        let mut readings = self.table.readings.iter().zip(&self.reads);
        let (names, read) = readings
            .find(|(r, _)| r.step == start)
            .with_context(|| format!("run.startFrom '{start}' is no chain.read tool"))?;
        let word = |name: &str| {
            let at = names.values.iter().position(|v| v == name);
            let at = at.with_context(|| format!("tool '{start}' shows no '{name}'"))?;
            anyhow::Ok(read.words[at].0)
        };
        Ok(ContextWords {
            step: start.to_owned(),
            block_word: word("block")?,
            time_word: word("time")?,
        })
    }
}

impl Definition {
    fn check(&self) -> Result<()> {
        let schema = &self.input_schema;
        let (args, properties) = (&schema.required, &schema.properties);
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
        Ok(())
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
    fn intent(&self) -> Result<Intent> {
        Ok(Intent {
            data: hex0x(&self.data(false)?.bytes),
            target: Address::parse(&self.target)?.to_hex(),
            value: "0".into(),
            gas_limit: self.gas.context("gas")?,
        })
    }

    /// The call data. With `account`, `<account>` may stand for an address.
    fn data(&self, account: bool) -> Result<CallData> {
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
        let mut data = CallData::new(selector(function));
        for (kind, arg) in types.into_iter().zip(&self.args) {
            let word = match kind {
                "address" if account && arg == ACCOUNT => {
                    data.push_account();
                    continue;
                }
                "address" => Address::parse(arg)?.word(),
                "bool" => {
                    let mut word = [0; 32];
                    word[31] = u8::from(arg.parse::<bool>()?);
                    word
                }
                _ if kind.starts_with("uint") => {
                    uint_word(arg).with_context(|| format!("'{arg}' is not a {kind}"))?
                }
                _ => bail!("{function}: arguments of type {kind} are not built"),
            };
            data.push(&word);
        }
        Ok(data)
    }
}
