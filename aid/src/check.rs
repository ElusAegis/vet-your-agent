//! What the types cannot say. All problems are collected, so that a person can fix them in one go.

use std::collections::BTreeSet;

use crate::call::{encode, types};
use crate::document::{
    ArgumentType, Compute, ComputeProof, Definition, Document, Fetch, Finish, LinksFrom, Model,
    Note, NotebookEdit, NumberRule, Read, ReadTarget, Shown, ThinkingType, Tool, ToolChoiceType,
};
use crate::json::MAX_WHOLE;
use crate::Problems;

/// The name that the prompt gives to the note of the last run.
const MEMORY: &str = "memory";
/// The name of the start tool in `DaoAgentSetup` of GUARD: every agent of a DAO has it.
const DAO_START: &str = "proposal";
/// The arguments of the tool that reads a page, sorted.
const FETCH_ARGS: [&str; 2] = ["pointer", "url"];
/// The longest run (`MAX_LOOP_STEPS` in the contracts).
const MAX_STEPS: u8 = 16;
/// What is read at the start and the steps after it (`CommittedSlotVerifier.MAX_STEPS`).
const MAX_TRACE_STEPS: usize = 32;
const MAX_PAGES_AT_ONCE: u8 = 3;
/// The proof voids a reply whose call is longer than 1,536 bytes, so a note must fit well within it.
const MAX_NOTE: u32 = 1024;
const MAX_NOTEBOOK: u32 = 8192;
const MAX_GAS: u64 = 10_000_000;
const MAX_MODELS: usize = 8;
const MAX_COMPUTE_ARGS: usize = 16;
/// The longest round of `ProviderPool` and `WalletRounds`.
const MAX_DEADLINE_SECS: u64 = 86_400;
/// The one circuit that the proof knows.
const CIRCUIT: &str = "sma_v1";
/// The one function that the proof program computes itself.
const INSIDE: &str = "pctChange(int256,int256)";

pub fn check(document: &Document) -> Result<(), Problems> {
    let mut checker = Checker::default();
    checker.agent(document);
    checker.tools(document);
    checker.run(document);
    checker.notebook(document);
    checker.private(document);
    match checker.found.0.is_empty() {
        true => Ok(()),
        false => Err(checker.found),
    }
}

#[derive(Default)]
struct Checker {
    found: Problems,
}

impl Checker {
    fn add(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.found.add(path, message);
    }

    /// Adds `message` unless `good`.
    fn need(&mut self, good: bool, path: &str, message: impl Into<String>) {
        if !good {
            self.add(path, message);
        }
    }

    fn agent(&mut self, document: &Document) {
        let agent = &document.agent;
        self.need(
            is_host(&agent.server),
            "agent.server",
            format!(
                "{:?} is not a host in lower case, without a port",
                agent.server
            ),
        );
        self.need(
            !agent.system_prompt.trim().is_empty(),
            "agent.systemPrompt",
            "is empty",
        );
        self.need(
            (1..=MAX_MODELS).contains(&agent.models.len()),
            "agent.models",
            format!("has not 1 to {MAX_MODELS} models"),
        );
        let mut names = BTreeSet::new();
        for (i, model) in agent.models.iter().enumerate() {
            let path = format!("agent.models[{i}]");
            self.model(model, &path);
            // An account names its model by the name.
            self.need(
                names.insert(&model.model),
                &path,
                "has the model of another entry",
            );
        }
    }

    fn model(&mut self, model: &Model, path: &str) {
        let name = &model.model;
        let known = |b: u8| b.is_ascii_graphic() && !b"\"\\".contains(&b);
        self.need(
            !name.is_empty() && name.bytes().all(known),
            &format!("{path}.model"),
            format!("{name:?} is not a name of printable characters without quotes"),
        );
        let temperature = model.temperature.as_f64();
        self.need(
            temperature.is_some_and(|t| (0.0..=1.0).contains(&t)),
            &format!("{path}.temperature"),
            "is not 0 to 1",
        );
        self.need(model.max_tokens > 0, &format!("{path}.max_tokens"), "is 0");
        self.need(
            model.tool_choice.kind == ToolChoiceType::Auto
                || model.thinking.kind == ThinkingType::Disabled,
            &format!("{path}.tool_choice"),
            "may be \"any\" only if thinking is disabled",
        );
    }

    fn tools(&mut self, document: &Document) {
        let mut names = BTreeSet::new();
        for (i, tool) in document.tools.iter().enumerate() {
            let path = format!("tools[{i}]");
            let name = tool.name();
            self.name(name, 128, &format!("{path}.name"));
            // `any` means something else in linksFrom, and `model` in the trace.
            self.need(
                !["any", "model"].contains(&name),
                &format!("{path}.name"),
                format!("{name:?} is a reserved name"),
            );
            self.need(
                names.insert(name),
                &format!("{path}.name"),
                format!("two tools are called {name:?}"),
            );
            match tool {
                Tool::Read(tool) => self.read(tool, &path),
                Tool::Note(tool) => self.note(tool, &path),
                Tool::Notebook(tool) => self.need(
                    (1..=MAX_NOTEBOOK).contains(&tool.limits.bytes),
                    &format!("{path}.limits.bytes"),
                    format!("is not 1 to {MAX_NOTEBOOK}"),
                ),
                Tool::NotebookAppend(tool) => self.edit(tool, &["text"], &path),
                Tool::NotebookReplace(tool) => self.edit(tool, &["old", "new"], &path),
                Tool::Fetch(tool) => self.fetch(tool, document, &path),
                Tool::Compute(tool) => self.compute(tool, &path),
                Tool::Finish(tool) => self.finish(tool, &path),
            }
        }
        // The order in which they run.
        let place = |tool: &Tool| match tool {
            Tool::Read(_) | Tool::Note(_) | Tool::Notebook(_) => 0,
            Tool::Fetch(_) | Tool::Compute(_) => 1,
            Tool::NotebookAppend(_) | Tool::NotebookReplace(_) => 1,
            Tool::Finish(_) => 2,
        };
        self.need(
            document.tools.is_sorted_by_key(place),
            "tools",
            "the tools of the start come first, and the one that ends the run last",
        );
        let count =
            |kind: fn(&Tool) -> bool| document.tools.iter().filter(|tool| kind(tool)).count();
        let notes = count(|tool| matches!(tool, Tool::Note(_)));
        let pages = count(|tool| matches!(tool, Tool::Fetch(_)));
        let ends = count(|tool| matches!(tool, Tool::Finish(_)));
        let edits =
            count(|tool| matches!(tool, Tool::NotebookAppend(_) | Tool::NotebookReplace(_)));
        self.need(
            ends > 0,
            "tools",
            "no tool ends the run: one needs \"does\": \"finish\"",
        );
        self.need(ends < 2, "tools", "more than one tool ends the run");
        self.need(pages < 2, "tools", "more than one tool reads pages");
        self.need(notes < 2, "tools", "more than one tool is a note");
        self.need(
            pages > 0 || document.computes().next().is_none() && edits == 0,
            "tools",
            "a tool that computes or edits the notebook needs a web.fetch tool, whose limits.allResultsBytes \
             bounds its results too",
        );
        let saves = document.tools.iter().any(|tool| match tool {
            Tool::Finish(tool) => tool.saves.is_some(),
            _ => false,
        });
        self.need(
            saves == (notes > 0),
            "tools",
            "a note tool and the `saves` of the tool that ends the run need each other",
        );
    }

    fn read(&mut self, tool: &Read, path: &str) {
        if let Err(error) = encode(&tool.call.function, &tool.call.args) {
            self.add(format!("{path}.call"), error);
        }
        self.need(!tool.shows.is_empty(), &format!("{path}.shows"), "is empty");
        let (mut names, mut words) = (BTreeSet::new(), BTreeSet::new());
        for (i, shown) in tool.shows.iter().enumerate() {
            let path = format!("{path}.shows[{i}]");
            self.name(&shown.name, 64, &format!("{path}.name"));
            self.need(
                names.insert(&shown.name),
                &path,
                format!("{:?} is shown twice", shown.name),
            );
            let Some(span) = shown.span() else {
                let known =
                    "uint, int, units(<decimals>), ascii(<words>) or a price_sqrtx96 format";
                self.add(
                    format!("{path}.as"),
                    format!("{:?} is not {known}", shown.format),
                );
                continue;
            };
            let first = usize::from(shown.word);
            self.need(first + span <= 256, &path, "goes past word 255");
            for word in first..first + span {
                self.need(
                    words.insert(word),
                    &path,
                    format!("word {word} is shown twice"),
                );
            }
        }
    }

    fn note(&mut self, tool: &Note, path: &str) {
        self.need(
            tool.name == MEMORY,
            &format!("{path}.name"),
            format!("the prompt calls the note {MEMORY:?}, so the tool must"),
        );
        self.need(
            (1..=MAX_NOTE).contains(&tool.limits.bytes),
            &format!("{path}.limits.bytes"),
            format!("is not 1 to {MAX_NOTE}"),
        );
    }

    /// A tool that changes the notebook, with these arguments in this order.
    fn edit(&mut self, tool: &NotebookEdit, arguments: &[&str], path: &str) {
        self.definition(&tool.definition, path);
        self.only_strings(&tool.definition, path);
        self.need(
            tool.definition.input_schema.required == arguments,
            &format!("{path}.definition.input_schema.required"),
            format!("is not {arguments:?}"),
        );
    }

    fn notebook(&mut self, document: &Document) {
        let count = |kind: fn(&Tool) -> bool| document.tools.iter().filter(|t| kind(t)).count();
        let parts = [
            count(|tool| matches!(tool, Tool::Notebook(_))),
            count(|tool| matches!(tool, Tool::NotebookAppend(_))),
            count(|tool| matches!(tool, Tool::NotebookReplace(_))),
        ];
        self.need(
            parts == [0; 3] || parts == [1; 3],
            "tools",
            "notebook, notebook.append and notebook.replace go together, one of each",
        );
    }

    /// Nothing of a private AID may be in what the contracts get.
    fn private(&mut self, document: &Document) {
        if document.private.is_none() {
            return;
        }
        for (i, tool) in document.tools.iter().enumerate() {
            match tool {
                Tool::Compute(tool) => self.need(
                    tool.proof == ComputeProof::Program,
                    &format!("tools[{i}].proof"),
                    "is not \"zk-program\": with any other, the arguments of a private AID go on chain",
                ),
                Tool::Read(tool) => {
                    self.need(
                        tool.call.target != ReadTarget::Asker,
                        &format!("tools[{i}].call.target"),
                        "is \"<asker>\": whoever asks a private AID could not read it",
                    );
                    // The same agent with the address of the DAO's contract written out.
                    self.need(
                        tool.name != DAO_START,
                        &format!("tools[{i}].name"),
                        "is the start tool of a DAO's agent, whose members could not read a private AID",
                    );
                }
                _ => {}
            }
        }
        self.need(
            document.notebook().is_none() || document.note().is_none(),
            "tools",
            "a private AID with a notebook has no note: the note goes on chain, and could carry the notebook",
        );
    }

    fn fetch(&mut self, tool: &Fetch, document: &Document, path: &str) {
        self.definition(&tool.definition, path);
        self.only_strings(&tool.definition, path);
        let arguments = tool.definition.input_schema.properties.keys();
        self.need(
            arguments.eq(FETCH_ARGS),
            &format!("{path}.definition"),
            "its arguments are not url and pointer",
        );
        let agent = &tool.user_agent;
        self.need(
            agent.bytes().all(|b| (0x20..=0x7e).contains(&b))
                && agent.trim() == agent
                && (1..=128).contains(&agent.len()),
            &format!("{path}.userAgent"),
            "is not 1 to 128 printable characters",
        );
        let limits = &tool.limits;
        let path = format!("{path}.limits");
        self.need(
            !limits.sites.is_empty(),
            &format!("{path}.sites"),
            "is empty",
        );
        self.once(&limits.sites, &format!("{path}.sites"));
        self.once(&limits.formats, &format!("{path}.formats"));
        self.need(
            (1..=MAX_STEPS).contains(&limits.max_calls),
            &format!("{path}.maxCalls"),
            format!("is not 1 to {MAX_STEPS}"),
        );
        for (i, site) in limits.sites.iter().enumerate() {
            self.need(
                is_site(site),
                &format!("{path}.sites[{i}]"),
                format!(
                    "{site:?} is not a host in lower case (or host:port with another port than 443), \"*.domain\", \
                     one of them with a path, or \"*\""
                ),
            );
        }
        match &limits.links_from {
            // A failed read costs the stake, so somebody must have chosen the address.
            LinksFrom::Any => self.need(
                !limits.sites.iter().any(|site| site == "*"),
                &format!("{path}.sites"),
                "may be \"*\" only if linksFrom names a start tool",
            ),
            LinksFrom::Tool(from) => self.need(
                document.reads().any(|read| read.name == *from),
                &format!("{path}.linksFrom"),
                format!("{from:?} is neither \"any\" nor a chain.read tool"),
            ),
        }
        self.need(
            (1..=MAX_PAGES_AT_ONCE).contains(&limits.pages_at_once),
            &format!("{path}.pagesAtOnce"),
            format!("is not 1 to {MAX_PAGES_AT_ONCE}"),
        );
        self.need(
            !limits.formats.is_empty(),
            &format!("{path}.formats"),
            "is empty",
        );
        // The smallest that the agent takes. The largest depends on the notary: `agent --print-plan` checks it.
        self.need(
            limits.request_bytes as usize >= 64 + agent.len(),
            &format!("{path}.requestBytes"),
            "is too small for a request",
        );
        self.need(
            limits.page_bytes >= 256,
            &format!("{path}.pageBytes"),
            "is below 256",
        );
        self.need(
            (1..=limits.all_results_bytes).contains(&limits.result_bytes),
            &format!("{path}.resultBytes"),
            "is not 1 to allResultsBytes",
        );
    }

    fn compute(&mut self, tool: &Compute, path: &str) {
        self.definition(&tool.definition, path);
        self.only_strings(&tool.definition, path);
        let given: BTreeSet<_> = tool.call.args.iter().collect();
        let count = tool.call.args.len();
        self.need(
            given.len() == count
                && given
                    .into_iter()
                    .eq(tool.definition.input_schema.properties.keys()),
            &format!("{path}.call.args"),
            "does not name each argument of the definition once",
        );
        self.need(
            (1..=MAX_COMPUTE_ARGS).contains(&count),
            &format!("{path}.call.args"),
            format!("has not 1 to {MAX_COMPUTE_ARGS} arguments"),
        );
        // The proof takes the zero address for a function of its own.
        let inside = tool.proof == ComputeProof::Program;
        let target = format!("{path}.call.target");
        if inside {
            self.need(
                tool.call.target.is_none(),
                &target,
                "must go: the proof \"zk-program\" calls no contract",
            );
        } else {
            self.need(
                tool.call.target.is_some_and(|target| target.0 != [0; 20]),
                &target,
                "is missing, or the zero address",
            );
        }
        let function = format!("{path}.call.function");
        match (&tool.proof, &tool.call.function) {
            (ComputeProof::Onchain, Some(signature)) => {
                let types = types(signature).unwrap_or_default();
                let fits = types == ["int256[]"]
                    || (types.len() == count && types.iter().all(|t| *t == "int256"));
                let message = format!("{signature:?} is not name(int256,...) with {count} arguments, or name(int256[])");
                self.need(fits, &function, message);
            }
            (ComputeProof::Circuit(circuit), None) => self.need(
                circuit == CIRCUIT,
                &format!("{path}.proof.circuit"),
                format!("{circuit:?} is not a circuit that the proof knows ({CIRCUIT})"),
            ),
            (ComputeProof::Program, Some(signature)) => self.need(
                signature == INSIDE && count == 2,
                &function,
                format!("{signature:?} is not {INSIDE}, the one function of the proof program"),
            ),
            _ => self.add(
                function,
                "goes with the proofs \"onchain-compute\" and \"zk-program\", and only with them",
            ),
        }
    }

    fn finish(&mut self, tool: &Finish, path: &str) {
        self.definition(&tool.definition, path);
        let properties = &tool.definition.input_schema.properties;
        let integers = properties
            .iter()
            .filter(|(_, a)| a.kind == ArgumentType::Integer);
        self.need(
            integers.map(|(arg, _)| arg).eq(tool.numbers.keys()),
            &format!("{path}.numbers"),
            "must have a range for each integer argument, and for no other",
        );
        for (arg, rule) in &tool.numbers {
            self.number(rule, &format!("{path}.numbers.{arg}"));
        }
        for (i, arg) in tool.hashes.iter().enumerate() {
            let free = properties
                .get(arg)
                .is_some_and(|a| a.kind == ArgumentType::String)
                && tool.choice() != Some(arg)
                && tool.saves.as_ref() != Some(arg)
                && !tool.hashes[..i].contains(arg);
            self.need(
                free,
                &format!("{path}.hashes[{i}]"),
                format!("{arg:?} is not a text of its own among the arguments"),
            );
        }
        self.choices(tool, path);
        let actions: Vec<_> = tool.actions().into_iter().filter_map(|(_, a)| a).collect();
        let used = |arg: &str| {
            let hole = format!("<{arg}>");
            actions.iter().any(|action| action.args.contains(&hole))
        };
        for arg in tool.numbers.keys() {
            self.need(
                used(arg),
                &format!("{path}.numbers.{arg}"),
                "no call uses this number",
            );
        }
        for (i, arg) in tool.hashes.iter().enumerate() {
            self.need(
                used(arg),
                &format!("{path}.hashes[{i}]"),
                "no call uses this hash",
            );
        }
        if let Some(arg) = &tool.saves {
            let free = properties.contains_key(arg)
                && tool.choice() != Some(arg)
                && !tool.numbers.contains_key(arg);
            self.need(
                free,
                &format!("{path}.saves"),
                format!("{arg:?} is not an argument of free text"),
            );
        }
    }

    fn number(&mut self, rule: &NumberRule, path: &str) {
        self.need(
            rule.from <= rule.to && rule.to < MAX_WHOLE,
            path,
            "needs from <= to < 2^53",
        );
        if let Err(error) = rule.largest() {
            self.add(format!("{path}.unit"), error);
        }
    }

    /// Either one call for every answer, or one entry for each word of the one argument with an enum.
    fn choices(&mut self, tool: &Finish, path: &str) {
        let properties = &tool.definition.input_schema.properties;
        let with_words = properties
            .iter()
            .filter_map(|(arg, a)| Some((arg, a.words.as_ref()?)));
        let with_words: Vec<_> = with_words.collect();
        match (&tool.choices, &tool.call) {
            (None, Some(_)) => {
                self.need(
                    with_words.iter().all(|(arg, _)| tool.hashes.contains(arg)),
                    &format!("{path}.call"),
                    "with `call` only an argument in `hashes` has an enum: other words need `choices`",
                );
                for (arg, words) in with_words {
                    let once: BTreeSet<_> = words.iter().collect();
                    self.need(
                        once.len() == words.len(),
                        &format!("{path}.definition.input_schema.properties.{arg}.enum"),
                        "has a word twice",
                    );
                }
            }
            (Some(choices), None) => {
                let [(_, words)] = with_words[..] else {
                    let message = "exactly one argument must have an enum, the words of `choices`";
                    return self.add(format!("{path}.definition"), message);
                };
                let listed: BTreeSet<_> = words.iter().collect();
                self.need(
                    listed.len() == words.len() && listed.into_iter().eq(choices.keys()),
                    &format!("{path}.choices"),
                    "must have the words of the enum, each once",
                );
            }
            _ => return self.add(path, "it needs either `choices` or `call`"),
        }
        // What is wrong with a number is said there.
        let numbers = tool.numbers.values().all(|rule| rule.largest().is_ok());
        for (word, action) in tool.actions() {
            let Some(action) = action else { continue };
            let path = match word {
                "" => format!("{path}.call"),
                word => format!("{path}.choices.{word}"),
            };
            self.need(
                (1..=MAX_GAS).contains(&action.gas_limit),
                &format!("{path}.gasLimit"),
                format!("is not 1 to {MAX_GAS}"),
            );
            match action.data(tool) {
                Err(error) if numbers => self.add(path, error),
                _ => {}
            }
        }
    }

    fn definition(&mut self, definition: &Definition, path: &str) {
        let schema = &definition.input_schema;
        let path = format!("{path}.definition.input_schema");
        let listed: BTreeSet<_> = schema.required.iter().collect();
        self.need(
            listed.len() == schema.required.len()
                && listed.into_iter().eq(schema.properties.keys()),
            &format!("{path}.required"),
            "every argument must be required, once",
        );
        self.need(
            !schema.additional,
            &format!("{path}.additionalProperties"),
            "must be false",
        );
        for (name, argument) in &schema.properties {
            let path = format!("{path}.properties.{name}");
            self.name(name, 64, &path);
            if let Some(words) = &argument.words {
                let path = format!("{path}.enum");
                self.need(!words.is_empty(), &path, "is empty");
                self.need(
                    argument.kind == ArgumentType::String,
                    &path,
                    "goes only with a string",
                );
                self.need(
                    !words.iter().any(String::is_empty),
                    &path,
                    "has an empty word",
                );
            }
        }
    }

    /// Only the tool that ends the run takes numbers, or a word of a list: nothing checks a list of another tool.
    fn only_strings(&mut self, definition: &Definition, path: &str) {
        for (name, argument) in &definition.input_schema.properties {
            self.need(
                argument.kind == ArgumentType::String,
                &format!("{path}.definition.input_schema.properties.{name}.type"),
                "only the tool that ends the run takes integers",
            );
            self.need(
                argument.words.is_none(),
                &format!("{path}.definition.input_schema.properties.{name}.enum"),
                "only the tool that ends the run has a list of words",
            );
        }
    }

    fn run(&mut self, document: &Document) {
        let run = &document.run;
        self.need(
            (1..=MAX_STEPS).contains(&run.max_steps),
            "run.maxSteps",
            format!("is not 1 to {MAX_STEPS}"),
        );
        self.need(
            document.reads().count() + usize::from(run.max_steps) <= MAX_TRACE_STEPS,
            "run.maxSteps",
            format!("together with the chain.read tools it is more than {MAX_TRACE_STEPS} steps"),
        );
        let deadline = run.deadline_secs.get();
        self.need(
            deadline <= MAX_DEADLINE_SECS,
            "run.deadlineSecs",
            format!("is more than {MAX_DEADLINE_SECS}, the longest round of the contracts"),
        );
        self.need(
            u64::from(run.first_commit_secs.get()) < deadline,
            "run.firstCommitSecs",
            "is not less than run.deadlineSecs, so it limits nothing",
        );
        self.notary(document);
        let from = &run.start_from;
        let Some(start) = document.reads().find(|read| read.name == *from) else {
            return self.add("run.startFrom", format!("{from:?} is no chain.read tool"));
        };
        for name in ["block", "time"] {
            let shown = start.shows.iter().find(|shown| shown.name == name);
            self.need(
                shown.is_some_and(|shown: &Shown| shown.format == "uint"),
                "run.startFrom",
                format!("the tool {from:?} does not show {name:?} as \"uint\""),
            );
        }
    }

    /// The proof program takes one list of notaries and one rule for the commitments of a run.
    fn notary(&mut self, document: &Document) {
        let proof = document.notary_proof();
        let path = "agent.proof.notaries";
        self.need(!proof.notaries.is_empty(), path, "is empty");
        self.once(&proof.notaries, path);
        self.need(
            u64::from(proof.commit.within_secs.get()) < document.run.deadline_secs.get(),
            "agent.proof.commit.withinSecs",
            "is not less than run.deadlineSecs, so it limits nothing",
        );
        for (i, tool) in document.tools.iter().enumerate() {
            let Tool::Fetch(fetch) = tool else { continue };
            let (ours, theirs) = (&fetch.proof, proof);
            for (same, member, why) in [
                (
                    ours.notaries == theirs.notaries,
                    "notaries",
                    "the same notaries, in the same order",
                ),
                (
                    ours.commit.with == theirs.commit.with,
                    "commit.with",
                    "one source of random numbers",
                ),
                (
                    ours.commit.within_secs == theirs.commit.within_secs,
                    "commit.withinSecs",
                    "one time limit between commitments",
                ),
            ] {
                self.need(
                    same,
                    &format!("tools[{i}].proof.{member}"),
                    format!("differs from agent.proof.{member}: a run has {why}"),
                );
            }
        }
    }

    fn once<T: PartialEq>(&mut self, list: &[T], path: &str) {
        let twice = |(i, entry): (usize, &T)| list[..i].contains(entry);
        self.need(
            !list.iter().enumerate().any(twice),
            path,
            "has an entry twice",
        );
    }

    /// A name that the prompt, the API and the proof all take.
    fn name(&mut self, name: &str, max: usize, path: &str) {
        let known = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
        self.need(
            (1..=max).contains(&name.len()) && name.bytes().all(known),
            path,
            format!("{name:?} is not 1 to {max} letters, digits, _ or -"),
        );
        // The proof takes such a text in the first message for the end of a part.
        self.need(
            !name.contains("GUARD-"),
            path,
            format!("{name:?} holds GUARD-, a mark of the proof"),
        );
    }
}

/// A name that a certificate can be for, in lower case.
fn is_host(text: &str) -> bool {
    let known = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label.bytes().all(known)
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    let last = text.rsplit('.').next().unwrap_or_default();
    // Not an address like 127.0.0.1.
    text.len() <= 253 && text.split('.').all(label) && !last.bytes().all(|b| b.is_ascii_digit())
}

/// A rule for websites, as guard's proof reads it (`zk/session/src/sites.rs`).
fn is_site(rule: &str) -> bool {
    if rule == "*" {
        return true;
    }
    // `host/` would be a second spelling of `host`.
    let (name, path) = match rule.split_once('/') {
        Some((_, "")) => return false,
        Some((name, path)) => (name, Some(path)),
        None => (rule, None),
    };
    let segment = |s: &str| {
        let known = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,=:@".contains(&b);
        !matches!(s, "" | "." | "..") && s.bytes().all(known)
    };
    let good_path = path.is_none_or(|path| {
        let path = path.strip_suffix('/').unwrap_or(path);
        path.split('/').all(segment)
    });
    if let Some(domain) = name.strip_prefix("*.") {
        // `*.org` would be nearly every site.
        return good_path && is_host(domain) && domain.contains('.');
    }
    let (host, port) = match name.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (name, None),
    };
    // A URL's default port is not part of its host, so with it a site would never match.
    let good_port = |port: &str| {
        let number = port.parse::<u16>().ok();
        number.is_some_and(|n| n != 0 && n != 443 && n.to_string() == port)
    };
    good_path && is_host(host) && port.is_none_or(good_port)
}
