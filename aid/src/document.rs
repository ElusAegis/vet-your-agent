//! The members of a document, as they stand in the file. A member that this file does not know is refused.

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};

use crate::call::hex;
use crate::json::Exact;
use crate::Problems;

#[derive(Debug, Clone)]
pub struct Document {
    /// A label: nobody checks it.
    pub name: String,
    /// The blockchain, `eip155:<number>`.
    pub chain: ChainId,
    pub agent: Agent,
    pub tools: Vec<Tool>,
    pub run: Run,
    /// Only in an AID that its owner keeps.
    pub private: Option<Private>,
}

/// The document with its tools not read yet: what a tool does decides its members.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    #[serde(rename = "version")]
    _version: String,
    name: String,
    chain: ChainId,
    agent: Agent,
    tools: Vec<Value>,
    run: Run,
    #[serde(default, deserialize_with = "present")]
    private: Option<Private>,
}

/// The document is a secret of its owner, and the chain has only hashes of it.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Private {
    pub salt: Salt,
}

/// Who thinks: the server, the model and its instructions.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Agent {
    pub api: Api,
    pub server: String,
    /// The models that may run this agent. An account fixes one of them.
    pub models: Vec<Model>,
    pub system_prompt: String,
    pub proof: NotaryProof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Api {
    #[serde(rename = "anthropic-messages/2023-06-01")]
    AnthropicMessages,
}

/// One model with its members of the request body, as sent.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub model: String,
    pub max_tokens: u32,
    pub temperature: serde_json::Number,
    pub thinking: Thinking,
    pub tool_choice: ToolChoice,
}

/// Whether the model thinks before it writes. As sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Thinking {
    #[serde(rename = "type")]
    pub kind: ThinkingType,
}

/// Which of them a model takes is in the documentation of its API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingType {
    Disabled,
    /// Off, for models that cannot turn it off completely.
    BetweenTools,
    Adaptive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolChoice {
    #[serde(rename = "type")]
    pub kind: ToolChoiceType,
}

/// `tool` would force one tool on every reply, and `none` forbids them all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolChoiceType {
    Any,
    Auto,
}

/// A notary signs each connection, and the provider commits to it on the chain before it can see the answer. Without
/// that it could try again and pick the answer that it likes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotaryProof {
    #[serde(rename = "type")]
    _kind: Notary,
    /// Public keys in their compressed form.
    pub notaries: Vec<Key>,
    pub commit: Commit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Notary {
    Notary,
}

/// The commitment to one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Commit {
    pub with: Random,
    /// The time since the commitment before. For the first one of a run it is [`Run::first_commit_secs`].
    pub within_secs: std::num::NonZeroU32,
}

/// Where the random number that follows a commitment comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Random {
    /// The beacon root of the second block after it.
    Ethereum,
    /// The hash of that block, where a chain has no beacon roots.
    EthereumBlockhash,
    /// The public service drand.
    Drand,
}

/// The contract reads the value again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadProof {
    #[serde(rename = "type")]
    _kind: OnchainRead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum OnchainRead {
    OnchainRead,
}

/// The contract compares the text with the hash that it stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteProof {
    #[serde(rename = "type")]
    _kind: OnchainHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum OnchainHash {
    OnchainHash,
}

/// The contract holds a salted hash, and the proof program shows how the old one leads to the new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotebookProof {
    #[serde(rename = "type")]
    _kind: ZkProgram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ZkProgram {
    ZkProgram,
}

/// One tool, by what it does.
#[derive(Debug, Clone)]
pub enum Tool {
    /// `chain.read`: read at the start of the run.
    Read(Read),
    /// `note`: the note of the last run, shown at the start.
    Note(Note),
    /// `notebook`: a private text that the provider keeps, shown at the start.
    Notebook(Notebook),
    /// `notebook.append`: adds a line to it, when the model asks.
    NotebookAppend(NotebookEdit),
    /// `notebook.replace`: changes one place of it, when the model asks.
    NotebookReplace(NotebookEdit),
    /// `web.fetch`: a page, when the model asks.
    Fetch(Fetch),
    /// `compute`: a calculation, when the model asks.
    Compute(Compute),
    /// `finish`: the answer that ends the run.
    Finish(Finish),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Read {
    pub name: String,
    pub call: ReadCall,
    pub shows: Vec<Shown>,
    pub proof: ReadProof,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadCall {
    pub target: ReadTarget,
    pub function: String,
    /// As text. [`crate::ACCOUNT`] stands for the account that runs the agent.
    pub args: Vec<String>,
}

/// The target of a read that is the contract to which the account answers.
pub const ASKER: &str = "<asker>";

/// Which contract is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum ReadTarget {
    Contract(Address),
    /// [`ASKER`]: `ProviderPool.askerOf(account)`.
    Asker,
}

/// A value that the model sees.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shown {
    pub name: String,
    /// The first 32-byte word that it takes from the answer.
    pub word: u8,
    /// How it is written ([`Shown::span`]).
    #[serde(rename = "as")]
    pub format: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    pub name: String,
    pub limits: NoteLimits,
    pub proof: NoteProof,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteLimits {
    pub bytes: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notebook {
    pub name: String,
    pub limits: NoteLimits,
    pub proof: NotebookProof,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotebookEdit {
    pub name: String,
    pub definition: Definition,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Fetch {
    pub name: String,
    pub definition: Definition,
    pub user_agent: String,
    pub limits: FetchLimits,
    pub proof: NotaryProof,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FetchLimits {
    /// Which websites: hosts, `*.domain`, either with a path, or `*`.
    pub sites: Vec<String>,
    pub links_from: LinksFrom,
    pub max_calls: u8,
    /// How many pages one reply may ask for.
    #[serde(default = "one")]
    pub pages_at_once: u8,
    #[serde(default = "only_json")]
    pub formats: Vec<PageFormat>,
    pub request_bytes: u32,
    pub page_bytes: u32,
    pub result_bytes: u32,
    pub all_results_bytes: u32,
}

/// Who picks the address of a page.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "String")]
pub enum LinksFrom {
    /// `any`: the model, on the allowed sites.
    Any,
    /// Only addresses that this start tool showed.
    Tool(String),
}

/// How a page is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PageFormat {
    /// One value of a JSON document.
    Json,
    /// A part of a plain text.
    Text,
}

const fn one() -> u8 {
    1
}

fn only_json() -> Vec<PageFormat> {
    vec![PageFormat::Json]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compute {
    pub name: String,
    pub definition: Definition,
    pub call: ComputeCall,
    pub proof: ComputeProof,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeCall {
    /// Not with [`ComputeProof::Program`], which calls no contract.
    #[serde(default, deserialize_with = "present")]
    pub target: Option<Address>,
    /// Not with [`ComputeProof::Circuit`]: a circuit has no signature.
    #[serde(default, deserialize_with = "present")]
    pub function: Option<String>,
    /// The names of the definition's arguments, in the order of the function's.
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "ComputeForm")]
pub enum ComputeProof {
    /// The contract runs the call again.
    Onchain,
    /// The contract checks a proof for this circuit with the verifier at the call's target.
    Circuit(String),
    /// The proof program computes it itself, so the arguments stay off chain.
    Program,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputeForm {
    #[serde(rename = "type")]
    kind: ComputeKind,
    #[serde(default, deserialize_with = "present")]
    circuit: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ComputeKind {
    OnchainCompute,
    ZkCircuit,
    ZkProgram,
}

impl TryFrom<ComputeForm> for ComputeProof {
    type Error = &'static str;

    fn try_from(form: ComputeForm) -> Result<Self, Self::Error> {
        match (form.kind, form.circuit) {
            (ComputeKind::OnchainCompute, None) => Ok(Self::Onchain),
            (ComputeKind::ZkProgram, None) => Ok(Self::Program),
            (ComputeKind::ZkCircuit, Some(circuit)) => Ok(Self::Circuit(circuit)),
            _ => Err("\"circuit\" goes with the type \"zk-circuit\", and only with it"),
        }
    }
}

/// Ends the run. Either `choices` or `call` is there.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finish {
    pub name: String,
    pub definition: Definition,
    /// What each word of the one argument with an enum does. `None`: nothing.
    #[serde(default, deserialize_with = "present")]
    pub choices: Option<BTreeMap<String, Option<Action>>>,
    /// The one call that every answer makes.
    #[serde(default, deserialize_with = "present")]
    pub call: Option<Action>,
    /// The whole numbers that the model gives, by argument.
    #[serde(default)]
    pub numbers: BTreeMap<String, NumberRule>,
    /// The arguments whose text goes into the call as its keccak256. One may have an enum: Claude is told the words, but
    /// only the contract refuses another text.
    #[serde(default)]
    pub hashes: Vec<String>,
    /// The argument that becomes the note for the next run.
    #[serde(default, deserialize_with = "present")]
    pub saves: Option<String>,
}

/// A contract call that the proof builds ([`Action::data`]).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Action {
    pub target: Address,
    pub function: String,
    /// `<name>` stands for what the model gives in that argument: its number, or the hash of its text.
    pub args: Vec<String>,
    pub gas_limit: u64,
}

/// A whole number from `from` to `to`. The call gets it times `unit`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumberRule {
    pub from: u64,
    pub to: u64,
    #[serde(default, deserialize_with = "present")]
    pub(crate) unit: Option<String>,
}

/// What the model is told about a tool, as sent.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub description: String,
    pub input_schema: Schema,
}

/// A flat object whose arguments are all required, and strings or whole numbers: the only form that the proof reads.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Schema {
    #[serde(rename = "type")]
    kind: SchemaType,
    pub properties: BTreeMap<String, Argument>,
    /// Every argument, in the order that the AID gives them.
    pub required: Vec<String>,
    #[serde(rename = "additionalProperties")]
    pub(crate) additional: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum SchemaType {
    Object,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Argument {
    #[serde(rename = "type")]
    pub kind: ArgumentType,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub description: Option<String>,
    #[serde(
        rename = "enum",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub words: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ArgumentType {
    String,
    Integer,
}

/// What holds for the run as a whole. If a run misses a time limit, it has no answer.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Run {
    /// The `chain.read` tool that shows the `block` and the `time` of the run.
    pub start_from: String,
    /// Replies and pages together.
    pub max_steps: u8,
    /// From the start of the run to its first commitment.
    pub first_commit_secs: std::num::NonZeroU32,
    /// From the start of the run to its proven outcome.
    pub deadline_secs: std::num::NonZeroU64,
}

/// `0x` and 40 hex digits in lower case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct Address(pub [u8; 20]);

/// A secp256k1 public key in its compressed form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Key(pub [u8; 33]);

/// 32 random bytes, as secret as the prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Salt(pub [u8; 32]);

/// The number in `eip155:<number>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct ChainId(pub u64);

impl TryFrom<String> for Address {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let bytes = hex(&text, 20).and_then(|bytes| bytes.try_into().ok());
        bytes.map(Self).ok_or_else(|| {
            format!("{text:?} is not an address (0x and 40 hex digits in lower case)")
        })
    }
}

impl TryFrom<String> for Key {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let bytes: Option<[u8; 33]> = hex(&text, 33).and_then(|bytes| bytes.try_into().ok());
        bytes
            .filter(|key| k256::PublicKey::from_sec1_bytes(key).is_ok())
            .map(Self)
            .ok_or_else(|| format!("{text:?} is not a secp256k1 public key in its compressed form (0x02 or 0x03 and 64 hex digits in lower case)"))
    }
}

impl TryFrom<String> for Salt {
    type Error = &'static str;

    /// The message does not repeat the text, which is a secret.
    fn try_from(text: String) -> Result<Self, Self::Error> {
        let bytes = hex(&text, 32).and_then(|bytes| bytes.try_into().ok());
        bytes
            .filter(|bytes| *bytes != [0; 32])
            .map(Self)
            .ok_or("is not 32 random bytes (0x and 64 hex digits in lower case)")
    }
}

impl TryFrom<String> for ChainId {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let id = text.strip_prefix("eip155:").and_then(|id| id.parse().ok());
        id.filter(|id| *id > 0 && format!("eip155:{id}") == text)
            .map(Self)
            .ok_or_else(|| format!("{text:?} is not eip155:<number>"))
    }
}

impl TryFrom<String> for ReadTarget {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        match &*text {
            ASKER => Ok(Self::Asker),
            _ => Address::try_from(text)
                .map(Self::Contract)
                .map_err(|e| format!("{e} and not {ASKER:?}")),
        }
    }
}

impl From<String> for LinksFrom {
    fn from(text: String) -> Self {
        match &*text {
            "any" => Self::Any,
            _ => Self::Tool(text),
        }
    }
}

/// A member that may be absent, but not `null`: readers would not agree on what that means.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(from: D) -> Result<Option<T>, D::Error> {
    T::deserialize(from).map(Some)
}

/// `value` as a `T`; an error names the member under `path`.
fn typed<T: DeserializeOwned>(value: Value, path: &str) -> Result<T, Problems> {
    serde_path_to_error::deserialize(Exact(value)).map_err(|error| {
        let inner = error.path().to_string();
        let path = match (path, &*inner) {
            (_, ".") => path.to_owned(),
            ("", _) => inner,
            _ => format!("{path}.{inner}"),
        };
        Problems::one(path, error.inner().to_string())
    })
}

impl Document {
    pub(crate) fn read(value: Value) -> Result<Self, Problems> {
        let form: Form = typed(value, "")?;
        let tools = form.tools.into_iter().enumerate();
        Ok(Self {
            name: form.name,
            chain: form.chain,
            agent: form.agent,
            tools: tools
                .map(|(i, tool)| Tool::read(tool, &format!("tools[{i}]")))
                .collect::<Result<_, _>>()?,
            run: form.run,
            private: form.private,
        })
    }

    /// The notaries of the run and its commitments. The proof program knows one list and one rule for a run, so in a
    /// checked document the model and every tool have the same.
    pub const fn notary_proof(&self) -> &NotaryProof {
        &self.agent.proof
    }

    /// The tool that ends the run.
    ///
    /// # Panics
    /// Never for the document of an [`crate::Aid`], which has one.
    pub fn finish(&self) -> &Finish {
        let mut finish = self.tools.iter().filter_map(|tool| match tool {
            Tool::Finish(tool) => Some(tool),
            _ => None,
        });
        finish.next().expect("a checked document has one")
    }

    pub fn fetch(&self) -> Option<&Fetch> {
        self.tools.iter().find_map(|tool| match tool {
            Tool::Fetch(tool) => Some(tool),
            _ => None,
        })
    }

    pub fn note(&self) -> Option<&Note> {
        self.tools.iter().find_map(|tool| match tool {
            Tool::Note(tool) => Some(tool),
            _ => None,
        })
    }

    pub fn notebook(&self) -> Option<&Notebook> {
        self.tools.iter().find_map(|tool| match tool {
            Tool::Notebook(tool) => Some(tool),
            _ => None,
        })
    }

    /// What is read at the start, in order.
    pub fn reads(&self) -> impl Iterator<Item = &Read> {
        self.tools.iter().filter_map(|tool| match tool {
            Tool::Read(tool) => Some(tool),
            _ => None,
        })
    }

    pub fn computes(&self) -> impl Iterator<Item = &Compute> {
        self.tools.iter().filter_map(|tool| match tool {
            Tool::Compute(tool) => Some(tool),
            _ => None,
        })
    }

    /// The `tools` of a request, as sent.
    pub fn definitions(&self) -> Value {
        let tools = self.tools.iter().filter_map(|tool| {
            let mut definition = json!(tool.definition()?);
            definition["name"] = tool.name().into();
            Some(definition)
        });
        tools.collect()
    }

    /// The `tool_choice` of a request for `model`, as sent.
    pub fn tool_choice(&self, model: &Model) -> Value {
        let pages = self.fetch().map_or(1, |fetch| fetch.limits.pages_at_once);
        json!({"type": model.tool_choice.kind, "disable_parallel_tool_use": pages <= 1})
    }

    /// The model with this name. Without a name, the only one.
    ///
    /// # Errors
    /// If there is no such model, or several and no name.
    pub fn model(&self, name: Option<&str>) -> Result<&Model, String> {
        let models = &self.agent.models;
        let names = || {
            models
                .iter()
                .map(|m| &*m.model)
                .collect::<Vec<_>>()
                .join(", ")
        };
        match (name, &models[..]) {
            (None, [only]) => Ok(only),
            (None, _) => Err(format!(
                "the AID allows several models, name one: {}",
                names()
            )),
            (Some(name), _) => models.iter().find(|m| m.model == name).ok_or_else(|| {
                format!(
                    "the AID does not allow the model {name:?}, only {}",
                    names()
                )
            }),
        }
    }
}

impl Tool {
    fn read(mut value: Value, path: &str) -> Result<Self, Problems> {
        let does = value.as_object_mut().and_then(|tool| tool.remove("does"));
        let Some(Value::String(does)) = does else {
            return Err(Problems::one(
                format!("{path}.does"),
                "is missing, or not a text",
            ));
        };
        Ok(match &*does {
            "chain.read" => Self::Read(typed(value, path)?),
            "note" => Self::Note(typed(value, path)?),
            "notebook" => Self::Notebook(typed(value, path)?),
            "notebook.append" => Self::NotebookAppend(typed(value, path)?),
            "notebook.replace" => Self::NotebookReplace(typed(value, path)?),
            "web.fetch" => Self::Fetch(typed(value, path)?),
            "compute" => Self::Compute(typed(value, path)?),
            "finish" => Self::Finish(typed(value, path)?),
            _ => {
                let known = "chain.read, note, web.fetch, compute, finish, notebook, notebook.append or notebook.replace";
                return Err(Problems::one(
                    format!("{path}.does"),
                    format!("{does:?} is not {known}"),
                ));
            }
        })
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Read(tool) => &tool.name,
            Self::Note(tool) => &tool.name,
            Self::Notebook(tool) => &tool.name,
            Self::NotebookAppend(tool) | Self::NotebookReplace(tool) => &tool.name,
            Self::Fetch(tool) => &tool.name,
            Self::Compute(tool) => &tool.name,
            Self::Finish(tool) => &tool.name,
        }
    }

    /// What the model is told. Nothing about a tool of the start.
    pub fn definition(&self) -> Option<&Definition> {
        match self {
            Self::Read(_) | Self::Note(_) | Self::Notebook(_) => None,
            Self::NotebookAppend(tool) | Self::NotebookReplace(tool) => Some(&tool.definition),
            Self::Fetch(tool) => Some(&tool.definition),
            Self::Compute(tool) => Some(&tool.definition),
            Self::Finish(tool) => Some(&tool.definition),
        }
    }
}

impl Shown {
    /// How many words the value takes: `uint`, `int` and `units(<decimals>)` one, `ascii(<words>)` that many. `None`
    /// if the format is not known.
    pub fn span(&self) -> Option<usize> {
        let (name, inside) = match self.format.strip_suffix(')') {
            Some(call) => call.split_once('(')?,
            None => (&*self.format, ""),
        };
        let number = |text: &str| {
            let number = text.parse::<usize>().ok();
            number.filter(|n| n.to_string() == text && *n <= 77)
        };
        let pair = || inside.split_once(',').map(|(a, b)| (number(a), number(b)));
        match name {
            "uint" | "int" if name == self.format => Some(1),
            "units" => number(inside).map(|_| 1),
            "ascii" => number(inside).filter(|words| *words > 0),
            "price_sqrtx96" | "price_sqrtx96_inv" => {
                matches!(pair(), Some((Some(_), Some(_)))).then_some(1)
            }
            _ => None,
        }
    }
}

impl Finish {
    /// The arguments that a call may take: the numbers, then those that go in as a hash.
    pub fn values(&self) -> impl Iterator<Item = &str> {
        self.numbers.keys().chain(&self.hashes).map(|arg| &**arg)
    }

    /// The argument whose words are the choices. `None` with one call for every answer.
    pub fn choice(&self) -> Option<&str> {
        self.choices.as_ref()?;
        let mut arguments = self.definition.input_schema.properties.iter();
        let with_words = arguments.find(|(_, argument)| argument.words.is_some());
        with_words.map(|(name, _)| &**name)
    }

    /// What each answer does, in the order of the enum. With one call for all, its word is empty.
    pub fn actions(&self) -> Vec<(&str, Option<&Action>)> {
        if let Some(call) = &self.call {
            return vec![("", Some(call))];
        }
        let properties = self.definition.input_schema.properties.values();
        let words = properties.filter_map(|argument| argument.words.as_ref());
        words
            .flatten()
            .map(|word| {
                let choices = self.choices.as_ref();
                (&**word, choices.and_then(|c| c.get(word)?.as_ref()))
            })
            .collect()
    }
}
