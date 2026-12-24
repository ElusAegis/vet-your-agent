//! The JSON of a `guard-aid/2`, member by member. A member that is not listed
//! here is refused.

use ai_passport::commit::random::Random;
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    /// Checked before the rest is read.
    #[serde(rename = "version")]
    pub _version: IgnoredAny,
    pub name: String,
    pub chain: String,
    pub agent: Agent,
    pub tools: Vec<Tool>,
    pub run: Run,
    #[serde(default, deserialize_with = "present")]
    pub private: Option<Private>,
}

/// The AID is its owner's secret, and the chain has only hashes of it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Private {
    /// Without it, who guesses the AID could check the guess with the hash.
    pub salt: String,
}

impl std::fmt::Debug for Private {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Private")
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Agent {
    pub api: String,
    pub server: String,
    pub request: Request,
    pub api_key_bytes: u32,
    pub system_prompt_sha256: String,
    pub proof: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub model: String,
    pub max_tokens: u32,
    pub temperature: serde_json::Number,
    pub thinking: Value,
    pub tool_choice: ToolChoice,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolChoice {
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Run {
    pub start_from: String,
    pub max_steps: u32,
    pub calls_per_reply: u32,
    pub commit: Commit,
    pub runs_per_question: u32,
    pub first_step_secs: u32,
    pub step_secs: u32,
    pub deadline_secs: u64,
    pub notaries: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Commit {
    #[serde(rename = "type")]
    pub kind: String,
    pub every: String,
    pub random: Random,
}

/// The members of every kind of tool. `does` says which ones there must be.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Tool {
    pub name: String,
    pub when: String,
    pub does: String,
    pub proof: Option<Value>,
    pub definition: Option<Definition>,
    pub call: Option<Call>,
    pub shows: Option<Vec<Shown>>,
    pub limits: Option<Value>,
    pub user_agent: Option<String>,
    pub choices: Option<BTreeMap<String, Option<Call>>>,
    #[serde(default)]
    pub numbers: BTreeMap<String, NumberRule>,
    #[serde(default)]
    pub saves: BTreeMap<String, String>,
    /// For people.
    #[serde(rename = "ownerConfirms")]
    pub _owner_confirms: Option<String>,
}

/// What the model is told about a tool, as sent.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub description: String,
    pub input_schema: Schema,
}

/// A flat object of required strings, and whole numbers in the tool that ends the run: the only
/// form that guard's proof reads.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Schema {
    #[serde(rename = "type")]
    pub kind: String,
    pub properties: BTreeMap<String, Argument>,
    pub required: Vec<String>,
    #[serde(rename = "additionalProperties")]
    pub additional: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Argument {
    #[serde(rename = "type")]
    pub kind: String,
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

/// A member that may be absent, but not `null`: guard's tool would leave it
/// out of the pinned request.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(from: D) -> Result<Option<T>, D::Error> {
    T::deserialize(from).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    /// Absent only for a tool with the proof `inside`.
    #[serde(default)]
    pub target: String,
    pub function: Option<String>,
    pub args: Vec<String>,
    pub gas: Option<u64>,
}

/// A whole number that the model picks, from `from` to `to`. The call gets it times `unit`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumberRule {
    pub from: u64,
    pub to: u64,
    pub unit: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shown {
    pub name: String,
    pub word: u32,
    #[serde(rename = "as")]
    pub format: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FetchLimits {
    pub sites: Vec<String>,
    pub links_from: String,
    pub calls: u32,
    pub request_bytes: u32,
    pub page_bytes: u32,
    pub result_bytes: u32,
    pub all_results_bytes: u32,
    #[serde(default = "one")]
    pub pages_at_once: u32,
    #[serde(default = "only_json")]
    pub formats: Vec<String>,
}

fn one() -> u32 {
    1
}

fn only_json() -> Vec<String> {
    vec!["json".into()]
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteLimits {
    pub bytes: u32,
}
