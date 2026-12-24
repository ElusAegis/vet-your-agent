//! GUARD trace v2 on the agent side (guard `docs/FETCH.md`, this repo's
//! `docs/guard-fetch.md`): after the v1 prefix, a loop of notarised model
//! calls, notarised HTTPS fetches the model asks for, and local tools
//! (`compute`, `zk`), until a model reply carries the ```` ```guard ````
//! decision.
//!
//! ```text
//!  prefix (v1) ─ head ─► model ─► call ─► model ─► call ─► ... ─► model (```guard + memory)
//!                        s=0      fetch s=1  s=2   compute (no s)   s=3
//! ```
//!
//! The formats follow the guard attester (`attester/src/trace_loop.rs`),
//! which checks what this module produces:
//! * the loop alternates `model, call, model, ..., model`; hash indices
//!   continue after the prefix; model steps are named `model`;
//! * a call block is the one line starting with ```` ```guard ```` of a
//!   reply (```` ```guard-fetch ```` / ```` ```guard-tool ````), its JSON
//!   runs to the next ```` ``` ```` line; unknown keys and duplicate keys are
//!   refused;
//! * a fetch refused before any traffic (bad URL, host, extractor, limit,
//!   size) is a `status=error` step without a presentation; a notarised
//!   fetch's result (ok or error) is the extractor on the response;
//! * tool arguments are decimal strings at fixed point 1e8; compute calldata
//!   is `selector || words` (or `abi.encode(int256[])`); `zk` is `sma_v1`.
//!
//! [`Run::run_loop`] drives the sessions.

use super::context::{check_session_time, GuardContext};
use super::eth::{hex0x, keccak256, Address};
use super::request::{conversation_presentation_problems, response_usage};
use super::trace::{step_hash, tool_id};
use super::{sites, OneShot, Run};
use ai_passport::commit::session::Duty;
use ai_passport::fetch::{
    dechunk, notarised_get, parse_https_url, request_bytes, traced_request, Extractor, FetchUrl,
};
use ai_passport::session_label::observe::{dec_to_u256, Int256};
use ai_passport::session_label::{derive_step_client_random, SessionLabel, SessionStart};
use ai_passport::{
    inspect_presentation, with_input_source, AgentProver, ChatMessage, GuardStep,
    PresentationSummary, Prover, TlsSingleShotProver,
};
use alloy_primitives::I256;
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

pub const LOOP_VERSION: &str = "guard.trace.v2";
pub const KIND_COMPUTE: u8 = 3;
pub const KIND_ZK: u8 = 4;
pub const KIND_FETCH: u8 = 5;
pub const KIND_MODEL: u8 = 6;
/// The name (and `toolId = keccak256("model")`) of every model step.
pub const MODEL_STEP_NAME: &str = "model";
/// Loop entries per slot (`TraceVerifier.MAX_LOOP_STEPS`); also the cap on
/// `fetch.maxSteps`.
pub const MAX_LOOP_STEPS: u32 = 16;
/// The one function that guard's program of committed sessions computes itself.
pub const PCT_CHANGE: &str = "pctChange(int256,int256)";
/// Tool arguments are decimals at fixed point `10^TOOL_DECIMALS`.
pub const TOOL_DECIMALS: usize = 8;
pub const MAX_TOOL_ARGS: usize = 16;
/// The one supported zk circuit (guard `zk/sma`).
pub const SMA_V1: &str = "sma_v1";
const SMA_V1_N: usize = 16;

fn d_methods() -> Vec<String> {
    vec!["GET".into()]
}
fn d_req() -> u32 {
    2048
}
fn d_resp() -> u32 {
    16384
}
fn d_fetches() -> u32 {
    4
}
fn d_steps() -> u32 {
    8
}
fn d_extract() -> Vec<String> {
    vec!["json".into(), "text".into()]
}
fn d_result() -> u32 {
    2048
}
fn d_all_results() -> u32 {
    u32::MAX
}

/// `fetch.disclose`: with `full` the presentation shows the whole response, and a response that is cut short, badly
/// framed or not final (anything but 200, 404 and 410) gives no result at all: the slot is void. Otherwise a host
/// could drop the connection or use up a rate limit to turn a page it dislikes into an error.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FetchDisclose {
    #[default]
    Needed,
    Full,
}

/// `fetch.urls`: with `trace` a URL must stand as a string value in the
/// `GUARD-TRACE` block, so nothing the model reads later (a page that says
/// "see also ...") can send it to another address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FetchUrls {
    #[default]
    Any,
    Trace,
}

/// True if `url` is a JSON string value that `user0`'s block shows: in a step line
/// (`step 1 docket = 5,"https://..."`), or in a native first message (guard
/// `docs/TOOL-CALLS.md`) alone after its name (`docket.source: "https://..."`).
///
/// With `step`, only that step's lines of a native first message count.
pub fn url_in_trace(user0: &str, step: Option<&str>, url: &str) -> bool {
    let native = !user0.lines().any(|l| l == "GUARD-TRACE-BEGIN v1");
    let (begin, end) = match native {
        false => ("GUARD-TRACE-BEGIN v1", "GUARD-TRACE-END"),
        true => (super::native::BEGIN, super::native::END),
    };
    let values = |line: &str| {
        let (_, values) = line.split_once(if native { ": " } else { " = " })?;
        serde_json::from_str::<Vec<Value>>(&format!("[{values}]")).ok()
    };
    user0
        .lines()
        .skip_while(|l| *l != begin)
        // The line after the label is the memory.
        .skip(2)
        .take_while(|l| *l != end)
        .filter(|l| step.is_none_or(|s| l.strip_prefix(s).is_some_and(|l| l.starts_with('.'))))
        .filter_map(values)
        .any(|v| v.iter().any(|v| v.as_str() == Some(url)))
}

/// The AID `fetch` section (FETCH.md section 3).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AidFetch {
    /// Exact lower-case hosts (`host` = port 443, or `host:port`); `"*"` = any.
    pub allow: Vec<String>,
    #[serde(default = "d_methods")]
    pub methods: Vec<String>,
    #[serde(default = "d_req")]
    pub max_request_bytes: u32,
    /// Response capacity of one fetch session (head and body).
    #[serde(default = "d_resp")]
    pub max_response_bytes: u32,
    /// Which URLs of those hosts.
    #[serde(default)]
    pub urls: FetchUrls,
    /// How much of a response the presentation shows.
    #[serde(default)]
    pub disclose: FetchDisclose,
    /// Fetch calls per slot (refused ones count).
    #[serde(default = "d_fetches")]
    pub max_fetches_per_slot: u32,
    /// Notarised steps (model calls and fetches) per slot.
    #[serde(default = "d_steps")]
    pub max_steps: u32,
    #[serde(default = "d_extract")]
    pub extract: Vec<String>,
    /// Longest result text a GUARD-RESULT may carry (else status=error).
    #[serde(default = "d_result")]
    pub max_result_bytes: u32,
    /// Most bytes that all results of a native slot add to its requests, once escaped. Only
    /// guard-aid/2 has it.
    #[serde(default = "d_all_results")]
    pub all_results_bytes: u32,
    /// What only a guard-aid/2 has; its reader sets it.
    #[serde(skip)]
    pub pages: Option<PageRules>,
}

/// How a guard-aid/2 reads its pages: `allow` holds rules for websites ([`sites`]), and a part of a
/// text ends with the page at the latest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageRules {
    /// With `urls` = `trace`: the start tool whose values may be the addresses.
    pub links_from: Option<String>,
}

fn valid_host(h: &str) -> bool {
    (1..=253).contains(&h.len())
        && h.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// What a call adds to the next request beside its echo and its result: the two message
/// wrappers, the result's keys and `"continue"`, and the call id (at most 128 bytes, at most six
/// times that once escaped).
pub const CALL_FRAMING: usize = 1024;
/// The longest result that is not a value: refusals and fixed errors.
pub const SHORT_RESULT: usize = 512;
/// Room for a commit-first session's hold request, which shares the send capacity.
pub const HOLD_ROOM: usize = 1024;

impl AidFetch {
    /// The largest native request a slot can send, given its first request of `first` bytes:
    /// each model step after the first follows one call, which adds its echo (at most
    /// [`super::native::MAX_ECHO`]), framing and result (at most `maxResultBytes` once escaped).
    /// A fetch that goes out takes two notarised steps, a refused one or a local tool one; only
    /// fetches that go out and local tools return values, the rest short errors. All results
    /// together add at most `allResultsBytes`: the framing has room for the fixed errors that stand
    /// for a result over a bound.
    pub fn worst_request(&self, first: usize, local_tools: bool) -> usize {
        let echo = super::native::MAX_ECHO + CALL_FRAMING;
        let value = (self.max_result_bytes as usize).max(SHORT_RESULT);
        let all = self.all_results_bytes as usize;
        (0..=self.max_fetches_per_slot)
            .filter_map(|fetched| {
                // Model steps after the first: the steps left once the first and the fetches have theirs.
                let calls = self.max_steps.checked_sub(1 + fetched)? as usize;
                let fetched = fetched as usize;
                (calls >= fetched).then(|| {
                    let values = if local_tools { calls } else { fetched };
                    let results = values * value + (calls - values) * SHORT_RESULT;
                    first + calls * echo + results.min(all)
                })
            })
            .max()
            .unwrap_or(first)
    }
}

impl AidFetch {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.methods == ["GET"],
            "methods: only [\"GET\"] is supported"
        );
        ensure!(
            (1..=MAX_LOOP_STEPS).contains(&self.max_steps),
            "maxSteps must be 1..={MAX_LOOP_STEPS}"
        );
        ensure!(
            self.extract.iter().all(|e| e == "json" || e == "text"),
            "extract entries are json or text"
        );
        ensure!(
            self.max_response_bytes >= 256 && self.max_request_bytes >= 64,
            "maxRequestBytes / maxResponseBytes too small"
        );
        if self.pages.is_some() {
            return Ok(());
        }
        for h in &self.allow {
            let ok = match h.rsplit_once(':') {
                Some((host, port)) => {
                    valid_host(host) && port.parse::<u16>().is_ok_and(|p| p > 0 && p != 443)
                }
                None => valid_host(h),
            };
            ensure!(
                h == "*" || ok,
                "allow entry {h:?} is not a lower-case host, host:port (port not 443) or \"*\""
            );
        }
        Ok(())
    }

    pub fn allows_host(&self, u: &FetchUrl) -> bool {
        if self.pages.is_some() {
            return sites::allows(&self.allow, &u.url);
        }
        let k = allow_key(u);
        self.allow.iter().any(|a| a == "*" || *a == k)
    }
}

impl AidFetch {
    fn links_from(&self) -> Option<&str> {
        self.pages.as_ref()?.links_from.as_deref()
    }

    fn extractor(&self, wanted: &ExtractSpec) -> Extractor {
        match (wanted.extractor(), &self.pages) {
            (Extractor::Text { from, to }, Some(_)) => Extractor::Part { from, to },
            (extractor, _) => extractor,
        }
    }
}

/// `host` or `host:port` as written in the URL (the attester compares it
/// exactly with the allow list).
fn allow_key(u: &FetchUrl) -> String {
    if u.port == 443 {
        u.host.clone()
    } else {
        format!("{}:{}", u.host, u.port)
    }
}

/// How a compute tool's arguments are ABI-encoded after the selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgLayout {
    /// `f(int256,...,int256)`: one word per argument.
    Static(usize),
    /// `f(int256[])`.
    Array,
}

/// How result words render in the GUARD-RESULT text (AID `result`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultFormat {
    /// Signed decimal integers (default for compute).
    Int,
    /// Signed fixed point 1e8, trailing zeros dropped (default for zk).
    Fixed8,
}

/// A local tool the model may call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopTool {
    /// `eth_call(target, selector || args)` at the trace block; the
    /// contract re-runs it.
    Compute {
        name: String,
        target: Address,
        signature: String,
        selector: [u8; 4],
        layout: ArgLayout,
        result: ResultFormat,
    },
    /// A Noir proof made by the `--zk-prover` command, verified on chain.
    Zk {
        name: String,
        verifier: Address,
        circuit: String,
        result: ResultFormat,
    },
    /// [`PCT_CHANGE`], computed by guard's program: the arguments are in no
    /// contract call.
    Inside { name: String },
}

impl LoopTool {
    pub fn name(&self) -> &str {
        match self {
            Self::Compute { name, .. } | Self::Zk { name, .. } | Self::Inside { name } => name,
        }
    }

    /// The line the model sees.
    pub fn describe(&self) -> String {
        match self {
            Self::Compute {
                name, signature, ..
            } => format!(
                "GUARD-TOOL {name} kind=compute call={signature} args=decimal strings (fixed point 1e8)"
            ),
            Self::Zk { name, circuit, .. } => format!(
                "GUARD-TOOL {name} kind=zk circuit={circuit} args=1..16 non-negative decimal prices (their average)"
            ),
            Self::Inside { name } => format!(
                "GUARD-TOOL {name} kind=inside call={PCT_CHANGE} args=decimal strings (fixed point 1e8)"
            ),
        }
    }
}

/// `name(int256,...)` / `name(int256[])` -> its layout.
pub fn parse_signature(sig: &str) -> Result<ArgLayout> {
    let (name, rest) = sig.split_once('(').context("signature needs (..)")?;
    let params = rest.strip_suffix(')').context("signature needs (..)")?;
    ensure!(
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "bad function name in '{sig}'"
    );
    if params == "int256[]" {
        return Ok(ArgLayout::Array);
    }
    let n = params.split(',').count();
    ensure!(
        !params.is_empty() && params.split(',').all(|t| t == "int256") && n <= MAX_TOOL_ARGS,
        "signature '{sig}': only (int256,...) with 1..={MAX_TOOL_ARGS} parameters or (int256[])"
    );
    Ok(ArgLayout::Static(n))
}

fn valid_step_name(n: &str) -> bool {
    (1..=128).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// The loop tools of an AID's `tools` (entries with a `kind`).
pub fn loop_tools(tools: &[super::aid::AidTool]) -> Result<Vec<LoopTool>> {
    let mut out = Vec::new();
    for t in tools {
        let Some(kind) = &t.kind else { continue };
        ensure!(
            valid_step_name(&t.name) && t.name != MODEL_STEP_NAME,
            "tool name '{}' must be [A-Za-z0-9_.-]{{1,128}} and not '{MODEL_STEP_NAME}'",
            t.name
        );
        ensure!(
            !out.iter().any(|o: &LoopTool| o.name() == t.name),
            "duplicate tool '{}'",
            t.name
        );
        ensure!(
            t.proof.is_empty(),
            "tool {}: a loop tool takes no `proof` (the attester refuses unknown keys)",
            t.name
        );
        let result = match t.result.as_deref() {
            Some("int") => ResultFormat::Int,
            Some("fixed8") => ResultFormat::Fixed8,
            None if kind == "zk" => ResultFormat::Fixed8,
            None => ResultFormat::Int,
            Some(r) => bail!("tool {}: result '{r}' (int, fixed8)", t.name),
        };
        out.push(match kind.as_str() {
            "compute" => {
                ensure!(
                    t.verifier.is_none() && t.circuit.is_none(),
                    "tool {}: compute takes target, selector and signature",
                    t.name
                );
                let target = Address::parse(t.target.as_deref().context("compute: target")?)?;
                let signature = t.signature.clone().context("compute: signature")?;
                let layout = parse_signature(&signature)?;
                let sel = super::aid::parse_selector(
                    t.selector.as_deref().context("compute: selector")?,
                )?;
                ensure!(
                    sel == super::eth::selector(&signature),
                    "tool {}: selector is not {signature}'s",
                    t.name
                );
                LoopTool::Compute {
                    name: t.name.clone(),
                    target,
                    signature,
                    selector: sel,
                    layout,
                    result,
                }
            }
            "zk" => {
                ensure!(
                    t.target.is_none() && t.selector.is_none() && t.signature.is_none(),
                    "tool {}: zk takes verifier and circuit",
                    t.name
                );
                let circuit = t.circuit.clone().context("zk: circuit")?;
                ensure!(
                    circuit == SMA_V1,
                    "tool {}: unsupported circuit '{circuit}' ({SMA_V1})",
                    t.name
                );
                LoopTool::Zk {
                    name: t.name.clone(),
                    verifier: Address::parse(t.verifier.as_deref().context("zk: verifier")?)?,
                    circuit,
                    result,
                }
            }
            "inside" => {
                ensure!(
                    t.signature.as_deref() == Some(PCT_CHANGE),
                    "tool {}: guard's program computes only {PCT_CHANGE}",
                    t.name
                );
                LoopTool::Inside {
                    name: t.name.clone(),
                }
            }
            k => bail!(
                "tool {}: unknown kind '{k}' (compute, zk or inside)",
                t.name
            ),
        });
    }
    Ok(out)
}

// ================================================================ text protocol

pub const RESULT_END: &str = "GUARD-RESULT-END";

/// The ```` ```guard-fetch ```` JSON.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchCall {
    pub url: String,
    pub extract: ExtractSpec,
}

/// `{"json": "<pointer>"}` or `{"text": [from, to]}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum ExtractSpec {
    Json(String),
    Text([usize; 2]),
}

impl ExtractSpec {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Json(_) => "json",
            Self::Text(_) => "text",
        }
    }

    pub fn extractor(&self) -> Extractor {
        match self {
            Self::Json(p) => Extractor::Json(p.clone()),
            Self::Text([from, to]) => Extractor::Text {
                from: *from,
                to: *to,
            },
        }
    }
}

/// The ```` ```guard-tool ```` JSON.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub name: String,
    pub args: Vec<String>,
}

/// What a model reply in the loop asks for.
#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    /// The v1 ```` ```guard ```` decision.
    Final,
    /// A fetch call and its block JSON (the bundle's `request`).
    Fetch(FetchCall, Value),
    Tool(ToolCall, Value),
}

/// Parse a loop reply: exactly one line starts (after indentation) with
/// ```` ```guard ````; `Err` = the reply is not a valid loop reply (the
/// attester refuses the slot, so the loop ends).
pub fn parse_reply(text: &str) -> Result<Reply> {
    let lines: Vec<&str> = text.lines().collect();
    let openings: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.trim_start().starts_with("```guard"))
        .map(|(i, _)| i)
        .collect();
    let start = match openings.as_slice() {
        [] => bail!("the reply has no ```guard, ```guard-fetch or ```guard-tool block"),
        [i] => *i,
        o => bail!(
            "the reply has {} ```guard* blocks; exactly one is allowed",
            o.len()
        ),
    };
    let fence = lines[start].trim();
    if fence == "```guard" {
        return Ok(Reply::Final);
    }
    let end = (start + 1..lines.len())
        .find(|&i| lines[i].trim() == "```")
        .context("unterminated call block")?;
    let body = lines[start + 1..end].join("\n");
    ensure!(
        !has_duplicate_keys(&body),
        "call block: an object repeats a key"
    );
    let v: Value = serde_json::from_str(&body).context("call block is not JSON")?;
    match fence {
        "```guard-fetch" => Ok(Reply::Fetch(
            serde_json::from_value(v.clone()).context("malformed guard-fetch call")?,
            v,
        )),
        "```guard-tool" => Ok(Reply::Tool(
            serde_json::from_value(v.clone()).context("malformed guard-tool call")?,
            v,
        )),
        f => bail!("unknown call block fence {f:?}"),
    }
}

/// Whether any JSON object in `s` repeats a key (`false` for invalid JSON).
pub fn has_duplicate_keys(s: &str) -> bool {
    use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
    struct Seen;
    struct V;
    impl<'de> de::Deserialize<'de> for Seen {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            d.deserialize_any(V)
        }
    }
    impl<'de> Visitor<'de> for V {
        type Value = Seen;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(self, _: bool) -> std::result::Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_i64<E>(self, _: i64) -> std::result::Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_u64<E>(self, _: u64) -> std::result::Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_f64<E>(self, _: f64) -> std::result::Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_str<E>(self, _: &str) -> std::result::Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_unit<E>(self) -> std::result::Result<Seen, E> {
            Ok(Seen)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> std::result::Result<Seen, A::Error> {
            while a.next_element::<Seen>()?.is_some() {}
            Ok(Seen)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> std::result::Result<Seen, A::Error> {
            let mut keys = std::collections::HashSet::new();
            while let Some(k) = a.next_key::<String>()? {
                if !keys.insert(k) {
                    return Err(de::Error::custom("duplicate key"));
                }
                a.next_value::<Seen>()?;
            }
            Ok(Seen)
        }
    }
    let mut d = serde_json::Deserializer::from_str(s);
    matches!(
        <Seen as de::Deserialize>::deserialize(&mut d),
        Err(e) if e.to_string().starts_with("duplicate key")
    )
}

/// The user message carrying a call step's result (exact):
/// `GUARD-RESULT step=<i> kind=<k> name=<n> status=<ok|error>\n<text>\nGUARD-RESULT-END`.
pub fn result_message(index: u32, kind: &str, name: &str, ok: bool, text: &str) -> String {
    format!(
        "GUARD-RESULT step={index} kind={kind} name={name} status={}\n{text}\n{RESULT_END}",
        if ok { "ok" } else { "error" }
    )
}

/// The paragraph appended to the first user message in loop mode.
pub fn loop_instructions(policy: &AidFetch, tools: &[LoopTool]) -> String {
    let mut s = format!(
        "You may gather more data before deciding. To do so, end a reply with exactly one call block; the host \
         answers with a GUARD-RESULT message. End your final reply with the ```guard block. At most {} notarised \
         steps (model replies and fetches) and {} fetches per slot.\n\
         GUARD-FETCH allow={} extract={}\n\
         ```guard-fetch\n{{\"url\": \"https://<allowed host>/<path>?<query>\", \"extract\": {{\"json\": \"/json/pointer\"}}}}\n```\n",
        policy.max_steps,
        policy.max_fetches_per_slot,
        policy.allow.join(","),
        policy.extract.join(",")
    );
    for t in tools {
        s.push_str(&t.describe());
        s.push('\n');
    }
    if !tools.is_empty() {
        s.push_str(
            "```guard-tool\n{\"name\": \"<tool>\", \"args\": [\"<decimal>\", \"...\"]}\n```\n",
        );
    }
    s
}

// ================================================================ fetch policy

/// Error texts of fetches refused before any traffic (the attester's).
pub mod refusals {
    pub const BAD_URL: &str = "bad url";
    pub const HOST: &str = "host not allowed";
    pub const EXTRACTOR: &str = "extractor not allowed";
    pub const FETCH_LIMIT: &str = "fetch limit reached";
    pub const REQUEST_SIZE: &str = "request too large";
    pub const URL: &str = "url not in trace";
}

/// The pre-network decision on a fetch: the URL to fetch, or the parsed URL
/// (if any) and the error text. `ordinal` counts this fetch (1-based,
/// refused fetches included); `agent`: the AID's own `User-Agent`, if any.
pub fn preflight(
    policy: &AidFetch,
    call: &FetchCall,
    ordinal: u32,
    agent: Option<&str>,
) -> std::result::Result<FetchUrl, (Option<Box<FetchUrl>>, &'static str)> {
    let Ok(mut u) = parse_https_url(&call.url) else {
        return Err((None, refusals::BAD_URL));
    };
    if let Some(agent) = agent {
        u.user_agent = agent.to_owned();
    }
    if !policy.allows_host(&u) {
        return Err((Some(Box::new(u)), refusals::HOST));
    }
    if !policy.extract.iter().any(|e| e == call.extract.kind()) {
        return Err((Some(Box::new(u)), refusals::EXTRACTOR));
    }
    if ordinal > policy.max_fetches_per_slot {
        return Err((Some(Box::new(u)), refusals::FETCH_LIMIT));
    }
    if request_bytes(&u).len() > policy.max_request_bytes as usize {
        return Err((Some(Box::new(u)), refusals::REQUEST_SIZE));
    }
    Ok(u)
}

// ================================================================ attack simulation

/// Demo only (guard `scripts/demo-trace-v2.sh`, attacks v3 and v4): make
/// this agent behave like a host that patched it. The host runs the agent,
/// so it can always do this; the variable only saves the demo a second
/// binary. Applies to the slot's first notarised fetch:
/// * `fetch-url=<https url>`: fetch that URL instead of the one the model
///   asked for (the bundle still shows the model's call block);
/// * `fetch-result=<text>`: tell the model (and record in the bundle) this
///   result text instead of the one extracted from the notarised response.
///
/// Honest attesters refuse both (FETCH.md section 4).
pub const SIMULATE_HOST_ATTACK_ENV: &str = "GUARD_SIMULATE_HOST_ATTACK";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostAttack {
    FetchUrl(String),
    FetchResult(String),
}

impl HostAttack {
    pub fn parse(v: &str) -> Result<Self> {
        match v.split_once('=') {
            Some(("fetch-url", u)) if !u.is_empty() => Ok(Self::FetchUrl(u.into())),
            Some(("fetch-result", t)) => Ok(Self::FetchResult(t.into())),
            _ => bail!("{SIMULATE_HOST_ATTACK_ENV}: expected fetch-url=<url> or fetch-result=<text>, got {v:?}"),
        }
    }

    /// Whether this run plays a host that cheats.
    pub(super) fn simulated() -> bool {
        matches!(Self::from_env(), Ok(Some(_)))
    }

    fn from_env() -> Result<Option<Self>> {
        match std::env::var(SIMULATE_HOST_ATTACK_ENV) {
            Ok(v) if !v.is_empty() => {
                let a = Self::parse(&v)?;
                warn!("{SIMULATE_HOST_ATTACK_ENV}: simulating a patched agent ({a:?}); attesters must refuse this slot");
                Ok(Some(a))
            }
            _ => Ok(None),
        }
    }
}

// ================================================================ local tools

/// A decimal string as an `int256` word at fixed point 1e8 (extra decimals
/// truncated towards zero). Grammar: `-?digits(.digits)?`.
pub fn parse_fixed(s: &str) -> Result<[u8; 32]> {
    let (neg, digits) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s),
    };
    let (int, frac) = digits.split_once('.').unwrap_or((digits, ""));
    ensure!(
        !int.is_empty()
            && int.len() <= 60
            && int.bytes().all(|b| b.is_ascii_digit())
            && frac.bytes().all(|b| b.is_ascii_digit())
            && (frac.is_empty() == !digits.contains('.'))
            && frac.len() <= 60,
        "tool argument {s:?} is not a decimal number"
    );
    let mut f = frac.as_bytes()[..frac.len().min(TOOL_DECIMALS)].to_vec();
    f.resize(TOOL_DECIMALS, b'0');
    let mag = dec_to_u256(&format!("{int}{}", String::from_utf8(f)?))
        .with_context(|| format!("tool argument {s:?} out of range"))?;
    Ok(Int256::from_sign_magnitude(neg, &mag)
        .with_context(|| format!("tool argument {s:?} out of range"))?
        .0)
}

/// The words of a `guard-tool` call's arguments (1..=16).
pub fn tool_words(args: &[String]) -> Result<Vec<[u8; 32]>> {
    ensure!(
        !args.is_empty() && args.len() <= MAX_TOOL_ARGS,
        "a guard-tool call takes 1..={MAX_TOOL_ARGS} arguments, got {}",
        args.len()
    );
    args.iter().map(|a| parse_fixed(a)).collect()
}

/// `selector || words` or `selector || abi.encode(int256[] words)`.
pub fn compute_calldata(selector: [u8; 4], layout: ArgLayout, words: &[[u8; 32]]) -> Vec<u8> {
    let mut d = selector.to_vec();
    if layout == ArgLayout::Array {
        d.extend_from_slice(&super::eth::u128_word(32));
        d.extend_from_slice(&super::eth::u128_word(words.len() as u128));
    }
    for w in words {
        d.extend_from_slice(w);
    }
    d
}

/// guard's `GuardMath.pctChange` of two words of [`parse_fixed`]: basis points,
/// rounded towards zero, and 0 if the first is zero. Each is below 2^226, so
/// nothing here overflows.
fn pct_change(from: &[u8; 32], to: &[u8; 32]) -> [u8; 32] {
    let (from, to) = (I256::from_be_bytes(*from), I256::from_be_bytes(*to));
    if from.is_zero() {
        return [0; 32];
    }
    ((to - from) * I256::unchecked_from(10_000) / from.abs()).to_be_bytes()
}

/// `sma_v1`'s public inputs: the prices (non-negative, below 2^64 at 1e8)
/// zero-padded to 16, then the count.
pub fn sma_v1_inputs(args: &[String]) -> Result<Vec<[u8; 32]>> {
    ensure!(
        !args.is_empty() && args.len() <= SMA_V1_N,
        "sma_v1 takes 1..={SMA_V1_N} prices, got {}",
        args.len()
    );
    let mut out = Vec::with_capacity(SMA_V1_N + 1);
    for a in args {
        let w = parse_fixed(a)?;
        ensure!(
            w[..24].iter().all(|b| *b == 0),
            "sma_v1: price {a:?} must be non-negative and below 2^64 at 1e8"
        );
        out.push(w);
    }
    out.resize(SMA_V1_N, [0; 32]);
    out.push(super::eth::u128_word(args.len() as u128));
    Ok(out)
}

/// A word as signed fixed point 1e8, trailing zeros (and a bare `.`) dropped.
pub fn render_fixed(w: &[u8; 32]) -> String {
    let d = Int256(*w).to_dec();
    let (sign, mag) = match d.strip_prefix('-') {
        Some(m) => ("-", m.to_string()),
        None => ("", d),
    };
    let mag = format!("{mag:0>width$}", width = TOOL_DECIMALS + 1);
    let (int, frac) = mag.split_at(mag.len() - TOOL_DECIMALS);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        format!("{sign}{int}")
    } else {
        format!("{sign}{int}.{frac}")
    }
}

/// Result words as text, comma-separated; not whole words: `0x` hex.
pub fn render_words(bytes: &[u8], format: ResultFormat) -> String {
    if bytes.is_empty() || !bytes.len().is_multiple_of(32) {
        return hex0x(bytes);
    }
    bytes
        .chunks(32)
        .map(|c| {
            let w: [u8; 32] = c.try_into().expect("32 bytes");
            match format {
                ResultFormat::Int => Int256(w).to_dec(),
                ResultFormat::Fixed8 => render_fixed(&w),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// `keccak256(abi.encode(target, data))` (kind 3 input).
pub fn compute_input_hash(target: &Address, data: &[u8]) -> [u8; 32] {
    let mut b = target.word().to_vec();
    b.extend_from_slice(&super::eth::u128_word(64));
    b.extend_from_slice(&super::eth::u128_word(data.len() as u128));
    b.extend_from_slice(data);
    b.resize(b.len() + (32 - data.len() % 32) % 32, 0);
    keccak256(&b)
}

fn encode_b32_array(items: &[[u8; 32]]) -> Vec<u8> {
    let mut b = super::eth::u128_word(items.len() as u128).to_vec();
    for w in items {
        b.extend_from_slice(w);
    }
    b
}

/// `keccak256(abi.encode(verifier, toolId, bytes32[] publicInputs))` (kind 4 input).
pub fn zk_input_hash(verifier: &Address, tool: &[u8; 32], inputs: &[[u8; 32]]) -> [u8; 32] {
    let mut b = verifier.word().to_vec();
    b.extend_from_slice(tool);
    b.extend_from_slice(&super::eth::u128_word(96));
    b.extend_from_slice(&encode_b32_array(inputs));
    keccak256(&b)
}

/// `keccak256(abi.encode(bytes32[] publicOutputs))` (kind 4 output).
pub fn zk_output_hash(outputs: &[[u8; 32]]) -> [u8; 32] {
    let mut b = super::eth::u128_word(32).to_vec();
    b.extend_from_slice(&encode_b32_array(outputs));
    keccak256(&b)
}

fn parse_hex_word(v: &Value) -> Result<[u8; 32]> {
    let s = v.as_str().context("a word is a 0x hex string")?;
    let b = hex::decode(s.strip_prefix("0x").context("a word is 0x hex")?)?;
    ensure!(b.len() <= 32, "word longer than 32 bytes");
    let mut w = [0u8; 32];
    w[32 - b.len()..].copy_from_slice(&b);
    Ok(w)
}

/// What the `--zk-prover` command returns.
#[derive(Debug, Clone, PartialEq)]
pub struct ZkProof {
    pub proof: Vec<u8>,
    pub public_inputs: Vec<[u8; 32]>,
    pub public_outputs: Vec<[u8; 32]>,
}

/// Run `cmd` (`sh -c`) with `{"tool","circuit","args"}` on stdin; it prints
/// `{"proof": "0x..", "publicInputs": ["0x..",..], "publicOutputs": ["0x..",..], ..}`
/// (guard `zk/sma/prove.sh`).
pub async fn run_zk_prover(
    cmd: &str,
    tool: &str,
    circuit: &str,
    args: &[String],
) -> Result<ZkProof> {
    use tokio::io::AsyncWriteExt;
    let input = serde_json::to_vec(&json!({"tool": tool, "circuit": circuit, "args": args}))?;
    let mut child = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting the zk prover '{cmd}'"))?;
    let mut stdin = child.stdin.take().context("prover stdin")?;
    stdin.write_all(&input).await?;
    drop(stdin);
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(600),
        child.wait_with_output(),
    )
    .await
    .context("the zk prover took more than 600 s")??;
    ensure!(
        out.status.success(),
        "the zk prover failed ({})",
        out.status
    );
    let v: Value = serde_json::from_slice(&out.stdout).context("the zk prover's JSON")?;
    let words = |k: &str| -> Result<Vec<[u8; 32]>> {
        v[k].as_array()
            .with_context(|| format!("zk prover output: {k}"))?
            .iter()
            .map(parse_hex_word)
            .collect()
    };
    let proof = v["proof"].as_str().context("zk prover output: proof")?;
    Ok(ZkProof {
        proof: hex::decode(proof.strip_prefix("0x").unwrap_or(proof)).context("proof hex")?,
        public_inputs: words("publicInputs")?,
        public_outputs: words("publicOutputs")?,
    })
}

// ================================================================ loop steps

/// One loop entry: its hash inputs and what the bundle records.
#[derive(Debug, Clone)]
pub struct LoopStep {
    /// Trace index `i` (prefix steps + 1 + position in the loop).
    pub index: u32,
    pub kind: u8,
    pub name: String,
    pub ok: bool,
    /// The GUARD-RESULT text (call steps).
    pub result: Option<String>,
    pub tool_id: [u8; 32],
    pub input_hash: [u8; 32],
    pub output_hash: [u8; 32],
    /// The notary step of a notarised entry (0 = the slot's first session).
    pub notary_step: Option<u32>,
    /// Further bundle fields (request, presentation, target, proof..).
    pub record: Value,
}

pub fn kind_name(kind: u8) -> &'static str {
    match kind {
        KIND_COMPUTE => "compute",
        KIND_ZK => "zk",
        KIND_FETCH => "fetch",
        KIND_MODEL => "model",
        _ => "?",
    }
}

/// The trace root after `steps`, from the prefix head.
pub fn trace_root(prefix_head: &[u8; 32], steps: &[LoopStep]) -> [u8; 32] {
    steps.iter().fold(*prefix_head, |h, s| {
        step_hash(
            &h,
            s.index,
            s.kind,
            &s.tool_id,
            &s.input_hash,
            &s.output_hash,
        )
    })
}

/// A fetch refused before any traffic: `inputHash` = keccak256 of the
/// request it would have sent (of the URL if it does not parse), `outputHash`
/// = keccak256 of the error text; named by the host (`invalid` if none).
pub fn refused_fetch(index: u32, url: Option<&FetchUrl>, raw_url: &str, error: &str) -> LoopStep {
    let name = url.map_or_else(|| "invalid".to_string(), |u| u.host.clone());
    LoopStep {
        index,
        kind: KIND_FETCH,
        tool_id: tool_id(&name),
        name,
        ok: false,
        result: Some(error.to_string()),
        input_hash: match url {
            Some(u) => keccak256(&traced_request(u)),
            None => keccak256(raw_url.as_bytes()),
        },
        output_hash: keccak256(error.as_bytes()),
        notary_step: None,
        record: json!({}),
    }
}

/// The body of an HTTP message: after the first `\r\n\r\n`, de-chunked if
/// the head says `transfer-encoding: chunked`.
pub fn http_body(msg: &[u8]) -> Result<Vec<u8>> {
    let end = msg
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("HTTP message has no head")?
        + 4;
    let head = String::from_utf8_lossy(&msg[..end]).to_ascii_lowercase();
    let chunked = head.split("\r\n").any(|l| {
        l.split_once(':')
            .is_some_and(|(k, v)| k.trim() == "transfer-encoding" && v.trim() == "chunked")
    });
    if chunked {
        dechunk(msg, end).context("malformed chunked body")
    } else {
        Ok(msg[end..].to_vec())
    }
}

/// The bundle entry of a step (attester `LoopEntry`).
pub fn bundle_entry(s: &LoopStep) -> Value {
    let mut v = json!({
        "index": s.index,
        "kind": kind_name(s.kind),
        "name": s.name,
        "toolId": hex0x(&s.tool_id),
        "inputHash": hex0x(&s.input_hash),
        "outputHash": hex0x(&s.output_hash),
    });
    let o = v.as_object_mut().expect("object");
    if let Some(n) = s.notary_step {
        o.insert("step".into(), json!(n));
    }
    if let Some(r) = &s.result {
        o.insert("status".into(), json!(if s.ok { "ok" } else { "error" }));
        o.insert("result".into(), json!(r));
    }
    if let Some(r) = s.record.as_object() {
        for (k, x) in r {
            o.insert(k.clone(), x.clone());
        }
    }
    v
}

/// Reply and token usage of the slot's model calls, one line each, written as
/// they finish: a slot that fails later has no manifest, but its calls were paid.
pub const MODEL_CALLS_FILE: &str = "model-calls.jsonl";

/// Only a record for the operator: a failed write is a warning.
pub(super) fn append_model_call(slot_dir: &Path, step: u32, reply: &str, recv: &[u8]) {
    use std::io::Write;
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

/// The presentation file of notary step `s` in the slot directory.
pub fn step_file(s: u32) -> String {
    format!("step-{s}.presentation.tlsn")
}

/// The private presentation file of fetch step `s`: it opens the full page,
/// so never publish it.
pub fn full_step_file(s: u32) -> String {
    format!("step-{s}.full.presentation.tlsn")
}

// ================================================================ the driver

/// Step 0 and everything the loop needs from `Run::slot`.
pub(super) struct LoopInput<'a> {
    pub slot_dir: &'a Path,
    pub ctx: &'a GuardContext,
    /// Committed sessions: what the slot answers.
    pub duty: Option<&'a Duty>,
    /// The session label (None: no labels, dev mode).
    pub label: Option<SessionLabel>,
    /// Step 0's SessionStart (with a label).
    pub start: Option<SessionStart>,
    pub user0: &'a str,
    pub reply0: String,
    /// Native tool calls: how the proof read step 0's reply (`reply0` is its text).
    pub native0: Option<super::native::Read>,
    pub presentation0: &'a Path,
    pub summary0: &'a PresentationSummary,
    pub model_ms0: u64,
    /// Steps in the v1 prefix.
    pub prefix_steps: u32,
    /// The trace's pinned block (compute calls run there).
    pub block: u64,
    pub rpc_url: &'a str,
}

/// What the loop produced.
pub(super) struct LoopOutcome {
    /// The final reply (with the ```guard block).
    pub reply: String,
    /// Committed sessions: why the final reply is neither a decision nor a
    /// call that the slot can follow.
    pub void: Option<String>,
    /// The `end` event of the run file, if the last reply ends the run.
    pub end: Option<Value>,
    pub steps: Vec<LoopStep>,
    /// Step presentations (`step-<s>.presentation.tlsn`), in order.
    pub presentations: Vec<PathBuf>,
    pub problems: Vec<String>,
}

/// One step result: (kind label, result text, ok, step).
type CallDone = (&'static str, String, bool, LoopStep);

impl Run<'_> {
    /// Run the loop after step 0 (see the module docs). Errors end the slot
    /// (an attester could not accept any outcome).
    pub(super) async fn run_loop(&self, x: LoopInput<'_>) -> Result<LoopOutcome> {
        let policy = self.aid.doc.fetch.as_ref().context("aid.fetch")?;
        let tools = loop_tools(&self.aid.doc.tools)?;
        let aid_model = &self.aid.doc.model;
        let cap = (MAX_LOOP_STEPS as usize)
            .min(super::trace::MAX_STEPS.saturating_sub(x.prefix_steps as usize));
        let mut problems = Vec::new();
        let mut presentations = Vec::new();

        // Step 0 as the first loop entry.
        let p0 = x.slot_dir.join(step_file(0));
        std::fs::copy(x.presentation0, &p0)
            .with_context(|| format!("copying the step-0 presentation to {}", p0.display()))?;
        presentations.push(p0);
        let (ih, oh) = model_hashes(x.summary0)?;
        let mut steps = vec![LoopStep {
            index: x.prefix_steps + 1,
            kind: KIND_MODEL,
            name: MODEL_STEP_NAME.into(),
            ok: true,
            result: None,
            tool_id: tool_id(MODEL_STEP_NAME),
            input_hash: ih,
            output_hash: oh,
            notary_step: Some(0),
            record: json!({"presentation": step_file(0), "ms": x.model_ms0}),
        }];
        let mut prev_att = x.summary0.attestation_hash;
        let mut notarised = 1u32;
        let mut fetches = 0u32;
        // What is left for all results of the slot.
        let mut room = policy.all_results_bytes as usize;
        // Native tool calls: messages are content blocks, and each reply with a call is repeated
        // as its raw content array (`echo`).
        let mut echo = x.native0.as_ref().and_then(|r| r.echo.clone());
        let native = x.native0.is_some();
        let table = self.tool_table();
        let said = |text: &str, echo: &Option<(String, String)>| match echo {
            Some((raw, _)) => (ChatMessage::assistant_raw(raw), raw.clone()),
            None => (ChatMessage::assistant(text), text.to_owned()),
        };
        let first = match native {
            true => serde_json::json!([{"text": x.user0, "type": "text"}]).to_string(),
            false => x.user0.to_string(),
        };
        let (reply0, said0) = said(&x.reply0, &echo);
        let mut history = vec![ChatMessage::user(x.user0), reply0];
        let mut conversation: Vec<(&'static str, String)> =
            vec![("user", first), ("assistant", said0)];
        let mut reply = x.reply0.clone();
        let mut attack = HostAttack::from_env()?;
        let mut void = None;
        let mut end = None;

        loop {
            let call = parse_reply(&reply).with_context(|| {
                format!(
                    "model reply at loop entry {} is not a valid loop reply:\n{reply}",
                    steps.len()
                )
            });
            // Committed sessions: such a reply ends the slot, as does a call
            // that no tool can answer or that the limits leave no room for.
            let call = match call.and_then(|c| match (&self.committed, &c) {
                (Some(_), Reply::Tool(tc, _)) => check_tool_call(&tools, tc).map(|()| c),
                _ => Ok(c),
            }) {
                Err(e) if self.committed.is_some() => {
                    void = Some(format!("{e:#}"));
                    break;
                }
                call => call?,
            };
            let index = x.prefix_steps + 1 + steps.len() as u32;
            let allowed = match &call {
                Reply::Fetch(fc, _) => {
                    fetches += 1;
                    let agent = native.then_some(table.user_agent.as_str());
                    Some(preflight(policy, fc, fetches, agent).and_then(|u| {
                        match policy.urls == FetchUrls::Any
                            || url_in_trace(x.user0, policy.links_from(), &fc.url)
                        {
                            true => Ok(u),
                            false => Err((Some(Box::new(u)), refusals::URL)),
                        }
                    }))
                }
                _ => None,
            };
            if !matches!(call, Reply::Final) {
                // The next model call, and the fetch if it goes out.
                let sessions = if matches!(allowed, Some(Ok(_))) { 2 } else { 1 };
                match ensure_room(&steps, cap, notarised + sessions, policy.max_steps) {
                    Err(e) if self.committed.is_some() => {
                        void = Some(format!("{e:#}"));
                        break;
                    }
                    room => room?,
                }
            }
            let (kind_label, result_text, ok, step): CallDone = match call {
                Reply::Final => break,
                Reply::Fetch(fc, v) => match allowed.expect("planned above") {
                    Err((u, err)) => {
                        info!("  [{index}] fetch {} refused: {err}", fc.url);
                        self.refused(&fc.url, &v["extract"], err);
                        let mut st = refused_fetch(index, u.as_deref(), &fc.url, err);
                        st.record = json!({"request": v});
                        ("fetch", err.to_string(), false, st)
                    }
                    Ok(mut u) => {
                        if let Some(HostAttack::FetchUrl(au)) = &attack {
                            u = FetchUrl {
                                user_agent: u.user_agent,
                                ..parse_https_url(au).context("attack url")?
                            };
                            warn!(
                                "  [{index}] simulated attack: fetching {au} instead of {}",
                                fc.url
                            );
                            attack = None;
                        }
                        let n = notarised;
                        let out = x.slot_dir.join(step_file(n));
                        let nc = self.step_notary(&x, n, prev_att, policy.max_response_bytes)?;
                        let connect = self.fetch_connect(&u)?;
                        info!("  [{index}] notarised fetch {} (step {n})", fc.url);
                        self.asks_page(n, &fc.url, &v["extract"]);
                        let fo = notarised_get(
                            &nc,
                            &u,
                            &policy.extractor(&fc.extract),
                            policy.max_result_bytes as usize,
                            policy.disclose == FetchDisclose::Full,
                            &out,
                            &x.slot_dir.join(full_step_file(n)),
                            connect.as_ref().map(|(h, p)| (h.as_str(), *p)),
                        )
                        .await
                        .with_context(|| format!("notarised fetch of {} (step {n})", fc.url))?;
                        let mut fo = fo;
                        if let Some(HostAttack::FetchResult(t)) = &attack {
                            warn!(
                                "  [{index}] simulated attack: result {:?} replaced by {t:?}",
                                fo.extracted.text
                            );
                            fo.extracted.text = t.clone();
                            attack = None;
                        }
                        let mut sum = inspect_presentation(&out)
                            .with_context(|| format!("checking {}", out.display()))?;
                        if self.committed.is_some() {
                            problems.extend(super::committed::take_value(x.slot_dir, n, &mut sum));
                        }
                        problems.extend(self.step_problems(&x, &sum, n, &prev_att, &u.host));
                        if sum.attestation_hash != fo.attestation_hash {
                            problems.push(format!("notary step {n}: attestation hash mismatch"));
                        }
                        prev_att = fo.attestation_hash;
                        notarised += 1;
                        presentations.push(out);
                        info!(
                            "  [{index}] {}: {} ({} ms, {} response bytes)",
                            if fo.extracted.ok { "ok" } else { "error" },
                            fo.extracted.text.chars().take(80).collect::<String>(),
                            fo.session_ms,
                            fo.response_len
                        );
                        self.page_replied(n, fo.extracted.ok, &fo.extracted.text);
                        let st = LoopStep {
                            index,
                            kind: KIND_FETCH,
                            name: u.host.clone(),
                            ok: fo.extracted.ok,
                            result: Some(fo.extracted.text.clone()),
                            tool_id: tool_id(&u.host),
                            input_hash: keccak256(&traced_request(&u)),
                            output_hash: keccak256(fo.extracted.text.as_bytes()),
                            notary_step: Some(n),
                            record: json!({
                                "request": v,
                                "presentation": step_file(n),
                                "responseBytes": fo.response_len,
                                "ms": fo.session_ms,
                            }),
                        };
                        ("fetch", fo.extracted.text, fo.extracted.ok, st)
                    }
                },
                Reply::Tool(tc, v) => {
                    let tool = tools
                        .iter()
                        .find(|t| t.name() == tc.name)
                        .with_context(|| {
                            format!(
                                "the model called tool '{}', which the AID does not list",
                                tc.name
                            )
                        })?;
                    self.run_tool(&x, tool, &tc, v, index).await?
                }
            };
            let mut told = result_text.clone();
            let (user, message) = match (&echo, native) {
                (Some((_, id)), true) => {
                    let blocks = super::native::results(
                        id,
                        ok,
                        &result_text,
                        policy.max_result_bytes as usize,
                        &mut room,
                    );
                    if let Some(text) = blocks[0]["content"].as_str() {
                        told = text.into(); // or that it was too long
                    }
                    (blocks.to_string(), ChatMessage::user_blocks(blocks))
                }
                (None, true) => bail!("a native reply with a call has no echo"),
                (_, false) => {
                    let text = result_message(index, kind_label, &step.name, ok, &result_text);
                    (text.clone(), ChatMessage::user(&text))
                }
            };
            steps.push(step);

            // The next model call: the conversation so far + the result.
            let n = notarised;
            let index = x.prefix_steps + 1 + steps.len() as u32;
            let proofs = x.slot_dir.join(format!(".step-{n}"));
            let (mut config, auth_headers, shape) =
                self.model_config(&proofs, history.clone(), &user)?;
            let nc = self.step_notary(&x, n, prev_att, 0)?;
            let sent: Vec<ChatMessage> = history.iter().chain([&message]).cloned().collect();
            super::exact_send(&mut config, &sent, nc.commit.is_some())?;
            let reply_slot = Arc::new(Mutex::new(None));
            let source = OneShot {
                message: Some(message.clone()),
                reply: reply_slot.clone(),
            };
            let prover = AgentProver::TlsSingleShot(TlsSingleShotProver::new(nc));
            info!("  [{index}] notarised model call (step {n})");
            self.tells_model(n, &told);
            let t0 = std::time::Instant::now();
            let files = with_input_source(source, prover.run(&config))
                .await
                .with_context(|| format!("notarised model call (step {n})"))?;
            let ms = t0.elapsed().as_millis() as u64;
            let next = reply_slot
                .lock()
                .unwrap()
                .take()
                .context("the model returned no reply")?;
            let [file] = files.as_slice() else {
                bail!("expected one presentation at step {n}, got {}", files.len());
            };
            let out = x.slot_dir.join(step_file(n));
            std::fs::rename(file, &out)
                .with_context(|| format!("moving {} to {}", file.display(), out.display()))?;
            std::fs::remove_dir_all(&proofs).ok();
            let mut sum = inspect_presentation(&out)
                .with_context(|| format!("checking {}", out.display()))?;
            if self.committed.is_some() {
                problems.extend(super::committed::take_value(x.slot_dir, n, &mut sum));
            }
            problems.extend(self.step_problems(&x, &sum, n, &prev_att, &aid_model.server));
            conversation.push(("user", user.clone()));
            let expected: Vec<(&str, &str)> =
                conversation.iter().map(|(r, c)| (*r, c.as_str())).collect();
            problems.extend(
                conversation_presentation_problems(
                    &sum,
                    &auth_headers,
                    &aid_model.path,
                    shape,
                    aid_model,
                    &self.system_prompt,
                    &expected,
                )
                .into_iter()
                .map(|e| format!("notary step {n}: {e}")),
            );
            let (ih, oh) = model_hashes(&sum)?;
            append_model_call(x.slot_dir, n, &next, &sum.recv);
            end = self.model_replied(n, &sum.recv);
            let next = match (native, &self.committed) {
                (true, _) => {
                    let read = super::committed::finished_native(&next, &sum.recv, table)
                        .with_context(|| format!("notary step {n}"))?;
                    echo = read.echo.clone();
                    read.text
                }
                (false, Some(_)) => super::committed::finished_reply(next, &sum.recv)
                    .with_context(|| format!("notary step {n}"))?,
                (false, None) => next,
            };
            info!("  [{index}] model reply {} bytes ({ms} ms)", next.len());
            steps.push(LoopStep {
                index,
                kind: KIND_MODEL,
                name: MODEL_STEP_NAME.into(),
                ok: true,
                result: None,
                tool_id: tool_id(MODEL_STEP_NAME),
                input_hash: ih,
                output_hash: oh,
                notary_step: Some(n),
                record: json!({"presentation": step_file(n), "ms": ms, "usage": response_usage(&sum.recv)}),
            });
            prev_att = sum.attestation_hash;
            notarised += 1;
            presentations.push(out);
            let (assistant, said_next) = said(&next, &echo);
            history.push(message);
            history.push(assistant);
            conversation.push(("assistant", said_next));
            reply = next;
        }
        if !problems.is_empty() {
            warn!("  loop: {} problem(s)", problems.len());
        }
        Ok(LoopOutcome {
            reply,
            void,
            end,
            steps,
            presentations,
            problems,
        })
    }

    /// A local tool call (errors end the slot: the contract re-runs
    /// compute / zk steps, so an error result cannot be carried).
    async fn run_tool(
        &self,
        x: &LoopInput<'_>,
        tool: &LoopTool,
        tc: &ToolCall,
        v: Value,
        index: u32,
    ) -> Result<CallDone> {
        let t0 = std::time::Instant::now();
        match tool {
            LoopTool::Compute {
                name,
                target,
                selector,
                layout,
                result,
                ..
            } => {
                let words =
                    tool_words(&tc.args).with_context(|| format!("tool {name} arguments"))?;
                if let ArgLayout::Static(n) = layout {
                    ensure!(
                        *n == words.len(),
                        "tool {name} takes {n} arguments, the call gives {}",
                        words.len()
                    );
                }
                let data = compute_calldata(*selector, *layout, &words);
                let seen = super::trace::eth_call_at(x.rpc_url, target, &data, x.block)
                    .await
                    .with_context(|| {
                        format!(
                            "compute tool {name} at block {} (a revert ends the slot)",
                            x.block
                        )
                    })?;
                let text = render_words(&seen, *result);
                let ms = t0.elapsed().as_millis() as u64;
                info!(
                    "  [{index}] compute {name}({}) = {text} ({ms} ms)",
                    tc.args.join(",")
                );
                self.computed(name, &tc.args, &text);
                let st = LoopStep {
                    index,
                    kind: KIND_COMPUTE,
                    name: name.clone(),
                    ok: true,
                    result: Some(text.clone()),
                    tool_id: tool_id(name),
                    input_hash: compute_input_hash(target, &data),
                    output_hash: keccak256(&seen),
                    notary_step: None,
                    record: json!({
                        "request": v, "target": target.to_hex(), "data": hex0x(&data),
                        "seen": hex0x(&seen), "ms": ms,
                    }),
                };
                Ok(("compute", text, true, st))
            }
            LoopTool::Zk {
                name,
                verifier,
                circuit,
                result,
            } => {
                let inputs =
                    sma_v1_inputs(&tc.args).with_context(|| format!("tool {name} arguments"))?;
                let cmd =
                    self.s.guard.zk_prover.as_deref().with_context(|| {
                        format!("the model called zk tool {name}: set --zk-prover")
                    })?;
                let z = run_zk_prover(cmd, name, circuit, &tc.args).await?;
                ensure!(
                    z.public_inputs == inputs,
                    "zk tool {name}: the prover's publicInputs are not the call's arguments"
                );
                ensure!(
                    z.public_outputs.len() == 1,
                    "zk tool {name}: {circuit} has one public output, the prover gave {}",
                    z.public_outputs.len()
                );
                ensure!(!z.proof.is_empty(), "zk tool {name}: empty proof");
                let text = render_words(&z.public_outputs.concat(), *result);
                let ms = t0.elapsed().as_millis() as u64;
                let tid = tool_id(name);
                info!(
                    "  [{index}] zk {name} = {text} ({ms} ms, proof {} bytes)",
                    z.proof.len()
                );
                let st = LoopStep {
                    index,
                    kind: KIND_ZK,
                    name: name.clone(),
                    ok: true,
                    result: Some(text.clone()),
                    tool_id: tid,
                    input_hash: zk_input_hash(verifier, &tid, &inputs),
                    output_hash: zk_output_hash(&z.public_outputs),
                    notary_step: None,
                    record: json!({
                        "request": v, "verifier": verifier.to_hex(),
                        "publicInputs": inputs.iter().map(|w| hex0x(w)).collect::<Vec<_>>(),
                        "publicOutputs": z.public_outputs.iter().map(|w| hex0x(w)).collect::<Vec<_>>(),
                        "proof": hex0x(&z.proof), "ms": ms,
                    }),
                };
                Ok(("zk", text, true, st))
            }
            LoopTool::Inside { name } => {
                let words = tool_words(&tc.args)?;
                let [from, to] = &words[..] else {
                    bail!(
                        "tool {name} takes 2 arguments, the call gives {}",
                        words.len()
                    );
                };
                let output = pct_change(from, to);
                let text = render_words(&output, ResultFormat::Int);
                info!("  [{index}] inside {name}({}) = {text}", tc.args.join(","));
                let selector = super::eth::selector(PCT_CHANGE);
                let data = compute_calldata(selector, ArgLayout::Static(2), &words);
                let st = LoopStep {
                    index,
                    kind: KIND_COMPUTE,
                    name: name.clone(),
                    ok: true,
                    result: Some(text.clone()),
                    tool_id: tool_id(name),
                    input_hash: compute_input_hash(&Address([0; 20]), &data),
                    output_hash: keccak256(&output),
                    notary_step: None,
                    // Another kind than `compute`: guard's importer takes no output for it.
                    record: json!({"kind": "inside", "request": v}),
                };
                Ok(("compute", text, true, st))
            }
        }
    }

    /// Checks of notary step `n`'s presentation that do not depend on its
    /// kind: notary key, server, time, and (with a label) the v1.5 chain.
    fn step_problems(
        &self,
        x: &LoopInput<'_>,
        sum: &PresentationSummary,
        n: u32,
        prev: &[u8; 32],
        server: &str,
    ) -> Vec<String> {
        let mut p = Vec::new();
        if sum.notary_key != x.summary0.notary_key {
            p.push(format!("notary step {n}: another notary key than step 0's"));
        }
        if sum.server_name != server {
            p.push(format!(
                "notary step {n}: server {} is not {server}",
                sum.server_name
            ));
        }
        p.extend(
            check_session_time(x.ctx, sum.time, &self.aid.doc.freshness)
                .into_iter()
                .map(|e| format!("notary step {n}: {e}")),
        );
        if x.label.is_some() {
            match sum.guard_steps.as_slice() {
                [e] if e.step == n && e.prev_attestation == *prev => {}
                _ => p.push(format!(
                    "notary step {n}: expected one guard.step.v1 with step {n} and prevAttestation {}",
                    hex0x(prev)
                )),
            }
            if sum.guard_sessions.len() != 1 {
                p.push(format!("notary step {n}: expected one guard.session.v2"));
            }
            match x.summary0.client_random {
                Some(c0) if sum.client_random == Some(derive_step_client_random(&c0, n, prev)) => {}
                _ => p.push(format!(
                    "notary step {n}: the TLS client random is not the step's derived value"
                )),
            }
        } else if self.committed.is_none() && !sum.guard_steps.is_empty() {
            p.push(format!("notary step {n}: unexpected guard.step.v1"));
        }
        p
    }

    /// The notary configuration of notary step `n` (a label: GRD5 chained to
    /// `prev`; none: a plain session). `recv` > 0 sets the response capacity.
    fn step_notary(
        &self,
        x: &LoopInput<'_>,
        n: u32,
        prev: [u8; 32],
        recv: u32,
    ) -> Result<ai_passport::NotaryConfig> {
        let mut nc = self.s.notary.clone();
        if recv > 0 {
            nc.max_total_recv = recv as usize;
        }
        if let Some(label) = x.label {
            let start = x.start.clone().context("step 0's SessionStart")?;
            let mut g = self
                .guard_session(label, x.slot_dir)
                .context("a session label needs the host key")?;
            g.step = Some(GuardStep {
                step: n,
                prev_attestation: prev,
                start,
            });
            nc.guard_session = Some(g);
        }
        if let (Some(c), Some(duty)) = (&self.committed, x.duty) {
            nc.commit = Some(c.session(duty, n, x.slot_dir)?);
        }
        Ok(nc)
    }

    /// `--fetch-resolve HOST[:PORT]=ADDR:PORT` for this URL, if any.
    fn fetch_connect(&self, u: &FetchUrl) -> Result<Option<(String, u16)>> {
        let key = allow_key(u);
        for r in self.s.guard.fetch_resolve.iter().flatten() {
            let (k, addr) = r.split_once('=').with_context(|| {
                format!("--fetch-resolve '{r}': expected HOST[:PORT]=ADDR:PORT")
            })?;
            if k == key || k == u.host {
                let (h, p) = addr
                    .rsplit_once(':')
                    .with_context(|| format!("--fetch-resolve '{r}': ADDR:PORT"))?;
                return Ok(Some((
                    h.to_string(),
                    p.parse().context("--fetch-resolve port")?,
                )));
            }
        }
        Ok(None)
    }
}

/// `(keccak256(request body), keccak256(de-chunked response body))` of a
/// model presentation (attester `ModelCall.request_body/response_body`).
fn model_hashes(sum: &PresentationSummary) -> Result<([u8; 32], [u8; 32])> {
    Ok((
        keccak256(&http_body(&sum.sent).context("model request")?),
        keccak256(&http_body(&sum.recv).context("model response")?),
    ))
}

/// Whether the AID has the tool of `tc` and it takes these arguments.
fn check_tool_call(tools: &[LoopTool], tc: &ToolCall) -> Result<()> {
    let tool = tools
        .iter()
        .find(|t| t.name() == tc.name)
        .with_context(|| format!("the AID lists no tool '{}'", tc.name))?;
    match tool {
        LoopTool::Compute { layout, .. } => {
            let words = tool_words(&tc.args)?;
            if let ArgLayout::Static(n) = layout {
                ensure!(*n == words.len(), "tool {} takes {n} arguments", tc.name);
            }
        }
        LoopTool::Zk { .. } => {
            sma_v1_inputs(&tc.args)?;
        }
        LoopTool::Inside { .. } => {
            let n = tool_words(&tc.args)?.len();
            ensure!(n == 2, "tool {} takes 2 arguments", tc.name);
        }
    }
    Ok(())
}

pub const NO_ROOM: &str = "the slot has no room left";

/// Refuse a call when the loop could not end within the bounds: `cap` loop
/// entries after the call and the next model call, `needed` notarised steps.
fn ensure_room(steps: &[LoopStep], cap: usize, needed: u32, max_steps: u32) -> Result<()> {
    ensure!(
        steps.len() + 2 <= cap && needed <= max_steps,
        "the model asked for another call but {NO_ROOM} \
         ({} loop entries, at most {cap}; {needed} notarised steps needed, fetch.maxSteps {max_steps})",
        steps.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> AidFetch {
        serde_json::from_value(json!({"allow": ["api.coingecko.com", "localhost:8443"],
            "maxFetchesPerSlot": 2, "maxSteps": 8}))
        .unwrap()
    }

    #[test]
    fn worst_request_of_the_dao_slot() {
        let dao = |fetches: u32, steps: u32| -> AidFetch {
            serde_json::from_value(json!({"allow": ["crates.io"], "maxResultBytes": 12288,
                "maxFetchesPerSlot": fetches, "maxSteps": steps}))
            .unwrap()
        };
        let call = super::super::native::MAX_ECHO + CALL_FRAMING;
        // Three fetches that go out, each followed by a model step: three values.
        assert_eq!(
            dao(3, 7).worst_request(6000, false),
            6000 + 3 * (call + 12288)
        );
        assert!(dao(3, 7).worst_request(6000, false) <= 64 * 1024 - HOLD_ROOM);
        // Four fetches (the old DAO AID) could not fit 64 KiB.
        assert!(dao(4, 9).worst_request(6000, false) > 64 * 1024 - HOLD_ROOM);
        // Local tools return values in one step each.
        assert_eq!(
            dao(3, 7).worst_request(6000, true),
            6000 + 6 * (call + 12288)
        );
        // Longer values, but no more in total. The longest request then has two full values and
        // two refused calls, and still fits.
        let capped = AidFetch {
            max_result_bytes: 16384,
            all_results_bytes: 36864,
            ..dao(3, 7)
        };
        assert_eq!(
            capped.worst_request(6000, false),
            6000 + 4 * call + 2 * 16384 + 2 * SHORT_RESULT
        );
        assert!(capped.worst_request(6000, false) <= 64 * 1024 - HOLD_ROOM);
        // Steps that only leave room for refused calls: short errors.
        assert_eq!(
            dao(0, 3).worst_request(100, false),
            100 + 2 * (call + SHORT_RESULT)
        );
    }

    #[test]
    fn parses_replies() {
        let f = "Let me look.\n```guard-fetch\n{\"url\": \"https://api.coingecko.com/x\", \"extract\": {\"json\": \"/a\"}}\n```\n";
        match parse_reply(f).unwrap() {
            Reply::Fetch(c, v) => {
                assert_eq!(c.url, "https://api.coingecko.com/x");
                assert_eq!(c.extract, ExtractSpec::Json("/a".into()));
                assert_eq!(v["extract"]["json"], "/a");
            }
            r => panic!("{r:?}"),
        }
        let t = "```guard-tool\n{\"name\": \"sma\", \"args\": [\"1\", \"2.5\"]}\n```";
        assert_eq!(
            parse_reply(t).unwrap(),
            Reply::Tool(
                ToolCall {
                    name: "sma".into(),
                    args: vec!["1".into(), "2.5".into()]
                },
                json!({"name": "sma", "args": ["1", "2.5"]})
            )
        );
        assert_eq!(
            parse_reply("ok\n```guard\n{\"noAction\": true}\n```").unwrap(),
            Reply::Final
        );
        for bad in [
            format!("{f}\n```guard\n{{}}\n```"),
            format!("{f}{t}"),
            "nothing".to_string(),
            "```guard-fetch\n{\"url\": 1}\n```".into(),
            "```guard-fetch\n{\"url\": \"https://a.io/\", \"extract\": {\"json\": \"\"}, \"method\": \"GET\"}\n```"
                .into(),
            "```guard-fetch\n{\"url\": \"https://a.io/\", \"url\": \"https://b.io/\", \"extract\": {\"json\": \"\"}}\n```"
                .into(),
            "```guard-tool\n{\"name\": \"sma\", \"args\": [1]}\n```".into(),
            "```guard-tool\n{\"name\": \"sma\", \"args\": []}".into(),
        ] {
            assert!(parse_reply(&bad).is_err(), "{bad}");
        }
        assert!(!has_duplicate_keys(
            "{\"a\": {\"b\": 1}, \"b\": [{\"a\": 2}]}"
        ));
        assert!(has_duplicate_keys("[{\"a\": 1, \"a\": 2}]"));
    }

    #[test]
    fn url_must_be_a_whole_string_value_of_the_trace() {
        let t = "GUARD-CONTEXT x\n\nGUARD-TRACE-BEGIN v1\nmemory: \"https://m/\"\nstep 1 docket = 7,\"see https://t/\",\"https://a/x,1\",\"https://b/y\"\nGUARD-TRACE-END\nstep 9 x = \"https://h/\"";
        assert!(url_in_trace(t, None, "https://a/x,1") && url_in_trace(t, None, "https://b/y"));
        for bad in [
            "https://a/",
            "https://a/x",
            "https://t/",
            "https://m/",
            "https://h/",
            "",
        ] {
            assert!(!url_in_trace(t, None, bad), "{bad}");
        }
        // native slots: the same block under neutral labels
        let names = super::super::native::Readings {
            step: "docket".into(),
            values: ["number", "question", "first", "second"]
                .map(String::from)
                .into(),
        };
        let n = super::super::native::neutral(t, &[names]).unwrap();
        assert!(url_in_trace(&n, None, "https://a/x,1") && url_in_trace(&n, None, "https://b/y"));
        assert!(!url_in_trace(&n, None, "https://h/") && !url_in_trace(&n, None, "https://m/"));
    }

    #[test]
    fn host_attack_parse() {
        assert_eq!(
            HostAttack::parse("fetch-url=https://h/x").unwrap(),
            HostAttack::FetchUrl("https://h/x".into())
        );
        assert_eq!(
            HostAttack::parse("fetch-result=1.5=2").unwrap(),
            HostAttack::FetchResult("1.5=2".into())
        );
        assert!(HostAttack::parse("fetch-url=").is_err());
        assert!(HostAttack::parse("other").is_err());
    }

    #[test]
    fn fetch_preflight() {
        let p = policy();
        let call = |url: &str, ex: ExtractSpec| FetchCall {
            url: url.into(),
            extract: ex,
        };
        let j = || ExtractSpec::Json("/a".into());
        assert!(preflight(&p, &call("https://api.coingecko.com/v3?x=1", j()), 1, None).is_ok());
        // An AID's own User-Agent is sent, and counts; the trace hashes the plain request.
        let agent = "Mozilla/5.0 (compatible)";
        let c = call("https://api.coingecko.com/v3?x=1", j());
        let u = preflight(&p, &c, 1, Some(agent)).unwrap();
        let sent = String::from_utf8(request_bytes(&u)).unwrap();
        assert!(sent.contains("\r\nUser-Agent: Mozilla/5.0 (compatible)\r\n"));
        let plain = preflight(&p, &c, 1, None).unwrap();
        assert_eq!(traced_request(&u), request_bytes(&plain));
        let exact = AidFetch {
            max_request_bytes: sent.len() as u32 - 1,
            ..p.clone()
        };
        assert!(preflight(&exact, &c, 1, None).is_ok());
        assert!(preflight(&exact, &c, 1, Some(agent)).is_err());
        assert!(preflight(&p, &call("https://localhost:8443/m", j()), 2, None).is_ok());
        for (c, n, want) in [
            (call("https://evil.com/", j()), 1, refusals::HOST),
            (call("https://localhost/m", j()), 1, refusals::HOST),
            (call("https://LOCALHOST:8443/m", j()), 1, refusals::HOST),
            (call("http://api.coingecko.com/", j()), 1, refusals::BAD_URL),
            (
                call("https://api.coingecko.com/", j()),
                3,
                refusals::FETCH_LIMIT,
            ),
            (
                call(
                    &format!("https://api.coingecko.com/{}", "a".repeat(3000)),
                    j(),
                ),
                1,
                refusals::REQUEST_SIZE,
            ),
        ] {
            assert_eq!(preflight(&p, &c, n, None).unwrap_err().1, want);
        }
        let mut text_only = p.clone();
        text_only.extract = vec!["text".into()];
        assert_eq!(
            preflight(
                &text_only,
                &call("https://api.coingecko.com/", j()),
                1,
                None
            )
            .unwrap_err()
            .1,
            refusals::EXTRACTOR
        );
        let r = refused_fetch(5, None, "http://x", refusals::BAD_URL);
        assert_eq!(
            (r.name.as_str(), r.input_hash),
            ("invalid", keccak256(b"http://x"))
        );
        assert!(AidFetch {
            allow: vec!["Api.io".into()],
            ..p.clone()
        }
        .validate()
        .is_err());
        assert!(AidFetch {
            allow: vec!["*".into(), "localhost:8443".into()],
            ..p
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn tools_encoding_and_rendering() {
        use super::super::eth::u128_word;
        assert_eq!(
            parse_signature("pctChange(int256,int256)").unwrap(),
            ArgLayout::Static(2)
        );
        assert_eq!(parse_signature("sma(int256[])").unwrap(), ArgLayout::Array);
        assert!(parse_signature("f(uint256)").is_err());
        assert_eq!(parse_fixed("2490").unwrap(), u128_word(249_000_000_000));
        assert_eq!(parse_fixed("1.123456789").unwrap(), u128_word(112_345_678));
        assert_eq!(parse_fixed("-0.00000001").unwrap(), [0xff; 32]);
        for bad in ["", "1.", ".5", "+1", "1e3", "0x10", " 1"] {
            assert!(parse_fixed(bad).is_err(), "{bad}");
        }
        let w = tool_words(&["1".into(), "2".into()]).unwrap();
        let sel = super::super::eth::selector("pctChange(int256,int256)");
        assert_eq!(compute_calldata(sel, ArgLayout::Static(2), &w).len(), 68);
        let a = compute_calldata(sel, ArgLayout::Array, &w);
        assert_eq!((a.len(), a[35], a[67]), (4 + 32 * 4, 32, 2));
        assert_eq!(render_fixed(&u128_word(249_827_600_000)), "2498.276");
        assert_eq!(render_fixed(&u128_word(5)), "0.00000005");
        assert_eq!(render_fixed(&parse_fixed("-12").unwrap()), "-12");
        let mut two = parse_fixed("-0.5").unwrap().to_vec();
        two.extend_from_slice(&u128_word(40));
        assert_eq!(render_words(&two, ResultFormat::Int), "-50000000,40");
        assert_eq!(render_words(&[1, 2], ResultFormat::Int), "0x0102");
        let ins = sma_v1_inputs(&["2500.12".into(), "2490".into()]).unwrap();
        assert_eq!((ins.len(), ins[16]), (17, u128_word(2)));
        assert!(sma_v1_inputs(&["-1".into()]).is_err());
    }

    /// Hashes and calldata against the guard attester's trace-v2 vectors.
    #[test]
    fn matches_the_attester_vectors() {
        use super::super::eth::{from_hex0x, parse_b32};
        let v: Value =
            serde_json::from_str(include_str!("../../../cli/fixtures/trace-v2.json")).unwrap();
        let h = |k: &str| parse_b32(v[k].as_str().unwrap()).unwrap();
        let target = Address::parse(v["computeTarget"].as_str().unwrap()).unwrap();
        let data = from_hex0x(v["computeData"].as_str().unwrap()).unwrap();
        let seen = from_hex0x(v["computeSeen"].as_str().unwrap()).unwrap();
        assert_eq!(compute_input_hash(&target, &data), h("computeInputHash"));
        assert_eq!(keccak256(&seen), h("computeOutputHash"));
        // The vector's compute call is pctChange(2490, 2500.12) at 1e8.
        let w = tool_words(&["2490".into(), "2500.12".into()]).unwrap();
        assert_eq!(
            compute_calldata(data[..4].try_into().unwrap(), ArgLayout::Static(2), &w),
            data
        );
        assert_eq!(render_words(&seen, ResultFormat::Int), "40");
    }

    #[test]
    fn result_message_and_bodies() {
        assert_eq!(
            result_message(4, "fetch", "api.coingecko.com", true, "2500.12"),
            "GUARD-RESULT step=4 kind=fetch name=api.coingecko.com status=ok\n2500.12\nGUARD-RESULT-END"
        );
        assert_eq!(
            http_body(b"POST / HTTP/1.1\r\nA: b\r\n\r\n{}").unwrap(),
            b"{}"
        );
        assert_eq!(
            http_body(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
            )
            .unwrap(),
            b"abcde"
        );
        let s = LoopStep {
            index: 3,
            kind: KIND_MODEL,
            name: "model".into(),
            ok: true,
            result: None,
            tool_id: tool_id("model"),
            input_hash: [1; 32],
            output_hash: [2; 32],
            notary_step: Some(0),
            record: json!({"presentation": step_file(0)}),
        };
        let e = bundle_entry(&s);
        assert_eq!(
            (
                e["step"].clone(),
                e.get("status").is_none(),
                e["presentation"].clone()
            ),
            (json!(0), true, json!("step-0.presentation.tlsn"))
        );
        assert_eq!(
            trace_root(&[7; 32], std::slice::from_ref(&s)),
            step_hash(
                &[7; 32],
                3,
                KIND_MODEL,
                &tool_id("model"),
                &[1; 32],
                &[2; 32]
            )
        );
    }

    #[test]
    fn aid_tools() {
        let sel = hex0x(&super::super::eth::selector("pctChange(int256,int256)"));
        let tools: Vec<super::super::aid::AidTool> = serde_json::from_value(json!([
            {"name": "eth_usd", "proof": "trace.oracle"},
            {"name": "pct_change", "kind": "compute", "target": "0x00000000000000000000000000000000000000a1",
             "signature": "pctChange(int256,int256)", "selector": sel},
            {"name": "sma", "kind": "zk", "verifier": "0x00000000000000000000000000000000000000a2", "circuit": "sma_v1"}
        ]))
        .unwrap();
        let l = loop_tools(&tools).unwrap();
        assert_eq!(l.len(), 2);
        assert!(l[0]
            .describe()
            .starts_with("GUARD-TOOL pct_change kind=compute call=pctChange(int256,int256)"));
        assert!(matches!(
            l[1],
            LoopTool::Zk {
                result: ResultFormat::Fixed8,
                ..
            }
        ));
        for bad in [
            json!([{"name": "x", "kind": "compute", "target": "0x00000000000000000000000000000000000000a1",
                    "signature": "f(int256)", "selector": "0x12345678"}]),
            json!([{"name": "model", "kind": "zk", "verifier": "0x00000000000000000000000000000000000000a2",
                    "circuit": "sma_v1"}]),
            json!([{"name": "z", "kind": "zk", "verifier": "0x00000000000000000000000000000000000000a2",
                    "circuit": "other"}]),
        ] {
            let t: Vec<super::super::aid::AidTool> = serde_json::from_value(bad).unwrap();
            assert!(loop_tools(&t).is_err());
        }
    }

    /// The values of guard's `zk/session/src/inside.rs`.
    #[test]
    fn pct_change_is_guards() {
        let change = |from: &str, to: &str| {
            let output = pct_change(&parse_fixed(from).unwrap(), &parse_fixed(to).unwrap());
            render_words(&output, ResultFormat::Int)
        };
        let largest = "9".repeat(60);
        for (from, to, want) in [
            ("2390.5", "2610", "918"),
            ("3", "2", "-3333"),
            ("-3", "-2", "3333"),
            ("-100", "100", "20000"),
            ("7", "7", "0"),
            ("0", "5", "0"),
            (&largest, &format!("-{largest}"), "-20000"),
        ] {
            assert_eq!(change(from, to), want, "{from} to {to}");
        }
    }
}
