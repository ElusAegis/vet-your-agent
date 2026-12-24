//! Deterministic "model" for the GUARD action-envelope flow.
//!
//! When the user message of a request carries a `GUARD-CONTEXT` line
//! (see the VET agent's GUARD mode and `docs/guard-trading.md`), the mock
//! answers with exactly one fenced ```` ```guard ```` block instead of filler
//! text, so the whole prove -> attest flow runs offline.
//!
//! The agent lists the permitted actions as lines of the form
//!
//! ```text
//! CANDIDATE <id> <single-line guard JSON>
//! ```
//!
//! and the mock picks one according to `MODEL_SERVER_GUARD_POLICY`:
//!
//! - `first-candidate` (default): the first `CANDIDATE` line, else no action
//! - `no-action`: always `{"noAction": true, ...}`
//! - `candidate:<id>`: the candidate with that id, else no action
//! - `arbiter`: fetches the evidence of an escrow dispute and rules (see
//!   [`arbiter_reply`]); candidates `payee` and `payer`
//! - `dao`: the same evidence rules for a yes/no question of a DAO (guard
//!   `docs/SESSIONS.md`); answers `yes`, `no` and `unclear`
//!
//! `CANDIDATE` lines are read from the user message and from the system prompt
//! (an AID with `trace.hostText = "none"` lists its actions there). Such a
//! prompt may also hold the `GUARD-FETCH` and `GUARD-TOOL` lines of trace v2:
//! the mock then runs the scripted loop below with them.
//!
//! Trace v1 (guard `docs/TRACE.md`): when the message carries a
//! `GUARD-TRACE-BEGIN v1` block, the mock reads it. Its price is the first
//! value of the first step whose name contains `price` or `usd`; its memory
//! line holds what it wrote last slot (`slot <n>: saw price <p>, did <x>`).
//! Under `first-candidate` it buys the dip: the first candidate when there is
//! no earlier price or the price did not rise, else no action. In every policy
//! it adds `"memory": "slot <n>: saw price <p>, did <id|nothing>"` to its guard
//! block, so a demo exercises memory read and write.
//!
//! A GUARD request (any message carrying a `GUARD-CONTEXT` line) must have
//! the v1.1 shape, on both `/v1/messages` and `/v1/chat/completions`, or the
//! mock answers 400 (see [`check_request`]): top-level keys only `model`,
//! `system`, `messages`, `max_tokens`, `temperature` (and `stream: false`,
//! and on `/v1/messages` a `metadata` with a string `user_id` only);
//! `temperature` and `max_tokens` present; the system prompt as `system`
//! (Anthropic) or one leading system message (OpenAI); exactly one user
//! message whose content is a string or a single text block (trace v2 loop:
//! user, then (assistant, user) pairs).
//!
//! Trace v2 (guard `docs/FETCH.md`, a `GUARD-FETCH` line in the first user
//! message): a scripted loop, one call per reply, chosen by how many
//! `GUARD-RESULT` messages the conversation already has:
//! 1. fetch the ETH price (`MODEL_SERVER_FETCH_PRICE_URL`, else CoinGecko's
//!    `simple/price` on `api.coingecko.com` when allowed, else on the first
//!    allowed host), extractor `{"json": "/ethereum/usd"}`;
//! 2. fetch a Polymarket market (`MODEL_SERVER_FETCH_MARKETS_URL`, else
//!    Gamma's `/markets?limit=1&active=true&closed=false` on
//!    `gamma-api.polymarket.com` when allowed, else on the first allowed
//!    host), extractor `{"json": "/0/outcomePrices"}` (set the variable empty
//!    to skip);
//! 3. call one listed `GUARD-TOOL` (`MODEL_SERVER_GUARD_TOOL=<name>`, default
//!    the first listed; `none` skips): `kind=compute` with
//!    `[previous, current]` prices, `kind=zk` with the prices it knows;
//! 4. decide as trace v1 (buy the dip) from the fetched price and write
//!    memory `slot <n>: saw price <p>, did <x>` (plus the market odds).

use serde_json::Value;

/// Which route the request came in on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Anthropic,
    OpenAi,
}

const ALLOWED_KEYS: &[&str] = &[
    "model",
    "system",
    "messages",
    "max_tokens",
    "temperature",
    "stream",
    "metadata",
];

fn content_text(c: &Value) -> Option<&str> {
    match c {
        Value::String(s) => Some(s),
        Value::Array(b) if b.len() == 1 && b[0]["type"] == "text" => b[0]["text"].as_str(),
        _ => None,
    }
}

/// True if any message of the request carries a `GUARD-CONTEXT` line.
pub fn is_guard_request(req: &Value) -> bool {
    req["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| content_text(&m["content"]))
        .any(has_guard_context)
}

/// Check the GUARD v1.1 request shape; returns the message texts after the
/// system prompt (one user message; in loop mode user, (assistant, user)+).
pub fn check_request(req: &Value, shape: Shape) -> Result<Vec<String>, String> {
    let obj = req.as_object().ok_or("request body is not a JSON object")?;
    if let Some(k) = obj.keys().find(|k| !ALLOWED_KEYS.contains(&k.as_str())) {
        return Err(format!("GUARD request: top-level key '{k}' is not allowed"));
    }
    if obj.get("stream").is_some_and(|s| s != &Value::Bool(false)) {
        return Err("GUARD request: stream must be false or absent".into());
    }
    if let Some(m) = obj.get("metadata") {
        let one = m.as_object().is_some_and(|m| m.len() == 1);
        if shape != Shape::Anthropic || !one || !m["user_id"].is_string() {
            return Err(
                "GUARD request: metadata may only hold a string user_id, on /v1/messages".into(),
            );
        }
    }
    if !obj.get("temperature").is_some_and(Value::is_number) {
        return Err("GUARD request: temperature (number) is required".into());
    }
    if !obj.get("max_tokens").is_some_and(Value::is_u64) {
        return Err("GUARD request: max_tokens (integer) is required".into());
    }
    let msgs = obj
        .get("messages")
        .and_then(Value::as_array)
        .ok_or("GUARD request: messages missing")?;
    let user = match shape {
        Shape::Anthropic => {
            if !obj.get("system").is_some_and(Value::is_string) {
                return Err("GUARD request: system (string) is required".into());
            }
            msgs.as_slice()
        }
        Shape::OpenAi => {
            if obj.contains_key("system") {
                return Err("GUARD request: use a leading system message, not `system`".into());
            }
            match msgs.split_first() {
                Some((first, rest))
                    if first["role"] == "system" && content_text(&first["content"]).is_some() =>
                {
                    rest
                }
                _ => {
                    return Err("GUARD request: the first message must be the system prompt".into())
                }
            }
        }
    };
    // Trace v2 (loop mode): user, (assistant, user)* — the conversation so
    // far, each later user message a GUARD-RESULT.
    if user.len() % 2 == 0 {
        return Err(format!(
            "GUARD request: expected one user message, or user, (assistant, user)+ after the system prompt; got {} message(s)",
            user.len()
        ));
    }
    user.iter()
        .enumerate()
        .map(|(i, m)| {
            let role = if i % 2 == 0 { "user" } else { "assistant" };
            if m["role"] != role {
                return Err(format!("GUARD request: message {i} must be role {role}"));
            }
            content_text(&m["content"])
                .map(str::to_string)
                .ok_or_else(|| {
                    format!("GUARD request: message {i} content must be a string or one text block")
                })
        })
        .collect()
}

/// How the mock picks its GUARD decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum GuardPolicy {
    #[default]
    FirstCandidate,
    NoAction,
    Candidate(String),
    Arbiter,
    Dao,
}

impl GuardPolicy {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        Ok(match s.to_ascii_lowercase().as_str() {
            "" | "first" | "first-candidate" => Self::FirstCandidate,
            "no-action" | "noaction" | "none" => Self::NoAction,
            "arbiter" => Self::Arbiter,
            "dao" => Self::Dao,
            _ => match s.split_once(':') {
                Some((k, id)) if k.eq_ignore_ascii_case("candidate") && !id.is_empty() => {
                    Self::Candidate(id.to_string())
                }
                _ => anyhow::bail!(
                    "invalid MODEL_SERVER_GUARD_POLICY '{s}'; expected first-candidate, no-action, arbiter, dao or candidate:<id>"
                ),
            },
        })
    }
}

/// True if `text` contains a line starting with `GUARD-CONTEXT `.
pub fn has_guard_context(text: &str) -> bool {
    text.lines()
        .any(|l| l.trim_start().starts_with("GUARD-CONTEXT "))
}

/// `(id, json)` for every well-formed `CANDIDATE <id> <json>` line.
fn candidates(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("CANDIDATE ")?;
            let (id, json) = rest.split_once(' ')?;
            let json = json.trim();
            serde_json::from_str::<Value>(json)
                .ok()
                .filter(|v| v.get("intent").is_some() || v.get("noAction").is_some())
                .map(|_| (id, json))
        })
        .collect()
}

/// What the mock reads from a `GUARD-TRACE` block.
#[derive(Debug, Clone, PartialEq)]
pub struct TraceView {
    pub memory: String,
    /// `(name, rendered values)` per step line.
    pub steps: Vec<(String, Vec<String>)>,
}

impl TraceView {
    /// The first value of the first step named like a price (`price`, `usd`).
    pub fn price(&self) -> Option<&str> {
        self.steps
            .iter()
            .find(|(n, _)| {
                let n = n.to_ascii_lowercase();
                n.contains("price") || n.contains("usd")
            })
            .and_then(|(_, v)| v.first())
            .map(String::as_str)
    }

    /// The price the mock noted in its memory (`... price <p> ...`).
    pub fn previous_price(&self) -> Option<f64> {
        let i = self.memory.rfind("price ")?;
        self.memory[i + 6..]
            .split(|c: char| c == ',' || c.is_whitespace())
            .next()?
            .parse()
            .ok()
    }
}

/// Parse the `GUARD-TRACE-BEGIN v1` .. `GUARD-TRACE-END` block, if any.
pub fn parse_trace(text: &str) -> Option<TraceView> {
    let mut lines = text
        .lines()
        .skip_while(|l| l.trim() != "GUARD-TRACE-BEGIN v1");
    lines.next()?;
    let mut view = TraceView {
        memory: String::new(),
        steps: Vec::new(),
    };
    for l in lines {
        if l.trim() == "GUARD-TRACE-END" {
            return Some(view);
        }
        if let Some(m) = l.strip_prefix("memory: ") {
            view.memory = serde_json::from_str(m).ok()?;
        } else if let Some(rest) = l.strip_prefix("step ") {
            let (head, vals) = rest.split_once(" = ")?;
            let (_, name) = head.split_once(' ')?;
            view.steps.push((
                name.to_string(),
                vals.split(',').map(str::to_string).collect(),
            ));
        }
    }
    None
}

/// `slot=<n>` from the GUARD-CONTEXT line.
fn context_slot(text: &str) -> Option<u64> {
    text.lines()
        .find(|l| l.trim_start().starts_with("GUARD-CONTEXT "))?
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix("slot="))?
        .parse()
        .ok()
}

/// Trace v2 settings of the scripted loop (see the module docs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoopEnv {
    /// `None`: the default URL; `Some("")`: skip.
    pub price_url: Option<String>,
    pub markets_url: Option<String>,
    /// `None`: the first listed tool; `Some("none")`: no tool call.
    pub tool: Option<String>,
}

impl LoopEnv {
    pub fn from_env() -> Self {
        let v = |k: &str| std::env::var(k).ok();
        Self {
            price_url: v("MODEL_SERVER_FETCH_PRICE_URL"),
            markets_url: v("MODEL_SERVER_FETCH_MARKETS_URL"),
            tool: v("MODEL_SERVER_GUARD_TOOL").filter(|t| !t.is_empty()),
        }
    }
}

/// The system prompt of a GUARD request, in either API shape ("" if none).
pub fn system_text(req: &Value) -> &str {
    let first = &req["messages"][0];
    req["system"]
        .as_str()
        .or_else(|| (first["role"] == "system").then(|| content_text(&first["content"]))?)
        .unwrap_or_default()
}

/// Build the deterministic assistant text for a GUARD request (`conv`: the
/// message texts after the system prompt, see [`check_request`]).
pub fn guard_reply(system: &str, conv: &[String], policy: &GuardPolicy) -> String {
    // An agent whose actions are in its system prompt gets no menu and no memory.
    let pinned = candidates(system);
    match policy {
        GuardPolicy::Arbiter => {
            arbiter_reply(conv, &pinned_blocks(system, "To rule for the "), &DISPUTE)
        }
        GuardPolicy::Dao => arbiter_reply(conv, &pinned_blocks(system, "To answer "), &QUESTION),
        // No host text (and a ZK slot proof): the fetch policy, tools and
        // actions are all in the pinned prompt.
        _ if !pinned.is_empty() => match (
            parse_trace(conv.first().map(String::as_str).unwrap_or_default()),
            fetch_allow(system),
        ) {
            (Some(trace), Some(allow)) => {
                loop_reply(conv, system, &trace, &allow, policy, &LoopEnv::from_env())
            }
            _ => pick_candidate(&pinned, policy),
        },
        _ => guard_reply_with(conv, policy, &LoopEnv::from_env()),
    }
}

pub fn guard_reply_with(conv: &[String], policy: &GuardPolicy, env: &LoopEnv) -> String {
    let user_text = conv.first().map(String::as_str).unwrap_or_default();
    if let (Some(trace), Some(allow)) = (parse_trace(user_text), fetch_allow(user_text)) {
        return loop_reply(conv, user_text, &trace, &allow, policy, env);
    }
    if let Some(trace) = parse_trace(user_text) {
        return traced_reply(user_text, user_text, &trace, policy, None, "");
    }
    pick_candidate(&candidates(user_text), policy)
}

fn pick_candidate(cands: &[(&str, &str)], policy: &GuardPolicy) -> String {
    let chosen = match policy {
        GuardPolicy::NoAction | GuardPolicy::Arbiter | GuardPolicy::Dao => None,
        GuardPolicy::FirstCandidate => cands.first().copied(),
        GuardPolicy::Candidate(want) => cands.iter().copied().find(|(id, _)| id == want),
    };
    match chosen {
        Some((id, json)) => {
            format!("Mock decision: executing candidate {id}.\n\n```guard\n{json}\n```\n")
        }
        None => {
            let reason = if cands.is_empty() {
                "no candidate actions offered"
            } else {
                "mock policy chose no action"
            };
            format!(
                "Mock decision: no action.\n\n```guard\n{}\n```\n",
                serde_json::json!({"noAction": true, "reason": reason})
            )
        }
    }
}

/// The `GUARD-FETCH allow=<hosts>` line (trace v2 loop mode).
fn fetch_allow(text: &str) -> Option<Vec<String>> {
    let l = text
        .lines()
        .find(|l| l.trim_start().starts_with("GUARD-FETCH "))?;
    let allow = l
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix("allow="))?;
    Some(
        allow
            .split(',')
            .filter(|h| !h.is_empty())
            .map(str::to_string)
            .collect(),
    )
}

/// `(name, kind)` of every `GUARD-TOOL <name> kind=<kind> ...` line.
fn listed_tools(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.trim().strip_prefix("GUARD-TOOL ")?.split_whitespace();
            let name = w.next()?.to_string();
            let kind = w.find_map(|kv| kv.strip_prefix("kind="))?.to_string();
            Some((name, kind))
        })
        .collect()
}

/// `(ok, text)` of a `GUARD-RESULT` message.
fn parse_result(m: &str) -> Option<(bool, String)> {
    let (head, rest) = m.split_once('\n')?;
    let ok = head.starts_with("GUARD-RESULT ") && head.ends_with(" status=ok");
    let text = rest.strip_suffix("\nGUARD-RESULT-END")?;
    Some((ok, text.to_string()))
}

enum Planned {
    Fetch { url: String, pointer: &'static str },
    Tool { name: String, kind: String },
}

fn default_url(allow: &[String], real: &str, path: &str) -> Option<String> {
    let host = if allow.iter().any(|h| h == real || h == "*") {
        real.to_string()
    } else {
        allow.iter().find(|h| *h != "*")?.clone()
    };
    Some(format!("https://{host}{path}"))
}

/// Trace v2: one call per reply until the plan is done, then the decision.
/// `rules`: the text with the `GUARD-TOOL` and `CANDIDATE` lines (the first
/// user message, or the system prompt when the host adds no text).
fn loop_reply(
    conv: &[String],
    rules: &str,
    trace: &TraceView,
    allow: &[String],
    policy: &GuardPolicy,
    env: &LoopEnv,
) -> String {
    let user_text = &conv[0];
    let results: Vec<(bool, String)> = conv
        .iter()
        .skip(2)
        .step_by(2)
        .map(|m| parse_result(m).unwrap_or((false, String::new())))
        .collect();
    let pick = |v: &Option<String>, real: &str, path: &str| match v {
        Some(u) if u.is_empty() => None,
        Some(u) => Some(u.clone()),
        None => default_url(allow, real, path),
    };
    let mut plan = Vec::new();
    if let Some(url) = pick(
        &env.price_url,
        "api.coingecko.com",
        "/api/v3/simple/price?ids=ethereum&vs_currencies=usd",
    ) {
        plan.push(Planned::Fetch {
            url,
            pointer: "/ethereum/usd",
        });
    }
    let price_at = if plan.is_empty() { None } else { Some(0) };
    if let Some(url) = pick(
        &env.markets_url,
        "gamma-api.polymarket.com",
        "/markets?limit=1&active=true&closed=false",
    ) {
        plan.push(Planned::Fetch {
            url,
            pointer: "/0/outcomePrices",
        });
    }
    let market_at = plan.len().checked_sub(1).filter(|i| Some(*i) != price_at);
    let tools = listed_tools(rules);
    let tool = match env.tool.as_deref() {
        Some("none") => None,
        Some(n) => tools.iter().find(|(t, _)| t == n),
        None => tools.first(),
    };
    if let Some((name, kind)) = tool {
        plan.push(Planned::Tool {
            name: name.clone(),
            kind: kind.clone(),
        });
    }
    // The price: the fetched one when it came back ok, else the trace's.
    let fetched = price_at
        .and_then(|i| results.get(i))
        .filter(|(ok, t)| *ok && t.parse::<f64>().is_ok())
        .map(|(_, t)| t.clone());
    let price = fetched
        .clone()
        .or_else(|| trace.price().map(str::to_string));
    let prev = trace.memory.rfind("price ").and_then(|i| {
        trace.memory[i + 6..]
            .split(|c: char| c == ',' || c.is_whitespace())
            .next()
            .map(str::to_string)
    });
    if let Some(call) = plan.get(results.len()) {
        return match call {
            Planned::Fetch { url, pointer } => format!(
                "Mock step {}: fetching {url}.\n\n```guard-fetch\n{}\n```\n",
                results.len() + 1,
                serde_json::json!({"url": url, "extract": {"json": pointer}})
            ),
            Planned::Tool { name, kind } => {
                let now = price.clone().unwrap_or_else(|| "0".into());
                let args = vec![prev.clone().unwrap_or_else(|| now.clone()), now];
                format!(
                    "Mock step {}: {kind} tool {name}.\n\n```guard-tool\n{}\n```\n",
                    results.len() + 1,
                    serde_json::json!({"name": name, "args": args})
                )
            }
        };
    }
    let market = market_at
        .and_then(|i| results.get(i))
        .filter(|(ok, _)| *ok)
        .and_then(|(_, t)| serde_json::from_str::<String>(t).ok())
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .and_then(|v| v.into_iter().next());
    let mut note = String::new();
    if let Some(y) = &market {
        note.push_str(&format!("; market yes {y}"));
    }
    if let (Some(Planned::Tool { name, .. }), Some((true, t))) =
        (plan.last(), results.get(plan.len().saturating_sub(1)))
    {
        note.push_str(&format!("; {name} {t}"));
    }
    traced_reply(user_text, rules, trace, policy, price.as_deref(), &note)
}

/// Trace v1: decide from the rendered values (or `price_override`) and write
/// a memory note (`note` appended).
fn traced_reply(
    user_text: &str,
    rules: &str,
    trace: &TraceView,
    policy: &GuardPolicy,
    price_override: Option<&str>,
    note: &str,
) -> String {
    let cands = candidates(rules);
    let price = price_override.or(trace.price());
    let now: Option<f64> = price.and_then(|p| p.parse().ok());
    let prev = trace.previous_price();
    let (chosen, reason) = match policy {
        GuardPolicy::NoAction | GuardPolicy::Arbiter | GuardPolicy::Dao => {
            (None, "mock policy chose no action".to_string())
        }
        GuardPolicy::Candidate(want) => (
            cands.iter().copied().find(|(id, _)| id == want),
            format!("candidate {want} not offered"),
        ),
        GuardPolicy::FirstCandidate => match (now, prev) {
            (Some(n), Some(p)) if n > p => (
                None,
                format!("price rose from {p} to {n}: waiting for a dip"),
            ),
            _ => (
                cands.first().copied(),
                "no candidate actions offered".to_string(),
            ),
        },
    };
    let slot = context_slot(user_text).map_or("?".to_string(), |n| n.to_string());
    let did = chosen.map_or("nothing", |(id, _)| id);
    let memory = match price {
        Some(p) => format!("slot {slot}: saw price {p}, did {did}{note}"),
        None => format!("slot {slot}: did {did}{note}"),
    };
    let (head, block) = match chosen {
        Some((id, json)) => {
            let mut v: Value = serde_json::from_str(json).expect("checked in candidates()");
            v["memory"] = Value::String(memory);
            (format!("Mock decision: executing candidate {id}."), v)
        }
        None => (
            "Mock decision: no action.".to_string(),
            serde_json::json!({"noAction": true, "reason": reason, "memory": memory}),
        ),
    };
    format!("{head}\n\n```guard\n{block}\n```\n")
}

/// The values of the trace block's `step <i> <name> = ...` line, parsed as JSON
/// (numbers and string literals, so commas inside a string do not split it).
fn step_values(text: &str, name: &str) -> Option<Vec<Value>> {
    let line = text.lines().find_map(|l| {
        let (head, vals) = l.strip_prefix("step ")?.split_once(" = ")?;
        (head.split_once(' ')?.1 == name).then_some(vals)
    })?;
    serde_json::from_str(&format!("[{line}]")).ok()
}

/// The first `YYYY-MM-DD` after `key` in `text`.
fn date_after<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let rest = &text[text.find(key)? + key.len()..];
    let at = rest.find(|c: char| c.is_ascii_digit())?;
    let d = rest.get(at..at + 10)?;
    d.bytes()
        .enumerate()
        .all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
        .then_some(d)
}

/// The answers of an evidence policy: the terms hold, they do not, and nothing
/// settles them (`None`: the reply is then no action); and the words before the
/// date in the terms.
struct Answers {
    yes: &'static str,
    no: &'static str,
    unsettled: Option<&'static str>,
    until: &'static str,
}

const DISPUTE: Answers = Answers {
    yes: "payee",
    no: "payer",
    unsettled: None,
    until: " by ",
};
const QUESTION: Answers = Answers {
    yes: "yes",
    no: "no",
    unsettled: Some("unclear"),
    until: " on or before ",
};

/// Stand-in arbitrator (trace v2, guard `docs/FETCH.md` section 4). Step
/// `docket` gives the case id, the amount, the terms and the two agreed URLs.
/// It fetches the release date from the first and the check state from the
/// second, one call per reply, then rules: for the payee if the release is no
/// later than the date after ` by ` in the terms and the checks succeeded, for
/// the payer if either is shown to have failed, and no ruling otherwise (a
/// failed fetch included). It reads nothing else in the evidence, so it says
/// nothing about how a real model handles hostile text.
fn arbiter_reply(conv: &[String], cands: &[(&str, &str)], ids: &Answers) -> String {
    let no_ruling = |why: &str| {
        let unsettled = ids.unsettled.and_then(|id| ruling(cands, id, why));
        unsettled.unwrap_or_else(|| no_ruling(why))
    };
    let user_text = conv.first().map(String::as_str).unwrap_or_default();
    let docket = step_values(user_text, "docket").unwrap_or_default();
    let text: Vec<&str> = docket.iter().filter_map(Value::as_str).collect();
    let [terms, source_a, source_b] = text[..] else {
        return no_ruling("no case on the docket");
    };
    let pointers = named_pointers(terms);
    let results: Vec<Option<String>> = conv
        .iter()
        .skip(2)
        .step_by(2)
        .map(|m| parse_result(m).filter(|(ok, _)| *ok).map(|(_, t)| t))
        .collect();
    let (a, b) = match &results[..] {
        [] => return fetch_call(source_a, pointers.first().unwrap_or(&"/published_at")),
        [_] => return fetch_call(source_b, pointers.get(1).unwrap_or(&"/state")),
        // A third pointer in the terms: one more read of the first source.
        [_, _] if pointers.len() > 2 => return fetch_call(source_a, pointers[2]),
        [a, b, ..] => (a.as_deref(), b.as_deref()),
    };
    if terms.contains(" 3: ") {
        return no_ruling("no source covers the third condition");
    }
    let on_time = a
        .and_then(|a| date_after(a, ""))
        .zip(date_after(terms, ids.until))
        .map(|(published, due)| published <= due);
    let green = match b.map(|b| b.trim().trim_matches('"')) {
        Some("success") => Some(true),
        Some("failure" | "error") => Some(false),
        // With named pointers the second value must be one the terms name.
        Some(v) if pointers.len() > 1 && !v.is_empty() => {
            Some(terms.split_whitespace().any(|w| w == v))
        }
        _ => None,
    };
    let (id, why) = match (on_time, green) {
        (Some(false), _) => (ids.no, "the release came after the deadline"),
        (_, Some(false)) => (ids.no, "the checks failed"),
        (Some(true), Some(true)) => (ids.yes, "released on time with passing checks"),
        _ => return no_ruling("the evidence does not settle the terms"),
    };
    ruling(cands, id, why)
        .unwrap_or_else(|| no_ruling("the ruling is not among the allowed actions"))
}

fn ruling(cands: &[(&str, &str)], id: &str, why: &str) -> Option<String> {
    let (_, json) = cands.iter().find(|(c, _)| *c == id)?;
    Some(format!("Mock ruling: {why}.\n\n```guard\n{json}\n```\n"))
}

/// `(id, json)` for each ruling or answer of the prompt: a line `<before><id>:`,
/// then a code block with the JSON on one line.
fn pinned_blocks<'a>(system: &'a str, before: &str) -> Vec<(&'a str, &'a str)> {
    let lines: Vec<&str> = system.lines().collect();
    lines
        .windows(3)
        .filter(|w| w[1] == "```guard")
        .filter_map(|w| {
            let id = w[0].strip_prefix(before)?.strip_suffix(':')?;
            Some((id, w[2]))
        })
        .collect()
}

/// The JSON pointers the terms name in brackets, as in `(/version/created_at)`.
fn named_pointers(terms: &str) -> Vec<&str> {
    terms
        .split_whitespace()
        .filter_map(|w| w.strip_prefix('(')?.split(')').next())
        .filter(|w| w.starts_with('/'))
        .collect()
}

fn fetch_call(url: &str, pointer: &str) -> String {
    let call = serde_json::json!({"url": url, "extract": {"json": pointer}});
    format!("Mock arbitrator: reading the agreed evidence.\n\n```guard-fetch\n{call}\n```\n")
}

fn no_ruling(why: &str) -> String {
    let block = serde_json::json!({"noAction": true, "reason": why});
    format!("Mock ruling: none, {why}.\n\n```guard\n{block}\n```\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &str = "GUARD-CONTEXT chainId=1 slot=3\nfoo\nCANDIDATE a1 {\"intent\":{\"target\":\"0x01\",\"value\":\"0\",\"data\":\"0x\",\"gasLimit\":1}}\nCANDIDATE a2 {\"intent\":{\"target\":\"0x02\",\"value\":\"0\",\"data\":\"0x\",\"gasLimit\":1}}\nCANDIDATE bad {not json}\n";

    fn block(reply: &str) -> Value {
        let start = reply.find("```guard\n").unwrap() + 9;
        let end = start + reply[start..].find("\n```").unwrap();
        assert_eq!(reply.matches("```guard").count(), 1);
        serde_json::from_str(&reply[start..end]).unwrap()
    }

    fn anthropic() -> Value {
        serde_json::json!({"model": "m", "system": "S", "max_tokens": 10, "temperature": 0, "stream": false,
            "messages": [{"role": "user", "content": MSG}]})
    }

    #[test]
    fn request_shape() {
        let a = anthropic();
        assert!(is_guard_request(&a));
        assert_eq!(check_request(&a, Shape::Anthropic).unwrap(), [MSG]);
        let bad = |f: &dyn Fn(&mut Value), shape| {
            let mut r = anthropic();
            f(&mut r);
            check_request(&r, shape).is_err()
        };
        assert!(bad(
            &|r| r["tools"] = serde_json::json!([]),
            Shape::Anthropic
        ));
        assert!(bad(&|r| r["stream"] = Value::Bool(true), Shape::Anthropic));
        assert!(bad(
            &|r| {
                r.as_object_mut().unwrap().remove("temperature");
            },
            Shape::Anthropic
        ));
        assert!(bad(
            &|r| r["messages"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({"role": "assistant", "content": "x"})),
            Shape::Anthropic
        ));
        let user_id = |r: &mut Value| r["metadata"] = serde_json::json!({"user_id": "ab"});
        assert!(!bad(&user_id, Shape::Anthropic));
        assert!(bad(
            &|r| r["metadata"] = serde_json::json!({"user_id": "ab", "x": 1}),
            Shape::Anthropic
        ));
        assert!(bad(&|_| {}, Shape::OpenAi)); // top-level system on the OpenAI route
        let o = serde_json::json!({"model": "m", "max_tokens": 10, "temperature": 0,
            "messages": [{"role": "system", "content": "S"}, {"role": "user", "content": MSG}]});
        assert_eq!(check_request(&o, Shape::OpenAi).unwrap(), [MSG]);
        let mut dev = o.clone();
        dev["messages"][0]["role"] = "developer".into();
        assert!(check_request(&dev, Shape::OpenAi).is_err());
        assert!(!is_guard_request(
            &serde_json::json!({"messages": [{"role": "user", "content": "hi"}]})
        ));
    }

    #[test]
    fn detects_context() {
        assert!(has_guard_context(MSG));
        assert!(!has_guard_context("hello GUARD-CONTEXT"));
    }

    #[test]
    fn first_candidate() {
        let v = block(&guard_reply(
            "",
            &[MSG.to_string()],
            &GuardPolicy::FirstCandidate,
        ));
        assert_eq!(v["intent"]["target"], "0x01");
    }

    #[test]
    fn named_candidate_and_missing() {
        let p = GuardPolicy::parse("candidate:a2").unwrap();
        assert_eq!(
            block(&guard_reply("", &[MSG.to_string()], &p))["intent"]["target"],
            "0x02"
        );
        let p = GuardPolicy::parse("candidate:zz").unwrap();
        assert_eq!(
            block(&guard_reply("", &[MSG.to_string()], &p))["noAction"],
            true
        );
    }

    const SYSTEM: &str = "Rules.\nTo rule for the payee:\n```guard\n{\"intent\":{\"target\":\"0x0e\",\"value\":\"0\",\"data\":\"0x01\",\"gasLimit\":1}}\n```\n\nTo rule for the payer:\n```guard\n{\"intent\":{\"target\":\"0x0e\",\"value\":\"0\",\"data\":\"0x02\",\"gasLimit\":1}}\n```\n";

    fn dispute(results: &[(&str, &str)]) -> Vec<String> {
        let first = "GUARD-CONTEXT chainId=1 slot=0\n\nGUARD-TRACE-BEGIN v1\nmemory: \"\"\n\
             step 1 docket = 7,50000.000000,\"Ship v1.2.0, green, by 2027-01-10.\",\"https://a/x\",\"https://b/y\"\n\
             GUARD-TRACE-END"
            .to_string();
        let mut conv = vec![first];
        for (status, body) in results {
            conv.push("a fetch call".into());
            conv.push(format!(
                "GUARD-RESULT step=3 kind=fetch name=h status={status}\n{body}\nGUARD-RESULT-END"
            ));
        }
        conv
    }

    #[test]
    fn arbiter_fetches_both_sources_then_rules() {
        let reply = |r: &[(&str, &str)]| guard_reply(SYSTEM, &dispute(r), &GuardPolicy::Arbiter);
        let call = |r: String| -> Value {
            let j = r
                .split("```guard-fetch\n")
                .nth(1)
                .unwrap()
                .split("\n```")
                .next()
                .unwrap();
            serde_json::from_str(j).unwrap()
        };
        assert_eq!(call(reply(&[]))["url"], "https://a/x");
        assert_eq!(call(reply(&[("ok", "x")]))["url"], "https://b/y");
        let data = |a, b| {
            let v = block(&reply(&[a, b]));
            assert!(v.get("memory").is_none());
            v["intent"]["data"].as_str().map(str::to_string)
        };
        let on_time = ("ok", "\"2027-01-10T23:59:59Z\"");
        let late = ("ok", "\"2027-01-11T00:00:00Z\"");
        let (green, red) = (("ok", "\"success\""), ("ok", "\"failure\""));
        assert_eq!(data(on_time, green).as_deref(), Some("0x01"));
        assert_eq!(data(late, green).as_deref(), Some("0x02"));
        assert_eq!(data(on_time, red).as_deref(), Some("0x02"));
        assert_eq!(data(on_time, ("ok", "\"pending\"")), None);
        assert_eq!(data(on_time, ("error", "\"success\"")), None);
        assert_eq!(data(("error", "404"), green), None);
    }

    #[test]
    fn arbiter_reads_the_pointers_named_in_the_terms() {
        let terms = "Ship x 2.1.0 by 2027-01-10 (/version/created_at) and y 2.1.0 (/version).";
        assert_eq!(named_pointers(terms), ["/version/created_at", "/version"]);
        let reply = |r: &[(&str, &str)]| {
            let mut conv = dispute(r);
            conv[0] = conv[0].replace("Ship v1.2.0, green, by 2027-01-10.", terms);
            guard_reply(SYSTEM, &conv, &GuardPolicy::Arbiter)
        };
        let on_time = ("ok", "\"2027-01-10T14:00:00Z\"");
        assert!(reply(&[]).contains(r#""json":"/version/created_at""#));
        assert!(reply(&[on_time]).contains(r#""json":"/version""#));
        let data = |v| block(&reply(&[on_time, ("ok", v)]))["intent"]["data"].clone();
        assert_eq!(data("\"2.1.0\""), "0x01");
        assert_eq!(data("\"2.0.9\""), "0x02");
        // A third condition has no source.
        let mut conv = dispute(&[on_time, ("ok", "\"2.1.0\"")]);
        conv[0] = conv[0].replace(
            "Ship v1.2.0, green, by 2027-01-10.",
            &format!("{terms} 3: audited."),
        );
        let r = guard_reply(SYSTEM, &conv, &GuardPolicy::Arbiter);
        assert_eq!(block(&r)["noAction"], true);
    }

    #[test]
    fn dao_answers_yes_no_or_unclear() {
        let system = "Rules.\nTo answer yes:\n```guard\n{\"intent\":1}\n```\n\nTo answer no:\n```guard\n{\"intent\":2}\n```\n\nTo answer unclear:\n```guard\n{\"intent\":3}\n```\n";
        let terms = "Was x 2.1.0 published on or before 2027-01-10 (/version/created_at), and does y serve 2.1.0 (/version)?";
        let reply = |r: &[(&str, &str)]| {
            let mut conv = dispute(r);
            conv[0] = conv[0].replace("Ship v1.2.0, green, by 2027-01-10.", terms);
            guard_reply(system, &conv, &GuardPolicy::Dao)
        };
        assert!(reply(&[]).contains(r#""json":"/version/created_at""#));
        let version = ("ok", "\"2.1.0\"");
        let answer = |a, b| block(&reply(&[a, b]))["intent"].clone();
        assert_eq!(answer(("ok", "\"2027-01-10T14:00:00Z\""), version), 1);
        assert_eq!(answer(("ok", "\"2027-01-11T14:00:00Z\""), version), 2);
        assert_eq!(answer(("error", "404"), version), 3);
        // A third pointer: a third read of the first source, then the answer.
        let terms3 = "Was x 2.1.0 published on or before 2027-01-10 (/version), and do (/description) and (/version/description) agree?";
        let reply3 = |r: &[(&str, &str)]| {
            let mut conv = dispute(r);
            conv[0] = conv[0].replace("Ship v1.2.0, green, by 2027-01-10.", terms3);
            guard_reply(system, &conv, &GuardPolicy::Dao)
        };
        let late = ("ok", "\"2027-01-11T14:00:00Z\"");
        assert!(reply3(&[late, version]).contains(r#""json":"/version/description""#));
        assert_eq!(block(&reply3(&[late, version, version]))["intent"], 2);
    }

    #[test]
    fn system_text_of_both_shapes() {
        assert_eq!(system_text(&anthropic()), "S");
        let o = serde_json::json!({"messages": [{"role": "system", "content": "T"}, {"role": "user", "content": "x"}]});
        assert_eq!(system_text(&o), "T");
        assert_eq!(
            system_text(&serde_json::json!({"messages": [{"role": "user", "content": "x"}]})),
            ""
        );
    }

    const TRACED: &str = "GUARD-CONTEXT chainId=1 slot=5 blockNumber=9\n\nGUARD-TRACE-BEGIN v1\nmemory: \"slot 4: saw price 2500.000000, did a1\"\nstep 1 weth_usd_onchain = 2400.000000\nstep 2 usdc_balance = 2500.000000\nGUARD-TRACE-END\n\nCANDIDATE a1 {\"intent\":{\"target\":\"0x01\",\"value\":\"0\",\"data\":\"0x\",\"gasLimit\":1}}\n";

    #[test]
    fn reads_the_trace_block() {
        let t = parse_trace(TRACED).unwrap();
        assert_eq!(t.memory, "slot 4: saw price 2500.000000, did a1");
        assert_eq!(t.price(), Some("2400.000000"));
        assert_eq!(t.previous_price(), Some(2500.0));
        assert_eq!(
            t.steps[1],
            ("usdc_balance".to_string(), vec!["2500.000000".to_string()])
        );
        assert!(parse_trace(MSG).is_none());
        assert!(parse_trace("GUARD-TRACE-BEGIN v1\nmemory: \"x\"\n").is_none());
    }

    #[test]
    fn traced_dip_buys_and_remembers() {
        // The price fell (2500 -> 2400): first candidate, memory noted.
        let v = block(&guard_reply(
            "",
            &[TRACED.to_string()],
            &GuardPolicy::FirstCandidate,
        ));
        assert_eq!(v["intent"]["target"], "0x01");
        assert_eq!(v["memory"], "slot 5: saw price 2400.000000, did a1");
        // It rose: no action, still remembered.
        let up = TRACED.replace("= 2400.000000", "= 2600.000000");
        let v = block(&guard_reply(
            "",
            std::slice::from_ref(&up),
            &GuardPolicy::FirstCandidate,
        ));
        assert_eq!(v["noAction"], true);
        assert_eq!(v["memory"], "slot 5: saw price 2600.000000, did nothing");
        // First slot (empty memory): acts.
        let first = TRACED.replace(
            "memory: \"slot 4: saw price 2500.000000, did a1\"",
            "memory: \"\"",
        );
        assert_eq!(
            block(&guard_reply(
                "",
                std::slice::from_ref(&first),
                &GuardPolicy::FirstCandidate
            ))["intent"]["target"],
            "0x01"
        );
        // Other policies still write memory.
        let v = block(&guard_reply(
            "",
            &[TRACED.to_string()],
            &GuardPolicy::NoAction,
        ));
        assert_eq!(
            (v["noAction"].as_bool(), v["memory"].as_str().is_some()),
            (Some(true), true)
        );
        // Untraced replies never carry memory.
        assert!(block(&guard_reply(
            "",
            &[MSG.to_string()],
            &GuardPolicy::FirstCandidate
        ))
        .get("memory")
        .is_none());
    }

    #[test]
    fn no_action_and_no_candidates() {
        let v = block(&guard_reply("", &[MSG.to_string()], &GuardPolicy::NoAction));
        assert_eq!(v["noAction"], true);
        let v = block(&guard_reply(
            "",
            &["GUARD-CONTEXT x=1".to_string()],
            &GuardPolicy::FirstCandidate,
        ));
        assert_eq!(v["reason"], "no candidate actions offered");
        assert!(GuardPolicy::parse("bogus").is_err());
    }

    /// No host text: the user message is the context line and the trace
    /// block; fetch policy, tools and actions come from the system prompt.
    #[test]
    fn pinned_prompt_runs_the_loop() {
        let system = "Rules.\nGUARD-FETCH allow=localhost:7443 extract=json\n\
            GUARD-TOOL pct_change kind=compute call=pctChange(int256,int256) args=x\n\
            CANDIDATE buy {\"intent\":{\"target\":\"0x02\",\"value\":\"0\",\"data\":\"0x\",\"gasLimit\":1}}\n";
        let user =
            "GUARD-CONTEXT chainId=1 slot=6 blockNumber=9\n\nGUARD-TRACE-BEGIN v1\nmemory: \"\"\n\
            step 1 clock = 9,100\nGUARD-TRACE-END";
        let p = GuardPolicy::FirstCandidate;
        let mut conv = vec![user.to_string()];
        let r1 = guard_reply(system, &conv, &p);
        assert!(r1.contains("```guard-fetch\n{\"extract\":{\"json\":\"/ethereum/usd\"},\"url\":\"https://localhost:7443/api/v3/simple/price"), "{r1}");
        conv.push(r1);
        conv.push(
            "GUARD-RESULT step=2 kind=fetch name=localhost status=ok\n2399.5\nGUARD-RESULT-END"
                .into(),
        );
        let r2 = guard_reply(system, &conv, &p);
        assert!(
            r2.contains("```guard-fetch") && r2.contains("/markets"),
            "{r2}"
        );
        conv.push(r2);
        conv.push("GUARD-RESULT step=4 kind=fetch name=localhost status=ok\n\"[\\\"0.6\\\"]\"\nGUARD-RESULT-END".into());
        let r3 = guard_reply(system, &conv, &p);
        assert!(
            r3.contains("```guard-tool") && r3.contains("pct_change"),
            "{r3}"
        );
        conv.push(r3);
        conv.push(
            "GUARD-RESULT step=6 kind=compute name=pct_change status=ok\n0\nGUARD-RESULT-END"
                .into(),
        );
        let v = block(&guard_reply(system, &conv, &p));
        assert_eq!(v["intent"]["target"], "0x02");
        assert_eq!(
            v["memory"],
            "slot 6: saw price 2399.5, did buy; market yes 0.6; pct_change 0"
        );
        // Without a fetch line the pinned candidates are picked at once.
        let v = block(&guard_reply(
            "CANDIDATE buy {\"noAction\":true,\"reason\":\"r\"}",
            &conv[..1],
            &p,
        ));
        assert_eq!(v["noAction"], true);
    }

    #[test]
    fn loop_mode_fetches_calls_a_tool_then_decides() {
        let first = format!(
            "{TRACED}\nYou may gather more data.\nGUARD-FETCH allow=localhost:7443 extract=json,text\n\
             GUARD-TOOL pct_change kind=compute call=pctChange(int256,int256) args=x\n\
             GUARD-TOOL sma kind=zk circuit=sma_v1 args=y\n"
        );
        let env = LoopEnv::default();
        let p = GuardPolicy::FirstCandidate;
        let call = |r: &str, fence: &str| -> Value {
            assert_eq!(r.matches("```guard").count(), 1, "{r}");
            let start = r.find(fence).unwrap() + fence.len() + 1;
            let end = start + r[start..].find("\n```").unwrap();
            serde_json::from_str(&r[start..end]).unwrap()
        };
        let mut conv = vec![first];
        let r1 = guard_reply_with(&conv, &p, &env);
        let c1 = call(&r1, "```guard-fetch");
        assert_eq!(
            c1,
            serde_json::json!({"url": "https://localhost:7443/api/v3/simple/price?ids=ethereum&vs_currencies=usd",
                "extract": {"json": "/ethereum/usd"}})
        );
        conv.push(r1);
        conv.push(
            "GUARD-RESULT step=3 kind=fetch name=localhost status=ok\n2399.5\nGUARD-RESULT-END"
                .into(),
        );
        let r2 = guard_reply_with(&conv, &p, &env);
        assert_eq!(
            call(&r2, "```guard-fetch")["url"],
            "https://localhost:7443/markets?limit=1&active=true&closed=false"
        );
        conv.push(r2);
        conv.push(
            "GUARD-RESULT step=5 kind=fetch name=localhost status=ok\n\"[\\\"0.62\\\", \\\"0.38\\\"]\"\nGUARD-RESULT-END"
                .into(),
        );
        let r3 = guard_reply_with(&conv, &p, &env);
        // The first listed tool, with [previous (memory), current] prices.
        assert_eq!(
            call(&r3, "```guard-tool"),
            serde_json::json!({"name": "pct_change", "args": ["2500.000000", "2399.5"]})
        );
        conv.push(r3);
        conv.push(
            "GUARD-RESULT step=7 kind=compute name=pct_change status=ok\n-402\nGUARD-RESULT-END"
                .into(),
        );
        let v = block(&guard_reply_with(&conv, &p, &env));
        // The fetched price fell below the remembered one: buys the dip.
        assert_eq!(v["intent"]["target"], "0x01");
        assert_eq!(
            v["memory"],
            "slot 5: saw price 2399.5, did a1; market yes 0.62; pct_change -402"
        );
        // A failed price fetch falls back to the trace's price; no tool, no markets.
        let env = LoopEnv {
            markets_url: Some(String::new()),
            tool: Some("none".into()),
            ..LoopEnv::default()
        };
        let conv2 = vec![
            conv[0].clone(),
            conv[1].clone(),
            "GUARD-RESULT step=3 kind=fetch name=localhost status=error\nHTTP 503\nGUARD-RESULT-END".into(),
        ];
        let v = block(&guard_reply_with(&conv2, &p, &env));
        assert_eq!(v["memory"], "slot 5: saw price 2400.000000, did a1");
        // The conversation shape: user, (assistant, user)+.
        let req = serde_json::json!({"model": "m", "system": "S", "max_tokens": 10, "temperature": 0,
            "messages": [{"role": "user", "content": "a"}, {"role": "assistant", "content": "b"},
                         {"role": "user", "content": "c"}]});
        assert_eq!(
            check_request(&req, Shape::Anthropic).unwrap(),
            ["a", "b", "c"]
        );
        let mut bad = req.clone();
        bad["messages"][1]["role"] = "user".into();
        assert!(check_request(&bad, Shape::Anthropic).is_err());
    }
}
