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
//! - `random`: a uniformly random candidate or no action, drawn per request
//!   (a stand-in for provider-side sampling in cherry-picking experiments)
//!
//! A request whose user message has the line `ANSWER-FORMAT distribution`
//! (the TEE agent's stated-distribution mode, guard.tee.v1) gets one
//! ```` ```distribution ```` block instead: integer weights in basis points
//! over the candidate ids and `noAction`, summing to 10000. Deterministic
//! (first candidate 4000, `noAction` 2000, the rest split the remaining
//! 4000, remainder to `noAction`) except under `random`, where the weights
//! are drawn per request.
//!
//! A GUARD request (any message carrying a `GUARD-CONTEXT` line) must have
//! the v1.1 shape, on both `/v1/messages` and `/v1/chat/completions`, or the
//! mock answers 400 (see [`check_request`]): top-level keys only `model`,
//! `system`, `messages`, `max_tokens`, `temperature` (and `stream: false`);
//! `temperature` and `max_tokens` present; the system prompt as `system`
//! (Anthropic) or one leading system message (OpenAI); exactly one user
//! message whose content is a string or a single text block.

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

/// Check the GUARD v1.1 request shape; returns the user message text.
pub fn check_request(req: &Value, shape: Shape) -> Result<String, String> {
    let obj = req.as_object().ok_or("request body is not a JSON object")?;
    if let Some(k) = obj.keys().find(|k| !ALLOWED_KEYS.contains(&k.as_str())) {
        return Err(format!("GUARD request: top-level key '{k}' is not allowed"));
    }
    if obj.get("stream").is_some_and(|s| s != &Value::Bool(false)) {
        return Err("GUARD request: stream must be false or absent".into());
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
    match user {
        [m] if m["role"] == "user" => content_text(&m["content"])
            .map(str::to_string)
            .ok_or_else(|| "GUARD request: user content must be a string or one text block".into()),
        _ => Err(format!(
            "GUARD request: exactly one user message after the system prompt is allowed, got {}",
            user.len()
        )),
    }
}

/// How the mock picks its GUARD decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum GuardPolicy {
    #[default]
    FirstCandidate,
    NoAction,
    Candidate(String),
    Random,
}

impl GuardPolicy {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        Ok(match s.to_ascii_lowercase().as_str() {
            "" | "first" | "first-candidate" => Self::FirstCandidate,
            "no-action" | "noaction" | "none" => Self::NoAction,
            "random" => Self::Random,
            _ => match s.split_once(':') {
                Some((k, id)) if k.eq_ignore_ascii_case("candidate") && !id.is_empty() => {
                    Self::Candidate(id.to_string())
                }
                _ => anyhow::bail!(
                    "invalid MODEL_SERVER_GUARD_POLICY '{s}'; expected first-candidate, no-action, random or candidate:<id>"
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

/// The line that asks for a stated distribution instead of a decision.
pub const DISTRIBUTION_FORMAT_LINE: &str = "ANSWER-FORMAT distribution";

/// Weights (basis points) over `n` candidates and `noAction` (last).
fn distribution_weights(n: usize, policy: &GuardPolicy) -> Vec<u64> {
    let mut w = vec![0u64; n + 1];
    if n == 0 {
        w[0] = 10_000;
        return w;
    }
    if *policy == GuardPolicy::Random {
        // Random cut points over [0, 10000].
        let mut cuts: Vec<u64> = (0..n).map(|_| rand::random::<u64>() % 10_001).collect();
        cuts.sort_unstable();
        let mut prev = 0;
        for (i, c) in cuts.iter().enumerate() {
            w[i] = c - prev;
            prev = *c;
        }
        w[n] = 10_000 - prev;
        return w;
    }
    w[0] = 4_000;
    w[n] = 2_000;
    if n > 1 {
        let each = 4_000 / (n as u64 - 1);
        for x in w.iter_mut().take(n).skip(1) {
            *x = each;
        }
        w[n] += 4_000 - each * (n as u64 - 1);
    } else {
        w[n] += 4_000;
    }
    w
}

/// The assistant text for a stated-distribution request.
pub fn distribution_reply(user_text: &str, policy: &GuardPolicy) -> String {
    let cands = candidates(user_text);
    let w = distribution_weights(cands.len(), policy);
    let mut obj = serde_json::Map::new();
    for ((id, _), x) in cands.iter().zip(&w) {
        obj.insert((*id).to_string(), (*x).into());
    }
    obj.insert("noAction".into(), w[cands.len()].into());
    format!(
        "Mock distribution over {} candidates.\n\n```distribution\n{}\n```\n",
        cands.len(),
        Value::Object(obj)
    )
}

/// Build the assistant text for a GUARD request (deterministic unless `random`).
pub fn guard_reply(user_text: &str, policy: &GuardPolicy) -> String {
    if user_text
        .lines()
        .any(|l| l.trim() == DISTRIBUTION_FORMAT_LINE)
    {
        return distribution_reply(user_text, policy);
    }
    let cands = candidates(user_text);
    let chosen = match policy {
        GuardPolicy::NoAction => None,
        GuardPolicy::FirstCandidate => cands.first().copied(),
        GuardPolicy::Candidate(want) => cands.iter().copied().find(|(id, _)| id == want),
        GuardPolicy::Random => {
            let i = (rand::random::<u64>() % (cands.len() as u64 + 1)) as usize;
            cands.get(i).copied()
        }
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
        assert_eq!(check_request(&a, Shape::Anthropic).unwrap(), MSG);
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
        assert!(bad(&|_| {}, Shape::OpenAi)); // top-level system on the OpenAI route
        let o = serde_json::json!({"model": "m", "max_tokens": 10, "temperature": 0,
            "messages": [{"role": "system", "content": "S"}, {"role": "user", "content": MSG}]});
        assert_eq!(check_request(&o, Shape::OpenAi).unwrap(), MSG);
        let mut dev = o.clone();
        dev["messages"][0]["role"] = "developer".into();
        assert!(check_request(&dev, Shape::OpenAi).is_err());
        assert!(!is_guard_request(
            &serde_json::json!({"messages": [{"role": "user", "content": "hi"}]})
        ));
    }

    fn dist(reply: &str) -> Value {
        let start = reply.find("```distribution\n").unwrap() + 16;
        let end = start + reply[start..].find("\n```").unwrap();
        serde_json::from_str(&reply[start..end]).unwrap()
    }

    #[test]
    fn distribution_mode() {
        let msg = format!("{MSG}{DISTRIBUTION_FORMAT_LINE}\n");
        let v = dist(&guard_reply(&msg, &GuardPolicy::FirstCandidate));
        assert_eq!(v["a1"], 4000);
        assert_eq!(v["a2"], 4000);
        assert_eq!(v["noAction"], 2000);
        for _ in 0..50 {
            let v = dist(&guard_reply(&msg, &GuardPolicy::Random));
            let sum: u64 = v
                .as_object()
                .unwrap()
                .values()
                .map(|x| x.as_u64().unwrap())
                .sum();
            assert_eq!(sum, 10_000);
        }
        let v = dist(&guard_reply(
            &format!("GUARD-CONTEXT x=1\n{DISTRIBUTION_FORMAT_LINE}"),
            &GuardPolicy::FirstCandidate,
        ));
        assert_eq!(v["noAction"], 10_000);
    }

    #[test]
    fn random_policy_varies() {
        let p = GuardPolicy::parse("random").unwrap();
        let picks: std::collections::BTreeSet<String> = (0..200)
            .map(|_| block(&guard_reply(MSG, &p)).to_string())
            .collect();
        assert_eq!(picks.len(), 3, "a1, a2 and noAction all drawn");
    }

    #[test]
    fn detects_context() {
        assert!(has_guard_context(MSG));
        assert!(!has_guard_context("hello GUARD-CONTEXT"));
    }

    #[test]
    fn first_candidate() {
        let v = block(&guard_reply(MSG, &GuardPolicy::FirstCandidate));
        assert_eq!(v["intent"]["target"], "0x01");
    }

    #[test]
    fn named_candidate_and_missing() {
        let p = GuardPolicy::parse("candidate:a2").unwrap();
        assert_eq!(block(&guard_reply(MSG, &p))["intent"]["target"], "0x02");
        let p = GuardPolicy::parse("candidate:zz").unwrap();
        assert_eq!(block(&guard_reply(MSG, &p))["noAction"], true);
    }

    #[test]
    fn no_action_and_no_candidates() {
        let v = block(&guard_reply(MSG, &GuardPolicy::NoAction));
        assert_eq!(v["noAction"], true);
        let v = block(&guard_reply(
            "GUARD-CONTEXT x=1",
            &GuardPolicy::FirstCandidate,
        ));
        assert_eq!(v["reason"], "no candidate actions offered");
        assert!(GuardPolicy::parse("bogus").is_err());
    }
}
