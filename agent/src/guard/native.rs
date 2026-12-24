//! Native tool calls (guard `docs/TOOL-CALLS.md`): the agent's side of the slot program's
//! `guard-zk-turns` reader.
//!
//! A reply is read exactly as the proof reads it: one call per reply, `decide` or `no_action`
//! alone ends the slot, and every other reply is void. The reading is turned into the text that
//! the guard-block loop already understands (a ```` ```guard-fetch ````, ```` ```guard-tool ```` or
//! ```` ```guard ```` block, or nothing for a void reply), so the loop, the envelope and the
//! bundle stay as they are. What changes is the conversation: the next request repeats the reply's
//! `content` array byte for byte and answers its call with a `tool_result`.
//!
//! The first message also changes: GUARD labels become ordinary words ([`neutral`]), which the
//! program turns back one to one.

use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};

use super::fetchloop::has_duplicate_keys;

pub const FETCH: &str = "fetch";
pub const DECIDE: &str = "decide";
pub const NO_ACTION: &str = "no_action";
/// The text block that ends every user message after the first.
pub const NEXT_TEXT: &str = "continue";
pub const MAX_INPUT: usize = 1536;
pub const MAX_ECHO: usize = 4096;
const MAX_ID: usize = 128;

/// Neutral labels of the first message.
pub const CONTEXT: &str = "Slot context: ";
pub const BEGIN: &str = "Memory and readings:";
pub const END: &str = "End of readings.";

/// The first message with neutral labels instead of `GUARD-CONTEXT` and `GUARD-TRACE-*`.
pub fn neutral(user: &str) -> String {
    user.replacen("GUARD-CONTEXT ", CONTEXT, 1)
        .replacen("GUARD-TRACE-BEGIN v1", BEGIN, 1)
        .replacen("GUARD-TRACE-END", END, 1)
}

/// A reply as the proof reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Read {
    /// The reading as guard-block text; empty for a void reply.
    pub text: String,
    /// For a call: the reply's `content` array as sent, and the call's id.
    pub echo: Option<(String, String)>,
    /// Why the reply is void.
    pub void: Option<&'static str>,
}

impl Read {
    fn void(why: &'static str) -> Self {
        Self {
            text: String::new(),
            echo: None,
            void: Some(why),
        }
    }
}

#[derive(Deserialize)]
struct Raw<'a> {
    #[serde(borrow)]
    content: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct RawBlock<'a> {
    #[serde(borrow)]
    input: Option<&'a RawValue>,
}

enum Call {
    Fetch(Value),
    Tool(Value),
    Decision(String),
}

/// Reads a whole response body. `local` are the AID's local tool names.
pub fn read(body: &str, local: &[String]) -> Read {
    let Ok(message) = serde_json::from_str::<Value>(body) else {
        return Read::void("body is not JSON");
    };
    if has_duplicate_keys(body) {
        return Read::void("body is not JSON");
    }
    let field = |k: &str| message.get(k).and_then(Value::as_str);
    if field("type") != Some("message") || field("role") != Some("assistant") {
        return Read::void("not an assistant message");
    }
    if field("stop_reason") != Some("tool_use") {
        return Read::void("stop_reason is not tool_use");
    }
    let Some(content) = serde_json::from_str::<Raw<'_>>(body)
        .ok()
        .and_then(|r| r.content)
    else {
        return Read::void("content is not an array");
    };
    let (Some(blocks), Ok(raws)) = (
        message["content"].as_array(),
        serde_json::from_str::<Vec<&RawValue>>(content.get()),
    ) else {
        return Read::void("content is not an array");
    };
    let mut calls = Vec::new();
    for (block, raw) in blocks.iter().zip(&raws) {
        match block.get("type").and_then(Value::as_str) {
            Some("text" | "thinking" | "redacted_thinking") => {}
            Some("tool_use") => {
                let input_len = serde_json::from_str::<RawBlock<'_>>(raw.get())
                    .ok()
                    .and_then(|b| b.input)
                    .map_or(0, |i| i.get().len());
                if input_len > MAX_INPUT {
                    return Read::void("a tool input longer than MAX_INPUT");
                }
                match tool_use(block, local) {
                    Ok(c) => calls.push(c),
                    Err(why) => return Read::void(why),
                }
            }
            _ => return Read::void("a content block of another type"),
        }
    }
    let [(id, call)] = calls.as_slice() else {
        return Read::void(match calls.len() {
            0 => "no tool call",
            _ => "more calls than the policy's maximum",
        });
    };
    let block = |fence: &str, v: &str| format!("```{fence}\n{v}\n```");
    let text = match call {
        Call::Decision(d) => {
            // Backticks only occur inside JSON strings here; written as \u0060 they decode to the
            // same text, and the agent's fence reader cannot stop inside the memory
            // (recheck 14, Medium 2).
            return Read {
                text: block("guard", &d.replace('`', "\\u0060")),
                echo: None,
                void: None,
            };
        }
        Call::Fetch(v) => block("guard-fetch", &v.to_string()),
        Call::Tool(v) => block("guard-tool", &v.to_string()),
    };
    if content.get().len() > MAX_ECHO {
        return Read::void("a reply with calls longer than MAX_ECHO");
    }
    Read {
        text,
        echo: Some((content.get().to_owned(), id.clone())),
        void: None,
    }
}

fn tool_use(block: &Value, local: &[String]) -> Result<(String, Call), &'static str> {
    let id = block["id"].as_str().ok_or("tool_use without id")?;
    let id_ok = !id.is_empty()
        && id.len() <= MAX_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !id_ok {
        return Err("a tool_use id outside [A-Za-z0-9_-]{1,128}");
    }
    let name = block["name"].as_str().ok_or("tool_use without name")?;
    let input = block.get("input").ok_or("tool_use without input")?;
    let members = input.as_object();
    let text = |k: &str| input.get(k).and_then(Value::as_str);
    let call = match name {
        FETCH => {
            let want = "fetch input is not {\"url\", \"pointer\"} or {\"url\", \"bytes\"}";
            let url = text("url").filter(|_| members.map(|m| m.len()) == Some(2));
            let url = url.ok_or(want)?;
            let extract = match (text("pointer"), text("bytes")) {
                (Some(p), None) => json!({"json": p}),
                (None, Some(range)) => {
                    let (from, to) = range.split_once('-').ok_or("bytes is not <from>-<to>")?;
                    let n = |s: &str| {
                        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                            .then(|| s.parse::<u64>().ok())
                            .flatten()
                    };
                    match (n(from), n(to)) {
                        (Some(f), Some(t)) => json!({"text": [f, t]}),
                        _ => return Err("bytes is not <from>-<to> in decimal"),
                    }
                }
                _ => return Err(want),
            };
            Call::Fetch(json!({"url": url, "extract": extract}))
        }
        DECIDE => {
            let decision = decide(input)?;
            if let Some(reason) = text("reason") {
                tracing::info!("  reason: {reason}");
            }
            Call::Decision(decision)
        }
        NO_ACTION => {
            let want = "no_action input is not {} or {memory} as a string";
            let memory = match members.map(|m| m.len()) {
                Some(0) => None,
                Some(1) => Some(text("memory").ok_or(want)?),
                _ => return Err(want),
            };
            let mut d = json!({"noAction": true});
            if let Some(m) = memory {
                d["memory"] = json!(m);
            }
            Call::Decision(d.to_string())
        }
        _ if local.iter().any(|t| t == name) => {
            let args = text("args").filter(|_| members.map(|m| m.len()) == Some(1));
            let args = args.ok_or("tool input is not {\"args\": string}")?;
            let args: Vec<&str> = match args {
                "" => vec![],
                a => a.split(',').collect(),
            };
            Call::Tool(json!({"name": name, "args": args}))
        }
        _ => return Err("an unknown tool"),
    };
    Ok((id.to_owned(), call))
}

fn decide(input: &Value) -> Result<String, &'static str> {
    let want = "decide input is not {[reason,] target, value, data, gasLimit[, memory]} as strings";
    let members = input.as_object().ok_or(want)?;
    let text = |k: &str| input.get(k).and_then(Value::as_str);
    let (Some(target), Some(value), Some(data), Some(gas)) = (
        text("target"),
        text("value"),
        text("data"),
        text("gasLimit"),
    ) else {
        return Err(want);
    };
    let memory = text("memory");
    // As in the proof: a reason is accepted and stays out of the action.
    let reason = text("reason");
    if members.len() != 4 + usize::from(memory.is_some()) + usize::from(reason.is_some())
        || members.values().any(|v| !v.is_string())
    {
        return Err(want);
    }
    // The proof's intent rules (guard zk/core parser/decision.rs), so that a decision it voids is
    // void here too (recheck 14, Low 4).
    let plain = |t: &str| {
        !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) && (t == "0" || !t.starts_with('0'))
    };
    let hex0x = |t: &str, len: Option<usize>| {
        t.strip_prefix("0x").is_some_and(|h| {
            h.bytes().all(|b| b.is_ascii_hexdigit())
                && h.len() % 2 == 0
                && len.is_none_or(|n| h.len() == n)
        })
    };
    const U256_MAX: &str =
        "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    if !plain(value) || value.len() > 78 || (value.len() == 78 && value > U256_MAX) {
        return Err("value is not a plain decimal 256-bit integer");
    }
    if !hex0x(target, Some(40)) || !hex0x(data, None) {
        return Err("target or data is not 0x-prefixed hex");
    }
    let gas: u64 = gas
        .parse()
        .ok()
        .filter(|g| plain(gas) && *g > 0)
        .ok_or("gasLimit is not a positive plain decimal 64-bit integer")?;
    let mut d =
        json!({"intent": {"data": data, "gasLimit": gas, "target": target, "value": value}});
    if let Some(m) = memory {
        d["memory"] = json!(m);
    }
    Ok(d.to_string())
}

/// The error result for a result longer than the bound once escaped (as the proof).
pub const TOO_LONG: &str = "result too large once escaped";

/// The user message after a call: its result under the call's id, then [`NEXT_TEXT`]. A result
/// longer than `max_result` (the AID's maxResultBytes) once escaped is answered with [`TOO_LONG`]
/// as an error, as in the proof.
pub fn results(id: &str, ok: bool, text: &str, max_result: usize) -> Value {
    let escaped = serde_json::to_string(text).map_or(usize::MAX, |s| s.len() - 2);
    let (ok, text) = match escaped <= max_result {
        true => (ok, text),
        false => (false, TOO_LONG),
    };
    let mut result = json!({"content": text, "tool_use_id": id, "type": "tool_result"});
    if !ok {
        result["is_error"] = json!(true);
    }
    json!([result, {"text": NEXT_TEXT, "type": "text"}])
}

/// Whether the response is whole as the proof sees it: a JSON body, or a complete HTTP message.
pub fn finished(body: &str) -> bool {
    serde_json::from_str::<Value>(body).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stand-in files of `/mnt/project-files/native-tool-calls`, as the guard reader reads
    /// them.
    fn reply(stop: &str, content: Value) -> String {
        json!({"id": "msg_01", "type": "message", "role": "assistant", "content": content,
            "stop_reason": stop, "usage": {"input_tokens": 1}})
        .to_string()
    }

    fn call(id: &str, name: &str, input: Value) -> Value {
        json!({"type": "tool_use", "id": id, "name": name, "input": input})
    }

    const TARGET: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// Recheck 14: decisions the proof voids are void here, and a memory with backticks reads
    /// back whole through the agent's fence reader.
    #[test]
    fn decisions_follow_the_proof() {
        let decide =
            |input: Value| read(&reply("tool_use", json!([call("t", DECIDE, input)])), &[]);
        let ok = json!({"target": TARGET, "value": "0", "data": "0x", "gasLimit": "1"});
        assert!(decide(ok.clone()).void.is_none());
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let mut edits = vec![
            ("value", "01".to_owned()),
            ("value", format!("{max}0")),
            ("value", max.replace("935", "936")),
            ("gasLimit", "0".into()),
            ("target", TARGET.replace("0x", "0X")),
            ("target", "0xaa".into()),
            ("data", "0x1".into()),
        ];
        edits.push(("value", "".into()));
        for (k, v) in edits {
            let mut input = ok.clone();
            input[k] = json!(v);
            assert!(decide(input).void.is_some(), "{k}={v}");
        }
        let mut big = ok.clone();
        big["value"] = json!(max);
        assert!(decide(big).void.is_none());
        // a reason is accepted and stays out of the decision, as in the proof
        let mut with_reason = ok.clone();
        with_reason["reason"] = json!("The npm page shows it.");
        assert_eq!(decide(with_reason).text, decide(ok.clone()).text);
        let mut bad = ok.clone();
        bad["reason"] = json!(1);
        assert!(decide(bad).void.is_some());
        for memory in ["a ``` b", "```guard x", "BASE=1"] {
            let mut input = ok.clone();
            input["memory"] = json!(memory);
            let r = decide(input);
            let (_, _, m) =
                crate::guard::envelope::Envelope::from_reply_with_memory(&r.text, true).unwrap();
            assert_eq!(m.as_deref(), Some(memory));
        }
    }

    #[test]
    fn readings_match_the_proof() {
        let local = vec!["sma".to_owned()];
        let content = json!([{"type": "text", "text": "Price."},
            call("toolu_1", FETCH, json!({"url": "https://a.org/p", "pointer": "/usd"}))]);
        let r = read(&reply("tool_use", content.clone()), &local);
        assert_eq!(
            r.text,
            "```guard-fetch\n{\"extract\":{\"json\":\"/usd\"},\"url\":\"https://a.org/p\"}\n```"
        );
        assert_eq!(r.echo, Some((content.to_string(), "toolu_1".into())));
        let r = read(
            &reply(
                "tool_use",
                json!([call("t", "sma", json!({"args": "1,2"}))]),
            ),
            &local,
        );
        assert_eq!(
            r.text,
            "```guard-tool\n{\"args\":[\"1\",\"2\"],\"name\":\"sma\"}\n```"
        );
        let r = read(
            &reply(
                "tool_use",
                json!([call(
                    "t",
                    DECIDE,
                    json!({"target": TARGET, "value": "0",
                "data": "0x12", "gasLimit": "400000", "memory": "m"})
                )]),
            ),
            &local,
        );
        assert_eq!(r.text, format!("```guard\n{{\"intent\":{{\"data\":\"0x12\",\"gasLimit\":400000,\"target\":\"{TARGET}\",\"value\":\"0\"}},\"memory\":\"m\"}}\n```"));
        assert_eq!(r.echo, None);
        let r = read(
            &reply("tool_use", json!([call("t", NO_ACTION, json!({}))])),
            &local,
        );
        assert_eq!(r.text, "```guard\n{\"noAction\":true}\n```");
        for (stop, content) in [
            ("end_turn", json!([{"type": "text", "text": "x"}])),
            ("tool_use", json!([{"type": "text", "text": "x"}])),
            ("tool_use", json!([call("t", "shell", json!({}))])),
            (
                "tool_use",
                json!([
                    call("a", FETCH, json!({"url": "u", "pointer": ""})),
                    call("b", FETCH, json!({"url": "u", "pointer": ""}))
                ]),
            ),
            (
                "tool_use",
                json!([call(
                    "t",
                    DECIDE,
                    json!({"target": TARGET, "value": "0", "data": "0x", "gasLimit": "01"})
                )]),
            ),
            (
                "tool_use",
                json!([call(
                    "t",
                    FETCH,
                    json!({"url": "a".repeat(MAX_INPUT), "pointer": ""})
                )]),
            ),
            (
                "tool_use",
                json!([{"type": "text", "text": "b".repeat(MAX_ECHO)}, call("t", FETCH, json!({"url": "u", "pointer": ""}))]),
            ),
        ] {
            assert!(
                read(&reply(stop, content.clone()), &local).void.is_some(),
                "{content}"
            );
        }
        assert!(read(r#"{"type":"message","type":"message"}"#, &local)
            .void
            .is_some());
    }

    #[test]
    fn results_and_labels() {
        assert_eq!(
            results("t", true, "2500.12", 1024).to_string(),
            r#"[{"content":"2500.12","tool_use_id":"t","type":"tool_result"},{"text":"continue","type":"text"}]"#
        );
        let long = "<p>\"post\"</p>\n".repeat(800);
        assert_eq!(
            results("t", true, &long, 16384)[0]["content"],
            long.as_str()
        );
        assert!(results("t", true, &long, 16384)[0]
            .get("is_error")
            .is_none());
        // escaped bytes count: 100 quotes are 200 bytes
        let quotes = "\"".repeat(100);
        assert_eq!(
            results("t", true, &quotes, 200)[0]["content"],
            quotes.as_str()
        );
        assert_eq!(results("t", true, &quotes, 199)[0]["content"], TOO_LONG);
        assert_eq!(results("t", true, &quotes, 199)[0]["is_error"], true);
        assert_eq!(
            neutral("GUARD-CONTEXT a\n\nGUARD-TRACE-BEGIN v1\nx\nGUARD-TRACE-END\n\nGUARD-RESULT"),
            "Slot context: a\n\nMemory and readings:\nx\nEnd of readings.\n\nGUARD-RESULT"
        );
    }
}
