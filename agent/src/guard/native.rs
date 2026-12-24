//! Native tool calls (guard `docs/TOOL-CALLS.md`): the agent's side of the slot program's
//! `guard-zk-turns` reader.
//!
//! The tools are those of the AID ([`ToolTable`]). A reply is read exactly as the proof reads it:
//! one call per reply, the end tool ends the slot, and every other reply is void. The reading is turned into the text that
//! the guard-block loop already understands (a ```` ```guard-fetch ````, ```` ```guard-tool ```` or
//! ```` ```guard ```` block, or nothing for a void reply), so the loop, the envelope and the
//! bundle stay as they are. What changes is the conversation: the next request repeats the reply's
//! `content` array byte for byte and answers its call with a `tool_result`.
//!
//! The first message also changes: GUARD labels become ordinary words and each value gets its
//! name ([`neutral`]), which the program turns back one to one.

use std::collections::HashMap;

use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};

use super::eth::keccak256;
use super::fetchloop::has_duplicate_keys;

/// The text block that ends every user message after the first.
pub const NEXT_TEXT: &str = "continue";
pub const MAX_INPUT: usize = 1536;
pub const MAX_ECHO: usize = 4096;
const MAX_ID: usize = 128;

/// Neutral labels of the first message.
pub const CONTEXT: &str = "Slot context: ";
pub const BEGIN: &str = "Memory and readings:";
pub const END: &str = "End of readings.";

/// The tools of an AID, as a reply calls them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ToolTable {
    /// The tool that reads a page (`url`, `pointer`).
    pub fetch: Option<String>,
    /// The `User-Agent` of its requests.
    pub user_agent: String,
    pub local: Vec<LocalTool>,
    pub end: EndTool,
    /// The names of the values that each step of the plan shows.
    pub readings: Vec<Readings>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LocalTool {
    pub name: String,
    /// In the order in which the tool takes them.
    pub args: Vec<String>,
}

/// The tool that ends the slot.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EndTool {
    pub name: String,
    pub args: Vec<String>,
    /// The argument that holds the word of a [`Choice`]. Empty: the one choice, with an empty word,
    /// is what every answer does.
    pub choice: String,
    /// The argument that becomes the new memory.
    pub note: Option<String>,
    pub choices: Vec<Choice>,
    pub numbers: Vec<Number>,
    /// The arguments whose text goes into a call as its keccak256.
    pub hashes: Vec<String>,
}

/// An argument that holds a whole number from `min` to `max`. The call gets it times `unit`.
#[derive(Debug, Clone, PartialEq)]
pub struct Number {
    pub arg: String,
    pub min: u128,
    pub max: u128,
    pub unit: u128,
}

/// What one word does.
#[derive(Debug, Clone, PartialEq)]
pub struct Choice {
    pub word: String,
    /// The `intent` of the decision; `None`: no action.
    pub intent: Option<Value>,
    /// The words of the intent's data that the reply fills: the byte where each starts, and the place of the
    /// value in [`EndTool::numbers`], and after them in [`EndTool::hashes`].
    pub holes: Vec<(usize, usize)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Readings {
    pub step: String,
    pub values: Vec<String>,
}

/// The first message with neutral labels instead of `GUARD-CONTEXT` and `GUARD-TRACE-*`, and one
/// line per value, `docket.amount: 5`, instead of one per step, `step 1 docket = 5,...`.
pub fn neutral(user: &str, readings: &[Readings]) -> Result<String> {
    let user = user.replacen("GUARD-CONTEXT ", CONTEXT, 1);
    let Some((start, rest)) = user.split_once("GUARD-TRACE-BEGIN v1\n") else {
        return Ok(user);
    };
    let (block, end) = rest
        .split_once("\nGUARD-TRACE-END")
        .context("the trace block has no end")?;
    let mut lines = block.lines();
    let mut out = format!("{start}{BEGIN}\n{}\n", lines.next().unwrap_or_default());
    for r in readings {
        let line = lines.next().context("a step is missing")?;
        let (name, values) = line.split_once(" = ").context("a step without values")?;
        ensure!(
            name.starts_with("step ") && name.ends_with(&format!(" {}", r.step)),
            "'{name}' is not the step {}",
            r.step
        );
        let values = split_values(values);
        ensure!(
            values.len() == r.values.len(),
            "step {} has {} values, the AID names {}",
            r.step,
            values.len(),
            r.values.len()
        );
        for (value, name) in values.iter().zip(&r.values) {
            out.push_str(&format!("{}.{name}: {value}\n", r.step));
        }
    }
    ensure!(lines.next().is_none(), "a step that the AID does not name");
    Ok(format!("{out}{END}{end}"))
}

/// `values` at the commas outside of JSON strings.
fn split_values(values: &str) -> Vec<&str> {
    let (mut out, mut from) = (Vec::new(), 0);
    let (mut quoted, mut escaped) = (false, false);
    for (i, b) in values.bytes().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b',' if !quoted => {
                out.push(&values[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(&values[from..]);
    out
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

/// Reads a whole response body.
pub fn read(body: &str, tools: &ToolTable) -> Read {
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
                let input = serde_json::from_str::<RawBlock<'_>>(raw.get())
                    .ok()
                    .and_then(|b| b.input)
                    .map_or("", RawValue::get);
                if input.len() > MAX_INPUT {
                    return Read::void("a tool input longer than MAX_INPUT");
                }
                match tool_use(block, input, tools) {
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

/// `raw`: the text of the block's `input`.
fn tool_use(block: &Value, raw: &str, tools: &ToolTable) -> Result<(String, Call), &'static str> {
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
    let call = if tools.fetch.as_deref() == Some(name) {
        let values = arguments(input, &["url", "pointer"])?;
        let extract = match text_range(values[1]) {
            Some((from, to)) => json!({"text": [from, to]}),
            None => json!({"json": values[1]}),
        };
        Call::Fetch(json!({"url": values[0], "extract": extract}))
    } else if let Some(tool) = tools.local.iter().find(|t| t.name == name) {
        Call::Tool(json!({"name": name, "args": arguments(input, &tool.args)?}))
    } else if tools.end.name == name {
        Call::Decision(tools.end.decision(input, raw)?)
    } else {
        return Err("an unknown tool");
    };
    Ok((id.to_owned(), call))
}

/// The values of `names` in `input`, which has exactly these members, all strings.
fn arguments<'a>(
    input: &'a Value,
    names: &[impl AsRef<str>],
) -> Result<Vec<&'a str>, &'static str> {
    let values = names.iter().map(|name| input.get(name.as_ref())?.as_str());
    let same = input.as_object().is_some_and(|o| o.len() == names.len());
    values
        .collect::<Option<Vec<_>>>()
        .filter(|_| same)
        .ok_or("tool input is not an object with exactly the pinned arguments as strings")
}

/// The number that `text` writes in decimal digits alone, without leading zeros.
fn decimal<T: std::str::FromStr>(text: &str) -> Option<T> {
    let plain = text.bytes().all(|b| b.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    plain.then(|| text.parse().ok()).flatten()
}

/// The first byte and the one after the last of `bytes=<first>-<last>`, the spelling of an HTTP
/// range: that part of a plain text page. A JSON pointer never starts like this.
fn text_range(text: &str) -> Option<(u64, u64)> {
    let (first, last) = text.strip_prefix("bytes=")?.split_once('-')?;
    Some((decimal(first)?, decimal::<u64>(last)?.checked_add(1)?))
}

/// The value of a JSON integer without sign, fraction or exponent, or of a string that holds one. Read
/// from the text of the JSON, as the proof reads it.
fn whole(raw: &RawValue) -> Option<u128> {
    match serde_json::from_str::<String>(raw.get()) {
        Ok(text) => decimal(&text),
        Err(_) => decimal(raw.get()),
    }
}

impl EndTool {
    /// The body of the guard block that `input`, whose text is `raw`, stands for.
    fn decision(&self, input: &Value, raw: &str) -> Result<String, &'static str> {
        const WANT: &str =
            "the end tool's input is not an object with exactly the pinned arguments";
        let members: HashMap<String, &RawValue> = serde_json::from_str(raw).map_err(|_| WANT)?;
        let number = |arg: &str| members.get(arg).and_then(|raw| whole(raw));
        let fits = |arg: &String| match self.numbers.iter().any(|n| n.arg == *arg) {
            true => number(arg).is_some(),
            false => input[arg].is_string(),
        };
        if members.len() != self.args.len() || !self.args.iter().all(fits) {
            return Err(WANT);
        }
        let word = match self.choice.as_str() {
            "" => "",
            arg => input[arg].as_str().unwrap_or_default(),
        };
        let choice = self.choices.iter().find(|c| c.word == word);
        let choice = choice.ok_or("a word that is none of the choices")?;
        let mut decision = json!({});
        match &choice.intent {
            None => decision["noAction"] = json!(true),
            Some(intent) => {
                let mut data = intent["data"].as_str().unwrap_or_default().to_owned();
                for &(offset, at) in &choice.holes {
                    let value = if let Some(rule) = self.numbers.get(at) {
                        let value = number(&rule.arg)
                            .filter(|n| (rule.min..=rule.max).contains(n))
                            .and_then(|n| n.checked_mul(rule.unit))
                            .ok_or("a number outside its range")?;
                        format!("{value:064x}")
                    } else {
                        let text = input[&self.hashes[at - self.numbers.len()]].as_str();
                        hex::encode(keccak256(text.ok_or("no text to hash")?.as_bytes()))
                    };
                    // Two hex digits a byte, after `0x`.
                    let from = 2 + 2 * offset;
                    data.replace_range(from..from + 64, &value);
                }
                decision["intent"] = intent.clone();
                decision["intent"]["data"] = json!(data);
            }
        }
        for name in self.args.iter().filter(|name| **name != self.choice) {
            if self.note.as_ref() == Some(name) {
                decision["memory"] = input[name].clone();
            } else {
                // As in the proof: it stays in the reply. Only a number of the choice is in the action.
                tracing::info!("  {name}: {}", input[name]);
            }
        }
        Ok(decision.to_string())
    }
}

/// The error result for a result longer than the bound once escaped (as the proof).
pub const TOO_LONG: &str = "result too large once escaped";
/// The error result for one that the earlier results of the run leave no room for.
pub const NO_ROOM: &str = "no room left for this result";

/// The user message after a call: its result under the call's id, then [`NEXT_TEXT`]. A result
/// longer than `max_result` (the AID's maxResultBytes) once escaped is answered with [`TOO_LONG`]
/// as an error, and one longer than `room`, what the run has left for all results, with
/// [`NO_ROOM`], as in the proof. Any other takes its length from `room`.
pub fn results(id: &str, ok: bool, text: &str, max_result: usize, room: &mut usize) -> Value {
    let escaped = serde_json::to_string(text).map_or(usize::MAX, |s| s.len() - 2);
    let (ok, text) = if escaped > max_result {
        (false, TOO_LONG)
    } else if escaped > *room {
        (false, NO_ROOM)
    } else {
        *room -= escaped;
        (ok, text)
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

    fn table() -> ToolTable {
        let intent = json!({"data": "0x12", "gasLimit": 400000, "target": "0xaa", "value": "0"});
        let choice = |word: &str, intent| Choice {
            word: word.into(),
            intent,
            holes: vec![],
        };
        ToolTable {
            fetch: Some("read_page".into()),
            local: vec![LocalTool {
                name: "pct_change".into(),
                args: vec!["before".into(), "after".into()],
            }],
            end: EndTool {
                name: "decide".into(),
                args: ["reason", "action", "note"].map(String::from).into(),
                choice: "action".into(),
                note: Some("note".into()),
                choices: vec![choice("buy", Some(intent)), choice("hold", None)],
                ..EndTool::default()
            },
            ..ToolTable::default()
        }
    }

    fn decide(input: Value) -> Read {
        read(
            &reply("tool_use", json!([call("t", "decide", input)])),
            &table(),
        )
    }

    /// The cases of guard `zk/turns/tests/claude.rs`.
    #[test]
    fn a_number_fills_its_word_of_the_call() {
        let zeros = "0".repeat(64);
        let intent = json!({"data": format!("0x11223344{zeros}{zeros}"), "gasLimit": 1, "target": "0xaa",
            "value": "0"});
        let mut table = table();
        table.end = EndTool {
            name: "vote".into(),
            args: vec!["share".into()],
            choices: vec![Choice {
                word: String::new(),
                intent: Some(intent),
                holes: vec![(36, 0)],
            }],
            numbers: vec![Number {
                arg: "share".into(),
                min: 1,
                max: 100,
                unit: 10,
            }],
            ..EndTool::default()
        };
        let vote = |raw: &str| {
            let body = reply(
                "tool_use",
                json!([call("t", "vote", json!({"share": "$"}))]),
            );
            read(&body.replace("\"$\"", raw), &table)
        };
        for raw in ["75", "\"75\""] {
            let word = format!("{:064x}", 750);
            let r = vote(raw);
            assert!(
                r.text.contains(&format!("0x11223344{zeros}{word}\"")),
                "{raw}: {r:?}"
            );
        }
        for raw in [
            "0",
            "101",
            "7.0",
            "7e0",
            "-7",
            "\"07\"",
            "\"\"",
            "\" 7\"",
            "null",
            "[7]",
            "99999999999999999999999",
        ] {
            assert!(vote(raw).void.is_some(), "{raw}");
        }
    }

    /// The hash is of the text that the reply spells, whatever its escapes. `zk/turns` has the same cases.
    #[test]
    fn a_text_goes_into_the_call_as_its_hash() {
        let intent = json!({"data": format!("0x11223344{}", "0".repeat(64)), "gasLimit": 1, "target": "0xaa",
            "value": "0"});
        let mut table = table();
        table.end = EndTool {
            name: "vote".into(),
            args: vec!["option".into()],
            choices: vec![Choice {
                word: String::new(),
                intent: Some(intent),
                holes: vec![(4, 0)],
            }],
            hashes: vec!["option".into()],
            ..EndTool::default()
        };
        let vote = |raw: &str| {
            let body = reply(
                "tool_use",
                json!([call("t", "vote", json!({"option": "$"}))]),
            );
            read(&body.replace("\"$\"", raw), &table)
        };
        for raw in ["\"yes\"", "\"\\u0079es\""] {
            // cast keccak yes
            let hash = "90dfb8fa37079daea9a1acb3e423e2351f0ba3fb27cf55bfa41ad2f8c58baea9";
            let r = vote(raw);
            assert!(
                r.text.contains(&format!("0x11223344{hash}\"")),
                "{raw}: {r:?}"
            );
        }
        assert_ne!(vote("\"yes \"").text, vote("\"yes\"").text);
        for raw in ["1", "null", "[\"yes\"]"] {
            assert!(vote(raw).void.is_some(), "{raw}");
        }
    }

    /// Only the full spelling of a range asks for a part of a text; anything else is a JSON pointer.
    #[test]
    fn a_range_asks_for_a_part_of_a_text() {
        let fetch = |pointer: &str| {
            let input = json!({"url": "https://a.org/x", "pointer": pointer});
            let r = read(
                &reply("tool_use", json!([call("t", "read_page", input)])),
                &table(),
            );
            let json = r.text.lines().nth(1).unwrap().to_owned();
            serde_json::from_str::<Value>(&json).unwrap()["extract"].clone()
        };
        assert_eq!(fetch("bytes=0-499"), json!({"text": [0, 500]}));
        assert_eq!(fetch("bytes=5-2"), json!({"text": [5, 3]}));
        for pointer in [
            "",
            "/a",
            "bytes=0-",
            "bytes=01-2",
            "bytes=-5",
            "bytes=0-18446744073709551615",
        ] {
            assert_eq!(fetch(pointer), json!({"json": pointer}));
        }
    }

    /// Without a forced call: Claude may write before it calls, but a reply without a call is void.
    #[test]
    fn text_before_the_call_says_nothing() {
        let text = json!({"type": "text", "text": "Both sources agree, so ```guard hold."});
        let hold = json!({"reason": "r", "action": "hold", "note": ""});
        let both = json!([text, call("t", "decide", hold.clone())]);
        assert_eq!(read(&reply("tool_use", both), &table()), decide(hold));
        for stop in ["end_turn", "tool_use"] {
            assert!(read(&reply(stop, json!([text])), &table()).void.is_some());
        }
    }

    /// The word gives the pinned call, the note the memory, and the reason nothing.
    #[test]
    fn a_word_stands_for_its_pinned_call() {
        let r = decide(json!({"reason": "up", "action": "buy", "note": "BASE=1"}));
        assert_eq!(
            r.text,
            "```guard\n{\"intent\":{\"data\":\"0x12\",\"gasLimit\":400000,\"target\":\"0xaa\",\"value\":\"0\"},\
             \"memory\":\"BASE=1\"}\n```"
        );
        assert_eq!(r.echo, None);
        let r = decide(json!({"reason": "flat", "action": "hold", "note": ""}));
        assert_eq!(r.text, "```guard\n{\"memory\":\"\",\"noAction\":true}\n```");
        for bad in [
            json!({"reason": "r", "action": "sell", "note": ""}),
            json!({"reason": "r", "action": "BUY", "note": ""}),
            json!({"action": "buy", "note": ""}),
            json!({"reason": 1, "action": "buy", "note": ""}),
            json!({"reason": "r", "action": "buy", "note": "", "target": "0xbb"}),
            json!("buy"),
        ] {
            assert!(decide(bad.clone()).void.is_some(), "{bad}");
        }
        // Recheck 14: a memory with backticks reads back whole through the fence reader.
        for memory in ["a ``` b", "```guard x", "BASE=1"] {
            let r = decide(json!({"reason": "r", "action": "hold", "note": memory}));
            let (_, _, m) =
                crate::guard::envelope::Envelope::from_reply_with_memory(&r.text, true).unwrap();
            assert_eq!(m.as_deref(), Some(memory));
        }
    }

    #[test]
    fn readings_match_the_proof() {
        let read = |stop: &str, content: &Value| read(&reply(stop, content.clone()), &table());
        let page = |id: &str| {
            call(
                id,
                "read_page",
                json!({"url": "https://a.org/p", "pointer": "/usd"}),
            )
        };
        let content = json!([{"type": "text", "text": "Price."}, page("toolu_1")]);
        let r = read("tool_use", &content);
        assert_eq!(
            r.text,
            "```guard-fetch\n{\"extract\":{\"json\":\"/usd\"},\"url\":\"https://a.org/p\"}\n```"
        );
        assert_eq!(r.echo, Some((content.to_string(), "toolu_1".into())));
        // The order is the tool's, not that of the reply.
        let change = json!([call(
            "t",
            "pct_change",
            json!({"after": "2", "before": "1"})
        )]);
        assert_eq!(
            read("tool_use", &change).text,
            "```guard-tool\n{\"args\":[\"1\",\"2\"],\"name\":\"pct_change\"}\n```"
        );
        for (stop, content) in [
            ("end_turn", json!([{"type": "text", "text": "x"}])),
            ("tool_use", json!([{"type": "text", "text": "x"}])),
            ("tool_use", json!([call("t", "shell", json!({}))])),
            ("tool_use", json!([page("a"), page("b")])),
            (
                "tool_use",
                json!([call("t", "read_page", json!({"url": "u", "bytes": "0-1"}))]),
            ),
            (
                "tool_use",
                json!([call("t", "pct_change", json!({"args": "1,2"}))]),
            ),
            (
                "tool_use",
                json!([call(
                    "t",
                    "read_page",
                    json!({"url": "a".repeat(MAX_INPUT), "pointer": ""})
                )]),
            ),
            (
                "tool_use",
                json!([{"type": "text", "text": "b".repeat(MAX_ECHO)}, page("t")]),
            ),
        ] {
            assert!(read(stop, &content).void.is_some(), "{content}");
        }
        assert!(
            super::read(r#"{"type":"message","type":"message"}"#, &table())
                .void
                .is_some()
        );
    }

    /// The names of the values, and values that look like something else.
    #[test]
    fn first_message_names_every_value() {
        let names = |step: &str, values: &[&str]| Readings {
            step: step.into(),
            values: values.iter().map(|v| v.to_string()).collect(),
        };
        let readings = [
            names("docket", &["number", "question"]),
            names("clock", &["time"]),
        ];
        let user = "GUARD-CONTEXT a\n\nGUARD-TRACE-BEGIN v1\nmemory: \"step 9 = 1,2\"\n\
                    step 1 docket = 5,\"Who, \\\"me\\\", or = 7?\"\nstep 2 clock = 9\nGUARD-TRACE-END\n";
        assert_eq!(
            neutral(user, &readings).unwrap(),
            "Slot context: a\n\nMemory and readings:\nmemory: \"step 9 = 1,2\"\ndocket.number: 5\n\
             docket.question: \"Who, \\\"me\\\", or = 7?\"\nclock.time: 9\nEnd of readings.\n"
        );
        assert!(neutral(user, &readings[..1]).is_err());
        let wrong = [names("docket", &["number"]), names("clock", &["time"])];
        assert!(neutral(user, &wrong).is_err());
        let other = [
            names("prices", &["number", "question"]),
            names("clock", &["time"]),
        ];
        assert!(neutral(user, &other).is_err());
    }

    #[test]
    fn results_count_escaped_bytes() {
        let bounded = |id, ok, text, max| results(id, ok, text, max, &mut { usize::MAX });
        assert_eq!(
            bounded("t", true, "2500.12", 1024).to_string(),
            r#"[{"content":"2500.12","tool_use_id":"t","type":"tool_result"},{"text":"continue","type":"text"}]"#
        );
        let long = "<p>\"post\"</p>\n".repeat(800);
        assert_eq!(
            bounded("t", true, &long, 16384)[0]["content"],
            long.as_str()
        );
        assert!(bounded("t", true, &long, 16384)[0]
            .get("is_error")
            .is_none());
        // escaped bytes count: 100 quotes are 200 bytes
        let quotes = "\"".repeat(100);
        assert_eq!(
            bounded("t", true, &quotes, 200)[0]["content"],
            quotes.as_str()
        );
        assert_eq!(bounded("t", true, &quotes, 199)[0]["content"], TOO_LONG);
        assert_eq!(bounded("t", true, &quotes, 199)[0]["is_error"], true);
    }
    /// guard has the same test for the proof (zk/turns), so both build the same request.
    #[test]
    fn results_share_one_room() {
        let mut room = 10;
        let mut next = |ok, text| {
            let sent = results("t", ok, text, 8, &mut room);
            let error = sent[0].get("is_error").is_some();
            (sent[0]["content"].as_str().unwrap().to_owned(), error, room)
        };
        // An error result takes room too, a fixed error does not.
        assert_eq!(next(false, "HTTP"), ("HTTP".into(), true, 6));
        assert_eq!(next(true, "123456789"), (TOO_LONG.into(), true, 6));
        assert_eq!(next(true, "\"\"\"\""), (NO_ROOM.into(), true, 6));
        assert_eq!(next(true, "123456"), ("123456".into(), false, 0));
        assert_eq!(next(true, "1"), (NO_ROOM.into(), true, 0));
    }
}
