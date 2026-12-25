//! Native tool calls (guard `docs/TOOL-CALLS.md`): the agent's side of the slot program's
//! `guard-zk-turns` reader.
//!
//! The tools are those of the AID ([`ToolTable`]). A reply is read exactly as the proof reads it
//! ([`read`]): one call per reply, the end tool ends the slot, and every other reply is void. The
//! next request repeats the reply's `content` array byte for byte and answers its call with a
//! `tool_result` ([`results`]).
//!
//! In the first message GUARD labels become ordinary words and each value gets its name
//! ([`neutral`]), which the program turns back one to one.

use super::duplicate_keys::has_duplicate_keys;
use super::end_tool::{Decision, EndTool};
use super::fetch::SHORT_RESULT;
use super::local::LocalTool;
use super::notebook::NotebookTools;
use super::numbers::decimal;
use ai_passport::fetch::Extractor;
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};

/// The text block that ends every user message after the first.
pub const NEXT_TEXT: &str = "continue";
pub const MAX_INPUT: usize = 1536;
/// The most steps of a JSON pointer, as in guard's proof (`MAX_POINTER_STEPS`).
const MAX_POINTER_STEPS: usize = 32;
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
    pub notebook: Option<NotebookTools>,
    pub end: EndTool,
    /// The names of the values that each step of the plan shows.
    pub readings: Vec<Readings>,
}

impl ToolTable {
    /// Whether the tool `name` changes the notebook.
    pub fn edits(&self, name: &str) -> bool {
        self.notebook
            .as_ref()
            .is_some_and(|n| n.args(name).is_some())
    }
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
pub enum Reply {
    /// It asks for a tool.
    Call(ToolUse),
    /// It ends the slot.
    End(Decision),
    /// It counts as no answer, for this reason.
    Void(&'static str),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolUse {
    pub call: Call,
    pub id: String,
    /// The reply's `content` array as sent.
    pub content: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Call {
    Fetch {
        url: String,
        /// What the model asks for, see [`wanted`].
        pointer: String,
    },
    /// A local tool, or one that changes the notebook.
    Local {
        name: String,
        /// In the order in which the tool takes them.
        args: Vec<String>,
    },
}

impl Reply {
    /// The reply as the slot's manifest has it: the reading in a fenced
    /// block, empty for a void reply.
    pub fn text(&self) -> String {
        let (label, body) = match self {
            Self::Call(ToolUse { call, .. }) => {
                let label = match call {
                    Call::Fetch { .. } => "guard-fetch",
                    Call::Local { .. } => "guard-tool",
                };
                (label, call.record().to_string())
            }
            Self::End(decision) => ("guard", decision.text()),
            Self::Void(_) => return String::new(),
        };
        format!("```{label}\n{body}\n```")
    }
}

impl Call {
    /// The `request` of the call's entry in the trace bundle.
    pub fn record(&self) -> Value {
        match self {
            Self::Fetch { url, pointer } => {
                let extract = match wanted(pointer) {
                    Extractor::Json(pointer) => json!({"json": pointer}),
                    Extractor::Text { from, to } | Extractor::Part { from, to } => {
                        json!({"text": [from, to]})
                    }
                };
                json!({"url": url, "extract": extract})
            }
            Self::Local { name, args } => json!({"name": name, "args": args}),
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

/// Reads a whole response body.
pub fn read(body: &str, tools: &ToolTable) -> Reply {
    read_message(body, tools).unwrap_or_else(Reply::Void)
}

fn read_message(body: &str, tools: &ToolTable) -> Result<Reply, &'static str> {
    const NO_ARRAY: &str = "content is not an array";
    let message = serde_json::from_str::<Value>(body)
        .ok()
        .filter(|_| !has_duplicate_keys(body))
        .ok_or("body is not JSON")?;
    let field = |k: &str| message.get(k).and_then(Value::as_str);
    if field("type") != Some("message") || field("role") != Some("assistant") {
        return Err("not an assistant message");
    }
    if field("stop_reason") != Some("tool_use") {
        return Err("stop_reason is not tool_use");
    }
    let raw = serde_json::from_str::<Raw<'_>>(body).ok();
    let content = raw.and_then(|r| r.content).ok_or(NO_ARRAY)?.get();
    let raws = serde_json::from_str::<Vec<&RawValue>>(content).map_err(|_| NO_ARRAY)?;
    let blocks = message["content"].as_array().ok_or(NO_ARRAY)?;
    let mut uses = Vec::new();
    for (block, raw) in blocks.iter().zip(&raws) {
        match block.get("type").and_then(Value::as_str) {
            Some("text" | "thinking" | "redacted_thinking") => {}
            Some("tool_use") => {
                let input = serde_json::from_str::<RawBlock<'_>>(raw.get()).ok();
                let input = input.and_then(|b| b.input).map_or("", RawValue::get);
                if input.len() > MAX_INPUT {
                    return Err("a tool input longer than MAX_INPUT");
                }
                uses.push(tool_use(block, input, content, tools)?);
            }
            _ => return Err("a content block of another type"),
        }
    }
    let reply = uses.pop().ok_or("no tool call")?;
    if !uses.is_empty() {
        return Err("more calls than the policy's maximum");
    }
    if matches!(reply, Reply::Call(_)) && content.len() > MAX_ECHO {
        return Err("a reply with calls longer than MAX_ECHO");
    }
    Ok(reply)
}

/// Reads one `tool_use` block of a reply with `content`. `raw` is the text of the block's `input`.
fn tool_use(
    block: &Value,
    raw: &str,
    content: &str,
    tools: &ToolTable,
) -> Result<Reply, &'static str> {
    let id = block["id"].as_str().ok_or("tool_use without id")?;
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    if !(1..=MAX_ID).contains(&id.len()) || !id.bytes().all(allowed) {
        return Err("a tool_use id outside [A-Za-z0-9_-]{1,128}");
    }
    let name = block["name"].as_str().ok_or("tool_use without name")?;
    let input = block.get("input").ok_or("tool_use without input")?;
    let call = if tools.fetch.as_deref() == Some(name) {
        let [url, pointer] = arguments(input, &["url", "pointer"])?[..] else {
            return Err(WRONG_ARGUMENTS);
        };
        let steps = pointer.matches('/').count();
        if matches!(wanted(pointer), Extractor::Json(_)) && steps > MAX_POINTER_STEPS {
            return Err("a pointer of more steps than MAX_POINTER_STEPS");
        }
        Call::Fetch {
            url: url.into(),
            pointer: pointer.into(),
        }
    } else if let Some(tool) = tools.local.iter().find(|t| t.name == name) {
        let args = arguments(input, &tool.args)?;
        Call::Local {
            name: name.into(),
            args: args.into_iter().map(str::to_owned).collect(),
        }
    } else if let Some(names) = tools.notebook.as_ref().and_then(|n| n.args(name)) {
        let args = arguments(input, names)?;
        Call::Local {
            name: name.into(),
            args: args.into_iter().map(str::to_owned).collect(),
        }
    } else if tools.end.name == name {
        return tools.end.decision(input, raw).map(Reply::End);
    } else {
        return Err("an unknown tool");
    };
    Ok(Reply::Call(ToolUse {
        call,
        id: id.into(),
        content: content.into(),
    }))
}

const WRONG_ARGUMENTS: &str =
    "tool input is not an object with exactly the pinned arguments as strings";

/// The values of `names` in `input`, which has exactly these members, all strings.
fn arguments<'a>(
    input: &'a Value,
    names: &[impl AsRef<str>],
) -> Result<Vec<&'a str>, &'static str> {
    let values = names.iter().map(|name| input.get(name.as_ref())?.as_str());
    let same = input.as_object().is_some_and(|o| o.len() == names.len());
    let values = values.collect::<Option<Vec<_>>>();
    values.filter(|_| same).ok_or(WRONG_ARGUMENTS)
}

/// What a reply's `pointer` asks for: `bytes=<first>-<last>`, the spelling of an HTTP range, is that
/// part of a plain text page, and anything else a JSON pointer, which never starts like this.
pub fn wanted(pointer: &str) -> Extractor {
    let range = |range: &str| {
        let (first, last) = range.split_once('-')?;
        Some((decimal(first)?, decimal::<usize>(last)?.checked_add(1)?))
    };
    match pointer.strip_prefix("bytes=").and_then(range) {
        Some((from, to)) => Extractor::Part { from, to },
        None => Extractor::Json(pointer.to_owned()),
    }
}

/// The error result for a result longer than the bound once escaped (as the proof).
pub const TOO_LONG: &str = "result too large once escaped";
/// The error result for one that the earlier results of the run leave no room for.
pub const NO_ROOM: &str = "no room left for this result";

/// The user message after a call: its result under the call's id, then [`NEXT_TEXT`]. A result
/// longer than `max_result` (the AID's resultBytes) once escaped is answered with [`TOO_LONG`]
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

/// At least as long as what [`results`] gives, whatever the call returns.
pub fn longest_results(id: &str, max_result: usize, room: usize) -> Value {
    let text = "x".repeat(max_result.min(room).max(SHORT_RESULT));
    let result =
        json!({"content": text, "is_error": true, "tool_use_id": id, "type": "tool_result"});
    json!([result, {"text": NEXT_TEXT, "type": "text"}])
}

/// Whether the response is whole as the proof sees it: a JSON body, or a complete HTTP message.
pub fn finished(body: &str) -> bool {
    serde_json::from_str::<Value>(body).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::end_tool::Choice;
    use crate::guard::eth::Address;
    use crate::guard::local::ToolKind;
    use crate::guard::Intent;

    #[test]
    fn no_result_is_longer_than_the_longest() {
        let len = |v: Value| v.to_string().len();
        for (max, room) in [(2048, 9000), (2048, 100), (64, 64), (12_288, 2048)] {
            let longest = len(longest_results("toolu_1", max, room));
            for text in [
                "",
                "short",
                &"\"".repeat(max.min(room) / 2),
                &"x".repeat(max),
                TOO_LONG,
            ] {
                for ok in [true, false] {
                    let given = results("toolu_1", ok, text, max, &mut room.clone());
                    assert!(len(given) <= longest, "{max} {room} {ok}");
                }
            }
        }
    }

    fn reply(stop: &str, content: Value) -> String {
        json!({"id": "msg_01", "type": "message", "role": "assistant", "content": content,
            "stop_reason": stop, "usage": {"input_tokens": 1}})
        .to_string()
    }

    fn call(id: &str, name: &str, input: Value) -> Value {
        json!({"type": "tool_use", "id": id, "name": name, "input": input})
    }

    fn table() -> ToolTable {
        let intent = Intent {
            target: "0xaa".into(),
            value: "0".into(),
            data: "0x12".into(),
            gas_limit: 400_000,
        };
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
                kind: ToolKind::compute(Address::ZERO, "pctChange(int256,int256)").unwrap(),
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

    fn decide(input: Value) -> Reply {
        read(
            &reply("tool_use", json!([call("t", "decide", input)])),
            &table(),
        )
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
            let Reply::Call(used) = r else { panic!() };
            used.call.record()["extract"].clone()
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
            let r = read(&reply(stop, json!([text])), &table());
            assert!(matches!(r, Reply::Void(_)));
        }
    }

    /// The word gives the pinned call, the note the memory, and the reason nothing.
    #[test]
    fn a_word_stands_for_its_pinned_call() {
        let r = decide(json!({"reason": "up", "action": "buy", "note": "BASE=1"}));
        assert_eq!(
            r.text(),
            "```guard\n{\"intent\":{\"data\":\"0x12\",\"gasLimit\":400000,\"target\":\"0xaa\",\"value\":\"0\"},\
             \"memory\":\"BASE=1\"}\n```"
        );
        let r = decide(json!({"reason": "flat", "action": "hold", "note": ""}));
        assert_eq!(
            r.text(),
            "```guard\n{\"memory\":\"\",\"noAction\":true}\n```"
        );
        for bad in [
            json!({"reason": "r", "action": "sell", "note": ""}),
            json!({"reason": "r", "action": "BUY", "note": ""}),
            json!({"action": "buy", "note": ""}),
            json!({"reason": 1, "action": "buy", "note": ""}),
            json!({"reason": "r", "action": "buy", "note": "", "target": "0xbb"}),
            json!("buy"),
        ] {
            assert!(matches!(decide(bad.clone()), Reply::Void(_)), "{bad}");
        }
        // A memory with backticks cannot end the block.
        for memory in ["a ``` b", "```guard x", "BASE=1"] {
            let r = decide(json!({"reason": "r", "action": "hold", "note": memory}));
            let text = r.text();
            let body = text.strip_prefix("```guard\n").unwrap();
            let body = body.strip_suffix("\n```").unwrap();
            assert!(!body.contains('`'), "{body}");
            let read: Value = serde_json::from_str(body).unwrap();
            assert_eq!(read["memory"], memory);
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
            r.text(),
            "```guard-fetch\n{\"extract\":{\"json\":\"/usd\"},\"url\":\"https://a.org/p\"}\n```"
        );
        let Reply::Call(used) = r else { panic!() };
        assert_eq!((used.content, &*used.id), (content.to_string(), "toolu_1"));
        // The order is the tool's, not that of the reply.
        let change = json!([call(
            "t",
            "pct_change",
            json!({"after": "2", "before": "1"})
        )]);
        assert_eq!(
            read("tool_use", &change).text(),
            "```guard-tool\n{\"args\":[\"1\",\"2\"],\"name\":\"pct_change\"}\n```"
        );
        let add = json!([call("t", "notebook_append", json!({"text": "BASE=1"}))]);
        assert!(matches!(read("tool_use", &add), Reply::Void(_)));
        let mut with = table();
        with.notebook = Some(NotebookTools {
            append: "notebook_append".into(),
            replace: "notebook_replace".into(),
            bytes: 64,
        });
        assert_eq!(
            super::read(&reply("tool_use", add), &with).text(),
            "```guard-tool\n{\"args\":[\"BASE=1\"],\"name\":\"notebook_append\"}\n```"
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
            assert!(matches!(read(stop, &content), Reply::Void(_)), "{content}");
        }
        let twice = r#"{"type":"message","type":"message"}"#;
        assert_eq!(
            super::read(twice, &table()),
            Reply::Void("body is not JSON")
        );
    }

    /// guard has the same test for the proof.
    #[test]
    fn a_pointer_has_a_bounded_number_of_steps() {
        let read = |steps: usize| {
            let input = json!({"url": "https://a.b/x", "pointer": "/0".repeat(steps)});
            let content = json!([call("t", "read_page", input)]);
            read(&reply("tool_use", content), &table())
        };
        assert!(!matches!(read(MAX_POINTER_STEPS), Reply::Void(_)));
        assert!(matches!(read(MAX_POINTER_STEPS + 1), Reply::Void(why) if why.contains("pointer")));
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
