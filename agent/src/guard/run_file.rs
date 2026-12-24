//! What the agent adds to the run file (`docs/RUN-FILE.md`): the header, and
//! what each request and reply says. The connection logs the commitments, the
//! times and the signed records itself. People read this file and may pass it
//! on, so it holds no key and no HTTP header, and page texts lose payment and
//! email addresses.

use super::native::ToolTable;
use super::request::response_usage;
use super::Run;
use crate::settings::Settings;
use ai_passport::commit::events::EventLog;
use ai_passport::commit::session::Duty;
use ai_passport::session_label::hex0x;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::path::Path;

pub const RUN_FILE: &str = "run.jsonl";
/// The longest text of a page in the file; a longer one is cut in the middle.
const MAX_TEXT: usize = 4000;

impl Run<'_> {
    /// The run file, if the AID has committed sessions.
    pub(super) fn events(&self) -> Option<&EventLog> {
        self.committed.as_ref().map(|c| &c.committer.events)
    }

    /// Starts the file of `duty` in `dir`, with what the agent read before its
    /// first request.
    pub(super) fn start_run_file(&self, duty: &Duty, dir: &Path, input: &str, note: Option<&str>) {
        let (Some(events), Some(c)) = (self.events(), &self.committed) else {
            return;
        };
        let mut header = json!({
            "format": "guard-run/2",
            "aidHash": self.aid.hash_hex(),
            "aid": self.aid.raw,
            "chain": format!("eip155:{}", c.committer.chain_id),
            "host": hex0x(&c.committer.operator.address),
            "account": hex0x(&c.committer.account),
            "question": duty.question.to_string(),
            "standIns": stand_ins(self.s, c.committer.chain_id),
        });
        let mut input = input.to_owned();
        if self.private() {
            header["prompt"] = json!(self.system_prompt);
        } else if let Some(note) = note {
            input = without_note(&input, note);
        }
        let key = std::env::var("MODEL_API_KEY").unwrap_or_default();
        events.start(&dir.join(RUN_FILE), &key, header);
        let note = note.map(|note| if self.private() { note } else { PRIVATE });
        let read = json!({"text": input, "note": note, "block": duty.block_number});
        events.log("start", read);
        self.asks_model(0, &input);
    }

    /// Whether the prompt and the agent's note go into the file.
    fn private(&self) -> bool {
        self.s.guard.run_file_private.unwrap_or(false)
    }

    /// The request of `step` goes to the model; `added` is new in it.
    pub(super) fn asks_model(&self, step: u32, added: &str) {
        let Some(events) = self.events() else { return };
        let what = json!({"to": "model", "model": self.aid.doc.model.model, "added": added});
        events.know("request", step, what);
        events.know(
            "signed",
            step,
            json!({"file": super::fetchloop::step_file(step)}),
        );
    }

    /// The request of `step` goes to a page.
    pub(super) fn asks_page(&self, step: u32, url: &str, extract: &Value) {
        let Some(events) = self.events() else { return };
        let what = json!({"to": "page", "url": url, "pointer": pointer(extract)});
        events.know("request", step, what);
        events.know(
            "signed",
            step,
            json!({"file": super::fetchloop::step_file(step)}),
        );
    }

    /// The model's response of `step`. If it calls the tool that ends the run,
    /// returns the `end` event.
    pub(super) fn model_replied(&self, step: u32, recv: &[u8]) -> Option<Value> {
        let events = self.events()?;
        let body = super::fetchloop::http_body(recv).unwrap_or_default();
        let message: Value = serde_json::from_slice(&body).unwrap_or_default();
        let mut reply = said(&message);
        let tools = self.tool_table();
        if !self.private() {
            hide_note(&mut reply, tools);
        }
        let end = end_of(&reply["call"], tools);
        if let Some(usage) = response_usage(recv) {
            reply["tokensIn"] = usage["input_tokens"].clone();
            reply["tokensOut"] = usage["output_tokens"].clone();
        }
        events.log_step("reply", step, reply);
        end
    }

    /// What the agent took from the page of `step`.
    pub(super) fn page_replied(&self, step: u32, ok: bool, text: &str) {
        let Some(events) = self.events() else { return };
        events.log_step("reply", step, page_value(ok, text));
    }

    pub(super) fn computed(&self, name: &str, args: &[String], result: &str) {
        let Some(events) = self.events() else { return };
        events.log(
            "compute",
            json!({"name": name, "input": args, "result": result}),
        );
    }

    pub(super) fn refused(&self, url: &str, extract: &Value, error: &str) {
        let Some(events) = self.events() else { return };
        let name = self.tool_table().fetch.as_deref();
        let input = json!({"url": url, "pointer": pointer(extract)});
        let name = name.unwrap_or("fetch");
        events.log(
            "refused",
            json!({"name": name, "input": input, "error": error}),
        );
    }

    /// The run ended: `end` of the last reply, unless that one is void or the
    /// agent's own checks refuse the run.
    pub(super) fn ended(&self, end: Option<Value>, void: bool, accepted: bool) {
        let Some(events) = self.events() else { return };
        events.finish("end", ending(end, void, accepted));
    }

    /// The run stopped with an error, which is in the agent's log: it can hold
    /// private text. Does nothing for a run that has no file.
    pub(super) fn failed(&self) {
        let Some(events) = self.events() else { return };
        events.finish(
            "end",
            json!({"word": "failed", "error": "the agent stopped"}),
        );
    }
}

fn ending(end: Option<Value>, void: bool, accepted: bool) -> Value {
    match end {
        _ if !accepted => {
            json!({"word": "failed", "error": "the agent's own checks refused the run"})
        }
        Some(end) if !void => end,
        _ => json!({"word": "void", "error": "the last reply is no valid decision"}),
    }
}

/// What the agent itself can tell was not real.
fn stand_ins(s: &Settings, chain_id: u64) -> Vec<&'static str> {
    let local = matches!(s.api_domain.as_str(), "localhost" | "127.0.0.1");
    [
        (local, "the model server"),
        (chain_id == 31337, "Ethereum (local chain)"),
        (
            s.allow_test_beacon,
            "the random values (test source allowed)",
        ),
        (s.insecure_test_notary, "the notary (public test key)"),
        (
            s.guard.fetch_resolve.is_some(),
            "the web pages (test servers)",
        ),
        (
            super::fetchloop::HostAttack::simulated(),
            "a simulated attack of the host",
        ),
    ]
    .into_iter()
    .filter_map(|(is, what)| is.then_some(what))
    .collect()
}

fn pointer(extract: &Value) -> &str {
    extract["json"].as_str().unwrap_or_default()
}

/// The words and the tool call of an Anthropic message.
fn said(message: &Value) -> Value {
    let blocks = message["content"].as_array().map_or(&[][..], Vec::as_slice);
    let of = |kind: &'static str| blocks.iter().filter(move |b| b["type"] == kind);
    let words: Vec<_> = of("text").filter_map(|b| b["text"].as_str()).collect();
    let mut reply = json!({"words": cleaned(&words.join("\n\n"))});
    if let Some(call) = of("tool_use").next() {
        reply["call"] = json!({"name": call["name"], "input": cleaned_all(&call["input"])});
    }
    reply
}

/// The `end` event of a call of the tool that ends the run.
fn end_of(call: &Value, tools: &ToolTable) -> Option<Value> {
    let input = call["input"].as_object()?;
    if call["name"] != tools.end.name.as_str() {
        return None;
    }
    let mut end = json!({"word": input.get(&tools.end.choice)?});
    let mut values = Map::new();
    for (name, value) in input.iter().filter(|(name, _)| **name != tools.end.choice) {
        if tools.end.note.as_ref() == Some(name) {
            end["note"] = value.clone();
        } else if name == "reason" {
            end["reason"] = value.clone();
        } else {
            values.insert(name.clone(), value.clone());
        }
    }
    if !values.is_empty() {
        end["values"] = values.into();
    }
    Some(end)
}

/// Stands for text that only `run_file_private` lets into the file.
const PRIVATE: &str = "[private]";

/// `input` with [`PRIVATE`] in its `memory:` line.
fn without_note(input: &str, note: &str) -> String {
    let line = |note: &str| format!("\nmemory: {}\n", json!(note));
    let hidden = input.replacen(&line(note), &line(PRIVATE), 1);
    // Not written as expected: then no line that names it.
    let kept = |l: &&str| !l.starts_with("memory:");
    match hidden == input {
        true => input.lines().filter(kept).collect::<Vec<_>>().join("\n"),
        false => hidden,
    }
}

fn hide_note(reply: &mut Value, tools: &ToolTable) {
    let Some(note) = &tools.end.note else { return };
    if let Some(v) = reply
        .pointer_mut("/call/input")
        .and_then(|i| i.get_mut(note))
    {
        *v = PRIVATE.into();
    }
}

/// `text` without payment addresses and emails: it comes from somebody else's
/// page, and people read this file.
fn cleaned(text: &str) -> String {
    let address = Regex::new(r"\b0x[0-9a-fA-F]{40}\b").expect("a valid pattern");
    let email = Regex::new(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+").expect("a valid pattern");
    let text = address.replace_all(text, "[address removed]");
    email.replace_all(&text, "[email removed]").into_owned()
}

fn cleaned_all(v: &Value) -> Value {
    match v {
        // An address of a page may hold one, and is what was asked for.
        Value::String(s) if s.starts_with("https://") => v.clone(),
        Value::String(s) => cleaned(s).into(),
        Value::Array(a) => a.iter().map(cleaned_all).collect(),
        Value::Object(o) => {
            let fields = o.iter().map(|(k, v)| (k.clone(), cleaned_all(v)));
            Value::Object(fields.collect())
        }
        other => other.clone(),
    }
}

/// `text` as it goes into the file, and its length in characters if it is cut.
fn shortened(text: &str) -> (String, Option<usize>) {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= MAX_TEXT {
        return (text.to_owned(), None);
    }
    let half = MAX_TEXT / 2;
    let part = |c: &[char]| c.iter().collect::<String>();
    let ends = [part(&chars[..half]), part(&chars[chars.len() - half..])];
    (ends.join(" [...] "), Some(chars.len()))
}

/// What a tool gave, often as JSON, cleaned: [`cleaned`] alone would miss an
/// address after an escape such as `\n`.
fn cleaned_result(text: &str) -> Value {
    match serde_json::from_str::<Value>(text) {
        Ok(v) => match cleaned_all(&v) {
            Value::String(s) => cleaned(&s).into(),
            // As the page wrote it, unless something had to go.
            same if same == v => text.into(),
            other => other.to_string().into(),
        },
        Err(_) => cleaned(text).into(),
    }
}

/// The text of a tool's result, as the next request to the model adds it.
pub(super) fn result_text(text: &str) -> String {
    let text = cleaned_result(text);
    shortened(text.as_str().unwrap_or_default()).0
}

fn page_value(ok: bool, text: &str) -> Value {
    if !ok {
        return json!({"status": text});
    }
    let text = cleaned_result(text);
    let (value, length) = shortened(text.as_str().unwrap_or_default());
    json!({"status": "ok", "value": value, "length": length})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::native::EndTool;

    fn message(blocks: Value) -> Value {
        json!({"content": blocks})
    }

    #[test]
    fn a_reply_has_its_words_and_its_call() {
        let input = json!({"url": "https://a.example/b", "pointer": "/c"});
        let v = message(json!([
            {"type": "text", "text": "I read"}, {"type": "text", "text": "the page of a@b.example."},
            {"type": "tool_use", "id": "toolu_1", "name": "read_page", "input": input},
        ]));
        let words = "I read\n\nthe page of [email removed].";
        let call = json!({"name": "read_page", "input": input});
        assert_eq!(said(&v), json!({"words": words, "call": call}));
        assert_eq!(said(&Value::Null), json!({"words": ""}));
    }

    #[test]
    fn the_end_has_the_word_the_reason_the_note_and_other_values() {
        let tools = ToolTable {
            end: EndTool {
                name: "answer".into(),
                choice: "verdict".into(),
                note: Some("next".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let input = json!({"verdict": "yes", "reason": "r", "next": "n", "share": 70});
        let call = json!({"name": "answer", "input": input});
        let end = json!({"word": "yes", "reason": "r", "note": "n", "values": {"share": 70}});
        assert_eq!(end_of(&call, &tools), Some(end));
        let other = json!({"name": "read_page", "input": input});
        assert_eq!(end_of(&other, &tools), None);
        assert_eq!(end_of(&Value::Null, &tools), None);
    }

    #[test]
    fn page_values_are_cleaned_and_cut() {
        let who = format!("\"pay 0x{} or a.b@mail.example\"", "Ab".repeat(20));
        let value = "pay [address removed] or [email removed]";
        let page = json!({"status": "ok", "value": value, "length": null});
        assert_eq!(page_value(true, &who), page);
        assert_eq!(page_value(true, "2500.5")["value"], "2500.5");
        assert_eq!(
            page_value(false, "no such field"),
            json!({"status": "no such field"})
        );
        let long = page_value(true, &"é".repeat(MAX_TEXT + 1));
        assert_eq!(long["length"], MAX_TEXT + 1);
    }

    #[test]
    fn addresses_go_from_json_texts_too() {
        let address = format!("0x{}", "Ab".repeat(20));
        for page in [
            json!(format!("Donate:\n{address}")),
            json!({"to": [format!("tab\t{address}")]}),
        ] {
            let text = page.to_string();
            assert!(!result_text(&text).contains(&address), "{text}");
            assert!(!page_value(true, &text).to_string().contains(&address));
        }
        assert_eq!(
            result_text("{\"b\": 1.10, \"a\": 2}"),
            "{\"b\": 1.10, \"a\": 2}"
        );
        let url = format!("https://a.example/{address}");
        assert_eq!(cleaned_all(&json!({"url": url})), json!({"url": url}));
    }

    #[test]
    fn the_note_is_private() {
        let input = "x\nmemory: \"BASE=\\\"1\\\"\"\nclock.slot: 1";
        let hidden = "x\nmemory: \"[private]\"\nclock.slot: 1";
        assert_eq!(without_note(input, "BASE=\"1\""), hidden);
        assert_eq!(without_note(input, "another"), "x\nclock.slot: 1");
        let end = EndTool {
            note: Some("next".into()),
            ..Default::default()
        };
        let tools = ToolTable {
            end,
            ..Default::default()
        };
        let mut reply = json!({"call": {"input": {"next": "n", "word": "buy"}}});
        hide_note(&mut reply, &tools);
        assert_eq!(
            reply["call"]["input"],
            json!({"next": "[private]", "word": "buy"})
        );
        let mut words = json!({"words": "w"});
        hide_note(&mut words, &tools);
        assert_eq!(words, json!({"words": "w"}));
    }

    #[test]
    fn only_an_accepted_decision_ends_as_one() {
        let end = json!({"word": "buy"});
        let word = |end, void, accepted| ending(end, void, accepted)["word"].clone();
        assert_eq!(word(Some(end.clone()), false, true), "buy");
        assert_eq!(word(Some(end.clone()), true, true), "void");
        assert_eq!(word(None, true, true), "void");
        assert_eq!(word(Some(end), false, false), "failed");
    }
}
