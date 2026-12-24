//! What the agent adds to the run file (`docs/RUN-FILE.md`): the header, and
//! what each request and reply says. The connection logs the commitments, the
//! times and the signed records itself. People read this file and may pass it
//! on, so it holds no key, no HTTP header and nobody's payment address.

use super::native::ToolTable;
use super::request::response_usage;
use super::Run;
use crate::settings::Settings;
use ai_passport::commit::events::EventLog;
use ai_passport::commit::session::Duty;
use ai_passport::session_label::hex0x;
use anyhow::{Context, Result};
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
    pub(super) fn start_run_file(
        &self,
        duty: &Duty,
        dir: &Path,
        input: &str,
        note: Option<&str>,
    ) -> Result<()> {
        let (Some(events), Some(c)) = (self.events(), &self.committed) else {
            return Ok(());
        };
        let aid = std::fs::read(&self.aid_path)
            .with_context(|| format!("reading {}", self.aid_path.display()))?;
        let mut header = json!({
            "format": "guard-run/2",
            "aidHash": self.aid.hash_hex(),
            "aid": serde_json::from_slice::<Value>(&aid)?,
            "chain": format!("eip155:{}", c.committer.chain_id),
            "host": hex0x(&c.committer.operator.address),
            "account": hex0x(&c.committer.account),
            "question": duty.question.to_string(),
            "standIns": stand_ins(self.s, c.committer.chain_id),
        });
        if self.s.guard.run_file_prompt.unwrap_or(false) {
            header["prompt"] = json!(self.system_prompt);
        }
        events.start(&dir.join(RUN_FILE), header);
        let read = json!({"text": input, "note": note, "block": duty.block_number});
        events.log("start", read);
        self.asks_model(0, input);
        Ok(())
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
        let end = end_of(&reply["call"], self.tool_table());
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

    /// The run ended: `end` of the last reply, unless that one is void.
    pub(super) fn ended(&self, end: Option<Value>, void: bool) {
        let Some(events) = self.events() else { return };
        let end = end.filter(|_| !void);
        events.log("end", end.unwrap_or_else(|| json!({"word": "void"})));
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

/// The text of a tool's result, as the next request to the model adds it.
pub(super) fn result_text(text: &str) -> String {
    shortened(&cleaned(text)).0
}

fn page_value(ok: bool, text: &str) -> Value {
    if !ok {
        return json!({"status": text});
    }
    let text = match serde_json::from_str(text) {
        Ok(Value::String(text)) => cleaned(&text),
        _ => cleaned(text),
    };
    let (value, length) = shortened(&text);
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
}
