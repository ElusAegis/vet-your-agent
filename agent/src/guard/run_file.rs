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
use regex::{Captures, Regex};
use serde_json::{json, Map, Value};
use std::path::Path;
use std::sync::LazyLock;

pub const RUN_FILE: &str = "run.jsonl";
/// The longest text of a page in the file; a longer one is cut in the middle.
const MAX_TEXT: usize = 4000;

impl Run<'_> {
    /// The run file, if the AID has committed sessions.
    pub(super) fn events(&self) -> Option<&EventLog> {
        self.committed.as_ref().map(|c| &c.committer.events)
    }

    /// Starts the file of `duty` in `dir`, with what the agent read before its
    /// first request. `keeps_note`: whether the agent has a note at all.
    ///
    /// A private AID gets a file only with `run_file_private`, since its tools,
    /// notebook and pages are as private as its prompt.
    pub(super) fn start_run_file(
        &self,
        duty: &Duty,
        dir: &Path,
        input: &str,
        note: &str,
        keeps_note: bool,
    ) {
        let (Some(events), Some(c)) = (self.events(), &self.committed) else {
            return;
        };
        if !writes_file(&self.aid.raw, self.private()) {
            return;
        }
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
        } else {
            input = without_note(&input, note);
        }
        let key = std::env::var("MODEL_API_KEY").unwrap_or_default();
        events.start(&dir.join(RUN_FILE), &key, header);
        let hides = !note.is_empty() && !self.private();
        let note = keeps_note.then_some(if hides { PRIVATE } else { note });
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

    /// The request of `step` tells the model what a tool gave.
    pub(super) fn tells_model(&self, step: u32, result: &str) {
        let Some(events) = self.events() else { return };
        let (text, _) = shortened(&cleaned(&events.without_key(result)));
        self.asks_model(step, &text);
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
        events.log_step("reply", step, page_value(ok, &events.without_key(text)));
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

    /// The run ended: `end` of the last reply, unless the run is `void` or the
    /// agent's own checks refuse it.
    pub(super) fn ended(&self, end: Option<Value>, void: Option<&str>, accepted: bool) {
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

/// Why a run is void. The agent's log has more, but may quote the reply.
pub(super) const NO_DECISION: &str = "the last reply is no valid decision";
pub(super) const NO_ROOM: &str = "no step was left for the next call";

fn ending(end: Option<Value>, void: Option<&str>, accepted: bool) -> Value {
    match end {
        _ if !accepted => {
            json!({"word": "failed", "error": "the agent's own checks refused the run"})
        }
        Some(end) if void.is_none() => end,
        _ => json!({"word": "void", "error": void.unwrap_or(NO_DECISION)}),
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
///
/// Its word is the argument that chooses the action. If every answer makes the
/// same call, it is the one text that goes into the call as a hash, such as the
/// verdict of a DAO's reviewer, or else the name of the tool.
fn end_of(call: &Value, tools: &ToolTable) -> Option<Value> {
    let input = call["input"].as_object()?;
    if call["name"] != tools.end.name.as_str() {
        return None;
    }
    let chosen = match (tools.end.choice.as_str(), tools.end.hashes.as_slice()) {
        ("", [text]) => Some(text.as_str()),
        ("", _) => None,
        (choice, _) => Some(choice),
    };
    let word = match chosen {
        Some(arg) => input.get(arg)?.clone(),
        None => json!(tools.end.name),
    };
    let mut end = json!({"word": word});
    let mut values = Map::new();
    for (name, value) in input
        .iter()
        .filter(|(name, _)| Some(name.as_str()) != chosen)
    {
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
    if note.is_empty() {
        return input.to_owned();
    }
    let line = |note: &str| format!("\nmemory: {}\n", json!(note));
    let hidden = input.replacen(&line(note), &line(PRIVATE), 1);
    // Not written as expected: then no line that names it.
    let kept = |l: &&str| !l.starts_with("memory:");
    match hidden == input {
        true => input.lines().filter(kept).collect::<Vec<_>>().join("\n"),
        false => hidden,
    }
}

/// Whether a run of `aid` may have a run file; `private`: `run_file_private`.
fn writes_file(aid: &Value, private: bool) -> bool {
    private || aid.get("private").is_none()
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

/// What [`cleaned`] looks for: a web address, a payment address, an email.
/// The last two also behind a JSON escape such as `\n`.
static FOUND: LazyLock<Regex> = LazyLock::new(|| {
    let web = r#"(?P<web>https?:(?://|\\/\\/)(?:[^\s"'<>\\]|\\/)+)"#;
    let pay = r"(?P<pay>0x[0-9a-fA-F]{40}\b)";
    let email = r"(?P<escape>\\[nrt])?[\w.+-]{1,64}(?:@|\\u0040)[\w-]+(?:\.[\w-]+)+";
    Regex::new(&format!("{web}|{pay}|{email}")).expect("a valid pattern")
});

/// `text`, often JSON, without payment addresses and emails: it comes from
/// somebody else's page, and people read this file. Web addresses stay.
fn cleaned(text: &str) -> String {
    let instead = |c: &Captures| match (c.name("web"), c.name("pay"), c.name("escape")) {
        (Some(web), ..) => web.as_str().to_owned(),
        (_, Some(_), _) => "[address removed]".into(),
        (.., escape) => format!("{}[email removed]", escape.map_or("", |e| e.as_str())),
    };
    FOUND.replace_all(text, instead).into_owned()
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

fn page_value(ok: bool, text: &str) -> Value {
    if !ok {
        return json!({"status": text});
    }
    // A JSON string without its quotes.
    let text = serde_json::from_str(text).unwrap_or_else(|_| text.to_owned());
    let (value, length) = shortened(&cleaned(&text));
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
    fn an_answer_that_always_makes_the_same_call_has_a_word_too() {
        let aid = super::super::aid::Aid::parse(guard_aid::examples::DAO).unwrap();
        let mut tools = aid.doc.session.unwrap().tools;
        let call = json!({"name": "answer", "input": {"verdict": "unclear", "share": 70}});
        let end = json!({"word": "unclear", "values": {"share": 70}});
        assert_eq!(end_of(&call, &tools), Some(end));
        let empty = json!({"name": "answer", "input": {}});
        assert_eq!(end_of(&empty, &tools), None);

        tools.end.hashes.push("share".into());
        let end = json!({"word": "answer", "values": {"verdict": "unclear", "share": 70}});
        assert_eq!(end_of(&call, &tools), Some(end));
        tools.end.hashes.clear();
        let call = json!({"name": "answer", "input": {"share": 70}});
        let end = json!({"word": "answer", "values": {"share": 70}});
        assert_eq!(end_of(&call, &tools), Some(end));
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
            json!({&address: 5}),
            json!({"d": format!("https://a.example {address}")}),
            json!(json!([format!("\n{address}\nme@a.example")]).to_string()),
        ] {
            let text = page.to_string();
            assert!(!cleaned(&text).contains(&address), "{text}");
            let value = page_value(true, &text).to_string();
            assert!(
                !value.contains(&address) && !value.contains("me@"),
                "{value}"
            );
            serde_json::from_str::<Value>(&cleaned(&text)).unwrap();
        }
        assert_eq!(cleaned("\"me\\u0040a.example\""), "\"[email removed]\"");
        let hash = format!("0x{}", "ab".repeat(32));
        let url = format!("https://a.example/{address}?q=a@b.example");
        let slashes = url.replace('/', "\\/");
        for same in ["{\"b\": 1.10, \"a\": 2}", &hash, &url, &slashes] {
            assert_eq!(cleaned(same), same);
        }
    }

    #[test]
    fn a_page_of_many_strings_costs_no_time() {
        let page = json!(vec![""; 20_000]).to_string();
        let start = std::time::Instant::now();
        page_value(true, &page);
        assert!(start.elapsed().as_secs() < 2);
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
    fn a_private_aid_needs_the_switch() {
        let (open, secret) = (json!({}), json!({"private": {"salt": "0x5a"}}));
        assert!(writes_file(&open, false));
        assert!(!writes_file(&secret, false));
        assert!(writes_file(&secret, true));
    }

    #[test]
    fn only_an_accepted_decision_ends_as_one() {
        let end = json!({"word": "buy"});
        let word = |end, void, accepted| ending(end, void, accepted)["word"].clone();
        assert_eq!(word(Some(end.clone()), None, true), "buy");
        assert_eq!(word(Some(end.clone()), Some(NO_ROOM), true), "void");
        assert_eq!(word(None, None, true), "void");
        assert_eq!(word(Some(end), None, false), "failed");
    }
}
