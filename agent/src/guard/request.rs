//! The model request and what its presentation discloses (GUARD action
//! envelope v1.1, rules 2 and 3), checked on the bytes that the presentation
//! discloses, i.e. on what a verifier sees.

use super::aid::{Model, MODEL_PATH};
use ai_passport::fetch::dechunk;
use ai_passport::http_response::response_body;
use ai_passport::PresentationSummary;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::ops::Range;

/// Top-level keys that a request may carry (`stream` only as `false`), besides
/// the AID's `tools`, `tool_choice` and `thinking`.
const KEYS: [&str; 6] = [
    "model",
    "system",
    "messages",
    "max_tokens",
    "temperature",
    "stream",
];

/// The request that the agent meant to send.
#[derive(Clone, Copy)]
pub struct Expected<'a> {
    /// The headers with the API key.
    pub auth_headers: &'a [&'static str],
    pub model: &'a Model,
    pub system: &'a str,
    /// Role and content of each message.
    pub messages: &'a [(&'static str, Value)],
}

impl Expected<'_> {
    /// What differs in a presentation: only the value of an auth header may be
    /// hidden (rule 3), and it must show exactly one request, this one, and
    /// exactly one response (rule 2).
    pub fn problems(&self, s: &PresentationSummary) -> Vec<String> {
        let mut p = Vec::new();
        if !undisclosed(&s.recv_disclosed, s.recv.len()).is_empty() {
            p.push("the response is not fully disclosed".into());
        }
        if let Err(e) = response_body(&s.recv) {
            p.push(format!(
                "the session must hold exactly one well-formed response: {e:#}"
            ));
        }
        let head_end = find(&s.sent, b"\r\n\r\n").map(|i| i + 4);
        p.extend(self.hidden_problem(s, head_end));
        let Some(end) = head_end else {
            p.push("request has no header terminator".into());
            return p;
        };
        let (head, body) = s.sent.split_at(end);
        p.extend(head_problems(&String::from_utf8_lossy(head), body.len()));
        match serde_json::from_slice::<Value>(body) {
            Ok(body) => p.extend(self.body_problems(&body)),
            Err(e) => p.push(format!("request body is not JSON: {e}")),
        }
        p
    }

    fn hidden_problem(&self, s: &PresentationSummary, head_end: Option<usize>) -> Option<String> {
        let hidden = undisclosed(&s.sent_disclosed, s.sent.len());
        let ([r], Some(end)) = (&hidden[..], head_end) else {
            return Some(format!(
                "the request must hide exactly one range (the auth header value), hides {hidden:?}"
            ));
        };
        let line_start = s.sent[..r.start].windows(2).rposition(|w| w == b"\r\n");
        let line = String::from_utf8_lossy(&s.sent[line_start.map_or(0, |i| i + 2)..r.start]);
        let auth = line.trim_end().strip_suffix(':').is_some_and(|name| {
            self.auth_headers
                .iter()
                .any(|h| name.eq_ignore_ascii_case(h))
        });
        let whole = r.end <= end && s.sent[r.end..].starts_with(b"\r\n");
        (!auth || !whole).then(|| {
            format!("the undisclosed request bytes {r:?} are not exactly an auth header value")
        })
    }

    fn body_problems(&self, body: &Value) -> Vec<String> {
        let Some(object) = body.as_object() else {
            return vec!["request body is not a JSON object".into()];
        };
        let mut p = Vec::new();
        let native = &self.model.native;
        let pinned = [
            ("tools", &native.tools),
            ("tool_choice", &native.tool_choice),
            ("thinking", &native.thinking),
        ];
        for key in object.keys() {
            if !KEYS.contains(&&**key) && !pinned.iter().any(|(k, _)| k == key) {
                p.push(format!("request has disallowed top-level key '{key}'"));
            }
        }
        for (key, value) in pinned {
            if object.get(key) != Some(value) {
                p.push(format!("request `{key}` is not the AID's"));
            }
        }
        if object.get("stream").is_some_and(|s| *s != json!(false)) {
            p.push("request has stream other than false".into());
        }
        if body["model"] != *self.model.model {
            p.push(format!("request model is not '{}'", self.model.model));
        }
        let temperature = body["temperature"].as_f64();
        if temperature.is_none() || temperature != self.model.temperature.as_f64() {
            p.push(format!(
                "request temperature {} is not {}",
                body["temperature"], self.model.temperature
            ));
        }
        if body["max_tokens"] != self.model.max_tokens {
            p.push(format!(
                "request max_tokens {} is not {}",
                body["max_tokens"], self.model.max_tokens
            ));
        }
        if body["system"] != *self.system {
            p.push("request `system` is not the AID's system prompt".into());
        }
        p.extend(self.message_problem(&body["messages"]));
        p
    }

    fn message_problem(&self, sent: &Value) -> Option<String> {
        let sent = sent.as_array().map_or(&[][..], Vec::as_slice);
        let meant = self.messages;
        let same = |(s, (role, content)): (&Value, &(&str, Value))| {
            s["role"] == **role && s["content"] == *content
        };
        if sent.len() != meant.len() {
            return Some(format!(
                "request has {} messages, not the {} of the conversation",
                sent.len(),
                meant.len()
            ));
        }
        let at = sent.iter().zip(meant).position(|pair| !same(pair))?;
        Some(format!("message {at} is not the one the agent sent"))
    }
}

fn head_problems(head: &str, body_len: usize) -> Vec<String> {
    let mut p = Vec::new();
    let line = format!("POST {MODEL_PATH} HTTP/1.1");
    if !head.starts_with(&format!("{line}\r\n")) {
        p.push(format!("request line is not {line}"));
    }
    let length = head.split("\r\n").find_map(|l| {
        let (k, v) = l.split_once(':')?;
        let length = k.eq_ignore_ascii_case("content-length").then_some(v)?;
        length.trim().parse::<usize>().ok()
    });
    if length != Some(body_len) {
        p.push(format!(
            "content-length {length:?} != {body_len} body bytes: the session must hold exactly one request"
        ));
    }
    p
}

/// Complement of `disclosed` within `0..len`.
fn undisclosed(disclosed: &[Range<usize>], len: usize) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut at = 0;
    let mut ranges = disclosed.to_vec();
    ranges.sort_by_key(|r| r.start);
    for r in ranges {
        if r.start > at {
            out.push(at..r.start.min(len));
        }
        at = at.max(r.end);
    }
    if at < len {
        out.push(at..len);
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The API's `usage` object from the disclosed response bytes, if it has one.
pub fn response_usage(recv: &[u8]) -> Option<Value> {
    let body = response_body(recv).ok()?;
    let mut response: Value = serde_json::from_slice(&body).ok()?;
    let usage = response.get_mut("usage")?.take();
    usage.is_object().then_some(usage)
}

/// The body of an HTTP message: after the first `\r\n\r\n`, de-chunked if
/// the head says `transfer-encoding: chunked`.
pub fn http_body(msg: &[u8]) -> Result<Vec<u8>> {
    let end = find(msg, b"\r\n\r\n").context("HTTP message has no head")? + 4;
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::guard::aid::{tests::TRADING, Aid};

    fn body(model: &Model) -> Value {
        json!({"model": model.model, "max_tokens": model.max_tokens, "temperature": model.temperature,
            "tools": model.native.tools, "tool_choice": model.native.tool_choice,
            "thinking": model.native.thinking, "stream": false, "system": "SYS",
            "messages": [{"role": "user", "content": [{"type": "text", "text": "U"}]}]})
    }

    fn check<T>(f: impl FnOnce(Expected<'_>) -> T) -> T {
        let model = Aid::parse(TRADING).unwrap().model;
        f(Expected {
            auth_headers: &["x-api-key"],
            model: &model,
            system: "SYS",
            messages: &[("user", json!([{"text": "U", "type": "text"}]))],
        })
    }

    #[test]
    fn deviations_are_problems() {
        check(|e| {
            let whole = body(e.model);
            assert_eq!(e.body_problems(&whole), Vec::<String>::new());
            let mut no_stream = whole.clone();
            no_stream.as_object_mut().unwrap().remove("stream");
            assert_eq!(e.body_problems(&no_stream), Vec::<String>::new());
            let turn = json!({"role": "assistant", "content": "a"});
            for (at, value) in [
                ("/tools", json!([])),
                ("/tool_choice", json!({"type": "none"})),
                ("/thinking", json!({"type": "other"})),
                ("/stream", json!(true)),
                ("/temperature", json!(0.625)),
                ("/max_tokens", json!(5)),
                ("/system", json!("other")),
                ("/model", json!("x")),
                ("/messages", json!([whole["messages"][0], turn])),
                ("/messages", json!([])),
                ("/messages/0/role", json!("system")),
                ("/messages/0/content", json!("U")),
            ] {
                let mut bad = whole.clone();
                *bad.pointer_mut(at).unwrap() = value;
                assert_eq!(e.body_problems(&bad).len(), 1, "{at}");
            }
            let mut more = whole.clone();
            more["top_p"] = json!(1);
            assert_eq!(e.body_problems(&more).len(), 1);
        });
    }

    pub(crate) fn summary(sent: &str, hidden: Range<usize>) -> PresentationSummary {
        let mut bytes = sent.as_bytes().to_vec();
        bytes[hidden.clone()].fill(0);
        PresentationSummary {
            guard_sessions: vec![],
            guard_steps: vec![],
            attestation_hash: [0; 32],
            client_random: None,
            handshake: None,
            notary_key: vec![],
            signature_alg: String::new(),
            server_name: "s".into(),
            time: 0,
            sent: bytes,
            recv: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            sent_disclosed: [0..hidden.start, hidden.end..sent.len()]
                .into_iter()
                .filter(|r| !r.is_empty())
                .collect(),
            recv_disclosed: std::iter::once(0..19).collect(),
        }
    }

    #[test]
    fn presentation_disclosure() {
        check(|e| {
            let body = body(e.model).to_string();
            let sent = format!(
                "POST /v1/messages HTTP/1.1\r\nhost: s\r\nx-api-key: secret\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            let at = sent.find("secret").unwrap();
            let key = at..at + 6;
            let good = e.problems(&summary(&sent, key.clone()));
            assert_eq!(good, Vec::<String>::new());
            // Hiding a different header, or a part of the body, is rejected.
            let host = sent.find("host: s").unwrap() + 6;
            assert!(!e.problems(&summary(&sent, host..host + 1)).is_empty());
            let b = sent.find("\"SYS\"").unwrap();
            assert!(!e.problems(&summary(&sent, b..b + 3)).is_empty());
            // A second request in the session is rejected.
            let twice = format!("{sent}{sent}");
            assert!(!e.problems(&summary(&twice, key.clone())).is_empty());
            // A chunked response is accepted, a truncated or a second one rejected.
            let respond = |recv: &str| {
                let mut s = summary(&sent, key.clone());
                s.recv = recv.as_bytes().to_vec();
                s.recv_disclosed = std::iter::once(0..recv.len()).collect();
                e.problems(&s)
            };
            let chunked =
                "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
            assert_eq!(respond(chunked), Vec::<String>::new());
            assert!(!respond(chunked.trim_end()).is_empty());
            assert!(!respond(&chunked.repeat(2)).is_empty());
        });
    }

    #[test]
    fn bodies() {
        let body = |msg: &str| String::from_utf8(http_body(msg.as_bytes()).unwrap()).unwrap();
        assert_eq!(body("POST / HTTP/1.1\r\nA: b\r\n\r\n{}"), "{}");
        let chunks = "3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        let chunked = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{chunks}");
        assert_eq!(body(&chunked), "abcde");
        assert!(http_body(b"HTTP/1.1 200 OK\r\n").is_err());
    }

    #[test]
    fn usage_of_a_response() {
        let recv = |body: &str| format!("HTTP/1.1 200 OK\r\na: b\r\n\r\n{body}").into_bytes();
        let usage = json!({"input_tokens": 3017, "output_tokens": 412, "service_tier": "standard"});
        let body = json!({"type": "message", "usage": usage}).to_string();
        assert_eq!(response_usage(&recv(&body)), Some(usage.clone()));
        let (a, b) = body.split_at(body.len() / 2);
        let chunked = format!(
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
            a.len(),
            b.len()
        );
        assert_eq!(response_usage(chunked.as_bytes()), Some(usage));
        for none in ["{}", r#"{"usage":null}"#, "[]", "5\r\nhello"] {
            assert_eq!(response_usage(&recv(none)), None, "{none}");
        }
        assert_eq!(response_usage(b"HTTP/1.1 200 OK\r\n"), None);
    }
}
