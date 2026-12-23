//! The model request shape and the presentation's disclosure (GUARD action
//! envelope v1.1, rules 2 and 3), checked on the bytes the presentation
//! actually discloses, i.e. on what the attester will see.

use super::aid::AidModel;
use ai_passport::http_response::response_body;
use ai_passport::PresentationSummary;
use serde_json::Value;
use std::ops::Range;

/// Which chat API the request follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiShape {
    /// `/v1/messages`: `system` top-level field.
    Anthropic,
    /// `/v1/chat/completions`: one leading `system` message.
    OpenAi,
}

/// Top-level keys a GUARD request may carry (`stream` only as `false`).
pub const ALLOWED_KEYS: &[&str] = &[
    "model",
    "system",
    "messages",
    "max_tokens",
    "temperature",
    "stream",
];

/// The text of a message `content`: a string, or a single text block.
fn content_text(c: &Value) -> Option<&str> {
    match c {
        Value::String(s) => Some(s),
        Value::Array(b) if b.len() == 1 && b[0]["type"] == "text" => b[0]["text"].as_str(),
        _ => None,
    }
}

/// Top-level keys a native tool-call request carries besides [`ALLOWED_KEYS`], each exactly as
/// the AID gives it.
pub const NATIVE_KEYS: &[&str] = &["tools", "tool_choice", "thinking"];

/// Whether message `m` carries `text`: its text, or, for native tool calls, the JSON of its
/// content blocks.
fn carries(m: &Value, text: &str, native: bool) -> bool {
    match native {
        true => serde_json::from_str::<Value>(text).is_ok_and(|v| v == m["content"]),
        false => content_text(&m["content"]) == Some(text),
    }
}

/// Violations of rule 2 by a request body, given the AID's model section and
/// the exact system prompt and user message the agent meant to send.
#[cfg(test)]
pub fn request_shape_problems(
    body: &Value,
    shape: ApiShape,
    model: &AidModel,
    system: &str,
    user: &str,
) -> Vec<String> {
    conversation_shape_problems(body, shape, model, system, &[("user", user)])
}

/// As [`request_shape_problems`] for a trace v2 loop step: after the
/// system prompt, exactly the `expected` `(role, text)` messages (the
/// append-only conversation: user, assistant, user GUARD-RESULT, ...).
pub fn conversation_shape_problems(
    body: &Value,
    shape: ApiShape,
    model: &AidModel,
    system: &str,
    expected: &[(&str, &str)],
) -> Vec<String> {
    let mut p = Vec::new();
    let Some(obj) = body.as_object() else {
        return vec!["request body is not a JSON object".into()];
    };
    let native = model.native.as_ref();
    for k in obj.keys() {
        let allowed = ALLOWED_KEYS.contains(&k.as_str())
            || (native.is_some() && NATIVE_KEYS.contains(&k.as_str()));
        if !allowed {
            p.push(format!("request has disallowed top-level key '{k}'"));
        }
    }
    if let Some(n) = native {
        let want = [&n.tools, &n.tool_choice, &n.thinking];
        for (k, v) in NATIVE_KEYS.iter().zip(want) {
            if obj.get(*k) != Some(v) {
                p.push(format!("request `{k}` is not the AID's"));
            }
        }
    }
    if obj.get("stream").is_some_and(|s| s != &Value::Bool(false)) {
        p.push("request has stream other than false".into());
    }
    if obj.get("model").and_then(Value::as_str) != Some(model.model.as_str()) {
        p.push(format!(
            "request model is not aid.model.model '{}'",
            model.model
        ));
    }
    let temp = obj.get("temperature").and_then(Value::as_f64);
    if temp.is_none() || temp != model.temperature.as_f64() {
        p.push(format!(
            "request temperature {:?} is not aid.model.temperature {}",
            obj.get("temperature"),
            model.temperature
        ));
    }
    if obj.get("max_tokens").and_then(Value::as_u64) != Some(model.max_tokens as u64) {
        p.push(format!(
            "request max_tokens {:?} is not aid.model.maxTokens {}",
            obj.get("max_tokens"),
            model.max_tokens
        ));
    }
    let msgs = obj
        .get("messages")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let user_msgs = match shape {
        ApiShape::Anthropic => {
            if obj.get("system").and_then(Value::as_str) != Some(system) {
                p.push("request `system` is not the AID's system prompt".into());
            }
            msgs
        }
        ApiShape::OpenAi => {
            if obj.contains_key("system") {
                p.push("OpenAI-shaped request must not have a top-level `system`".into());
            }
            match msgs.split_first() {
                Some((first, rest))
                    if first["role"] == "system"
                        && content_text(&first["content"]) == Some(system) =>
                {
                    rest
                }
                _ => {
                    p.push("first message is not the AID's system prompt (role system)".into());
                    msgs
                }
            }
        }
    };
    match (user_msgs, expected) {
        ([m], [(_, user)]) if m["role"] == "user" => {
            if !carries(m, user, native.is_some()) {
                p.push("the user message is not the one the agent built".into());
            }
        }
        (_, [_]) => p.push(format!(
            "request must carry exactly one user message after the system prompt, got {} message(s)",
            user_msgs.len()
        )),
        (msgs, exp) if msgs.len() == exp.len() => {
            for (i, (m, (role, text))) in msgs.iter().zip(exp).enumerate() {
                if m["role"] != *role || !carries(m, text, native.is_some()) {
                    p.push(format!(
                        "message {i} is not the {role} message of the conversation the agent built"
                    ));
                }
            }
        }
        (msgs, exp) => p.push(format!(
            "request must carry the {} messages of the conversation, got {}",
            exp.len(),
            msgs.len()
        )),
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

/// Check a presentation of one GUARD model call: rule 3 (only the auth header
/// value undisclosed) and rule 2 (exactly one request, of the right shape, and
/// exactly one response).
pub fn presentation_problems(
    s: &PresentationSummary,
    auth_headers: &[&str],
    path: &str,
    shape: ApiShape,
    model: &AidModel,
    system: &str,
    user: &str,
) -> Vec<String> {
    // Native: the first message is one text block.
    let blocks = serde_json::json!([{"text": user, "type": "text"}]).to_string();
    let user = if model.native.is_some() {
        &blocks
    } else {
        user
    };
    conversation_presentation_problems(
        s,
        auth_headers,
        path,
        shape,
        model,
        system,
        &[("user", user)],
    )
}

/// As [`presentation_problems`] for a request carrying the conversation
/// `expected` (trace v2 loop steps).
pub fn conversation_presentation_problems(
    s: &PresentationSummary,
    auth_headers: &[&str],
    path: &str,
    shape: ApiShape,
    model: &AidModel,
    system: &str,
    expected: &[(&str, &str)],
) -> Vec<String> {
    let mut p = Vec::new();
    if !undisclosed(&s.recv_disclosed, s.recv.len()).is_empty() {
        p.push("the response is not fully disclosed".into());
    }
    if let Err(e) = response_body(&s.recv) {
        p.push(format!(
            "the session must hold exactly one well-formed response: {e:#}"
        ));
    }
    let hidden = undisclosed(&s.sent_disclosed, s.sent.len());
    let head_end = find(&s.sent, b"\r\n\r\n").map(|i| i + 4);
    match (hidden.as_slice(), head_end) {
        ([r], Some(end)) if r.end <= end => {
            let line_start = s.sent[..r.start]
                .windows(2)
                .rposition(|w| w == b"\r\n")
                .map_or(0, |i| i + 2);
            let prefix = String::from_utf8_lossy(&s.sent[line_start..r.start]);
            let name = prefix.trim_end().trim_end_matches(':');
            let ok_name = prefix.trim_end().ends_with(':')
                && auth_headers.iter().any(|h| name.eq_ignore_ascii_case(h));
            if !ok_name || !s.sent[r.end..].starts_with(b"\r\n") {
                p.push(format!(
                    "the undisclosed request bytes {r:?} are not exactly an auth header value"
                ));
            }
        }
        _ => p.push(format!(
            "the request must hide exactly one range (the auth header value), hides {hidden:?}"
        )),
    }
    let Some(end) = head_end else {
        p.push("request has no header terminator".into());
        return p;
    };
    let head = String::from_utf8_lossy(&s.sent[..end]);
    let body = &s.sent[end..];
    if !head.starts_with(&format!("POST {path} HTTP/1.1\r\n")) {
        p.push(format!("request line is not POST {path} HTTP/1.1"));
    }
    let content_length = head.split("\r\n").find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<usize>().ok())?
    });
    if content_length != Some(body.len()) {
        p.push(format!(
            "content-length {content_length:?} != {} body bytes: the session must hold exactly one request",
            body.len()
        ));
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(v) => p.extend(conversation_shape_problems(
            &v, shape, model, system, expected,
        )),
        Err(e) => p.push(format!("request body is not JSON: {e}")),
    }
    p
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    fn model() -> AidModel {
        serde_json::from_value(json!({"server": "s", "path": "/v1/messages", "model": "m", "temperature": 0, "maxTokens": 512})).unwrap()
    }

    fn anthropic() -> Value {
        json!({"model": "m", "max_tokens": 512, "temperature": 0, "stream": false, "system": "SYS",
               "messages": [{"role": "user", "content": "U"}]})
    }

    #[test]
    fn accepts_the_anthropic_shape() {
        let m = model();
        assert!(
            request_shape_problems(&anthropic(), ApiShape::Anthropic, &m, "SYS", "U").is_empty()
        );
        let mut b = anthropic();
        b.as_object_mut().unwrap().remove("stream");
        b["messages"][0]["content"] = json!([{"type": "text", "text": "U"}]);
        assert!(request_shape_problems(&b, ApiShape::Anthropic, &m, "SYS", "U").is_empty());
    }

    #[test]
    fn rejects_deviations() {
        let m = model();
        let bad = |f: &dyn Fn(&mut Value)| {
            let mut b = anthropic();
            f(&mut b);
            !request_shape_problems(&b, ApiShape::Anthropic, &m, "SYS", "U").is_empty()
        };
        assert!(bad(&|b| b["tools"] = json!([])));
        assert!(bad(&|b| b["top_p"] = json!(1)));
        assert!(bad(&|b| b["stream"] = json!(true)));
        assert!(bad(&|b| b["temperature"] = json!(0.5)));
        assert!(bad(&|b| {
            b.as_object_mut().unwrap().remove("temperature");
        }));
        assert!(bad(&|b| b["max_tokens"] = json!(513)));
        assert!(bad(&|b| b["system"] = json!("other")));
        assert!(bad(&|b| b["model"] = json!("x")));
        assert!(bad(&|b| b["messages"]
            .as_array_mut()
            .unwrap()
            .push(json!({"role": "assistant", "content": "a"}))));
        assert!(bad(&|b| b["messages"][0]["role"] = json!("system")));
        assert!(bad(
            &|b| b["messages"][0]["content"] =
                json!([{"type": "text", "text": "U"}, {"type": "text", "text": "V"}])
        ));
    }

    #[test]
    fn openai_shape() {
        let m = model();
        let b = json!({"model": "m", "max_tokens": 512, "temperature": 0,
            "messages": [{"role": "system", "content": "SYS"}, {"role": "user", "content": "U"}]});
        assert!(request_shape_problems(&b, ApiShape::OpenAi, &m, "SYS", "U").is_empty());
        let mut two_sys = b.clone();
        two_sys["messages"]
            .as_array_mut()
            .unwrap()
            .insert(1, json!({"role": "system", "content": "SYS"}));
        assert!(!request_shape_problems(&two_sys, ApiShape::OpenAi, &m, "SYS", "U").is_empty());
        let mut dev = b.clone();
        dev["messages"][0]["role"] = json!("developer");
        assert!(!request_shape_problems(&dev, ApiShape::OpenAi, &m, "SYS", "U").is_empty());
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
        let body = anthropic().to_string();
        let sent = format!(
            "POST /v1/messages HTTP/1.1\r\nhost: s\r\nx-api-key: secret\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let at = sent.find("secret").unwrap();
        let m = model();
        let check = |s: &PresentationSummary| {
            presentation_problems(
                s,
                &["x-api-key"],
                "/v1/messages",
                ApiShape::Anthropic,
                &m,
                "SYS",
                "U",
            )
        };
        assert_eq!(check(&summary(&sent, at..at + 6)), Vec::<String>::new());
        // Hiding a different header, or a part of the body, is rejected.
        let host = sent.find("host: s").unwrap() + 6;
        assert!(!check(&summary(&sent, host..host + 1)).is_empty());
        let b = sent.find("\"SYS\"").unwrap();
        assert!(!check(&summary(&sent, b..b + 3)).is_empty());
        // A second request in the session is rejected.
        let twice = format!("{sent}{sent}");
        assert!(!check(&summary(&twice, at..at + 6)).is_empty());
        // A chunked response is accepted, a truncated or a second one rejected.
        let respond = |recv: &str| {
            let mut s = summary(&sent, at..at + 6);
            s.recv = recv.as_bytes().to_vec();
            s.recv_disclosed = std::iter::once(0..recv.len()).collect();
            check(&s)
        };
        let chunked = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert_eq!(respond(chunked), Vec::<String>::new());
        assert!(!respond(chunked.trim_end()).is_empty());
        assert!(!respond(&chunked.repeat(2)).is_empty());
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
