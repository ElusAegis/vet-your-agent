//! Native tool calls (guard `docs/TOOL-CALLS.md`): the stand-in answers a request that carries
//! `tools` with `tool_use` blocks, as Claude does.
//!
//! It reuses the guard-block stand-in: the native conversation is turned into the text form that
//! [`crate::guard::guard_reply`] reads (neutral labels back to GUARD labels, each `tool_result`
//! into a `GUARD-RESULT` message, the native prompt's plain lines into `GUARD-FETCH` and
//! `GUARD-TOOL` lines), and its reply block is turned into one `tool_use` block.

use serde_json::{json, Value};

/// Keys a native request may carry.
const KEYS: &[&str] = &[
    "model",
    "system",
    "messages",
    "max_tokens",
    "temperature",
    "stream",
    "metadata",
    "tools",
    "tool_choice",
    "thinking",
];

/// True if the request is for native tool calls.
pub fn is_native(req: &Value) -> bool {
    req.get("tools").is_some()
}

/// The system prompt and the conversation in the guard-block text form; an error for a request
/// that does not have the native shape.
pub fn legacy(req: &Value) -> Result<(String, Vec<String>), String> {
    let obj = req.as_object().ok_or("request body is not a JSON object")?;
    if let Some(k) = obj.keys().find(|k| !KEYS.contains(&k.as_str())) {
        return Err(format!(
            "native request: top-level key '{k}' is not allowed"
        ));
    }
    let msgs = req["messages"]
        .as_array()
        .ok_or("native request: no messages")?;
    let mut conv = Vec::new();
    for (i, m) in msgs.iter().enumerate() {
        let want = if i % 2 == 0 { "user" } else { "assistant" };
        if m["role"] != want {
            return Err(format!("native request: message {i} is not {want}"));
        }
        let blocks = m["content"]
            .as_array()
            .ok_or_else(|| format!("native request: message {i} content is not blocks"))?;
        conv.push(match (i, want) {
            (0, _) => guard_labels(first_text(blocks)?),
            (_, "assistant") => assistant_text(blocks),
            _ => result_text(blocks)?,
        });
    }
    if conv.len() % 2 == 0 {
        return Err("native request: the last message is not the user's".into());
    }
    let system = req["system"].as_str().unwrap_or_default();
    Ok((rules(system, &req["tools"]), conv))
}

fn first_text(blocks: &[Value]) -> Result<&str, String> {
    match blocks {
        [b] if b["type"] == "text" => b["text"].as_str().ok_or("no text".into()),
        _ => Err("native request: the first message is not one text block".into()),
    }
}

fn guard_labels(text: &str) -> String {
    text.replacen("Slot context: ", "GUARD-CONTEXT ", 1)
        .replacen("Memory and readings:", "GUARD-TRACE-BEGIN v1", 1)
        .replacen("End of readings.", "GUARD-TRACE-END", 1)
}

/// A reply's call as the guard block that asked for it (only their number matters here).
fn assistant_text(blocks: &[Value]) -> String {
    blocks
        .iter()
        .filter(|b| b["type"] == "tool_use")
        .map(|b| format!("```guard-call\n{}\n```", b["input"]))
        .collect()
}

fn result_text(blocks: &[Value]) -> Result<String, String> {
    let result = blocks
        .iter()
        .find(|b| b["type"] == "tool_result")
        .ok_or("native request: a user message without a tool_result")?;
    let ok = result["is_error"] != true;
    let text = result["content"].as_str().unwrap_or_default();
    let status = if ok { "ok" } else { "error" };
    Ok(format!(
        "GUARD-RESULT step=0 kind=native name=native status={status}\n{text}\nGUARD-RESULT-END"
    ))
}

/// The native prompt's `Allowed hosts:` line as a `GUARD-FETCH` line, and every local tool of
/// `tools` as a `GUARD-TOOL` line, after the prompt.
fn rules(system: &str, tools: &Value) -> String {
    let mut out = system.to_owned();
    if let Some(hosts) = system
        .lines()
        .find_map(|l| l.trim().strip_prefix("Allowed hosts: "))
    {
        out.push_str(&format!("\nGUARD-FETCH allow={}", hosts.replace(' ', "")));
    }
    // The DAO's native prompt lists its answers as `ANSWER <id> {decide input}` lines; the
    // guard-block stand-in reads them as `To answer <id>:` blocks.
    for (id, input) in system.lines().filter_map(|l| {
        let (id, input) = l.strip_prefix("ANSWER ")?.split_once(' ')?;
        Some((id, serde_json::from_str::<Value>(input).ok()?))
    }) {
        let gas: u64 = input["gasLimit"]
            .as_str()
            .and_then(|g| g.parse().ok())
            .unwrap_or(0);
        let intent = json!({"intent": {"data": input["data"], "gasLimit": gas,
            "target": input["target"], "value": input["value"]}});
        out.push_str(&format!("\nTo answer {id}:\n```guard\n{intent}\n```\n"));
    }
    for t in tools.as_array().into_iter().flatten() {
        let name = t["name"].as_str().unwrap_or_default();
        if !["fetch", "decide", "no_action"].contains(&name) {
            let kind = match t["description"]
                .as_str()
                .unwrap_or_default()
                .contains("zero-knowledge")
            {
                true => "zk",
                false => "compute",
            };
            out.push_str(&format!("\nGUARD-TOOL {name} kind={kind}"));
        }
    }
    out
}

/// The `content` of a native reply to the guard-block reply `text`: its prose, then one
/// `tool_use` block. `n` numbers the call's id.
pub fn content(text: &str, n: usize) -> Vec<Value> {
    let Some((prose, fence, body)) = block(text) else {
        return vec![json!({"type": "text", "text": text})];
    };
    let v: Value = serde_json::from_str(body).unwrap_or_default();
    let (name, input) = match fence {
        "guard-fetch" => {
            let mut input = json!({"url": v["url"]});
            match (&v["extract"]["json"], &v["extract"]["text"]) {
                (Value::String(p), _) => input["pointer"] = json!(p),
                (_, Value::Array(r)) if r.len() == 2 => {
                    input["bytes"] = json!(format!("{}-{}", r[0], r[1]))
                }
                _ => input["pointer"] = json!(""),
            }
            ("fetch".to_owned(), input)
        }
        "guard-tool" => {
            let args: Vec<&str> = v["args"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let name = v["name"].as_str().unwrap_or_default().to_owned();
            (name, json!({"args": args.join(",")}))
        }
        _ => decision(&v),
    };
    let mut out = Vec::new();
    if !prose.trim().is_empty() {
        out.push(json!({"type": "text", "text": prose.trim()}));
    }
    out.push(
        json!({"type": "tool_use", "id": format!("toolu_stand_in_{n:02}"),
        "name": name, "input": input}),
    );
    out
}

fn decision(v: &Value) -> (String, Value) {
    let mut input = match &v["intent"] {
        Value::Object(i) => json!({
            "target": i.get("target").cloned().unwrap_or_default(),
            "value": i.get("value").cloned().unwrap_or_default(),
            "data": i.get("data").cloned().unwrap_or_default(),
            "gasLimit": i.get("gasLimit").map(|g| g.to_string().trim_matches('"').to_owned()),
        }),
        _ => json!({}),
    };
    if let Some(m) = v.get("memory") {
        input["memory"] = m.clone();
    }
    let name = if v["intent"].is_object() {
        "decide"
    } else {
        "no_action"
    };
    (name.to_owned(), input)
}

/// `(prose before, fence, body)` of the reply's one fenced guard block.
fn block(text: &str) -> Option<(&str, &str, &str)> {
    let start = text.find("```guard")?;
    let rest = &text[start + 3..];
    let (fence, rest) = rest.split_once('\n')?;
    let end = rest.find("\n```")?;
    Some((&text[..start], fence.trim(), &rest[..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_become_tool_use_blocks() {
        let c = content("Price.\n\n```guard-fetch\n{\"extract\":{\"json\":\"/usd\"},\"url\":\"https://h/p\"}\n```\n", 1);
        assert_eq!(c[0], json!({"type": "text", "text": "Price."}));
        assert_eq!(c[1]["name"], "fetch");
        assert_eq!(
            c[1]["input"],
            json!({"url": "https://h/p", "pointer": "/usd"})
        );
        let c = content(
            "```guard-tool\n{\"name\":\"sma\",\"args\":[\"1\",\"2\"]}\n```",
            2,
        );
        assert_eq!(c[0]["input"], json!({"args": "1,2"}));
        let c = content("Buy.\n```guard\n{\"intent\":{\"data\":\"0x12\",\"gasLimit\":400000,\"target\":\"0xaa\",\"value\":\"0\"},\"memory\":\"m\"}\n```", 3);
        assert_eq!(c[1]["name"], "decide");
        assert_eq!(
            c[1]["input"],
            json!({"target": "0xaa", "value": "0", "data": "0x12", "gasLimit": "400000", "memory": "m"})
        );
        let c = content("```guard\n{\"noAction\":true,\"reason\":\"flat\"}\n```", 4);
        assert_eq!(c[0]["name"], "no_action");
        assert_eq!(c[0]["input"], json!({}));
    }

    #[test]
    fn native_conversation_reads_as_guard_text() {
        let req = json!({"model": "m", "system": "S\nAllowed hosts: localhost:27443", "max_tokens": 1,
        "tools": [{"name": "fetch"}, {"name": "sma", "description": "Average, zero-knowledge."}],
        "tool_choice": {"type": "auto"}, "thinking": {"type": "disabled"},
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "Slot context: a\n\nMemory and readings:\nx\nEnd of readings."}]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "fetch", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "2500"}, {"type": "text", "text": "continue"}]},
        ]});
        let (rules, conv) = legacy(&req).unwrap();
        assert!(rules.ends_with("\nGUARD-FETCH allow=localhost:27443\nGUARD-TOOL sma kind=zk"));
        assert!(conv[0].starts_with("GUARD-CONTEXT a\n\nGUARD-TRACE-BEGIN v1\n"));
        assert_eq!(
            conv[2],
            "GUARD-RESULT step=0 kind=native name=native status=ok\n2500\nGUARD-RESULT-END"
        );
    }
}
