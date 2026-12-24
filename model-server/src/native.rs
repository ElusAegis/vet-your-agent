//! Native tool calls (guard `docs/TOOL-CALLS.md`): the stand-in answers a request that carries
//! `tools` with one `tool_use` block, as Claude does.
//!
//! The tools of the request say which of guard's two example agents (`aids/`) is asked: the trader
//! has `decide`, the DAO's reviewer has `answer`. The stand-in follows the rule of that agent's
//! prompt literally and reads the values by the names they have in the first message.
//!
//! A trader's `decide` with an `amount` argument gets the whole USDC of a buy from the file named
//! by `MODEL_SERVER_TRADE_AMOUNT_FILE`, read at each decision, else [`BUY_AMOUNT`]; a hold gets "0".

use serde_json::{json, Value};

use crate::guard::{judge, Answers, Judged};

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

/// The change since BASE, in basis points, from which the trader buys.
const BUY_FROM_BPS: i64 = 300;

/// Whole USDC of a buy when no amount file is set.
const BUY_AMOUNT: &str = "1000";

/// Environment variable naming the file with the whole USDC of the next buy.
const AMOUNT_FILE: &str = "MODEL_SERVER_TRADE_AMOUNT_FILE";

const QUESTION: Answers = Answers {
    yes: "yes",
    no: "no",
    until: " on or before ",
};

/// True if the request is for native tool calls.
pub fn is_native(req: &Value) -> bool {
    req.get("tools").is_some()
}

/// The `content` of the reply; an error for a request that does not have the native shape.
pub fn reply(req: &Value) -> Result<Vec<Value>, String> {
    let obj = req.as_object().ok_or("request body is not a JSON object")?;
    if let Some(k) = obj.keys().find(|k| !KEYS.contains(&k.as_str())) {
        return Err(format!(
            "native request: top-level key '{k}' is not allowed"
        ));
    }
    let talk = Talk::read(req)?;
    let has = |name: &str| {
        let tools = req["tools"].as_array().into_iter().flatten();
        tools.clone().any(|t| t["name"] == name)
    };
    let (said, name, input) = if has("decide") {
        let amount = asks_amount(req).then(buy_amount).transpose()?;
        trade(
            req["system"].as_str().unwrap_or_default(),
            &talk,
            amount.as_deref(),
        )?
    } else if has("answer") {
        review(&talk)?
    } else {
        return Err("native request: tools of no agent the stand-in knows".into());
    };
    let id = format!("toolu_stand_in_{:02}", talk.results.len());
    Ok(vec![
        json!({"type": "text", "text": said}),
        json!({"type": "tool_use", "id": id, "name": name, "input": input}),
    ])
}

type Call = (String, &'static str, Value);

/// True if the request's `decide` tool has an `amount` argument.
fn asks_amount(req: &Value) -> bool {
    let tools = req["tools"].as_array().into_iter().flatten();
    tools
        .filter(|t| t["name"] == "decide")
        .any(|t| t["input_schema"]["properties"].get("amount").is_some())
}

/// The whole USDC of a buy: the trimmed text of the amount file, else [`BUY_AMOUNT`].
fn buy_amount() -> Result<String, String> {
    let Ok(path) = std::env::var(AMOUNT_FILE) else {
        return Ok(BUY_AMOUNT.into());
    };
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!("cannot read {AMOUNT_FILE} {path}: {e}; write a whole number there")
    })?;
    Ok(text.trim().to_owned())
}

/// What the conversation says so far.
struct Talk<'a> {
    first: &'a str,
    /// The text of each result, `None` for an error.
    results: Vec<Option<String>>,
}

impl<'a> Talk<'a> {
    fn read(req: &'a Value) -> Result<Self, String> {
        let msgs = req["messages"]
            .as_array()
            .ok_or("native request: no messages")?;
        if msgs.len() % 2 == 0 {
            return Err("native request: the last message is not the user's".into());
        }
        let (mut first, mut results) = ("", Vec::new());
        for (i, m) in msgs.iter().enumerate() {
            let want = if i % 2 == 0 { "user" } else { "assistant" };
            if m["role"] != want {
                return Err(format!("native request: message {i} is not {want}"));
            }
            let blocks = m["content"]
                .as_array()
                .ok_or_else(|| format!("native request: message {i} content is not blocks"))?;
            if i == 0 {
                first = match &blocks[..] {
                    [b] if b["type"] == "text" => b["text"].as_str().unwrap_or_default(),
                    _ => return Err("native request: the first message is not one text".into()),
                };
            } else if want == "user" {
                let r = blocks
                    .iter()
                    .find(|b| b["type"] == "tool_result")
                    .ok_or("native request: a user message without a tool_result")?;
                let text = r["content"].as_str().unwrap_or_default();
                results.push((r["is_error"] != true).then(|| text.to_owned()));
            }
        }
        Ok(Self { first, results })
    }

    /// The value on the line `name: value` between the labels of the first message.
    fn value(&self, name: &str) -> Option<&'a str> {
        let (_, rest) = self.first.split_once("Memory and readings:\n")?;
        rest.split_once("\nEnd of readings.")?
            .0
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
    }

    /// A value that is a JSON string.
    fn text(&self, name: &str) -> Result<String, String> {
        self.value(name)
            .and_then(|v| serde_json::from_str(v).ok())
            .ok_or_else(|| format!("native request: no text value {name}"))
    }
}

fn read_page(url: &str, pointer: &str) -> Call {
    let input = json!({"url": url, "pointer": pointer});
    (format!("Reading {url}."), "read_page", input)
}

/// The trader: the price, the prediction market, the change since BASE, then the decision.
/// `amount`: the whole USDC of a buy, for a `decide` that has an `amount` argument.
fn trade(system: &str, talk: &Talk, amount: Option<&str>) -> Result<Call, String> {
    let page = |label: &str| {
        let line = system.lines().find_map(|l| l.strip_prefix(label))?;
        let (url, rest) = line.split_once(" (pointer ")?;
        Some((url, rest.strip_suffix(')')?))
    };
    let pages = [page("- ETH price: "), page("- prediction market: ")];
    let [Some(price_page), Some(market_page)] = pages else {
        return Err("native request: the prompt names no price and market page".into());
    };
    let old = talk.text("memory")?;
    let end = |why: &str, action: &str, note: &str| {
        let mut input = json!({"action": action, "note": note});
        if let Some(buy) = amount {
            input["amount"] = json!(if action == "buy" { buy } else { "0" });
        }
        Ok((format!("{why}."), "decide", input))
    };
    let price = match &talk.results[..] {
        [] => return Ok(read_page(price_page.0, price_page.1)),
        [_] => return Ok(read_page(market_page.0, market_page.1)),
        [None, ..] => return end("No price", "hold", &old),
        [Some(price), ..] => price,
    };
    let now = format!("BASE={price}");
    let Some(base) = old.strip_prefix("BASE=") else {
        return end("The note has no BASE", "hold", &now);
    };
    match talk.results.get(2) {
        None => Ok((
            "The change since BASE.".into(),
            "pct_change",
            json!({"before": base, "after": price}),
        )),
        Some(change) => match change.as_deref().and_then(|c| c.parse::<i64>().ok()) {
            Some(bps) if bps >= BUY_FROM_BPS => end("Up by 3 % or more", "buy", &now),
            _ => end("Up by less than 3 %", "hold", &old),
        },
    }
}

/// The DAO's reviewer: both sources, then the answer.
fn review(talk: &Talk) -> Result<Call, String> {
    let question = talk.text("docket.question")?;
    let sources = [
        talk.text("docket.first_source")?,
        talk.text("docket.second_source")?,
    ];
    let answer = |verdict: &str, why: &str| {
        let input = json!({"reason": format!("Stand-in: {why}."), "verdict": verdict});
        ("I can answer now.".to_owned(), "answer", input)
    };
    if talk.value("docket.question_number") == Some("0") {
        return Ok(answer("unclear", "there is no question"));
    }
    let sources = [&sources[0][..], &sources[1][..]];
    Ok(match judge(&question, sources, &talk.results, &QUESTION) {
        Judged::Read(url, pointer) => read_page(url, pointer),
        Judged::Settled(verdict, why) => answer(verdict, why),
        Judged::Open(why) => answer("unclear", why),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reply's call to a conversation with these results (`Err`: an error).
    fn ask(tool: &str, system: &str, readings: &str, results: &[Result<&str, ()>]) -> Value {
        let first =
            format!("Slot context: a\n\nMemory and readings:\n{readings}\nEnd of readings.");
        let mut msgs = vec![json!({"role": "user", "content": [{"type": "text", "text": first}]})];
        for r in results {
            msgs.push(json!({"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "x", "input": {}}]}));
            let mut b = json!({"type": "tool_result", "tool_use_id": "t", "content": r.unwrap_or("HTTP 404")});
            if r.is_err() {
                b["is_error"] = json!(true);
            }
            msgs.push(
                json!({"role": "user", "content": [b, {"type": "text", "text": "continue"}]}),
            );
        }
        let req = json!({"model": "m", "max_tokens": 1, "system": system, "messages": msgs,
            "tools": [{"name": "read_page"}, {"name": tool}]});
        let content = reply(&req).unwrap();
        assert_eq!(content.len(), 2);
        json!([content[1]["name"], content[1]["input"]])
    }

    #[test]
    fn the_trader_follows_its_rule() {
        let system = "Rules.\n- ETH price: https://p/eth (pointer /ethereum/usd)\n- prediction market: https://m/x (pointer /0/outcomePrices)\n";
        let run = |memory: &str, r: &[Result<&str, ()>]| {
            ask(
                "decide",
                system,
                &format!("memory: \"{memory}\"\nclock.slot: 1"),
                r,
            )
        };
        assert_eq!(
            run("", &[]),
            json!(["read_page", {"url": "https://p/eth", "pointer": "/ethereum/usd"}])
        );
        let read = [Ok("2500"), Ok("\"[1]\"")];
        assert_eq!(run("", &read[..1])[1]["url"], "https://m/x");
        let decided = |action, note| json!(["decide", {"action": action, "note": note}]);
        assert_eq!(run("", &read), decided("hold", "BASE=2500"));
        assert_eq!(
            run("BASE=2400", &read),
            json!(["pct_change", {"before": "2400", "after": "2500"}])
        );
        let after = |change| run("BASE=2400", &[read[0], read[1], change]);
        assert_eq!(after(Ok("300")), decided("buy", "BASE=2500"));
        assert_eq!(after(Ok("299")), decided("hold", "BASE=2400"));
        assert_eq!(after(Err(())), decided("hold", "BASE=2400"));
        let failed = run("BASE=2400", &[Err(()), read[1]]);
        assert_eq!(failed, decided("hold", "BASE=2400"));
    }

    #[test]
    fn the_trader_names_an_amount_when_decide_asks_for_one() {
        let system = "- ETH price: https://p/eth (pointer /ethereum/usd)\n- prediction market: https://m/x (pointer /0/outcomePrices)\n";
        let first =
            "Slot context: a\n\nMemory and readings:\nmemory: \"BASE=2400\"\nEnd of readings.";
        let talk = |results: Vec<Option<String>>| Talk { first, results };
        let done = |r: &[&str]| talk(r.iter().map(|t| Some((*t).to_owned())).collect());
        let input = |change: &str| {
            trade(system, &done(&["2500", "[1]", change]), Some("7000"))
                .unwrap()
                .2
        };
        assert_eq!(
            input("300"),
            json!({"action": "buy", "amount": "7000", "note": "BASE=2500"})
        );
        assert_eq!(
            input("299"),
            json!({"action": "hold", "amount": "0", "note": "BASE=2400"})
        );
        let req =
            json!({"tools": [{"name": "decide", "input_schema": {"properties": {"amount": {}}}}]});
        assert!(asks_amount(&req));
        assert!(!asks_amount(&json!({"tools": [{"name": "decide"}]})));
    }

    #[test]
    fn the_reviewer_answers_yes_no_or_unclear() {
        let docket = "docket.question_number: 4\ndocket.question: \"Was x 2.1.0 published on or before 2027-01-10 (/version/created_at), and does y serve 2.1.0 (/version)?\"\ndocket.first_source: \"https://x/1\"\ndocket.second_source: \"https://y/1\"";
        let run = |r: &[Result<&str, ()>]| ask("answer", "S", docket, r);
        assert_eq!(
            run(&[]),
            json!(["read_page", {"url": "https://x/1", "pointer": "/version/created_at"}])
        );
        let version = Ok("\"2.1.0\"");
        let verdict = |a| run(&[a, version])[1]["verdict"].clone();
        assert_eq!(verdict(Ok("\"2027-01-10T14:00:00Z\"")), "yes");
        assert_eq!(verdict(Ok("\"2027-01-11T14:00:00Z\"")), "no");
        assert_eq!(verdict(Err(())), "unclear");
        let none = ask(
            "answer",
            "S",
            &docket.replace("number: 4", "number: 0"),
            &[],
        );
        assert_eq!(none[1]["verdict"], "unclear");

        // A third pointer: one more read of the first source, then the answer.
        let docket = docket.replace("(/version)?", "(/version), and what is (/version/num)?");
        let run = |r: &[Result<&str, ()>]| ask("answer", "S", &docket, r);
        let late = Ok("\"2027-01-11T14:00:00Z\"");
        assert_eq!(
            run(&[late, version]),
            json!(["read_page", {"url": "https://x/1", "pointer": "/version/num"}])
        );
        assert_eq!(run(&[late, version, version])[1]["verdict"], "no");
    }
}
