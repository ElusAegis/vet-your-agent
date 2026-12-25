//! Native tool calls (guard `docs/TOOL-CALLS.md`): the stand-in answers a request that carries
//! `tools` with one `tool_use` block, as Claude does.
//!
//! The tools of the request say which of guard's two example agents (`aids/`) is asked: the trader
//! has `decide`, the DAO's reviewer has `answer`. The stand-in follows the rule of that agent's
//! prompt literally and reads the values by the names they have in the first message.

use serde_json::{json, Value};

use crate::evidence::{judge, Judged};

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

/// The trader's sizes: from this change since BASE, in basis points, it buys for so many USDC.
const SIZES: [(i64, u64); 3] = [(1000, 5000), (600, 2500), (300, 1000)];
/// The smallest swap, in whole USDC.
const SMALLEST_USDC: u64 = 10;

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
        let notebook = has("notebook_append");
        trade(req["system"].as_str().unwrap_or_default(), notebook, &talk)?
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

    /// The private notebook at the end of the first message.
    fn notebook(&self) -> Option<&'a str> {
        let (_, rest) = self
            .first
            .split_once("End of readings.\n\nYour notebook (")?;
        rest.split_once("tools):\n")?
            .1
            .strip_suffix("\nEnd of notebook.")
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

/// The trader: the price, the prediction market, the change since BASE, then the decision. BASE is
/// in its note, or in its `notebook`: then an edit comes before a decision that changes it.
fn trade(system: &str, notebook: bool, talk: &Talk) -> Result<Call, String> {
    let page = |label: &str| {
        let line = system.lines().find_map(|l| l.strip_prefix(label))?;
        let (url, rest) = line.split_once(" (pointer ")?;
        Some((url, rest.strip_suffix(')')?))
    };
    let pages = [page("- ETH price: "), page("- prediction market: ")];
    let [Some(price_page), Some(market_page)] = pages else {
        return Err("native request: the prompt names no price and market page".into());
    };
    let old = match notebook {
        true => talk.notebook().ok_or("native request: no notebook")?.into(),
        false => talk.text("memory")?,
    };
    let limits = ["wallet.usdc", "wallet.most_per_swap", "wallet.left_today"];
    let whole = |name: &str| talk.value(name)?.split('.').next()?.parse::<u64>().ok();
    let most = limits
        .iter()
        .map(|name| whole(name).ok_or_else(|| format!("native request: no amount {name}")))
        .collect::<Result<Vec<_>, _>>()?;
    // The size for a change since BASE, and that or what the wallet allows; `None` if that is no buy.
    let to_buy = |bps: i64| {
        let (_, size) = SIZES.iter().find(|(from, _)| bps >= *from)?;
        let amount = most.iter().copied().fold(*size, u64::min);
        (amount >= SMALLEST_USDC).then_some((bps, *size, amount))
    };
    // `asked`: the calls that the decision comes after. `amount`: `None` to hold.
    let end = |asked: usize, why: &str, amount: Option<u64>, note: &str| {
        let action = if amount.is_some() { "buy" } else { "hold" };
        let amount = amount.unwrap_or(0);
        let mut input = json!({"action": action, "amount": amount});
        if !notebook {
            input["note"] = note.into();
        } else if note != old && talk.results.len() == asked {
            let (name, edit) = match &old[..] {
                "" => ("notebook_append", json!({"text": note})),
                old => ("notebook_replace", json!({"old": old, "new": note})),
            };
            return Ok(("I keep the new BASE.".into(), name, edit));
        }
        Ok((format!("{why}."), "decide", input))
    };
    let price = match &talk.results[..] {
        [] => return Ok(read_page(price_page.0, price_page.1)),
        [_] => return Ok(read_page(market_page.0, market_page.1)),
        [None, ..] => return end(2, "No price", None, &old),
        [Some(price), ..] => price,
    };
    let now = format!("BASE={price}");
    let Some(base) = old.strip_prefix("BASE=") else {
        return end(2, "There is no BASE yet", None, &now);
    };
    match talk.results.get(2) {
        None => Ok((
            "The change since BASE.".into(),
            "pct_change",
            json!({"before": base, "after": price}),
        )),
        Some(change) => match change
            .as_deref()
            .and_then(|c| c.parse().ok())
            .and_then(to_buy)
        {
            Some((bps, size, amount)) => {
                let why = format!("The result is {bps}, the size {size}, the amount {amount}");
                end(3, &why, Some(amount), &now)
            }
            None => end(3, "No buy", None, &old),
        },
    }
}

/// The DAO's reviewer: both sources, then the answer.
fn review(talk: &Talk) -> Result<Call, String> {
    let question = talk.text("proposal.text")?;
    let sources = [
        talk.text("proposal.first_source")?,
        talk.text("proposal.second_source")?,
    ];
    let answer = |verdict: &str, why: &str| {
        let input = json!({"verdict": verdict});
        (format!("Stand-in: {why}."), "answer", input)
    };
    if talk.value("proposal.number") == Some("0") {
        return Ok(answer("unclear", "there is no proposal"));
    }
    let sources = [&sources[0][..], &sources[1][..]];
    Ok(match judge(&question, sources, &talk.results) {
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
        let wallet = "wallet.usdc: 9000.000000\nwallet.most_per_swap: 5000.000000\nwallet.left_today: 700.500000";
        let run = |memory: &str, r: &[Result<&str, ()>]| {
            ask(
                "decide",
                system,
                &format!("memory: \"{memory}\"\n{wallet}"),
                r,
            )
        };
        assert_eq!(
            run("", &[]),
            json!(["read_page", {"url": "https://p/eth", "pointer": "/ethereum/usd"}])
        );
        let read = [Ok("2500"), Ok("\"[1]\"")];
        assert_eq!(run("", &read[..1])[1]["url"], "https://m/x");
        let decided = |action, note| {
            let amount = if action == "buy" { 700 } else { 0 };
            json!(["decide", {"action": action, "amount": amount, "note": note}])
        };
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
    fn the_size_grows_with_the_change() {
        let system =
            "- ETH price: https://p/eth (pointer /usd)\n- prediction market: https://m/x (pointer /0)\n";
        let amount = |bps: &str, left_today: &str| {
            let readings = format!(
                "memory: \"BASE=2400\"\nwallet.usdc: 9000.0\nwallet.most_per_swap: 5000.0\nwallet.left_today: {left_today}"
            );
            ask(
                "decide",
                system,
                &readings,
                &[Ok("2500"), Ok("[1]"), Ok(bps)],
            )[1]["amount"]
                .clone()
        };
        for (bps, size) in [
            ("299", 0),
            ("300", 1000),
            ("599", 1000),
            ("600", 2500),
            ("999", 2500),
            ("1000", 5000),
        ] {
            assert_eq!(amount(bps, "9000.0"), size, "{bps}");
        }
        assert_eq!(amount("600", "1800.75"), 1800);
        assert_eq!(amount("1000", "10.0"), 10);
        assert_eq!(amount("1000", "9.99"), 0);
    }

    #[test]
    fn the_trader_keeps_base_in_its_notebook() {
        let system = "- ETH price: https://p/eth (pointer /usd)\n- prediction market: https://m/x (pointer /0)\n";
        let wallet = "wallet.usdc: 9000.0\nwallet.most_per_swap: 5000.0\nwallet.left_today: 700.5";
        let run = |notebook: &str, results: &[&str]| {
            let first = format!(
                "Slot context: a\n\nMemory and readings:\nmemory: \"\"\n{wallet}\nEnd of readings.\n\n\
                 Your notebook (private; change it with the notebook tools):\n{notebook}\nEnd of notebook."
            );
            let talk = Talk {
                first: &first,
                results: results.iter().map(|r| Some((*r).to_owned())).collect(),
            };
            let (_, name, input) = trade(system, true, &talk).unwrap();
            json!([name, input])
        };
        let hold = json!(["decide", {"action": "hold", "amount": 0}]);
        let add = json!(["notebook_append", {"text": "BASE=2500"}]);
        assert_eq!(run("", &["2500", "[1]"]), add);
        assert_eq!(run("", &["2500", "[1]", "ok: 9 of 512 bytes"]), hold);
        let old = "BASE=2400";
        assert_eq!(run(old, &["2500", "[1]"])[0], "pct_change");
        let change = json!(["notebook_replace", {"old": old, "new": "BASE=2500"}]);
        assert_eq!(run(old, &["2500", "[1]", "416"]), change);
        let buy = json!(["decide", {"action": "buy", "amount": 700}]);
        assert_eq!(run(old, &["2500", "[1]", "416", "ok"]), buy);
        assert_eq!(run(old, &["2410", "[1]", "41"]), hold);
    }

    #[test]
    fn the_reviewer_answers_yes_no_or_unclear() {
        let proposal = "proposal.number: 4\nproposal.text: \"Was x 2.1.0 published on or before 2027-01-10 (/version/created_at), and does y serve 2.1.0 (/version)?\"\nproposal.first_source: \"https://x/1\"\nproposal.second_source: \"https://y/1\"";
        let run = |r: &[Result<&str, ()>]| ask("answer", "S", proposal, r);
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
            &proposal.replace("number: 4", "number: 0"),
            &[],
        );
        assert_eq!(none[1]["verdict"], "unclear");

        // A third pointer: one more read of the first source, then the answer.
        let proposal = proposal.replace("(/version)?", "(/version), and what is (/version/num)?");
        let run = |r: &[Result<&str, ()>]| ask("answer", "S", &proposal, r);
        let late = Ok("\"2027-01-11T14:00:00Z\"");
        assert_eq!(
            run(&[late, version]),
            json!(["read_page", {"url": "https://x/1", "pointer": "/version/num"}])
        );
        assert_eq!(run(&[late, version, version])[1]["verdict"], "no");
    }
}
