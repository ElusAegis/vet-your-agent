//! What the format accepts, and what it refuses with which words.

use guard_aid::{examples, Aid, ArgumentType, LinksFrom, PageFormat, Problems, ReadTarget};
use serde_json::{json, Value};

fn value(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn parse(aid: &Value) -> Result<Aid, Problems> {
    Aid::parse(&aid.to_string())
}

/// `aid` with the member at `path` set to `new`.
fn set(aid: &mut Value, path: &str, new: Value) {
    let (parent, member) = path.rsplit_once('/').unwrap();
    let parent = aid.pointer_mut(parent).unwrap_or_else(|| panic!("{path}"));
    match parent {
        Value::Array(list) => list[member.parse::<usize>().unwrap()] = new,
        Value::Object(map) => drop(map.insert(member.to_owned(), new)),
        _ => panic!("{path}"),
    }
}

/// The value at `path`, taken out.
fn take(aid: &mut Value, path: &str) {
    let (parent, member) = path.rsplit_once('/').unwrap();
    let parent = aid.pointer_mut(parent).unwrap().as_object_mut();
    parent.unwrap().remove(member);
}

/// `tests/refused.json`: one change of an example each, with the places of all errors that follow. The new member stands
/// there as `value`, or as `text` where only the text of the document is wrong. Anybody who writes another reader of the
/// format can run the same file. `UPDATE=1 cargo test -p guard-aid` writes the places anew.
#[test]
fn what_nobody_enforces_is_refused() {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/refused.json");
    let mut cases = value(&std::fs::read_to_string(file).unwrap());
    let update = std::env::var_os("UPDATE").is_some();
    for case in cases.as_array_mut().unwrap() {
        let mut aid = value(match &case["example"] {
            example if example == "dao" => examples::DAO,
            _ => examples::TRADING,
        });
        let new = case.get("value").cloned().unwrap_or(json!("@TEXT@"));
        set(&mut aid, case["path"].as_str().unwrap(), new);
        let mut text = aid.to_string();
        if let Some(new) = case["text"].as_str() {
            text = text.replace("\"@TEXT@\"", new);
        }
        let problems = Aid::parse(&text).expect_err(&format!("accepted: {case}"));
        let places: Value = problems.0.iter().map(|problem| &*problem.path).collect();
        if update {
            case["errors"] = places;
        } else {
            assert_eq!(case["errors"], places, "{case}: {problems}");
        }
    }
    if update {
        let lines = cases.as_array().unwrap().iter().map(|c| format!("  {c}"));
        let lines: Vec<_> = lines.collect();
        std::fs::write(file, format!("[\n{}\n]\n", lines.join(",\n"))).unwrap();
    }
}

/// No member has a silent default, except those that say so.
#[test]
fn every_member_is_needed() {
    fn paths(at: &str, value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => map.iter().for_each(|(k, v)| {
                out.push(format!("{at}/{k}"));
                paths(&format!("{at}/{k}"), v, out);
            }),
            Value::Array(list) => list
                .iter()
                .enumerate()
                .for_each(|(i, v)| paths(&format!("{at}/{i}"), v, out)),
            _ => {}
        }
    }
    for example in [examples::TRADING, examples::TRADING_PRIVATE, examples::DAO] {
        let mut all = vec![];
        paths("", &value(example), &mut all);
        assert!(all.len() > 80);
        for path in all {
            let mut aid = value(example);
            take(&mut aid, &path);
            // A hint to the model may be missing, and the words of a text that the contract compares. Without a unit a number goes into the call as it is, and without
            // formats only JSON pages are read.
            let hint = path.contains("/properties/") && path.ends_with("/description");
            let words = path.ends_with("/verdict/enum");
            // Without its salt the private example is an open one.
            let open = path == "/private";
            let optional =
                hint || words || open || path.ends_with("/unit") || path.ends_with("/formats");
            assert_eq!(parse(&aid).is_ok(), optional, "{path}");
        }
    }
}

#[test]
fn the_examples_say_what_their_prompts_say() {
    let aid = Aid::parse(examples::TRADING).unwrap().document;
    let limits = &aid.fetch().unwrap().limits;
    let prompt = &aid.agent.system_prompt;
    for text in [
        format!("at most {} steps", aid.run.max_steps),
        format!("{} pages", limits.max_calls),
        format!("at most {} bytes", aid.note().unwrap().limits.bytes),
    ] {
        assert!(prompt.contains(&text), "{text}");
    }
    for site in &limits.sites {
        assert!(prompt.contains(&format!("https://{site}/")), "{site}");
    }
    let aid = Aid::parse(examples::DAO).unwrap().document;
    let [proposal] = &aid.reads().collect::<Vec<_>>()[..] else {
        panic!("one read")
    };
    assert_eq!(proposal.call.target, ReadTarget::Asker);
    for shown in &proposal.shows {
        let name = format!("{}.{}", proposal.name, shown.name);
        assert!(aid.agent.system_prompt.contains(&name), "{name}");
    }
    assert_eq!(aid.fetch().unwrap().limits.max_calls, 3);
    assert!(aid
        .agent
        .system_prompt
        .contains("at most three calls in total"));
}

#[test]
fn the_hash_is_of_the_whole_document_in_any_layout() {
    let aid = Aid::parse(examples::DAO).unwrap();
    let packed = Aid::parse(&aid.canonical).unwrap();
    assert_eq!(packed.hash, aid.hash);
    let mut renamed = value(examples::DAO);
    renamed["name"] = json!("another name");
    assert_ne!(parse(&renamed).unwrap().hash, aid.hash);
}

/// All problems come at once, each with its place.
#[test]
fn a_person_can_fix_all_problems_in_one_go() {
    let mut aid = value(examples::DAO);
    aid["run"]["maxSteps"] = json!(40);
    aid["agent"]["server"] = json!("https://api.anthropic.com");
    let problems = parse(&aid).unwrap_err().0;
    let paths: Vec<_> = problems.iter().map(|p| &*p.path).collect();
    assert_eq!(paths, ["agent.server", "run.maxSteps", "run.maxSteps"]);
}

#[test]
fn a_run_has_one_end_and_at_most_32_steps() {
    let error = |aid: &Value| parse(aid).unwrap_err().to_string();
    let mut aid = value(examples::TRADING);
    let end = aid["tools"].as_array_mut().unwrap().pop().unwrap();
    assert!(error(&aid).contains("no tool ends the run"));
    let mut other = end.clone();
    other["name"] = json!("decide_again");
    aid["tools"].as_array_mut().unwrap().extend([end, other]);
    assert!(error(&aid).contains("more than one tool ends the run"));

    let mut aid = value(examples::DAO);
    for i in 0..25 {
        let mut read = aid["tools"][0].clone();
        read["name"] = json!(format!("prices_{i}"));
        assert!(parse(&aid).is_ok(), "{i}");
        aid["tools"].as_array_mut().unwrap().insert(1, read);
    }
    // 26 reads and 7 steps.
    assert!(error(&aid).contains("more than 32 steps"));
}

#[test]
fn a_page_tool_may_reach_further() {
    let mut aid = value(examples::DAO);
    let limits = &mut aid["tools"][1]["limits"];
    limits["sites"] = json!(["*"]);
    limits["formats"] = json!(["json", "text"]);
    limits["pagesAtOnce"] = json!(3);
    let parsed = parse(&aid).unwrap().document;
    let limits = &parsed.fetch().unwrap().limits;
    assert_eq!(limits.links_from, LinksFrom::Tool("proposal".to_owned()));
    assert!(limits.formats.contains(&PageFormat::Text));
    let model = parsed.model(None).unwrap();
    assert_eq!(
        parsed.tool_choice(model),
        json!({"type": "auto", "disable_parallel_tool_use": false})
    );
    for site in [
        "*.gnosis.io",
        "a.org",
        "a.org:8443",
        "raw.githubusercontent.com/ethereum/ERCs/",
        "*.a.org/x",
    ] {
        aid["tools"][1]["limits"]["sites"] = json!([site]);
        parse(&aid).unwrap();
    }
}

/// The page tool holds the cap on all results, those of the other tools included.
#[test]
fn other_tools_need_the_page_tools_cap() {
    let without = |aid: &mut Value, does: &str| {
        let tools = aid["tools"].as_array_mut().unwrap();
        tools.retain(|tool| tool["does"] != does);
    };
    let refused = |aid: &Value| {
        let error = parse(aid).unwrap_err().to_string();
        assert!(error.contains("allResultsBytes"), "{error}");
    };
    let mut aid = value(examples::TRADING);
    without(&mut aid, "web.fetch");
    refused(&aid);
    without(&mut aid, "compute");
    parse(&aid).unwrap();
    let mut aid = value(examples::TRADING_PRIVATE);
    without(&mut aid, "web.fetch");
    without(&mut aid, "compute");
    refused(&aid);
}

/// The trading agent as a secret of its owner, with a notebook in place of the note.
fn private_with_notebook() -> Value {
    let edit = |does: &str, arguments: &[&str]| {
        let text = |name: &&str| ((*name).to_owned(), json!({"type": "string"}));
        let properties: serde_json::Map<_, _> = arguments.iter().map(text).collect();
        json!({"name": does.replace('.', "_"), "does": does, "definition": {
            "description": "Changes your notebook.",
            "input_schema": {"type": "object", "properties": properties, "required": arguments, "additionalProperties": false},
        }})
    };
    let mut aid = value(examples::TRADING);
    aid["private"] = json!({"salt": format!("0x{}", "5a".repeat(32))});
    let tools = aid["tools"].as_array_mut().unwrap();
    tools[1] = json!({"name": "notebook", "does": "notebook", "limits": {"bytes": 4096}, "proof": {"type": "zk-program"}});
    tools[3]["proof"] = json!({"type": "zk-program"});
    tools[3]["call"].as_object_mut().unwrap().remove("target");
    let finish = tools[4].as_object_mut().unwrap();
    finish.remove("saves");
    let schema = &mut finish["definition"]["input_schema"];
    schema["properties"].as_object_mut().unwrap().remove("note");
    schema["required"]
        .as_array_mut()
        .unwrap()
        .retain(|name| name != "note");
    tools.insert(4, edit("notebook.append", &["text"]));
    tools.insert(5, edit("notebook.replace", &["old", "new"]));
    aid
}

#[test]
fn a_private_aid_tells_the_chain_nothing() {
    let good = private_with_notebook();
    let aid = parse(&good).unwrap().document;
    assert_eq!(aid.private.unwrap().salt.0, [0x5a; 32]);
    assert_eq!(aid.notebook().unwrap().limits.bytes, 4096);
    assert_eq!(aid.definitions().as_array().unwrap().len(), 5);
    let salt = |text: &str| json!(text);
    let note = value(examples::TRADING)["tools"][1].clone();
    let asker = value(examples::DAO)["tools"][0]["call"]["target"].clone();
    for (path, new, place) in [
        ("/private/salt", salt(""), "private.salt"),
        (
            "/private/salt",
            salt(&format!("0x{}", "00".repeat(32))),
            "private.salt",
        ),
        ("/private", Value::Null, "private"),
        ("/tools/0/call/target", asker, "tools[0].call.target"),
        ("/tools/0/name", json!("proposal"), "tools[0].name"),
        ("/tools/1", note, "tools"),
        (
            "/tools/1/limits/bytes",
            json!(8193),
            "tools[1].limits.bytes",
        ),
        (
            "/tools/1/proof",
            json!({"type": "onchain-hash"}),
            "tools[1].proof.type",
        ),
        (
            "/tools/3/proof",
            json!({"type": "onchain-compute"}),
            "tools[3].call.target",
        ),
        (
            "/tools/3/call/target",
            json!(format!("0x{}", "11".repeat(20))),
            "tools[3].call.target",
        ),
        (
            "/tools/3/call/function",
            json!("sma(int256,int256)"),
            "tools[3].call.function",
        ),
        (
            "/tools/4/does",
            json!("notebook.replace"),
            "tools[4].definition.input_schema.required",
        ),
        (
            "/tools/4/definition/input_schema/properties/text/enum",
            json!(["sold", "held"]),
            "tools[4].definition.input_schema.properties.text.enum",
        ),
        (
            "/tools/5/definition/input_schema/required",
            json!(["new", "old"]),
            "tools[5].definition.input_schema.required",
        ),
    ] {
        let mut aid = good.clone();
        set(&mut aid, path, new);
        let problems = parse(&aid).expect_err(path);
        assert!(
            problems.0.iter().any(|p| p.path == place),
            "{path}: {problems}"
        );
        assert!(
            !problems.to_string().contains("5a5a"),
            "the message shows the salt"
        );
    }
    // The notebook, or a tool that edits it, without the others.
    for at in [1, 4, 5] {
        let mut aid = good.clone();
        aid["tools"].as_array_mut().unwrap().remove(at);
        let problems = parse(&aid).unwrap_err();
        assert!(problems.0.iter().any(|p| p.path == "tools"), "{problems}");
    }
    // A note beside the notebook, both complete.
    let mut both = good.clone();
    let with_note = value(examples::TRADING);
    both["tools"]
        .as_array_mut()
        .unwrap()
        .insert(1, with_note["tools"][1].clone());
    both["tools"][7] = with_note["tools"][4].clone();
    let error = parse(&both).unwrap_err().to_string();
    assert!(error.contains("could carry the notebook"), "{error}");
    both.as_object_mut().unwrap().remove("private");
    parse(&both).unwrap();
}

/// The trading agent with an amount that the model picks.
fn with_amount() -> Value {
    let mut aid = value(examples::TRADING);
    let tool = &mut aid["tools"][4];
    let schema = &mut tool["definition"]["input_schema"];
    schema["properties"]["amount"] = json!({"type": "integer", "description": "Whole USDC."});
    schema["required"] = json!(["action", "amount", "note"]);
    tool["choices"]["buy"]["args"][2] = json!("<amount>");
    tool["numbers"] = json!({"amount": {"from": 10, "to": 5000, "unit": "1000000"}});
    aid
}

#[test]
fn a_number_of_the_model_goes_into_the_call() {
    let aid = parse(&with_amount()).unwrap().document;
    let finish = aid.finish();
    let amount = &finish.definition.input_schema.properties["amount"];
    assert_eq!(amount.kind, ArgumentType::Integer);
    assert_eq!(finish.numbers["amount"].unit(), Ok(1_000_000));
    assert_eq!(finish.choice(), Some("action"));
    let [("buy", Some(buy)), ("hold", None)] = finish.actions()[..] else {
        panic!("{:?}", finish.actions())
    };
    let (data, holes) = buy.data(finish).unwrap();
    assert_eq!((data.len(), holes.len()), (4 + 3 * 32, 1));
    assert_eq!((holes[0].offset, &*holes[0].arg), (68, "amount"));
    assert_eq!(data[68..], [0; 32]);

    let numbers = "/tools/4/numbers";
    for (path, new, want) in [
        (numbers, json!({}), "must have a range"),
        ("/tools/4/numbers/amount/from", json!(5001), "from <= to"),
        ("/tools/4/numbers/amount/from", json!(-1), "invalid value"),
        (
            "/tools/4/numbers/amount/to",
            json!(1_u64 << 53),
            "below 2^53",
        ),
        ("/tools/4/numbers/amount/unit", json!("0"), "2^128"),
        (
            "/tools/4/numbers/amount/unit",
            json!(u128::MAX.to_string()),
            "128 bits",
        ),
        ("/tools/4/numbers/amount/unit", json!("1e6"), "decimal"),
        ("/tools/4/numbers/amount/step", json!(1), "unknown field"),
        (
            "/tools/4/choices/buy/args/2",
            json!("<total>"),
            "plain decimal",
        ),
        ("/tools/4/choices/buy/args/2", json!("5"), "no call uses"),
        (
            "/tools/4/choices/buy/function",
            json!("swap(address,address,uint32)"),
            "does not fit uint32",
        ),
        ("/tools/4/saves", json!("amount"), "free text"),
        (
            "/tools/4/definition/input_schema/properties/amount/enum",
            json!(["1"]),
            "goes only with a string",
        ),
    ] {
        let mut aid = with_amount();
        set(&mut aid, path, new.clone());
        let error = parse(&aid).expect_err(&format!("{path} = {new}"));
        assert!(error.to_string().contains(want), "{path} = {new}: {error}");
    }
}

/// The DAO agent: one call for every answer, with the hash of a text in it.
#[test]
fn an_answer_may_be_a_text_that_the_contract_knows() {
    let call = |aid: &Value| {
        let aid = parse(aid).unwrap().document;
        let finish = aid.finish();
        assert_eq!(finish.choice(), None);
        let [("", Some(answer))] = finish.actions()[..] else {
            panic!("{:?}", finish.actions())
        };
        let (data, holes) = answer.data(finish).unwrap();
        let holes = holes.iter().map(|h| (h.offset, h.arg.to_string()));
        (data, holes.collect::<Vec<_>>())
    };
    let mut aid = value(examples::DAO);
    let (data, holes) = call(&aid);
    assert_eq!(data[..4], guard_aid::selector("answer(bytes32)"));
    assert_eq!(data[4..], [0; 32]);
    assert_eq!(holes, [(4, "verdict".to_owned())]);

    // Any text, and a number beside it.
    let end = &mut aid["tools"][2];
    let schema = &mut end["definition"]["input_schema"];
    schema["properties"] = json!({"verdict": {"type": "string", "description": "An option."},
        "score": {"type": "integer", "description": "From 0 to 100."}});
    schema["required"] = json!(["verdict", "score"]);
    end["numbers"] = json!({"score": {"from": 0, "to": 100}});
    end["call"]["function"] = json!("answer(bytes32,uint8)");
    end["call"]["args"] = json!(["<verdict>", "<score>"]);
    let (_, holes) = call(&aid);
    assert_eq!(
        holes,
        [(4, "verdict".to_owned()), (4 + 32, "score".to_owned())]
    );

    let zero = json!(format!("0x{}", "00".repeat(32)));
    for (path, new, place) in [
        ("hashes", json!([]), "call"),
        ("hashes", json!(["verdict", "verdict"]), "hashes[1]"),
        ("hashes", json!(["other"]), "hashes[0]"),
        ("hashes", json!(["score"]), "hashes[0]"),
        ("saves", json!("verdict"), "hashes[0]"),
        ("call/args/0", zero, "hashes[0]"),
        ("call/function", json!("answer(uint256,uint8)"), "call"),
    ] {
        let mut aid = aid.clone();
        set(&mut aid, &format!("/tools/2/{path}"), new);
        let problems = parse(&aid).expect_err(path);
        let place = format!("tools[2].{place}");
        assert!(
            problems.0.iter().any(|p| p.path == place),
            "{path}: {problems}"
        );
    }

    let mut aid = value(examples::DAO);
    let words = "/tools/2/definition/input_schema/properties/verdict/enum";
    set(&mut aid, words, json!(["yes", "no", "yes"]));
    let problems = parse(&aid).unwrap_err().to_string();
    assert!(problems.contains("has a word twice"), "{problems}");

    // Only the hashed text may have a list of words beside `call`, and it is never the word of `choices`.
    let mut aid = value(examples::DAO);
    set(&mut aid, "/tools/2/hashes", json!([]));
    let problems = parse(&aid).unwrap_err().to_string();
    assert!(
        problems.contains("other words need `choices`"),
        "{problems}"
    );
    let mut aid = value(examples::DAO);
    let end = aid["tools"][2].as_object_mut().unwrap();
    let call = end.remove("call").unwrap();
    end.insert(
        "choices".into(),
        json!({"yes": call, "no": null, "unclear": null}),
    );
    let problems = parse(&aid).unwrap_err().to_string();
    assert!(problems.contains("not a text of its own"), "{problems}");
}

#[test]
fn an_account_names_one_of_several_models() {
    let mut aid = value(examples::DAO);
    let models = aid["agent"]["models"].as_array_mut().unwrap();
    let mut other = models[0].clone();
    other["model"] = json!("claude-sonnet-5-5");
    models.push(other);
    let aid = parse(&aid).unwrap().document;
    assert!(aid.model(None).unwrap_err().contains("name one"));
    assert_eq!(
        aid.model(Some("claude-sonnet-5-5")).unwrap().model,
        "claude-sonnet-5-5"
    );
    assert!(aid.model(Some("claude-opus-5-6")).is_err());
}

/// The model is told what the AID says, word for word.
#[test]
fn definitions_are_sent_as_they_stand() {
    for example in [examples::TRADING, examples::TRADING_PRIVATE, examples::DAO] {
        let raw = value(example);
        let tools = raw["tools"].as_array().unwrap().iter();
        let want = tools.filter_map(|tool| {
            let mut definition = tool.get("definition")?.clone();
            definition["name"] = tool["name"].clone();
            Some(definition)
        });
        let want: Value = want.collect();
        assert_eq!(parse(&raw).unwrap().document.definitions(), want);
    }
}

/// `schema.json` explains every member of the examples, and nothing in it is out of date there.
#[test]
fn the_schema_explains_the_examples() {
    fn fits(schema: &Value, value: &Value) -> Result<(), String> {
        if let Some(options) = schema.get("oneOf").or(schema.get("anyOf")) {
            let fitting = options.as_array().unwrap().iter();
            let fits = fitting.filter(|option| fits(option, value).is_ok()).count() > 0;
            return fits.then_some(()).ok_or(format!("no option fits {value}"));
        }
        if schema.get("const").is_some_and(|only| only != value) {
            return Err(format!("{value} is not {}", schema["const"]));
        }
        if schema.get("type").is_some_and(|kind| kind == "null") && !value.is_null() {
            return Err(format!("{value} is not null"));
        }
        if let (Some(items), Some(list)) = (schema.get("items"), value.as_array()) {
            list.iter().try_for_each(|value| fits(items, value))?;
        }
        let Some(known) = schema.get("properties") else {
            return match (schema.get("additionalProperties"), value.as_object()) {
                (Some(each), Some(map)) => map.values().try_for_each(|value| fits(each, value)),
                _ => Ok(()),
            };
        };
        let map = value.as_object().ok_or("is no object")?;
        for (name, value) in map {
            let member = known.get(name).ok_or(format!("{name} is not explained"))?;
            fits(member, value).map_err(|e| format!("{name}: {e}"))?;
        }
        let needed = schema["required"].as_array().unwrap().iter();
        for name in needed.filter_map(Value::as_str) {
            map.get(name).ok_or(format!("{name} is missing"))?;
        }
        Ok(())
    }
    let schema = include_str!("../schema.json");
    for old in ["\"inside", "rerun", "reread", "nextCommitSecs"] {
        assert!(!schema.contains(old), "{old}");
    }
    let schema = value(schema);
    for example in [examples::TRADING, examples::TRADING_PRIVATE, examples::DAO] {
        fits(&schema, &value(example)).unwrap();
    }
    let mut aid = value(examples::DAO);
    aid["tools"][1]["limits"]["calls"] = json!(3);
    assert!(fits(&schema, &aid).is_err());
}
