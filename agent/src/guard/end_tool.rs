//! The tool that ends a slot: what its answer decides.

use super::numbers::decimal;
use super::Intent;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::collections::HashMap;

/// The tool that ends the slot.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EndTool {
    pub name: String,
    pub args: Vec<String>,
    /// The argument that holds the word of a [`Choice`]. Empty: the one choice, with an empty
    /// word, is what every answer does.
    pub choice: String,
    /// The argument that becomes the new memory.
    pub note: Option<String>,
    pub choices: Vec<Choice>,
    pub numbers: Vec<Number>,
}

/// What one word does.
#[derive(Debug, Clone, PartialEq)]
pub struct Choice {
    pub word: String,
    /// The call that it stands for; `None`: no action.
    pub intent: Option<Intent>,
    /// The words of the call data that get a number.
    pub holes: Vec<Hole>,
}

/// An argument that holds a whole number from `min` to `max`. The call gets it times `unit`.
#[derive(Debug, Clone, PartialEq)]
pub struct Number {
    pub arg: String,
    pub min: u128,
    pub max: u128,
    pub unit: u128,
}

/// A word of call data that a number fills.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Hole {
    /// The byte where the word starts.
    pub at: usize,
    /// The place in [`EndTool::numbers`].
    pub number: usize,
}

impl Hole {
    /// Writes `word`, 64 hex digits, into `data`, which starts with `0x`.
    pub fn fill(&self, data: &mut String, word: &str) {
        let from = 2 + 2 * self.at;
        data.replace_range(from..from + 64, word);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    /// `None`: no action.
    pub intent: Option<Intent>,
    /// `None`: the memory stays as it is.
    pub memory: Option<String>,
}

impl Decision {
    /// The decision as JSON. Backticks only occur inside its strings;
    /// written as `\u0060` they cannot end a fenced block around it.
    pub fn text(&self) -> String {
        let mut text = match &self.intent {
            Some(intent) => json!({"intent": intent}),
            None => json!({"noAction": true}),
        };
        if let Some(memory) = &self.memory {
            text["memory"] = json!(memory);
        }
        text.to_string().replace('`', "\\u0060")
    }
}

/// The value of a JSON integer without sign, fraction or exponent, or of a string that holds one.
/// Read from the text of the JSON, as the proof reads it.
fn whole(raw: &RawValue) -> Option<u128> {
    match serde_json::from_str::<String>(raw.get()) {
        Ok(text) => decimal(&text),
        Err(_) => decimal(raw.get()),
    }
}

impl EndTool {
    /// What `input`, whose text is `raw`, decides; an error is why it counts as no answer.
    pub fn decision(&self, input: &Value, raw: &str) -> Result<Decision, &'static str> {
        const WANT: &str =
            "the end tool's input is not an object with exactly the pinned arguments";
        let members: HashMap<String, &RawValue> = serde_json::from_str(raw).map_err(|_| WANT)?;
        let number = |arg: &str| members.get(arg).and_then(|raw| whole(raw));
        let fits = |arg: &String| match self.numbers.iter().any(|n| n.arg == *arg) {
            true => number(arg).is_some(),
            false => input[arg].is_string(),
        };
        if members.len() != self.args.len() || !self.args.iter().all(fits) {
            return Err(WANT);
        }
        let word = match self.choice.as_str() {
            "" => "",
            arg => input[arg].as_str().unwrap_or_default(),
        };
        let choice = self.choices.iter().find(|c| c.word == word);
        let choice = choice.ok_or("a word that is none of the choices")?;
        let mut intent = choice.intent.clone();
        if let Some(intent) = &mut intent {
            for hole in &choice.holes {
                let rule = &self.numbers[hole.number];
                let value = number(&rule.arg)
                    .filter(|n| (rule.min..=rule.max).contains(n))
                    .and_then(|n| n.checked_mul(rule.unit))
                    .ok_or("a number outside its range")?;
                hole.fill(&mut intent.data, &format!("{value:064x}"));
            }
        }
        let mut memory = None;
        for name in self.args.iter().filter(|name| **name != self.choice) {
            if self.note.as_ref() == Some(name) {
                memory = input[name].as_str().map(str::to_owned);
            } else {
                // As in the proof: it stays in the reply. Only a number of the choice is in the action.
                tracing::info!("  {name}: {}", input[name]);
            }
        }
        Ok(Decision { intent, memory })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cases of guard `zk/turns/tests/claude.rs`.
    #[test]
    fn a_number_fills_its_word_of_the_call() {
        let zeros = "0".repeat(64);
        let intent = Intent {
            target: "0xaa".into(),
            value: "0".into(),
            data: format!("0x11223344{zeros}{zeros}"),
            gas_limit: 1,
        };
        let end = EndTool {
            name: "vote".into(),
            args: vec!["share".into()],
            choices: vec![Choice {
                word: String::new(),
                intent: Some(intent),
                holes: vec![Hole { at: 36, number: 0 }],
            }],
            numbers: vec![Number {
                arg: "share".into(),
                min: 1,
                max: 100,
                unit: 10,
            }],
            ..EndTool::default()
        };
        let vote = |share: &str| {
            let raw = format!("{{\"share\": {share}}}");
            end.decision(&serde_json::from_str(&raw).unwrap(), &raw)
        };
        for share in ["75", "\"75\""] {
            let decision = vote(share).unwrap();
            let want = format!("0x11223344{zeros}{:064x}", 750);
            assert_eq!(decision.intent.unwrap().data, want, "{share}");
            assert_eq!(decision.memory, None);
        }
        for share in [
            "0",
            "101",
            "7.0",
            "7e0",
            "-7",
            "\"07\"",
            "\"\"",
            "\" 7\"",
            "null",
            "[7]",
            "99999999999999999999999",
        ] {
            assert!(vote(share).is_err(), "{share}");
        }
        for raw in ["{}", "{\"share\": 7, \"x\": 1}", "7", "[7]"] {
            let input = serde_json::from_str(raw).unwrap();
            assert!(end.decision(&input, raw).is_err(), "{raw}");
        }
    }
}
