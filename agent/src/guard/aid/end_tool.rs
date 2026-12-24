//! The tool that ends the run: what each answer of the model does.

use super::document::{Call, NumberRule, Schema, Tool};
use super::tools::MEMORY;
use crate::guard::end_tool::{Choice, EndTool, Hole, Number};
use crate::guard::eth::{hex0x, Address};
use crate::guard::Intent;
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeMap;

impl Tool {
    /// The tool with the arguments `args` as the one that ends the run.
    pub(super) fn ending(self, args: Vec<String>) -> Result<EndTool> {
        let schema = self.definition.context("definition")?.input_schema;
        let numbers = numbers(&self.numbers)?;
        ensure!(
            args.iter()
                .all(|arg| schema.is(arg, "integer") == self.numbers.contains_key(arg))
                && numbers.iter().all(|n| args.contains(&n.arg)),
            "numbers must have the integers of the definition"
        );
        let (choice, actions) = actions(&args, &schema, self.choices, self.call)?;
        let choices = actions.into_iter().map(|(word, call)| {
            let lowered = call.map(|call| call.intent(&numbers)).transpose();
            let (intent, holes) = lowered.with_context(|| format!("choice '{word}'"))?.unzip();
            Ok(Choice {
                word,
                intent,
                holes: holes.unwrap_or_default(),
            })
        });
        let choices = choices.collect::<Result<Vec<_>>>()?;
        let holes = choices.iter().flat_map(|c| &c.holes);
        ensure!(
            (0..numbers.len()).all(|n| holes.clone().any(|h| h.number == n)),
            "a number that no call uses"
        );
        let note = match self.saves.into_iter().collect::<Vec<_>>().as_slice() {
            [] => None,
            [(arg, to)]
                if to == MEMORY
                    && args.contains(arg)
                    && *arg != choice
                    && !self.numbers.contains_key(arg) =>
            {
                Some(arg.clone())
            }
            _ => bail!("saves must be one free argument to '{MEMORY}'"),
        };
        Ok(EndTool {
            name: self.name,
            args,
            choice,
            note,
            choices,
            numbers,
        })
    }
}

impl Schema {
    fn is(&self, arg: &str, kind: &str) -> bool {
        self.properties.get(arg).is_some_and(|a| a.kind == kind)
    }
}

/// The argument with an enum, and what each of its words does. With one `call` for every answer
/// there is no such argument, and both are empty words.
fn actions(
    args: &[String],
    schema: &Schema,
    choices: Option<BTreeMap<String, Option<Call>>>,
    call: Option<Call>,
) -> Result<(String, BTreeMap<String, Option<Call>>)> {
    let with_words: Vec<_> = args
        .iter()
        .filter_map(|arg| Some((arg, schema.properties.get(arg)?.words.as_ref()?)))
        .collect();
    match (choices, call, &with_words[..]) {
        (Some(actions), None, [(choice, words)]) => {
            ensure!(
                actions.len() == words.len() && words.iter().all(|w| actions.contains_key(w)),
                "choices must have the words of the enum of '{choice}'"
            );
            Ok(((*choice).clone(), actions))
        }
        (None, Some(call), []) => {
            Ok((String::new(), BTreeMap::from([(String::new(), Some(call))])))
        }
        (None, Some(_), _) => bail!("an enum goes with choices, not with call"),
        (Some(_), None, _) => {
            bail!("exactly one argument must have an enum, the words of choices")
        }
        _ => bail!("it needs either choices or call"),
    }
}

fn numbers(rules: &BTreeMap<String, NumberRule>) -> Result<Vec<Number>> {
    let number = |(arg, rule): (&String, &NumberRule)| {
        ensure!(
            rule.from <= rule.to && rule.to < 1 << 53,
            "numbers: '{arg}' needs from <= to < 2^53"
        );
        let unit = rule.unit.as_deref().unwrap_or("1").parse::<u128>().ok();
        let (min, max) = (rule.from.into(), rule.to.into());
        let unit = unit.filter(|unit| *unit > 0 && unit.checked_mul(max).is_some());
        Ok(Number {
            arg: arg.clone(),
            min,
            max,
            unit: unit.with_context(|| format!("numbers: '{arg}' has no valid unit"))?,
        })
    };
    rules.iter().map(number).collect()
}

impl Call {
    /// The intent of the call, and its words that get a number. They are zero in the intent.
    fn intent(mut self, numbers: &[Number]) -> Result<(Intent, Vec<Hole>)> {
        let mut holes = Vec::new();
        for (i, arg) in self.args.iter_mut().enumerate() {
            let named = arg.strip_prefix('<').and_then(|arg| arg.strip_suffix('>'));
            let number = named.and_then(|name| numbers.iter().position(|n| n.arg == name));
            if let Some(number) = number {
                let at = 4 + 32 * i;
                holes.push(Hole { at, number });
                // The largest one must fit its type.
                *arg = (numbers[number].max * numbers[number].unit).to_string();
            }
        }
        let mut data = hex0x(&self.data(false)?.bytes);
        for hole in &holes {
            hole.fill(&mut data, &"0".repeat(64));
        }
        let intent = Intent {
            data,
            target: Address::parse(&self.target)?.to_hex(),
            value: "0".into(),
            gas_limit: self.gas.context("gas")?,
        };
        Ok((intent, holes))
    }
}
