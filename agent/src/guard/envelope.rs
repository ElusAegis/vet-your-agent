//! The ```` ```guard ```` block in the model's reply.

use super::eth::{from_hex0x, Address};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// An on-chain intent as the attester rebuilds it (minus the context fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Intent {
    pub target: String,
    /// wei, decimal string
    pub value: String,
    /// hex calldata
    pub data: String,
    pub gas_limit: u64,
}

/// The decoded envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Envelope {
    Intent {
        intent: Intent,
    },
    NoAction {
        #[serde(rename = "noAction")]
        no_action: bool,
        reason: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Raw {
    intent: Option<Intent>,
    no_action: Option<bool>,
    reason: Option<String>,
    /// Trace v1 only (guard docs/TRACE.md section 6).
    memory: Option<String>,
}

const FENCE: &str = "```guard";

/// Extract the body of the single ```` ```guard ```` block in `text`.
pub fn extract_block(text: &str) -> Result<&str> {
    let n = text.matches(FENCE).count();
    if n != 1 {
        bail!("expected exactly one ```guard block, found {n}");
    }
    let start = text.find(FENCE).unwrap() + FENCE.len();
    let rest = &text[start..];
    let rest = rest
        .strip_prefix("\r\n")
        .or_else(|| rest.strip_prefix('\n'))
        .context("```guard must be followed by a newline")?;
    let end = rest.find("```").context("unterminated ```guard block")?;
    Ok(rest[..end].trim())
}

impl Envelope {
    /// Parse and validate the guard block in a model reply (no `memory`).
    #[cfg(test)]
    pub fn from_reply(text: &str) -> Result<(Self, String)> {
        let (env, body, _) = Self::from_reply_with_memory(text, false)?;
        Ok((env, body))
    }

    /// As [`Envelope::from_reply`]; with `allow_memory` (trace v1) the block
    /// may also carry `"memory": "<text>"`, returned as the third value
    /// (`None`: absent, memory unchanged; `Some("")` clears it).
    pub fn from_reply_with_memory(
        text: &str,
        allow_memory: bool,
    ) -> Result<(Self, String, Option<String>)> {
        let body = extract_block(text)?;
        let raw: Raw = serde_json::from_str(body).context("guard block is not valid JSON")?;
        if raw.memory.is_some() && !allow_memory {
            bail!("guard block carries \"memory\", which only a traced AID (aid.trace) allows");
        }
        let env = match (raw.intent, raw.no_action) {
            (Some(intent), None) if raw.reason.is_none() => {
                Address::parse(&intent.target).context("intent.target")?;
                if intent.value.is_empty() || !intent.value.bytes().all(|b| b.is_ascii_digit()) {
                    bail!("intent.value must be a decimal string");
                }
                from_hex0x(&intent.data).context("intent.data")?;
                Envelope::Intent { intent }
            }
            (None, Some(true)) => Envelope::NoAction {
                no_action: true,
                reason: raw.reason.unwrap_or_default(),
            },
            _ => bail!("guard block must be either {{\"intent\": ...}} or {{\"noAction\": true, \"reason\": ...}}"),
        };
        Ok((env, body.to_string(), raw.memory))
    }

    pub fn intent(&self) -> Option<&Intent> {
        match self {
            Envelope::Intent { intent } => Some(intent),
            Envelope::NoAction { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTENT: &str = r#"{"intent":{"target":"0x0000000000000000000000000000000000000001","value":"0","data":"0xabcd","gasLimit":200000}}"#;

    #[test]
    fn parses_intent() {
        let reply = format!("Reasoning...\n\n```guard\n{INTENT}\n```\nbye");
        let (env, body) = Envelope::from_reply(&reply).unwrap();
        assert_eq!(body, INTENT);
        assert_eq!(env.intent().unwrap().gas_limit, 200000);
    }

    #[test]
    fn parses_no_action() {
        let reply = "```guard\n{\"noAction\": true, \"reason\": \"flat\"}\n```";
        let (env, _) = Envelope::from_reply(reply).unwrap();
        assert_eq!(
            env,
            Envelope::NoAction {
                no_action: true,
                reason: "flat".into()
            }
        );
    }

    #[test]
    fn rejects_bad_blocks() {
        let two = format!("```guard\n{INTENT}\n```\n```guard\n{INTENT}\n```");
        assert!(Envelope::from_reply(&two).is_err());
        assert!(Envelope::from_reply("no block").is_err());
        assert!(Envelope::from_reply("```guard\n{\"noAction\": false}\n```").is_err());
        assert!(Envelope::from_reply(
            "```guard\n{\"intent\":{\"target\":\"0x01\",\"value\":\"0\",\"data\":\"0x\",\"gasLimit\":1}}\n```"
        )
        .is_err());
        let both = format!(
            "```guard\n{{\"intent\":{},\"noAction\":true}}\n```",
            &INTENT[10..INTENT.len() - 1]
        );
        assert!(Envelope::from_reply(&both).is_err());
    }

    #[test]
    fn memory_only_in_trace_mode() {
        let with = format!(
            "```guard\n{{\"intent\":{},\"memory\":\"saw 2500\"}}\n```",
            &INTENT[10..INTENT.len() - 1]
        );
        assert!(Envelope::from_reply(&with).is_err());
        let (env, _, mem) = Envelope::from_reply_with_memory(&with, true).unwrap();
        assert_eq!(env.intent().unwrap().gas_limit, 200000);
        assert_eq!(mem.as_deref(), Some("saw 2500"));
        let na = "```guard\n{\"noAction\": true, \"reason\": \"flat\", \"memory\": \"\"}\n```";
        let (env, _, mem) = Envelope::from_reply_with_memory(na, true).unwrap();
        assert!(env.intent().is_none());
        assert_eq!(mem.as_deref(), Some(""));
        let (_, _, mem) =
            Envelope::from_reply_with_memory(&format!("```guard\n{INTENT}\n```"), true).unwrap();
        assert_eq!(mem, None);
        assert!(Envelope::from_reply_with_memory(
            "```guard\n{\"noAction\": true, \"memory\": 3}\n```",
            true
        )
        .is_err());
    }
}
