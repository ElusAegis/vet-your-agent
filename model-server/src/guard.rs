//! Deterministic "model" for the GUARD action-envelope flow.
//!
//! When the first user message of a request carries a `GUARD-CONTEXT` line
//! (see the VET agent's GUARD mode and `docs/guard-trading.md`), the mock
//! answers with exactly one fenced ```` ```guard ```` block instead of filler
//! text, so the whole prove -> attest flow runs offline.
//!
//! The agent lists the permitted actions as lines of the form
//!
//! ```text
//! CANDIDATE <id> <single-line guard JSON>
//! ```
//!
//! and the mock picks one according to `MODEL_SERVER_GUARD_POLICY`:
//!
//! - `first-candidate` (default): the first `CANDIDATE` line, else no action
//! - `no-action`: always `{"noAction": true, ...}`
//! - `candidate:<id>`: the candidate with that id, else no action

use serde_json::Value;

/// How the mock picks its GUARD decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum GuardPolicy {
    #[default]
    FirstCandidate,
    NoAction,
    Candidate(String),
}

impl GuardPolicy {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        Ok(match s.to_ascii_lowercase().as_str() {
            "" | "first" | "first-candidate" => Self::FirstCandidate,
            "no-action" | "noaction" | "none" => Self::NoAction,
            _ => match s.split_once(':') {
                Some((k, id)) if k.eq_ignore_ascii_case("candidate") && !id.is_empty() => {
                    Self::Candidate(id.to_string())
                }
                _ => anyhow::bail!(
                    "invalid MODEL_SERVER_GUARD_POLICY '{s}'; expected first-candidate, no-action or candidate:<id>"
                ),
            },
        })
    }
}

/// True if `text` contains a line starting with `GUARD-CONTEXT `.
pub fn has_guard_context(text: &str) -> bool {
    text.lines()
        .any(|l| l.trim_start().starts_with("GUARD-CONTEXT "))
}

/// `(id, json)` for every well-formed `CANDIDATE <id> <json>` line.
fn candidates(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("CANDIDATE ")?;
            let (id, json) = rest.split_once(' ')?;
            let json = json.trim();
            serde_json::from_str::<Value>(json)
                .ok()
                .filter(|v| v.get("intent").is_some() || v.get("noAction").is_some())
                .map(|_| (id, json))
        })
        .collect()
}

/// Build the deterministic assistant text for a GUARD request.
pub fn guard_reply(user_text: &str, policy: &GuardPolicy) -> String {
    let cands = candidates(user_text);
    let chosen = match policy {
        GuardPolicy::NoAction => None,
        GuardPolicy::FirstCandidate => cands.first().copied(),
        GuardPolicy::Candidate(want) => cands.iter().copied().find(|(id, _)| id == want),
    };
    match chosen {
        Some((id, json)) => {
            format!("Mock decision: executing candidate {id}.\n\n```guard\n{json}\n```\n")
        }
        None => {
            let reason = if cands.is_empty() {
                "no candidate actions offered"
            } else {
                "mock policy chose no action"
            };
            format!(
                "Mock decision: no action.\n\n```guard\n{}\n```\n",
                serde_json::json!({"noAction": true, "reason": reason})
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &str = "GUARD-CONTEXT chainId=1 slot=3\nfoo\nCANDIDATE a1 {\"intent\":{\"target\":\"0x01\",\"value\":\"0\",\"data\":\"0x\",\"gasLimit\":1}}\nCANDIDATE a2 {\"intent\":{\"target\":\"0x02\",\"value\":\"0\",\"data\":\"0x\",\"gasLimit\":1}}\nCANDIDATE bad {not json}\n";

    fn block(reply: &str) -> Value {
        let start = reply.find("```guard\n").unwrap() + 9;
        let end = start + reply[start..].find("\n```").unwrap();
        assert_eq!(reply.matches("```guard").count(), 1);
        serde_json::from_str(&reply[start..end]).unwrap()
    }

    #[test]
    fn detects_context() {
        assert!(has_guard_context(MSG));
        assert!(!has_guard_context("hello GUARD-CONTEXT"));
    }

    #[test]
    fn first_candidate() {
        let v = block(&guard_reply(MSG, &GuardPolicy::FirstCandidate));
        assert_eq!(v["intent"]["target"], "0x01");
    }

    #[test]
    fn named_candidate_and_missing() {
        let p = GuardPolicy::parse("candidate:a2").unwrap();
        assert_eq!(block(&guard_reply(MSG, &p))["intent"]["target"], "0x02");
        let p = GuardPolicy::parse("candidate:zz").unwrap();
        assert_eq!(block(&guard_reply(MSG, &p))["noAction"], true);
    }

    #[test]
    fn no_action_and_no_candidates() {
        let v = block(&guard_reply(MSG, &GuardPolicy::NoAction));
        assert_eq!(v["noAction"], true);
        let v = block(&guard_reply(
            "GUARD-CONTEXT x=1",
            &GuardPolicy::FirstCandidate,
        ));
        assert_eq!(v["reason"], "no candidate actions offered");
        assert!(GuardPolicy::parse("bogus").is_err());
    }
}
