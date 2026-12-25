//! What is refused before a host joins, or before the first slot.

use super::aid::Aid;
use super::context::GuardContext;
use super::fetch::HOLD_ROOM;
use super::model_call::model_config;
use super::native;
use super::notebook;
use crate::settings::Settings;
use ai_passport::commit::hold;
use ai_passport::{ChatMessage, NotaryMode, BYTES_PER_TOKEN, MAX_BYTES_PER_TOKEN};
use anyhow::{bail, ensure, Result};
use std::path::Path;
use tracing::warn;

/// Compressed public key of TLSNotary's public test fixture key, which the
/// in-process (ephemeral) notary signs with (`cli/fixtures/ephemeral_notary.pub`).
/// Anyone can sign with it, so GUARD mode refuses it unless
/// `--insecure-test-notary`.
pub const TEST_NOTARY_PUBKEY: &str =
    "0x037b48f19c139b6888fb5e383a4d72c2335186fd5858e7ae743ab4bf8e071b06e7";

/// Refuse the public test notary unless explicitly allowed.
pub fn check_notary_policy(s: &Settings, aid: &Aid) -> Result<()> {
    if s.insecure_test_notary {
        warn!("--insecure-test-notary: accepting TLSNotary's public test key; anyone can forge such presentations");
        return Ok(());
    }
    if matches!(s.notary.mode, NotaryMode::Ephemeral) {
        bail!(
            "GUARD mode refuses the ephemeral notary (it signs with TLSNotary's public test key {TEST_NOTARY_PUBKEY}); \
             run a notary with your own key (`notary --signing-key ...`, notary mode remote/remote_non_tls) \
             or pass --insecure-test-notary for local tests"
        );
    }
    ensure!(
        !aid.trusts_notary(TEST_NOTARY_PUBKEY),
        "the AID's notaries list TLSNotary's public test key; refusing without --insecure-test-notary"
    );
    Ok(())
}

/// The settings must name the server of the AID.
pub fn check_server(s: &Settings, aid: &Aid) -> Result<()> {
    let model = &aid.model;
    ensure!(
        s.api_domain == model.server,
        "model API domain '{}' differs from the AID's agent.server '{}'",
        s.api_domain,
        model.server
    );
    Ok(())
}

/// The largest connections that an AID allows, in bytes.
#[derive(Debug, Clone, Copy)]
pub struct Sizes {
    pub request: usize,
    /// The room for a reply or a page.
    pub reply: usize,
}

/// Whether the connections that an AID allows fit what the notary takes. The
/// slot checks its own bytes again, but by then the host is drawn and has a
/// stake at risk, so `--print-plan` checks before it joins. The first request
/// is built as in a slot, with the longest text that each reading, the note, the
/// notebook and the slot's own numbers can have.
pub fn check_sizes(aid: &Aid, s: &Settings) -> Result<Sizes> {
    let plan = &aid.plan;
    let user = format!("{}\n\n{}", GuardContext::longest().line(), plan.longest());
    let mut user = native::neutral(&user, &aid.tools.readings)?;
    if let Some(tools) = &aid.tools.notebook {
        user.push_str(&notebook::longest_block(tools.bytes));
    }
    let key = "k".repeat(guard_aid::MAX_API_KEY_BYTES as usize);
    let messages = [ChatMessage::user(user)];
    let (_, first) = model_config(
        s,
        &aid.model,
        &aid.system_prompt,
        key,
        Path::new(""),
        &messages,
    )?;
    let worst = check_requests(aid, first, s)?;
    let room = s.notary.max_total_sent.saturating_sub(HOLD_ROOM);
    let (page_request, page) = match &aid.fetch {
        fetch if fetch.calls > 0 => (fetch.request_bytes as usize, fetch.page_bytes as usize),
        _ => (0, 0),
    };
    ensure!(
        page_request <= room,
        "this AID allows a page request of {page_request} bytes, and the notary takes {room}"
    );
    // The room for a reply that `estimate_single_shot_capacity` makes: the head, then the usual
    // bytes per token and a fifth more, or the most that a token takes.
    let tokens = aid.model.max_tokens as usize;
    let usual = tokens * BYTES_PER_TOKEN as usize;
    let reply = ((2048 + usual.max(s.max_response_bytes as usize)) * 6 / 5)
        .max(2048 + tokens * MAX_BYTES_PER_TOKEN);
    let largest = reply.max(page);
    let room = s.notary.max_total_recv.saturating_sub(hold::MAX_REPLY);
    ensure!(
        largest <= room,
        "this AID allows a reply or page of about {largest} bytes, and the notary takes {room} \
         (max_recv_kib less {} for the hold request): the AID needs a lower max_tokens or \
         pageBytes, or [model] a lower max_response_kib",
        hold::MAX_REPLY
    );
    Ok(Sizes {
        request: worst.max(page_request),
        reply: largest,
    })
}

/// Whether every request to the model that can follow a `first` one of this
/// length fits, and how long the longest is. If one does not fit, the slot would
/// be void, and the author of a page could cause it.
pub fn check_requests(aid: &Aid, first: usize, s: &Settings) -> Result<usize> {
    let room = s.notary.max_total_sent.saturating_sub(HOLD_ROOM);
    let worst = aid.fetch.worst_request(first, !aid.tools.local.is_empty());
    ensure!(
        worst <= room,
        "this AID allows a request to the model of up to {worst} bytes, and the notary takes {room} \
         (max_sent_kib less {HOLD_ROOM} for the hold request): the AID needs a lower allResultsBytes, \
         resultBytes, maxCalls or maxSteps, or the notary a higher max_sent_kib"
    );
    Ok(worst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::AgentArgs;
    use crate::config::AgentConfig;
    use crate::guard::eth::hex0x;
    use guard_aid::examples::{DAO, TRADING, TRADING_PRIVATE};
    use serde_json::{json, Value};

    fn settings(args: AgentArgs, toml: &str) -> Settings {
        Settings::resolve(&args, &AgentConfig::parse(toml).unwrap(), None).unwrap()
    }

    /// `text` with the members at `changes`.
    fn aid(text: &str, changes: &[(&str, Value)]) -> Aid {
        let mut raw: Value = serde_json::from_str(text).unwrap();
        for (path, new) in changes {
            *raw.pointer_mut(path).unwrap() = new.clone();
        }
        Aid::parse(&raw.to_string(), None).unwrap()
    }

    #[test]
    fn refuses_the_test_notary_unless_insecure() {
        let own = aid(TRADING, &[]);
        let key = json!([TEST_NOTARY_PUBKEY]);
        let proofs = ["/agent/proof/notaries", "/tools/2/proof/notaries"];
        let test = aid(TRADING, &proofs.map(|path| (path, key.clone())));
        let remote = "[notary]\nmode = \"remote\"\n";
        let check = |insecure_test_notary, toml, aid| {
            let args = AgentArgs {
                insecure_test_notary,
                ..Default::default()
            };
            check_notary_policy(&settings(args, toml), aid)
        };
        assert!(check(false, "", &own).is_err());
        assert!(check(false, remote, &test).is_err());
        check(false, remote, &own).unwrap();
        check(true, "", &test).unwrap();
    }

    #[test]
    fn the_server_is_the_aids() {
        let aid = aid(TRADING, &[]);
        let with = |domain: &str| {
            let toml = format!("[model]\ndomain = \"{domain}\"\n");
            check_server(&settings(AgentArgs::default(), &toml), &aid)
        };
        with(&aid.model.server).unwrap();
        assert!(with("other.example").is_err());
    }

    #[test]
    fn a_provider_learns_before_it_joins_that_a_request_can_be_too_large() {
        let s = settings(AgentArgs::default(), "[notary]\nmode = \"remote\"\n");
        for (text, page) in [(TRADING, "/tools/2/limits"), (DAO, "/tools/1/limits")] {
            let check = |changes: &[(&str, Value)]| {
                check_sizes(&aid(text, changes), &s).map_err(|e| e.to_string())
            };
            check(&[("/run/maxSteps", json!(7))]).unwrap();
            let limit = |name: &str| format!("{page}/{name}");
            for (path, new, why) in [
                (
                    "/agent/models/0/max_tokens".into(),
                    json!(7400),
                    "reply or page",
                ),
                (limit("pageBytes"), json!(65_536), "reply or page"),
                (
                    limit("resultBytes"),
                    json!(20_000),
                    "a request to the model",
                ),
                (limit("requestBytes"), json!(70_000), "a page request"),
            ] {
                let mut changes = vec![(&*path, new)];
                let all = limit("allResultsBytes");
                if path.ends_with("/resultBytes") {
                    changes.push((&all, json!(60_000)));
                }
                let e = check(&changes).unwrap_err();
                assert!(e.contains(why), "{path}: {e}");
            }
        }
        // A long member of the request counts too, and a reply at 16 bytes per token.
        let check = |path: &str, new: Value| check_sizes(&aid(DAO, &[(path, new)]), &s);
        check("/agent/models/0/model", json!("m".repeat(100))).unwrap();
        assert!(check("/agent/models/0/model", json!("m".repeat(5000))).is_err());
        let fits = (s.notary.max_total_recv - hold::MAX_REPLY - 2048) / MAX_BYTES_PER_TOKEN;
        check("/agent/models/0/max_tokens", json!(fits)).unwrap();
        assert!(check("/agent/models/0/max_tokens", json!(fits + 1)).is_err());
        // The trader's compute tool returns a value in one step, so its results count in full.
        assert!(!aid(TRADING, &[]).tools.local.is_empty());
    }

    /// The first request of a later run holds the whole notebook, at up to six bytes for each of its own.
    #[test]
    fn the_longest_notebook_counts() {
        let s = settings(AgentArgs::default(), "[notary]\nmode = \"remote\"\n");
        let sizes = |bytes: u32| {
            let bytes = [("/tools/1/limits/bytes", json!(bytes))];
            check_sizes(&aid(TRADING_PRIVATE, &bytes), &s)
        };
        let request = |bytes| sizes(bytes).unwrap().request;
        assert_eq!(request(1024) - request(1000), 6 * 24);
        assert!(sizes(8192).is_err());
    }

    #[test]
    fn test_key_matches_the_fixture() {
        let pem = include_str!("../../../cli/fixtures/ephemeral_notary.pub");
        let lines = pem.lines().filter(|l| !l.starts_with('-'));
        let der = base64(&lines.collect::<String>());
        // A DER public key ends in the compressed point.
        let key = hex0x(&der[der.len() - 33..]);
        assert_eq!(key, TEST_NOTARY_PUBKEY);
    }

    fn base64(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let values = text.bytes().filter(|b| *b != b'=');
        let values: Vec<u32> = values
            .map(|b| ALPHABET.iter().position(|a| *a == b).unwrap() as u32)
            .collect();
        let mut out = Vec::new();
        for chunk in values.chunks(4) {
            let n = chunk.iter().fold(0, |n, v| (n << 6) | v) << (6 * (4 - chunk.len()));
            out.extend_from_slice(&n.to_be_bytes()[1..chunk.len()]);
        }
        out
    }
}
