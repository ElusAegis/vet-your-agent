//! Commit-first sessions (guard `docs/SESSIONS.md` section 2; this repo's
//! `docs/guard-trading.md`): the host commits to a TLS connection on L1
//! before it sends anything on it.
//!
//! ```text
//! TLS handshake -> (hold request) -> c = hash(salt, both randoms, server key) -> c on L1 in slot T
//!   -> a random value R that comes out after T -> V = hash(R, question, account, step, c, salt)
//!   -> request with V in `metadata.user_id` (model) or `_=V` (GET)
//! ```
//!
//! The server picks its random and a new ephemeral key for each connection,
//! so they name the connection, and the contract keeps one commitment per
//! step. The notary sees a plain TLSNotary session.
//!
//! This module has the byte formats and the evidence file; [`session`] sends
//! the commitment and waits for the random value, [`random`] has the sources
//! of that value, and [`hold`] the request that keeps the connection open.
//! With one commitment for a whole run, [`run`] has the model connection and
//! how a page connection is announced on it.

pub mod events;
pub mod hold;
pub mod random;
pub mod run;
pub mod session;

use super::session_label::client_acks::write_new_synced;
use super::session_label::{addr_hex, hex_bytes};
use crate::verify::PresentationSummary;
use alloy_primitives::U256;
use anyhow::{ensure, Context, Result};
use random::Random;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

/// What a request with a value has more than the pinned one, at most: [`metadata`], and one more
/// digit of the content length.
pub const VALUE_LEN: usize = 91;

const COMMIT_TAG: &[u8; 16] = b"GUARD-COMMIT-v1\0";
const VALUE_TAG: &[u8; 16] = b"GUARD-VALUE-v1\0\0";
const PAGE_TAG: &[u8; 16] = b"GUARD-PAGE-v1\0\0\0";

/// An uncompressed secp256r1 point, `0x04 || x || y`.
pub type ServerKey = [u8; 65];

/// What names a TLS connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Handshake {
    #[serde(with = "hex_bytes")]
    pub client_random: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub server_random: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub server_key: ServerKey,
}

impl Handshake {
    /// `c`: names this connection without showing it to its server.
    fn commitment(&self, salt: &[u8; 32]) -> [u8; 32] {
        Sha256::new()
            .chain_update(COMMIT_TAG)
            .chain_update(salt)
            .chain_update(self.client_random)
            .chain_update(self.server_random)
            .chain_update(self.server_key)
            .finalize()
            .into()
    }
}

/// A notarised step of a question, and the connection it runs on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Opening {
    pub chain_id: u64,
    #[serde(with = "addr_hex")]
    pub session_log: [u8; 20],
    #[serde(with = "decimal")]
    pub question: U256,
    #[serde(with = "addr_hex")]
    pub account: [u8; 20],
    /// Counts the notarised sessions of the question from 0.
    pub step: u32,
    /// Secret until the request is sent.
    #[serde(with = "hex_bytes")]
    pub salt: [u8; 32],
    #[serde(flatten)]
    pub handshake: Handshake,
}

impl Opening {
    /// `c`, which goes on chain.
    pub fn commitment(&self) -> [u8; 32] {
        self.handshake.commitment(&self.salt)
    }

    /// `V`, which the request carries.
    pub fn value(&self, randomness: &[u8; 32]) -> [u8; 32] {
        Sha256::new()
            .chain_update(VALUE_TAG)
            .chain_update(randomness)
            .chain_update(U256::from(self.chain_id).to_be_bytes::<32>())
            .chain_update(self.session_log)
            .chain_update(self.question.to_be_bytes::<32>())
            .chain_update(self.account)
            .chain_update(self.step.to_be_bytes())
            .chain_update(self.commitment())
            .chain_update(self.salt)
            .finalize()
            .into()
    }
}

/// A uint256 as a decimal string.
mod decimal {
    use super::U256;
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &U256, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<U256, D::Error> {
        U256::from_str_radix(&String::deserialize(d)?, 10).map_err(D::Error::custom)
    }
}

/// The member of a model request's body that holds the value. It follows
/// `messages`, where the sorted keys of the body have it.
pub fn metadata(value: &[u8; 32]) -> String {
    format!(r#""metadata":{{"user_id":"{}"}},"#, hex::encode(value))
}

/// The last query parameter of a GET, which holds the value.
fn parameter(target: &[u8], value: &[u8; 32]) -> String {
    let joint = if target.contains(&b'?') { '&' } else { '?' };
    format!("{joint}_={}", hex::encode(value))
}

/// The GET `request` with the value at the end of its target.
pub fn insert_parameter(request: &[u8], value: &[u8; 32]) -> Result<Vec<u8>> {
    let end = find(request, b" HTTP/1.1\r\n").context("the request has no request line")?;
    let (target, rest) = request.split_at(end);
    Ok([target, parameter(target, value).as_bytes(), rest].concat())
}

/// The pinned request that `sent` was made from: without the value, which
/// must stand in its place.
pub fn remove_value(sent: &[u8], value: &[u8; 32]) -> Result<Vec<u8>> {
    const WHY: &str = "the request does not carry the commitment in its place";
    if sent.starts_with(b"GET ") {
        let end = find(sent, b" HTTP/1.1\r\n").context(WHY)?;
        let start = end.checked_sub(parameter(b"", value).len()).context(WHY)?;
        let pinned = [&sent[..start], &sent[end..]].concat();
        ensure!(insert_parameter(&pinned, value)? == sent, WHY);
        return Ok(pinned);
    }
    let member = metadata(value);
    let place = [b"}],", member.as_bytes(), br#""model":"#].concat();
    let start = find(sent, &place).context(WHY)? + 3;
    let body = find(sent, b"\r\n\r\n").context(WHY)? + 4;
    let name = b"\r\ncontent-length: ";
    let digits = find(&sent[..body], name).context(WHY)? + name.len();
    let digits_end = digits + find(&sent[digits..], b"\r\n").context(WHY)?;
    ensure!(body < start, WHY);
    let length = sent.len() - body - member.len();
    Ok([
        &sent[..digits],
        length.to_string().as_bytes(),
        &sent[digits_end..start],
        &sent[start + member.len()..],
    ]
    .concat())
}

fn find(bytes: &[u8], what: &[u8]) -> Option<usize> {
    bytes.windows(what.len()).position(|w| w == what)
}

/// Milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Timings {
    /// The notary session, before the server is contacted.
    pub mpc_setup: u64,
    /// From the TCP connect to the server's Finished.
    pub handshake: u64,
    /// From the TCP connect until the commitment's block was seen, ...
    pub connect_to_commitment: u64,
    /// ... until the random value was there, ...
    pub connect_to_random: u64,
    /// ... and until the request was released.
    pub connect_to_request: u64,
    /// How long the server waited for the request after the handshake.
    pub idle: u64,
}

/// `commitment-<step>.json`: the evidence of a step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    #[serde(flatten)]
    pub opening: Opening,
    #[serde(with = "hex_bytes")]
    pub commitment: [u8; 32],
    pub slot_time: u64,
    /// Where the random value came from.
    pub random: Random,
    #[serde(with = "hex_bytes")]
    pub randomness: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub value: [u8; 32],
    pub tx_hash: String,
    pub block_number: u64,
    pub gas_used: u64,
    /// Connections dropped before this one: their commitment was not in the
    /// block of its slot, or that block was replaced.
    pub misses: u32,
    pub timings: Timings,
}

pub fn evidence_file(step: u32) -> String {
    format!("commitment-{step}.json")
}

impl Evidence {
    pub fn read(path: &Path) -> Result<Self> {
        read_json(path)
    }

    /// The hashes follow from the other fields, and the commitment is to the
    /// connection `attested`.
    pub fn check(&self, attested: &Handshake) -> Result<()> {
        ensure!(
            self.opening.handshake == *attested,
            "the commitment is to another connection"
        );
        ensure!(
            self.commitment == self.opening.commitment()
                && self.value == self.opening.value(&self.randomness),
            "the commitment or its value does not recompute"
        );
        Ok(())
    }

    /// Checks that `sum` is a session of this step, and leaves the pinned
    /// request and its reply in it: without the hold exchange, if there is
    /// one, and without the value.
    pub fn take_out(&self, sum: &mut PresentationSummary) -> Result<()> {
        let attested = sum
            .handshake
            .context("no server identity in the presentation")?;
        self.check(&attested)?;
        if self.random.from_next_block() {
            hold::strip(sum)?;
        }
        take_value(sum, &self.value)
    }
}

/// Leaves the pinned request in `sum`, whose request carries `value`.
fn take_value(sum: &mut PresentationSummary, value: &[u8; 32]) -> Result<()> {
    sum.sent = remove_value(&sum.sent, value)?;
    // The API key, the only hidden range, comes before the value.
    if let Some(last) = sum.sent_disclosed.last_mut() {
        last.end = sum.sent.len();
    }
    Ok(())
}

/// `page-<step>.json`: a page connection of a run, and its announcement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageEvidence {
    pub step: u32,
    #[serde(with = "hex_bytes")]
    pub salt: [u8; 32],
    #[serde(flatten)]
    pub handshake: Handshake,
    #[serde(with = "hex_bytes")]
    pub commitment: [u8; 32],
    /// SHA-256 of the raw HTTP response to the announcement.
    #[serde(with = "hex_bytes")]
    pub announced_reply: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub value: [u8; 32],
}

pub fn page_evidence_file(step: u32) -> String {
    format!("page-{step}.json")
}

impl PageEvidence {
    fn new(step: u32, salt: [u8; 32], handshake: Handshake, announced_reply: [u8; 32]) -> Self {
        let commitment = handshake.commitment(&salt);
        let value = Sha256::new()
            .chain_update(PAGE_TAG)
            .chain_update(commitment)
            .chain_update(salt)
            .chain_update(announced_reply);
        Self {
            step,
            salt,
            handshake,
            commitment,
            announced_reply,
            value: value.finalize().into(),
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_json(path)
    }

    /// Checks that `sum` is a session of this page, and leaves the pinned
    /// request in it.
    pub fn take_out(&self, sum: &mut PresentationSummary) -> Result<()> {
        let attested = sum
            .handshake
            .context("no server identity in the presentation")?;
        ensure!(
            *self == Self::new(self.step, self.salt, attested, self.announced_reply),
            "the announcement is of another connection, or its value does not recompute"
        );
        take_value(sum, &self.value)
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let json = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&json).with_context(|| format!("parsing {}", path.display()))
}

fn save_new(path: &Path, v: &impl Serialize) -> Result<()> {
    write_new_synced(path, &serde_json::to_vec_pretty(v)?)
}

#[cfg(test)]
mod tests {
    use super::super::session_label::hex0x;
    use super::*;
    use serde_json::{json, Value};

    fn opening() -> Opening {
        let mut server_key = [0x44; 65];
        server_key[0] = 4;
        Opening {
            chain_id: 31337,
            session_log: [0x5e; 20],
            question: U256::from(2).pow(U256::from(200)) + U256::from(7),
            account: [0xa1; 20],
            step: 3,
            salt: [0x11; 32],
            handshake: Handshake {
                client_random: [0x22; 32],
                server_random: [0x33; 32],
                server_key,
            },
        }
    }

    /// Expected values: scripts/commitment-vector.py (hashlib only).
    #[test]
    fn hashes_match_an_independent_implementation() {
        let o = opening();
        assert_eq!(
            hex0x(&o.commitment()),
            "0xbc99a4e5affec238e685dc1a4334827b6e36e70bcd8f1bf1a379095ce788f04b"
        );
        assert_eq!(
            hex0x(&o.value(&[0x55; 32])),
            "0x8303e883b6b20ab27cc3616a946e89a67858d66c242c34b636dde715b62508fa"
        );
    }

    /// The vectors of the SP1 program (guard `zk/session/tests/vectors`).
    #[test]
    fn values_match_the_program() {
        let v: Value =
            serde_json::from_str(include_str!("../../fixtures/session-v3.json")).unwrap();
        let steps = v["steps"].as_array().unwrap();
        assert!(!steps.is_empty());
        for s in steps {
            let mut fields = s.clone();
            for k in ["chainId", "sessionLog", "question", "account"] {
                fields[k] = v[k].clone();
            }
            let o: Opening = serde_json::from_value(fields).unwrap();
            assert_eq!(hex0x(&o.commitment()), s["commitment"]);
            let randomness = hex::decode(&s["randomness"].as_str().unwrap()[2..]).unwrap();
            let value = o.value(&randomness.try_into().unwrap());
            assert_eq!(hex0x(&value), s["value"]);
            assert_eq!(metadata(&value), s["metadata"]);
            assert_eq!(parameter(b"GET /p", &value), s["parameter"]);
            assert_eq!(parameter(b"GET /p?a=b", &value), s["parameterAfterQuery"]);
        }
    }

    #[test]
    fn value_goes_in_and_out_of_a_request() {
        let v = [0xab; 32];
        let ab = "ab".repeat(32);
        assert_eq!(VALUE_LEN, metadata(&v).len() + 1);
        for (target, joint) in [("/", "?"), ("/p?a=b", "&"), ("/p?", "&")] {
            let get = |t: &str| format!("GET {t} HTTP/1.1\r\nHost: h\r\n\r\n").into_bytes();
            let sent = insert_parameter(&get(target), &v).unwrap();
            assert_eq!(sent, get(&format!("{target}{joint}_={ab}")));
            assert_eq!(remove_value(&sent, &v).unwrap(), get(target));
            assert!(remove_value(&sent, &[0; 32]).is_err());
            assert!(remove_value(&get(target), &v).is_err());
        }
        assert!(insert_parameter(b"GET /", &v).is_err());

        let post = |member: &str| {
            let body = format!(r#"{{"max_tokens":9,"messages":[{{}}],{member}"model":"m"}}"#);
            let n = body.len();
            format!("POST / HTTP/1.1\r\ncontent-length: {n}\r\nx: y\r\n\r\n{body}").into_bytes()
        };
        let sent = post(&metadata(&v));
        assert_eq!(remove_value(&sent, &v).unwrap(), post(""));
        assert!(remove_value(&sent, &[0; 32]).is_err());
        assert!(remove_value(&post(""), &v).is_err());
    }

    #[test]
    fn evidence_has_the_importer_names_and_checks_itself() {
        let opening = opening();
        let e = Evidence {
            commitment: opening.commitment(),
            slot_time: 1_766_000_012,
            random: Random::Blockhash,
            randomness: [9; 32],
            value: opening.value(&[9; 32]),
            tx_hash: hex0x(&[8; 32]),
            block_number: 5,
            gas_used: 90_000,
            misses: 1,
            timings: Timings::default(),
            opening,
        };
        let v = serde_json::to_value(&e).unwrap();
        let mut names: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        names.sort_unstable();
        let mut expected = [
            "chainId",
            "sessionLog",
            "question",
            "account",
            "step",
            "salt",
            "clientRandom",
            "serverRandom",
            "serverKey",
            "commitment",
            "slotTime",
            "random",
            "randomness",
            "value",
            "txHash",
            "blockNumber",
            "gasUsed",
            "misses",
            "timings",
        ];
        expected.sort_unstable();
        assert_eq!(names, expected);
        assert_eq!(
            v["question"],
            "1606938044258990275541962092341162602522202993782792835301383"
        );
        assert_eq!(v["step"], json!(3));
        assert_eq!(v["random"], "blockhash");
        assert_eq!(serde_json::from_value::<Evidence>(v).unwrap(), e);

        let attested = e.opening.handshake;
        e.check(&attested).unwrap();
        let mut other = attested;
        other.server_random[0] ^= 1;
        assert!(e.check(&other).is_err());
        let mut forged = e.clone();
        forged.value[0] ^= 1;
        assert!(forged.check(&attested).is_err());
    }
}
