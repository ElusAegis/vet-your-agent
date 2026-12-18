//! Agent Identity Document (`guard-aid/1`) and its hash.
//!
//! `aidHash = keccak256(JCS(aid))` with JCS = RFC 8785 canonical JSON.
//! The canonicaliser here covers the JSON an AID contains: objects, arrays,
//! strings, booleans, null and integers up to 2^53. Floats are rejected (their
//! RFC 8785 form needs the ECMAScript number printer), as are object keys
//! outside the Basic Multilingual Plane (UTF-16 vs UTF-8 ordering).

use super::eth::{hex0x, keccak256, Address};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Parsed AID plus its canonical hash.
#[derive(Debug, Clone)]
pub struct Aid {
    pub doc: AidDoc,
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidDoc {
    pub version: String,
    pub name: String,
    pub model: AidModel,
    pub system_prompt_sha256: String,
    #[serde(default)]
    pub tools: Vec<AidTool>,
    pub notary_keys: Vec<String>,
    pub actions: AidActions,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AidModel {
    pub server: String,
    pub path: String,
    pub model: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AidTool {
    pub name: String,
    pub proof: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AidActions {
    pub targets: Vec<String>,
}

pub const AID_VERSION: &str = "guard-aid/1";

impl Aid {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading AID {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing AID {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let raw: Value = serde_json::from_str(text)?;
        let doc: AidDoc = serde_json::from_value(raw.clone())?;
        if doc.version != AID_VERSION {
            bail!(
                "unsupported AID version '{}' (expected {AID_VERSION})",
                doc.version
            );
        }
        for t in &doc.actions.targets {
            Address::parse(t).with_context(|| format!("aid.actions.targets entry '{t}'"))?;
        }
        let hash = keccak256(jcs(&raw)?.as_bytes());
        Ok(Self { doc, hash })
    }

    pub fn hash_hex(&self) -> String {
        hex0x(&self.hash)
    }

    /// Is `target` one of `aid.actions.targets`?
    pub fn allows_target(&self, target: &Address) -> bool {
        self.doc
            .actions
            .targets
            .iter()
            .filter_map(|t| Address::parse(t).ok())
            .any(|t| &t == target)
    }

    /// Check the exact system prompt bytes against `systemPromptSha256`.
    pub fn check_system_prompt(&self, prompt: &str) -> Result<()> {
        let got = sha256_hex(prompt.as_bytes());
        if !got.eq_ignore_ascii_case(self.doc.system_prompt_sha256.trim()) {
            bail!(
                "system prompt sha256 {got} does not match aid.systemPromptSha256 {}",
                self.doc.system_prompt_sha256
            );
        }
        Ok(())
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex0x(&Sha256::digest(data))
}

/// RFC 8785 canonical JSON for the subset described in the module docs.
pub fn jcs(v: &Value) -> Result<String> {
    let mut out = String::new();
    write_jcs(v, &mut out)?;
    Ok(out)
}

fn write_jcs(v: &Value, out: &mut String) -> Result<()> {
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => out.push_str(&serde_json::to_string(v)?),
        Value::Number(n) => {
            let ok = n
                .as_i64()
                .map(|i| i.unsigned_abs() <= 1 << 53)
                .or_else(|| n.as_u64().map(|u| u <= 1 << 53))
                .unwrap_or(false);
            if !ok {
                bail!("JCS: only integers with |n| <= 2^53 are supported, got {n}");
            }
            out.push_str(&n.to_string());
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            if let Some(k) = keys.iter().find(|k| k.chars().any(|c| c as u32 > 0xFFFF)) {
                bail!("JCS: object key {k:?} outside the BMP is not supported");
            }
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k)?);
                out.push(':');
                write_jcs(&m[k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jcs_sorts_and_compacts() {
        let v = json!({"b": [1, {"z": null, "a": true}], "a": "x\u{0007}\"é", "c": -3});
        assert_eq!(
            jcs(&v).unwrap(),
            r#"{"a":"x\u0007\"é","b":[1,{"a":true,"z":null}],"c":-3}"#
        );
    }

    #[test]
    fn jcs_rejects_floats() {
        assert!(jcs(&json!({"a": 1.5})).is_err());
    }

    #[test]
    fn aid_hash_is_order_independent() {
        let a = r#"{"version":"guard-aid/1","name":"n","model":{"server":"s","path":"/v1/messages","model":"m"},
            "systemPromptSha256":"0x00","tools":[],"notaryKeys":["0x02"],"actions":{"targets":["0x0000000000000000000000000000000000000001"]}}"#;
        let b = r#"{"actions":{"targets":["0x0000000000000000000000000000000000000001"]},"notaryKeys":["0x02"],"tools":[],
            "systemPromptSha256":"0x00","model":{"path":"/v1/messages","model":"m","server":"s"},"name":"n","version":"guard-aid/1"}"#;
        let (a, b) = (Aid::parse(a).unwrap(), Aid::parse(b).unwrap());
        assert_eq!(a.hash, b.hash);
        assert!(
            a.allows_target(&Address::parse("0x0000000000000000000000000000000000000001").unwrap())
        );
        assert!(!a
            .allows_target(&Address::parse("0x0000000000000000000000000000000000000002").unwrap()));
    }

    #[test]
    fn system_prompt_check() {
        let h = sha256_hex(b"hello");
        let text = format!(
            r#"{{"version":"guard-aid/1","name":"n","model":{{"server":"s","path":"/p","model":"m"}},
            "systemPromptSha256":"{h}","notaryKeys":[],"actions":{{"targets":[]}}}}"#
        );
        let aid = Aid::parse(&text).unwrap();
        aid.check_system_prompt("hello").unwrap();
        assert!(aid.check_system_prompt("hello ").is_err());
    }
}
