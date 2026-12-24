//! The hash that names an attestation: that of its header, as the notary
//! signs it.

use crate::encoding::keccak256;
use anyhow::{bail, Context, Result};
use serde_json::Value;

/// `keccak256(BCS(attestation.header))`: the digest that a secp256k1eth
/// signature of the notary is over.
pub fn attestation_hash(att: &tlsn::attestation::Attestation) -> Result<[u8; 32]> {
    header_hash(&serde_json::to_value(&att.header).context("serialising attestation header")?)
}

/// [`attestation_hash`] of the attestation inside a JSON presentation.
pub fn presentation_attestation_hash(presentation: &Value) -> Result<[u8; 32]> {
    header_hash(&presentation["attestation"]["header"])
}

/// [`attestation_hash`] of an attestation header as tlsn serialises it to
/// JSON (`{"id":[16],"version":0,"root":{"alg":n,"value":[..]}}`).
fn header_hash(header: &Value) -> Result<[u8; 32]> {
    let id = json_bytes(&header["id"], "header.id")?;
    anyhow::ensure!(id.len() == 16, "header.id must be 16 bytes");
    let version = header["version"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .context("header.version")?;
    let alg = header["root"]["alg"]
        .as_u64()
        .and_then(|v| u8::try_from(v).ok())
        .context("header.root.alg")?;
    let root = json_bytes(&header["root"]["value"], "header.root.value")?;
    anyhow::ensure!(root.len() < 128, "header.root too long");
    let mut b = id;
    b.extend_from_slice(&version.to_le_bytes());
    b.push(alg);
    b.push(root.len() as u8);
    b.extend_from_slice(&root);
    Ok(keccak256(&b))
}

fn json_bytes(v: &Value, what: &str) -> Result<Vec<u8>> {
    match v {
        Value::Array(a) => a
            .iter()
            .map(|b| {
                b.as_u64()
                    .filter(|x| *x < 256)
                    .map(|x| x as u8)
                    .with_context(|| format!("{what}: not a byte"))
            })
            .collect(),
        Value::String(h) => hex::decode(h.trim_start_matches("0x")).context(what.to_string()),
        _ => bail!("{what}: not a byte array"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_hash_matches_the_solidity_rule() {
        // keccak256(abi.encodePacked(headerId, uint32(0), uint8(3), uint8(32), root))
        let h = serde_json::json!({"id": vec![1u8; 16], "version": 0,
            "root": {"alg": 3, "value": vec![2u8; 32]}});
        let mut b = vec![1u8; 16];
        b.extend_from_slice(&[0, 0, 0, 0, 3, 32]);
        b.extend_from_slice(&[2u8; 32]);
        assert_eq!(header_hash(&h).unwrap(), keccak256(&b));
        let mut wrong = h.clone();
        wrong["id"] = serde_json::json!(vec![1u8; 15]);
        assert!(header_hash(&wrong).is_err());
    }
}
