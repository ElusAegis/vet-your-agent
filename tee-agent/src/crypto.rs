//! Hashing helpers and the ECIES used by guard.tee.v1 (guard `docs/tee-session-spec.md`, "Encodings"). A copy of
//! ElusAegis/guard `attester/src/tee/crypto.rs`; keep in sync.
//!
//! Every non-EIP-712 digest is `keccak256` over 32-byte words: `keccak256(tag)` first, then the fields, each as its
//! ABI word (`abi.encode` of static types). ECIES: secp256k1 ECDH with a fresh ephemeral key, HKDF-SHA256 and
//! ChaCha20-Poly1305 with a zero nonce (the key is used once).

use alloy::primitives::{keccak256, Address, B256, U256};
use anyhow::{ensure, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey};
use rand_core::OsRng;
use sha2::Sha256;

pub const TAG_QUOTE: &str = "GUARD-SIM-TEE-QUOTE-v1";
pub const TAG_REPORT: &str = "GUARD-TEE-REPORT-v1";
pub const TAG_SHARE: &str = "GUARD-TEE-SHARE-v1";
pub const TAG_SEED: &str = "GUARD-TEE-SEED-v1";
pub const TAG_DRAW: &str = "GUARD-TEE-DRAW-v1";
pub const TAG_OUTCOME: &str = "GUARD-TEE-OUTCOME-v1";
pub const TAG_BUNDLE: &str = "GUARD-TEE-ESCROW-BUNDLE-v1";
pub const TAG_WITNESS_SHARE: &str = "GUARD-TEE-WITNESS-SHARE-v1";
pub const TAG_WITNESS_ENC: &str = "GUARD-TEE-WITNESS-ENC-v1";
pub const ECIES_SALT: &[u8] = b"GUARD-TEE-ECIES-v1";
/// Compressed SEC1 secp256k1 public key length.
pub const PUBKEY_LEN: usize = 33;

/// `keccak256(tag)`.
pub fn tag(s: &str) -> B256 {
    keccak256(s.as_bytes())
}

/// ABI word of an address.
pub fn addr_word(a: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a.as_slice());
    w
}

/// ABI word of an unsigned integer.
pub fn u64_word(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

/// `keccak256(keccak256(tag) || w0 || w1 || ...)`.
pub fn tagged(tag_str: &str, words: &[[u8; 32]]) -> B256 {
    let mut buf = Vec::with_capacity(32 * (words.len() + 1));
    buf.extend_from_slice(tag(tag_str).as_slice());
    for w in words {
        buf.extend_from_slice(w);
    }
    keccak256(&buf)
}

/// Compressed SEC1 bytes of a secret key's public key.
pub fn public_sec1(sk: &SecretKey) -> Vec<u8> {
    sk.public_key().to_encoded_point(true).as_bytes().to_vec()
}

fn derive_key(shared_x: &[u8], eph: &[u8], recipient: &[u8]) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(ECIES_SALT), shared_x);
    let mut info = Vec::with_capacity(eph.len() + recipient.len());
    info.extend_from_slice(eph);
    info.extend_from_slice(recipient);
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key)
        .map_err(|_| anyhow::anyhow!("HKDF expand"))?;
    Ok(key)
}

/// Encrypt `plaintext` to the compressed secp256k1 key `recipient`: `E (33 bytes) || ChaCha20-Poly1305(key, 0,
/// aad = E || recipient)`, `key = HKDF-SHA256(salt = "GUARD-TEE-ECIES-v1", ikm = x(e * P), info = E || P)`.
pub fn seal(recipient: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        recipient.len() == PUBKEY_LEN,
        "recipient key must be a {PUBKEY_LEN}-byte compressed secp256k1 key"
    );
    let p = PublicKey::from_sec1_bytes(recipient).context("recipient key is not on secp256k1")?;
    let e = SecretKey::random(&mut OsRng);
    let eph = public_sec1(&e);
    let shared = k256::ecdh::diffie_hellman(e.to_nonzero_scalar(), p.as_affine());
    let key = derive_key(shared.raw_secret_bytes().as_slice(), &eph, recipient)?;
    let mut aad = eph.clone();
    aad.extend_from_slice(recipient);
    let ct = ChaCha20Poly1305::new(&key.into())
        .encrypt(
            &[0u8; 12].into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("ECIES encryption failed"))?;
    let mut out = eph;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a [`seal`] ciphertext with `sk`.
pub fn open(sk: &SecretKey, ciphertext: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        ciphertext.len() > PUBKEY_LEN + 16,
        "ECIES ciphertext too short"
    );
    let (eph, ct) = ciphertext.split_at(PUBKEY_LEN);
    let e = PublicKey::from_sec1_bytes(eph).context("ECIES ephemeral key is not on secp256k1")?;
    let me = public_sec1(sk);
    let shared = k256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), e.as_affine());
    let key = derive_key(shared.raw_secret_bytes().as_slice(), eph, &me)?;
    let mut aad = eph.to_vec();
    aad.extend_from_slice(&me);
    ChaCha20Poly1305::new(&key.into())
        .decrypt(&[0u8; 12].into(), Payload { msg: ct, aad: &aad })
        .map_err(|_| anyhow::anyhow!("ECIES decryption failed (wrong key or tampered ciphertext)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_round_trip_and_tamper() {
        let sk = SecretKey::random(&mut OsRng);
        let ct = seal(&public_sec1(&sk), b"share bytes").unwrap();
        assert_eq!(open(&sk, &ct).unwrap(), b"share bytes");
        let mut bad = ct.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open(&sk, &bad).is_err());
        let other = SecretKey::random(&mut OsRng);
        assert!(open(&other, &ct).is_err());
    }

    #[test]
    fn tagged_is_keccak_of_words() {
        let a = Address::repeat_byte(0x11);
        let h = tagged(TAG_SHARE, &[addr_word(a), u64_word(7)]);
        let mut buf = keccak256(TAG_SHARE).to_vec();
        buf.extend_from_slice(&[0u8; 12]);
        buf.extend_from_slice(a.as_slice());
        buf.extend_from_slice(&U256::from(7u64).to_be_bytes::<32>());
        assert_eq!(h, keccak256(&buf));
    }
}
