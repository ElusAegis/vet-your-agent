//! guard.tee.v1 messages and digests. A copy of ElusAegis/guard `attester/src/tee/wire.rs` (the witness side);
//! the spec is guard's `docs/tee-session-spec.md`. Keep the two in sync: `tests/vectors.rs` checks this copy
//! against `tests/vectors/tee.json`, which guard's `attester/tests/tee_vectors.rs` writes.

use super::crypto::{
    addr_word, tagged, u64_word, TAG_BUNDLE, TAG_DRAW, TAG_QUOTE, TAG_REPORT, TAG_SEED, TAG_SHARE,
};
use alloy::primitives::{keccak256, Address, Bytes, Signature, B256, U256};
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use alloy::sol_types::{eip712_domain, Eip712Domain, SolStruct};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const VERSION: &str = "guard.tee.v1";
/// The simulated TEE platform (quotes signed by a vendor key the AID lists; see the spec's "Simulation").
pub const PLATFORM_SIM: &str = "guard-sim-tee/1";
/// The stated-distribution weights must sum to this.
pub const DIST_TOTAL: u64 = 10_000;

alloy::sol! {
    /// Host-signed request to admit an enclave for `(chainId, account, slot)` on drand round `drandRound`.
    #[derive(Debug)]
    struct TeeAdmitRequest {
        uint256 chainId;
        address account;
        uint64 slot;
        uint64 drandRound;
        address enclave;
        bytes32 quoteHash;
        uint64 expiry;
    }

    /// Witness-signed admission: the witness bound `(chainId, account, slot)` to `enclave` as entry `seq` of its
    /// public log and encrypted a share committed by `shareCommit` to the enclave.
    #[derive(Debug)]
    struct TeeAdmission {
        address witness;
        uint64 seq;
        uint256 chainId;
        address account;
        uint64 slot;
        uint64 drandRound;
        address enclave;
        bytes32 shareCommit;
        bytes32 witnessEncKeyHash;
        uint64 admittedAt;
    }
}

/// `{name: "GUARD TeeWitness", version: "1", chainId}`, no verifyingContract.
pub fn witness_domain(chain_id: u64) -> Eip712Domain {
    eip712_domain! { name: "GUARD TeeWitness", version: "1", chain_id: chain_id, }
}

/// `(chainId, account, slot)`: what one admission per slot is counted over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Label {
    pub chain_id: u64,
    pub account: Address,
    pub slot: u64,
}

/// A TEE quote. Simulated platform: `signature` is the vendor key's ECDSA over [`Quote::digest`]; on real hardware
/// this is a Nitro attestation document or a TDX/SEV quote whose report data is [`report_data`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Quote {
    pub platform: String,
    pub measurement: B256,
    pub report_data: B256,
    pub vendor: Address,
    pub signature: Bytes,
}

impl Quote {
    /// `tagged("GUARD-SIM-TEE-QUOTE-v1", measurement, reportData)`.
    pub fn digest(&self) -> B256 {
        quote_digest(self.measurement, self.report_data)
    }

    /// `keccak256(digest || signature)`: what the host's request names.
    pub fn hash(&self) -> B256 {
        let mut b = self.digest().to_vec();
        b.extend_from_slice(&self.signature);
        keccak256(&b)
    }

    /// Check the vendor signature (simulated platform only).
    pub fn verify_sim(&self) -> Result<()> {
        ensure!(
            self.platform == PLATFORM_SIM,
            "quote platform {:?} is not {PLATFORM_SIM:?}",
            self.platform
        );
        let got = recover(self.digest(), &self.signature).context("quote signature")?;
        ensure!(
            got == self.vendor,
            "quote is signed by {got}, not by its vendor {}",
            self.vendor
        );
        Ok(())
    }
}

pub fn quote_digest(measurement: B256, report_data: B256) -> B256 {
    tagged(TAG_QUOTE, &[measurement.0, report_data.0])
}

/// What a quote's report data binds: the session's label, the AID, the enclave's signing address and its
/// encryption key. A fresh key pair per session, so a quote names exactly one session.
pub fn report_data(label: &Label, aid_hash: B256, enclave: Address, enc_key: &[u8]) -> B256 {
    tagged(
        TAG_REPORT,
        &[
            u64_word(label.chain_id),
            addr_word(label.account),
            u64_word(label.slot),
            aid_hash.0,
            addr_word(enclave),
            keccak256(enc_key).0,
        ],
    )
}

/// The enclave's session identity, produced by `Begin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnclaveHello {
    pub enclave: Address,
    /// Compressed secp256k1 key the witnesses encrypt shares to.
    pub enc_key: Bytes,
    pub quote: Quote,
}

/// Host -> witness.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdmitRequest {
    pub label: Label,
    pub aid_hash: B256,
    pub drand_round: u64,
    /// The round's BLS signature (48 bytes, quicknet).
    pub drand_signature: Bytes,
    pub hello: EnclaveHello,
    pub expiry: u64,
    /// The account's `sessionHost` over [`admit_request_digest`].
    pub host_signature: Bytes,
}

pub fn admit_request_digest(
    label: &Label,
    drand_round: u64,
    enclave: Address,
    quote_hash: B256,
    expiry: u64,
) -> B256 {
    TeeAdmitRequest {
        chainId: U256::from(label.chain_id),
        account: label.account,
        slot: label.slot,
        drandRound: drand_round,
        enclave,
        quoteHash: quote_hash,
        expiry,
    }
    .eip712_signing_hash(&witness_domain(label.chain_id))
}

impl AdmitRequest {
    pub fn digest(&self) -> B256 {
        admit_request_digest(
            &self.label,
            self.drand_round,
            self.hello.enclave,
            self.hello.quote.hash(),
            self.expiry,
        )
    }

    /// Build and sign (host side; tests and tools).
    #[allow(clippy::too_many_arguments)]
    pub fn signed(
        host: &PrivateKeySigner,
        label: Label,
        aid_hash: B256,
        drand_round: u64,
        drand_signature: Bytes,
        hello: EnclaveHello,
        expiry: u64,
    ) -> Result<Self> {
        let mut r = Self {
            label,
            aid_hash,
            drand_round,
            drand_signature,
            hello,
            expiry,
            host_signature: Bytes::new(),
        };
        r.host_signature = sign(host, r.digest())?;
        Ok(r)
    }
}

/// A witness's signed admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Admission {
    pub witness: Address,
    pub seq: u64,
    pub label: Label,
    pub drand_round: u64,
    pub enclave: Address,
    pub share_commit: B256,
    /// The witness's compressed secp256k1 encryption key: the enclave escrows the outcome to it.
    pub witness_enc_key: Bytes,
    pub admitted_at: u64,
    pub signature: Bytes,
}

impl Admission {
    pub fn digest(&self) -> B256 {
        TeeAdmission {
            witness: self.witness,
            seq: self.seq,
            chainId: U256::from(self.label.chain_id),
            account: self.label.account,
            slot: self.label.slot,
            drandRound: self.drand_round,
            enclave: self.enclave,
            shareCommit: self.share_commit,
            witnessEncKeyHash: keccak256(&self.witness_enc_key),
            admittedAt: self.admitted_at,
        }
        .eip712_signing_hash(&witness_domain(self.label.chain_id))
    }

    pub fn verify(&self) -> Result<()> {
        let got = recover(self.digest(), &self.signature).context("admission signature")?;
        ensure!(
            got == self.witness,
            "admission signed by {got}, claims witness {}",
            self.witness
        );
        Ok(())
    }
}

/// The witness's `SessionStart(chainId, account, slot, host, startedAt)` signature, `startedAt = roundTime(round)`:
/// every witness signs the same digest, so a quorum of them aborts the slot through the account's verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartSignature {
    pub witness: Address,
    pub host: Address,
    pub started_at: u64,
    pub signature: Bytes,
}

/// Witness -> host.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdmitResponse {
    pub admission: Admission,
    /// ECIES of the 32-byte share to `hello.encKey`.
    pub encrypted_share: Bytes,
    pub session_start: StartSignature,
}

/// `tagged("GUARD-TEE-SHARE-v1", enclave, share)`.
pub fn share_commit(enclave: Address, share: B256) -> B256 {
    tagged(TAG_SHARE, &[addr_word(enclave), share.0])
}

/// A share revealed in the outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevealedShare {
    pub witness: Address,
    pub share: B256,
}

/// `tagged("GUARD-TEE-SEED-v1", chainId, account, slot, drandRandomness, w_1, s_1, ..., w_m, s_m)` with the shares
/// sorted by witness address (ascending, no duplicates).
pub fn seed(label: &Label, drand_randomness: [u8; 32], shares: &[RevealedShare]) -> Result<B256> {
    let mut words = vec![
        u64_word(label.chain_id),
        addr_word(label.account),
        u64_word(label.slot),
        drand_randomness,
    ];
    let mut prev: Option<Address> = None;
    for s in shares {
        ensure!(
            prev.is_none_or(|p| p < s.witness),
            "shares must be sorted by witness address without duplicates"
        );
        prev = Some(s.witness);
        words.push(addr_word(s.witness));
        words.push(s.share.0);
    }
    Ok(tagged(TAG_SEED, &words))
}

/// `uint256(tagged("GUARD-TEE-DRAW-v1", seed)) mod 10000`.
pub fn draw(seed: B256) -> u64 {
    let h = tagged(TAG_DRAW, &[seed.0]);
    (U256::from_be_bytes(h.0) % U256::from(DIST_TOTAL)).to::<u64>()
}

/// On-chain inputs the enclave read at `blockNumber` (witnesses re-read and compare).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub block_number: u64,
    pub block_hash: B256,
    pub block_timestamp: u64,
    /// `balanceOf(account)` per asset of `aid.tee.inputs.assets`, in that order, decimal.
    pub balances: Vec<String>,
    /// `oracle.priceUsd(asset)` (USD, 1e18) per asset, in that order, decimal.
    pub prices: Vec<String>,
}

/// What the enclave did in one session. Signed by the enclave, escrowed to the witnesses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutcomeBody {
    pub version: String,
    pub label: Label,
    pub aid_hash: B256,
    pub drand_round: u64,
    pub drand_signature: Bytes,
    pub enclave: Address,
    pub admissions: Vec<Admission>,
    pub shares: Vec<RevealedShare>,
    pub seed: B256,
    pub inputs: Inputs,
    /// The exact model API request body the enclave sent (spec v1.1 shape).
    pub request_body: String,
    /// The exact response body.
    pub response_body: String,
    /// `"pick"`: the model's ```` ```guard ```` block; `"sample"`: the stated distribution sampled with `draw`.
    pub decision: String,
    pub draw: Option<u64>,
    /// The guard JSON the enclave settled on (`{"intent": ...}` or `{"noAction": true, ...}`).
    pub envelope: serde_json::Value,
}

/// `keccak256(keccak256("GUARD-TEE-OUTCOME-v1") || sha256(body))`, signed by the enclave.
pub fn outcome_digest(body: &[u8]) -> B256 {
    tagged(
        super::crypto::TAG_OUTCOME,
        &[<[u8; 32]>::from(Sha256::digest(body))],
    )
}

/// The enclave's signed outcome: `body` is the exact JSON text of an [`OutcomeBody`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SealedOutcome {
    pub body: String,
    pub signature: Bytes,
}

/// Escrow plaintexts are padded with spaces to a multiple of this, so the ciphertext length says little.
pub const ESCROW_PAD: usize = 16 * 1024;

/// One witness's escrow: the sealed outcome, padded, ECIES-encrypted to its `witnessEncKey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EscrowEntry {
    pub witness: Address,
    pub ciphertext: Bytes,
}

/// Host -> witness, and witness -> witness: every admitting witness's escrow, signed by the enclave. A witness
/// that receives it from the host first passes it to its peers and only then answers, so by the time the host
/// can read any attestation every honest recipient already holds its escrow: the host cannot peek at one
/// witness's answer and then withhold the rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EscrowBundle {
    pub label: Label,
    pub enclave: Address,
    pub entries: Vec<EscrowEntry>,
    /// The enclave's signature over [`EscrowBundle::digest`].
    pub signature: Bytes,
}

impl EscrowBundle {
    /// `tagged("GUARD-TEE-ESCROW-BUNDLE-v1", chainId, account, slot, enclave, w_1, keccak256(ct_1), ...)`, entries
    /// in the bundle's order.
    pub fn digest(&self) -> B256 {
        let mut words = vec![
            u64_word(self.label.chain_id),
            addr_word(self.label.account),
            u64_word(self.label.slot),
            addr_word(self.enclave),
        ];
        for e in &self.entries {
            words.push(addr_word(e.witness));
            words.push(keccak256(&e.ciphertext).0);
        }
        tagged(TAG_BUNDLE, &words)
    }

    /// The enclave signed it, and no witness appears twice.
    pub fn verify(&self) -> Result<()> {
        let got = recover(self.digest(), &self.signature).context("escrow bundle signature")?;
        ensure!(
            got == self.enclave,
            "escrow bundle signed by {got}, not by enclave {}",
            self.enclave
        );
        let mut seen = std::collections::BTreeSet::new();
        for e in &self.entries {
            ensure!(
                seen.insert(e.witness),
                "escrow bundle lists witness {} twice",
                e.witness
            );
        }
        Ok(())
    }

    pub fn entry(&self, witness: Address) -> Option<&EscrowEntry> {
        self.entries.iter().find(|e| e.witness == witness)
    }
}

/// Witness -> anyone: the attestation for the slot (also served on the witness's public feed).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EscrowResponse {
    pub label: Label,
    pub witness: Address,
    pub outcome_hash: B256,
    pub deadline: u64,
    /// Profile A signature over the verifier's `Attestation` digest.
    pub signature: Bytes,
    /// `IGuardAccount.Intent` call fields (absent for a no-op); slot, window and inputCommitment are in `noAction`'s
    /// place: the label and the GUARD-CONTEXT.
    pub intent: Option<IntentArgs>,
    /// `recordNoAction` arguments (absent for an intent).
    pub no_action: Option<NoActionArgs>,
    pub received_at: u64,
}

/// `executeAgent` intent: the call plus the window and input commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntentArgs {
    pub target: Address,
    /// Wei, decimal.
    pub value: String,
    pub data: Bytes,
    pub gas_limit: u64,
    pub slot: u64,
    pub not_before: u64,
    pub deadline: u64,
    pub input_commitment: B256,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoActionArgs {
    pub slot: u64,
    pub not_before: u64,
    pub deadline: u64,
    pub input_commitment: B256,
}

/// 65-byte `r || s || v` (v = 27/28).
pub fn sign(key: &PrivateKeySigner, digest: B256) -> Result<Bytes> {
    Ok(key
        .sign_hash_sync(&digest)
        .context("signing")?
        .as_bytes()
        .to_vec()
        .into())
}

pub fn recover(digest: B256, sig: &[u8]) -> Result<Address> {
    let s = Signature::try_from(sig).context("expected a 65-byte signature")?;
    ensure!(
        s.normalize_s().is_none(),
        "high-s signature (not canonical)"
    );
    s.recover_address_from_prehash(&digest)
        .context("signature does not recover")
}
