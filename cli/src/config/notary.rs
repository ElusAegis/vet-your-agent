use crate::tlsn::commit::session::CommitSession;
use crate::tlsn::notary::NotarySignature;
use crate::tlsn::session_label::{SessionLabel, SessionSigner};
use derive_builder::Builder;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use tlsn::config::tls_commit::mpc::NetworkSetting;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum NotaryMode {
    Ephemeral,
    RemoteNonTLS,
    RemoteTLS,
}

#[derive(Builder, Clone, Debug, Serialize, Deserialize)]
#[builder(pattern = "owned")]
pub struct NotaryConfig {
    /// The domain of the notary server
    pub domain: String,
    /// The port of the notary server
    #[builder(setter(into))]
    pub port: u16,
    /// Notary type
    #[builder(default = "NotaryMode::Ephemeral")]
    pub mode: NotaryMode,
    /// Maximum total number of bytes sent over the whole session
    pub max_total_sent: usize,
    /// Maximum total number of bytes received over the whole session
    pub max_total_recv: usize,
    /// Defer decryption of messages until the end of the session
    #[builder(default = "true")]
    pub defer_decryption: bool,
    /// Maximum total number of bytes decrypted in the online phase
    #[builder(default = "0")]
    pub max_decrypted_online: usize,
    /// TLS records that each side can send. `None`: tlsn's estimate, which is
    /// for one exchange.
    #[builder(default)]
    pub max_records: Option<usize>,
    /// Network optimization strategy
    #[builder(default)]
    pub network_optimization: NetworkSetting,
    /// Signature algorithm to request for the attestation
    #[builder(default)]
    pub signature: NotarySignature,
    /// GUARD session label v1.2: send a host-signed GRD1 preamble for this
    /// (chainId, account, slot) before the session. Only for remote notaries
    /// run with `--session-log`; an error with the ephemeral one. Runtime only
    /// (holds the host key), never serialised.
    #[builder(default)]
    #[serde(skip)]
    pub guard_session: Option<GuardSession>,
    /// Commit-first session (guard `docs/SESSIONS.md`): commit to the
    /// connection on L1 before the request, which carries the result. Any
    /// notary will do. Not with `guard_session`.
    #[builder(default)]
    #[serde(skip)]
    pub commit: Option<CommitSession>,
}

/// A GUARD session to request from a `--session-log` notary.
#[derive(Clone, Debug)]
pub struct GuardSession {
    pub label: SessionLabel,
    /// The account's `sessionHost` key; signs the `SessionRequest`.
    pub host_key: Arc<SessionSigner>,
    /// Where the notary's SessionStart is saved (fsync'ed) as soon as the
    /// session is admitted, before the MPC starts. Defaults to the proofs dir.
    pub start_dir: Option<PathBuf>,
    /// Allow the label over a plaintext notary connection (`RemoteNonTLS`).
    /// Local tests only: on-path, anyone can replay the signed request first
    /// and burn the slot under the host's name.
    pub allow_plaintext: bool,
    /// The drand chain the notary admits on (optional): when set, the
    /// notary's drand round is verified here too and must be fresh.
    pub drand_chain: Option<crate::tlsn::session_label::ChainInfo>,
    /// Accept `drand_chain` when it is the public local test beacon (tests
    /// and demos only; refused otherwise, before the slot is requested).
    pub allow_test_beacon: bool,
    /// Checked before the slot is requested: worst-case drand round age +
    /// expected session time must fit the attesters' `--max-session-age`.
    pub budget: crate::tlsn::session_label::SessionBudget,
    /// Session label v1.4: the host collects the witness acks itself (no
    /// GRD1 preamble; the notary runs plain TLSNotary).
    pub client_acks: Option<ClientAcks>,
    /// Session label v1.5: this session is step `step >= 1` of the slot,
    /// admitted with a `GRD5` StepRequest (no drand round, no witnesses:
    /// the step chains to the slot's step-0 start and the previous step's
    /// attestation). `None`: step 0, exactly v1.3.
    pub step: Option<GuardStep>,
}

/// A later step of an admitted slot (session label v1.5).
#[derive(Clone, Debug)]
pub struct GuardStep {
    pub step: u32,
    /// Hash of the attestation of step `step - 1` (its `prevAttestation`).
    pub prev_attestation: [u8; 32],
    /// The slot's step-0 start (the notary's SessionStart).
    pub start: crate::tlsn::session_label::SessionStart,
}

/// Session label v1.4 settings of the host.
#[derive(Clone, Debug)]
pub struct ClientAcks {
    /// Witness endpoints (`0xADDRESS` -> base URL).
    pub witnesses: std::collections::HashMap<[u8; 20], String>,
    /// JSON-RPC of the account's chain (witnessPolicy(), ackMode()).
    pub rpc_url: String,
    /// drand HTTP API (the round the client random binds).
    pub drand_url: String,
    pub timeout: std::time::Duration,
    /// Attack demos and tests only: reuse this saved bundle instead of
    /// collecting acks (a second session under the same client random).
    pub reuse: Option<std::path::PathBuf>,
}

impl NotaryConfig {
    pub fn builder() -> NotaryConfigBuilder {
        NotaryConfigBuilder::default()
    }

    /// Create a copy with updated total_sent value
    pub fn with_total_sent(&self, total_sent: usize) -> Self {
        let mut new = self.clone();
        new.max_total_sent = total_sent;
        new
    }
}
