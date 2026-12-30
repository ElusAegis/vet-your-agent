use crate::tlsn::commit::session::CommitSession;
use crate::tlsn::notary::NotarySignature;
use derive_builder::Builder;
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use tlsn::config::tls_commit::mpc::NetworkSetting;

/// The notary's address unless one is set.
pub const DEFAULT_NOTARY_DOMAIN: &str = "localhost";
pub const DEFAULT_NOTARY_PORT: u16 = 7047;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum NotaryMode {
    Ephemeral,
    RemoteNonTLS,
    RemoteTLS,
}

impl FromStr for NotaryMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ephemeral" => Ok(Self::Ephemeral),
            "remote_non_tls" | "remote-non-tls" => Ok(Self::RemoteNonTLS),
            "remote" | "remote_tls" | "remote-tls" => Ok(Self::RemoteTLS),
            other => Err(format!(
                "invalid notary type '{other}'; expected one of: ephemeral, remote_non_tls, remote"
            )),
        }
    }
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
    /// Network optimization strategy
    #[builder(default)]
    pub network_optimization: NetworkSetting,
    /// Signature algorithm to request for the attestation
    #[builder(default)]
    pub signature: NotarySignature,
    /// Commit-first session (guard `docs/SESSIONS.md`): commit to the
    /// connection on L1 before the request, which carries the result. Any
    /// notary will do.
    #[builder(default)]
    #[serde(skip)]
    pub commit: Option<CommitSession>,
}

impl NotaryConfig {
    pub fn builder() -> NotaryConfigBuilder {
        NotaryConfigBuilder::default()
    }
}
