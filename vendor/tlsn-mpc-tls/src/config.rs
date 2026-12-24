use derive_builder::Builder;
use hmac_sha256::NetworkMode;

/// Number of TLS protocol bytes that will be sent.
const PROTOCOL_DATA_SENT: usize = 32;
/// Number of TLS protocol bytes that will be received.
const PROTOCOL_DATA_RECV: usize = 32;

/// Number of TLS protocol records that we need to allocate in addition
/// to the application data records.
const PROTOCOL_RECORD_COUNT_SENT: usize = 2;
/// Number of TLS protocol records that we need to allocate in addition
/// to the application data records.
const PROTOCOL_RECORD_COUNT_RECV: usize = 2;

/// Computes the record count configuration given the data volume.
///
/// Accurately estimating a good default is challenging as we do not
/// know exactly how much data will be packed into each record in advance.
pub(crate) fn default_record_count(max_data: usize) -> usize {
    // We assume a minimum of 8 records for the first 4KB.
    const MIN: usize = 8;

    // Then we estimate that after 4KB of data is transmitted that they will
    // average 4KB in size.
    let remainder = max_data.saturating_sub(4096);
    let count = remainder.div_ceil(4096);

    // For example, if max_data=32KB then this will return 15. That will result
    // in about 3MB upload from prover to verifier.
    MIN + count
}

/// MPC-TLS configuration.
#[derive(Debug, Clone, Builder)]
#[builder(build_fn(skip))]
pub struct Config {
    /// Defers decryption of received data until after the MPC-TLS connection is
    /// closed.
    ///
    /// The received data will be decrypted locally without MPC, thus improving
    /// bandwidth usage and performance.
    pub(crate) defer_decryption: bool,
    /// Maximum number of sent TLS records. Data is transmitted in records up to
    /// 16KB long.
    pub(crate) max_sent_records: usize,
    /// Maximum number of sent bytes.
    pub(crate) max_sent: usize,
    /// Maximum number of received TLS records to be decrypted online, i.e
    /// while the TLS connection is active.
    ///
    /// Data is transmitted in records up to 16KB long.
    pub(crate) max_recv_records_online: usize,
    /// Maximum number of received bytes which will be decrypted while
    /// the TLS connection is active.
    ///
    /// Data which can be decrypted after the TLS connection will be
    /// decrypted for free.
    pub(crate) max_recv_online: usize,
    /// Maximum number of received bytes.
    pub(crate) max_recv: usize,
    /// Network mode for the PRF.
    #[builder(setter(custom))]
    pub(crate) prf: NetworkMode,
    /// GUARD patch: a fixed TLS client random. The leader sends it in its
    /// ClientHello instead of a fresh random one; the follower refuses the
    /// session if the leader's client random differs.
    #[builder(setter(strip_option))]
    pub(crate) client_random: Option<[u8; 32]>,
    /// GUARD patch: a follower-side policy on the leader's client random
    /// (e.g. "never the same client random twice"), run when the leader
    /// sends it, before the ClientHello reaches the server.
    #[builder(setter(strip_option))]
    pub(crate) client_random_check: Option<ClientRandomCheck>,
    /// GUARD patch: a follower-side hook run once, before the follower
    /// first helps the leader learn any server data after the handshake
    /// (see [`ServerDataHook`]).
    #[builder(setter(strip_option))]
    pub(crate) server_data_hook: Option<ServerDataHook>,
}

/// GUARD patch: run by the follower exactly once, BEFORE the first moment
/// the leader can learn any server data after the handshake: before it
/// helps decrypt a received record other than the server's Finished and one
/// 2-byte alert (online), and at the latest before it reveals the server
/// write key at the close. With the hook set, the follower refuses to close
/// (reveal the key) if the leader never sent such a record, so a session
/// that fails before the reply (the server closes or errs first, the
/// connection drops) never runs the hook. An `Err` aborts the session
/// before anything is decrypted. See `record_layer::ServerDataFilter` for
/// the bytes a dishonest leader can still learn first (at most 18).
#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub struct ServerDataHook(pub std::sync::Arc<dyn Fn() -> Result<(), String> + Send + Sync>);

impl std::fmt::Debug for ServerDataHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerDataHook")
    }
}

/// GUARD patch: a follower-side policy on the leader's client random; an
/// `Err` fails the handshake with that message.
#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub struct ClientRandomCheck(
    pub std::sync::Arc<dyn Fn(&[u8; 32]) -> Result<(), String> + Send + Sync>,
);

impl std::fmt::Debug for ClientRandomCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientRandomCheck")
    }
}

impl Config {
    /// Creates a new builder.
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder::default()
    }
}

impl ConfigBuilder {
    /// Optimizes the protocol for low bandwidth networks.
    pub fn low_bandwidth(&mut self) -> &mut Self {
        self.prf = Some(NetworkMode::Reduced);
        self
    }

    /// Builds the configuration.
    pub fn build(&self) -> Result<Config, ConfigBuilderError> {
        let defer_decryption = self.defer_decryption.unwrap_or(true);
        let max_sent = PROTOCOL_DATA_SENT
            + self
                .max_sent
                .ok_or(ConfigBuilderError::UninitializedField("max_sent"))?;
        let mut max_recv_online = self
            .max_recv_online
            .ok_or(ConfigBuilderError::UninitializedField("max_recv_online"))?;
        let mut max_recv = self
            .max_recv
            .ok_or(ConfigBuilderError::UninitializedField("max_recv"))?;

        if max_recv_online > max_recv {
            return Err(ConfigBuilderError::ValidationError(
                "max_recv_online must be less than or equal to max_recv".to_string(),
            ));
        }

        max_recv_online += PROTOCOL_DATA_RECV;
        max_recv += PROTOCOL_DATA_RECV;

        let max_sent_records = self
            .max_sent_records
            .unwrap_or_else(|| PROTOCOL_RECORD_COUNT_SENT + default_record_count(max_sent));
        let max_recv_records_online = self
            .max_recv_records_online
            .unwrap_or_else(|| PROTOCOL_RECORD_COUNT_RECV + default_record_count(max_recv_online));

        let prf = self.prf.unwrap_or(NetworkMode::Normal);

        let client_random = self.client_random.flatten();
        let client_random_check = self.client_random_check.clone().flatten();
        let server_data_hook = self.server_data_hook.clone().flatten();

        Ok(Config {
            client_random,
            client_random_check,
            server_data_hook,
            defer_decryption,
            max_sent_records,
            max_sent,
            max_recv_records_online,
            max_recv_online,
            max_recv,
            prf,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_record_count() {
        assert_eq!(default_record_count(1 << 15), 15);
    }
}
