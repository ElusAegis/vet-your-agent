use crate::Error;
use mpc_tls::SessionKeys;
use mpz_common::Context;
use tlsn_core::config::tls_commit::{
    TlsCommitConfig,
    mpc::{MpcTlsConfig, NetworkSetting},
};
use tlsn_deap::Deap;

mod prover;
pub(crate) use prover::{ProverMpc, ProverMpcDeps, ProverProxyDeps, ProverZk};

mod verifier;
pub(crate) use verifier::{VerifierMpcDeps, VerifierProxyDeps, VerifierZk};

#[derive(Debug)]
pub(crate) enum ProverDeps {
    Mpc(Box<ProverMpcDeps>),
    Proxy(ProverProxyDeps),
}

impl ProverDeps {
    pub(crate) fn new(config: TlsCommitConfig, ctx: Context, client_random: Option<[u8; 32]>) -> Self {
        match config {
            TlsCommitConfig::Mpc(config) => Self::Mpc(Box::new(ProverMpcDeps::new(&config, ctx, client_random))),
            TlsCommitConfig::Proxy(config) => Self::Proxy(ProverProxyDeps::new(&config, ctx)),
            _ => unreachable!("unknown TLS commit config variant"),
        }
    }

    pub(crate) async fn setup(&mut self) -> Result<(), Error> {
        match self {
            Self::Mpc(deps) => deps.setup().await,
            Self::Proxy(deps) => deps.setup().await,
        }
    }
}

#[derive(Debug)]
pub(crate) enum VerifierDeps {
    Mpc(VerifierMpcDeps),
    Proxy(VerifierProxyDeps),
}

impl VerifierDeps {
    pub(crate) fn new(
        config: &TlsCommitConfig,
        ctx: Context,
        client_random: Option<[u8; 32]>,
        check: Option<mpc_tls::ClientRandomCheck>,
        server_data: Option<mpc_tls::ServerDataHook>,
    ) -> Self {
        match config {
            TlsCommitConfig::Mpc(config) => {
                Self::Mpc(VerifierMpcDeps::new(config, ctx, client_random, check, server_data))
            }
            TlsCommitConfig::Proxy(config) => Self::Proxy(VerifierProxyDeps::new(config, ctx)),
            _ => unreachable!("unknown TLS commit config variant"),
        }
    }

    pub(crate) async fn setup(&mut self) -> Result<(), Error> {
        match self {
            Self::Mpc(deps) => deps.setup().await,
            Self::Proxy(deps) => deps.setup().await,
        }
    }
}

fn build_mpc_tls_config(
    config: &MpcTlsConfig,
    client_random: Option<[u8; 32]>,
    check: Option<mpc_tls::ClientRandomCheck>,
    server_data: Option<mpc_tls::ServerDataHook>,
) -> mpc_tls::Config {
    let mut builder = mpc_tls::Config::builder();

    // GUARD patch: follower only: run before it first helps reveal server data.
    if let Some(hook) = server_data {
        builder.server_data_hook(hook);
    }

    // GUARD patch: follower only: its own policy on the leader's random.
    if let Some(check) = check {
        builder.client_random_check(check);
    }

    // GUARD patch: leader: the ClientHello random; follower: the expected one.
    if let Some(client_random) = client_random {
        builder.client_random(client_random);
    }

    builder
        .defer_decryption(config.defer_decryption_from_start())
        .max_sent(config.max_sent_data())
        .max_recv_online(config.max_recv_data_online())
        .max_recv(config.max_recv_data());

    if let Some(max_sent_records) = config.max_sent_records() {
        builder.max_sent_records(max_sent_records);
    }

    if let Some(max_recv_records_online) = config.max_recv_records_online() {
        builder.max_recv_records_online(max_recv_records_online);
    }

    if let NetworkSetting::Latency = config.network() {
        builder.low_bandwidth();
    }

    builder.build().unwrap()
}

fn translate_keys<Mpc, Zk>(keys: &mut SessionKeys, vm: &Deap<Mpc, Zk>) {
    keys.client_write_key = vm
        .translate(keys.client_write_key)
        .expect("VM memory should be consistent");
    keys.client_write_iv = vm
        .translate(keys.client_write_iv)
        .expect("VM memory should be consistent");
    keys.server_write_key = vm
        .translate(keys.server_write_key)
        .expect("VM memory should be consistent");
    keys.server_write_iv = vm
        .translate(keys.server_write_iv)
        .expect("VM memory should be consistent");
    keys.server_write_mac_key = vm
        .translate(keys.server_write_mac_key)
        .expect("VM memory should be consistent");
}
