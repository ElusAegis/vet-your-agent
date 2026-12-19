//! `tee-agent`: the GUARD TEE agent (guard.tee.v1). See `docs/guard-tee.md`.

use ai_passport::session_label::{ChainInfo, DrandClient};
use alloy::primitives::Address;
use alloy::signers::local::PrivateKeySigner;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use tee_agent::aid::TeeSection;
use tee_agent::enclave::{Enclave, EnclaveConfig};
use tee_agent::host::{self, Attack, EnclaveClient, Host};
use tee_agent::sim::{measurement, SimPlatform};

#[derive(Parser)]
#[command(
    name = "tee-agent",
    version,
    about = "GUARD TEE agent (guard.tee.v1): enclave, host and helpers"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

fn key(hex: &str) -> Result<PrivateKeySigner> {
    hex.trim().parse().context("bad secp256k1 private key")
}

#[derive(Subcommand)]
enum Cmd {
    /// Print this binary's measurement (what `aid.tee.measurement` must pin) and, with --vendor-key, the vendor
    /// address (what `aid.tee.vendorKeys` must list).
    Measure {
        #[arg(long, env = "TEE_VENDOR_KEY")]
        vendor_key: Option<String>,
    },
    /// Run the enclave (simulated platform) on a Unix socket. MODEL_API_KEY: the provider key, held only here.
    Enclave {
        #[arg(long)]
        socket: PathBuf,
        /// Simulated platform vendor key (the "hardware" root; never given to the host).
        #[arg(long, env = "TEE_VENDOR_KEY")]
        vendor_key: String,
        #[arg(long, env = "GUARD_RPC")]
        rpc: String,
        /// drand chain info JSON the enclave verifies rounds under.
        #[arg(long)]
        drand_chain: PathBuf,
        /// Port of the model API at aid.model.server.
        #[arg(long, default_value_t = 443)]
        model_port: u16,
        /// Extra CA (PEM) for the model API (the local mock).
        #[arg(long, env = "TLSN_EXTRA_ROOT_CA")]
        model_ca: Option<PathBuf>,
    },
    /// Run slots as the host (the untrusted operator).
    Host {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long, env = "GUARD_RPC")]
        rpc: String,
        #[arg(long)]
        account: Address,
        /// The account's sessionHost key (signs admission requests).
        #[arg(long, env = "TEE_HOST_KEY")]
        host_key: String,
        /// Key paying for submissions (omit: do not submit).
        #[arg(long, env = "TEE_SUBMIT_KEY")]
        submit_key: Option<String>,
        /// Witness base URL (repeatable).
        #[arg(long = "witness", required = true)]
        witnesses: Vec<String>,
        #[arg(long)]
        drand_url: String,
        #[arg(long)]
        drand_chain: PathBuf,
        #[arg(long)]
        aid: PathBuf,
        #[arg(long)]
        system_prompt: PathBuf,
        #[arg(long, default_value_t = 1)]
        slots: u64,
        /// none | parallel:<n> | restart | drop | no-submit | stale-round | fake-admissions
        #[arg(long, default_value = "none")]
        attack: String,
        /// Directory for slot-<n>.json reports.
        #[arg(long)]
        out: PathBuf,
    },
    /// Anyone: submit the account's current slot from the witnesses' published attestations.
    Submit {
        #[arg(long, env = "GUARD_RPC")]
        rpc: String,
        #[arg(long)]
        account: Address,
        #[arg(long, env = "TEE_SUBMIT_KEY")]
        key: String,
        #[arg(long = "witness", required = true)]
        witnesses: Vec<String>,
        #[arg(long)]
        threshold: usize,
    },
    /// Anyone: abort the account's current slot from a quorum of published session starts (after the grace).
    ReportAbort {
        #[arg(long, env = "GUARD_RPC")]
        rpc: String,
        #[arg(long)]
        account: Address,
        #[arg(long, env = "TEE_SUBMIT_KEY")]
        key: String,
        #[arg(long = "witness", required = true)]
        witnesses: Vec<String>,
        #[arg(long)]
        threshold: usize,
        /// Ask the witnesses to declare a scheduled slot missed (its admission window closed unused) first.
        #[arg(long)]
        missed: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();
    match Cli::parse().cmd {
        Cmd::Measure { vendor_key } => {
            let mut v = serde_json::json!({
                "platform": tee_agent::wire::PLATFORM_SIM,
                "measurement": measurement()?,
            });
            if let Some(k) = vendor_key {
                v["vendor"] = serde_json::to_value(key(&k)?.address())?;
            }
            println!("{v}");
        }
        Cmd::Enclave {
            socket,
            vendor_key,
            rpc,
            drand_chain,
            model_port,
            model_ca,
        } => {
            let cfg = EnclaveConfig {
                platform: SimPlatform::new(key(&vendor_key)?, measurement()?),
                drand: ChainInfo::from_file(&drand_chain)?,
                rpc,
                model_port,
                model_ca: model_ca
                    .map(|p| std::fs::read(&p).with_context(|| format!("reading {}", p.display())))
                    .transpose()?,
                api_key: std::env::var("MODEL_API_KEY").context("MODEL_API_KEY is not set")?,
            };
            eprintln!(
                "tee-agent enclave (simulated platform, measurement {}) on {}",
                cfg.platform.measurement(),
                socket.display()
            );
            host::serve_enclave(Arc::new(Enclave::new(cfg)), &socket).await?;
        }
        Cmd::Host {
            socket,
            rpc,
            account,
            host_key,
            submit_key,
            witnesses,
            drand_url,
            drand_chain,
            aid,
            system_prompt,
            slots,
            attack,
            out,
        } => {
            let aid_text = std::fs::read_to_string(&aid)
                .with_context(|| format!("reading {}", aid.display()))?;
            let tee = TeeSection::from_json(&aid_text)?;
            let attack: Attack = attack.parse()?;
            let h = Host {
                rpc,
                account,
                host_key: key(&host_key)?,
                submit_key: submit_key.as_deref().map(key).transpose()?,
                witnesses,
                drand: DrandClient::connect(&drand_url, Some(ChainInfo::from_file(&drand_chain)?))
                    .await?,
                aid: aid_text,
                system_prompt: std::fs::read_to_string(&system_prompt)
                    .with_context(|| format!("reading {}", system_prompt.display()))?,
                enclave: EnclaveClient { path: socket },
                http: reqwest::Client::builder().no_proxy().build()?,
                threshold: tee.threshold,
                urls: Default::default(),
            };
            std::fs::create_dir_all(&out)?;
            for _ in 0..slots {
                let rep = h.run_slot(attack).await?;
                let path = out.join(format!("slot-{}.json", rep.slot));
                std::fs::write(&path, serde_json::to_string_pretty(&rep)?)?;
                println!("{}", serde_json::to_string(&rep)?);
                if rep.tx.is_none() {
                    break; // the slot did not advance on chain
                }
            }
        }
        Cmd::Submit {
            rpc,
            account,
            key: k,
            witnesses,
            threshold,
        } => {
            let tx =
                host::submit_from_feeds(&rpc, &key(&k)?, account, &witnesses, threshold).await?;
            println!("{}", serde_json::json!({ "tx": tx }));
        }
        Cmd::ReportAbort {
            rpc,
            account,
            key: k,
            witnesses,
            threshold,
            missed,
        } => {
            let tx =
                host::report_abort(&rpc, &key(&k)?, account, &witnesses, threshold, missed).await?;
            println!("{}", serde_json::json!({ "tx": tx }));
        }
    }
    Ok(())
}
