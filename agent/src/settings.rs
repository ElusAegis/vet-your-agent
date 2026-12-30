//! Resolved runtime settings: CLI/env over `agent.toml` over defaults.

use crate::cli::{parse_tool_attestation_kind, AgentArgs, ToolAttestationKind};
use crate::config::{resolve, AgentConfig, AssetConfig, GuardSection, DEFAULT_MODEL_DOMAIN};
use crate::guard::eth::Address;
use crate::portfolio::source::PortfolioSource;
use crate::tools::ToolAttestationMode;
use ai_passport::notary::NotarySignature;
use ai_passport::{
    NetworkSetting, NotaryConfig, NotaryMode, ProverKind, ProxyConfig, DEFAULT_NOTARY_DOMAIN,
    DEFAULT_NOTARY_PORT, DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT,
};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

const KIB: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Trade,
    Guard,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub mode: Mode,
    pub model_provider: String,
    pub api_domain: String,
    pub api_port: u16,
    pub model_id: Option<String>,
    pub max_response_bytes: u32,
    pub prover: ProverKind,
    pub proofs_dir: Option<PathBuf>,
    pub notary: NotaryConfig,
    pub proxy: ProxyConfig,
    pub tool_mode: ToolAttestationMode,
    pub tools: Vec<String>,
    pub polymarket_limit: usize,
    pub polymarket_random_page: bool,
    pub portfolio: PortfolioSource,
    pub assets: Vec<AssetConfig>,
    pub rounds: usize,
    pub round_delay: Option<Duration>,
    /// GUARD section with CLI overrides applied and paths resolved
    pub guard: GuardSection,
    /// GUARD: accept the ephemeral notary / public test key
    pub insecure_test_notary: bool,
    /// GUARD: accept the public local test beacon as drand chain (tests)
    pub allow_test_drand: bool,
}

pub const ALL_TOOLS: &[&str] = &["portfolio", "coingecko", "polymarket"];

fn parse_mode(s: &str) -> Result<Mode> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "trade" => Ok(Mode::Trade),
        "guard" => Ok(Mode::Guard),
        o => bail!("invalid mode '{o}'; expected trade or guard"),
    }
}

/// `flag`, else the file's `value`, else the default. An empty one counts as none.
fn choice<T: FromStr<Err = String>>(
    flag: &Option<String>,
    value: &Option<String>,
    default: T,
) -> Result<T> {
    match flag.as_deref().or(value.as_deref()).map(str::trim) {
        None | Some("") => Ok(default),
        Some(s) => s.parse().map_err(anyhow::Error::msg),
    }
}

impl Settings {
    pub fn resolve(args: &AgentArgs, file: &AgentConfig, file_path: Option<&Path>) -> Result<Self> {
        let rel = |p: &Path| resolve(file_path, p);

        let mode = parse_mode(args.mode.as_deref().or(file.mode.as_deref()).unwrap_or(""))?;

        let prover = match &args.prover {
            Some(p) => p.clone(),
            None => {
                let kind = file.prover.kind.as_deref().unwrap_or("direct");
                kind.parse().map_err(anyhow::Error::msg)?
            }
        };

        let n = &file.notary;
        let notary = NotaryConfig::builder()
            .mode(choice(&args.notary_type, &n.mode, NotaryMode::Ephemeral)?)
            .domain(
                args.notary_domain
                    .clone()
                    .or(n.domain.clone())
                    .unwrap_or_else(|| DEFAULT_NOTARY_DOMAIN.into()),
            )
            .port(args.notary_port.or(n.port).unwrap_or(DEFAULT_NOTARY_PORT))
            .signature(choice(
                &args.notary_sig_alg,
                &n.signature,
                NotarySignature::default(),
            )?)
            .max_total_sent(n.max_sent_kib.unwrap_or(64) * KIB)
            .max_total_recv(n.max_recv_kib.unwrap_or(64) * KIB)
            .max_decrypted_online(n.max_recv_kib.unwrap_or(64) * KIB)
            // Multi-round sessions must decrypt replies online; the capacity
            // estimator re-enables deferral for single-exchange sessions.
            .defer_decryption(false)
            .network_optimization(NetworkSetting::Bandwidth)
            .build()?;

        let proxy = ProxyConfig {
            host: args
                .proxy_host
                .clone()
                .or(file.proxy.host.clone())
                .unwrap_or_else(|| DEFAULT_PROXY_HOST.into()),
            port: args
                .proxy_port
                .or(file.proxy.port)
                .unwrap_or(DEFAULT_PROXY_PORT),
        };

        let t = &file.tools;
        let tool_kind = match args.tool_attestation {
            Some(k) => k,
            None => parse_tool_attestation_kind(t.attestation.as_deref().unwrap_or("direct"))
                .map_err(anyhow::Error::msg)?,
        };
        let tool_mode = match tool_kind {
            ToolAttestationKind::Direct => ToolAttestationMode::Direct,
            ToolAttestationKind::Proxy => ToolAttestationMode::Proxy {
                host: proxy.host.clone(),
                port: proxy.port,
            },
        };
        let tools: Vec<String> = args
            .tools
            .clone()
            .or(t.enabled.clone())
            .unwrap_or_else(|| ALL_TOOLS.iter().map(|s| s.to_string()).collect())
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(bad) = tools.iter().find(|t| !ALL_TOOLS.contains(&t.as_str())) {
            bail!("unknown tool '{bad}'; available: {}", ALL_TOOLS.join(", "));
        }

        let mut guard = file.guard.clone();
        guard.aid = args.aid.clone().or(guard.aid.map(|p| rel(&p)));
        guard.out_dir = args.out_dir.clone().or(guard.out_dir.map(|p| rel(&p)));
        guard.slot = args.slot.or(guard.slot);
        guard.rpc_url = args.rpc_url.clone().or(guard.rpc_url);
        guard.verifier = args.verifier.clone().or(guard.verifier);
        guard.zk_prover = args.zk_prover.clone().or(guard.zk_prover);
        if !args.fetch_resolve.is_empty() {
            guard.fetch_resolve = Some(args.fetch_resolve.clone());
        }
        // No proof takes 0 or 1 s.
        crate::guard::context::check_zk_proving_secs(guard.zk_proving_secs)?;

        let p = &file.portfolio;
        let portfolio = match p.source.as_deref().unwrap_or("simulated") {
            "simulated" | "sim" => PortfolioSource::Simulated {
                state_file: p.state_file.as_ref().map(|f| rel(f)),
            },
            "rpc" => PortfolioSource::Rpc {
                url: p.rpc_url.clone().or(guard.rpc_url.clone()).context(
                    "portfolio.source = \"rpc\" needs portfolio.rpc_url or guard.rpc_url",
                )?,
                account: Address::parse(
                    guard
                        .account
                        .as_deref()
                        .context("portfolio.source = \"rpc\" needs guard.account")?,
                )?,
            },
            o => bail!("invalid portfolio.source '{o}'; expected simulated or rpc"),
        };

        let round_delay = args.round_delay.or(file.round_delay_secs).unwrap_or(0);

        Ok(Self {
            mode,
            model_provider: args
                .model_provider
                .clone()
                .or(file.model.provider.clone())
                .unwrap_or_else(|| "auto".into()),
            api_domain: args
                .api_domain
                .clone()
                .or(file.model.domain.clone())
                .unwrap_or_else(|| DEFAULT_MODEL_DOMAIN.into()),
            api_port: args.api_port.or(file.model.port).unwrap_or(443),
            model_id: args.model_id.clone().or(file.model.model.clone()),
            max_response_bytes: file.model.max_response_kib.unwrap_or(4) * KIB as u32,
            prover,
            proofs_dir: file.prover.proofs_dir.as_ref().map(|d| rel(d)),
            notary,
            proxy,
            tool_mode,
            tools,
            polymarket_limit: args.polymarket_limit.or(t.polymarket_limit).unwrap_or(5),
            polymarket_random_page: args.polymarket_random_page
                || t.polymarket_random_page.unwrap_or(false),
            portfolio,
            assets: p.assets.clone(),
            rounds: args.rounds.or(file.rounds).unwrap_or(1),
            round_delay: (round_delay > 0).then(|| Duration::from_secs(round_delay)),
            guard,
            insecure_test_notary: args.insecure_test_notary,
            allow_test_drand: args.allow_test_drand
                || file.notary.allow_test_drand.unwrap_or(false),
        })
    }

    pub fn has_tool(&self, name: &str) -> bool {
        self.tools.iter().any(|t| t == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_without_file() {
        let s = Settings::resolve(&AgentArgs::default(), &AgentConfig::default(), None).unwrap();
        assert_eq!(s.mode, Mode::Trade);
        assert_eq!(s.api_domain, DEFAULT_MODEL_DOMAIN);
        assert_eq!(s.proxy.host, "localhost");
        assert!(matches!(s.prover, ProverKind::Direct));
        assert!(matches!(s.notary.mode, NotaryMode::Ephemeral));
        assert_eq!(s.tools.len(), 3);
    }

    #[test]
    fn flags_override_file_and_paths_are_relative_to_file() {
        let file = AgentConfig::parse(
            "mode = \"guard\"\n[model]\ndomain = \"a.example\"\nport = 1\n[proxy]\nhost = \"proxy.example\"\n[tools]\nattestation = \"proxy\"\n[guard]\naid = \"aid.json\"\n",
        )
        .unwrap();
        let args = AgentArgs {
            api_domain: Some("b.example".into()),
            notary_sig_alg: Some("secp256k1eth".into()),
            ..Default::default()
        };
        let s = Settings::resolve(&args, &file, Some(Path::new("/cfg/agent.toml"))).unwrap();
        assert_eq!(s.mode, Mode::Guard);
        assert_eq!(s.api_domain, "b.example");
        assert_eq!(s.api_port, 1);
        assert_eq!(s.guard.aid.as_deref(), Some(Path::new("/cfg/aid.json")));
        assert!(matches!(s.notary.signature, NotarySignature::Secp256k1Eth));
        match &s.tool_mode {
            ToolAttestationMode::Proxy { host, port } => {
                assert_eq!(host, "proxy.example");
                assert_eq!(*port, DEFAULT_PROXY_PORT);
            }
            _ => panic!("expected proxy tool mode"),
        }
    }

    /// A zk_proving_secs below the floor is refused.
    #[test]
    fn zk_proving_secs_has_a_floor() {
        for (v, ok) in [(0, false), (1, false), (59, false), (60, true), (900, true)] {
            let file = AgentConfig::parse(&format!("[guard]\nzk_proving_secs = {v}\n")).unwrap();
            let r = Settings::resolve(&AgentArgs::default(), &file, None);
            assert_eq!(r.is_ok(), ok, "{v}");
        }
    }

    #[test]
    fn trace_settings_from_file_or_flags() {
        let file = AgentConfig::parse(
            "[guard]\nverifier = \"0x00000000000000000000000000000000000000aa\"\n\
             trace_logs_from_block = 7\n",
        )
        .unwrap();
        let s = Settings::resolve(&AgentArgs::default(), &file, None).unwrap();
        assert_eq!(s.guard.trace_logs_from_block, Some(7));
        let args = AgentArgs {
            verifier: Some("0x00000000000000000000000000000000000000bb".into()),
            ..Default::default()
        };
        let s = Settings::resolve(&args, &file, None).unwrap();
        assert_eq!(
            s.guard.verifier.as_deref(),
            Some("0x00000000000000000000000000000000000000bb")
        );
    }

    /// The names of these settings until December 2026.
    #[test]
    fn old_names_still_work() {
        use clap::Parser;
        let file = |verifier: &str, duties: &str, drand: &str| {
            AgentConfig::parse(&format!(
                "[notary]\n{drand} = true\n[guard]\n{verifier} = \"0xaa\"\n{duties} = \"0xbb\"\n"
            ))
            .unwrap()
        };
        for (file, flags) in [
            (
                file("verifier", "duties", "allow_test_drand"),
                ["--verifier", "--allow-test-drand"],
            ),
            (
                file("trace_verifier", "pool", "allow_test_beacon"),
                ["--trace-verifier", "--allow-test-beacon"],
            ),
        ] {
            let s = Settings::resolve(&AgentArgs::default(), &file, None).unwrap();
            assert_eq!(s.guard.verifier.as_deref(), Some("0xaa"));
            assert_eq!(s.guard.duties.as_deref(), Some("0xbb"));
            assert!(s.allow_test_drand);
            let args = AgentArgs::try_parse_from(["agent", flags[0], "0xcc", flags[1]]).unwrap();
            assert_eq!(args.verifier.as_deref(), Some("0xcc"));
            assert!(args.allow_test_drand);
        }
    }

    #[test]
    fn rejects_unknown_tool() {
        let args = AgentArgs {
            tools: Some(vec!["nope".into()]),
            ..Default::default()
        };
        assert!(Settings::resolve(&args, &AgentConfig::default(), None).is_err());
    }

    /// Both programs take these words, and a set but empty one is the default.
    #[test]
    fn notary_words() {
        let notary = |mode: &str, signature: &str| {
            let args = AgentArgs {
                notary_type: Some(mode.into()),
                notary_sig_alg: Some(signature.into()),
                ..Default::default()
            };
            let s = Settings::resolve(&args, &AgentConfig::default(), None)?;
            Ok::<_, anyhow::Error>(format!("{:?} {:?}", s.notary.mode, s.notary.signature))
        };
        for (mode, signature, want) in [
            ("", " ", "Ephemeral Secp256k1"),
            ("ephemeral", "k256", "Ephemeral Secp256k1"),
            ("remote", "eth", "RemoteTLS Secp256k1Eth"),
            ("Remote-TLS", "secp256k1-eth", "RemoteTLS Secp256k1Eth"),
            (
                "remote_non_tls",
                "secp256k1eth",
                "RemoteNonTLS Secp256k1Eth",
            ),
            ("remote-non-tls", "secp256k1", "RemoteNonTLS Secp256k1"),
        ] {
            assert_eq!(notary(mode, signature).unwrap(), want);
        }
        assert!(notary("local", "").is_err());
        assert!(notary("", "rsa").is_err());
    }
}
