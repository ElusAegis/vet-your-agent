//! Resolved runtime settings: CLI/env over `agent.toml` over defaults.

use crate::cli::{parse_prover_kind, parse_tool_attestation_kind, AgentArgs, ToolAttestationKind};
use crate::config::{
    resolve, AgentConfig, AssetConfig, GuardSection, MarketSection, DEFAULT_MODEL_DOMAIN,
    DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT,
};
use crate::guard::eth::Address;
use crate::portfolio::source::PortfolioSource;
use crate::tools::ToolAttestationMode;
use ai_passport::notary::NotarySignature;
use ai_passport::{NetworkSetting, NotaryConfig, NotaryMode, ProverKind, ProxyConfig};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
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
    /// Request budget for a single-shot session, if configured. GUARD mode
    /// otherwise sizes the session to its prompt plus 4 KiB: MPC-TLS cost
    /// (notary memory, prover-to-notary traffic) grows with this capacity,
    /// about 11 KB of traffic per byte, not with the bytes actually sent.
    pub max_request_bytes: Option<u32>,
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
    /// GUARD: `[market]` with `--market-block` applied
    pub market: Option<MarketSection>,
    pub force: bool,
    /// GUARD: accept the ephemeral notary / public test key
    pub insecure_test_notary: bool,
    /// GUARD: send the session label to the notary (session label v1)
    pub notary_session_label: bool,
    /// GUARD: the notary's public session feed (base URL)
    pub notary_session_feed: Option<String>,
    /// GUARD: the drand chain the notary admits on (session label v1.2)
    pub drand_chain: Option<ai_passport::session_label::ChainInfo>,
    /// GUARD: accept the public local test beacon as drand chain (tests)
    pub allow_test_beacon: bool,
    /// GUARD: bound on finishedAt - roundTime(drandRound), seconds
    pub max_session_age: u64,
    /// GUARD: estimate of one session (admission to finishedAt), seconds
    pub expected_session_secs: u64,
    /// GUARD: session label over plaintext (flag only, local tests)
    pub allow_plaintext_notary: bool,
    /// GUARD session label v1.4 ([notary] ack_mode = "client"): the host
    /// collects the witness acks and binds them into the TLS client random
    pub client_acks: Option<ai_passport::ClientAcks>,
    /// GUARD v1.4: `--abandon-slot`
    pub abandon_slot: bool,
    /// GUARD v1.4: abandon after an incomplete attempt (not `--no-abandon`)
    pub auto_abandon: bool,
}

pub const ALL_TOOLS: &[&str] = &["portfolio", "coingecko", "polymarket"];

fn parse_mode(s: &str) -> Result<Mode> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "trade" => Ok(Mode::Trade),
        "guard" => Ok(Mode::Guard),
        o => bail!("invalid mode '{o}'; expected trade or guard"),
    }
}

fn parse_notary_mode(s: &str) -> Result<NotaryMode> {
    Ok(match s.trim().to_ascii_lowercase().as_str() {
        "" | "ephemeral" => NotaryMode::Ephemeral,
        "remote_non_tls" | "remote-non-tls" => NotaryMode::RemoteNonTLS,
        "remote" | "remote_tls" | "remote-tls" => NotaryMode::RemoteTLS,
        o => bail!("invalid notary mode '{o}'; expected ephemeral, remote_non_tls or remote"),
    })
}

fn parse_sig(s: &str) -> Result<NotarySignature> {
    Ok(match s.trim().to_ascii_lowercase().as_str() {
        "" | "secp256k1" => NotarySignature::Secp256k1,
        "secp256k1eth" | "secp256k1-eth" => NotarySignature::Secp256k1Eth,
        o => bail!("invalid notary signature '{o}'; expected secp256k1 or secp256k1eth"),
    })
}

/// `[market]` with `--market-block` applied. Refused where it has no effect:
/// in trade mode, and `--market-block` without the section.
fn resolve_market(
    mode: Mode,
    section: Option<&MarketSection>,
    block: Option<u64>,
) -> Result<Option<MarketSection>> {
    let mut market = section.cloned();
    match (&mut market, block) {
        (Some(_), _) if mode != Mode::Guard => bail!("[market] needs mode = \"guard\""),
        (Some(m), Some(block)) => m.anchor_block = Some(block),
        (None, Some(block)) => {
            bail!("--market-block {block} needs a [market] section in the config file")
        }
        (_, None) => {}
    }
    Ok(market)
}

impl Settings {
    pub fn resolve(args: &AgentArgs, file: &AgentConfig, file_path: Option<&Path>) -> Result<Self> {
        let rel = |p: &Path| resolve(file_path, p);

        let mode = parse_mode(args.mode.as_deref().or(file.mode.as_deref()).unwrap_or(""))?;

        let prover = match &args.prover {
            Some(p) => p.clone(),
            None => parse_prover_kind(file.prover.kind.as_deref().unwrap_or("direct"))
                .map_err(anyhow::Error::msg)?,
        };

        let n = &file.notary;
        let notary = NotaryConfig::builder()
            .mode(parse_notary_mode(
                args.notary_type
                    .as_deref()
                    .or(n.mode.as_deref())
                    .unwrap_or(""),
            )?)
            .domain(
                args.notary_domain
                    .clone()
                    .or(n.domain.clone())
                    .unwrap_or_else(|| "localhost".into()),
            )
            .port(args.notary_port.or(n.port).unwrap_or(7047))
            .signature(parse_sig(
                args.notary_sig_alg
                    .as_deref()
                    .or(n.signature.as_deref())
                    .unwrap_or(""),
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
        guard.system_prompt = args
            .system_prompt
            .clone()
            .or(guard.system_prompt.map(|p| rel(&p)));
        guard.out_dir = args.out_dir.clone().or(guard.out_dir.map(|p| rel(&p)));
        guard.event_log = guard.event_log.map(|p| rel(&p));
        guard.slot = args.slot.or(guard.slot);
        guard.rpc_url = args.rpc_url.clone().or(guard.rpc_url);
        guard.trace_verifier = args.trace_verifier.clone().or(guard.trace_verifier);
        if !args.observe_witness.is_empty() {
            guard.observe_witnesses = Some(args.observe_witness.clone());
        }
        guard.zk_prover = args.zk_prover.clone().or(guard.zk_prover);
        if !args.fetch_resolve.is_empty() {
            guard.fetch_resolve = Some(args.fetch_resolve.clone());
        }
        // Audit A1 (recheck 2): no proof takes 0 or 1 s.
        crate::guard::context::check_zk_proving_secs(guard.zk_proving_secs)?;
        let guard_rpc = guard.rpc_url.clone();
        if args.block_number.is_some() {
            guard.block_number = args.block_number;
            guard.block_hash = args.block_hash.clone();
            guard.block_timestamp = args.block_timestamp;
        }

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
        let market = resolve_market(mode, file.market.as_ref(), args.market_block)?;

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
            max_request_bytes: file.model.max_request_kib.map(|k| k * KIB as u32),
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
            market,
            force: args.force,
            insecure_test_notary: args.insecure_test_notary,
            notary_session_label: args.notary_session_label
                || file.notary.session_label.unwrap_or(false),
            notary_session_feed: args
                .notary_session_feed
                .clone()
                .or(file.notary.session_feed.clone()),
            drand_chain: args
                .drand_chain
                .clone()
                .or(file.notary.drand_chain.clone())
                .map(|p| ai_passport::session_label::ChainInfo::from_file(&p))
                .transpose()?,
            allow_test_beacon: args.allow_test_beacon
                || file.notary.allow_test_beacon.unwrap_or(false),
            max_session_age: args
                .max_session_age
                .or(file.notary.max_session_age_secs)
                .unwrap_or(crate::guard::MAX_SESSION_AGE_SECS),
            expected_session_secs: args
                .expected_session_secs
                .or(file.notary.expected_session_secs)
                .unwrap_or(ai_passport::session_label::DEFAULT_EXPECTED_SESSION_SECS),
            allow_plaintext_notary: args.allow_plaintext_notary,
            abandon_slot: args.abandon_slot,
            auto_abandon: !args.no_abandon,
            client_acks: match file.notary.ack_mode.as_deref().unwrap_or("notary") {
                "notary" => None,
                "client" => {
                    let rpc_url = guard_rpc
                        .clone()
                        .context("[notary] ack_mode = \"client\" needs [guard] rpc_url")?;
                    Some(ai_passport::ClientAcks {
                        witnesses: ai_passport::session_label::client_acks::ClientAckClient::parse_endpoints(
                            file.notary.witnesses.as_deref().unwrap_or_default(),
                        )?,
                        rpc_url,
                        drand_url: file
                            .notary
                            .drand_url
                            .clone()
                            .context("[notary] ack_mode = \"client\" needs drand_url")?,
                        timeout: Duration::from_millis(file.notary.witness_timeout_ms.unwrap_or(3000)),
                        reuse: args.reuse_client_acks.clone(),
                    })
                }
                o => bail!("[notary] ack_mode = {o:?}: expected \"notary\" or \"client\""),
            },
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
    fn session_label_from_file_or_flag() {
        let off = AgentConfig::parse("").unwrap();
        let on = AgentConfig::parse("[notary]\nsession_label = true\n").unwrap();
        let flag = AgentArgs {
            notary_session_label: true,
            ..Default::default()
        };
        assert!(
            !Settings::resolve(&AgentArgs::default(), &off, None)
                .unwrap()
                .notary_session_label
        );
        assert!(
            Settings::resolve(&AgentArgs::default(), &on, None)
                .unwrap()
                .notary_session_label
        );
        assert!(
            Settings::resolve(&flag, &off, None)
                .unwrap()
                .notary_session_label
        );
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

    /// Audit A1 (recheck 2): a zk_proving_secs below the floor is refused.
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
            "[guard]\ntrace_verifier = \"0x00000000000000000000000000000000000000aa\"\n\
             observe_witnesses = [\"http://w1\"]\ntrace_logs_from_block = 7\n",
        )
        .unwrap();
        let s = Settings::resolve(&AgentArgs::default(), &file, None).unwrap();
        assert_eq!(
            s.guard.observe_witnesses.as_deref(),
            Some(&["http://w1".to_string()][..])
        );
        assert_eq!(s.guard.trace_logs_from_block, Some(7));
        let args = AgentArgs {
            trace_verifier: Some("0x00000000000000000000000000000000000000bb".into()),
            observe_witness: vec!["http://w2".into(), "http://w3".into()],
            ..Default::default()
        };
        let s = Settings::resolve(&args, &file, None).unwrap();
        assert_eq!(
            s.guard.trace_verifier.as_deref(),
            Some("0x00000000000000000000000000000000000000bb")
        );
        assert_eq!(s.guard.observe_witnesses.unwrap().len(), 2);
    }

    #[test]
    fn market_section_and_block_flag() {
        let toml = "mode = \"guard\"\n[market]\nsource = \"uniswap-v3\"\npool = \"0x01\"\n\
                    base = \"WETH\"\nquote = \"USDC\"\nanchor_block = 5\n";
        let resolve = |toml: &str, market_block| {
            let args = AgentArgs {
                market_block,
                ..Default::default()
            };
            Settings::resolve(&args, &AgentConfig::parse(toml).unwrap(), None)
        };
        let anchor = |block| {
            resolve(toml, block)
                .unwrap()
                .market
                .and_then(|m| m.anchor_block)
        };
        assert_eq!(anchor(None), Some(5));
        assert_eq!(anchor(Some(7)), Some(7));
        assert!(resolve("mode = \"guard\"\n", None)
            .unwrap()
            .market
            .is_none());
        assert!(resolve("mode = \"guard\"\n", Some(7)).is_err());
        assert!(resolve(&toml.replace("guard", "trade"), None).is_err());
        assert!(AgentConfig::parse("[market]\nsource = \"uniswap-v3\"\n").is_err());
    }

    #[test]
    fn rejects_unknown_tool() {
        let args = AgentArgs {
            tools: Some(vec!["nope".into()]),
            ..Default::default()
        };
        assert!(Settings::resolve(&args, &AgentConfig::default(), None).is_err());
    }
}
