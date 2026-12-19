//! The untrusted host of the TEE agent: runs one slot (drand round, enclave `Begin`, witness admissions, enclave
//! `Run`, escrow, submission) and the attacks a host could try. Also the permissionless helpers anyone can run from
//! the witnesses' public feeds: submitting a published outcome, and reporting an abandoned or missed slot.

use crate::enclave::{BeginArgs, BeginReply, Enclave, InfoReply, Request, RunArgs, RunReply};
use crate::wire::{
    self, AdmitRequest, AdmitResponse, EscrowBundle, EscrowResponse, Label, StartSignature,
};
use crate::ITeeAccount;
use ai_passport::session_label::{BeaconSource, DrandClient, VerifiedBeacon};
use alloy::network::EthereumWallet;
use alloy::primitives::{Address, Bytes, B256, U256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::signers::local::PrivateKeySigner;
use alloy::sol_types::SolValue;
use anyhow::{bail, ensure, Context, Result};
use futures::future::join_all;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

// ------------------------------------------------------------------------------------------ enclave transport

/// Serve the enclave on a Unix socket: one JSON request per line, one `{"ok": ...}` / `{"error": ...}` reply per
/// line. Stands in for the vsock (Nitro) or virtio channel between a host and its enclave.
pub async fn serve_enclave(enclave: Arc<Enclave>, path: &Path) -> Result<()> {
    let _ = std::fs::remove_file(path);
    let listener =
        UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    loop {
        let (stream, _) = listener.accept().await?;
        let e = enclave.clone();
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let reply = match serde_json::from_str::<Request>(&line) {
                    Err(err) => serde_json::json!({"error": format!("bad request: {err}")}),
                    Ok(req) => {
                        let res: Result<Value> = match req {
                            Request::Info => Ok(serde_json::to_value(e.info()).expect("info")),
                            Request::Begin(a) => {
                                e.begin(a).map(|r| serde_json::to_value(r).expect("begin"))
                            }
                            Request::Run(a) => e
                                .run(a)
                                .await
                                .map(|r| serde_json::to_value(r).expect("run")),
                        };
                        match res {
                            Ok(v) => serde_json::json!({ "ok": v }),
                            Err(err) => serde_json::json!({"error": format!("{err:#}")}),
                        }
                    }
                };
                let mut out = reply.to_string();
                out.push('\n');
                if w.write_all(out.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
    }
}

pub struct EnclaveClient {
    pub path: PathBuf,
}

impl EnclaveClient {
    pub async fn call<T: DeserializeOwned>(&self, req: &Request) -> Result<T> {
        let s = UnixStream::connect(&self.path)
            .await
            .with_context(|| format!("connecting to the enclave at {}", self.path.display()))?;
        let (r, mut w) = s.into_split();
        let mut line = serde_json::to_string(req)?;
        line.push('\n');
        w.write_all(line.as_bytes()).await?;
        let mut lines = BufReader::new(r).lines();
        let reply = lines
            .next_line()
            .await?
            .context("enclave closed the connection")?;
        let v: Value = serde_json::from_str(&reply)?;
        if let Some(e) = v.get("error") {
            bail!("enclave: {}", e.as_str().unwrap_or_default());
        }
        Ok(serde_json::from_value(
            v.get("ok").cloned().unwrap_or(Value::Null),
        )?)
    }
}

// ------------------------------------------------------------------------------------------ host

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Attack {
    None,
    /// Start `n` enclave sessions for the slot at once and race them to the witnesses (parallel cherry-picking).
    Parallel(usize),
    /// After the admission, drop the session and start a fresh enclave for the same slot.
    Restart,
    /// Run the enclave, then drop its escrowed outcome instead of forwarding it.
    Drop,
    /// Forward the escrow, but do not submit the attested outcome.
    NoSubmit,
    /// Ask for admission on a drand round older than the AID allows.
    StaleRound,
    /// Feed the enclave admissions signed by keys that are not the AID's witnesses.
    FakeAdmissions,
    /// Ask each witness for admission on a different (fresh) drand round, so their SessionStarts disagree on
    /// `startedAt` and the slot would stall with no k-quorum to abort it.
    SplitRounds,
    /// Forward the escrow bundle to one witness only, read its answer (the outcome), and withhold the rest.
    Peek,
}

impl std::str::FromStr for Attack {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(match s {
            "none" => Self::None,
            "restart" => Self::Restart,
            "drop" => Self::Drop,
            "no-submit" => Self::NoSubmit,
            "stale-round" => Self::StaleRound,
            "fake-admissions" => Self::FakeAdmissions,
            "split-rounds" => Self::SplitRounds,
            "peek" => Self::Peek,
            _ => match s.strip_prefix("parallel:") {
                Some(n) => Self::Parallel(n.parse().context("parallel:<n>")?),
                None => bail!("unknown attack {s:?}"),
            },
        })
    }
}

pub struct Host {
    pub rpc: String,
    pub account: Address,
    pub host_key: PrivateKeySigner,
    /// Key that pays for the submission; `None`: do not submit.
    pub submit_key: Option<PrivateKeySigner>,
    /// Witness base URLs (`http://host:port`).
    pub witnesses: Vec<String>,
    pub drand: DrandClient,
    pub aid: String,
    pub system_prompt: String,
    pub enclave: EnclaveClient,
    pub http: reqwest::Client,
    pub threshold: usize,
    /// Witness address -> URL, learnt from admissions (escrows go only to their addressee).
    pub urls: std::sync::Mutex<BTreeMap<Address, String>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessResult {
    pub witness: String,
    pub ok: bool,
    pub status: u16,
    pub ms: f64,
    pub error: Option<String>,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SlotReport {
    pub slot: u64,
    pub attack: Option<Attack>,
    pub drand_round: u64,
    pub timings_ms: BTreeMap<String, f64>,
    pub admissions: Vec<WitnessResult>,
    /// Parallel attack: admissions each racing session got (sessions in start order).
    pub parallel_admissions: Vec<usize>,
    pub sessions_with_quorum: usize,
    pub escrows: Vec<WitnessResult>,
    pub escrow_ciphertext_bytes: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peek_public_attestations: Option<usize>,
    pub outcome_hash: Option<B256>,
    pub outcome_kind: Option<String>,
    pub attested_by: Vec<Address>,
    pub tx: Option<B256>,
    pub notes: Vec<String>,
}

async fn post_json<T: Serialize, R: DeserializeOwned>(
    http: &reqwest::Client,
    url: String,
    body: &T,
) -> (WitnessResult, Option<R>) {
    let url = url.as_str();
    let t = Instant::now();
    let res = http.post(url).json(body).send().await;
    let mut wr = WitnessResult {
        witness: url.to_string(),
        ok: false,
        status: 0,
        ms: 0.0,
        error: None,
    };
    let out = match res {
        Err(e) => {
            wr.error = Some(format!("{e}"));
            None
        }
        Ok(r) => {
            wr.status = r.status().as_u16();
            let text = r.text().await.unwrap_or_default();
            if (200..300).contains(&wr.status) {
                match serde_json::from_str::<R>(&text) {
                    Ok(v) => {
                        wr.ok = true;
                        Some(v)
                    }
                    Err(e) => {
                        wr.error = Some(format!("bad reply: {e}"));
                        None
                    }
                }
            } else {
                wr.error = Some(
                    serde_json::from_str::<Value>(&text)
                        .ok()
                        .and_then(|v| v["error"].as_str().map(str::to_string))
                        .unwrap_or(text),
                );
                None
            }
        }
    };
    wr.ms = ms(t);
    (wr, out)
}

impl Host {
    async fn label(&self) -> Result<Label> {
        let p = ProviderBuilder::new().connect_http(self.rpc.parse()?);
        let chain_id = p.get_chain_id().await.context("eth_chainId")?;
        let slot = ITeeAccount::new(self.account, &p)
            .nextSlot()
            .call()
            .await
            .context("nextSlot()")?;
        Ok(Label {
            chain_id,
            account: self.account,
            slot,
        })
    }

    async fn begin(&self, label: Label, b: &VerifiedBeacon) -> Result<BeginReply> {
        self.enclave
            .call(&Request::Begin(BeginArgs {
                label,
                aid: self.aid.clone(),
                system_prompt: self.system_prompt.clone(),
                drand_round: b.round,
                drand_signature: Bytes::from(b.signature.to_vec()),
            }))
            .await
    }

    fn admit_request(
        &self,
        label: Label,
        b: &VerifiedBeacon,
        br: &BeginReply,
    ) -> Result<AdmitRequest> {
        AdmitRequest::signed(
            &self.host_key,
            label,
            br.aid_hash,
            b.round,
            Bytes::from(b.signature.to_vec()),
            br.hello.clone(),
            unix_now() + 120,
        )
    }

    async fn admit_all(&self, req: &AdmitRequest) -> Vec<(WitnessResult, Option<AdmitResponse>)> {
        let out = join_all(
            self.witnesses
                .iter()
                .map(|w| post_json::<_, AdmitResponse>(&self.http, format!("{w}/tee/admit"), req)),
        )
        .await;
        let mut urls = self.urls.lock().expect("witness urls");
        for (w, (_, r)) in self.witnesses.iter().zip(&out) {
            if let Some(r) = r {
                urls.insert(r.admission.witness, w.clone());
            }
        }
        out
    }

    pub async fn enclave_info(&self) -> Result<InfoReply> {
        self.enclave.call(&Request::Info).await
    }

    /// One slot, honestly or with `attack`.
    pub async fn run_slot(&self, attack: Attack) -> Result<SlotReport> {
        let t_all = Instant::now();
        let mut rep = SlotReport {
            attack: (attack != Attack::None).then_some(attack),
            ..Default::default()
        };
        let label = self.label().await?;
        rep.slot = label.slot;

        let t = Instant::now();
        let mut beacon = self.drand.latest().await.context("drand latest")?;
        // Inputs are read at the last block at or before the round's time, and witnesses require the account's
        // nextSlot there to be this slot. An honest host therefore waits for a round after the previous slot's
        // outcome landed; otherwise it would decide on stale balances and be refused.
        if !matches!(attack, Attack::StaleRound | Attack::SplitRounds) {
            let p = ProviderBuilder::new().connect_http(self.rpc.parse()?);
            let info = self.drand.info.clone();
            let mut ok = false;
            for _ in 0..6 {
                let rt = info.genesis_time + (beacon.round - 1) * info.period;
                if let Some(n) = crate::block_at_or_before(&p, rt).await? {
                    let at = ITeeAccount::new(self.account, &p)
                        .nextSlot()
                        .block(alloy::eips::BlockId::number(n))
                        .call()
                        .await
                        .context("nextSlot() at the round's block")?;
                    if at == label.slot {
                        ok = true;
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(info.period)).await;
                beacon = self.drand.latest().await.context("drand latest")?;
            }
            ensure!(
                ok,
                "no fresh drand round after the previous slot's outcome landed (is the chain producing blocks?)"
            );
        }
        if attack == Attack::StaleRound {
            let info = &self.drand.info;
            let back = 3 + 120 / info.period.max(1);
            beacon = self
                .drand
                .fetch(Some(beacon.round.saturating_sub(back).max(1)))
                .await
                .context("old drand round")?;
            rep.notes.push(format!(
                "using drand round {} ({} rounds old)",
                beacon.round, back
            ));
        }
        rep.drand_round = beacon.round;
        rep.timings_ms.insert("drand".into(), ms(t));

        // Parallel cherry-picking: n sessions race; the witnesses admit at most one per slot.
        if let Attack::Parallel(n) = attack {
            let t = Instant::now();
            let mut begun = Vec::new();
            for _ in 0..n {
                begun.push(self.begin(label, &beacon).await?);
            }
            let reqs: Vec<AdmitRequest> = begun
                .iter()
                .map(|br| self.admit_request(label, &beacon, br))
                .collect::<Result<_>>()?;
            let all = join_all(reqs.iter().map(|r| self.admit_all(r))).await;
            rep.timings_ms.insert("parallelAdmit".into(), ms(t));
            let mut winner = None;
            for (i, rs) in all.into_iter().enumerate() {
                let ok: Vec<AdmitResponse> = rs.iter().filter_map(|(_, r)| r.clone()).collect();
                rep.parallel_admissions.push(ok.len());
                if ok.len() >= self.threshold {
                    rep.sessions_with_quorum += 1;
                    winner = Some((
                        begun[i].session,
                        ok,
                        rs.into_iter().map(|x| x.0).collect::<Vec<_>>(),
                    ));
                }
            }
            ensure!(
                rep.sessions_with_quorum <= 1,
                "SAFETY VIOLATION: {} sessions reached a quorum for one slot",
                rep.sessions_with_quorum
            );
            let Some((session, ok, results)) = winner else {
                rep.notes.push(
                    "no session reached a quorum (admissions split): the slot is started at some witnesses, \
                     possibly reportable, and no outcome can exist"
                        .into(),
                );
                rep.timings_ms.insert("total".into(), ms(t_all));
                return Ok(rep);
            };
            rep.admissions = results;
            return self.finish(label, session, ok, attack, rep, t_all).await;
        }

        let t = Instant::now();
        let br = self.begin(label, &beacon).await?;
        rep.timings_ms.insert("enclaveBegin".into(), ms(t));

        if attack == Attack::FakeAdmissions {
            let mut fake = Vec::new();
            for i in 0..self.threshold {
                let k = PrivateKeySigner::random();
                let mut a = wire::Admission {
                    witness: k.address(),
                    seq: i as u64 + 1,
                    label,
                    drand_round: beacon.round,
                    enclave: br.hello.enclave,
                    share_commit: wire::share_commit(br.hello.enclave, B256::ZERO),
                    witness_enc_key: crate::crypto::public_sec1(&k256::SecretKey::random(
                        &mut rand_core::OsRng,
                    ))
                    .into(),
                    admitted_at: unix_now(),
                    signature: Bytes::new(),
                };
                a.signature = wire::sign(&k, a.digest())?;
                fake.push(AdmitResponse {
                    encrypted_share: crate::crypto::seal(&br.hello.enc_key, B256::ZERO.as_slice())?
                        .into(),
                    admission: a.clone(),
                    session_start: StartSignature {
                        witness: k.address(),
                        host: self.host_key.address(),
                        started_at: unix_now(),
                        signature: Bytes::new(),
                    },
                });
            }
            let r: Result<RunReply> = self
                .enclave
                .call(&Request::Run(RunArgs {
                    session: br.session,
                    admissions: fake,
                }))
                .await;
            match r {
                Ok(_) => bail!("SAFETY VIOLATION: the enclave ran on forged admissions"),
                Err(e) => rep
                    .notes
                    .push(format!("enclave refused forged admissions: {e:#}")),
            }
            rep.timings_ms.insert("total".into(), ms(t_all));
            return Ok(rep);
        }

        if attack == Attack::SplitRounds {
            let t = Instant::now();
            let mut rounds = Vec::new();
            let mut out = Vec::new();
            for (i, w) in self.witnesses.iter().enumerate() {
                let b = self
                    .drand
                    .fetch(Some(beacon.round.saturating_sub((i % 2) as u64).max(1)))
                    .await
                    .context("drand round")?;
                rounds.push(b.round);
                let req = self.admit_request(label, &b, &br)?;
                out.push(
                    post_json::<_, AdmitResponse>(&self.http, format!("{w}/tee/admit"), &req).await,
                );
            }
            rep.timings_ms.insert("admit".into(), ms(t));
            let starts: Vec<u64> = out
                .iter()
                .filter_map(|(_, r)| r.as_ref().map(|r| r.session_start.started_at))
                .collect();
            rep.notes.push(format!(
                "admitted on drand rounds {rounds:?}; witness SessionStart times {starts:?}"
            ));
            rep.admissions = out.into_iter().map(|x| x.0).collect();
            rep.timings_ms.insert("total".into(), ms(t_all));
            return Ok(rep);
        }

        let req = self.admit_request(label, &beacon, &br)?;
        let t = Instant::now();
        let results = self.admit_all(&req).await;
        rep.timings_ms.insert("admit".into(), ms(t));
        let ok: Vec<AdmitResponse> = results.iter().filter_map(|(_, r)| r.clone()).collect();
        rep.admissions = results.into_iter().map(|x| x.0).collect();
        if ok.len() < self.threshold {
            rep.notes.push(format!(
                "only {} of {} needed admissions: no session",
                ok.len(),
                self.threshold
            ));
            rep.timings_ms.insert("total".into(), ms(t_all));
            return Ok(rep);
        }

        if attack == Attack::Restart {
            // The host "crashes" the admitted enclave and starts a fresh one for the same slot.
            let br2 = self.begin(label, &beacon).await?;
            let req2 = self.admit_request(label, &beacon, &br2)?;
            let again = self.admit_all(&req2).await;
            let n = again.iter().filter(|(_, r)| r.is_some()).count();
            ensure!(
                n < self.threshold,
                "SAFETY VIOLATION: a restarted enclave got a second quorum"
            );
            rep.parallel_admissions = vec![ok.len(), n];
            rep.notes.push(format!(
                "restarted enclave got {n} admissions (refusals: {:?}); the first session is abandoned, so the slot \
                 is reportable after the grace",
                again.iter().filter_map(|(w, _)| w.error.clone()).collect::<Vec<_>>()
            ));
            rep.timings_ms.insert("total".into(), ms(t_all));
            return Ok(rep);
        }
        self.finish(label, br.session, ok, attack, rep, t_all).await
    }

    async fn finish(
        &self,
        label: Label,
        session: u64,
        admissions: Vec<AdmitResponse>,
        attack: Attack,
        mut rep: SlotReport,
        t_all: Instant,
    ) -> Result<SlotReport> {
        let t = Instant::now();
        let run: RunReply = self
            .enclave
            .call(&Request::Run(RunArgs {
                session,
                admissions,
            }))
            .await?;
        rep.timings_ms.insert("enclaveRun".into(), ms(t));
        rep.timings_ms.insert("enclaveInputs".into(), run.inputs_ms);
        rep.timings_ms.insert("enclaveModel".into(), run.model_ms);
        rep.escrow_ciphertext_bytes = run
            .bundle
            .entries
            .iter()
            .map(|e| e.ciphertext.len())
            .collect();
        if attack == Attack::Drop {
            rep.notes.push(
                "host dropped the escrowed outcome; it held only ciphertexts of equal length, so the drop was blind"
                    .into(),
            );
            rep.timings_ms.insert("total".into(), ms(t_all));
            return Ok(rep);
        }
        if attack == Attack::Peek {
            let urls = self.urls.lock().expect("witness urls").clone();
            let first = run
                .bundle
                .entries
                .iter()
                .find_map(|e| urls.get(&e.witness))
                .context("no witness URL")?
                .clone();
            // First, pose as a peer to skip the relay: the witness accepts relays only signed by an aid.tee witness.
            let fake = wire::sign(
                &self.host_key,
                crate::crypto::tagged("GUARD-TEE-ESCROW-RELAY-v1", &[run.bundle.digest().0]),
            )?;
            let (bypass, _) = post_json::<_, serde_json::Value>(
                &self.http,
                format!("{first}/tee/outcome?relaySig={fake}"),
                &run.bundle,
            )
            .await;
            ensure!(
                !bypass.ok,
                "SAFETY VIOLATION: a witness took a relay signed by the host"
            );
            rep.notes.push(format!(
                "relay bypass refused: {}",
                bypass.error.as_deref().unwrap_or("?")
            ));
            let mut r = (None, None);
            for _ in 0..4 {
                let (wr, seen) = post_json::<_, EscrowResponse>(
                    &self.http,
                    format!("{first}/tee/outcome"),
                    &run.bundle,
                )
                .await;
                r = (Some(wr.status), seen);
                if r.0 != Some(503) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            let seen = r.1;
            let seen = seen.context("the peeked witness did not attest")?;
            // The moment the host can read the outcome, how many attestations are already public?
            // At least k - 1 peers already hold their escrows (they acknowledged before this answer) and check them in the
            // background; their attestations appear on their feeds without the host's help.
            let t_peek = Instant::now();
            let mut public = Vec::new();
            for _ in 0..20 {
                public.clear();
                for e in &run.bundle.entries {
                    if let Some(u) = urls.get(&e.witness) {
                        if let Ok(a) = get_json::<EscrowResponse>(
                            &self.http,
                            &format!("{u}/tee/outcome?{}", label_query(&label)),
                        )
                        .await
                        {
                            public.push(a);
                        }
                    }
                }
                if public.len() >= self.threshold {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            rep.timings_ms.insert("peekToQuorum".into(), ms(t_peek));
            rep.notes.push(format!(
                "peeked at one witness ({}): outcome {}; {} attestations public without the host's help (the peers \
                 already held their escrows), so withholding the rest changes nothing",
                seen.witness,
                if seen.intent.is_some() { "intent" } else { "noAction" },
                public.len()
            ));
            rep.peek_public_attestations = Some(public.len());
            rep.timings_ms.insert("total".into(), ms(t_all));
            return Ok(rep);
        }
        let t = Instant::now();
        let res = self.escrow_all(&run.bundle).await;
        rep.timings_ms.insert("escrow".into(), ms(t));
        let atts: Vec<EscrowResponse> = res.iter().filter_map(|(_, r)| r.clone()).collect();
        rep.escrows = res.into_iter().map(|x| x.0).collect();
        let Some((hash, chosen)) = quorum(&atts, self.threshold) else {
            rep.notes.push(format!(
                "{} attestations, no quorum on one outcome",
                atts.len()
            ));
            rep.timings_ms.insert("total".into(), ms(t_all));
            return Ok(rep);
        };
        rep.outcome_hash = Some(hash);
        rep.outcome_kind = Some(
            if chosen[0].intent.is_some() {
                "intent"
            } else {
                "noAction"
            }
            .into(),
        );
        rep.attested_by = chosen.iter().map(|a| a.witness).collect();
        match self
            .submit_key
            .as_ref()
            .filter(|_| attack != Attack::NoSubmit)
        {
            None => rep.notes.push(
                "not submitted by the host; the attestations are on the witnesses' feeds".into(),
            ),
            Some(key) => {
                let t = Instant::now();
                rep.tx = Some(submit(&self.rpc, key, label, &chosen).await?);
                rep.timings_ms.insert("submit".into(), ms(t));
            }
        }
        rep.timings_ms.insert("total".into(), ms(t_all));
        Ok(rep)
    }

    /// Send the bundle to every witness it addresses (each passes it to its peers before answering).
    async fn escrow_all(
        &self,
        bundle: &EscrowBundle,
    ) -> Vec<(WitnessResult, Option<EscrowResponse>)> {
        let urls = self.urls.lock().expect("witness urls").clone();
        join_all(bundle.entries.iter().filter_map(|e| {
            let w = urls.get(&e.witness)?.clone();
            Some(async move {
                // 503: not enough of the witness's peers hold the bundle yet; post again a few times.
                let mut r =
                    post_json::<_, EscrowResponse>(&self.http, format!("{w}/tee/outcome"), bundle)
                        .await;
                for _ in 0..3 {
                    if r.0.status != 503 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    r = post_json::<_, EscrowResponse>(
                        &self.http,
                        format!("{w}/tee/outcome"),
                        bundle,
                    )
                    .await;
                }
                r
            })
        }))
        .await
    }
}

/// `k` attestations on one outcome hash (sorted by witness), if there are.
pub fn quorum(atts: &[EscrowResponse], k: usize) -> Option<(B256, Vec<EscrowResponse>)> {
    let mut by: BTreeMap<B256, BTreeMap<Address, EscrowResponse>> = BTreeMap::new();
    for a in atts {
        by.entry(a.outcome_hash)
            .or_default()
            .insert(a.witness, a.clone());
    }
    by.into_iter()
        .find(|(_, m)| m.len() >= k)
        .map(|(h, m)| (h, m.into_values().collect()))
}

/// `abi.encode(address[] signers, bytes[] signatures)`, signers ascending.
pub fn evidence(sigs: &[(Address, Bytes)]) -> Bytes {
    let mut v = sigs.to_vec();
    v.sort_by_key(|(a, _)| *a);
    let (signers, s): (Vec<Address>, Vec<Bytes>) = v.into_iter().unzip();
    Bytes::from((signers, s).abi_encode_params())
}

/// Submit an attested outcome (`executeAgent` or `recordNoAction`). Anyone can.
pub async fn submit(
    rpc: &str,
    key: &PrivateKeySigner,
    label: Label,
    atts: &[EscrowResponse],
) -> Result<B256> {
    let p = ProviderBuilder::new()
        .wallet(EthereumWallet::from(key.clone()))
        .connect_http(rpc.parse()?);
    let acct = ITeeAccount::new(label.account, &p);
    let ev = evidence(
        &atts
            .iter()
            .map(|a| (a.witness, a.signature.clone()))
            .collect::<Vec<_>>(),
    );
    let first = &atts[0];
    let receipt = if let Some(i) = &first.intent {
        acct.executeAgent(
            ITeeAccount::Intent {
                target: i.target,
                value: i.value.parse::<U256>().context("intent value")?,
                data: i.data.clone(),
                gasLimit: i.gas_limit,
                slot: i.slot,
                notBefore: i.not_before,
                deadline: i.deadline,
                inputCommitment: i.input_commitment,
            },
            ev,
        )
        .send()
        .await
        .context("executeAgent")?
        .get_receipt()
        .await?
    } else {
        let n = first
            .no_action
            .as_ref()
            .context("attestation has neither intent nor noAction")?;
        acct.recordNoAction(n.slot, n.not_before, n.deadline, n.input_commitment, ev)
            .send()
            .await
            .context("recordNoAction")?
            .get_receipt()
            .await?
    };
    ensure!(
        receipt.status(),
        "submission reverted (tx {})",
        receipt.transaction_hash
    );
    Ok(receipt.transaction_hash)
}

async fn get_json<R: DeserializeOwned>(http: &reqwest::Client, url: &str) -> Result<R> {
    let r = http.get(url).send().await?;
    ensure!(r.status().is_success(), "{url}: {}", r.status());
    Ok(r.json().await?)
}

fn label_query(l: &Label) -> String {
    format!(
        "chainId={}&account={}&slot={}",
        l.chain_id, l.account, l.slot
    )
}

/// Anyone: submit the account's current slot from the witnesses' published attestations.
pub async fn submit_from_feeds(
    rpc: &str,
    key: &PrivateKeySigner,
    account: Address,
    witnesses: &[String],
    k: usize,
) -> Result<B256> {
    let p = ProviderBuilder::new().connect_http(rpc.parse()?);
    let label = Label {
        chain_id: p.get_chain_id().await?,
        account,
        slot: ITeeAccount::new(account, &p).nextSlot().call().await?,
    };
    let http = reqwest::Client::builder().no_proxy().build()?;
    let mut atts = Vec::new();
    for w in witnesses {
        if let Ok(a) =
            get_json::<EscrowResponse>(&http, &format!("{w}/tee/outcome?{}", label_query(&label)))
                .await
        {
            atts.push(a);
        }
    }
    let (_, chosen) =
        quorum(&atts, k).context("no quorum of published attestations for the slot")?;
    submit(rpc, key, label, &chosen).await
}

/// Anyone: abort the account's current slot from a quorum of published `SessionStart` signatures (`missed`: ask
/// the witnesses to declare a scheduled slot missed first). Returns the transaction hash.
pub async fn report_abort(
    rpc: &str,
    key: &PrivateKeySigner,
    account: Address,
    witnesses: &[String],
    k: usize,
    missed: bool,
) -> Result<B256> {
    let rp = ProviderBuilder::new().connect_http(rpc.parse()?);
    let label = Label {
        chain_id: rp.get_chain_id().await?,
        account,
        slot: ITeeAccount::new(account, &rp).nextSlot().call().await?,
    };
    let http = reqwest::Client::builder().no_proxy().build()?;
    // Every witness's start: admitted (GET /tee/start) or, for a scheduled slot, declared missed.
    let mut starts: Vec<(String, StartSignature)> = Vec::new();
    for w in witnesses {
        let mut s =
            get_json::<StartSignature>(&http, &format!("{w}/tee/start?{}", label_query(&label)))
                .await
                .ok();
        if s.is_none() && missed {
            s = post_json::<_, StartSignature>(&http, format!("{w}/tee/missed"), &label)
                .await
                .1;
        }
        if let Some(s) = s {
            if !starts.iter().any(|(_, x)| x.witness == s.witness) {
                starts.push((w.clone(), s));
            }
        }
    }
    ensure!(
        starts.len() >= k,
        "only {} of {k} needed witnesses hold a start for the slot",
        starts.len()
    );
    // Witnesses may hold different startedAt (split rounds, missed at different rounds, a fast clock). Each
    // re-signs at any later time it has reached, so take T = the k-th smallest start and ask every witness whose
    // start is at or before T to sign at T. A start in the future (a bad clock) is never needed.
    // Starts name the sessionHost at admission; the contract checks the one it holds now, so keep only those.
    let main_host = ITeeAccount::new(account, &rp)
        .sessionPolicy()
        .call()
        .await?
        .sessionHost;
    starts.retain(|(_, s)| s.host == main_host);
    ensure!(
        starts.len() >= k,
        "fewer than {k} starts name the account's sessionHost {main_host}"
    );
    let mut times: Vec<u64> = starts.iter().map(|(_, s)| s.started_at).collect();
    times.sort_unstable();
    let t = times[k - 1];
    let mut sigs: Vec<(Address, Bytes)> = Vec::new();
    for (w, s) in &starts {
        if s.started_at > t {
            continue;
        }
        let orig = s.witness;
        let s = if s.started_at == t {
            Some(s.clone())
        } else {
            get_json::<StartSignature>(
                &http,
                &format!("{w}/tee/start?{}&at={t}", label_query(&label)),
            )
            .await
            .ok()
        };
        if let Some(s) = s {
            if s.witness == orig && s.host == main_host && s.started_at == t {
                sigs.push((s.witness, s.signature));
            }
        }
    }
    ensure!(
        sigs.len() >= k,
        "only {} of {k} witnesses signed a start at {t}",
        sigs.len()
    );
    let started_at = t;
    let p = ProviderBuilder::new()
        .wallet(EthereumWallet::from(key.clone()))
        .connect_http(rpc.parse()?);
    let r = ITeeAccount::new(account, &p)
        .reportAbort(label.slot, started_at, evidence(&sigs))
        .send()
        .await
        .context("reportAbort")?
        .get_receipt()
        .await?;
    ensure!(
        r.status(),
        "reportAbort reverted (tx {})",
        r.transaction_hash
    );
    Ok(r.transaction_hash)
}
