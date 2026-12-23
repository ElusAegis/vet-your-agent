//! One commitment for a whole run (`every = "run"`, guard `docs/SESSIONS.md`
//! section 9): one connection to the model API carries every model call.
//!
//! ```text
//! hold request | model call 1, holds V_0 | [announcement of a page | model call]...
//! ```
//!
//! An announcement holds the commitment `c` to a page connection that has sent
//! nothing yet. The page's request holds a hash of the raw reply, so it cannot
//! have left earlier, and the announcement fixes which connection counts.
//!
//! Each reply is needed while the connection is open, so all of them are
//! decrypted online, which costs far more traffic with the notary than reading
//! them at the end. Once the commitment is on chain there is no second
//! connection: any error here ends the run.

use super::session::{CommitSession, Committed};
use super::{hold, page_evidence_file, remove_value, save_new, Evidence, Handshake, PageEvidence};
use crate::config::notary::NotaryConfig;
use crate::config::ProveConfig;
use crate::http_response::{first_response, request_end, response_body};
use crate::providers::interaction::{keep_alive_request, message_or_empty, pinned_head};
use crate::providers::message::ChatMessage;
use crate::tlsn::disclosure::{request_disclosure_ranges, Disclosure};
use crate::tlsn::notarise::notarise_session;
use crate::tlsn::save_proof::save_ranges;
use crate::tlsn::session_label::hex0x;
use crate::tlsn::setup::{setup_tls, ProverSession};
use crate::verify::PresentationSummary;
use anyhow::{bail, ensure, Context, Result};
use chrono::DateTime;
use futures::{AsyncReadExt, AsyncWriteExt};
use rand::TryRngCore;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tlsn::prover::TlsConnection;
use tokio::sync::Mutex;

/// The presentation of the model connection, in the slot directory.
pub const RUN_FILE: &str = "run.presentation.tlsn";

/// How long a failed exchange waits for the prover, which may know why.
const PROVER_GRACE: Duration = Duration::from_millis(500);

/// What the model connection has room for, hold exchange included. All of it is
/// paid for in the setup, used or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunLimits {
    pub sent: usize,
    pub received: usize,
    pub requests: usize,
}

impl RunLimits {
    /// A server may start with records as small as a packet, and a chunked
    /// reply has its head and its end in records of their own.
    fn records(&self) -> usize {
        4 * self.requests + self.sent.max(self.received) / 1024
    }
}

pub type SharedRun = Arc<Mutex<RunConnection>>;

/// The model connection of a run.
pub struct RunConnection {
    session: ProverSession,
    tls: TlsConnection,
    committed: Committed,
    limits: RunLimits,
    /// Longest time from the commitment to the first model reply, and from each
    /// model reply to the next.
    step_secs: u64,
    /// The pinned model request, as far as it fixes an announcement.
    head: Vec<u8>,
    sent: usize,
    received: usize,
    /// Of the last model reply; at first the time of the commitment.
    last_reply: u64,
    model_calls: u32,
    failed: bool,
}

impl std::fmt::Debug for RunConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RunConnection({:?})", self.committed.session.committer)
    }
}

/// A model call on the connection of a run. Nothing is signed yet.
pub struct ModelCall {
    /// Without the value.
    pub sent: Vec<u8>,
    pub recv: Vec<u8>,
    /// Empty if the reply holds no message.
    pub reply: String,
}

impl RunConnection {
    /// Opens the connection and commits to it as to step 0. `nc.commit` is that
    /// step, `config` has the API and the model.
    pub async fn open(
        nc: &NotaryConfig,
        config: &ProveConfig,
        limits: RunLimits,
        step_secs: u32,
    ) -> Result<Self> {
        let head = pinned_head(config)?;
        let mut nc = nc.clone();
        nc.max_total_sent = limits.sent;
        nc.max_total_recv = limits.received;
        nc.max_decrypted_online = limits.received;
        nc.defer_decryption = false;
        nc.max_records = Some(limits.records());
        let c = nc.commit.as_mut().context("a run needs a commitment")?;
        if c.committer.source.random().from_next_block() {
            c.hold = Some(hold::request(&head)?);
        }
        let (session, tls) = setup_tls(&nc, &config.provider.domain, config.provider.port).await?;
        let committed = session.committed.clone().context("no commitment")?;
        let evidence = Evidence::read(&committed.session.evidence_file())?;
        let mut run = Self {
            session,
            tls,
            committed,
            limits,
            step_secs: step_secs.into(),
            head,
            sent: 0,
            received: 0,
            last_reply: evidence.slot_time,
            model_calls: 0,
            failed: false,
        };
        if let Some(hold) = run.committed.session.hold.clone() {
            // Sent before the commitment.
            run.exchange(&hold, true)
                .await
                .context("the hold request")?;
        }
        Ok(run)
    }

    /// Sends the conversation of `config` and `user`, as notary step `step`.
    pub async fn model_call(
        &mut self,
        step: u32,
        config: &ProveConfig,
        user: &str,
    ) -> Result<ModelCall> {
        let mut messages = config.history.clone();
        messages.push(ChatMessage::user(user));
        let value = (self.model_calls == 0).then_some(self.committed.value);
        let mut sent = keep_alive_request(config, &messages, value.as_ref())?;
        if step > 0 {
            self.event("request", step, json!({}));
        }
        let recv = self.exchange(&sent, false).await?;
        self.event("reply", step, json!({"bytes": recv.len()}));
        self.check_date(&recv)?;
        self.model_calls += 1;
        let reply = message_or_empty(&response_body(&recv)?, config);
        if let Some(v) = value {
            sent = remove_value(&sent, &v)?;
        }
        Ok(ModelCall {
            sent,
            recv,
            reply: reply.content().to_string(),
        })
    }

    /// Announces the page connection of `page` and returns the value for its
    /// request. The evidence is saved first.
    pub(crate) async fn announce(
        &mut self,
        page: &CommitSession,
        handshake: Handshake,
    ) -> Result<[u8; 32]> {
        let mut salt = [0; 32];
        rand::rngs::OsRng.try_fill_bytes(&mut salt)?;
        let c = handshake.commitment(&salt);
        page.event("announce", json!({"data": {"c": hex0x(&c)}}));
        let request = hold::announcement(&self.head, &c)?;
        let reply = self.exchange(&request, false).await?;
        let evidence = PageEvidence::new(page.step, salt, handshake, Sha256::digest(&reply).into());
        page.event(
            "random",
            json!({"data": {
                "source": "announcement", "value": hex0x(&evidence.announced_reply), "V": hex0x(&evidence.value),
            }}),
        );
        save_new(&page.dir.join(page_evidence_file(page.step)), &evidence)?;
        Ok(evidence.value)
    }

    fn event(&self, kind: &str, step: u32, mut fields: serde_json::Value) {
        fields["step"] = step.into();
        fields["site"] = self.session.server_name.clone().into();
        self.committed.session.committer.events.log(kind, fields);
    }

    /// Sends `request`, unless it is `sent` already, and reads its reply.
    async fn exchange(&mut self, request: &[u8], sent: bool) -> Result<Vec<u8>> {
        ensure!(!self.failed, "the model connection has failed before");
        let limits = self.limits;
        ensure!(
            self.sent + request.len() <= limits.sent,
            "the run has no room for this request of {} bytes: {} of {} are used; the run has failed and is \
             never tried again",
            request.len(),
            self.sent,
            limits.sent
        );
        self.sent += request.len();
        let (tls, room) = (&mut self.tls, limits.received - self.received);
        let io = async {
            if !sent {
                tls.write_all(request).await.context("sending a request")?;
                tls.flush().await?;
            }
            read_reply(tls, room).await
        };
        // No proof counts after that time.
        let wait = Duration::from_secs(self.step_secs);
        let reply = match tokio::time::timeout(wait, self.session.connection.run(io)).await {
            Ok(reply) => reply,
            Err(_) => Err(anyhow::anyhow!("no whole reply within {wait:?}")),
        };
        let reply = match reply {
            Ok(reply) => reply,
            Err(e) => {
                self.failed = true;
                let task = &mut self.session.prover_task;
                let why = match tokio::time::timeout(PROVER_GRACE, task).await {
                    Ok(Ok(Err(why))) => format!(" ({why})"),
                    _ => String::new(),
                };
                return Err(e.context(format!(
                    "the model connection failed after {} model calls, with {} of {} bytes sent and {} of {} \
                     received{why}: the run has failed, and is never tried again on a second connection",
                    self.model_calls, self.sent, limits.sent, self.received, limits.received
                )));
            }
        };
        self.received += reply.len();
        Ok(reply)
    }

    /// The program reads the times of the model replies, and the contract
    /// refuses a run that was too slow.
    fn check_date(&mut self, reply: &[u8]) -> Result<()> {
        let date = date(reply)?;
        let first = self.model_calls == 0;
        ensure!(
            first || date >= self.last_reply,
            "the Date of this model reply is before the one of the last"
        );
        let gap = date.saturating_sub(self.last_reply);
        ensure!(
            gap <= self.step_secs,
            "the model replied {gap} s after {}, but commitment.stepSecs allows {}: no proof of this run counts",
            if first { "the commitment" } else { "its last reply" },
            self.step_secs
        );
        self.last_reply = date;
        Ok(())
    }

    /// Closes the connection, has it notarised and saves the presentation,
    /// which hides only the API key in each request.
    pub async fn finish(self, auth_headers: &[&str], path: &Path) -> Result<()> {
        let Self {
            mut session,
            mut tls,
            ..
        } = self;
        if let Some(c) = &mut session.committed {
            c.replies_logged = true;
        }
        tls.close().await.context("closing the model connection")?;
        drop(tls);
        let disclosure = Disclosure::AllButAuthHeader;
        let (attestation, secrets) = notarise_session(session, disclosure, auth_headers)
            .await
            .context("notarising the model connection")?;
        let (sent, recv) = request_disclosure_ranges(secrets.transcript(), auth_headers)?;
        save_ranges(path, &attestation, &secrets, &sent, &recv)
    }
}

/// One whole 200 that shows its length, and nothing after it. At most `room` bytes.
async fn read_reply(tls: &mut TlsConnection, room: usize) -> Result<Vec<u8>> {
    let (mut reply, mut buf) = (Vec::new(), vec![0; 4096]);
    loop {
        let n = tls.read(&mut buf).await.context("reading a reply")?;
        reply.extend_from_slice(&buf[..n]);
        ensure!(
            reply.len() <= room,
            "the reply is longer than the run has room for"
        );
        match first_response(&reply, false) {
            Ok((status, end)) => {
                ensure!(status == 200, "the model API answered HTTP {status}");
                ensure!(end == reply.len(), "the model API sent more than its reply");
                return Ok(reply);
            }
            Err(e) if n == 0 && !reply.is_empty() => {
                return Err(e.context("the model API closed the connection in its reply"))
            }
            Err(_) if n == 0 => bail!("the model API closed the connection"),
            // More may come.
            Err(_) => {}
        }
    }
}

/// The unix time in the one `Date` header of `reply`.
fn date(reply: &[u8]) -> Result<u64> {
    let head = reply.split(|b| *b == b'\n').take_while(|l| *l != b"\r");
    let mut dates = head.filter_map(|line| {
        let (name, value) = std::str::from_utf8(line).ok()?.split_once(':')?;
        name.eq_ignore_ascii_case("date").then(|| value.trim())
    });
    let (Some(date), None) = (dates.next(), dates.next()) else {
        bail!("the model reply needs exactly one Date header");
    };
    let date = DateTime::parse_from_rfc2822(date).with_context(|| format!("Date: {date}"))?;
    Ok(date.timestamp().try_into()?)
}

/// Checks the presentation `sum` of a model connection against the evidence in
/// the slot directory `dir`: only the requests of section 9, and the `pages`
/// (their notary steps) announced in order. Returns the model calls as the
/// presentations of single sessions would show them, without the value.
pub fn model_calls(
    sum: &PresentationSummary,
    dir: &Path,
    pages: &[u32],
) -> Result<Vec<PresentationSummary>> {
    let evidence = Evidence::read(&dir.join(super::evidence_file(0)))?;
    let attested = sum.handshake.context("no server identity")?;
    evidence.check(&attested)?;

    let mut exchanges = Vec::new();
    let (mut sent, mut recv) = (0, 0);
    while sent < sum.sent.len() {
        let request = sent..sent + request_end(&sum.sent[sent..])?;
        let (status, end) = first_response(&sum.recv[recv..], false)?;
        ensure!(status == 200, "a reply with HTTP {status}");
        exchanges.push(exchange(sum, request.clone(), recv..recv + end));
        (sent, recv) = (request.end, recv + end);
    }
    ensure!(recv == sum.recv.len(), "more received than the replies");

    let mut exchanges = exchanges.into_iter();
    let first = match evidence.random.from_next_block() {
        true => {
            let (held, next) = (exchanges.next(), exchanges.next());
            let (held, next) = held.zip(next).context("no request after the first")?;
            ensure!(
                held.sent == hold::request(&next.sent)?,
                "the first request is not the hold request"
            );
            next
        }
        false => exchanges.next().context("no request")?,
    };
    let mut calls = vec![first];
    super::take_value(&mut calls[0], &evidence.value)?;
    let mut pages = pages.iter();
    let mut announced = false;
    for x in exchanges {
        if x.sent
            .starts_with(&calls[0].sent[..line_end(&calls[0].sent)])
        {
            calls.push(x);
            announced = false;
            continue;
        }
        let step = pages.next().context("an announcement without a page")?;
        let page = PageEvidence::read(&dir.join(page_evidence_file(*step)))?;
        ensure!(
            !announced
                && x.sent == hold::announcement(&calls[0].sent, &page.commitment)?
                && Sha256::digest(&x.recv)[..] == page.announced_reply,
            "a request that is neither a model call nor the announcement of page {step}"
        );
        announced = true;
    }
    ensure!(
        !announced && pages.next().is_none(),
        "a page without its announcement or the model call after it"
    );
    Ok(calls)
}

fn line_end(request: &[u8]) -> usize {
    super::find(request, b"\r\n").unwrap_or(request.len())
}

/// One request of `sum` and its reply.
fn exchange(
    sum: &PresentationSummary,
    sent: Range<usize>,
    recv: Range<usize>,
) -> PresentationSummary {
    let mut x = sum.clone();
    let part = |bytes: &mut Vec<u8>, shown: &mut Vec<Range<usize>>, r: &Range<usize>| {
        bytes.truncate(r.end);
        bytes.drain(..r.start);
        for s in shown.iter_mut() {
            *s = s.start.min(r.end)..s.end.min(r.end);
        }
        hold::cut(shown, r.start);
    };
    part(&mut x.sent, &mut x.sent_disclosed, &sent);
    part(&mut x.recv, &mut x.recv_disclosed, &recv);
    x
}
