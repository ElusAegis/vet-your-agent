//! One notarised model call: the request, its session, and what its
//! presentation must show.

use super::aid::{api_key, check_key, Model, MODEL_PATH};
use super::checks::{check_requests, TEST_NOTARY_PUBKEY};
use super::committed::{finished_native, take_value};
use super::context::check_session_time;
use super::eth::hex0x;
use super::fetch::FetchPolicy;
use super::native::Reply;
use super::pace::{Pace, Took};
use super::request::Expected;
use super::slot::Slot;
use super::step::{append_model_call, step_file};
use crate::settings::Settings;
use ai_passport::setup::CommittedConnection;
use ai_passport::{
    inspect_presentation, request_len, with_input_source, ApiProvider, ChannelBudget, ChatMessage,
    Disclosure, InputSource, PresentationSummary, ProveConfig, Provider, TlsSingleShotProver,
    BYTES_PER_TOKEN,
};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio_util::task::AbortOnDropHandle;
use tracing::{info, warn};

/// The messages so far: as they are sent, and the contents that the
/// presentation must show.
#[derive(Clone)]
pub(super) struct Conversation {
    messages: Vec<ChatMessage>,
    contents: Vec<(&'static str, Value)>,
}

impl Conversation {
    pub fn new(user: &str) -> Self {
        Self {
            messages: vec![ChatMessage::user(user)],
            contents: vec![("user", json!([{"text": user, "type": "text"}]))],
        }
    }

    /// The result that the last message gives the model, if it answers a call:
    /// what the tool gave, or that this was too long.
    pub fn told(&self) -> Option<&str> {
        let (_, content) = self.contents.last()?;
        content[0]["content"].as_str()
    }

    /// The reply with `content`, a JSON array sent back as it is, and the
    /// blocks that answer it.
    pub fn answer(&mut self, content: &str, blocks: Value) -> Result<()> {
        self.contents
            .push(("assistant", serde_json::from_str(content)?));
        self.messages.push(ChatMessage::assistant_raw(content));
        self.contents.push(("user", blocks.clone()));
        self.messages.push(ChatMessage::user_blocks(blocks));
        Ok(())
    }
}

/// What one model call gave.
pub(super) struct ModelCall {
    pub reply: Reply,
    pub summary: PresentationSummary,
    pub presentation: PathBuf,
    pub ms: u64,
    pub took: Took,
    /// The longest request that its connection had room for.
    pub room: usize,
    /// The `end` event of the run file, if the reply ends the run.
    pub end: Option<Value>,
    pub problems: Vec<String>,
}

/// Sends one prepared message and keeps the reply.
struct OneMessage {
    message: Option<ChatMessage>,
    reply: Arc<Mutex<Option<String>>>,
}

impl InputSource for OneMessage {
    fn next_message(
        &mut self,
        _: &ChannelBudget,
        _: &ProveConfig,
        _: &[ChatMessage],
    ) -> Result<Option<ChatMessage>> {
        Ok(self.message.take())
    }

    fn on_response(&mut self, reply: &ChatMessage) {
        // Nothing panics while it holds the lock.
        if let Ok(mut slot) = self.reply.lock() {
            *slot = Some(reply.content().to_owned());
        }
    }
}

/// The configuration of one call of `model` that sends `messages`, and the
/// length of its request. The session's send capacity is that length: an
/// estimate would exceed what a notary takes long before the request does.
pub(super) fn model_config(
    s: &Settings,
    model: &Model,
    system_prompt: &str,
    api_key: String,
    proofs_dir: &Path,
    messages: &[ChatMessage],
) -> Result<(ProveConfig, usize)> {
    check_key(&api_key)?;
    let provider = ApiProvider::builder()
        .kind(&s.model_provider)?
        .domain(s.api_domain.clone())
        .port(s.api_port)
        .api_key(api_key)
        .build()?;
    ensure!(
        provider.chat_endpoint() == MODEL_PATH,
        "provider '{}' posts to {}, but the AID's API is at {MODEL_PATH} (set [model] provider)",
        provider.provider_name(),
        provider.chat_endpoint(),
    );
    let (_, history) = messages.split_last().context("no message to send")?;
    let reply_bytes = model.max_tokens.saturating_mul(BYTES_PER_TOKEN);
    let mut config = ProveConfig::builder()
        .provider(provider)
        .model_id(model.model.clone())
        .system_prompt(system_prompt.to_owned())
        .proofs_dir(proofs_dir.to_path_buf())
        .expected_exchanges(1u32)
        .max_tokens(model.max_tokens)
        .temperature(model.temperature.clone())
        .disclosure(Disclosure::AllButAuthHeader)
        .max_response_bytes(s.max_response_bytes.max(reply_bytes))
        .history(history.to_vec())
        .native(model.native.clone())
        .build()?;
    let len = request_len(&config, messages, true)?;
    config.max_request_bytes = Some(u32::try_from(len)?);
    config.send_bytes = Some(len);
    Ok((config, len))
}

/// The connection of a model call, opened while the step before it runs.
pub(super) struct Early {
    connection: AbortOnDropHandle<Result<CommittedConnection>>,
    /// The longest request that it has room for.
    room: usize,
}

/// The connection, unless opening it failed: then the step opens another one,
/// if none is committed yet.
async fn opened(early: Option<Early>, n: u32) -> Option<(CommittedConnection, usize)> {
    let Early { connection, room } = early?;
    match connection.await {
        Ok(Ok(connection)) => return Some((connection, room)),
        Ok(Err(e)) => warn!("step {n}: no early connection: {e:#}"),
        Err(e) => warn!("step {n}: no early connection: {e}"),
    }
    None
}

impl Slot<'_> {
    fn proofs_dir(&self, n: u32) -> PathBuf {
        match n {
            0 => self.dir.clone(),
            _ => self.dir.join(format!(".step-{n}")),
        }
    }

    /// As [`model_config`], for `conversation` as step `n`.
    fn call_config(&self, n: u32, conversation: &Conversation) -> Result<(ProveConfig, usize)> {
        let run = self.run;
        let api_key = api_key()?;
        model_config(
            run.s,
            &run.aid.model,
            &run.aid.system_prompt,
            api_key,
            &self.proofs_dir(n),
            &conversation.messages,
        )
    }

    /// Opens and commits the connection of model call `n`, as soon as the step before it is
    /// committed. `longest` is at least as long as the conversation to come. `None` if a
    /// connection can't wait for its request, or if the run is too slow for two steps at once.
    /// `last`: no step can follow, so none can be late.
    pub fn connect_early(
        &self,
        n: u32,
        longest: &Conversation,
        pace: &Pace,
        last: bool,
    ) -> Result<Option<Early>> {
        let committed = Arc::clone(&self.run.committed);
        if !committed.can_connect_early() {
            return Ok(None);
        }
        let (config, room) = self.call_config(n, longest)?;
        if !last && !pace.early(&committed.limits(), room, FetchPolicy::after_request(room)) {
            info!("  step {n} waits for the page: at once, the steps after it could be late");
            return Ok(None);
        }
        let mut notary = self.run.s.notary.clone();
        let (duty, dir) = (self.duty, self.dir.clone());
        let open = async move {
            notary.commit = Some(committed.early_session(&duty, n, &dir).await?);
            let prover = TlsSingleShotProver::new(notary);
            prover.connect_early(&config).await
        };
        // On its own task: the proof of the page may not hold up the commitment.
        let connection = AbortOnDropHandle::new(tokio::spawn(open));
        Ok(Some(Early { connection, room }))
    }

    /// Asks the model with `conversation` as notarised step `n`.
    pub async fn ask_model(
        &self,
        n: u32,
        conversation: &Conversation,
        early: Option<Early>,
    ) -> Result<ModelCall> {
        let run = self.run;
        let proofs = self.proofs_dir(n);
        let (config, len) = self.call_config(n, conversation)?;
        info!("  model request {len} bytes, the session's send capacity");
        if n == 0 {
            // `check_sizes` checked the longest first request before the host joined.
            check_requests(&run.aid, len, run.s)?;
        }
        let started = Instant::now();
        let early = opened(early, n).await;
        let room = early.as_ref().map_or(len, |(_, room)| *room);
        let early = early.map(|(connection, _)| connection);
        let (body, file) = self.prove(n, &config, conversation, early).await?;
        let took = run.committed.took(n, &self.dir)?;
        let ms = started.elapsed().as_millis() as u64;
        let presentation = self.keep_presentation(n, &proofs, file)?;

        let mut summary = inspect_presentation(&presentation)
            .with_context(|| format!("checking {}", presentation.display()))?;
        let mut problems = take_value(&self.dir, n, &mut summary);
        append_model_call(&self.dir, n, &body, &summary.recv);
        let end = run.model_replied(n, &summary.recv);
        problems.extend(self.call_problems(&summary, &config, conversation));
        let reply = finished_native(&body, &summary.recv, &run.aid.tools)
            .with_context(|| format!("notary step {n}"))?;
        info!("  model reply {} bytes ({ms} ms)", body.len());
        Ok(ModelCall {
            reply,
            summary,
            presentation,
            ms,
            took,
            room,
            end,
            problems,
        })
    }

    /// The body of the reply, and the presentation's file.
    async fn prove(
        &self,
        n: u32,
        config: &ProveConfig,
        conversation: &Conversation,
        early: Option<CommittedConnection>,
    ) -> Result<(String, PathBuf)> {
        let mut notary = self.run.s.notary.clone();
        notary.commit = Some(self.run.committed.session(&self.duty, n, &self.dir)?);
        let reply = Arc::default();
        let source = OneMessage {
            message: conversation.messages.last().cloned(),
            reply: Arc::clone(&reply),
        };
        let prover = TlsSingleShotProver::new(notary);
        let files = with_input_source(source, prover.run_from(config, early))
            .await
            .with_context(|| format!("notarised model call (step {n})"))?;
        let body = reply.lock().ok().and_then(|mut reply| reply.take());
        let body = body.context("the model returned no reply")?;
        match <[PathBuf; 1]>::try_from(files) {
            Ok([file]) => Ok((body, file)),
            Err(files) => bail!("expected one presentation at step {n}, got {}", files.len()),
        }
    }

    /// Gives the presentation of step `n` its name. The first one also keeps
    /// the name that the prover gave it.
    fn keep_presentation(&self, n: u32, proofs: &Path, file: PathBuf) -> Result<PathBuf> {
        let named = self.dir.join(step_file(n));
        let moved = |what: &str| format!("{what} {} to {}", file.display(), named.display());
        if n == 0 {
            std::fs::copy(&file, &named).with_context(|| moved("copying"))?;
            return Ok(file);
        }
        std::fs::rename(&file, &named).with_context(|| moved("moving"))?;
        std::fs::remove_dir_all(proofs).ok();
        Ok(named)
    }

    /// What a verifier would refuse in the presentation of a model call.
    fn call_problems(
        &self,
        summary: &PresentationSummary,
        config: &ProveConfig,
        conversation: &Conversation,
    ) -> Vec<String> {
        let model = &self.run.aid.model;
        let mut p = self.session_problems(summary, &model.server);
        let expected = Expected {
            auth_headers: config.provider.request_censor_headers(),
            model,
            system: &self.run.aid.system_prompt,
            messages: &conversation.contents,
        };
        p.extend(expected.problems(summary));
        p
    }

    /// Checks that do not depend on what the session asked for: the notary,
    /// the server and the time.
    pub fn session_problems(&self, summary: &PresentationSummary, server: &str) -> Vec<String> {
        let mut p = Vec::new();
        let key = hex0x(&summary.notary_key);
        if !self.run.aid.trusts_notary(&key) {
            p.push(format!("notary key {key} is not one of the AID's notaries"));
        }
        if key == TEST_NOTARY_PUBKEY && !self.run.s.insecure_test_notary {
            p.push("presentation is signed by TLSNotary's public test key".into());
        }
        if summary.server_name != server {
            p.push(format!(
                "presentation server {} is not {server}",
                summary.server_name
            ));
        }
        p.extend(check_session_time(
            &self.ctx,
            summary.time,
            self.run.aid.deadline_secs,
        ));
        p
    }
}
