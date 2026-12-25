//! The loop of a slot: notarised model calls, and what each reply asks for (a
//! notarised page or a local tool), until a reply ends the slot.

use super::committed::take_value;
use super::eth::keccak256;
use super::fetch::{connect_to, MAX_LOOP_STEPS};
use super::local::{LocalTool, ToolKind};
use super::model_call::{Conversation, Early, ModelCall};
use super::native::{self, wanted, Call, Reply, ToolTable, ToolUse};
use super::pace::Pace;
use super::run_file::{NO_DECISION, NO_ROOM};
use super::slot::Slot;
use super::step::{full_step_file, step_file, Kind, LoopStep, StepResult};
use super::trace::plan::MAX_STEPS;
use ai_passport::fetch::{notarised_get, traced_request, Extractor, FetchUrl};
use ai_passport::{inspect_presentation, PresentationSummary};
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Instant;
use tracing::{info, warn};

/// What the loop gave.
pub(super) struct Turns {
    /// The last reply.
    pub reply: Reply,
    /// Why the last reply counts as none.
    pub void: Option<Void>,
    /// The `end` event of the run file, if the last reply ends the run.
    pub end: Option<Value>,
    pub steps: Vec<LoopStep>,
    /// The notebook after the edits of the run.
    pub notebook: Option<String>,
    /// The presentation of each notarised step.
    pub presentations: Vec<PathBuf>,
    /// What a verifier would refuse.
    pub problems: Vec<String>,
    /// The first model call.
    pub first: PresentationSummary,
    /// Wall time of the first model call and of the rest, ms.
    pub first_ms: u64,
    pub loop_ms: u64,
}

/// Why a slot ends without a decision.
#[derive(Debug)]
pub(super) struct Void {
    /// For the agent's log. It may quote the reply.
    pub why: String,
    /// For the run file.
    pub reason: &'static str,
}

impl From<anyhow::Error> for Void {
    fn from(why: anyhow::Error) -> Self {
        Self {
            why: format!("{why:#}"),
            reason: NO_DECISION,
        }
    }
}

/// The loop between two replies.
struct Progress {
    /// Trace steps before the loop.
    reads: u32,
    steps: Vec<LoopStep>,
    presentations: Vec<PathBuf>,
    problems: Vec<String>,
    /// The notary key of the first step.
    notary: Option<Vec<u8>>,
    /// Fetches asked for, refused ones included.
    fetches: u32,
    /// Bytes left for all results of the slot.
    room: usize,
    /// The notebook with the edits so far.
    notebook: Option<String>,
    pace: Pace,
}

/// A reply's call that the slot can follow.
enum Allowed<'a> {
    Fetch {
        url: FetchUrl,
        wanted: Extractor,
    },
    Refused {
        url: &'a str,
        wanted: Extractor,
        refusal: super::fetch::Refusal,
    },
    Local(&'a LocalTool, &'a [String]),
    /// Not a step of the trace: the next request shows the result, and the proof the new root.
    Edit(StepResult),
}

impl Slot<'_> {
    /// Asks the model and does what its replies ask for, until one ends the
    /// slot. An error means that no verifier could accept any outcome.
    pub async fn run_loop(&self) -> Result<Turns> {
        let mut conversation = Conversation::new(&self.first_message());
        let mut progress = Progress::new(self);
        let first = self.next_reply(&mut progress, &conversation, None).await?;
        let started = Instant::now();
        let (summary, first_ms) = (first.summary, first.ms);
        let (mut reply, mut end) = (first.reply, first.end);
        let void = loop {
            let used = match &reply {
                Reply::Call(used) => used,
                Reply::End(_) => break None,
                Reply::Void(why) => break Some(anyhow!(*why).into()),
            };
            let allowed = match self.check_call(&mut progress, &used.call) {
                Ok(allowed) => allowed,
                Err(void) => break Some(void),
            };
            // The next step is a model call, and only a page is slow enough to open its connection now.
            let early = match &allowed {
                Allowed::Fetch { .. } => self.next_connection(&progress, &conversation, used)?,
                _ => None,
            };
            let result = self.follow(&mut progress, allowed, used).await?;
            let blocks = self.answer(&mut progress, used, &result);
            conversation.answer(&used.content, blocks)?;
            let next = self.next_reply(&mut progress, &conversation, early).await?;
            (reply, end) = (next.reply, next.end);
        };
        if !progress.problems.is_empty() {
            warn!("  loop: {} problem(s)", progress.problems.len());
        }
        Ok(Turns {
            reply,
            void,
            end,
            steps: progress.steps,
            notebook: progress.notebook,
            presentations: progress.presentations,
            problems: progress.problems,
            first: summary,
            first_ms,
            loop_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// The next notarised model call.
    async fn next_reply(
        &self,
        progress: &mut Progress,
        conversation: &Conversation,
        early: Option<Early>,
    ) -> Result<ModelCall> {
        let (index, n) = (progress.index(), progress.notarised());
        info!("  [{index}] notarised model call (step {n})");
        if let Some(told) = conversation.told() {
            self.run.tells_model(n, told);
        }
        let mut call = self.ask_model(n, conversation, early).await?;
        let step = LoopStep::model(index, n, &call.summary, call.ms)?;
        progress.steps.push(step);
        progress.pace.reply(call.took, call.room);
        progress.notarised_step(
            n,
            call.presentation.clone(),
            &call.summary.notary_key,
            &mut call.problems,
        );
        Ok(call)
    }

    /// Opens the connection of the model call that follows the page `used` asks for.
    fn next_connection(
        &self,
        progress: &Progress,
        conversation: &Conversation,
        used: &ToolUse,
    ) -> Result<Option<Early>> {
        let longest = self.run.aid.fetch.result_bytes as usize;
        let blocks = native::longest_results(&used.id, longest, progress.room);
        let mut longest = conversation.clone();
        longest.answer(&used.content, blocks)?;
        let last = progress.ends_after_page(self.run.aid.fetch.max_steps);
        self.connect_early(progress.notarised() + 1, &longest, &progress.pace, last)
    }

    /// Whether the slot can follow `call`. If not, it ends there.
    fn check_call<'a>(
        &'a self,
        progress: &mut Progress,
        call: &'a Call,
    ) -> Result<Allowed<'a>, Void> {
        let aid = &self.run.aid;
        let allowed = match call {
            Call::Fetch { url, pointer } => {
                progress.fetches += 1;
                let agent = &aid.tools.user_agent;
                let (wanted, n) = (wanted(pointer), progress.fetches);
                match aid.fetch.preflight(url, &wanted, n, agent, &self.user) {
                    Ok(url) => Allowed::Fetch { url, wanted },
                    Err(refusal) => Allowed::Refused {
                        url,
                        wanted,
                        refusal,
                    },
                }
            }
            Call::Local { name, args } if aid.tools.edits(name) => {
                Allowed::Edit(progress.edit(&aid.tools, name, args)?)
            }
            Call::Local { name, args } => {
                let tool = aid.tools.local.iter().find(|t| t.name == *name);
                let tool = tool.with_context(|| format!("the AID lists no tool '{name}'"))?;
                tool.check_args(args)?;
                Allowed::Local(tool, args)
            }
        };
        // The next model call, and the fetch if it goes out. A notebook edit needs the room of a step
        // too, although it adds none: the proof counts so.
        let sessions = if matches!(allowed, Allowed::Fetch { .. }) {
            2
        } else {
            1
        };
        progress.check_room(sessions, aid.fetch.max_steps)?;
        Ok(allowed)
    }

    /// Does what a call asks for, and gives its result.
    async fn follow(
        &self,
        progress: &mut Progress,
        allowed: Allowed<'_>,
        used: &ToolUse,
    ) -> Result<StepResult> {
        let index = progress.index();
        let mut step = match allowed {
            Allowed::Refused {
                url,
                wanted,
                refusal,
            } => {
                info!("  [{index}] fetch {url} refused: {}", refusal.error);
                self.run.refused(url, &wanted, refusal.error);
                LoopStep::refused_fetch(index, url, refusal.url.as_deref(), refusal.error)
            }
            Allowed::Fetch { url, wanted } => self.read_page(progress, &url, &wanted).await?,
            Allowed::Local(tool, args) => {
                let started = Instant::now();
                let step = self.run_tool(index, tool, args).await?;
                progress.pace.tool(started.elapsed());
                step
            }
            Allowed::Edit(result) => {
                info!("  notebook: {}", result.text);
                return Ok(result);
            }
        };
        step.record["request"] = used.call.record();
        let result = step.result.clone().context("a tool gave no result")?;
        progress.steps.push(step);
        Ok(result)
    }

    /// The blocks that give `result` to the model.
    fn answer(&self, progress: &mut Progress, used: &ToolUse, result: &StepResult) -> Value {
        let longest = self.run.aid.fetch.result_bytes as usize;
        native::results(
            &used.id,
            result.ok,
            &result.text,
            longest,
            &mut progress.room,
        )
    }

    /// Reads a page over a notarised connection.
    async fn read_page(
        &self,
        progress: &mut Progress,
        url: &FetchUrl,
        wanted: &Extractor,
    ) -> Result<LoopStep> {
        let (index, n) = (progress.index(), progress.notarised());
        let (run, policy) = (self.run, &self.run.aid.fetch);
        let mut notary = run.s.notary.clone();
        notary.max_total_recv = policy.page_bytes as usize;
        notary.commit = Some(run.committed.session(&self.duty, n, &self.dir)?);
        let overrides = run.s.guard.fetch_resolve.as_deref().unwrap_or_default();
        let connect = connect_to(overrides, url)?;
        let out = self.dir.join(step_file(n));
        info!("  [{index}] notarised fetch {} (step {n})", url.url);
        run.asks_page(n, &url.url, wanted);
        let page = notarised_get(
            &notary,
            url,
            wanted,
            policy.result_bytes as usize,
            true,
            &out,
            &self.dir.join(full_step_file(n)),
            connect.as_ref().map(|(host, port)| (host.as_str(), *port)),
        )
        .await
        .with_context(|| format!("notarised fetch of {} (step {n})", url.url))?;
        progress.pace.page(run.committed.took(n, &self.dir)?);

        let mut summary =
            inspect_presentation(&out).with_context(|| format!("checking {}", out.display()))?;
        let mut problems = take_value(&self.dir, n, &mut summary);
        problems.extend(self.session_problems(&summary, &url.host));
        if summary.attestation_hash != page.attestation_hash {
            problems.push("attestation hash mismatch".into());
        }
        progress.notarised_step(n, out, &summary.notary_key, &mut problems);
        let (ok, text) = (page.extracted.ok, page.extracted.text);
        info!(
            "  [{index}] {}: {} ({} ms, {} response bytes)",
            if ok { "ok" } else { "error" },
            text.chars().take(80).collect::<String>(),
            page.session_ms,
            page.response_len
        );
        run.page_replied(n, ok, &text);
        Ok(LoopStep {
            index,
            kind: Kind::Fetch,
            name: url.host.clone(),
            input_hash: keccak256(&traced_request(url)),
            output_hash: keccak256(text.as_bytes()),
            result: Some(StepResult { ok, text }),
            notary_step: Some(n),
            record: json!({
                "presentation": step_file(n),
                "responseBytes": page.response_len,
                "ms": page.session_ms,
            }),
        })
    }

    async fn run_tool(&self, index: u32, tool: &LocalTool, args: &[String]) -> Result<LoopStep> {
        let run = self.run;
        let started = Instant::now();
        let prover = run.s.guard.zk_prover.as_deref();
        let block = self.ctx.block.number;
        let done = tool.run(args, &run.rpc_url, block, prover).await?;
        let ms = started.elapsed().as_millis() as u64;
        let (kind, name) = (tool.step_kind(), &tool.name);
        // The arguments can come from the notebook.
        let call = match run.aid.keeps_secrets() {
            false => format!("({}) = {}", args.join(","), done.text),
            true => String::new(),
        };
        info!("  [{index}] {} {name}{call} ({ms} ms)", kind.name());
        if kind == Kind::Compute {
            run.computed(name, args, &done.text);
        }
        let mut record = done.record;
        if tool.kind != ToolKind::Inside {
            record["ms"] = json!(ms);
        }
        Ok(LoopStep {
            index,
            kind,
            name: name.clone(),
            input_hash: done.input_hash,
            output_hash: done.output_hash,
            result: Some(StepResult {
                ok: true,
                text: done.text,
            }),
            notary_step: None,
            record,
        })
    }
}

impl Progress {
    fn new(slot: &Slot<'_>) -> Self {
        Self {
            reads: slot.trace.plan.steps.len() as u32,
            steps: Vec::new(),
            presentations: Vec::new(),
            problems: Vec::new(),
            notary: None,
            fetches: 0,
            room: slot.run.aid.fetch.all_results_bytes as usize,
            notebook: slot.notebook.as_ref().map(|n| n.text.clone()),
            pace: Pace::default(),
        }
    }

    /// Changes the notebook as a call asks.
    fn edit(&mut self, tools: &ToolTable, name: &str, args: &[String]) -> Result<StepResult> {
        let tools = tools.notebook.as_ref().zip(self.notebook.as_mut());
        let (tools, text) = tools.context("the slot has no notebook")?;
        let (ok, text) = tools.edit(text, name, args)?;
        Ok(StepResult { ok, text })
    }

    /// The trace index of the next step.
    fn index(&self) -> u32 {
        self.reads + self.steps.len() as u32 + 1
    }

    /// Notarised steps so far, and the number of the next one.
    fn notarised(&self) -> u32 {
        self.presentations.len() as u32
    }

    fn notarised_step(
        &mut self,
        n: u32,
        presentation: PathBuf,
        notary: &[u8],
        problems: &mut Vec<String>,
    ) {
        self.presentations.push(presentation);
        if *self.notary.get_or_insert_with(|| notary.to_vec()) != notary {
            problems.push("another notary key than step 0's".into());
        }
        let problems = problems.drain(..);
        self.problems
            .extend(problems.map(|p| format!("notary step {n}: {p}")));
    }

    /// Whether no call can follow the model call after the next page: [`Self::check_room`] refuses
    /// each.
    fn ends_after_page(&self, max_steps: u32) -> bool {
        self.notarised() + 2 >= max_steps
    }

    /// Refuses a call after which the loop could not end within the bounds:
    /// one more step and a model call, `sessions` of them notarised.
    fn check_room(&self, sessions: u32, max_steps: u32) -> Result<(), Void> {
        let most = (MAX_LOOP_STEPS as usize).min(MAX_STEPS.saturating_sub(self.reads as usize));
        let needed = self.notarised() + sessions;
        if self.steps.len() + 2 <= most && needed <= max_steps {
            return Ok(());
        }
        Err(Void {
            why: format!(
                "the model asked for another call but the slot has no room left \
                 ({} loop entries, at most {most}; {needed} notarised steps needed, run.maxSteps {max_steps})",
                self.steps.len()
            ),
            reason: NO_ROOM,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::notebook::NotebookTools;

    fn progress(reads: u32, steps: u32, notarised: usize) -> Progress {
        let step = |i| LoopStep::refused_fetch(i, "x", None, "bad url");
        Progress {
            reads,
            steps: (0..steps).map(step).collect(),
            presentations: vec![PathBuf::new(); notarised],
            problems: Vec::new(),
            notary: None,
            fetches: 0,
            room: 0,
            notebook: None,
            pace: Pace::default(),
        }
    }

    /// A call needs room for itself and for the model's next reply.
    #[test]
    fn the_last_step_must_be_the_models() {
        assert_eq!(progress(3, 2, 1).index(), 6);
        let ok = |p: Progress, sessions, max| p.check_room(sessions, max).is_ok();
        assert!(ok(progress(0, 14, 1), 1, 8));
        assert!(!ok(progress(0, 15, 1), 1, 8));
        assert!(ok(progress(20, 10, 1), 1, 8));
        assert!(!ok(progress(20, 11, 1), 1, 8));
        assert!(ok(progress(0, 1, 6), 2, 8));
        assert!(!ok(progress(0, 1, 7), 2, 8));
        let void = progress(0, 1, 8).check_room(1, 8).unwrap_err();
        assert!(void.why.contains("no room left"), "{void:?}");
        assert_eq!(void.reason, NO_ROOM);
    }

    /// The page and the model call after it, and then any call.
    #[test]
    fn nothing_follows_the_last_model_call() {
        for calls in 1..=6u32 {
            let after = progress(0, calls + 2, calls as usize + 2);
            let ends = after.check_room(1, 8).is_err();
            assert_eq!(
                progress(0, calls, calls as usize).ends_after_page(8),
                ends,
                "{calls}"
            );
        }
    }

    /// An edit adds no step, but `check_call` asks for the room of one. The proof counts alike
    /// (`notebook_edit_without_a_step_left_is_void` in GUARD's `zk/session/tests/native.rs`).
    #[test]
    fn an_edit_needs_the_room_of_a_step() {
        let tools = ToolTable {
            notebook: Some(NotebookTools {
                append: "add".into(),
                replace: "change".into(),
                bytes: 64,
            }),
            ..ToolTable::default()
        };
        // 3 reads; 7 refused pages and 8 model calls are 15 steps, 6 and 7 are 13.
        for (steps, calls, room) in [(13, 7, true), (15, 8, false)] {
            let mut p = progress(3, steps, calls);
            p.notebook = Some(String::new());
            assert!(p.edit(&tools, "add", &["x".into()]).unwrap().ok);
            assert_eq!(p.check_room(1, 16).is_ok(), room, "{steps}");
        }
    }

    /// The edits of a run add up. The run counts no step for them.
    #[test]
    fn edits_change_the_notebook_of_the_run() {
        let tools = ToolTable {
            notebook: Some(NotebookTools {
                append: "add".into(),
                replace: "change".into(),
                bytes: 64,
            }),
            ..ToolTable::default()
        };
        assert!(tools.edits("change") && !tools.edits("pct_change"));
        let mut p = progress(0, 0, 0);
        assert!(p.edit(&tools, "add", &["a".into()]).is_err());
        p.notebook = Some("BASE=1".into());
        assert!(p.edit(&tools, "add", &["b".into()]).unwrap().ok);
        let twice = p.edit(&tools, "change", &["BASE=1".into(), "BASE=2".into()]);
        assert_eq!(twice.unwrap().text, "ok: 8 of 64 bytes");
        assert!(
            !p.edit(&tools, "change", &["x".into(), "y".into()])
                .unwrap()
                .ok
        );
        assert_eq!((p.notebook.as_deref(), p.index()), (Some("BASE=2\nb"), 1));
    }

    #[test]
    fn problems_name_their_step() {
        let mut p = progress(0, 0, 0);
        p.notarised_step(0, PathBuf::from("a"), &[1], &mut vec![]);
        p.notarised_step(1, PathBuf::from("b"), &[2], &mut vec!["late".into()]);
        assert_eq!(p.problems.len(), 2);
        assert_eq!(p.problems[0], "notary step 1: late");
        assert_eq!(p.notarised(), 2);
    }
}
