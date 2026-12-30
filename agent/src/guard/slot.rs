//! One slot, from the duty to the manifest.

use super::committed;
use super::context::{check_proving_room, check_window, fetch_block, Block, GuardContext};
use super::end_tool::Decision;
use super::eth::hex0x;
use super::manifest;
use super::native::{self, Reply};
use super::notebook::{self, Notebook};
use super::run_file::NO_DECISION;
use super::step::{trace_root, LOOP_VERSION};
use super::trace::chain::AccountView;
use super::trace::plan::MAX_MEMORY_BYTES;
use super::trace::{self, PreparedTrace, TraceInputs, TraceOutcome};
use super::turns::Turns;
use super::{now, Run};
use crate::portfolio::PortfolioState;
use ai_passport::commit::session::Duty;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;
use tracing::info;

/// Less of the window than this is too late to start.
const MIN_PINNED_SECS_LEFT: u64 = 300;

/// A slot that has read the chain and is ready to ask the model.
pub(super) struct Slot<'a> {
    pub run: &'a Run<'a>,
    pub duty: Duty,
    pub dir: PathBuf,
    pub ctx: GuardContext,
    pub trace: PreparedTrace,
    /// The trace bundle of the reads.
    bundle: Value,
    /// The first message up to the notebook. An address that only the notebook
    /// shows is none that `linksFrom` allows.
    pub user: String,
    pub notebook: Option<Notebook>,
    pub portfolio: PortfolioState,
}

/// How a slot ended.
pub(super) struct Outcome {
    /// `None`: void.
    pub decision: Option<Decision>,
    pub trace: TraceOutcome,
    pub root: [u8; 32],
}

/// `work`, given up at `deadline`: no answer counts after it, and a notary or a
/// server that went silent would keep the agent waiting forever.
async fn before<T>(deadline: u64, work: impl Future<Output = Result<T>>) -> Result<T> {
    let left = Duration::from_secs(deadline.saturating_sub(now()));
    let done = tokio::time::timeout(left, work).await;
    done.with_context(|| format!("no answer before the deadline {deadline}"))?
}

/// The window that a slot answers in.
struct Window {
    block: Block,
    not_before: u64,
    deadline: u64,
}

impl Run<'_> {
    /// Answers `slot` and returns its manifest.
    pub async fn slot(&self, slot: u64) -> Result<PathBuf> {
        let duty = self.committed.duty(slot).await?;
        let slot = self.prepare_slot(duty).await?;
        slot.start_run_file();
        let turns = before(slot.ctx.deadline, slot.run_loop()).await?;
        let outcome = slot.decide(&turns);
        slot.keep_notebook(&turns, &outcome)?;
        slot.write_bundle(&turns, &outcome)?;
        slot.finish(turns, &outcome)
    }

    /// Everything before the first session: reads the chain at the duty's
    /// block and refuses a slot that no proof could answer in time.
    async fn prepare_slot(&self, duty: Duty) -> Result<Slot<'_>> {
        let slot = duty.slot;
        let dir = committed::slot_dir(&self.out_dir, &duty);
        let manifest = dir.join(manifest::FILE);
        ensure!(
            !manifest.exists(),
            "{} exists: slot {slot} was already decided, and its steps are committed to their connections; \
             they cannot run again (submit it so that nextSlot() advances)",
            manifest.display()
        );
        info!("═══ GUARD slot {slot} ═══");
        let window = self.window(&duty).await?;
        let view = AccountView {
            rpc_url: &self.rpc_url,
            account: self.identity.account,
            aid_hash: self.aid.hash,
            block: window.block.number,
        };
        // Whether the account proves its slots with SP1,
        // from the account itself.
        let zk_slot = view.uses_zk_slot().await;
        let zk_slot = zk_slot.with_context(|| format!("slot {slot}: the account's verifier"))?;
        self.check_time_to_prove(slot, zk_slot, &window)?;
        let portfolio = self.portfolio().await?;

        let inputs = TraceInputs {
            view,
            verifier: self.verifier,
            chain_id: self.identity.chain_id,
            slot,
            store: &self.store,
            logs_from_block: self.s.guard.trace_logs_from_block.unwrap_or(0),
        };
        let prepared = trace::prepare(&self.plan, &inputs)
            .await
            .with_context(|| format!("trace for slot {slot}"))?;
        self.check_time_to_prove(slot, prepared.zk_slot, &window)?;
        let notebook = self.notebook(&inputs.view).await?;
        let mut bundle = prepared.bundle(&inputs);
        if let Some(notebook) = &notebook {
            bundle["notebook"] = notebook.bundle();
        }
        // The bundle, the replies and the sessions hold the notebook or the prompt.
        if self.aid.keeps_secrets() {
            notebook::private_dir(&dir)?;
        }
        let path = trace::write_bundle(&dir, &bundle)?;
        info!(
            "  trace head {} ({} reads), bundle {}",
            hex0x(&prepared.trace_head),
            prepared.plan.steps.len(),
            path.display()
        );
        let ctx = GuardContext::new(
            &self.identity,
            slot,
            (window.not_before, window.deadline),
            window.block,
            &prepared.trace_head,
        );
        let user = format!("{}\n\n{}", ctx.line(), prepared.rendered);
        Ok(Slot {
            run: self,
            duty,
            dir,
            ctx,
            trace: prepared,
            user: native::neutral(&user, &self.aid.tools.readings)?,
            notebook,
            bundle,
            portfolio,
        })
    }

    /// The notebook that the chain has at the block of `view`, if the AID gives the agent one.
    async fn notebook(&self, view: &AccountView<'_>) -> Result<Option<Notebook>> {
        let root = view.notebook_root(&self.verifier).await?;
        let Some(tools) = &self.aid.tools.notebook else {
            ensure!(
                root.is_none_or(|root| root == [0; 32]),
                "the account has a notebook and the AID gives the agent none, so no run can be proven: the \
                 account has to call resetNotebook() on its verifier"
            );
            return Ok(None);
        };
        let root = root.context("the AID has a notebook, but the account's verifier keeps none")?;
        let notebook = self.notebooks.open(&view.account, &root, tools.bytes)?;
        info!(
            "  notebook of {} bytes, root {}",
            notebook.text.len(),
            hex0x(&root)
        );
        Ok(Some(notebook))
    }

    /// The block and the times that the chain names, which must be the duty's.
    async fn window(&self, duty: &Duty) -> Result<Window> {
        let (block, not_before) = self.plan.pinned_context(&self.rpc_url).await?;
        let deadline = not_before.saturating_add(self.aid.deadline_secs);
        ensure!(
            now() + MIN_PINNED_SECS_LEFT <= deadline,
            "slot {}: too late to decide (deadline {deadline}), no session opened",
            duty.slot
        );
        committed::check_context(duty, block, not_before, deadline)?;
        let block = fetch_block(&self.rpc_url, block).await?;
        check_window(&block, not_before, deadline)?;
        Ok(Window {
            block,
            not_before,
            deadline,
        })
    }

    /// The configured portfolio, for the reader of the manifest: the agent
    /// decides from what the AID's reads show.
    async fn portfolio(&self) -> Result<PortfolioState> {
        let mut portfolio = self.s.portfolio.load(&self.s.assets).await?;
        for asset in self.s.assets.iter().filter(|a| a.address.is_some()) {
            if portfolio.get(&asset.symbol).is_none() {
                portfolio.ensure_asset(&asset.symbol, 0.0);
            }
        }
        Ok(portfolio)
    }

    fn check_time_to_prove(&self, slot: u64, zk_slot: bool, window: &Window) -> Result<()> {
        let proving_secs = self.s.guard.zk_proving_secs;
        check_proving_room(now(), window.deadline, zk_slot, proving_secs)
            .with_context(|| format!("slot {slot}"))
    }
}

impl Slot<'_> {
    /// The first message, with the notebook at its end.
    pub fn first_message(&self) -> String {
        let notebook = self.notebook.as_ref();
        let block = notebook.map_or_else(String::new, |n| notebook::block(&n.text));
        format!("{}{block}", self.user)
    }

    /// The notebook that the run leaves; a void run leaves it as it was.
    fn new_notebook<'a>(&'a self, turns: &'a Turns, outcome: &Outcome) -> Option<&'a str> {
        let old = self.notebook.as_ref()?;
        let new = turns.notebook.as_ref();
        Some(
            new.filter(|_| outcome.decision.is_some())
                .unwrap_or(&old.text),
        )
    }

    /// The notebook's roots before and after the run.
    pub fn notebook_roots(&self, turns: &Turns, outcome: &Outcome) -> Option<([u8; 32], [u8; 32])> {
        let text = self.new_notebook(turns, outcome)?;
        Some(self.notebook.as_ref()?.roots(text))
    }

    fn start_run_file(&self) {
        // An old note can still be in the request when the limit is 0.
        let keeps_note = self.trace.max_memory_bytes > 0;
        let note = &self.trace.memory;
        let notebook = self.notebook.as_ref().map(|n| &*n.text);
        self.run.start_run_file(
            &self.duty, &self.dir, &self.user, notebook, note, keeps_note,
        );
    }

    /// What the last reply decides. A whole reply without a valid decision is
    /// an outcome too, the void slot: it takes no action and writes no memory.
    fn decide(&self, turns: &Turns) -> Outcome {
        let root = trace_root(&self.trace.trace_head, &turns.steps);
        let outcome = |memory: Option<&str>| {
            // The slot program knows only the fixed limit. The contract drops a note over the
            // account's own limit, and the answer still counts.
            TraceOutcome::new(&root, &self.trace.mem_root_prev, memory, MAX_MEMORY_BYTES)
        };
        let decided = match (&turns.void, &turns.reply) {
            (Some(void), _) => Err(void.why.clone()),
            (None, Reply::End(decision)) => {
                let trace = outcome(decision.memory.as_deref());
                match trace.problems.is_empty() {
                    true => Ok((decision.clone(), trace)),
                    false => Err(trace.problems.join("; ")),
                }
            }
            (None, _) => Err("the last reply does not end the slot".into()),
        };
        let (decision, trace) = match decided {
            Ok((decision, trace)) => (Some(decision), trace),
            Err(why) => {
                committed::log_void(&self.ctx, &why);
                (None, outcome(None))
            }
        };
        Outcome {
            decision,
            trace,
            root,
        }
    }

    /// Keeps the notebook that the run leaves. A proof needs the bundle, which is written later, so no
    /// proof can land whose notebook is lost. A notebook too many does no harm.
    fn keep_notebook(&self, turns: &Turns, outcome: &Outcome) -> Result<()> {
        let text = self.new_notebook(turns, outcome);
        if let (Some(notebook), Some(text)) = (&self.notebook, text) {
            let account = &self.run.identity.account;
            if let Some(file) = self.run.notebooks.save(account, notebook, text)? {
                info!("  notebook for the next slot: {}", file.display());
            }
        }
        Ok(())
    }

    /// The bundle of the reads, with the loop.
    fn write_bundle(&self, turns: &Turns, outcome: &Outcome) -> Result<()> {
        let mut bundle = self.bundle.clone();
        let steps = turns.steps.iter().map(|step| step.bundle_entry());
        bundle["version"] = json!(LOOP_VERSION);
        bundle["void"] = json!(outcome.decision.is_none());
        bundle["loop"] = steps.collect();
        bundle["traceRoot"] = json!(hex0x(&outcome.root));
        let path = trace::write_bundle(&self.dir, &bundle)?;
        info!(
            "  trace root {} ({} loop steps), bundle {}",
            hex0x(&outcome.root),
            turns.steps.len(),
            path.display()
        );
        Ok(())
    }

    /// Writes the manifest, ends the run file and keeps the new memory.
    fn finish(&self, turns: Turns, outcome: &Outcome) -> Result<PathBuf> {
        let slot = self.ctx.slot;
        let manifest = self.manifest(&turns, outcome);
        let path = self.dir.join(manifest::FILE);
        std::fs::write(&path, serde_json::to_string_pretty(&manifest)?)
            .with_context(|| format!("writing {}", path.display()))?;
        let accepted = turns.problems.is_empty();
        let void = outcome.decision.is_none();
        let reason = turns.void.map_or(NO_DECISION, |void| void.reason);
        self.run.ended(turns.end, void.then_some(reason), accepted);
        ensure!(
            accepted,
            "slot {slot} rejected ({}): {}",
            path.display(),
            turns.problems.join("; ")
        );
        // Content-addressed: it is used only once the outcome lands and
        // memoryRoot(account) points at it.
        if let Some(memory) = &outcome.trace.new_memory {
            let account = &self.run.identity.account;
            if let Some(file) = self.run.store.save(account, memory)? {
                info!(
                    "  memory for the next slot: {} (root {})",
                    file.display(),
                    hex0x(&outcome.trace.mem_root_new)
                );
            }
        }
        let what = match &outcome.decision {
            Some(Decision {
                intent: Some(intent),
                ..
            }) => format!("call of {}", intent.target),
            Some(_) => "no action".into(),
            None => "void".into(),
        };
        info!("  slot {slot}: {what} -> {}", path.display());
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_slot_ends_at_its_deadline() {
        let deadline = now() + 600;
        assert_eq!(before(deadline, async { Ok(1) }).await.unwrap(), 1);
        let silent = std::future::pending::<Result<()>>();
        let e = before(deadline, silent).await.unwrap_err();
        assert!(e.to_string().contains("before the deadline"), "{e:#}");
    }
}
