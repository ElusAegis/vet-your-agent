//! The reads of a slot (guard `docs/PROOF.md`, section 4), and the plan hash
//! that `CommittedSlotVerifier.configure` pins.

use super::format::{render_block, Format};
use super::hash::{chain_read_input, plan_step, tag_plan, tool_id};
use super::KIND_CHAIN_READ;
use crate::guard::eth::{hex0x, uint_of, word_at, Address, CallData};
use crate::guard::rpc::eth_call;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

/// Bounds of the `CommittedSlotVerifier`.
pub const MAX_STEPS: usize = 32;
pub const MAX_MEMORY_BYTES: u32 = 8192;

/// The reads that an AID gives, for any account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSpec {
    reads: Vec<ReadSpec>,
    context: ContextWords,
    max_memory_bytes: u32,
}

/// One `eth_call` whose return data the model sees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadSpec {
    pub name: String,
    /// `None`: the contract that the account answers to, its asker.
    pub target: Option<Address>,
    pub data: CallData,
    /// The words shown, in the AID's order.
    pub words: Vec<(u8, Format)>,
}

/// The block and the time of the run are words of the read `step`, so the
/// host has no value of its own to vary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextWords {
    pub step: String,
    pub block_word: u8,
    pub time_word: u8,
}

/// The reads of one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracePlan {
    pub steps: Vec<PlanStep>,
    /// The contract that the account answers to, if the AID reads it.
    pub asker: Option<Address>,
    /// `planHash` (what the verifier's `configure` pins).
    pub hash: [u8; 32],
    pub max_memory_bytes: u32,
    context: ContextWords,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStep {
    /// 1-based
    pub index: u32,
    pub name: String,
    pub tool_id: [u8; 32],
    pub input_hash: [u8; 32],
    pub target: Address,
    pub data: Vec<u8>,
    pub check_mask: Mask,
    pub signed_mask: Mask,
    pub words: Vec<(u8, Format)>,
}

/// A set of return words, as the contract has it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Mask(pub [u8; 32]);

impl Mask {
    fn set(&mut self, i: u8) {
        self.0[31 - usize::from(i / 8)] |= 1 << (i % 8);
    }

    fn has(&self, i: u8) -> bool {
        self.0[31 - usize::from(i / 8)] & (1 << (i % 8)) != 0
    }

    /// Minimal `0x` hex (`0x0`, `0x1`, `0x5`, ...).
    pub fn to_hex(self) -> String {
        let h = hex::encode(self.0);
        let t = h.trim_start_matches('0');
        format!("0x{}", if t.is_empty() { "0" } else { t })
    }
}

pub fn valid_step_name(n: &str) -> bool {
    (1..=128).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

impl PlanSpec {
    /// `context` names one of `reads` and words that it shows.
    pub fn new(reads: Vec<ReadSpec>, context: ContextWords, max_memory_bytes: u32) -> Result<Self> {
        ensure!(
            max_memory_bytes <= MAX_MEMORY_BYTES,
            "a note of {max_memory_bytes} bytes is above the verifier's bound {MAX_MEMORY_BYTES}"
        );
        ensure!(
            reads.len() <= MAX_STEPS,
            "{} reads at the start (at most {MAX_STEPS})",
            reads.len()
        );
        for read in &reads {
            read.check()
                .with_context(|| format!("tool '{}'", read.name))?;
        }
        Ok(Self {
            reads,
            context,
            max_memory_bytes,
        })
    }

    /// Whether a read is of the contract that the account answers to.
    pub fn needs_asker(&self) -> bool {
        self.reads.iter().any(|read| read.target.is_none())
    }

    /// `asker`: the contract that the account answers to. The plan must have the right one, or
    /// the run is worth nothing.
    pub fn for_account(&self, account: &Address, asker: Option<&Address>) -> Result<TracePlan> {
        let steps = (1..).zip(&self.reads).map(|(index, read)| {
            let target = read.target.as_ref().or(asker);
            let target = target
                .with_context(|| format!("tool '{}' reads the contract that asks", read.name))?;
            Ok(read.step(index, account, *target))
        });
        let steps = steps.collect::<Result<Vec<_>>>()?;
        let hash = steps.iter().fold(tag_plan(), |hash, step| {
            plan_step(&hash, KIND_CHAIN_READ, &step.tool_id, &step.input_hash)
        });
        Ok(TracePlan {
            steps,
            asker: asker.copied().filter(|_| self.needs_asker()),
            hash,
            max_memory_bytes: self.max_memory_bytes,
            context: self.context.clone(),
        })
    }

    /// The block ([`render_block`]) with the longest note and values that the plan allows.
    pub fn longest(&self) -> String {
        // A control character takes the most bytes.
        let memory = "\u{1}".repeat(self.max_memory_bytes as usize);
        let steps = (1..).zip(&self.reads).map(|(index, read)| {
            let values = read.words.iter().map(|(_, f)| f.longest()).collect();
            (index, &*read.name, values)
        });
        render_block(&memory, steps)
    }
}

impl ReadSpec {
    fn check(&self) -> Result<()> {
        ensure!(
            valid_step_name(&self.name),
            "the name must be 1..=128 characters of [A-Za-z0-9_.-] (it is rendered on a line)"
        );
        ensure!(!self.words.is_empty(), "shows nothing");
        let mut seen = Mask::default();
        for (index, format) in &self.words {
            for word in usize::from(*index)..usize::from(*index) + format.span() {
                let word =
                    u8::try_from(word).with_context(|| format!("word {word} is above 255"))?;
                ensure!(!seen.has(word), "word {word} is listed twice");
                seen.set(word);
            }
        }
        Ok(())
    }

    fn step(&self, index: u32, account: &Address, target: Address) -> PlanStep {
        let (mut check_mask, mut signed_mask) = (Mask::default(), Mask::default());
        for (first, format) in &self.words {
            (*first..=u8::MAX)
                .take(format.span())
                .for_each(|word| check_mask.set(word));
            if *format == Format::Int {
                signed_mask.set(*first);
            }
        }
        let data = self.data.for_account(account);
        PlanStep {
            index,
            name: self.name.clone(),
            tool_id: tool_id(&self.name),
            // The words shown are compared exactly: no tolerance.
            input_hash: chain_read_input(&target, &data, &check_mask.0, &signed_mask.0, 0),
            target,
            data,
            check_mask,
            signed_mask,
            words: self.words.clone(),
        }
    }
}

impl PlanStep {
    /// The shown words of `seen`, the return data.
    pub fn render(&self, seen: &[u8]) -> Result<Vec<String>> {
        let words = self.words.iter().map(|(i, f)| f.render(seen, *i));
        words
            .collect::<Result<_>>()
            .with_context(|| format!("step {} {}", self.index, self.name))
    }
}

impl TracePlan {
    /// The block and the time that the run starts from, read at the latest
    /// block. Fails if the block is zero, i.e. there is nothing to decide,
    /// before any session is opened.
    pub async fn pinned_context(&self, url: &str) -> Result<(u64, u64)> {
        let start = &self.context.step;
        let step = self.steps.iter().find(|s| s.name == *start);
        let step = step.with_context(|| format!("no step {start}"))?;
        let seen = eth_call(url, &step.target, &step.data, "latest").await?;
        let word = |i: u8| {
            let value = word_at(&seen, i.into()).and_then(|w| uint_of(&w, 64));
            value.with_context(|| format!("step {start}: word {i}"))
        };
        let (block, time) = (
            word(self.context.block_word)?,
            word(self.context.time_word)?,
        );
        ensure!(
            block != 0,
            "step {start} is empty: nothing to decide in this slot, no session opened"
        );
        Ok((block, time))
    }

    /// What `--print-plan` prints (for the deploy script).
    pub fn describe(&self, account: &Address) -> Value {
        let steps = self.steps.iter().map(|s| {
            json!({
                "index": s.index,
                "name": s.name,
                "kind": "chain.read",
                "kindCode": KIND_CHAIN_READ,
                "toolId": hex0x(&s.tool_id),
                "inputHash": hex0x(&s.input_hash),
                "target": s.target.to_hex(),
                "data": hex0x(&s.data),
                "checkMask": s.check_mask.to_hex(),
                "signedMask": s.signed_mask.to_hex(),
                "toleranceBps": 0,
            })
        });
        json!({
            "version": super::PREFIX_VERSION,
            "account": account.to_hex(),
            "planHash": hex0x(&self.hash),
            "maxMemoryBytes": self.max_memory_bytes,
            "steps": steps.collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::guard::eth::{keccak256, selector, u128_word};
    use crate::guard::rpc::tests::{fake_node, Calls};
    use std::sync::Arc;

    pub fn read(name: &str, target: Address, words: &[(u8, &str)]) -> ReadSpec {
        let mut data = CallData::new(selector("balanceOf(address)"));
        data.push_account();
        let words = words.iter().map(|(i, f)| (*i, f.parse().unwrap()));
        ReadSpec {
            name: name.into(),
            target: Some(target),
            data,
            words: words.collect(),
        }
    }

    pub fn spec(reads: Vec<ReadSpec>) -> Result<PlanSpec> {
        let context = ContextWords {
            step: reads[0].name.clone(),
            block_word: 0,
            time_word: 1,
        };
        PlanSpec::new(reads, context, 1024)
    }

    #[test]
    fn masks_and_call_data() {
        let target = Address([0xc1; 20]);
        let spec = spec(vec![read(
            "bal",
            target,
            &[(0, "units(6)"), (2, "int"), (3, "ascii(3)")],
        )])
        .unwrap();
        let account = Address([0xaa; 20]);
        let plan = spec.for_account(&account, None).unwrap();
        let step = &plan.steps[0];
        assert_eq!(
            hex0x(&step.data),
            format!("0x70a08231{}", hex::encode(account.word()))
        );
        assert_eq!(step.check_mask.to_hex(), "0x3d");
        assert_eq!(step.signed_mask.to_hex(), "0x4");
        assert_eq!(Mask::default().to_hex(), "0x0");
        // Another account, another plan.
        assert_ne!(spec.for_account(&target, None).unwrap().hash, plan.hash);
        let d = plan.describe(&account);
        assert_eq!(d["steps"][0]["toolId"], hex0x(&keccak256(b"bal")));
    }

    /// Without the contract that asks there is no plan: a wrong one would lose the stake.
    #[test]
    fn the_asker_must_be_known() {
        let mut proposal = read("proposal", Address::ZERO, &[(0, "uint"), (1, "uint")]);
        proposal.target = None;
        let spec = spec(vec![proposal]).unwrap();
        let account = Address([1; 20]);
        assert!(spec.needs_asker() && spec.for_account(&account, None).is_err());
        let plan = |asker| spec.for_account(&account, Some(&Address(asker))).unwrap();
        assert_eq!(plan([2; 20]).steps[0].target, Address([2; 20]));
        assert_eq!(plan([2; 20]).asker, Some(Address([2; 20])));
        assert_ne!(plan([2; 20]).hash, plan([3; 20]).hash);
    }

    #[test]
    fn words_are_checked() {
        let words = |words: &[(u8, &str)]| spec(vec![read("a", Address::ZERO, words)]);
        words(&[(0, "uint"), (1, "ascii(3)")]).unwrap();
        words(&[(249, "ascii(7)")]).unwrap();
        for bad in [
            &[(1, "ascii(3)"), (3, "uint")][..],
            &[(250, "ascii(7)")],
            &[],
        ] {
            assert!(words(bad).is_err(), "{bad:?}");
        }
        assert!(spec(vec![read("two words", Address::ZERO, &[(0, "uint")])]).is_err());
        let many = vec![read("a", Address::ZERO, &[(0, "uint")]); MAX_STEPS + 1];
        assert!(spec(many).is_err());
    }

    #[tokio::test]
    async fn the_run_starts_from_a_block_that_the_chain_names() {
        let (account, clock) = (Address([0xaa; 20]), Address([0xc1; 20]));
        let plan = spec(vec![read("clock", clock, &[(0, "uint"), (1, "uint")])]).unwrap();
        let plan = plan.for_account(&account, None).unwrap();
        let calls = Calls::default();
        let node = fake_node(calls.clone(), json!([]), Arc::default()).await;
        let set = |words: [u128; 2]| {
            let key = (clock.to_hex(), hex0x(&plan.steps[0].data));
            let seen = words.map(u128_word).concat();
            calls.lock().unwrap().insert(key, seen);
        };
        set([90, 1000]);
        assert_eq!(plan.pinned_context(&node).await.unwrap(), (90, 1000));
        set([0, 0]);
        let e = plan.pinned_context(&node).await.unwrap_err();
        assert!(e.to_string().contains("nothing to decide"), "{e}");
        set([u128::MAX, 1000]);
        assert!(plan.pinned_context(&node).await.is_err());
    }
}
