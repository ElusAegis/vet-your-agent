//! `--check-link`: does this provider's link leave enough time for a step?
//!
//! Before each connection the agent and the notary exchange data that grows
//! with the request. It has to fit between two commitments, beside the wait
//! for the random value (guard `docs/SESSIONS.md`, section 4). A step that is
//! late costs the stake, so a provider measures this before it joins.

use super::aid::Aid;
use super::{committed, fetchloop, required, sizes};
use crate::settings::Settings;
use ai_passport::commit::hold;
use ai_passport::commit::random::Random;
use ai_passport::commit::session::SlotClock;
use ai_passport::setup::measure_setup;
use anyhow::{ensure, Context, Result};

/// Set-ups measured. The slowest one counts.
const SAMPLES: u32 = 3;
/// The least that has to be left for the reply or page of the step before.
const REPLY_SECS: f64 = 10.0;
/// The first drand round that counts, and its way here.
const DRAND_SECS: u64 = 8;

/// What a step leaves for the reply of the step before and the set-up of its
/// own connection, if the next commitment is to land in time, in seconds.
fn room(random: Random, step_secs: u64, clock: &SlotClock) -> u64 {
    let value = match random {
        Random::Beacon => 2 * clock.slot_secs + clock.settle_secs,
        Random::Blockhash => clock.slot_secs + clock.settle_secs,
        Random::Drand => DRAND_SECS,
    };
    // A commitment lands only at the start of a slot.
    let last_slot = step_secs / clock.slot_secs * clock.slot_secs;
    last_slot.saturating_sub(clock.lead_secs + value)
}

/// What is left for the reply after a set-up, and after a second one because
/// a block lacked the commitment. Each set-up counts half as much again, for
/// a slower moment.
fn left(room: u64, set_up: f64, clock: &SlotClock) -> (f64, f64) {
    let once = room as f64 - 1.5 * set_up;
    let retry = (clock.slot_secs + clock.settle_secs + clock.lead_secs) as f64;
    (once, once - 1.5 * set_up - retry)
}

/// Sets up connections with the notary and the model's server for the largest
/// request that the AID allows, and compares the time with the AID's limit.
pub async fn check(s: &Settings) -> Result<()> {
    let aid = Aid::load(required(&s.guard.aid, "aid")?)?;
    let session = aid
        .doc
        .session
        .as_ref()
        .context("only an AID with committed sessions has a time limit for each step")?;
    let prompt = required(&s.guard.system_prompt, "system_prompt")?;
    let prompt = std::fs::read_to_string(prompt)
        .with_context(|| format!("reading system prompt {}", prompt.display()))?;
    aid.check_system_prompt(&prompt)?;
    let largest = sizes(&aid.doc, &prompt, s)?.context("the AID has no steps")?;

    let rules = &session.commitment;
    let step_secs = u64::from(rules.step_secs);
    let clock = committed::clock(s)?;
    let room = room(rules.random, step_secs, &clock);
    let mut notary = s.notary.clone();
    notary.max_total_sent = largest.request + fetchloop::HOLD_ROOM;
    notary.max_total_recv = largest.reply + hold::MAX_REPLY;
    (notary.max_decrypted_online, notary.defer_decryption) = (0, true); // as for each step
    println!(
        "Connecting {SAMPLES} times to {} through the notary, for a request of {} bytes, the largest that the AID \
         allows. Nothing is sent.",
        s.api_domain, largest.request
    );
    let (mut set_up, mut handshake) = (0f64, 0f64);
    for _ in 0..SAMPLES {
        let took = measure_setup(&notary, &s.api_domain, s.api_port).await?;
        set_up = set_up.max(took.mpc.as_secs_f64());
        handshake = handshake.max(took.handshake.as_secs_f64());
    }
    println!(
        "The slowest set-up took {set_up:.1} s, and the slowest TLS handshake {handshake:.1} s."
    );
    ensure!(
        handshake < clock.lead_secs as f64,
        "the TLS handshake has to end in the {} s before the slot (connect_lead_secs), or each commitment misses it: \
         use a nearer notary, or raise connect_lead_secs and check again",
        clock.lead_secs
    );
    let (once, again) = left(room, set_up, &clock);
    ensure!(
        once >= REPLY_SECS,
        "with the AID's limit of {step_secs} s per step, that leaves {:.0} s for the model's reply or a page, and it \
         needs {REPLY_SECS} s or more: a run with long pages would lose the stake. Use a faster link or a notary that \
         is nearer, or don't join",
        once.max(0.0)
    );
    println!(
        "With half as much again for a slower moment, a step of {step_secs} s leaves {once:.0} s for the model's reply \
         or a page. The AID allows replies of {} tokens, which fit from {:.0} tokens per second.",
        aid.doc.model.max_tokens,
        f64::from(aid.doc.model.max_tokens) / once
    );
    if again < REPLY_SECS {
        println!(
            "Warning: the largest request can't be tried again after a block without the commitment. That would lose \
             the stake."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLOCK: SlotClock = SlotClock {
        genesis: 0,
        slot_secs: 12,
        lead_secs: 3,
        settle_secs: 4,
    };

    #[test]
    fn what_a_step_leaves() {
        // The last slot of 90 s starts at 84 s; the connection opens 3 s before it.
        assert_eq!(room(Random::Beacon, 90, &CLOCK), 84 - 3 - 28);
        assert_eq!(room(Random::Blockhash, 90, &CLOCK), 84 - 3 - 16);
        assert_eq!(room(Random::Drand, 90, &CLOCK), 84 - 3 - 8);
        assert_eq!(room(Random::Beacon, 150, &CLOCK), 144 - 3 - 28);
        assert_eq!(room(Random::Beacon, 30, &CLOCK), 0);
        assert_eq!(left(53, 10.0, &CLOCK), (38.0, 38.0 - 15.0 - 19.0));
    }
}
