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
use std::time::Duration;
use tracing::{info, warn};

/// Kept free for the page or reply of the step before, and its proof data.
const REPLY_SECS: u64 = 10;
/// The first drand round that counts, and its way here.
const DRAND_SECS: u64 = 8;

/// The longest set-up that lets the next commitment land in time, in seconds.
fn room(random: Random, step_secs: u64, clock: &SlotClock) -> u64 {
    let value = match random {
        Random::Beacon => 2 * clock.slot_secs + clock.settle_secs,
        Random::Blockhash => clock.slot_secs + clock.settle_secs,
        Random::Drand => DRAND_SECS,
    };
    // A commitment lands only at the start of a slot.
    let last_slot = step_secs / clock.slot_secs * clock.slot_secs;
    last_slot.saturating_sub(clock.lead_secs + value + REPLY_SECS)
}

/// Sets up one connection with the notary for the largest request that the
/// AID allows, and compares the time with the AID's limit.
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
    info!(
        "setting up a connection with the notary for a request of {} bytes, the largest that the AID allows",
        largest.request
    );
    let took = measure_setup(&notary).await?;
    let secs = took.as_secs_f64();
    ensure!(
        took <= Duration::from_secs(room),
        "the set-up took {secs:.1} s, and the AID's limit of {step_secs} s per step leaves about {room} s: a run \
         with long pages would lose the stake. Use a faster link or a notary that is nearer, or don't join"
    );
    // A block that lacks the commitment costs one more slot, the time to see that, and one more set-up.
    let again = Duration::from_secs(room.saturating_sub(clock.slot_secs + clock.settle_secs)) / 2;
    if took > again {
        warn!(
            "the set-up took {secs:.1} s of about {room} s. A step with the largest request can't be tried again \
             after a missed slot, which would lose the stake"
        );
    } else {
        info!("the set-up took {secs:.1} s of about {room} s, with time for a second try");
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
    fn what_the_limit_leaves_for_the_set_up() {
        // The last slot of 90 s starts at 84 s; the connection opens 3 s before it.
        assert_eq!(room(Random::Beacon, 90, &CLOCK), 84 - 3 - 28 - 10);
        assert_eq!(room(Random::Blockhash, 90, &CLOCK), 84 - 3 - 16 - 10);
        assert_eq!(room(Random::Drand, 90, &CLOCK), 84 - 3 - 8 - 10);
        assert_eq!(room(Random::Beacon, 150, &CLOCK), 144 - 3 - 28 - 10);
        assert_eq!(room(Random::Beacon, 40, &CLOCK), 0);
    }
}
