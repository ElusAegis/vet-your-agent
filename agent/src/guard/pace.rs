//! Whether the connection of a model call may open while the page before it is still open.
//!
//! That saves time, but the step after the model call then counts from an earlier commitment. The
//! page, the reply and the next set-up share one limit, and a run that misses it loses the stake.
//! So the agent compares both orders, with the slowest page, reply and set-up of the run so far
//! (guard `docs/SESSIONS.md`, section 4).

use super::link::{room, REPLY_SECS, SLOWER};
use ai_passport::commit::random::Random;
use ai_passport::commit::session::SlotClock;
use ai_passport::commit::Timings;
use std::time::Duration;

/// What a step took, in seconds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Took {
    /// The set-up with the notary.
    set_up: f64,
    /// From the request to the proof of the answer.
    answer: f64,
}

impl Took {
    /// The times of the step that was committed at `slot_time`. `done`: when its answer was proven,
    /// in Unix seconds.
    pub fn new(slot_time: u64, timings: &Timings, clock: &SlotClock, done: f64) -> Self {
        let connected = slot_time.saturating_sub(clock.lead_secs) as f64;
        let secs = |ms: u64| ms as f64 / 1000.0;
        let asked = connected + secs(timings.connect_to_request);
        Self {
            set_up: secs(timings.mpc_setup),
            answer: (done - asked).max(0.0),
        }
    }
}

/// The slowest steps of a run so far.
#[derive(Debug, Default)]
pub(super) struct Pace {
    page: Option<f64>,
    reply: Option<f64>,
    /// Of the local tools, which run between a reply and the next set-up.
    tool: f64,
    /// Of the set-ups for model calls, per byte of the request that they had room for.
    set_up_per_byte: f64,
}

/// The rules that the steps of a run keep.
#[derive(Clone, Copy, Debug)]
pub(super) struct Limits {
    pub random: Random,
    pub step_secs: u64,
    pub clock: SlotClock,
}

impl Pace {
    pub fn page(&mut self, took: Took) {
        self.page = Some(took.answer.max(self.page.unwrap_or(0.0)));
    }

    pub fn tool(&mut self, took: Duration) {
        self.tool = self.tool.max(took.as_secs_f64());
    }

    /// `bytes`: the longest request that the connection had room for.
    pub fn reply(&mut self, took: Took, bytes: usize) {
        self.reply = Some(took.answer.max(self.reply.unwrap_or(0.0)));
        self.set_up_per_byte = self.set_up_per_byte.max(took.set_up / bytes as f64);
    }

    /// Whether to open the connection of a model call with a request of up to `bytes` while the
    /// page before it is open. `after`: the longest request of the model call that can follow it.
    pub fn early(&self, limits: &Limits, bytes: usize, after: usize) -> bool {
        let page = self.page.unwrap_or(REPLY_SECS);
        let reply = self.reply.unwrap_or(REPLY_SECS) + self.tool;
        let set_up = |bytes: usize| self.set_up_per_byte * bytes as f64;
        let clock = &limits.clock;
        let room = room(limits.random, limits.step_secs, clock) as f64;
        let left = |secs: f64| room - SLOWER * secs;

        // One after the other: from the page's commitment to the model call's, and on to the next one.
        let one_by_one = left(page + set_up(bytes)).min(left(reply + set_up(after)));
        // At once: the model call is committed at the first slot after its set-up. The sooner that is,
        // the less time is left after it, so here the set-up counts as faster than the slowest.
        let slot = clock.slot_secs as f64;
        let committed = ((set_up(bytes) / SLOWER + clock.lead_secs as f64) / slot).ceil() * slot;
        let at_once = committed + left(page + reply + set_up(after));
        // If neither fits, the order that comes closer.
        at_once >= one_by_one.min(0.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        random: Random::Beacon,
        step_secs: 102,
        clock: SlotClock {
            genesis: 0,
            slot_secs: 12,
            lead_secs: 3,
            settle_secs: 4,
        },
    };

    fn took(set_up: f64, answer: f64) -> Took {
        Took { set_up, answer }
    }

    /// After a first model call of 10 KB, before a call of up to 20 KB and one of 25 KB.
    fn early(set_up: f64, page: Option<f64>, reply: f64) -> bool {
        let mut pace = Pace::default();
        pace.reply(took(set_up, reply), 10_000);
        if let Some(page) = page {
            pace.page(took(0.5, page));
        }
        pace.early(&LIMITS, 20_000, 25_000)
    }

    #[test]
    fn usual_steps_go_at_once() {
        assert!(early(4.0, None, 5.0));
        assert!(early(4.0, Some(6.0), 10.0));
        // A slow link gains most: 24 s for the next set-up beside the page.
        assert!(early(12.0, None, 5.0));
        assert!(early(12.0, Some(6.7), 5.0));
    }

    #[test]
    fn a_slow_page_and_a_slow_reply_do_not() {
        // 12 + 53 s are too few for half as much again as 22 + 20 + 5 s, but 53 are enough for each.
        assert!(!early(2.0, Some(22.0), 20.0));
        assert!(early(2.0, Some(22.0), 5.0));
        assert!(early(2.0, Some(10.0), 20.0));
    }

    #[test]
    fn if_neither_fits_the_closer_one_counts() {
        // One after the other, the reply and the next set-up are late in any case.
        assert!(early(30.0, Some(5.0), 10.0));
        // The page and its set-up are late, but at once the page delays the reply still more.
        assert!(!early(2.0, Some(40.0), 25.0));
    }

    #[test]
    fn the_limit_depends_on_the_random_value() {
        let mut pace = Pace::default();
        pace.reply(took(2.0, 20.0), 10_000);
        pace.page(took(0.5, 20.0));
        // 12 + 53 s and 12 + 65 s, for half as much again as 45 s.
        assert!(!pace.early(&LIMITS, 20_000, 25_000));
        let blockhash = Limits {
            random: Random::Blockhash,
            ..LIMITS
        };
        assert!(pace.early(&blockhash, 20_000, 25_000));
    }

    #[test]
    fn a_slow_tool_counts_with_the_reply() {
        let mut pace = Pace::default();
        pace.reply(took(2.0, 5.0), 10_000);
        pace.page(took(0.5, 20.0));
        assert!(pace.early(&LIMITS, 20_000, 25_000));
        pace.tool(Duration::from_secs(20));
        assert!(!pace.early(&LIMITS, 20_000, 25_000));
    }

    #[test]
    fn an_answer_counts_from_its_request() {
        let read = |connect_to_request, done| {
            let timings = Timings {
                mpc_setup: 4000,
                connect_to_request,
                ..Timings::default()
            };
            Took::new(1200, &timings, &LIMITS.clock, done)
        };
        // Connected at 1197 and asked at 1228.
        assert_eq!(read(31_000, 1233.5), took(4.0, 5.5));
        // Early: the request waited for the page until 1250.
        assert_eq!(read(53_000, 1255.0), took(4.0, 5.0));
        // A clock that was set back.
        assert_eq!(read(53_000, 1249.0), took(4.0, 0.0));
    }

    #[test]
    fn the_slowest_step_counts() {
        let mut pace = Pace::default();
        pace.reply(took(4.0, 9.0), 10_000);
        pace.reply(took(6.0, 3.0), 20_000);
        pace.page(took(0.5, 8.0));
        pace.page(took(0.5, 2.0));
        assert_eq!((pace.page, pace.reply), (Some(8.0), Some(9.0)));
        assert_eq!(pace.set_up_per_byte, 4.0 / 10_000.0);
    }
}
