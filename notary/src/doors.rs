//! Who may take a connection slot at accept (audit B5, recheck R4).
//!
//! A connection holds a slot from accept until it ends: the TLS handshake and
//! the GUARD preamble (each under `--handshake-timeout-ms`), then the whole
//! MPC session. Without more, one stranger opening idle sockets could keep
//! every slot taken (reconnecting as each one times out), and the next step
//! of a slot that is already running, whose host cannot wait past the
//! attesters' bounds, would be closed at the door. So:
//!
//! - each peer IP holds at most `per_ip` connections at once;
//! - `reserved` of the slots are reserve tokens, one per admitted GUARD slot
//!   (label = chainId:account:slot). A slot takes its token when its step 0
//!   (`GRD1`) is admitted, before the admission is logged: with no token
//!   free, the new slot is refused ([`Doors::hold`]). A slot that is never
//!   admitted is never started, so this refusal is a liveness limit, not a
//!   slash;
//! - a slot keeps its token until it ends: until no further step of it can be
//!   admitted (its last admission plus the notary's `--max-step-gap-secs`, or
//!   step [`MAX_STEPS_PER_SLOT`]` - 1`), until the account's next slot is
//!   admitted (admission needs `nextSlot()` to equal the label's slot, so the
//!   earlier slot is closed on chain; the token moves to the new slot, so a
//!   host never waits for its own token), and at most [`MAX_SLOT_HOLD`] after
//!   its start (above the attesters' default `maxSlotAge`, 240 s). So an
//!   account holds at most one token;
//! - when the shared part is full, a connection from an IP that holds tokens
//!   enters on one of them that no other connection uses: one connection per
//!   running slot, for its next step. A token is never shared between slots,
//!   so whatever strangers hold, an admitted slot always has room for its
//!   next step. A step admitted from a new IP moves its slot's token there
//!   (the `StepRequest` is signed by the slot's host);
//! - a new slot (`GRD1`) never enters on a token: that room is for the
//!   running slots' steps.
//!
//! Cost (recheck R4; the earlier "two per slot, `reserved / 2` slots, each
//! with a quorum and a drand round" argument was wrong): an account without a
//! witness policy needs no quorum, and one contract with a growing
//! `nextSlot()` gives a slot per RPC answer. With one token per account, a
//! stranger needs an account (a contract deployment, about 93k gas) per
//! token, so `reserved` contracts to take every *free* token. That refuses
//! new slots (liveness) until its slots end; it never shuts out a step of a
//! slot that was admitted before.
//!
//! Known limits: a host whose IP changes mid-slot has no reserve until one
//! step gets in on the shared part from the new IP; a notary restart forgets
//! every token (running slots then share the general part until they end);
//! the per-IP cap counts each IPv6 address on its own, so a /64 counts as
//! many peers for the shared part (the tokens are per account, not per
//! address); concurrent `GRD1` preambles each hold a token while their
//! admission runs, so a burst of them can refuse new slots for that moment.
//!
//! The host retries a step whose connection fails before admission
//! (`setup::STEP_ADMIT_ATTEMPTS`), which nothing consumes.

use ai_passport::session_label::step::MAX_STEPS_PER_SLOT;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The longest a slot keeps its reserve token: above the attesters' default
/// `maxSlotAge` (240 s).
pub const MAX_SLOT_HOLD: Duration = Duration::from_secs(300);

/// Slack on `--max-step-gap-secs`, which the log checks in whole seconds.
const GAP_SLACK: Duration = Duration::from_secs(2);

pub struct Doors {
    general: Arc<Semaphore>,
    /// One permit per reserve token.
    reserve: Arc<Semaphore>,
    /// `reserved` was 0: new slots need no token.
    no_reserve: bool,
    per_ip: usize,
    /// Connections per IP.
    open: Mutex<HashMap<IpAddr, usize>>,
    /// Running slots' tokens, by account (chainId:account).
    held: Mutex<HashMap<String, Held>>,
    max_hold: Duration,
    step_gap: Option<Duration>,
}

/// A running slot's reserve token.
struct Held {
    /// The slot's label.
    label: String,
    ip: IpAddr,
    /// Cloned by the one connection that enters on it.
    token: Arc<OwnedSemaphorePermit>,
    started: Instant,
    last: Instant,
}

/// Why a connection was closed at the door, or a new slot refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// The peer IP already holds `per_ip` connections.
    PerIp,
    /// Every slot open to this peer is taken (or, for a new slot, every
    /// reserve token).
    Full,
}

/// A connection's slot (released on drop).
pub struct Pass {
    doors: Arc<Doors>,
    ip: IpAddr,
    _general: Option<OwnedSemaphorePermit>,
    _token: Option<Arc<OwnedSemaphorePermit>>,
    /// The connection entered on a running slot's reserve token.
    pub reserved: bool,
}

impl Drop for Pass {
    fn drop(&mut self) {
        let mut m = self.doors.open.lock().unwrap();
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

/// The account part (chainId:account) of a label (chainId:account:slot).
fn account_of(label: &str) -> &str {
    label.rsplit_once(':').map_or(label, |(a, _)| a)
}

/// A reserve token taken for a slot whose step 0 is being admitted; dropped
/// unbound (the admission failed), it is free again.
pub struct Pending {
    doors: Arc<Doors>,
    ip: IpAddr,
    /// A fresh token; `None` when the account's running slot's token moves to
    /// the new slot on admission, or without a reserve.
    token: Option<OwnedSemaphorePermit>,
}

impl Pending {
    /// Step 0 of `label` was admitted: it keeps a token until it ends. The
    /// account's earlier slot is closed on chain (admission needs
    /// `nextSlot()` to equal this slot), so its token, if any, is this one's.
    pub fn bind(mut self, label: String) {
        let doors = self.doors.clone();
        if doors.no_reserve {
            return;
        }
        let mut held = doors.held.lock().unwrap();
        let account = account_of(&label).to_owned();
        let token = match (self.token.take(), held.remove(&account)) {
            (Some(fresh), _) => Some(Arc::new(fresh)),
            (None, Some(earlier)) => Some(earlier.token),
            // The earlier slot's token ran out meanwhile: take a free one.
            (None, None) => doors.reserve.clone().try_acquire_owned().ok().map(Arc::new),
        };
        let Some(token) = token else {
            tracing::warn!("{label} admitted without a reserve token: none was free");
            return;
        };
        let now = Instant::now();
        held.insert(
            account,
            Held {
                label,
                ip: self.ip,
                token,
                started: now,
                last: now,
            },
        );
    }
}

impl Doors {
    /// `total` slots, `reserved` of them reserve tokens (at most
    /// `total - 1`), at most `per_ip` per peer IP; a slot's token is free
    /// again `step_gap` after its last admission, if set.
    pub fn new(
        total: usize,
        reserved: usize,
        per_ip: usize,
        step_gap: Option<Duration>,
    ) -> Arc<Self> {
        let reserved = reserved.min(total.saturating_sub(1));
        Arc::new(Self {
            general: Arc::new(Semaphore::new(total - reserved)),
            reserve: Arc::new(Semaphore::new(reserved)),
            no_reserve: reserved == 0,
            per_ip: per_ip.max(1),
            open: Mutex::new(HashMap::new()),
            held: Mutex::new(HashMap::new()),
            max_hold: MAX_SLOT_HOLD,
            step_gap: step_gap.map(|g| g + GAP_SLACK),
        })
    }

    #[cfg(test)]
    fn with_max_hold(self: Arc<Self>, w: Duration) -> Arc<Self> {
        let mut d = Arc::try_unwrap(self).ok().expect("unshared");
        d.max_hold = w;
        Arc::new(d)
    }

    /// Drops the tokens of slots that ended. A connection that entered on
    /// one keeps its permit until it closes.
    fn purge(&self, held: &mut HashMap<String, Held>) {
        let now = Instant::now();
        held.retain(|_, h| {
            now.duration_since(h.started) < self.max_hold
                && self.step_gap.is_none_or(|g| now.duration_since(h.last) < g)
        });
    }

    /// Takes a reserve token for a new slot from `ip` (its `GRD1` preamble
    /// was read, nothing admitted yet), or refuses the slot. With the
    /// preamble's `label`, a slot of an account that holds a token needs no
    /// new one: on admission the token moves to it ([`Pending::bind`]); a
    /// refused request moves nothing.
    pub fn hold(self: &Arc<Self>, ip: IpAddr, label: Option<&str>) -> Result<Pending, Closed> {
        let none = || Pending {
            doors: self.clone(),
            ip,
            token: None,
        };
        if self.no_reserve {
            return Ok(none());
        }
        {
            let mut held = self.held.lock().unwrap();
            self.purge(&mut held);
            if label.is_some_and(|l| held.contains_key(account_of(l))) {
                return Ok(none());
            }
        }
        let token = self
            .reserve
            .clone()
            .try_acquire_owned()
            .map_err(|_| Closed::Full)?;
        Ok(Pending {
            doors: self.clone(),
            ip,
            token: Some(token),
        })
    }

    /// Step `step >= 1` of `label` was admitted from `ip`: the slot runs on,
    /// from `ip`, and after its last possible step it no longer needs a
    /// token.
    pub fn stepped(&self, ip: IpAddr, label: &str, step: u32) {
        let mut held = self.held.lock().unwrap();
        let account = account_of(label);
        if held.get(account).is_none_or(|h| h.label != label) {
            return;
        }
        if step + 1 >= MAX_STEPS_PER_SLOT {
            held.remove(account);
        } else if let Some(h) = held.get_mut(account) {
            h.ip = ip;
            h.last = Instant::now();
        }
    }

    /// Running slots that hold a token.
    #[cfg(test)]
    fn tokens(&self) -> usize {
        let mut held = self.held.lock().unwrap();
        self.purge(&mut held);
        held.len()
    }

    /// Take a slot for a connection from `ip`, or say why not.
    pub fn enter(self: &Arc<Self>, ip: IpAddr) -> Result<Pass, Closed> {
        let mut open = self.open.lock().unwrap();
        let n = open.get(&ip).copied().unwrap_or(0);
        if n >= self.per_ip {
            return Err(Closed::PerIp);
        }
        let (general, token) = match self.general.clone().try_acquire_owned() {
            Ok(p) => (Some(p), None),
            Err(_) => {
                let mut held = self.held.lock().unwrap();
                self.purge(&mut held);
                let free = held
                    .values()
                    .find(|h| h.ip == ip && Arc::strong_count(&h.token) == 1)
                    .ok_or(Closed::Full)?;
                (None, Some(free.token.clone()))
            }
        };
        open.insert(ip, n + 1);
        Ok(Pass {
            doors: self.clone(),
            ip,
            reserved: token.is_some(),
            _general: general,
            _token: token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([127, 0, 0, last])
    }

    fn admit(d: &Arc<Doors>, from: u8, label: &str) {
        d.hold(ip(from), Some(label)).unwrap().bind(label.into());
    }

    #[test]
    fn per_ip_cap_and_release() {
        let d = Doors::new(10, 2, 2, None);
        let a = d.enter(ip(2)).unwrap();
        let _b = d.enter(ip(2)).unwrap();
        assert_eq!(d.enter(ip(2)).err(), Some(Closed::PerIp));
        drop(a);
        assert!(d.enter(ip(2)).is_ok());
    }

    #[test]
    fn strangers_cannot_take_the_reserved_slots() {
        let d = Doors::new(6, 2, 100, None);
        admit(&d, 1, "1:0xa1:1");
        // Strangers fill the general part (4) and no more.
        let held: Vec<_> = (0..4).map(|_| d.enter(ip(9)).unwrap()).collect();
        assert_eq!(d.enter(ip(9)).err(), Some(Closed::Full));
        assert_eq!(d.enter(ip(8)).err(), Some(Closed::Full));
        // The running slot's host gets in on its token, once at a time.
        let r1 = d.enter(ip(1)).unwrap();
        assert!(r1.reserved);
        assert_eq!(d.enter(ip(1)).err(), Some(Closed::Full));
        drop(r1);
        assert!(d.enter(ip(1)).unwrap().reserved);
        drop(held);
        // With general slots free again, the host takes those first.
        assert!(!d.enter(ip(1)).unwrap().reserved);
    }

    #[test]
    fn a_token_lasts_until_the_slot_ends() {
        let d = Doors::new(2, 1, 10, None).with_max_hold(Duration::from_millis(30));
        admit(&d, 1, "1:0xa1:1");
        let _g = d.enter(ip(9)).unwrap();
        let r = d.enter(ip(1)).unwrap();
        assert!(r.reserved);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(d.tokens(), 0);
        // The connection on it runs on; the permit is free once it closes.
        assert_eq!(d.hold(ip(2), None).err(), Some(Closed::Full));
        drop(r);
        assert!(d.hold(ip(2), None).is_ok());
        assert_eq!(d.enter(ip(1)).err(), Some(Closed::Full));
    }

    #[test]
    fn the_step_gap_ends_a_slot_and_steps_extend_it() {
        // Gap 0 + 2 s slack.
        let d = Doors::new(4, 2, 10, Some(Duration::ZERO));
        admit(&d, 1, "1:0xa1:1");
        d.stepped(ip(1), "1:0xa1:1", 1);
        assert_eq!(d.tokens(), 1);
        // The last step it may have: the token is free at once.
        d.stepped(ip(1), "1:0xa1:1", MAX_STEPS_PER_SLOT - 1);
        assert_eq!(d.tokens(), 0);
    }

    #[test]
    fn a_step_from_a_new_ip_moves_the_token() {
        let d = Doors::new(2, 1, 10, None);
        admit(&d, 1, "1:0xa1:1");
        let _g = d.enter(ip(9)).unwrap();
        assert_eq!(d.enter(ip(3)).err(), Some(Closed::Full));
        d.stepped(ip(3), "1:0xa1:1", 1);
        assert!(d.enter(ip(3)).unwrap().reserved);
        assert_eq!(d.enter(ip(1)).err(), Some(Closed::Full));
    }

    #[test]
    fn the_accounts_next_slot_takes_over_its_token() {
        let d = Doors::new(4, 1, 10, None);
        admit(&d, 1, "1:0xa1:1");
        // The only token is held; the account's next slot needs none ...
        assert_eq!(d.hold(ip(2), Some("1:0xb2:1")).err(), Some(Closed::Full));
        let p = d.hold(ip(1), Some("1:0xa1:2")).unwrap();
        // ... and a refused request moves nothing.
        drop(p);
        assert_eq!(d.tokens(), 1);
        admit(&d, 1, "1:0xa1:2");
        assert_eq!(d.tokens(), 1);
        // Steps of the closed slot no longer touch it.
        d.stepped(ip(5), "1:0xa1:1", MAX_STEPS_PER_SLOT - 1);
        assert_eq!(d.tokens(), 1);
        // One contract with a growing nextSlot() holds one token at most.
        for slot in 3..40 {
            admit(&d, 9, &format!("1:0xa1:{slot}"));
        }
        assert_eq!(d.tokens(), 1);
    }

    #[test]
    fn an_unbound_token_is_free_again() {
        let d = Doors::new(4, 1, 10, None);
        let p = d.hold(ip(1), None).unwrap();
        assert_eq!(d.hold(ip(2), None).err(), Some(Closed::Full));
        drop(p);
        assert!(d.hold(ip(2), None).is_ok());
    }

    #[test]
    fn without_a_reserve_new_slots_need_no_token() {
        let d = Doors::new(3, 0, 10, None);
        for i in 0..10 {
            admit(&d, 1, &format!("1:0x{i:02x}:1"));
        }
        assert_eq!(d.tokens(), 0);
    }

    /// Audit recheck R4: a stranger's self-made slots take free tokens only.
    /// Once they are gone, new slots are refused; the running slot keeps
    /// its own and its next step gets in.
    #[test]
    fn self_made_slots_cannot_take_a_running_slots_token() {
        let d = Doors::new(256, 32, 32, Some(Duration::from_secs(60)));
        admit(&d, 1, "1:0xv1:1");
        let mut refused = 0;
        for i in 0..40 {
            match d.hold(ip(9), None) {
                Ok(p) => p.bind(format!("1:0xe{i:02x}:1")),
                Err(Closed::Full) => refused += 1,
                Err(e) => panic!("{e:?}"),
            }
        }
        assert_eq!(refused, 40 - 31);
        // The general part, full of strangers' sockets.
        let mut idle: Vec<_> = (2..=8)
            .flat_map(|last| (0..32).map(move |_| ip(last)))
            .map(|from| d.enter(from).unwrap())
            .collect();
        assert!(idle.iter().all(|p| !p.reserved));
        // The stranger uses its 31 tokens and no more.
        for _ in 0..31 {
            let p = d.enter(ip(9)).unwrap();
            assert!(p.reserved);
            idle.push(p);
        }
        assert_eq!(d.enter(ip(9)).err(), Some(Closed::Full));
        // A new slot is refused (no token), the victim's step is not.
        assert_eq!(d.hold(ip(10), None).err(), Some(Closed::Full));
        assert!(d.enter(ip(1)).unwrap().reserved);
    }
}
