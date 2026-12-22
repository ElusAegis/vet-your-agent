//! Who may take a connection slot at accept (audit B5, rechecks R4, O-1, O-2).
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
//!   slash. The notary checks what is cheap first (chain id, expiry, the
//!   host's signature, a label already started): a request that fails them
//!   takes no token;
//! - one network (an IPv4 address, an IPv6 /64) takes at most
//!   `per_net_tokens` fresh tokens (audit recheck 3, O-1). A token counts
//!   against the network that took it for as long as it is held, also after
//!   it moves to the account's next slot or to another address, so one
//!   address with many cheap contracts holds `per_net_tokens`, not every
//!   free token;
//! - a slot keeps its token until it ends: until no further step of it can be
//!   admitted (its last admission plus the notary's `--max-step-gap-secs`, or
//!   step [`MAX_STEPS_PER_SLOT`]` - 1`), until the account's next slot is
//!   admitted (admission needs `nextSlot()` to equal the label's slot, so the
//!   earlier slot is closed on chain; the token moves to the new slot, so a
//!   host never waits for its own token), and at most [`MAX_SLOT_HOLD`] after
//!   its start (above the attesters' default `maxSlotAge`, 240 s). So an
//!   account holds at most one token;
//! - a token is not renewed for ever while others are refused (O-1): once a
//!   new slot was refused for want of a token, an account whose token has
//!   passed from slot to slot for [`MAX_SLOT_HOLD`] or longer since that
//!   chain began must take a fresh one for its next slot, like everyone
//!   else. Its running slot keeps the old token until it ends, so no
//!   admitted slot loses its room;
//! - when the shared part is full, a connection from the address a running
//!   slot's token is on enters on that token. One connection per token at a
//!   time, but a new one replaces one that has waited half a second and was
//!   never admitted (O-2: a hung attempt is closed, so a host's retries are
//!   not shut out by its own stuck connection). A token is never shared between slots, so whatever
//!   strangers hold, an admitted slot always has room for its next step. A
//!   step admitted from a new IP moves its slot's token there (the
//!   `StepRequest` is signed by the slot's host);
//! - a new slot (`GRD1`) never enters on a token: that room is for the
//!   running slots' steps.
//!
//! Cost (recheck R4; the earlier "two per slot, `reserved / 2` slots, each
//! with a quorum and a drand round" argument was wrong): an account without a
//! witness policy needs no quorum, and one contract with a growing
//! `nextSlot()` gives a slot per RPC answer. With one token per account and
//! `per_net_tokens` per network, a stranger needs `reserved /
//! per_net_tokens` networks (8 with the defaults) and an account per token
//! to take every *free* token. That refuses new slots (liveness) until its
//! slots end, and the chain limit above makes it race for each token again
//! after [`MAX_SLOT_HOLD`]; it never shuts out a step of a slot that was
//! admitted before.
//!
//! Known limits: a host whose IP changes mid-slot has no reserve until one
//! step gets in on the shared part from the new IP; a notary restart forgets
//! every token (running slots then share the general part until they end);
//! honest hosts behind one address (a NAT, a proxy) share its
//! `per_net_tokens`; a stranger with many networks (an IPv6 /48 has 65,536
//! /64s) can still take every free token and win most races for them; under
//! that, an honest host whose token chain is older than [`MAX_SLOT_HOLD`]
//! may be refused its next slot until its old token ends; a stranger on the
//! host's own address can close the host's not-yet-admitted connection on
//! the token (the host's retry closes it back); concurrent `GRD1` preambles
//! each hold a token while their admission runs, so a burst of them can
//! refuse new slots for that moment.
//!
//! The host retries a step whose connection fails before admission
//! (`setup::STEP_ADMIT_ATTEMPTS`), which nothing consumes.

use ai_passport::session_label::step::MAX_STEPS_PER_SLOT;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

/// The longest a slot keeps its reserve token: above the attesters' default
/// `maxSlotAge` (240 s). Also how long a token may pass from slot to slot
/// while new slots are refused.
pub const MAX_SLOT_HOLD: Duration = Duration::from_secs(300);

/// Default `--reserved-connections-per-ip`: fresh tokens one network holds.
pub const DEFAULT_TOKENS_PER_NET: usize = 4;

/// How long a connection on a token must have waited, unadmitted, before a
/// newer one from its address replaces it: a burst of sockets does not churn,
/// and the host's retries (1, 2, 4 s apart) come later than this.
const KICK_AFTER: Duration = Duration::from_millis(500);

/// Slack on `--max-step-gap-secs`, which the log checks in whole seconds.
const GAP_SLACK: Duration = Duration::from_secs(2);

/// The network a token counts against: an IPv4 address, an IPv6 /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Net(IpAddr);

fn net_of(ip: IpAddr) -> Net {
    match ip {
        IpAddr::V4(_) => Net(ip),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => Net(IpAddr::V4(v4)),
            None => {
                let s = v6.segments();
                Net(IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0]))
            }
        },
    }
}

pub struct Doors {
    general: Arc<Semaphore>,
    /// One permit per reserve token.
    reserve: Arc<Semaphore>,
    /// `reserved` was 0: new slots need no token.
    no_reserve: bool,
    per_ip: usize,
    /// Fresh tokens one network may hold (held and pending).
    per_net_tokens: usize,
    /// Connections per IP.
    open: Mutex<HashMap<IpAddr, usize>>,
    /// Running slots' tokens, by account (chainId:account). Lock order:
    /// `held`, then `pending`.
    held: Mutex<HashMap<String, Held>>,
    /// Fresh tokens taken for admissions in progress, by network and by
    /// account.
    pending: Mutex<PendingTokens>,
    /// The last time a new slot was refused for want of a token.
    last_refusal: Mutex<Option<Instant>>,
    max_hold: Duration,
    kick_after: Duration,
    step_gap: Option<Duration>,
}

/// Fresh tokens taken for admissions in progress.
#[derive(Default)]
struct PendingTokens {
    nets: HashMap<Net, usize>,
    accounts: HashMap<String, usize>,
}

fn dec<K: std::hash::Hash + Eq>(m: &mut HashMap<K, usize>, k: &K) {
    if let Some(n) = m.get_mut(k) {
        *n -= 1;
        if *n == 0 {
            m.remove(k);
        }
    }
}

/// A running slot's reserve token.
struct Held {
    /// The slot's label.
    label: String,
    /// Where its connections come from (moved by an admitted step).
    ip: IpAddr,
    /// The network that took the token: it counts there until released.
    owner: Net,
    token: Arc<OwnedSemaphorePermit>,
    started: Instant,
    last: Instant,
    /// When this token was taken fresh (takeovers keep it).
    chain_started: Instant,
    /// The connection on the token, if any.
    seat: Option<Weak<Seat>>,
}

/// A connection on a reserve token: replaced by a newer one from the same
/// address until it is admitted (audit recheck 3, O-2).
pub struct Seat {
    state: Mutex<SeatState>,
    kick: Notify,
    since: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SeatState {
    Waiting,
    Admitted,
    Kicked,
}

impl Seat {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SeatState::Waiting),
            kick: Notify::new(),
            since: Instant::now(),
        })
    }

    /// The connection was admitted: it keeps the token until it ends.
    /// False if it was replaced first.
    pub fn admit(&self) -> bool {
        let mut s = self.state.lock().unwrap();
        if *s == SeatState::Waiting {
            *s = SeatState::Admitted;
        }
        *s == SeatState::Admitted
    }

    /// Replace it, unless it was admitted or is younger than `after`.
    fn try_kick(&self, after: Duration) -> bool {
        let mut s = self.state.lock().unwrap();
        if *s != SeatState::Waiting {
            return *s == SeatState::Kicked;
        }
        if self.since.elapsed() < after {
            return false;
        }
        *s = SeatState::Kicked;
        self.kick.notify_one();
        true
    }

    /// Resolves once a newer connection took the token.
    pub async fn kicked(&self) {
        self.kick.notified().await
    }
}

/// Why a connection was closed at the door, or a new slot refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// The peer IP already holds `per_ip` connections.
    PerIp,
    /// Every slot open to this peer is taken (or, for a new slot, every
    /// reserve token).
    Full,
    /// A new slot: the peer's network already holds `per_net_tokens`
    /// tokens.
    NetTokens,
}

/// A connection's slot (released on drop).
pub struct Pass {
    doors: Arc<Doors>,
    ip: IpAddr,
    _general: Option<OwnedSemaphorePermit>,
    _token: Option<Arc<OwnedSemaphorePermit>>,
    /// The connection entered on a running slot's reserve token.
    pub reserved: bool,
    /// On a token: closed when a newer connection replaces it before it is
    /// admitted.
    pub seat: Option<Arc<Seat>>,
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
    account: String,
    /// A fresh token, counted in `pending` for `net_of(ip)`; `None` when the
    /// account's running slot's token moves to the new slot on admission, or
    /// without a reserve.
    token: Option<OwnedSemaphorePermit>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.token.is_some() {
            self.doors.unpend(net_of(self.ip), &self.account);
        }
    }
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
        let now = Instant::now();
        let fresh = self.token.take();
        if fresh.is_some() {
            doors.unpend(net_of(self.ip), &self.account);
        }
        let earlier = held.remove(&account);
        let (token, owner, chain_started, seat) = match (fresh, earlier) {
            // The earlier token (if any) is free once its connection ends.
            (Some(fresh), _) => (Arc::new(fresh), net_of(self.ip), now, None),
            (None, Some(e)) => (e.token, e.owner, e.chain_started, e.seat),
            // The earlier slot's token ran out meanwhile: take a free one.
            (None, None) => match doors.reserve.clone().try_acquire_owned() {
                Ok(t) => (Arc::new(t), net_of(self.ip), now, None),
                Err(_) => {
                    tracing::warn!("{label} admitted without a reserve token: none was free");
                    return;
                }
            },
        };
        held.insert(
            account,
            Held {
                label,
                ip: self.ip,
                owner,
                token,
                started: now,
                last: now,
                chain_started,
                seat,
            },
        );
    }
}

impl Doors {
    /// `total` slots, `reserved` of them reserve tokens (at most
    /// `total - 1`), at most `per_ip` connections per peer IP and
    /// `per_net_tokens` tokens per network; a slot's token is free again
    /// `step_gap` after its last admission, if set.
    pub fn new(
        total: usize,
        reserved: usize,
        per_ip: usize,
        per_net_tokens: usize,
        step_gap: Option<Duration>,
    ) -> Arc<Self> {
        let reserved = reserved.min(total.saturating_sub(1));
        Arc::new(Self {
            general: Arc::new(Semaphore::new(total - reserved)),
            reserve: Arc::new(Semaphore::new(reserved)),
            no_reserve: reserved == 0,
            per_ip: per_ip.max(1),
            per_net_tokens: per_net_tokens.max(1),
            open: Mutex::new(HashMap::new()),
            held: Mutex::new(HashMap::new()),
            pending: Mutex::new(PendingTokens::default()),
            last_refusal: Mutex::new(None),
            max_hold: MAX_SLOT_HOLD,
            kick_after: KICK_AFTER,
            step_gap: step_gap.map(|g| g + GAP_SLACK),
        })
    }

    #[cfg(test)]
    fn with_max_hold(self: Arc<Self>, w: Duration) -> Arc<Self> {
        let mut d = Arc::try_unwrap(self).ok().expect("unshared");
        d.max_hold = w;
        Arc::new(d)
    }

    #[cfg(test)]
    fn with_kick_after(self: Arc<Self>, w: Duration) -> Arc<Self> {
        let mut d = Arc::try_unwrap(self).ok().expect("unshared");
        d.kick_after = w;
        Arc::new(d)
    }

    fn unpend(&self, net: Net, account: &str) {
        let mut p = self.pending.lock().unwrap();
        dec(&mut p.nets, &net);
        dec(&mut p.accounts, &account.to_owned());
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

    /// Takes a reserve token for a new slot `label` from `ip` (its `GRD1`
    /// preamble was read and its cheap checks passed, nothing admitted yet),
    /// or refuses the slot. A slot of an account that holds a token needs no
    /// new one: on admission the token moves to it ([`Pending::bind`]),
    /// unless new slots were refused since that token was taken and it has
    /// passed from slot to slot for [`MAX_SLOT_HOLD`]. A refused request
    /// moves nothing.
    pub fn hold(self: &Arc<Self>, ip: IpAddr, label: &str) -> Result<Pending, Closed> {
        let account = account_of(label).to_owned();
        let none = || Pending {
            doors: self.clone(),
            ip,
            account: account.clone(),
            token: None,
        };
        if self.no_reserve {
            return Ok(none());
        }
        let net = net_of(ip);
        let mut held = self.held.lock().unwrap();
        self.purge(&mut held);
        let now = Instant::now();
        if let Some(h) = held.get(&account) {
            let refused_since = self
                .last_refusal
                .lock()
                .unwrap()
                .is_some_and(|r| r > h.chain_started);
            if !refused_since || now.duration_since(h.chain_started) < self.max_hold {
                return Ok(none());
            }
        }
        let mut pending = self.pending.lock().unwrap();
        // Concurrent requests for one account: one token is enough (at most
        // one of them is admitted; if that one holds none, it takes a free
        // one on admission).
        if pending.accounts.contains_key(&account) {
            return Ok(none());
        }
        let mine = held.values().filter(|h| h.owner == net).count()
            + pending.nets.get(&net).copied().unwrap_or(0);
        if mine >= self.per_net_tokens {
            return Err(Closed::NetTokens);
        }
        let Ok(token) = self.reserve.clone().try_acquire_owned() else {
            *self.last_refusal.lock().unwrap() = Some(now);
            return Err(Closed::Full);
        };
        *pending.nets.entry(net).or_insert(0) += 1;
        *pending.accounts.entry(account.clone()).or_insert(0) += 1;
        Ok(Pending {
            doors: self.clone(),
            ip,
            account,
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
        let (general, token, seat) = match self.general.clone().try_acquire_owned() {
            Ok(p) => (Some(p), None, None),
            Err(_) => {
                let mut held = self.held.lock().unwrap();
                self.purge(&mut held);
                let live = |h: &Held| h.seat.as_ref().and_then(Weak::upgrade);
                // A token of this address with no connection on it, else one
                // whose connection was never admitted (it is closed).
                let h = match held
                    .values_mut()
                    .filter(|h| h.ip == ip)
                    .find(|h| live(h).is_none())
                {
                    Some(h) => h,
                    None => held
                        .values_mut()
                        .filter(|h| h.ip == ip)
                        .find(|h| live(h).is_some_and(|s| s.try_kick(self.kick_after)))
                        .ok_or(Closed::Full)?,
                };
                let seat = Seat::new();
                h.seat = Some(Arc::downgrade(&seat));
                (None, Some(h.token.clone()), Some(seat))
            }
        };
        open.insert(ip, n + 1);
        Ok(Pass {
            doors: self.clone(),
            ip,
            reserved: token.is_some(),
            _general: general,
            _token: token,
            seat,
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
        d.hold(ip(from), label).unwrap().bind(label.into());
    }

    #[test]
    fn per_ip_cap_and_release() {
        let d = Doors::new(10, 2, 2, 4, None);
        let a = d.enter(ip(2)).unwrap();
        let _b = d.enter(ip(2)).unwrap();
        assert_eq!(d.enter(ip(2)).err(), Some(Closed::PerIp));
        drop(a);
        assert!(d.enter(ip(2)).is_ok());
    }

    #[test]
    fn strangers_cannot_take_the_reserved_slots() {
        let d = Doors::new(6, 2, 100, 4, None);
        admit(&d, 1, "1:0xa1:1");
        // Strangers fill the general part (4) and no more.
        let held: Vec<_> = (0..4).map(|_| d.enter(ip(9)).unwrap()).collect();
        assert_eq!(d.enter(ip(9)).err(), Some(Closed::Full));
        assert_eq!(d.enter(ip(8)).err(), Some(Closed::Full));
        // The running slot's host gets in on its token, once at a time once
        // admitted.
        let r1 = d.enter(ip(1)).unwrap();
        assert!(r1.reserved);
        assert!(r1.seat.as_ref().unwrap().admit());
        assert_eq!(d.enter(ip(1)).err(), Some(Closed::Full));
        drop(r1);
        assert!(d.enter(ip(1)).unwrap().reserved);
        drop(held);
        // With general slots free again, the host takes those first.
        assert!(!d.enter(ip(1)).unwrap().reserved);
    }

    /// Audit recheck 3, O-2: a connection on the token that was never
    /// admitted (a hung attempt) gives way to the host's retry; an admitted
    /// one does not.
    #[test]
    fn a_retry_replaces_a_connection_that_was_never_admitted() {
        let d = Doors::new(2, 1, 10, 4, None).with_kick_after(Duration::from_millis(20));
        admit(&d, 1, "1:0xa1:1");
        let _g = d.enter(ip(9)).unwrap();
        let stuck = d.enter(ip(1)).unwrap();
        let stuck_seat = stuck.seat.clone().unwrap();
        // Not at once, and not from another address.
        assert_eq!(d.enter(ip(1)).err(), Some(Closed::Full));
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(d.enter(ip(2)).err(), Some(Closed::Full));
        let retry = d.enter(ip(1)).unwrap();
        assert!(retry.reserved);
        assert!(!stuck_seat.admit(), "the stuck one was replaced");
        assert!(retry.seat.as_ref().unwrap().admit());
        assert_eq!(d.enter(ip(1)).err(), Some(Closed::Full));
        drop(retry);
        assert!(d.enter(ip(1)).unwrap().reserved);
        drop(stuck);
    }

    #[test]
    fn a_token_lasts_until_the_slot_ends() {
        let d = Doors::new(2, 1, 10, 4, None).with_max_hold(Duration::from_millis(30));
        admit(&d, 1, "1:0xa1:1");
        let _g = d.enter(ip(9)).unwrap();
        let r = d.enter(ip(1)).unwrap();
        assert!(r.reserved);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(d.tokens(), 0);
        // The connection on it runs on; the permit is free once it closes.
        assert_eq!(d.hold(ip(2), "1:0xb2:1").err(), Some(Closed::Full));
        drop(r);
        assert!(d.hold(ip(2), "1:0xb2:1").is_ok());
        assert_eq!(d.enter(ip(1)).err(), Some(Closed::Full));
    }

    #[test]
    fn the_step_gap_ends_a_slot_and_steps_extend_it() {
        // Gap 0 + 2 s slack.
        let d = Doors::new(4, 2, 10, 4, Some(Duration::ZERO));
        admit(&d, 1, "1:0xa1:1");
        d.stepped(ip(1), "1:0xa1:1", 1);
        assert_eq!(d.tokens(), 1);
        // The last step it may have: the token is free at once.
        d.stepped(ip(1), "1:0xa1:1", MAX_STEPS_PER_SLOT - 1);
        assert_eq!(d.tokens(), 0);
    }

    #[test]
    fn a_step_from_a_new_ip_moves_the_token() {
        let d = Doors::new(2, 1, 10, 4, None);
        admit(&d, 1, "1:0xa1:1");
        let _g = d.enter(ip(9)).unwrap();
        assert_eq!(d.enter(ip(3)).err(), Some(Closed::Full));
        d.stepped(ip(3), "1:0xa1:1", 1);
        assert!(d.enter(ip(3)).unwrap().reserved);
        assert_eq!(d.enter(ip(1)).err(), Some(Closed::Full));
    }

    #[test]
    fn the_accounts_next_slot_takes_over_its_token() {
        let d = Doors::new(4, 1, 10, 4, None);
        admit(&d, 1, "1:0xa1:1");
        // The only token is held; the account's next slot needs none ...
        assert_eq!(d.hold(ip(2), "1:0xb2:1").err(), Some(Closed::Full));
        let p = d.hold(ip(1), "1:0xa1:2").unwrap();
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
        let d = Doors::new(4, 1, 10, 4, None);
        let p = d.hold(ip(1), "1:0xa1:1").unwrap();
        assert_eq!(d.hold(ip(2), "1:0xb2:1").err(), Some(Closed::Full));
        drop(p);
        assert!(d.hold(ip(2), "1:0xb2:1").is_ok());
    }

    /// Concurrent requests for one account share a token: a burst of
    /// retries is not refused by the per-network cap.
    #[test]
    fn concurrent_requests_for_one_account_take_one_token() {
        let d = Doors::new(256, 32, 32, 2, None);
        let ps: Vec<_> = (0..10)
            .map(|_| d.hold(ip(1), "1:0xa1:1").unwrap())
            .collect();
        let _a2 = d.hold(ip(1), "1:0xa2:1").unwrap();
        assert_eq!(d.hold(ip(1), "1:0xa3:1").err(), Some(Closed::NetTokens));
        drop(ps);
        assert!(d.hold(ip(1), "1:0xa3:1").is_ok());
    }

    #[test]
    fn without_a_reserve_new_slots_need_no_token() {
        let d = Doors::new(3, 0, 10, 4, None);
        for i in 0..10 {
            admit(&d, 1, &format!("1:0x{i:02x}:1"));
        }
        assert_eq!(d.tokens(), 0);
    }

    /// Audit recheck 3, O-1: one address holds `per_net_tokens` tokens,
    /// however many contracts it has (pending ones included); the rest stay
    /// free for others. An IPv6 /64 is one network.
    #[test]
    fn one_network_holds_a_few_tokens() {
        let d = Doors::new(256, 32, 32, 4, None);
        let p = d.hold(ip(9), "1:0xe0:1").unwrap();
        for i in 1..3 {
            admit(&d, 9, &format!("1:0xe{i:x}:1"));
        }
        admit(&d, 9, "1:0xe3:1");
        assert_eq!(d.hold(ip(9), "1:0xe4:1").err(), Some(Closed::NetTokens));
        drop(p);
        admit(&d, 9, "1:0xe4:1");
        for i in 5..32 {
            assert_eq!(
                d.hold(ip(9), &format!("1:0xe{i:02x}:1")).err(),
                Some(Closed::NetTokens)
            );
        }
        // Its contracts' next slots take their own tokens over ...
        admit(&d, 9, "1:0xe1:2");
        // ... and moving one to another address still counts at home.
        d.stepped(ip(10), "1:0xe1:2", 1);
        assert_eq!(d.hold(ip(9), "1:0xe5:1").err(), Some(Closed::NetTokens));
        assert_eq!(d.tokens(), 4);
        for i in 0..28u8 {
            admit(&d, 20 + i, &format!("1:0xa{i:02x}:1"));
        }
        assert_eq!(d.tokens(), 32);
        let v6 = |last: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, last]);
        let d = Doors::new(256, 32, 32, 2, None);
        d.hold(v6(1), "1:0xc1:1").unwrap().bind("1:0xc1:1".into());
        d.hold(v6(2), "1:0xc2:1").unwrap().bind("1:0xc2:1".into());
        assert_eq!(d.hold(v6(3), "1:0xc3:1").err(), Some(Closed::NetTokens));
    }

    /// Audit recheck 3, O-1: while new slots are refused, an account cannot
    /// pass its token from slot to slot past `MAX_SLOT_HOLD`; it needs a
    /// fresh one, and its running slot keeps the old one until it ends.
    #[test]
    fn a_token_is_not_renewed_for_ever_while_others_wait() {
        let d = Doors::new(4, 1, 10, 4, None).with_max_hold(Duration::from_millis(40));
        admit(&d, 9, "1:0xe1:1");
        // Nobody refused: takeovers go on past the hold.
        for slot in 2..5 {
            std::thread::sleep(Duration::from_millis(20));
            admit(&d, 9, &format!("1:0xe1:{slot}"));
        }
        // Someone is refused.
        assert_eq!(d.hold(ip(1), "1:0xa1:1").err(), Some(Closed::Full));
        // Within the hold of the chain's start? No: it started 60 ms ago.
        assert_eq!(d.hold(ip(9), "1:0xe1:5").err(), Some(Closed::Full));
        assert_eq!(d.tokens(), 1, "the running slot keeps its token");
        // Its slot ends; the honest slot gets the token.
        std::thread::sleep(Duration::from_millis(45));
        admit(&d, 1, "1:0xa1:1");
        // A fresh chain is renewed while it is young.
        admit(&d, 1, "1:0xa1:2");
        assert_eq!(d.tokens(), 1);
    }

    /// Audit recheck R4: a stranger's self-made slots take free tokens only.
    /// Once they are gone, new slots are refused; the running slot keeps
    /// its own and its next step gets in. (Many networks: a cap of 32.)
    #[test]
    fn self_made_slots_cannot_take_a_running_slots_token() {
        let d = Doors::new(256, 32, 32, 32, Some(Duration::from_secs(60)));
        admit(&d, 1, "1:0xv1:1");
        let mut refused = 0;
        for i in 0..40 {
            let label = format!("1:0xe{i:02x}:1");
            match d.hold(ip(9), &label) {
                Ok(p) => p.bind(label),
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
        // The stranger uses its 31 tokens and no more (each connection is
        // admitted, so none is replaced).
        for _ in 0..31 {
            let p = d.enter(ip(9)).unwrap();
            assert!(p.reserved);
            assert!(p.seat.as_ref().unwrap().admit());
            idle.push(p);
        }
        assert_eq!(d.enter(ip(9)).err(), Some(Closed::Full));
        // A new slot is refused (no token), the victim's step is not.
        assert_eq!(d.hold(ip(10), "1:0xb0:1").err(), Some(Closed::Full));
        assert!(d.enter(ip(1)).unwrap().reserved);
    }
}
