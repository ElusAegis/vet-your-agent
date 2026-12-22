//! Who may take a connection at accept, and the reserve of the accounts the
//! operator lists (audit B5; rechecks R4, O-1, O-2, F1 to F4).
//!
//! **M1's notary serves the accounts its operator lists, and no one else**
//! (`--allow-accounts`, `--allow-account`; `main.rs`). A GUARD request
//! (`GRD1` new slot, `GRD5` later step) for any other account is refused
//! before it is admitted, logged or given a reserved connection, also when it
//! is well signed. An empty list refuses everyone. A notary open to every
//! account (`--open-to-all-accounts-insecure`) is for demos and tests: there
//! the unlisted accounts share the shared part and have no reserve. A notary
//! that is open to everyone *and* keeps a running slot's next step from being
//! shut out by strangers is M2 work: the four earlier designs of an open
//! reserve each opened a new attack (rechecks R4, 3 and 4).
//!
//! A connection holds a place from accept until it ends: the TLS handshake
//! and the GUARD preamble (each under `--handshake-timeout-ms`), then the
//! whole MPC session. The places:
//!
//! - **Shared** (`--max-connections`): anyone, at most `per_ip` at once per
//!   peer IP. Every connection starts here when there is room.
//! - **Reserved**: [`RESERVE_PER_ACCOUNT`] per listed account (a step and
//!   one retry or replacement), sized from the list at startup. Only a
//!   connection whose request was verified as signed by the account's session
//!   host takes one ([`Pass::identify`]): a `GRD1` against `sessionPolicy()`
//!   read from chain, a `GRD5` against the host of the slot's logged start.
//!   It takes it *before* the request is admitted and keeps it until it
//!   ends; nothing replaces or closes it, so an admitted step always gets its
//!   reply (F4). A request carrying a listed account's public label under
//!   another key is not verified: it never touches the account's reserve
//!   (F1). One account's reserve is never another's (F2, F3).
//! - **Waiting**: [`WAITING_PER_ACCOUNT`] per listed account, for a
//!   connection that arrives while the shared part (or its IP's share) is
//!   full, from an address the account's verified host used last
//!   ([`HOMES_PER_ACCOUNT`] of them). It may only identify as a listed
//!   account and move to that account's reserve; anything else, or a full
//!   reserve, is refused before admission. A socket that never identifies
//!   holds a waiting place until its handshake timeout, never a reserved one.
//!
//! **Listed host addresses** (audit N7-A, restart): the operator may write
//! the host's address(es) next to a listed account (`host=IP`, `@IP`;
//! `main.rs`). Those are the account's homes from start and for good: no
//! request, replayed or not, adds or replaces one, and the account's reserve
//! and waiting places go only to connections from them. A new slot (`GRD1`)
//! for such an account from any other address is refused before admission;
//! a later step from elsewhere is served on the shared part only. Without a
//! listed address the account's homes are learned as before (the last
//! [`HOMES_PER_ACCOUNT`] addresses its verified host used), and forgotten on
//! restart.
//!
//! **A new slot needs a reserved place** (audit N7-D): a verified `GRD1` of
//! a listed account whose reserved places are all held (hung sessions of
//! earlier slots) is refused before admission, so no slot is started that
//! could not take its next step.
//!
//! Both checks on a new slot run before the chain read that verifies the
//! request ([`Pass::may_start`]), and a `GRD1` of a listed account whose
//! chain read fails (the RPC, the policy pool, or the peer's own admissions
//! in progress, which a stranger controls) is refused with "retry" instead
//! of falling back to the shared part (audit N8-1).
//!
//! Known limits (M1):
//! - a host whose IP changes has no waiting place at the new address until
//!   one of its requests is verified there (on the shared part); with a
//!   listed address, the operator must update the list and restart;
//! - a neighbour on the host's own address (a NAT, a proxy) can hold the
//!   account's waiting places with idle sockets, so the host's retries are
//!   closed at the door while the shared part is full (the host's own stuck
//!   connections count too); listed accounts behind one address share them;
//! - without a listed address: with the shared part full of strangers'
//!   sockets, a listed host that has not yet been seen since the notary
//!   started has no waiting place (the notary forgets learned addresses on
//!   restart), and whoever replays the host's signed request from other
//!   addresses becomes its "last seen" homes (N7-A);
//! - the operator vets the list: a listed account cannot touch another's
//!   reserve, but it can use the shared part like anyone.
//!
//! The host retries a step whose connection fails before admission
//! (`setup::STEP_ADMIT_ATTEMPTS`), which nothing consumes.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Reserved connections per listed account: a step and one retry or
/// replacement.
pub const RESERVE_PER_ACCOUNT: usize = 2;

/// Places per listed account for connections from its host's address that
/// have not identified yet, while the shared part is full.
pub const WAITING_PER_ACCOUNT: usize = 2;

/// Addresses remembered per listed account (the last ones its verified
/// host used).
pub const HOMES_PER_ACCOUNT: usize = 2;

/// A GuardAccount: (chainId, account).
pub type Account = (u64, [u8; 20]);

/// One listed account's places.
struct Listed {
    reserve: Arc<Semaphore>,
    waiting: Arc<Semaphore>,
    /// Its host's addresses: the listed ones (`fixed`), else those its
    /// verified host used last, newest last.
    homes: Mutex<VecDeque<IpAddr>>,
    /// The operator listed the host's addresses: `homes` never changes.
    fixed: bool,
}

pub struct Doors {
    shared: Arc<Semaphore>,
    per_ip: usize,
    /// Shared connections per IP.
    open: Mutex<HashMap<IpAddr, usize>>,
    /// Fixed at startup.
    listed: HashMap<Account, Listed>,
}

/// Why a connection was closed at the door or refused before admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// The peer IP already holds `per_ip` shared connections, and it has no
    /// waiting place.
    PerIp,
    /// The shared part is full, and the peer has no waiting place.
    Full,
    /// A waiting connection: its account's reserved connections are in use,
    /// or it is not a listed account's verified host. A new slot: its
    /// account's reserved connections are all in use (N7-D).
    NoReserve,
    /// A new slot of an account whose host's address is listed, from
    /// another address (N7-A).
    NotHome,
}

enum Place {
    Shared(#[allow(dead_code)] OwnedSemaphorePermit),
    Waiting(#[allow(dead_code)] OwnedSemaphorePermit),
    Reserved(#[allow(dead_code)] OwnedSemaphorePermit),
}

/// A connection's place (released on drop).
pub struct Pass {
    doors: Arc<Doors>,
    ip: IpAddr,
    place: Place,
}

impl Drop for Pass {
    fn drop(&mut self) {
        if matches!(self.place, Place::Shared(_)) {
            self.doors.unshare(self.ip);
        }
    }
}

impl Pass {
    /// On a listed account's reserve.
    pub fn reserved(&self) -> bool {
        matches!(self.place, Place::Reserved(_))
    }

    /// In a waiting place: it must identify as a listed account's host.
    pub fn waiting(&self) -> bool {
        matches!(self.place, Place::Waiting(_))
    }

    /// Whether a new slot (`GRD1`) of `account` may start on this
    /// connection, checked from the account's places alone, before (and
    /// whatever the outcome of) the chain read that verifies the request
    /// (audit N8-1): a listed account whose host's address is listed refuses
    /// one from any other address ([`Closed::NotHome`]), and one whose
    /// reserved places are all held refuses it ([`Closed::NoReserve`]).
    /// [`Pass::identify`] checks both again once the request is verified,
    /// and takes the place.
    pub fn may_start(&self, account: &Account) -> Result<(), Closed> {
        let Some(l) = self.doors.listed.get(account) else {
            return Ok(());
        };
        if l.fixed && !l.homes.lock().unwrap().contains(&self.ip) {
            return Err(match self.place {
                Place::Waiting(_) => Closed::NoReserve,
                _ => Closed::NotHome,
            });
        }
        if !self.reserved() && l.reserve.available_permits() == 0 {
            return Err(Closed::NoReserve);
        }
        Ok(())
    }

    /// The connection's request was verified as signed by `account`'s
    /// session host; `new_slot`: it is a `GRD1`. Call it before the request
    /// is admitted (nothing after this moves the connection). A listed
    /// account, from one of its host's addresses (any address while they are
    /// learned, and then it is remembered): the connection moves to the
    /// account's reserve if a place is free. Otherwise a new slot is refused
    /// ([`Closed::NoReserve`], [`Closed::NotHome`]), a waiting connection is
    /// refused, and a later step on the shared part stays there. An account
    /// that is not listed (an open demo notary) stays where it is, unless it
    /// is waiting.
    pub fn identify(&mut self, account: &Account, new_slot: bool) -> Result<(), Closed> {
        let Some(l) = self.doors.listed.get(account) else {
            return match self.place {
                Place::Waiting(_) => Err(Closed::NoReserve),
                _ => Ok(()),
            };
        };
        {
            let mut homes = l.homes.lock().unwrap();
            if !l.fixed {
                homes.retain(|h| *h != self.ip);
                homes.push_back(self.ip);
                while homes.len() > HOMES_PER_ACCOUNT {
                    homes.pop_front();
                }
            } else if !homes.contains(&self.ip) {
                return match self.place {
                    Place::Waiting(_) => Err(Closed::NoReserve),
                    _ if new_slot => Err(Closed::NotHome),
                    _ => Ok(()),
                };
            }
        }
        if self.reserved() {
            return Ok(());
        }
        match l.reserve.clone().try_acquire_owned() {
            Ok(p) => {
                let was = std::mem::replace(&mut self.place, Place::Reserved(p));
                if matches!(was, Place::Shared(_)) {
                    self.doors.unshare(self.ip);
                }
                Ok(())
            }
            Err(_) if self.waiting() || new_slot => Err(Closed::NoReserve),
            Err(_) => Ok(()),
        }
    }
}

impl Doors {
    /// `shared` connections for anyone, at most `per_ip` of them per peer IP,
    /// and [`RESERVE_PER_ACCOUNT`] reserved plus [`WAITING_PER_ACCOUNT`]
    /// waiting places for each of `listed`, with its host's listed addresses
    /// (none: learned).
    pub fn new(
        shared: usize,
        per_ip: usize,
        listed: impl IntoIterator<Item = (Account, Vec<IpAddr>)>,
    ) -> Arc<Self> {
        Arc::new(Self {
            shared: Arc::new(Semaphore::new(shared)),
            per_ip: per_ip.max(1),
            open: Mutex::new(HashMap::new()),
            listed: listed
                .into_iter()
                .map(|(a, hosts)| {
                    let homes: VecDeque<IpAddr> =
                        hosts.into_iter().map(|ip| ip.to_canonical()).collect();
                    (
                        a,
                        Listed {
                            reserve: Arc::new(Semaphore::new(RESERVE_PER_ACCOUNT)),
                            waiting: Arc::new(Semaphore::new(WAITING_PER_ACCOUNT)),
                            fixed: !homes.is_empty(),
                            homes: Mutex::new(homes),
                        },
                    )
                })
                .collect(),
        })
    }

    /// Reserved connections in all.
    pub fn reserved_total(&self) -> usize {
        self.listed.len() * RESERVE_PER_ACCOUNT
    }

    fn unshare(&self, ip: IpAddr) {
        let mut m = self.open.lock().unwrap();
        if let Some(n) = m.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&ip);
            }
        }
    }

    /// Take a place for a connection from `ip`, or say why not: shared if
    /// there is room for it, else a waiting place of a listed account whose
    /// host used `ip` last.
    pub fn enter(self: &Arc<Self>, ip: IpAddr) -> Result<Pass, Closed> {
        // An IPv4 peer on a dual-stack listener is ::ffff:a.b.c.d.
        let ip = ip.to_canonical();
        let pass = |place| Pass {
            doors: self.clone(),
            ip,
            place,
        };
        let why = {
            let mut open = self.open.lock().unwrap();
            let n = open.get(&ip).copied().unwrap_or(0);
            if n >= self.per_ip {
                Closed::PerIp
            } else if let Ok(p) = self.shared.clone().try_acquire_owned() {
                open.insert(ip, n + 1);
                return Ok(pass(Place::Shared(p)));
            } else {
                Closed::Full
            }
        };
        for l in self.listed.values() {
            if !l.homes.lock().unwrap().contains(&ip) {
                continue;
            }
            if let Ok(p) = l.waiting.clone().try_acquire_owned() {
                return Ok(pass(Place::Waiting(p)));
            }
        }
        Err(why)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8, last: u8) -> IpAddr {
        IpAddr::from([127, 0, n, last])
    }

    fn acct(b: u8) -> Account {
        (31337, [b; 20])
    }

    /// Listed accounts with no listed host address.
    fn learned<const N: usize>(a: [Account; N]) -> Vec<(Account, Vec<IpAddr>)> {
        a.into_iter().map(|a| (a, vec![])).collect()
    }

    /// The flood the audits used: the shared part full of idle sockets from
    /// addresses that are nobody's home.
    fn flood(d: &Arc<Doors>) -> Vec<Pass> {
        let mut v = vec![];
        for last in 2..=250 {
            while let Ok(p) = d.enter(ip(9, last)) {
                assert!(!p.reserved() && !p.waiting());
                v.push(p);
            }
        }
        v
    }

    #[test]
    fn per_ip_cap_and_release() {
        let d = Doors::new(10, 2, learned([]));
        let a = d.enter(ip(0, 2)).unwrap();
        let _b = d.enter(ip(0, 2)).unwrap();
        assert_eq!(d.enter(ip(0, 2)).err(), Some(Closed::PerIp));
        drop(a);
        assert!(d.enter(ip(0, 2)).is_ok());
    }

    #[test]
    fn the_reserve_is_sized_from_the_list() {
        assert_eq!(Doors::new(256, 32, learned([])).reserved_total(), 0);
        let d = Doors::new(256, 32, learned([acct(1), acct(2), acct(3)]));
        assert_eq!(d.reserved_total(), 3 * RESERVE_PER_ACCOUNT);
    }

    /// Sockets that never identify cannot fill a reserve: with no list there
    /// is none, and with one they get the shared part only.
    #[test]
    fn unidentified_sockets_take_the_shared_part_only() {
        let d = Doors::new(8, 100, learned([acct(1)]));
        let idle = flood(&d);
        assert_eq!(idle.len(), 8);
        assert_eq!(d.enter(ip(0, 1)).err(), Some(Closed::Full));
    }

    /// A verified host's connection moves to its reserve and frees its shared
    /// place; with the shared part then full, its address gets in on a
    /// waiting place and onto the second reserved connection.
    #[test]
    fn a_verified_host_gets_its_reserve_under_a_flood() {
        let d = Doors::new(8, 100, learned([acct(1)]));
        let mut step = d.enter(ip(0, 1)).unwrap();
        step.identify(&acct(1), false).unwrap();
        assert!(step.reserved());
        let idle = flood(&d);
        assert_eq!(idle.len(), 8, "the shared place was freed");
        let mut retry = d.enter(ip(0, 1)).unwrap();
        assert!(retry.waiting());
        retry.identify(&acct(1), false).unwrap();
        assert!(retry.reserved());
        // Both reserved connections in use: a third waits, then is refused
        // (before admission), and its place is free again.
        let mut third = d.enter(ip(0, 1)).unwrap();
        assert_eq!(third.identify(&acct(1), false), Err(Closed::NoReserve));
        drop(third);
        drop(step);
        let mut again = d.enter(ip(0, 1)).unwrap();
        again.identify(&acct(1), false).unwrap();
        assert!(again.reserved());
        drop(idle);
    }

    /// F1 at the door: an address that is nobody's verified host (a stranger
    /// that sent a listed account's label under its own key is never
    /// identified) has no waiting place and never reaches the reserve.
    #[test]
    fn a_stranger_never_reaches_a_listed_accounts_reserve() {
        let d = Doors::new(8, 100, learned([acct(1)]));
        let mut host = d.enter(ip(0, 1)).unwrap();
        host.identify(&acct(1), false).unwrap();
        let idle = flood(&d);
        // The stranger's address: closed at the door, however often.
        for _ in 0..100 {
            assert_eq!(d.enter(ip(0, 66)).err(), Some(Closed::Full));
        }
        // On the shared part (before the flood), unidentified: it stays
        // shared and the account's second reserved connection stays free.
        drop(idle);
        let stranger = d.enter(ip(0, 66)).unwrap();
        assert!(!stranger.reserved());
        let _idle = flood(&d);
        let mut retry = d.enter(ip(0, 1)).unwrap();
        retry.identify(&acct(1), false).unwrap();
        assert!(retry.reserved());
        drop(stranger);
    }

    /// F2, F3: one listed account cannot use up another's reserve, from any
    /// number of addresses, nor keep its own old connections from being
    /// replaced by its next ones; accounts behind one address do not block
    /// each other.
    #[test]
    fn one_listed_account_cannot_drain_another() {
        let d = Doors::new(64, 100, learned([acct(1), acct(2), acct(3), acct(4)]));
        let mut greedy = vec![];
        for last in 1..=40 {
            let mut p = d.enter(ip(5, last)).unwrap();
            p.identify(&acct(2), false).unwrap();
            greedy.push(p);
        }
        assert_eq!(
            greedy.iter().filter(|p| p.reserved()).count(),
            RESERVE_PER_ACCOUNT
        );
        let idle = flood(&d);
        // The greedy account's home addresses wait for its own reserve only.
        let mut w = d.enter(ip(5, 40)).unwrap();
        assert!(w.waiting());
        assert_eq!(w.identify(&acct(2), false), Err(Closed::NoReserve));
        // Account 1, and accounts 3 and 4 behind one address, run slot after
        // slot: each connection on its own reserve.
        assert_eq!(d.enter(ip(0, 1)).err(), Some(Closed::Full), "not seen yet");
        drop(idle);
        for round in 0..20 {
            for (a, from) in [
                (acct(1), ip(0, 1)),
                (acct(3), ip(0, 7)),
                (acct(4), ip(0, 7)),
            ] {
                let mut p = d.enter(from).unwrap();
                p.identify(&a, false).unwrap();
                assert!(p.reserved(), "round {round}");
                // The next step while this one runs.
                let mut q = d.enter(from).unwrap();
                q.identify(&a, false).unwrap();
                assert!(q.reserved(), "round {round}");
            }
        }
    }

    /// F4 (recheck 4): nothing replaces or closes a connection once it is
    /// identified, whatever connects from its address afterwards; earlier, a
    /// socket that never spoke a byte kicked the host's waiting step.
    #[test]
    fn nothing_from_the_same_address_displaces_an_identified_step() {
        let d = Doors::new(2, 100, learned([acct(1)]));
        let mut step = d.enter(ip(0, 1)).unwrap();
        step.identify(&acct(1), false).unwrap();
        let _idle = flood(&d);
        let others: Vec<_> = std::iter::from_fn(|| d.enter(ip(0, 1)).ok()).collect();
        assert_eq!(others.len(), WAITING_PER_ACCOUNT);
        assert!(others.iter().all(Pass::waiting));
        assert!(step.reserved());
    }

    /// An unlisted account (an open demo notary) is served on the shared
    /// part only: it has no reserve and no waiting place.
    #[test]
    fn an_unlisted_account_has_no_reserve() {
        let d = Doors::new(4, 100, learned([acct(1)]));
        let mut p = d.enter(ip(0, 3)).unwrap();
        p.identify(&acct(9), false).unwrap();
        assert!(!p.reserved());
        let _idle = flood(&d);
        assert_eq!(d.enter(ip(0, 3)).err(), Some(Closed::Full));
        // A listed home's waiting place that identifies as an unlisted
        // account is refused.
        drop(p);
        let mut h = d.enter(ip(0, 1)).unwrap();
        h.identify(&acct(1), false).unwrap();
        let _more = flood(&d);
        let mut w = d.enter(ip(0, 1)).unwrap();
        assert!(w.waiting());
        assert_eq!(w.identify(&acct(9), false), Err(Closed::NoReserve));
    }

    /// A host's address is remembered (the last two): a third address takes
    /// the oldest one's place.
    #[test]
    fn the_last_addresses_of_the_host_are_its_homes() {
        let d = Doors::new(3, 100, learned([acct(1)]));
        for last in 1..=3 {
            let mut p = d.enter(ip(0, last)).unwrap();
            p.identify(&acct(1), false).unwrap();
        }
        let _idle = flood(&d);
        assert_eq!(d.enter(ip(0, 1)).err(), Some(Closed::Full));
        assert!(d.enter(ip(0, 2)).unwrap().waiting());
        assert!(d.enter(ip(0, 3)).unwrap().waiting());
    }

    /// N7-A, restart: a listed host address is a home from start (a waiting
    /// place under a flood before the host was ever seen), and requests
    /// verified from other addresses (a replay) neither replace it nor take
    /// the reserve; a new slot from elsewhere is refused.
    #[test]
    fn a_listed_host_address_is_fixed() {
        let home = ip(0, 1);
        let d = Doors::new(8, 100, vec![(acct(1), vec![home])]);
        let idle = flood(&d);
        // Never seen since start: it gets in on a waiting place.
        let mut step = d.enter(home).unwrap();
        assert!(step.waiting());
        step.identify(&acct(1), false).unwrap();
        assert!(step.reserved());
        drop(idle);
        // A replayer on two other addresses, on the shared part.
        for last in [21, 22] {
            let mut r = d.enter(ip(0, last)).unwrap();
            r.identify(&acct(1), false).unwrap();
            assert!(!r.reserved(), "a later step from elsewhere stays shared");
            let mut r = d.enter(ip(0, last)).unwrap();
            assert_eq!(r.identify(&acct(1), true), Err(Closed::NotHome));
        }
        // The homes did not move: under a flood the listed address still
        // waits, the replayer's do not.
        let _idle = flood(&d);
        assert_eq!(d.enter(ip(0, 21)).err(), Some(Closed::Full));
        assert_eq!(d.enter(ip(0, 22)).err(), Some(Closed::Full));
        let mut retry = d.enter(home).unwrap();
        assert!(retry.waiting());
        retry.identify(&acct(1), false).unwrap();
        assert!(retry.reserved());
        drop(step);
    }

    /// N8-1: a new slot's address and full-reserve checks need no chain
    /// read and change nothing: from a stranger's address of an account
    /// whose host's address is listed, or with both reserved places held,
    /// it is refused before the request is verified.
    #[test]
    fn a_new_slot_is_checked_before_its_request_is_verified() {
        let home = ip(0, 1);
        let d = Doors::new(8, 100, vec![(acct(1), vec![home]), (acct(2), vec![])]);
        let stranger = d.enter(ip(0, 66)).unwrap();
        assert_eq!(stranger.may_start(&acct(1)), Err(Closed::NotHome));
        // Learned homes, an unlisted account: any address may try.
        assert_eq!(stranger.may_start(&acct(2)), Ok(()));
        assert_eq!(stranger.may_start(&acct(9)), Ok(()));
        let p = d.enter(home).unwrap();
        assert_eq!(p.may_start(&acct(1)), Ok(()));
        let hung: Vec<_> = (0..RESERVE_PER_ACCOUNT)
            .map(|_| {
                let mut p = d.enter(home).unwrap();
                p.identify(&acct(1), true).unwrap();
                p
            })
            .collect();
        assert_eq!(p.may_start(&acct(1)), Err(Closed::NoReserve));
        // A connection already on the reserve is not refused for it.
        assert_eq!(hung[0].may_start(&acct(1)), Ok(()));
        assert_eq!(stranger.may_start(&acct(1)), Err(Closed::NotHome));
        drop(hung);
        assert_eq!(p.may_start(&acct(1)), Ok(()));
    }

    /// A waiting place at one account's listed address cannot be used for
    /// another listed account whose host is listed elsewhere.
    #[test]
    fn a_waiting_place_does_not_cross_listed_addresses() {
        let d = Doors::new(
            2,
            100,
            vec![(acct(1), vec![ip(0, 1)]), (acct(2), vec![ip(0, 2)])],
        );
        let _idle = flood(&d);
        let mut w = d.enter(ip(0, 1)).unwrap();
        assert!(w.waiting());
        assert_eq!(w.identify(&acct(2), false), Err(Closed::NoReserve));
    }

    /// N7-D: with both reserved places held (hung sessions), a new slot is
    /// refused, while a later step on the shared part is still served there.
    #[test]
    fn a_new_slot_needs_a_free_reserved_place() {
        for hosts in [vec![], vec![ip(0, 1)]] {
            let d = Doors::new(8, 100, vec![(acct(1), hosts)]);
            let hung: Vec<_> = (0..RESERVE_PER_ACCOUNT)
                .map(|_| {
                    let mut p = d.enter(ip(0, 1)).unwrap();
                    p.identify(&acct(1), true).unwrap();
                    assert!(p.reserved());
                    p
                })
                .collect();
            let mut new = d.enter(ip(0, 1)).unwrap();
            assert_eq!(new.identify(&acct(1), true), Err(Closed::NoReserve));
            let mut step = d.enter(ip(0, 1)).unwrap();
            step.identify(&acct(1), false).unwrap();
            assert!(!step.reserved());
            drop(hung);
            let mut new = d.enter(ip(0, 1)).unwrap();
            new.identify(&acct(1), true).unwrap();
            assert!(new.reserved());
        }
    }

    /// An IPv4 host seen through a dual-stack listener matches its listed
    /// IPv4 address.
    #[test]
    fn a_mapped_ipv4_peer_matches_its_listed_address() {
        let d = Doors::new(1, 100, vec![(acct(1), vec![ip(0, 1)])]);
        let _idle = flood(&d);
        let mapped = match ip(0, 1) {
            IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
            v6 => v6,
        };
        assert!(d.enter(mapped).unwrap().waiting());
    }
}
