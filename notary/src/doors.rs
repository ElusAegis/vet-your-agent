//! Who may take a connection slot at accept (audit B5).
//!
//! A connection holds a slot from accept until it ends: the TLS handshake and
//! the GUARD preamble (each under `--handshake-timeout-ms`), then the whole
//! MPC session. Without more, one stranger opening idle sockets could keep
//! every slot taken (reconnecting as each one times out), and the next step
//! of a slot that is already running, whose host cannot wait past the
//! attesters' bounds, would be closed at the door. So:
//!
//! - each peer IP holds at most `per_ip` connections at once;
//! - `reserved` of the slots are kept for peer IPs that had a GUARD label or
//!   step admitted in the last [`CONTINUING_WINDOW`] (a running slot's host:
//!   it cannot be spoofed by a stranger, who would need that source address
//!   for a TCP handshake); everyone else shares the rest;
//! - the reserve is tied to slots, not to addresses (audit recheck R4): an IP
//!   holds at most [`RESERVED_PER_SLOT`] reserved connections for each
//!   distinct slot it had admitted within the window. A stranger who gets one
//!   slot of its own admitted takes two reserved connections, not all of
//!   them; to fill the reserve it needs `reserved / 2` admitted slots, each an
//!   account, a witness quorum and a drand round of its own.
//!
//! The host retries a step whose connection fails before admission
//! (`setup::STEP_ADMIT_ATTEMPTS`), which nothing consumes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// How long a peer IP counts as a running slot's host after its last
/// admission: above the attesters' default `maxSlotAge` (240 s).
pub const CONTINUING_WINDOW: Duration = Duration::from_secs(300);

/// Bound on remembered continuing IPs (oldest dropped first).
const MAX_CONTINUING: usize = 65_536;

/// Reserved connections an IP may hold per slot it runs: the step in flight
/// and one retry.
pub const RESERVED_PER_SLOT: usize = 2;

/// Bound on remembered slots per IP (oldest dropped first).
const MAX_SLOTS_PER_IP: usize = 64;

pub struct Doors {
    general: Arc<Semaphore>,
    reserved: Arc<Semaphore>,
    per_ip: usize,
    /// Connections per IP: (all, reserved).
    open: Mutex<HashMap<IpAddr, (usize, usize)>>,
    /// Per IP, the slots it had admitted and when last.
    continuing: Mutex<HashMap<IpAddr, HashMap<String, Instant>>>,
    window: Duration,
}

/// Why a connection was closed at the door.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// The peer IP already holds `per_ip` connections.
    PerIp,
    /// Every slot open to this peer is taken.
    Full,
}

/// A connection's slot (released on drop).
pub struct Pass {
    doors: Arc<Doors>,
    ip: IpAddr,
    _permit: OwnedSemaphorePermit,
    /// The slot came from the reserved part.
    pub reserved: bool,
}

impl Drop for Pass {
    fn drop(&mut self) {
        let mut m = self.doors.open.lock().unwrap();
        if let Some((n, r)) = m.get_mut(&self.ip) {
            *n -= 1;
            if self.reserved {
                *r -= 1;
            }
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

impl Doors {
    /// `total` slots, `reserved` of them for continuing hosts (at most
    /// `total - 1`), at most `per_ip` per peer IP.
    pub fn new(total: usize, reserved: usize, per_ip: usize) -> Arc<Self> {
        let reserved = reserved.min(total.saturating_sub(1));
        Arc::new(Self {
            general: Arc::new(Semaphore::new(total - reserved)),
            reserved: Arc::new(Semaphore::new(reserved)),
            per_ip: per_ip.max(1),
            open: Mutex::new(HashMap::new()),
            continuing: Mutex::new(HashMap::new()),
            window: CONTINUING_WINDOW,
        })
    }

    #[cfg(test)]
    fn with_window(self: Arc<Self>, w: Duration) -> Arc<Self> {
        let mut d = Arc::try_unwrap(self).ok().expect("unshared");
        d.window = w;
        Arc::new(d)
    }

    /// Slots that `ip` had admitted within the window.
    fn live_slots(&self, ip: &IpAddr) -> usize {
        let w = self.window;
        self.continuing.lock().unwrap().get(ip).map_or(0, |slots| {
            slots.values().filter(|t| t.elapsed() <= w).count()
        })
    }

    /// Note that `ip` had a step of `slot` (a GUARD label: chain, account,
    /// slot) admitted now.
    pub fn admitted(&self, ip: IpAddr, slot: String) {
        let w = self.window;
        let mut m = self.continuing.lock().unwrap();
        if m.len() >= MAX_CONTINUING && !m.contains_key(&ip) {
            m.retain(|_, slots| slots.values().any(|t| t.elapsed() <= w));
            if m.len() >= MAX_CONTINUING {
                let last = |slots: &HashMap<String, Instant>| slots.values().max().copied();
                if let Some(oldest) = m.iter().min_by_key(|(_, s)| last(s)).map(|(k, _)| *k) {
                    m.remove(&oldest);
                }
            }
        }
        let slots = m.entry(ip).or_default();
        slots.retain(|_, t| t.elapsed() <= w);
        if slots.len() >= MAX_SLOTS_PER_IP && !slots.contains_key(&slot) {
            if let Some(oldest) = slots
                .iter()
                .min_by_key(|(_, t)| **t)
                .map(|(k, _)| k.clone())
            {
                slots.remove(&oldest);
            }
        }
        slots.insert(slot, Instant::now());
    }

    /// Take a slot for a connection from `ip`, or say why not.
    pub fn enter(self: &Arc<Self>, ip: IpAddr) -> Result<Pass, Closed> {
        let mut open = self.open.lock().unwrap();
        let (n, r) = open.get(&ip).copied().unwrap_or((0, 0));
        if n >= self.per_ip {
            return Err(Closed::PerIp);
        }
        let (permit, reserved) = match self.general.clone().try_acquire_owned() {
            Ok(p) => (p, false),
            Err(_) if r < RESERVED_PER_SLOT * self.live_slots(&ip) => {
                match self.reserved.clone().try_acquire_owned() {
                    Ok(p) => (p, true),
                    Err(_) => return Err(Closed::Full),
                }
            }
            Err(_) => return Err(Closed::Full),
        };
        open.insert(ip, (n + 1, r + usize::from(reserved)));
        Ok(Pass {
            doors: self.clone(),
            ip,
            _permit: permit,
            reserved,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([127, 0, 0, last])
    }

    #[test]
    fn per_ip_cap_and_release() {
        let d = Doors::new(10, 2, 2);
        let a = d.enter(ip(2)).unwrap();
        let _b = d.enter(ip(2)).unwrap();
        assert_eq!(d.enter(ip(2)).err(), Some(Closed::PerIp));
        drop(a);
        assert!(d.enter(ip(2)).is_ok());
    }

    #[test]
    fn strangers_cannot_take_the_reserved_slots() {
        let d = Doors::new(6, 2, 100);
        d.admitted(ip(1), "slot-1".into());
        // Strangers fill the general part (4) and no more.
        let held: Vec<_> = (0..4).map(|_| d.enter(ip(9)).unwrap()).collect();
        assert_eq!(d.enter(ip(9)).err(), Some(Closed::Full));
        assert_eq!(d.enter(ip(8)).err(), Some(Closed::Full));
        // The running slot's host still gets in, twice, from the reserve.
        let r1 = d.enter(ip(1)).unwrap();
        let r2 = d.enter(ip(1)).unwrap();
        assert!(r1.reserved && r2.reserved);
        assert_eq!(d.enter(ip(1)).err(), Some(Closed::Full));
        drop(held);
        // With general slots free again, the host takes those first.
        assert!(!d.enter(ip(1)).unwrap().reserved);
    }

    #[test]
    fn continuing_expires() {
        let d2 = Doors::new(2, 1, 10).with_window(Duration::from_millis(20));
        d2.admitted(ip(1), "slot-1".into());
        let _g = d2.enter(ip(9)).unwrap();
        assert!(d2.enter(ip(1)).unwrap().reserved);
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(d2.enter(ip(1)).err(), Some(Closed::Full));
    }

    #[test]
    fn the_reserve_is_per_slot_not_per_address() {
        // Audit recheck R4: a stranger with one admitted slot of its own.
        let d = Doors::new(40, 32, 1000);
        d.admitted(ip(9), "stranger-slot".into());
        d.admitted(ip(1), "victim-slot".into());
        let general: Vec<_> = (0..8).map(|_| d.enter(ip(9)).unwrap()).collect();
        assert!(general.iter().all(|p| !p.reserved));
        let r: Vec<_> = (0..2).map(|_| d.enter(ip(9)).unwrap()).collect();
        assert!(r.iter().all(|p| p.reserved));
        assert_eq!(d.enter(ip(9)).err(), Some(Closed::Full));
        // The victim's next steps still get in.
        assert!(d.enter(ip(1)).unwrap().reserved);
        // Each further admitted slot adds two.
        d.admitted(ip(9), "stranger-slot-2".into());
        let _more: Vec<_> = (0..2).map(|_| d.enter(ip(9)).unwrap()).collect();
        assert_eq!(d.enter(ip(9)).err(), Some(Closed::Full));
        // Steps of one slot count once.
        d.admitted(ip(9), "stranger-slot-2".into());
        assert_eq!(d.enter(ip(9)).err(), Some(Closed::Full));
    }
}
