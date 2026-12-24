//! How many connections the notary serves at once.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The places for connections: so many in all, and so many for one [`peer`].
pub struct Places {
    all: Arc<Semaphore>,
    per_ip: usize,
    taken: Mutex<HashMap<IpAddr, usize>>,
}

/// Why a connection gets no place.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Full,
    PerIp,
}

/// The place of one connection, free again when dropped.
pub struct Place {
    places: Arc<Places>,
    ip: IpAddr,
    _permit: OwnedSemaphorePermit,
}

impl Places {
    pub fn new(all: usize, per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            all: Arc::new(Semaphore::new(all)),
            per_ip,
            taken: Mutex::default(),
        })
    }

    pub fn take(self: &Arc<Self>, ip: IpAddr) -> Result<Place, Refused> {
        let ip = peer(ip);
        let mut taken = self.taken();
        let held = taken.get(&ip).copied().unwrap_or(0);
        if held >= self.per_ip {
            return Err(Refused::PerIp);
        }
        let permit = self.all.clone().try_acquire_owned();
        let permit = permit.map_err(|_| Refused::Full)?;
        taken.insert(ip, held + 1);
        Ok(Place {
            places: self.clone(),
            ip,
            _permit: permit,
        })
    }

    fn taken(&self) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.taken.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// What counts as one peer: an IPv4 address, or the /64 of an IPv6 address,
/// because one machine usually has all addresses of a /64.
fn peer(ip: IpAddr) -> IpAddr {
    // An IPv4 peer of a dual-stack socket is the same peer.
    match ip.to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).into(),
        ip => ip,
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut taken = self.places.taken();
        if let Some(held) = taken.get_mut(&self.ip) {
            *held -= 1;
            if *held == 0 {
                taken.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dropped_place_is_free_again() {
        let places = Places::new(3, 2);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let first = places.take(ip("10.0.0.1")).unwrap();
        let _second = places.take(ip("::ffff:10.0.0.1")).unwrap();
        assert_eq!(places.take(ip("10.0.0.1")).err(), Some(Refused::PerIp));
        let third = places.take(ip("10.0.0.2")).unwrap();
        assert_eq!(places.take(ip("10.0.0.3")).err(), Some(Refused::Full));
        drop(first);
        let _fourth = places.take(ip("10.0.0.1")).unwrap();
        drop(third);
        assert!(!places.taken().contains_key(&ip("10.0.0.2")));
    }

    #[test]
    fn an_ipv6_network_is_one_peer() {
        let places = Places::new(3, 1);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let _first = places.take(ip("2001:db8:0:1::1")).unwrap();
        let again = places.take(ip("2001:db8:0:1:ffff::2"));
        assert_eq!(again.err(), Some(Refused::PerIp));
        assert!(places.take(ip("2001:db8:0:2::1")).is_ok());
    }
}
