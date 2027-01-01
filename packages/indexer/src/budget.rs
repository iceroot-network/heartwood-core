//! The bytes of request bodies the server buffers at once, and the bytes of finished answers it
//! holds for the clients that are taking them.
//!
//! A request reserves a small part of the budget before its body is read ([`INITIAL_RESERVATION`],
//! or the declared length when that is smaller) and takes more as bytes arrive, so a client that
//! declares a large body and sends nothing holds almost nothing. One client (the key of
//! [`crate::clients`]) may hold at most [`CLIENT_SHARE`] of the budget, so a few addresses cannot
//! take all of it away from every other one. A request that cannot take what it needs is answered
//! `unavailable`. The reservation is shrunk to the length the body had once it was read and held
//! until the request is answered. A peer that is not counted per client (a trusted proxy) is
//! bound by the whole budget only.
//!
//! The answers have a budget of the same kind ([`BodyBudget::of_answers`]): an answer over
//! [`SMALL_ANSWER`] reserves its bytes until the client has taken it, so a client that asks for large
//! answers and reads them slowly holds [`ANSWER_SHARE`] and not the memory of the server. An answer
//! at or below it is not counted: the connections a client may hold bound those. One answer is
//! served whatever its size when nothing else is held, so no answer is too large to be read.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use crate::clients::{Clients, Key};

/// The bytes of bodies buffered at once, over all connections.
pub const BODY_BUDGET: usize = 64 * 1024 * 1024;

/// The most one client holds of the budget: an eighth of it.
pub const CLIENT_SHARE: usize = BODY_BUDGET / 8;

/// What a request reserves before its body starts to arrive.
pub const INITIAL_RESERVATION: usize = 64 * 1024;

/// The bytes of large answers held at once, over all connections.
pub const ANSWER_BUDGET: usize = 256 * 1024 * 1024;

/// The most one client holds of it, one larger answer apart: an eighth of it.
pub const ANSWER_SHARE: usize = ANSWER_BUDGET / 8;

/// The largest answer that is not counted.
pub const SMALL_ANSWER: usize = 256 * 1024;

/// The budget has no room for the reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exhausted;

#[derive(Debug, Default)]
struct State {
    used: usize,
    clients: HashMap<Key, usize>,
}

/// The budget and what each client holds of it.
#[derive(Debug)]
pub struct BodyBudget {
    total: usize,
    share: usize,
    /// Whether a reservation may pass a bound of which nothing is held.
    one: bool,
    clients: Arc<Clients>,
    state: Mutex<State>,
}

impl BodyBudget {
    /// A budget of `total` bytes with `share` bytes for each client, counting clients as `clients`
    /// does.
    pub fn new(total: usize, share: usize, clients: Arc<Clients>) -> Arc<BodyBudget> {
        Arc::new(BodyBudget {
            total,
            share,
            one: false,
            clients,
            state: Mutex::new(State::default()),
        })
    }

    /// A budget of answers of `total` bytes with `share` bytes for each client: one answer of any
    /// size goes through where nothing is held yet.
    pub fn of_answers(total: usize, share: usize, clients: Arc<Clients>) -> Arc<BodyBudget> {
        Arc::new(BodyBudget {
            total,
            share,
            one: true,
            clients,
            state: Mutex::new(State::default()),
        })
    }

    /// The budget of the server: [`BODY_BUDGET`] with a share of [`CLIENT_SHARE`] each.
    pub fn standard(clients: Arc<Clients>) -> Arc<BodyBudget> {
        BodyBudget::new(BODY_BUDGET, CLIENT_SHARE, clients)
    }

    /// A reservation of `bytes` for the request of the client at `peer` (none when the connection
    /// is not known, as for a request made in process).
    pub fn reserve(
        self: &Arc<Self>,
        peer: Option<IpAddr>,
        bytes: usize,
    ) -> Result<Reservation, Exhausted> {
        let mut reservation = Reservation {
            budget: Arc::clone(self),
            key: peer.and_then(|ip| self.clients.counted_key(ip)),
            held: 0,
        };
        reservation.grow_to(bytes)?;
        Ok(reservation)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The bytes held now.
    pub fn used(&self) -> usize {
        self.lock().used
    }
}

/// Bytes of the budget held by one request; given back when dropped.
#[derive(Debug)]
pub struct Reservation {
    budget: Arc<BodyBudget>,
    key: Option<Key>,
    held: usize,
}

impl Reservation {
    /// Hold `bytes` in all (more than now): `Exhausted` when the budget or the client's share has
    /// no room for the difference, and then nothing changes.
    pub fn grow_to(&mut self, bytes: usize) -> Result<(), Exhausted> {
        let more = bytes.saturating_sub(self.held);
        if more == 0 {
            return Ok(());
        }
        let one = self.budget.one;
        let over = |held: usize, bound| held.saturating_add(more) > bound && !(one && held == 0);
        let mut state = self.budget.lock();
        if over(state.used, self.budget.total) {
            return Err(Exhausted);
        }
        if let Some(key) = self.key {
            let held = state.clients.entry(key).or_insert(0);
            if over(*held, self.budget.share) {
                if *held == 0 {
                    state.clients.remove(&key);
                }
                return Err(Exhausted);
            }
            *held = held.saturating_add(more);
        }
        state.used = state.used.saturating_add(more);
        self.held = bytes;
        Ok(())
    }

    /// Hold `bytes` in all (fewer than now): the rest goes back.
    pub fn shrink_to(&mut self, bytes: usize) {
        let less = self.held.saturating_sub(bytes);
        if less > 0 {
            self.give_back(less);
            self.held = bytes;
        }
    }

    fn give_back(&self, bytes: usize) {
        let mut state = self.budget.lock();
        state.used = state.used.saturating_sub(bytes);
        if let Some(key) = self.key
            && let Some(held) = state.clients.get_mut(&key)
        {
            *held = held.saturating_sub(bytes);
            if *held == 0 {
                state.clients.remove(&key);
            }
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.give_back(self.held);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::clients::ClientLimits;

    fn ip(last: u8) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)))
    }

    fn budget(total: usize, share: usize) -> Arc<BodyBudget> {
        let limits = ClientLimits {
            exempt: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ..ClientLimits::default()
        };
        BodyBudget::new(total, share, Clients::new(limits))
    }

    #[test]
    fn a_client_cannot_hold_more_than_its_share_and_others_are_not_affected() {
        let budget = budget(100, 30);
        let mut first = budget.reserve(ip(1), 10).unwrap();
        assert!(first.grow_to(30).is_ok());
        assert_eq!(first.grow_to(31), Err(Exhausted));
        // The refused growth changed nothing.
        assert_eq!(budget.used(), 30);
        assert_eq!(budget.reserve(ip(1), 1).unwrap_err(), Exhausted);
        let other = budget.reserve(ip(2), 30).unwrap();
        assert_eq!(budget.used(), 60);
        drop(first);
        assert_eq!(budget.used(), 30);
        assert!(budget.reserve(ip(1), 30).is_ok());
        drop(other);
    }

    #[test]
    fn the_whole_budget_is_not_exceeded_and_a_shrunk_reservation_gives_back() {
        let budget = budget(100, 60);
        let mut a = budget.reserve(ip(1), 60).unwrap();
        let b = budget.reserve(ip(2), 40).unwrap();
        assert_eq!(budget.reserve(ip(3), 1).unwrap_err(), Exhausted);
        a.shrink_to(10);
        assert_eq!(budget.used(), 50);
        assert!(budget.reserve(ip(3), 50).is_ok());
        drop((a, b));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn one_answer_of_any_size_goes_through_where_nothing_is_held() {
        let limits = ClientLimits::default();
        let answers = BodyBudget::of_answers(100, 30, Clients::new(limits));
        // Over the client's share, and over all of the budget: served, and the only one.
        let large = answers.reserve(ip(1), 500).unwrap();
        assert_eq!(answers.reserve(ip(1), 1).unwrap_err(), Exhausted);
        assert_eq!(answers.reserve(ip(2), 1).unwrap_err(), Exhausted);
        drop(large);
        let over = answers.reserve(ip(1), 40).unwrap();
        assert_eq!(answers.reserve(ip(1), 1).unwrap_err(), Exhausted);
        let other = answers.reserve(ip(2), 30).unwrap();
        assert_eq!(answers.reserve(ip(2), 1).unwrap_err(), Exhausted);
        assert_eq!(answers.used(), 70);
        drop((over, other));
        assert_eq!(answers.used(), 0);
    }

    #[test]
    fn a_proxy_peer_is_bound_by_the_whole_budget_only() {
        let budget = budget(100, 30);
        let local = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let held = budget.reserve(local, 90).unwrap();
        assert_eq!(budget.reserve(local, 20).unwrap_err(), Exhausted);
        drop(held);
        // A request made in process has no peer and is not counted per client.
        assert!(budget.reserve(None, 100).is_ok());
    }
}
