//! The handshake rate limits: how many connections a source address, and all addresses together,
//! may open in a window of time. A connection over a limit is dropped before any TLS work, so the
//! signature and the key exchange that a TLS 1.3 server spends on a hello it has not yet judged
//! are bounded by these two numbers.
//!
//! The limits are fixed windows counted in the server's clock: one per source, one per block of
//! sources (an IPv4 /24, an IPv6 /48, a part of the total), and the total. A connection is counted
//! against all of them or against none: one over its address's or its block's limit does not use
//! up the total, so a few abusive addresses or blocks cannot starve the others. The server keeps
//! a limiter of its own for the forger's addresses and one for the trusted addresses (seeds and
//! the peers the node dialled), so that strangers who use up their total keep none of them out. An IPv4 source is counted by its address and
//! an IPv6 source by its /64, the smallest block one subscriber holds, since an address of a /64
//! costs its holder nothing. The table of addresses is bounded: once it holds [`MAX_TRACKED`]
//! windows that are still open, a further new address is held to the total limit alone.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

/// The most source blocks the table follows at once.
pub const MAX_TRACKED: usize = 65_536;

/// The limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeLimits {
    /// The length of a window, in milliseconds.
    pub window_ms: i64,
    /// The connections one source may open in a window.
    pub per_address: u32,
    /// The connections the sources of one block (an IPv4 /24, an IPv6 /48) together may open in
    /// a window: a part of the total, so that a few blocks cannot own it.
    pub per_block: u32,
    /// The connections all sources together may open in a window.
    pub total: u32,
}

impl Default for HandshakeLimits {
    /// 20 connections per source, 62 per block (an eighth of the total) and 500 in all, in
    /// windows of 10 s.
    fn default() -> HandshakeLimits {
        HandshakeLimits {
            window_ms: 10_000,
            per_address: 20,
            per_block: 62,
            total: 500,
        }
    }
}

/// Which limit a refused connection ran into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The source has opened its share of the window.
    Address,
    /// The block of the source has opened its share of the window.
    Block,
    /// All sources together have opened theirs.
    Total,
}

/// A window of counted connections and when it began.
#[derive(Debug, Clone, Copy, Default)]
struct Window {
    start: i64,
    count: u32,
}

impl Window {
    /// An empty window that starts at `start`.
    fn at(start: i64) -> Window {
        Window { start, count: 0 }
    }

    /// Whether the window is over at `now`. A clock that went backwards ends it too.
    fn over(&self, now: i64, length: i64) -> bool {
        !(0..length).contains(&now.saturating_sub(self.start))
    }
}

#[derive(Debug, Default)]
struct State {
    total: Window,
    by_source: HashMap<IpAddr, Window>,
    by_block: HashMap<IpAddr, Window>,
    /// When the table last dropped its ended windows: a full table is swept once per window, so
    /// that a flood of new sources cannot make every connection pay for a sweep.
    swept: Window,
    /// The same for the table of blocks.
    swept_blocks: Window,
}

/// The two limits over one clock.
#[derive(Debug)]
pub struct HandshakeLimiter {
    limits: HandshakeLimits,
    state: Mutex<State>,
}

/// The block of a source: its IPv4 /24 or its IPv6 /48, the blocks the caps use.
fn block(ip: IpAddr) -> IpAddr {
    crate::utils::subnet::prefix(ip, 3)
}

/// The block a source is counted in: an IPv4 address by itself, an IPv6 address by its /64.
pub(crate) fn source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            IpAddr::from([a, b, c, d, 0, 0, 0, 0])
        }
        v4 => v4,
    }
}

impl HandshakeLimiter {
    /// A limiter of `limits`.
    pub fn new(limits: HandshakeLimits) -> HandshakeLimiter {
        // A window that is not at least one millisecond long would never hold a connection and
        // so would never refuse one.
        let limits = HandshakeLimits {
            window_ms: limits.window_ms.max(1),
            ..limits
        };
        HandshakeLimiter {
            limits,
            state: Mutex::default(),
        }
    }

    /// Count a connection from `ip` at `now_ms`; the limit it ran into when it is over one.
    pub fn admit(&self, ip: IpAddr, now_ms: i64) -> Result<(), Refusal> {
        let limits = self.limits;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *state;
        if state.total.over(now_ms, limits.window_ms) {
            state.total = Window::at(now_ms);
        }
        let key = source(ip);
        let full = state.by_source.len() >= MAX_TRACKED;
        if full && !state.by_source.contains_key(&key) && state.swept.over(now_ms, limits.window_ms)
        {
            state
                .by_source
                .retain(|_, window| !window.over(now_ms, limits.window_ms));
            state.swept = Window::at(now_ms);
        }
        let block = block(ip);
        if state.by_block.len() >= MAX_TRACKED
            && !state.by_block.contains_key(&block)
            && state.swept_blocks.over(now_ms, limits.window_ms)
        {
            state
                .by_block
                .retain(|_, window| !window.over(now_ms, limits.window_ms));
            state.swept_blocks = Window::at(now_ms);
        }
        let known = state.by_source.contains_key(&key);
        if !known && state.total.count >= limits.total {
            // Nothing to admit, and a source that is refused for the total alone is not worth a
            // place in the table: a flood of sources would fill it with empty windows.
            return Err(Refusal::Total);
        }
        let tracked = state.by_source.len() < MAX_TRACKED || known;
        if tracked {
            let window = state.by_source.entry(key).or_insert(Window::at(now_ms));
            if window.over(now_ms, limits.window_ms) {
                *window = Window::at(now_ms);
            }
            if window.count >= limits.per_address {
                return Err(Refusal::Address);
            }
        }
        let block_tracked =
            state.by_block.len() < MAX_TRACKED || state.by_block.contains_key(&block);
        if block_tracked {
            let window = state.by_block.entry(block).or_insert(Window::at(now_ms));
            if window.over(now_ms, limits.window_ms) {
                *window = Window::at(now_ms);
            }
            if window.count >= limits.per_block {
                return Err(Refusal::Block);
            }
        }
        if state.total.count >= limits.total {
            return Err(Refusal::Total);
        }
        state.total.count = state.total.count.saturating_add(1);
        if let Some(window) = state.by_source.get_mut(&key) {
            window.count = window.count.saturating_add(1);
        }
        if let Some(window) = state.by_block.get_mut(&block) {
            window.count = window.count.saturating_add(1);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    fn limiter(per_address: u32, total: u32) -> HandshakeLimiter {
        HandshakeLimiter::new(HandshakeLimits {
            window_ms: 1_000,
            per_address,
            per_block: u32::MAX,
            total,
        })
    }

    fn blocks(per_block: u32, total: u32) -> HandshakeLimiter {
        HandshakeLimiter::new(HandshakeLimits {
            window_ms: 1_000,
            per_address: 3,
            per_block,
            total,
        })
    }

    #[test]
    fn one_block_takes_no_more_than_its_share_of_the_total() {
        let limiter = blocks(4, 10);
        for _ in 0..3 {
            assert_eq!(limiter.admit(ip(1), 0), Ok(()));
        }
        assert_eq!(limiter.admit(ip(2), 0), Ok(()));
        // The block has its four: none of its other addresses is admitted, and what it is refused
        // does not use up the total.
        assert_eq!(limiter.admit(ip(2), 1), Err(Refusal::Block));
        assert_eq!(limiter.admit(ip(3), 1), Err(Refusal::Block));
        for last in 1..=6 {
            let other = IpAddr::from([198, 51, last, 1]);
            assert_eq!(limiter.admit(other, 2), Ok(()), "block {last}");
        }
        // The window ends and the block has its share again.
        assert_eq!(limiter.admit(ip(2), 1_000), Ok(()));
    }

    #[test]
    fn the_64s_of_one_ipv6_48_are_one_block() {
        let limiter = blocks(2, 100);
        let v6 = |sixty_four: u16| IpAddr::from([0x2001, 0xdb8, 1, sixty_four, 0, 0, 0, 1]);
        assert_eq!(limiter.admit(v6(1), 0), Ok(()));
        assert_eq!(limiter.admit(v6(2), 0), Ok(()));
        assert_eq!(limiter.admit(v6(3), 0), Err(Refusal::Block));
        let next = IpAddr::from([0x2001, 0xdb8, 2, 1, 0, 0, 0, 1]);
        assert_eq!(limiter.admit(next, 0), Ok(()));
    }

    #[test]
    fn the_first_connection_over_the_address_limit_is_refused() {
        let limiter = limiter(3, 100);
        for _ in 0..3 {
            assert_eq!(limiter.admit(ip(1), 0), Ok(()));
        }
        assert_eq!(limiter.admit(ip(1), 999), Err(Refusal::Address));
        assert_eq!(limiter.admit(ip(2), 999), Ok(()));
    }

    #[test]
    fn the_window_ends_and_the_count_starts_again() {
        let limiter = limiter(1, 100);
        assert_eq!(limiter.admit(ip(1), 0), Ok(()));
        assert_eq!(limiter.admit(ip(1), 999), Err(Refusal::Address));
        assert_eq!(limiter.admit(ip(1), 1_000), Ok(()));
    }

    #[test]
    fn the_first_connection_over_the_total_is_refused() {
        let limiter = limiter(10, 3);
        for last in 1..=3 {
            assert_eq!(limiter.admit(ip(last), 0), Ok(()));
        }
        assert_eq!(limiter.admit(ip(4), 0), Err(Refusal::Total));
        assert_eq!(limiter.admit(ip(4), 1_000), Ok(()));
    }

    #[test]
    fn an_address_over_its_limit_does_not_use_up_the_total() {
        let limiter = limiter(1, 3);
        assert_eq!(limiter.admit(ip(1), 0), Ok(()));
        for _ in 0..50 {
            assert_eq!(limiter.admit(ip(1), 1), Err(Refusal::Address));
        }
        assert_eq!(limiter.admit(ip(2), 2), Ok(()));
        assert_eq!(limiter.admit(ip(3), 3), Ok(()));
        assert_eq!(limiter.admit(ip(4), 4), Err(Refusal::Total));
    }

    #[test]
    fn a_connection_over_the_total_does_not_count_against_its_address() {
        let limiter = limiter(2, 1);
        assert_eq!(limiter.admit(ip(1), 0), Ok(()));
        assert_eq!(limiter.admit(ip(2), 0), Err(Refusal::Total));
        assert_eq!(limiter.admit(ip(2), 1_000), Ok(()));
        // Its address has room again, and the total does not.
        assert_eq!(limiter.admit(ip(2), 1_001), Err(Refusal::Total));
    }

    #[test]
    fn an_ipv6_source_is_counted_by_its_64_and_a_mapped_address_as_ipv4() {
        let limiter = limiter(1, 100);
        let v6 = |last: u16| IpAddr::from([0x2001, 0xdb8, 1, 2, 0, 0, 0, last]);
        assert_eq!(limiter.admit(v6(1), 0), Ok(()));
        assert_eq!(limiter.admit(v6(2), 0), Err(Refusal::Address));
        assert_eq!(
            limiter.admit(IpAddr::from([0x2001, 0xdb8, 1, 3, 0, 0, 0, 1]), 0),
            Ok(())
        );
        let mapped: IpAddr = "::ffff:192.0.2.9".parse().unwrap();
        assert_eq!(limiter.admit(ip(9), 0), Ok(()));
        assert_eq!(limiter.admit(mapped, 0), Err(Refusal::Address));
    }

    #[test]
    fn every_part_of_an_ipv6_address_below_the_64_is_the_same_source() {
        let limiter = limiter(1, 100);
        let v6 = |tail: [u16; 4]| {
            let [e, f, g, h] = tail;
            IpAddr::from([0x2001, 0xdb8, 1, 2, e, f, g, h])
        };
        assert_eq!(limiter.admit(v6([0, 0, 0, 1]), 0), Ok(()));
        for tail in [
            [0, 0, 0, 2],
            [0, 0, 7, 0],
            [0, 7, 0, 0],
            [7, 0, 0, 0],
            [7, 8, 9, 10],
        ] {
            assert_eq!(
                limiter.admit(v6(tail), 0),
                Err(Refusal::Address),
                "{tail:?}"
            );
        }
    }

    #[test]
    fn a_window_of_no_length_still_refuses_what_is_over_the_limits() {
        for window_ms in [0, -5] {
            let limiter = HandshakeLimiter::new(HandshakeLimits {
                window_ms,
                per_address: 1,
                per_block: u32::MAX,
                total: 100,
            });
            assert_eq!(limiter.admit(ip(1), 0), Ok(()));
            assert_eq!(limiter.admit(ip(1), 0), Err(Refusal::Address));
        }
    }

    #[test]
    fn sources_refused_for_the_total_alone_take_no_place_in_the_table() {
        let limiter = limiter(1, 1);
        assert_eq!(limiter.admit(ip(1), 0), Ok(()));
        for n in 0..1_000_u32 {
            let source = IpAddr::from((n + 1_000).to_be_bytes());
            assert_eq!(limiter.admit(source, 1), Err(Refusal::Total));
        }
        assert_eq!(limiter.state.lock().unwrap().by_source.len(), 1);
    }

    #[test]
    fn a_sweep_of_a_full_table_keeps_the_windows_that_are_still_open() {
        let limiter = limiter(1, u32::MAX);
        let young = IpAddr::from([10, 0, 0, 1]);
        // 65,535 windows begin at 0 and one begins at 600; the table is full.
        for n in 1..MAX_TRACKED {
            let n = u32::try_from(n).unwrap();
            let source = IpAddr::from((n + 0x0100_0000).to_be_bytes());
            assert_eq!(limiter.admit(source, 0), Ok(()));
        }
        assert_eq!(limiter.admit(young, 600), Ok(()));
        // At 1,000 the windows of 0 are over and the sweep makes room; the one of 600 is not.
        let newcomer = IpAddr::from([10, 0, 0, 2]);
        assert_eq!(limiter.admit(newcomer, 1_000), Ok(()));
        assert_eq!(limiter.admit(young, 1_001), Err(Refusal::Address));
        assert_eq!(limiter.admit(newcomer, 1_001), Err(Refusal::Address));
        assert!(limiter.state.lock().unwrap().by_source.len() < 10);
    }

    #[test]
    fn a_clock_that_goes_back_starts_a_new_window() {
        let limiter = limiter(1, 1);
        assert_eq!(limiter.admit(ip(1), 5_000), Ok(()));
        assert_eq!(limiter.admit(ip(1), 4_000), Ok(()));
    }

    #[test]
    fn the_table_is_bounded_and_a_source_it_cannot_follow_meets_the_total() {
        let limiter = limiter(1, u32::MAX);
        for n in 0..MAX_TRACKED {
            let n = u32::try_from(n).unwrap();
            assert_eq!(limiter.admit(IpAddr::from(n.to_be_bytes()), 0), Ok(()));
        }
        let extra = IpAddr::from([255, 255, 255, 254]);
        // No room to follow it: held to the total alone, however often it connects.
        assert_eq!(limiter.admit(extra, 0), Ok(()));
        assert_eq!(limiter.admit(extra, 0), Ok(()));
        let state = limiter.state.lock().unwrap();
        assert_eq!(state.by_source.len(), MAX_TRACKED);
        drop(state);
        // Once the windows are over, the table makes room.
        assert_eq!(limiter.admit(extra, 1_000), Ok(()));
        assert_eq!(limiter.admit(extra, 1_000), Err(Refusal::Address));
    }
}
