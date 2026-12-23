//! The rate limit of the edge (`docs/spec/api.md` section 8): each client address gets a number
//! of requests in a window; one over the limit is answered with HTTP 429, the small body of the
//! specification and a `Retry-After` header with the same number of seconds. The client of a
//! request is its remote address, or the address a trusted proxy reports for it; an IPv6 client is
//! keyed by its /64 prefix.
//!
//! Written by group B of the API; the other group does not edit this file. The client of a
//! request is read by [`client_address`]: the connection's address, or, when the connection comes
//! from a configured proxy, the address that proxy reports.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};

use heartwood_kernel::Clock;

use crate::errors::{ApiCode, ApiError};
use crate::server::RateLimitConfig;

/// The text of `description` in the 429 body; it is not normative.
pub const DESCRIPTION: &str =
    "This client is on ice for a moment. If you are not a bot, slow down a little and try again.";

/// The most client keys the counter holds. When the table is full a new client takes the place
/// of the oldest window (expired windows are the oldest, so they go first): a flood of client keys
/// can push out the counters of other clients but never makes a client with no entry wait. The
/// work of an insert is constant on average (see `Table::make_room`).
pub const MAX_KEYS: usize = 100_000;

/// A client as the limit keys it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientKey {
    /// An IPv4 address (an IPv4-mapped IPv6 address is keyed as the IPv4 address it maps).
    V4(Ipv4Addr),
    /// The first 64 bits of an IPv6 address.
    V6Prefix(u64),
}

/// The key of `address`: IPv4 by its address, IPv6 by its /64 prefix.
pub fn client_key(address: IpAddr) -> ClientKey {
    match address {
        IpAddr::V4(v4) => ClientKey::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => ClientKey::V4(v4),
            None => {
                let octets = v6.octets();
                let [a, b, c, d, e, f, g, h, ..] = octets;
                ClientKey::V6Prefix(u64::from_be_bytes([a, b, c, d, e, f, g, h]))
            }
        },
    }
}

/// The address a request counts against.
///
/// `peer` is the address of the connection. The forwarded-for list `forwarded` (the header value
/// as the proxies built it, the address of the client first) is read only when the connection
/// comes from one of the `trusted` proxies, and then from the right: each address that is itself a
/// trusted proxy is skipped, and the first other one is the client. A list that ends in a text
/// that is not an address, or that names only trusted proxies, leaves the client the nearest
/// address that was read (never an address the client could have written itself). A proxy matches
/// in either form of an IPv4 address: plain or IPv4-mapped IPv6.
pub fn client_address(peer: IpAddr, forwarded: Option<&str>, trusted: &[IpAddr]) -> IpAddr {
    let is_trusted = |address: IpAddr| {
        let address = address.to_canonical();
        trusted.iter().any(|proxy| proxy.to_canonical() == address)
    };
    let mut client = peer.to_canonical();
    if !is_trusted(client) {
        return client;
    }
    let Some(list) = forwarded else {
        return client;
    };
    for part in list.rsplit(',') {
        let Ok(address) = part.trim().parse::<IpAddr>() else {
            break;
        };
        client = address.to_canonical();
        if !is_trusted(client) {
            break;
        }
    }
    client
}

/// A client over its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimited {
    /// The seconds until the window ends.
    pub retry_after_seconds: u64,
}

impl RateLimited {
    /// The 429 error: code 5000 with the "on ice" description and `details.retry_after_seconds`.
    pub fn error(self) -> ApiError {
        ApiError::new(ApiCode::RateLimited)
            .described(DESCRIPTION)
            .with("retry_after_seconds", self.retry_after_seconds)
    }
}

#[derive(Debug, Clone, Copy)]
struct Window {
    started_ms: i64,
    count: u32,
}

/// The counter: a fixed window per client key.
pub struct RateLimit {
    config: RateLimitConfig,
    clock: Arc<dyn Clock>,
    windows: Mutex<Table>,
}

/// The windows, and the keys in the order their windows started.
struct Table {
    windows: HashMap<ClientKey, Window>,
    /// One entry per window ever started and not yet dropped from here: the key and the start
    /// time of that window. An entry whose key has no window, or a window that started later,
    /// is stale and skipped.
    order: VecDeque<(ClientKey, i64)>,
}

impl Table {
    /// Room for one more key: when the table is full, drop the oldest window. Every queue entry
    /// is popped at most once, and the queue is compacted when stale entries outnumber the live
    /// windows, so the work of a call is constant on average and the queue stays under twice the
    /// cap.
    fn make_room(&mut self) {
        while self.windows.len() >= MAX_KEYS {
            let Some((key, started_ms)) = self.order.pop_front() else {
                // Cannot happen (every window has a queue entry); stay bounded anyway.
                let first = self.windows.keys().next().copied();
                if let Some(first) = first {
                    self.windows.remove(&first);
                }
                return;
            };
            if self
                .windows
                .get(&key)
                .is_some_and(|window| window.started_ms == started_ms)
            {
                self.windows.remove(&key);
            }
        }
    }

    /// Note that `key` started a window at `started_ms`.
    fn started(&mut self, key: ClientKey, started_ms: i64) {
        self.order.push_back((key, started_ms));
        if self.order.len() > MAX_KEYS.saturating_mul(2) {
            let windows = &self.windows;
            self.order.retain(|(key, started)| {
                windows
                    .get(key)
                    .is_some_and(|window| window.started_ms == *started)
            });
        }
    }
}

impl std::fmt::Debug for RateLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimit")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl RateLimit {
    /// A counter with `config`, reading `clock`.
    pub fn new(config: RateLimitConfig, clock: Arc<dyn Clock>) -> RateLimit {
        RateLimit {
            config,
            clock,
            windows: Mutex::new(Table {
                windows: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    /// Count one request of `address`: `Ok` when it is within the limit.
    pub fn check(&self, address: IpAddr) -> Result<(), RateLimited> {
        if !self.config.enabled {
            return Ok(());
        }
        let now = self.clock.now_ms();
        let window_ms = i64::from(self.config.window_seconds).saturating_mul(1000);
        let mut table = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        let key = client_key(address);
        // A window is live from its start for its length. One that starts after `now` (the clock
        // stepped back) is over: it would otherwise last the step and the window.
        let live = table
            .windows
            .get(&key)
            .filter(|window| (0..window_ms).contains(&now.saturating_sub(window.started_ms)))
            .is_some();
        if !live {
            // No window, or an expired one: a new window starts now, and a full table gives up its
            // oldest window for it.
            if !table.windows.contains_key(&key) {
                table.make_room();
            }
            table.windows.insert(
                key,
                Window {
                    started_ms: now,
                    count: 0,
                },
            );
            table.started(key, now);
        }
        let Some(window) = table.windows.get_mut(&key) else {
            return Ok(());
        };
        if window.count >= self.config.requests {
            let left_ms = window_ms
                .saturating_sub(now.saturating_sub(window.started_ms))
                .min(window_ms);
            let seconds = u64::try_from(left_ms.saturating_add(999) / 1000).unwrap_or(0);
            return Err(RateLimited {
                retry_after_seconds: seconds.max(1),
            });
        }
        window.count = window.count.saturating_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;

    struct Fixed(AtomicI64);

    impl Clock for Fixed {
        fn now_ms(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn limit(requests: u32) -> (RateLimit, Arc<Fixed>) {
        let clock = Arc::new(Fixed(AtomicI64::new(1_000_000)));
        let config = RateLimitConfig {
            enabled: true,
            requests,
            window_seconds: 60,
        };
        (
            RateLimit::new(config, Arc::clone(&clock) as Arc<dyn Clock>),
            clock,
        )
    }

    #[test]
    fn a_backward_clock_step_does_not_extend_a_window_past_its_length() {
        let (limiter, clock) = limit(2);
        let client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(limiter.check(client).is_ok());
        assert!(limiter.check(client).is_ok());
        assert!(limiter.check(client).is_err());
        // The clock steps back an hour: the window that started "in the future" is over, and the
        // client is counted in a new one, which lasts its own length.
        clock.0.store(1_000_000 - 3_600_000, Ordering::SeqCst);
        assert!(limiter.check(client).is_ok());
        assert!(limiter.check(client).is_ok());
        let refused = limiter.check(client).unwrap_err();
        assert!(refused.retry_after_seconds <= 60, "{refused:?}");
        clock
            .0
            .store(1_000_000 - 3_600_000 + 59_000, Ordering::SeqCst);
        assert!(limiter.check(client).is_err());
        clock
            .0
            .store(1_000_000 - 3_600_000 + 60_000, Ordering::SeqCst);
        assert!(limiter.check(client).is_ok());
    }

    #[test]
    fn a_client_over_its_limit_is_told_when_the_window_ends() {
        let (limiter, clock) = limit(2);
        let client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(limiter.check(client).is_ok());
        assert!(limiter.check(client).is_ok());
        clock.0.store(1_020_000, Ordering::SeqCst);
        let refused = limiter.check(client).unwrap_err();
        assert_eq!(refused.retry_after_seconds, 40);
        let body = refused.error().body();
        assert_eq!(body["code"], 5000);
        assert_eq!(body["message"], "rate_limited");
        assert_eq!(body["retriable"], true);
        assert_eq!(body["details"]["retry_after_seconds"], 40);
        clock.0.store(1_060_000, Ordering::SeqCst);
        assert!(limiter.check(client).is_ok());
    }

    #[test]
    fn another_client_has_its_own_window() {
        let (limiter, _) = limit(1);
        assert!(
            limiter
                .check(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
                .is_ok()
        );
        assert!(
            limiter
                .check(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
                .is_ok()
        );
        assert!(
            limiter
                .check(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
                .is_err()
        );
    }

    #[test]
    fn an_ipv6_client_is_keyed_by_its_sixty_four_bit_prefix() {
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 9, 9, 9, 9));
        let c = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1));
        assert_eq!(client_key(a), client_key(b));
        assert_ne!(client_key(a), client_key(c));
        let (limiter, _) = limit(1);
        assert!(limiter.check(a).is_ok());
        assert!(limiter.check(b).is_err());
        assert!(limiter.check(c).is_ok());
    }

    #[test]
    fn many_addresses_of_one_prefix_share_one_counter_and_leave_room_for_others() {
        let (limiter, _) = limit(2);
        let in_prefix = |index: u64| {
            let [a, b, c, d, e, f, g, h] = index.to_be_bytes();
            let low = u16::from_be_bytes([g, h]);
            IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0xdb8,
                7,
                7,
                u16::from_be_bytes([a, b]),
                u16::from_be_bytes([c, d]),
                u16::from_be_bytes([e, f]),
                low,
            ))
        };
        let mut served = 0_u32;
        for index in 0..150_000_u64 {
            if limiter.check(in_prefix(index)).is_ok() {
                served += 1;
            }
        }
        assert_eq!(served, 2, "one /64 gets one limit, not one per address");
        let size = limiter.windows.lock().map(|t| t.windows.len()).unwrap_or(0);
        assert_eq!(size, 1);
        // A client from another prefix is still served.
        let other = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 7, 8, 0, 0, 0, 1));
        assert!(limiter.check(other).is_ok());
    }

    #[test]
    fn an_ipv4_mapped_address_is_the_ipv4_client() {
        let mapped = IpAddr::V6(Ipv4Addr::new(10, 0, 0, 7).to_ipv6_mapped());
        assert_eq!(
            client_key(mapped),
            ClientKey::V4(Ipv4Addr::new(10, 0, 0, 7))
        );
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    #[test]
    fn a_connection_that_is_not_a_trusted_proxy_is_the_client_whatever_it_forwards() {
        let trusted = [address("10.0.0.1")];
        assert_eq!(
            client_address(address("203.0.113.5"), Some("198.51.100.9"), &trusted),
            address("203.0.113.5")
        );
        assert_eq!(
            client_address(address("203.0.113.5"), Some("198.51.100.9"), &[]),
            address("203.0.113.5")
        );
    }

    #[test]
    fn behind_one_trusted_proxy_the_client_is_the_address_it_reports() {
        let trusted = [address("10.0.0.1")];
        assert_eq!(
            client_address(address("10.0.0.1"), Some("198.51.100.9"), &trusted),
            address("198.51.100.9")
        );
        assert_eq!(
            client_address(address("10.0.0.1"), None, &trusted),
            address("10.0.0.1")
        );
    }

    #[test]
    fn behind_two_trusted_proxies_the_nearest_untrusted_address_is_the_client() {
        let trusted = [address("10.0.0.1"), address("10.0.0.2")];
        // The client wrote the first address itself; the proxies added the rest.
        let list = "192.0.2.77, 198.51.100.9, 10.0.0.2";
        assert_eq!(
            client_address(address("10.0.0.1"), Some(list), &trusted),
            address("198.51.100.9")
        );
        // Every address trusted: the last proxy that was read.
        assert_eq!(
            client_address(address("10.0.0.1"), Some("10.0.0.2"), &trusted),
            address("10.0.0.2")
        );
    }

    #[test]
    fn a_connection_from_an_ipv4_mapped_proxy_address_is_that_proxy() {
        let trusted = [address("10.0.0.1")];
        assert_eq!(
            client_address(address("::ffff:10.0.0.1"), Some("198.51.100.9"), &trusted),
            address("198.51.100.9")
        );
    }

    #[test]
    fn a_trusted_proxy_written_in_ipv4_mapped_form_is_that_proxy() {
        let trusted = [address("::ffff:10.0.0.1"), address("::ffff:10.0.0.2")];
        assert_eq!(
            client_address(address("10.0.0.1"), Some("198.51.100.9"), &trusted),
            address("198.51.100.9")
        );
        assert_eq!(
            client_address(address("::ffff:10.0.0.1"), Some("198.51.100.9"), &trusted),
            address("198.51.100.9")
        );
        // A forwarded hop that is a trusted proxy in mapped form is skipped too.
        assert_eq!(
            client_address(
                address("10.0.0.1"),
                Some("198.51.100.9, 10.0.0.2"),
                &trusted
            ),
            address("198.51.100.9")
        );
    }

    fn client(index: u32) -> IpAddr {
        let [a, b, c, d] = index.to_be_bytes();
        IpAddr::V4(Ipv4Addr::new(a.max(1), b, c, d))
    }

    fn table_size(limiter: &RateLimit) -> usize {
        limiter.windows.lock().map(|t| t.windows.len()).unwrap_or(0)
    }

    #[test]
    fn a_full_table_still_serves_a_new_client_and_never_outgrows_its_cap() {
        let (limiter, clock) = limit(2);
        let known = client(1);
        assert!(limiter.check(known).is_ok());
        for index in 2..150_000_u32 {
            let _ = limiter.check(client(index));
        }
        assert!(table_size(&limiter) <= MAX_KEYS);
        // A client with no window is served, not made to wait, even though the table is full of
        // live windows.
        assert!(limiter.check(client(200_000)).is_ok());
        assert!(table_size(&limiter) <= MAX_KEYS);
        // A client that has a window is counted as before: the limit of one client is kept.
        let fresh = client(200_001);
        assert!(limiter.check(fresh).is_ok());
        assert!(limiter.check(fresh).is_ok());
        assert!(limiter.check(fresh).is_err());
        clock.0.store(1_000_000 + 61_000, Ordering::SeqCst);
        assert!(limiter.check(client(300_000)).is_ok());
        assert!(table_size(&limiter) <= MAX_KEYS);
    }

    #[test]
    fn a_flood_of_keys_cannot_lock_out_new_clients_window_after_window() {
        let (limiter, clock) = limit(1);
        let flood: Vec<IpAddr> = (1..=u32::try_from(MAX_KEYS).unwrap_or(0))
            .map(client)
            .collect();
        for round in 0..3_i64 {
            clock.0.store(1_000_000 + round * 60_000, Ordering::SeqCst);
            for address in &flood {
                let _ = limiter.check(*address);
            }
            assert_eq!(table_size(&limiter), MAX_KEYS);
            let newcomer = client(u32::try_from(500_000 + round).unwrap_or(0));
            assert!(
                limiter.check(newcomer).is_ok(),
                "round {round}: a new client was refused while the table was full"
            );
            assert!(table_size(&limiter) <= MAX_KEYS);
        }
    }

    #[test]
    fn the_oldest_window_goes_first_and_work_per_insert_stays_small() {
        let (limiter, clock) = limit(1);
        let old = client(1);
        assert!(limiter.check(old).is_ok());
        clock.0.store(1_000_000 + 10_000, Ordering::SeqCst);
        for index in 2..=u32::try_from(MAX_KEYS).unwrap_or(0) {
            assert!(limiter.check(client(index)).is_ok());
        }
        assert_eq!(table_size(&limiter), MAX_KEYS);
        // One more key evicts the oldest window (client 1), not a newer one.
        assert!(limiter.check(client(600_000)).is_ok());
        assert!(
            limiter.check(client(2)).is_err(),
            "a newer window was evicted"
        );
        assert!(limiter.check(old).is_ok(), "the oldest window was kept");
        assert!(table_size(&limiter) <= MAX_KEYS);
        // Windows that expire and restart do not grow the order queue without bound.
        for round in 1..40_i64 {
            clock
                .0
                .store(1_000_000 + 10_000 + round * 61_000, Ordering::SeqCst);
            for index in 2..200_u32 {
                let _ = limiter.check(client(index));
            }
        }
        let queued = limiter.windows.lock().map(|t| t.order.len()).unwrap_or(0);
        assert!(queued <= 2 * MAX_KEYS + 1, "the order queue holds {queued}");
    }

    #[test]
    fn a_disabled_limit_counts_nothing() {
        let clock = Arc::new(Fixed(AtomicI64::new(0)));
        let config = RateLimitConfig {
            enabled: false,
            requests: 1,
            window_seconds: 60,
        };
        let limiter = RateLimit::new(config, clock);
        let client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        for _ in 0..5 {
            assert!(limiter.check(client).is_ok());
        }
    }
}
