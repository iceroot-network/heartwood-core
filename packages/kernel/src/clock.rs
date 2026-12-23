//! The time seam.
//!
//! Every reading of the wall clock outside the logger goes through [`Clock`], so that tests and
//! replays can set the time with `ManualClock` (feature `difftest`). Consensus code never reads
//! a clock: it takes the time as an argument.
//!
//! A time service may step the wall clock back or forward. Code that measures how long ago
//! something happened (a ban, a window of faults, the last ping) reads
//! [`Clock::monotonic_ms`], which no step moves.

#[cfg(feature = "difftest")]
use std::sync::atomic::{AtomicI64, Ordering};

/// A source of the current time.
pub trait Clock: Send + Sync {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> i64;

    /// Milliseconds on a clock that a step of the wall clock does not move: the wall clock's time
    /// at its first reading, plus the time that has passed since. Only the difference of two
    /// readings means anything. A clock that is never stepped may keep the default, its wall time.
    fn monotonic_ms(&self) -> i64 {
        self.now_ms()
    }
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemClock;

impl Clock for SystemClock {
    #[expect(
        clippy::disallowed_types,
        reason = "the system clock is the one place that reads the wall clock"
    )]
    fn now_ms(&self) -> i64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(elapsed) => i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX),
            Err(before) => i64::try_from(before.duration().as_millis()).map_or(i64::MIN, |ms| -ms),
        }
    }

    #[expect(
        clippy::disallowed_types,
        reason = "the system clock is the one place that reads the monotonic clock"
    )]
    fn monotonic_ms(&self) -> i64 {
        use std::sync::OnceLock;
        use std::time::Instant;
        static START: OnceLock<(Instant, i64)> = OnceLock::new();
        let (start, at_ms) = START.get_or_init(|| (Instant::now(), self.now_ms()));
        let passed = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
        at_ms.saturating_add(passed)
    }
}

/// A clock that shows the time it was last set to (feature `difftest`, never in a release
/// build). [`ManualClock::set`] and [`ManualClock::advance`] let time pass, and its monotonic
/// reading follows each move forward; [`ManualClock::step`] sets the wall clock alone, as a time
/// service does.
#[cfg(feature = "difftest")]
#[derive(Debug, Default)]
pub struct ManualClock {
    now_ms: AtomicI64,
    monotonic_ms: AtomicI64,
}

#[cfg(feature = "difftest")]
impl ManualClock {
    /// A clock at `now_ms` milliseconds since the Unix epoch.
    pub fn new(now_ms: i64) -> ManualClock {
        ManualClock {
            now_ms: AtomicI64::new(now_ms),
            monotonic_ms: AtomicI64::new(now_ms),
        }
    }

    /// Set the time; the monotonic reading moves as far forward, never back.
    pub fn set(&self, now_ms: i64) {
        let was = self.now_ms.swap(now_ms, Ordering::SeqCst);
        self.monotonic_ms
            .fetch_add(now_ms.saturating_sub(was).max(0), Ordering::SeqCst);
    }

    /// Move the time forward by `ms` milliseconds (backward when negative); the monotonic reading
    /// moves forward only.
    pub fn advance(&self, ms: i64) {
        self.now_ms.fetch_add(ms, Ordering::SeqCst);
        self.monotonic_ms.fetch_add(ms.max(0), Ordering::SeqCst);
    }

    /// Step the wall clock by `ms` milliseconds (back when negative) while no time passes: the
    /// monotonic reading stays.
    pub fn step(&self, ms: i64) {
        self.now_ms.fetch_add(ms, Ordering::SeqCst);
    }
}

#[cfg(feature = "difftest")]
impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    fn monotonic_ms(&self) -> i64 {
        self.monotonic_ms.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_clock_is_after_2020() {
        assert!(SystemClock.now_ms() > 1_577_836_800_000);
    }

    #[cfg(feature = "difftest")]
    #[test]
    fn the_manual_clock_shows_what_it_was_set_to() {
        let clock = ManualClock::new(1_000);
        clock.advance(500);
        assert_eq!(clock.now_ms(), 1_500);
        clock.set(7);
        assert_eq!(clock.now_ms(), 7);
    }

    #[test]
    fn the_monotonic_reading_starts_at_the_wall_clock_and_never_goes_back() {
        let (first, wall) = (SystemClock.monotonic_ms(), SystemClock.now_ms());
        assert!((first - wall).abs() < 60_000, "{first} {wall}");
        assert!(SystemClock.monotonic_ms() >= first);
    }

    #[cfg(feature = "difftest")]
    #[test]
    fn a_step_of_the_manual_clock_moves_the_wall_clock_alone() {
        let clock = ManualClock::new(1_000);
        clock.step(-3_600_000);
        assert_eq!((clock.now_ms(), clock.monotonic_ms()), (-3_599_000, 1_000));
        clock.advance(500);
        assert_eq!((clock.now_ms(), clock.monotonic_ms()), (-3_598_500, 1_500));
        clock.set(-3_600_000);
        clock.advance(-10);
        assert_eq!((clock.now_ms(), clock.monotonic_ms()), (-3_600_010, 1_500));
        clock.set(0);
        assert_eq!(clock.monotonic_ms(), 3_601_510);
    }
}
