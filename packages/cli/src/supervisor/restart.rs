//! The restart rule, pm2's (`handleExit`) with a back-off: a run under 1 s counts as unstable
//! only while the supervisor is younger than 5 s (`min_uptime` times `max_restarts`), and the count
//! is never reset, so the role is `errored` at the 5th unstable run of that first window. Beyond
//! that window a run under 1 s is a rapid exit: the node is started again after a pause that
//! doubles with each rapid exit in a row (1 s, 2 s, 4 s, up to 60 s), a run of 1 s or more ends
//! the row, and the role is `errored` at the 20th rapid exit in a row, whatever the supervisor's
//! age. A node that runs for a while and then crashes is restarted at once, as before.

use std::time::Duration;

/// A run shorter than this is unstable.
pub const MIN_UPTIME: Duration = Duration::from_secs(1);
/// At this many unstable runs the supervisor gives up.
pub const MAX_UNSTABLE_RESTARTS: u32 = 5;
/// Only exits this soon after the supervisor started count as unstable.
pub const WINDOW: Duration = MIN_UPTIME.saturating_mul(MAX_UNSTABLE_RESTARTS);
/// The pause after the first rapid exit of a row (after the first window); each next one doubles it.
pub const BACKOFF_FIRST: Duration = Duration::from_secs(1);
/// The longest pause between two starts of a node that exits rapidly.
pub const BACKOFF_CAP: Duration = Duration::from_secs(60);
/// At this many rapid exits in a row the supervisor gives up, at any age.
pub const MAX_RAPID_EXITS: u32 = 20;

/// What the supervisor does after its node exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterExit {
    /// Start the node again at once.
    Restart,
    /// Start the node again after this pause: it exited rapidly, again.
    RestartAfter(Duration),
    /// Stop: the exit was asked for.
    Stop,
    /// Give up in the first seconds: mark the role `errored` and exit.
    GiveUp,
    /// Give up after [`MAX_RAPID_EXITS`] rapid exits in a row: mark the role `errored` and exit.
    GiveUpRapid,
}

/// The restart counters of one supervisor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Restarts {
    /// Restarts since the supervisor started.
    pub total: u32,
    /// Unstable runs.
    pub unstable: u32,
    /// Rapid exits in a row: runs under [`MIN_UPTIME`] since the last longer one.
    pub rapid: u32,
}

impl Restarts {
    /// Count a node's exit after `uptime`, `age` after its supervisor started, `stop_requested`
    /// telling whether a stop was asked for, and decide what follows.
    pub fn after_exit(
        &mut self,
        uptime: Duration,
        age: Duration,
        stop_requested: bool,
    ) -> AfterExit {
        if stop_requested {
            return AfterExit::Stop;
        }
        let rapid = uptime < MIN_UPTIME;
        self.rapid = if rapid {
            self.rapid.saturating_add(1)
        } else {
            0
        };
        if age < WINDOW && rapid {
            self.unstable = self.unstable.saturating_add(1);
        }
        if self.unstable >= MAX_UNSTABLE_RESTARTS {
            return AfterExit::GiveUp;
        }
        if self.rapid >= MAX_RAPID_EXITS {
            return AfterExit::GiveUpRapid;
        }
        self.total = self.total.saturating_add(1);
        match age < WINDOW || !rapid {
            true => AfterExit::Restart,
            false => AfterExit::RestartAfter(self.pause()),
        }
    }

    /// Count a start of the node that failed (its program could not be run), `age` after the
    /// supervisor started, as a rapid exit, and decide what follows: always after a pause, even in
    /// the first window, where a rapid exit is started again at once and the tries would be used up
    /// in a moment.
    pub fn after_failed_start(&mut self, age: Duration) -> AfterExit {
        match self.after_exit(Duration::ZERO, age, false) {
            AfterExit::Restart => AfterExit::RestartAfter(self.pause()),
            other => other,
        }
    }

    /// The pause after the latest rapid exit: [`BACKOFF_FIRST`] for the first of a row, doubled for
    /// each next, up to [`BACKOFF_CAP`]. The first window's rapid exits count in the row.
    fn pause(&self) -> Duration {
        let doublings = self.rapid.saturating_sub(1).min(16);
        BACKOFF_FIRST
            .saturating_mul(1 << doublings)
            .min(BACKOFF_CAP)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT: Duration = Duration::from_millis(999);
    const SOON: Duration = Duration::from_secs(1);
    const LATER: Duration = WINDOW;

    #[test]
    fn a_run_of_one_second_or_more_restarts_at_once_and_is_not_counted() {
        let mut restarts = Restarts::default();
        assert_eq!(restarts.after_exit(SHORT, SOON, false), AfterExit::Restart);
        assert_eq!(restarts.unstable, 1);
        let stable = restarts.after_exit(MIN_UPTIME, SOON, false);
        assert_eq!(stable, AfterExit::Restart);
        assert_eq!(
            restarts,
            Restarts {
                total: 2,
                unstable: 1,
                rapid: 0
            }
        );
    }

    #[test]
    fn the_fifth_unstable_run_of_the_first_seconds_gives_up() {
        let mut restarts = Restarts::default();
        for _ in 1..MAX_UNSTABLE_RESTARTS {
            assert_eq!(restarts.after_exit(SHORT, SOON, false), AfterExit::Restart);
        }
        assert_eq!(restarts.after_exit(SHORT, SOON, false), AfterExit::GiveUp);
        assert_eq!(restarts.total, MAX_UNSTABLE_RESTARTS - 1);
    }

    #[test]
    fn a_stable_run_does_not_start_the_count_again() {
        let mut restarts = Restarts::default();
        for _ in 1..MAX_UNSTABLE_RESTARTS {
            restarts.after_exit(SHORT, SOON, false);
        }
        let stable = restarts.after_exit(Duration::from_secs(60), SOON, false);
        assert_eq!(stable, AfterExit::Restart);
        assert_eq!(restarts.unstable, MAX_UNSTABLE_RESTARTS - 1);
        assert_eq!(restarts.after_exit(SHORT, SOON, false), AfterExit::GiveUp);
    }

    #[test]
    fn a_node_that_crash_loops_after_the_first_seconds_waits_longer_each_time() {
        let mut restarts = Restarts::default();
        let hour = Duration::from_secs(3600);
        assert_eq!(restarts.after_exit(hour, hour, false), AfterExit::Restart);
        let mut pauses = Vec::new();
        for _ in 1..MAX_RAPID_EXITS {
            match restarts.after_exit(SHORT, LATER, false) {
                AfterExit::RestartAfter(pause) => pauses.push(pause.as_secs()),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(pauses[..8], [1, 2, 4, 8, 16, 32, 60, 60]);
        assert!(pauses.iter().all(|&p| p <= BACKOFF_CAP.as_secs()));
        assert_eq!(
            restarts.after_exit(SHORT, LATER, false),
            AfterExit::GiveUpRapid
        );
        assert_eq!(restarts.unstable, 0);
    }

    #[test]
    fn a_run_of_one_second_or_more_ends_the_row_of_rapid_exits() {
        let mut restarts = Restarts::default();
        for _ in 0..3 {
            restarts.after_exit(SHORT, LATER, false);
        }
        assert_eq!(restarts.rapid, 3);
        assert_eq!(
            restarts.after_exit(MIN_UPTIME, LATER, false),
            AfterExit::Restart
        );
        assert_eq!(restarts.rapid, 0);
        let first = restarts.after_exit(SHORT, LATER, false);
        assert_eq!(first, AfterExit::RestartAfter(BACKOFF_FIRST));
    }

    #[test]
    fn the_first_windows_rapid_exits_restart_at_once_and_count_in_the_row() {
        let mut restarts = Restarts::default();
        for _ in 1..MAX_UNSTABLE_RESTARTS {
            assert_eq!(restarts.after_exit(SHORT, SOON, false), AfterExit::Restart);
        }
        assert_eq!(restarts.rapid, MAX_UNSTABLE_RESTARTS - 1);
        let next = restarts.after_exit(SHORT, LATER, false);
        assert_eq!(next, AfterExit::RestartAfter(Duration::from_secs(16)));
    }

    #[test]
    fn a_failed_start_counts_as_a_rapid_exit_and_always_waits() {
        let mut restarts = Restarts::default();
        assert_eq!(
            restarts.after_failed_start(SOON),
            AfterExit::RestartAfter(BACKOFF_FIRST)
        );
        assert_eq!((restarts.rapid, restarts.unstable), (1, 1));
        assert_eq!(
            restarts.after_failed_start(LATER),
            AfterExit::RestartAfter(BACKOFF_FIRST * 2)
        );
        for _ in 2..MAX_RAPID_EXITS - 1 {
            restarts.after_failed_start(LATER);
        }
        assert_eq!(restarts.after_failed_start(LATER), AfterExit::GiveUpRapid);
    }

    #[test]
    fn an_exit_that_was_asked_for_stops_whatever_its_uptime() {
        let mut restarts = Restarts::default();
        assert_eq!(restarts.after_exit(SHORT, SOON, true), AfterExit::Stop);
        assert_eq!(restarts.after_exit(MIN_UPTIME, SOON, true), AfterExit::Stop);
        assert_eq!(restarts, Restarts::default());
    }
}
