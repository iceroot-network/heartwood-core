//! Block download timing: a fresh node syncs the chain of a finished run from genesis, and
//! the time it takes is recorded against the pacing the specification keeps (`wire.md`, Limits:
//! one `getBlocks` of up to 400 blocks per peer every 2 seconds, at most 10 chunks in parallel).
//! Built, not run.
//!
//! The run's forgers are stopped and its relays still serve the chain. The measured node's relay is
//! stopped, its data deleted (`devnet reset`; the signing record stays), and its relay started; the
//! tip is read once a second until it reaches the chain's end.

use super::api::{self, Api};
use super::driver::{Clock, Live, Shell};
use super::run::Res;
use crate::live_id::exec::Driver;

/// The pacing the specification keeps for block download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pacing {
    /// The most blocks one reply carries.
    pub chunk: u32,
    /// The seconds between two requests to one peer.
    pub interval_s: u32,
    /// The most chunks in flight at once.
    pub parallel: u32,
}

/// The block download pacing used by the timing test.
pub const SYNC_PACING: Pacing = Pacing {
    chunk: 400,
    interval_s: 2,
    parallel: 10,
};

/// The fewest seconds `blocks` can take with `peers` peers to ask: the requests needed, spread
/// over the peers (at most `parallel` at once), one round of requests per interval.
pub fn lower_bound_seconds(blocks: u32, peers: u32, pacing: Pacing) -> f64 {
    let requests = blocks.div_ceil(pacing.chunk).max(1);
    let lanes = peers.clamp(1, pacing.parallel);
    f64::from(requests.div_ceil(lanes) * pacing.interval_s)
}

/// The seconds a measurement may take before it fails: ten times the lower bound and a minute for
/// the node to start (PROVISIONAL).
pub fn allowance_seconds(blocks: u32, peers: u32, pacing: Pacing) -> f64 {
    10.0 * lower_bound_seconds(blocks, peers, pacing) + 60.0
}

/// What a measurement saw.
#[derive(Debug, Clone, PartialEq)]
pub struct Measurement {
    /// The node.
    pub node: u32,
    /// The height it had to reach.
    pub target: u32,
    /// The seconds from the start of its relay to the target, or to the end of the wait.
    pub seconds: f64,
    /// Whether it reached the target.
    pub reached: bool,
    /// The `(seconds, height)` points read.
    pub samples: Vec<(f64, u32)>,
}

impl Measurement {
    /// The blocks per second over the whole sync.
    pub fn rate(&self) -> f64 {
        if self.seconds > 0.0 {
            f64::from(self.target) / self.seconds
        } else {
            0.0
        }
    }
}

/// The record lines of a measurement, and whether it passes: the node reached the target within
/// the allowance.
pub fn judge(m: &Measurement, peers: u32) -> (Vec<String>, bool) {
    let lower = lower_bound_seconds(m.target, peers, SYNC_PACING);
    let allowed = allowance_seconds(m.target, peers, SYNC_PACING);
    let pass = m.reached && m.seconds <= allowed;
    let lines = vec![
        format!(
            "sync node {}: {}",
            m.node,
            if pass { "pass" } else { "fail" }
        ),
        format!(
            "  blocks {} in {:.1} s ({:.2} blocks/s); reached the target: {}",
            m.target,
            m.seconds,
            m.rate(),
            m.reached
        ),
        format!(
            "  Sync pacing {} blocks per request, {} s between requests, {} in parallel: lower bound {lower:.0} s with {peers} peers, allowance {allowed:.0} s",
            SYNC_PACING.chunk, SYNC_PACING.interval_s, SYNC_PACING.parallel
        ),
    ];
    (lines, pass)
}

/// Sync node `node` from genesis against the chain of the run in `live`, whose forgers are
/// stopped. `timeout_s` bounds the wait.
pub fn measure<S: Shell, A: Api, C: Clock>(
    live: &mut Live<S, A, C>,
    node: u32,
    target: u32,
    timeout_s: u64,
) -> Res<Measurement> {
    let n = node.to_string();
    live.devnet(&["stop-node", &n, "--role", "relay"])?;
    live.devnet(&["reset", &n])?;
    let started = live.now_ms();
    live.devnet(&["start-node", &n, "--role", "relay"])?;
    let mut samples = Vec::new();
    let mut reached = false;
    let mut seconds;
    loop {
        seconds = (live.now_ms() - started) as f64 / 1_000.0;
        if let Ok(tip) = api::tip(&live.api, node, &live.network) {
            samples.push((seconds, tip.height));
            if tip.height >= target {
                reached = true;
                break;
            }
        }
        if seconds > timeout_s as f64 {
            break;
        }
        live.pause(1_000);
    }
    Ok(Measurement {
        node,
        target,
        seconds,
        reached,
        samples,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pacing_gives_the_fewest_seconds() {
        // 159 blocks are one request: one interval whatever the peers.
        assert_eq!(lower_bound_seconds(159, 4, SYNC_PACING), 2.0);
        assert_eq!(lower_bound_seconds(400, 1, SYNC_PACING), 2.0);
        assert_eq!(lower_bound_seconds(401, 1, SYNC_PACING), 4.0);
        assert_eq!(lower_bound_seconds(4000, 2, SYNC_PACING), 10.0);
        assert_eq!(lower_bound_seconds(4000, 40, SYNC_PACING), 2.0);
        assert_eq!(allowance_seconds(159, 4, SYNC_PACING), 80.0);
    }

    #[test]
    fn a_measurement_passes_when_it_reached_the_target_within_the_allowance() {
        let m = Measurement {
            node: 4,
            target: 159,
            seconds: 41.5,
            reached: true,
            samples: vec![(1.0, 0), (41.5, 159)],
        };
        let (lines, pass) = judge(&m, 4);
        assert!(pass);
        assert!(
            lines[0].ends_with("pass") && lines[1].contains("159 in 41.5 s (3.83 blocks/s)"),
            "{lines:?}"
        );
        assert!(
            !judge(
                &Measurement {
                    reached: false,
                    ..m.clone()
                },
                4
            )
            .1
        );
        assert!(!judge(&Measurement { seconds: 81.0, ..m }, 4).1);
    }
}
