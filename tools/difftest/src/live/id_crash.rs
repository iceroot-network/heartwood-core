//! The crash test of the ID chain: the relay of one node is killed with SIGKILL at seeded moments
//! while it syncs the chain of a finished run from genesis, and started again. Every restart must
//! restore a committed tip (not below the block before the one in flight, not above the last block
//! applied) whose digest equals the continuous line of an uninterrupted node at that height.
//! Built, not run.
//!
//! A start that reached the chain's end is followed by a new store (the node is reset), so the
//! kills keep falling in the middle of a sync. After the planned kills one last start runs to the
//! end without a kill.

use std::collections::BTreeMap;

use super::api::{self, Api};
use super::digest::{DigestLine, NodeDigests, final_chain};
use super::driver::{Clock, Live, Shell};
use super::exec::Driver;
use super::run::Res;

/// The shortest and longest wait between a start and its kill, in milliseconds.
pub const DELAY_RANGE_MS: (u64, u64) = (1_000, 15_000);

/// The seeded delays of `kills` kills (a xorshift64* stream, so a run repeats exactly).
pub fn plan(kills: u32, seed: u64) -> Vec<u64> {
    let mut x = seed.max(1);
    let (lo, hi) = DELAY_RANGE_MS;
    (0..kills)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            lo + x.wrapping_mul(0x2545_F491_4F6C_DD1D) % (hi - lo + 1)
        })
        .collect()
}

/// The verdict on one kill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillVerdict {
    /// The kill, from 1.
    pub kill: u32,
    /// Whether the restart restored a committed tip with the reference digest.
    pub ok: bool,
    /// What was found.
    pub detail: String,
}

/// Judge the starts of `node` from `first_start` on: start `first_start + j` is killed, and start
/// `first_start + j + 1` is the restart that kill `j + 1` is judged by. `reference` is an
/// uninterrupted node's digest lines; `target` is the chain's end height.
pub fn judge_kills(
    node: &NodeDigests,
    reference: &NodeDigests,
    first_start: u32,
    kills: u32,
    target: u32,
) -> Vec<KillVerdict> {
    let by_start =
        |s: u32| -> Vec<&DigestLine> { node.lines.iter().filter(|l| l.start == s).collect() };
    let reference = final_chain(reference);
    (0..kills)
        .map(|j| {
            let kill = j + 1;
            let (killed, next) = (by_start(first_start + j), by_start(first_start + j + 1));
            let last = killed
                .iter()
                .filter(|l| l.is_applied())
                .map(|l| l.height)
                .max()
                .unwrap_or(1);
            let verdict = |ok: bool, detail: String| KillVerdict { kill, ok, detail };
            let Some(open) = next.first() else {
                return verdict(
                    false,
                    format!("start {} wrote no line", first_start + j + 1),
                );
            };
            if open.step == "genesis" {
                return if last >= target {
                    verdict(
                        true,
                        "a new store after a start that reached the end".to_owned(),
                    )
                } else {
                    verdict(
                        false,
                        format!("restarted from genesis after reaching only height {last}"),
                    )
                };
            }
            if open.step != "restart" {
                return verdict(false, format!("the restart opens with {:?}", open.step));
            }
            if open.height + 1 < last || open.height > last {
                return verdict(
                    false,
                    format!(
                        "restored height {} where the last block applied was {last}",
                        open.height
                    ),
                );
            }
            match reference.get(&open.height) {
                Some(r) if r.csd != open.csd => verdict(
                    false,
                    format!(
                        "the digest at height {} differs from the reference's",
                        open.height
                    ),
                ),
                Some(_) => verdict(true, format!("restored height {} of {last}", open.height)),
                None if open.height < 2 => {
                    verdict(true, format!("restored height {}", open.height))
                }
                None => verdict(
                    false,
                    format!("the reference has no line at height {}", open.height),
                ),
            }
        })
        .collect()
}

/// The record lines of a crash test, and whether every kill passed.
pub fn summary(verdicts: &[KillVerdict], planned: u32) -> (Vec<String>, bool) {
    let good = verdicts.iter().filter(|v| v.ok).count();
    let pass = good == verdicts.len() && verdicts.len() == usize::try_from(planned).unwrap_or(0);
    let mut lines = vec![format!(
        "crash test: {} of {planned} kills recover to a committed tip with the replay digest ({})",
        good,
        if pass { "pass" } else { "fail" }
    )];
    lines.extend(
        verdicts
            .iter()
            .filter(|v| !v.ok)
            .map(|v| format!("  kill {}: {}", v.kill, v.detail)),
    );
    (lines, pass)
}

/// What the kills did, as the driver saw it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Killed {
    /// The kills made.
    pub kills: u32,
    /// The starts that reached the end before their kill.
    pub reached_end: u32,
    /// Whether the last start, with no kill, reached the end.
    pub final_reached: bool,
}

/// Run `kills` kills on node `node` against the chain of the run in `live` (forgers stopped).
pub fn run_kills<S: Shell, A: Api, C: Clock>(
    live: &mut Live<S, A, C>,
    node: u32,
    target: u32,
    kills: u32,
    seed: u64,
    final_timeout_s: u64,
) -> Res<Killed> {
    let n = node.to_string();
    let mut out = Killed::default();
    let mut fresh = true;
    live.devnet(&["stop-node", &n, "--role", "relay"])?;
    for delay in plan(kills, seed) {
        if fresh {
            live.devnet(&["reset", &n])?;
        }
        live.devnet(&["start-node", &n, "--role", "relay"])?;
        let started = live.now_ms();
        let mut reached = false;
        while u64::try_from(live.now_ms() - started).unwrap_or(0) < delay {
            if api::tip(&live.api, node, &live.network).is_ok_and(|t| t.height >= target) {
                reached = true;
                break;
            }
            live.pause(500);
        }
        live.devnet(&["stop-node", &n, "--role", "relay", "--kill"])?;
        out.kills += 1;
        out.reached_end += u32::from(reached);
        // A store that holds the whole chain is replaced, so that the next kill falls in a sync.
        fresh = reached;
    }
    live.devnet(&["start-node", &n, "--role", "relay"])?;
    let started = live.now_ms();
    while u64::try_from(live.now_ms() - started).unwrap_or(0) < final_timeout_s * 1_000 {
        if api::tip(&live.api, node, &live.network).is_ok_and(|t| t.height >= target) {
            out.final_reached = true;
            break;
        }
        live.pause(1_000);
    }
    Ok(out)
}

/// The start numbers of the digest files of `node`, to find where a test's starts begin.
pub fn starts(node: &NodeDigests) -> BTreeMap<u32, usize> {
    let mut out = BTreeMap::new();
    for l in &node.lines {
        *out.entry(l.start).or_default() += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(start: u32, step: &str, h: u32, csd: &str) -> DigestLine {
        DigestLine {
            start,
            line: 1,
            step: step.into(),
            height: h,
            id: format!("i{h}"),
            csd: csd.into(),
            chain: "c".into(),
            issued: None,
            burned: None,
            hosted: None,
        }
    }

    fn reference(top: u32) -> NodeDigests {
        NodeDigests {
            node: 1,
            lines: (2..=top)
                .map(|h| line(1, "apply", h, &format!("d{h}")))
                .collect(),
            torn: Vec::new(),
        }
    }

    #[test]
    fn the_plan_is_seeded_and_inside_its_range() {
        let a = plan(100, 7);
        assert_eq!(a, plan(100, 7));
        assert_ne!(a, plan(100, 8));
        assert_eq!(a.len(), 100);
        assert!(
            a.iter()
                .all(|d| (DELAY_RANGE_MS.0..=DELAY_RANGE_MS.1).contains(d))
        );
        assert!(
            a.iter().collect::<std::collections::BTreeSet<_>>().len() > 50,
            "the delays vary"
        );
    }

    #[test]
    fn a_restart_at_or_one_below_the_last_applied_block_with_the_reference_digest_passes() {
        let node = NodeDigests {
            node: 4,
            torn: Vec::new(),
            lines: vec![
                line(1, "apply", 2, "d2"),
                line(1, "apply", 3, "d3"),
                line(1, "apply", 4, "d4"),
                line(2, "restart", 3, "d3"),
                line(2, "apply", 4, "d4"),
                line(2, "apply", 5, "d5"),
                line(3, "restart", 5, "d5"),
            ],
        };
        let v = judge_kills(&node, &reference(10), 1, 2, 10);
        assert!(v.iter().all(|k| k.ok), "{v:?}");
    }

    #[test]
    fn a_restart_below_the_block_before_the_one_in_flight_above_the_last_or_off_the_digest_fails() {
        let base = vec![
            line(1, "apply", 2, "d2"),
            line(1, "apply", 3, "d3"),
            line(1, "apply", 4, "d4"),
        ];
        let judge = |open: DigestLine| {
            let mut lines = base.clone();
            lines.push(open);
            judge_kills(
                &NodeDigests {
                    node: 4,
                    lines,
                    torn: Vec::new(),
                },
                &reference(10),
                1,
                1,
                10,
            )[0]
            .clone()
        };
        assert!(!judge(line(2, "restart", 2, "d2")).ok, "lost two blocks");
        assert!(
            !judge(line(2, "restart", 5, "d5")).ok,
            "above the last applied"
        );
        let bad = judge(line(2, "restart", 4, "dX"));
        assert!(!bad.ok && bad.detail.contains("differs"), "{bad:?}");
        assert!(!judge(line(2, "apply", 5, "d5")).ok, "no restored state");
    }

    #[test]
    fn a_new_store_is_right_only_after_a_start_that_reached_the_end() {
        let mut lines: Vec<DigestLine> = (2..=10)
            .map(|h| line(1, "apply", h, &format!("d{h}")))
            .collect();
        lines.push(line(2, "genesis", 1, "g"));
        let node = NodeDigests {
            node: 4,
            lines,
            torn: Vec::new(),
        };
        assert!(judge_kills(&node, &reference(10), 1, 1, 10)[0].ok);
        assert!(!judge_kills(&node, &reference(10), 1, 1, 50)[0].ok);
    }

    #[test]
    fn the_summary_needs_every_planned_kill_judged_and_good() {
        let ok = |k| KillVerdict {
            kill: k,
            ok: true,
            detail: String::new(),
        };
        assert!(summary(&[ok(1), ok(2)], 2).1);
        assert!(!summary(&[ok(1)], 2).1);
        let (lines, pass) = summary(
            &[
                ok(1),
                KillVerdict {
                    kill: 2,
                    ok: false,
                    detail: "x".into(),
                },
            ],
            2,
        );
        assert!(!pass && lines[0].starts_with("crash test: 1 of 2") && lines[1] == "  kill 2: x");
    }
}
