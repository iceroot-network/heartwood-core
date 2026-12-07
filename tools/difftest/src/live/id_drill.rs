//! The conservation drill: a build of the node with a fault that miscredits one base unit at a
//! chosen height must stop every node at that block with the conservation message, and commit
//! nothing of it. Built, not run.
//!
//! The fault is a test-only switch of a build; this tree has none yet. The names below are
//! PROVISIONAL, the seam a fault build is asked to have: a cargo feature, and an environment
//! variable that gives the height. The judgement reads what the stopped nodes left: their log
//! lines (the marker read from the start of the message, anchored) and their digest lines.

use super::digest::NodeDigests;
use super::logs::{self, Line, Marker};

/// The seam a fault build must have (PROVISIONAL).
pub struct FaultSeam {
    /// The cargo feature of the fault build.
    pub feature: &'static str,
    /// The environment variable that gives the height of the miscredit.
    pub env_height: &'static str,
}

/// The seam this drill drives.
pub const SEAM: FaultSeam = FaultSeam {
    feature: "fault-miscredit",
    env_height: "HEARTWOOD_FAULT_MISCREDIT_HEIGHT",
};

/// The exit status of a node that stopped on the conservation rule (`EX_SOFTWARE`).
pub const EXIT_CODE: i32 = 70;

/// The height of the miscredit: well inside the first round, after the nodes have settled.
pub const DEFAULT_HEIGHT: u32 = 20;

/// The environment a fault build is started with.
pub fn fault_env(height: u32) -> Vec<(String, String)> {
    vec![(SEAM.env_height.to_owned(), height.to_string())]
}

/// The height a conservation message names: `conservation_violation at height H: ...`.
pub fn stop_height(message: &str) -> Option<u32> {
    message
        .strip_prefix(Marker::ConservationViolation.text())?
        .trim_start()
        .split(':')
        .next()?
        .trim()
        .parse()
        .ok()
}

/// What one node left.
pub struct Left<'a> {
    /// The node.
    pub node: u32,
    /// Its relay's log lines.
    pub lines: &'a [Line],
    /// Its digest lines.
    pub digests: &'a NodeDigests,
}

/// The problems of a drill with the miscredit at `height`: every node logged the conservation
/// message for that height, none logged it for another, and none applied a block above it.
pub fn judge(height: u32, nodes: &[Left<'_>]) -> Vec<String> {
    let mut problems = Vec::new();
    if nodes.is_empty() {
        return vec!["no node left anything to read".to_owned()];
    }
    for n in nodes {
        let stops: Vec<u32> = n
            .lines
            .iter()
            .filter(|l| logs::marker_of(&l.message) == Some(Marker::ConservationViolation))
            .filter_map(|l| stop_height(&l.message))
            .collect();
        match stops.as_slice() {
            [] => problems.push(format!(
                "node {} did not log the conservation message",
                n.node
            )),
            [h] if *h == height => {}
            other => problems.push(format!(
                "node {} logged the conservation message for heights {other:?}, not {height}",
                n.node
            )),
        }
        if let Some(l) = n
            .digests
            .lines
            .iter()
            .filter(|l| l.is_applied())
            .find(|l| l.height > height)
        {
            problems.push(format!(
                "node {} applied height {} after the stop at {height}",
                n.node, l.height
            ));
        }
        let at_height = n
            .digests
            .lines
            .iter()
            .filter(|l| l.is_applied() && l.height == height)
            .count();
        if at_height > 0
            && n.digests
                .lines
                .iter()
                .any(|l| l.start > 1 && l.is_applied() && l.height == height)
        {
            problems.push(format!(
                "node {} applied the miscredited block in a later start",
                n.node
            ));
        }
    }
    problems
}

/// The record lines of a drill.
pub fn summary(height: u32, problems: &[String], nodes: usize) -> (Vec<String>, bool) {
    let pass = problems.is_empty();
    let mut lines = vec![format!(
        "conservation drill at height {height}: {} ({nodes} nodes)",
        if pass { "pass" } else { "fail" }
    )];
    lines.extend(problems.iter().map(|p| format!("  {p}")));
    (lines, pass)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_id::digest::DigestLine;

    fn digests(top: u32) -> NodeDigests {
        let line = |h: u32| DigestLine {
            start: 1,
            line: h as usize,
            step: "apply".into(),
            height: h,
            id: "i".into(),
            csd: "c".into(),
            chain: "k".into(),
            issued: None,
            burned: None,
            hosted: None,
        };
        NodeDigests {
            node: 1,
            lines: (2..=top).map(line).collect(),
            torn: Vec::new(),
        }
    }

    fn log(height: u32) -> Vec<Line> {
        logs::lines_of(&format!(
            "[2026-11-01 10:00:00.000] ERROR: conservation_violation at height {height}: ROOT hosted 5 issued 6; stopping the node, nothing is committed\n"
        ))
    }

    #[test]
    fn the_height_is_read_from_the_start_of_the_message() {
        assert_eq!(
            stop_height("conservation_violation at height 20: ROOT; stopping the node"),
            Some(20)
        );
        assert_eq!(
            stop_height("peer said conservation_violation at height 20: x"),
            None
        );
        assert_eq!(stop_height("conservation_violation at height x: y"), None);
    }

    #[test]
    fn every_node_stopped_at_the_height_with_nothing_above_it_is_a_pass() {
        let (l, d) = (log(20), digests(19));
        let nodes: Vec<Left> = (1..=5)
            .map(|node| Left {
                node,
                lines: &l,
                digests: &d,
            })
            .collect();
        assert!(judge(20, &nodes).is_empty());
        assert!(summary(20, &[], 5).1);
    }

    #[test]
    fn a_node_that_did_not_stop_stopped_elsewhere_or_went_on_is_named() {
        let (ok, silent, other, far) = (log(20), Vec::new(), log(21), digests(25));
        let (d19, d20) = (digests(19), digests(20));
        let nodes = [
            Left {
                node: 1,
                lines: &ok,
                digests: &d19,
            },
            Left {
                node: 2,
                lines: &silent,
                digests: &d19,
            },
            Left {
                node: 3,
                lines: &other,
                digests: &d19,
            },
            Left {
                node: 4,
                lines: &ok,
                digests: &far,
            },
        ];
        let problems = judge(20, &nodes);
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(problems[0].contains("node 2 did not log"));
        assert!(problems[1].contains("node 3 logged") && problems[1].contains("[21]"));
        assert!(problems[2].contains("node 4 applied height 21"));
        let at = [Left {
            node: 1,
            lines: &ok,
            digests: &d20,
        }];
        assert!(
            judge(20, &at).is_empty(),
            "the digest line of the stopped block may be written before the check"
        );
        assert!(!summary(20, &problems, 4).1);
    }

    #[test]
    fn the_fault_environment_names_the_height() {
        assert_eq!(
            fault_env(20),
            vec![(
                "HEARTWOOD_FAULT_MISCREDIT_HEIGHT".to_owned(),
                "20".to_owned()
            )]
        );
        assert_eq!(EXIT_CODE, 70);
    }
}
