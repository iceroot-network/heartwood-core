//! The checks' case tables, one file per area. A case runs one check over a [`FakeView`] with
//! options and names the findings it must give: subject, status and advice key. Every finding the
//! check gives must have a status its registry entry declares.

#![allow(dead_code, reason = "each test file uses part of the cases")]

use heartwood_cli::Role;
use heartwood_cli::doctor::DoctorOptions;
use heartwood_cli::doctor::report::Status;
use heartwood_cli::doctor::seams::Subject;
use heartwood_cli::doctor::sources::logs::LineKind;
use heartwood_cli::doctor::sources::patterns::classify;
use heartwood_kernel::log::Level;

use crate::doctor_support::FakeView;

pub mod clock;
pub mod config;
pub mod disk;
pub mod forger;
pub mod host;
pub mod net;
pub mod onboarding;
pub mod peers;
pub mod process;
pub mod quorum;
pub mod slots;
pub mod sync;
pub mod version;

/// The kinds the reader makes of `lines`, as `role` writes them at `level`: the lines of the node's
/// own log calls, so that a case reads what the node writes (a line the reader does not know is
/// left out).
pub fn classified(role: Role, level: Level, lines: &[&str]) -> Vec<LineKind> {
    let kinds = lines.iter().filter_map(|line| classify(role, level, line));
    kinds.collect()
}

/// The relay's warning that no peer has asked for its status, as the node writes it.
pub const UNASKED: &str = "No peer has asked this relay for its status for 25 minutes, so the attestations of its 2 linked validators reach no other node: other relays count them offline and refuse their revokes as validator_offline. Make the relay's P2P port reachable so that other nodes hold it as a peer, or list a reachable relay first in the forgers' relays, which also moves their block calls to it (docs/operating.md, section 15)";
/// The relay's line when a peer asks again, as the node writes it.
pub const ASKED: &str = "A peer asked this relay for its status again: attestations leave it again";

/// The relay's status lines from `from` on, a second apart: the warning, then (when `cleared`)
/// the line that a peer asked again; neither when not `warned`.
pub fn reach(from: i64, warned: bool, cleared: bool) -> Vec<(i64, LineKind)> {
    let mut kinds = Vec::new();
    if warned {
        kinds.extend(classified(Role::Relay, Level::Warning, &[UNASKED]));
    }
    if cleared {
        kinds.extend(classified(Role::Relay, Level::Info, &[ASKED]));
    }
    (kinds.into_iter().zip(0..))
        .map(|(kind, n)| (from + n * 1_000, kind))
        .collect()
}

/// One finding a case requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expect {
    /// What it is about.
    pub subject: Subject,
    /// Its status.
    pub status: Status,
    /// Its advice key.
    pub advice: &'static str,
}

/// One case of one check.
pub struct Case {
    /// The case's name.
    pub name: &'static str,
    /// The check's id.
    pub check: &'static str,
    /// The view it runs over.
    pub view: FakeView,
    /// The run's options.
    pub options: DoctorOptions,
    /// The findings it must give (it may give more).
    pub expect: Vec<Expect>,
}

/// Every case of every area.
pub fn all() -> Vec<Case> {
    [
        process::cases(),
        peers::cases(),
        sync::cases(),
        slots::cases(),
        forger::cases(),
        quorum::cases(),
        net::cases(),
        clock::cases(),
        disk::cases(),
        config::cases(),
        version::cases(),
        host::cases(),
        onboarding::cases(),
    ]
    .into_iter()
    .flatten()
    .collect()
}
