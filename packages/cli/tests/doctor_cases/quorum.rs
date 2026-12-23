//! The cases of the quorum checks: each names the check, the view, the options and the findings it
//! must give. The registry walk requires a case for each status a built check declares.

use std::net::IpAddr;

use heartwood_cli::Role;
use heartwood_cli::doctor::DoctorOptions;
use heartwood_cli::doctor::report::{Basis, Status};
use heartwood_cli::doctor::seams::{RoleState, Subject};
use heartwood_cli::doctor::sources::logs::LineKind;
use heartwood_cli::doctor::sources::procfs::{SocketRow, TcpState};
use heartwood_cli::doctor::view::{Reason, RolePresence, Source};
use heartwood_kernel::log::Level;

use super::Case;
use super::forger::linked;
use super::slots::{
    ADDRESS, absent, addr, at, case, forger, hex_id, log, name_id, process, run, unknown, view,
    with_log,
};
use crate::doctor_support::FakeView;

const F: Subject = Subject::Forger;
const R: Subject = Subject::Relay;

/// A line inside the slot `back` slots ago.
fn inside(back: i64, kind: LineKind) -> (i64, LineKind) {
    (at(back) + 1_000, kind)
}

fn forged(back: i64) -> (i64, LineKind) {
    let kind = LineKind::Forged {
        name: name_id(ADDRESS),
        block_id: hex_id(9),
        height: 9_000,
    };
    inside(back, kind)
}

fn refused(back: i64) -> (i64, LineKind) {
    inside(back, LineKind::QuorumRefused)
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// A forger linked on loopback whose relay's log holds its status lines ([`super::reach`]).
fn reached(warned: bool, cleared: bool) -> FakeView {
    let mut view = linked(with_log(Vec::new()), &["127.0.0.1:6002"]);
    let lines = super::reach(at(100), warned, cleared);
    view.logs.insert(Role::Relay, Ok(log(Role::Relay, lines)));
    view
}

/// "A new attestation session from A replaces the session from B", for each pair.
fn sessions(pairs: &[(&str, &str)], starts: usize) -> FakeView {
    let started = (0..starts).map(|n| (at(300) + n as i64, LineKind::ForgerStarted));
    let mut view = linked(with_log(started.collect()), &["127.0.0.1:6002"]);
    let replaced = pairs.iter().zip(1..).map(|((new, old), n)| {
        let kind = LineKind::AttestationSessionReplaced {
            new: ip(new),
            old: ip(old),
        };
        (at(200) + n, kind)
    });
    view.logs
        .insert(Role::Relay, Ok(log(Role::Relay, replaced.collect())));
    view
}

/// Connections from `remotes` to the relay's P2P port, added to the socket table.
fn connected(mut view: FakeView, remotes: &[&str]) -> FakeView {
    if let Ok(rows) = &mut view.sockets {
        rows.extend(remotes.iter().zip(50..).map(|(remote, inode)| SocketRow {
            local: addr("127.0.0.1:6002"),
            remote: addr(remote),
            state: TcpState::Established,
            uid: 1000,
            inode,
        }));
    }
    view
}

const TURNS: [(&str, &str); 2] = [("127.0.0.2", "127.0.0.3"), ("127.0.0.3", "127.0.0.2")];

/// Every case of the area.
pub fn cases() -> Vec<Case> {
    let check = "quorum.forging-allowed";
    // The refusal is a debug line: a log kept at info shows none, so no refusal there is no pass.
    let mut hidden = view();
    let mut level = log(Role::Forger, vec![forged(10)]);
    level.file_level = Some(Level::Info);
    hidden.logs.insert(Role::Forger, Ok(level));
    let mut cases = vec![
        absent("forging: no forger on this host", check),
        case(
            "forging: no refusal",
            check,
            with_log(vec![forged(63), forged(10)]),
            &[(F, Status::Pass, "none")],
        ),
        case(
            "forging: one refusal",
            check,
            with_log(vec![refused(63), forged(10)]),
            &[(F, Status::Warn, "quorum")],
        ),
        case(
            "forging: refusals, not at the last 2 slots",
            check,
            with_log(vec![refused(116), refused(63), forged(10)]),
            &[(F, Status::Warn, "quorum")],
        ),
        case(
            "forging: refusals at our last 2 slots",
            check,
            with_log(vec![forged(116), refused(63), refused(10)]),
            &[(F, Status::Fail, "quorum")],
        ),
        case(
            "forging: heights out of sync",
            check,
            with_log(vec![inside(
                10,
                LineKind::HeightsOutOfSync {
                    ours: 9,
                    theirs: 10,
                },
            )]),
            &[(F, Status::Warn, "out-of-sync")],
        ),
        case(
            "forging: the log level hides the refusal lines",
            check,
            hidden,
            &[(F, Status::Unknown, "unknown")],
        ),
    ];
    for (name, events, status, key) in [
        (
            "forging: nothing logged, the forger does not run",
            Vec::new(),
            Status::Unknown,
            "unknown",
        ),
        (
            "forging: a refusal logged before the forger stopped",
            vec![refused(63)],
            Status::Warn,
            "quorum",
        ),
    ] {
        let mut stopped = with_log(events);
        let facts = process(RoleState::Stopped, at(400));
        stopped.processes.insert(Role::Forger, Ok(facts));
        cases.push(case(name, check, stopped, &[(F, status, key)]));
    }

    // quorum.attestation
    let check = "quorum.attestation";
    let remote = remote_view();
    let not_attesting = LineKind::NotAttesting { far_slot: true };
    let mut stopped = view();
    stopped.role_inodes.insert(
        Role::Forger,
        Err(unknown(Source::Sockets, Reason::NotRunning)),
    );
    cases.extend([
        absent("attestation: no forger on this host", check),
        case(
            "attestation: linked on loopback",
            check,
            linked(view(), &["127.0.0.1:6002"]),
            &[(F, Status::Pass, "attested")],
        ),
        case(
            "attestation: linked to another host's relay",
            check,
            remote,
            &[(F, Status::Pass, "attested")],
        ),
        case(
            "attestation: no link",
            check,
            linked(view(), &[]),
            &[(F, Status::Fail, "no-link")],
        ),
        case(
            "attestation: linked to another host's relay, no relay on this host",
            check,
            forger_only(remote_view()),
            &[(F, Status::Pass, "attested")],
        ),
        case(
            "attestation: the socket table hidden from this user, refusals in the log",
            check,
            {
                let mut hidden = with_log(vec![(at(40), not_attesting.clone())]);
                hidden.sockets = Err(unknown(Source::Sockets, Reason::Denied));
                hidden
            },
            &[(F, Status::Warn, "not-attesting")],
        ),
        case(
            "attestation: no link, no relay on this host",
            check,
            forger_only(linked(view(), &[])),
            &[(F, Status::Fail, "no-link")],
        ),
        case(
            "attestation: not attesting",
            check,
            linked(with_log(vec![(at(40), not_attesting)]), &["127.0.0.1:6002"]),
            &[(F, Status::Warn, "not-attesting")],
        ),
        case(
            "attestation: an attestation not signed, as the forger writes it",
            check,
            {
                let line = "Attestation for round 120 not signed: round 120 is not the forger's round 118, the one before it or the one after it";
                let kinds = super::classified(Role::Forger, Level::Warning, &[line]);
                let events = kinds.into_iter().map(|kind| (at(40), kind)).collect();
                linked(with_log(events), &["127.0.0.1:6002"])
            },
            &[(F, Status::Warn, "not-attesting")],
        ),
        case(
            "attestation: the relay warns that no peer asks for its status",
            check,
            reached(true, false),
            &[(R, Status::Warn, "unreached")],
        ),
        case(
            "attestation: a peer asked again after the warning",
            check,
            reached(true, true),
            &[(F, Status::Pass, "attested")],
        ),
        case(
            "attestation: neither status line",
            check,
            reached(false, false),
            &[(F, Status::Pass, "attested")],
        ),
        case(
            "attestation: one replacement per start",
            check,
            sessions(&[("127.0.0.2", "127.0.0.1")], 1),
            &[(F, Status::Pass, "attested")],
        ),
        case(
            "attestation: more replacements than starts",
            check,
            sessions(&[("127.0.0.2", "127.0.0.1"), ("127.0.0.3", "127.0.0.2")], 1),
            &[(R, Status::Warn, "replaced")],
        ),
        case(
            "attestation: taking turns, logged only",
            check,
            sessions(&TURNS, 0),
            &[(R, Status::Warn, "alternating-logged")],
        ),
        case(
            "attestation: taking turns, one of them connected",
            check,
            connected(sessions(&TURNS, 0), &["127.0.0.2:50100"]),
            &[(R, Status::Warn, "alternating-logged")],
        ),
        case(
            "attestation: taking turns, both connected",
            check,
            connected(sessions(&TURNS, 0), &["127.0.0.2:50100", "127.0.0.3:50200"]),
            &[(R, Status::Fail, "alternating")],
        ),
        case(
            "attestation: the forger does not run",
            check,
            stopped,
            &[(F, Status::Unknown, "unknown")],
        ),
        case(
            "reach: in a later release",
            "quorum.reach",
            view(),
            &[(R, Status::Skipped, "skipped-release")],
        ),
    ]);
    cases
}

/// A forger linked to a relay on another host.
fn remote_view() -> FakeView {
    let mut remote = view();
    remote.forger_config = Ok(forger(&["203.0.113.7:6002", "127.0.0.1:6002"]));
    linked(remote, &["203.0.113.7:6002"])
}

/// The view with only a forger on this host: no relay runs here, so it has no relay log.
fn forger_only(mut view: FakeView) -> FakeView {
    view.roles_present = Ok(RolePresence {
        indexer: false,
        relay: false,
        forger: true,
    });
    view.logs
        .insert(Role::Relay, Err(unknown(Source::RelayLog, Reason::Missing)));
    view
}

#[test]
fn attestation_keeps_its_link_findings_when_a_log_cannot_be_read() {
    let options = DoctorOptions::default();
    let statuses = |view: &FakeView| -> Vec<(Status, String)> {
        run("quorum.attestation", view, &options)
            .iter()
            .map(|f| (f.status, f.advice.key.to_string()))
            .collect()
    };
    let fail = vec![(Status::Fail, "no-link".to_string())];
    // No relay on this host: its log is not needed.
    assert_eq!(statuses(&forger_only(linked(view(), &[]))), fail);
    // A relay here whose log cannot be read, or a forger log that cannot be read, leaves the
    // findings from the socket table.
    for (role, source) in [
        (Role::Relay, Source::RelayLog),
        (Role::Forger, Source::ForgerLog),
    ] {
        let denied = || Err(unknown(source, Reason::Denied));
        let mut none = linked(view(), &[]);
        none.logs.insert(role, denied());
        assert_eq!(statuses(&none), fail, "{role:?}");
    }
}

#[test]
fn sessions_taking_turns_are_a_warn_on_the_log_until_the_socket_table_shows_both_forgers() {
    let options = DoctorOptions::default();
    let logged = run("quorum.attestation", &sessions(&TURNS, 0), &options);
    let relay: Vec<_> = logged.iter().filter(|f| f.subject == R).collect();
    assert_eq!(relay.len(), 1);
    assert_eq!(
        (relay[0].status, relay[0].basis),
        (Status::Warn, Basis::Log)
    );
    let both = connected(sessions(&TURNS, 0), &["127.0.0.2:50100", "127.0.0.3:50200"]);
    let confirmed = run("quorum.attestation", &both, &options);
    let relay: Vec<_> = confirmed.iter().filter(|f| f.subject == R).collect();
    assert_eq!(relay.len(), 1);
    assert_eq!(
        (relay[0].status, relay[0].basis),
        (Status::Fail, Basis::Socket)
    );
    // A peer's connections from other hosts confirm nothing.
    let public = connected(
        sessions(&TURNS, 0),
        &["198.51.100.2:50100", "198.51.100.3:50200"],
    );
    let findings = run("quorum.attestation", &public, &options);
    assert!(
        findings.iter().all(|f| f.status != Status::Fail),
        "{findings:#?}"
    );
}

#[test]
fn attestation_requires_both_logs_but_allows_hidden_info() {
    let options = DoctorOptions::default();
    for role in Role::SPLIT {
        let mut view = linked(view(), &["127.0.0.1:6002"]);
        let source = if role == Role::Relay {
            Source::RelayLog
        } else {
            Source::ForgerLog
        };
        view.logs.insert(role, Err(unknown(source, Reason::Denied)));
        let findings = run("quorum.attestation", &view, &options);
        assert_eq!(findings[0].status, Status::Unknown, "{role:?}");
    }
    let mut view = linked(view(), &["127.0.0.1:6002"]);
    for role in Role::SPLIT {
        let mut window = log(role, Vec::new());
        window.file_level = Some(Level::Warning);
        view.logs.insert(role, Ok(window));
    }
    assert_eq!(
        run("quorum.attestation", &view, &options)[0].status,
        Status::Pass
    );
}

#[test]
fn a_forger_the_relay_refuses_at_every_slot_is_never_a_pass() {
    let options = DoctorOptions::default();
    let every = with_log(vec![refused(30), refused(20), refused(10)]);
    let found = run("quorum.forging-allowed", &every, &options);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(
        (found[0].status, found[0].advice.key),
        (Status::Fail, "quorum")
    );
    // The refusal is a debug line: at the info level the log shows none, and no refusal there is
    // not a pass.
    let mut quiet = view();
    let mut info = log(Role::Forger, vec![forged(10)]);
    info.file_level = Some(Level::Info);
    quiet.logs.insert(Role::Forger, Ok(info));
    let found = run("quorum.forging-allowed", &quiet, &options);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].status, Status::Unknown);
}
