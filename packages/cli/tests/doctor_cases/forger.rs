//! The cases of the forger checks: each names the check, the view, the options and the findings it
//! must give. The registry walk requires a case for each status a built check declares.

use std::path::PathBuf;

use heartwood_cli::Role;
use heartwood_cli::doctor::DoctorOptions;
use heartwood_cli::doctor::docs::docs;
use heartwood_cli::doctor::report::{Basis, Status};
use heartwood_cli::doctor::seams::{FileFacts, FileKind, Meta, RoleState, Subject};
use heartwood_cli::doctor::sources::api::ApiSyncing;
use heartwood_cli::doctor::sources::fs::{SignedEntry, SigningRecordFacts};
use heartwood_cli::doctor::sources::logs::{CaptureWindow, LineKind, StartError};
use heartwood_cli::doctor::sources::procfs::{SocketRow, TcpState};
use heartwood_cli::doctor::view::{NodeFile, Reason, Source};
use heartwood_kernel::log::Level;

use super::Case;
use super::slots::{
    OURS, RUNNING, TIP, absent, addr, at, block_id, case, forger, key, name_id, process, run,
    unknown, view, with_log,
};
use crate::doctor_support::{FakeView, NOW_MS};

const F: Subject = Subject::Forger;
/// The slot the fakes' clock falls in.
const SLOT: i64 = (NOW_MS - super::slots::EPOCH_MS) / 8_000;

/// The view with the forger's sockets established to `remotes` (inodes 11 on).
pub fn linked(mut view: FakeView, remotes: &[&str]) -> FakeView {
    let rows = remotes.iter().zip(11..).map(|(remote, inode)| SocketRow {
        local: addr("127.0.0.1:41000"),
        remote: addr(remote),
        state: TcpState::Established,
        uid: 1000,
        inode,
    });
    view.sockets = Ok(rows.collect());
    view.role_inodes.insert(Role::Forger, Ok(vec![11, 12, 13]));
    view
}

fn hosts(list: &[&str]) -> FakeView {
    let mut view = view();
    view.forger_config = Ok(forger(list));
    view
}

fn history(events: Vec<(i64, LineKind)>) -> FakeView {
    linked(with_log(events), &["127.0.0.1:6002"])
}

/// A signing record of our key holding `slot` with block `id`.
pub fn record(slot: i64, id: String) -> SigningRecordFacts {
    SigningRecordFacts {
        known_format: true,
        genesis_hash: block_id(0xab),
        chain_id: Some(27_668),
        entries: vec![SignedEntry {
            key_id: key(1),
            height: TIP - 19,
            slot,
            block_id: id,
        }],
        key_mode: 0o600,
    }
}

fn meta(kind: FileKind, mode: u32) -> Meta {
    Meta {
        kind,
        mode,
        uid: 1000,
        gid: 1000,
        size: 512,
        dev: 1,
        ino: 7,
        nlink: 1,
        modified_ms: NOW_MS,
    }
}

/// A signing record of `mode` in a directory of `dir` (its key files' directory too), holding
/// `record`.
fn signed(mode: u32, dir: u32, record: SigningRecordFacts) -> FakeView {
    signed_in(mode, dir, Some(dir), record)
}

/// A signing record of `mode` in a directory of `dir`, its key files' directory of `keys` when
/// there is one, holding `record`.
fn signed_in(mode: u32, dir: u32, keys: Option<u32>, record: SigningRecordFacts) -> FakeView {
    let mut view = view();
    let facts = |kind, mode, path: &str| {
        Ok(Some(FileFacts {
            path: PathBuf::from(path),
            own: meta(kind, mode),
            target: None,
            link_target: None,
        }))
    };
    let file = "/nodes/node1/data/forger/signing-record.json";
    view.files
        .insert(NodeFile::SigningRecord, facts(FileKind::File, mode, file));
    let dir_path = "/nodes/node1/data/forger";
    view.files.insert(
        NodeFile::SigningRecordDir,
        facts(FileKind::Dir, dir, dir_path),
    );
    let keys_path = "/nodes/node1/data/forger/signing-record";
    let keys = keys.map_or(Ok(None), |keys| facts(FileKind::Dir, keys, keys_path));
    view.files.insert(NodeFile::SigningRecordKeys, keys);
    view.signing_record = Ok(Some(record));
    view
}

fn captured(errors: Vec<StartError>, state: RoleState) -> FakeView {
    let mut view = view();
    let capture = CaptureWindow {
        errors,
        other_lines: 0,
        excerpts: Vec::new(),
    };
    view.captures.insert(Role::Forger, Ok(capture));
    view.processes
        .insert(Role::Forger, Ok(process(state, NOW_MS - 60_000)));
    view
}

/// A forger in `state` after 4 restarts and 20 s run, whose signing record did not read at its
/// earlier starts, with a log of `kinds`.
fn forger_restarting(state: RoleState, kinds: Vec<LineKind>) -> FakeView {
    let mut view = captured(vec![StartError::SigningRecordInvalid], state);
    if let Some(Ok(facts)) = view.processes.get_mut(&Role::Forger) {
        facts.row.restarts = 4;
        facts.row.uptime = Some(std::time::Duration::from_secs(20));
    }
    let mut log = super::process::log(kinds);
    log.role = Role::Forger;
    view.logs.insert(Role::Forger, Ok(log));
    view
}

/// A running forger after 4 restarts and `seconds` run, whose log is written at level warning:
/// it holds no line of a good start, whether the start was good or not.
fn quiet_log(seconds: u64) -> FakeView {
    let mut view = forger_restarting(RUNNING, Vec::new());
    if let Some(Ok(facts)) = view.processes.get_mut(&Role::Forger) {
        facts.row.uptime = Some(std::time::Duration::from_secs(seconds));
    }
    if let Some(Ok(log)) = view.logs.get_mut(&Role::Forger) {
        log.file_level = Some(Level::Warning);
    }
    view
}

/// A forger in `state` whose error capture holds a line the doctor does not read.
fn unread_capture(state: RoleState) -> FakeView {
    let mut view = captured(Vec::new(), state);
    if let Some(Ok(capture)) = view.captures.get_mut(&Role::Forger) {
        capture.other_lines = 1;
    }
    view
}

/// Every case of the area.
pub fn cases() -> Vec<Case> {
    let two = ["127.0.0.1:6002", "127.0.0.2:6002"];
    let mut cases = vec![
        // forger.hosts
        absent("hosts: no forger on this host", "forger.hosts"),
        case(
            "hosts: two on loopback",
            "forger.hosts",
            hosts(&two),
            &[(F, Status::Pass, "pass")],
        ),
        case(
            "hosts: three",
            "forger.hosts",
            hosts(&["127.0.0.1:6002", "127.0.0.2:6002", "127.0.0.3:6002"]),
            &[(F, Status::Pass, "pass")],
        ),
        case(
            "hosts: a later relay on another host",
            "forger.hosts",
            hosts(&["127.0.0.1:6002", "203.0.113.5:6002"]),
            &[(F, Status::Pass, "pass-remote")],
        ),
        case(
            "hosts: a mapped loopback first",
            "forger.hosts",
            hosts(&["[::ffff:127.0.0.1]:6002", "[::1]:6002"]),
            &[(F, Status::Pass, "pass")],
        ),
        case(
            "hosts: one relay",
            "forger.hosts",
            hosts(&["127.0.0.1:6002"]),
            &[(F, Status::Warn, "one-relay")],
        ),
        case(
            "hosts: four relays",
            "forger.hosts",
            hosts(&[
                "127.0.0.1:6002",
                "127.0.0.2:6002",
                "127.0.0.3:6002",
                "127.0.0.4:6002",
            ]),
            &[(F, Status::Warn, "too-many")],
        ),
        case(
            "hosts: the first on another host",
            "forger.hosts",
            hosts(&["203.0.113.5:6002", "127.0.0.1:6002"]),
            &[(F, Status::Pass, "pass-remote")],
        ),
        // forger.link
        absent("link: no forger on this host", "forger.link"),
        case(
            "link: to the first relay",
            "forger.link",
            linked(view(), &["127.0.0.1:6002"]),
            &[(F, Status::Pass, "first")],
        ),
        case(
            "link: to the first relay, mapped",
            "forger.link",
            linked(view(), &["[::ffff:127.0.0.1]:6002"]),
            &[(F, Status::Pass, "first")],
        ),
        case(
            "link: failed over",
            "forger.link",
            linked(view(), &["127.0.0.2:6002"]),
            &[(F, Status::Warn, "failover")],
        ),
        case(
            "link: none",
            "forger.link",
            linked(view(), &["127.0.0.1:6003"]),
            &[(F, Status::Fail, "none")],
        ),
        // forger.link-history
        absent("history: no forger on this host", "forger.link-history"),
        case(
            "history: none",
            "forger.link-history",
            history(vec![(at(30), LineKind::NoLocalHosts)]),
            &[(F, Status::Pass, "none")],
        ),
        case(
            "history: waiting for a responsive host",
            "forger.link-history",
            history(vec![(NOW_MS - 1_200_000, LineKind::WaitingForHost)]),
            &[(F, Status::Warn, "failures")],
        ),
        case(
            "history: a broadcast failed",
            "forger.link-history",
            history(vec![(at(30), LineKind::BroadcastFailed)]),
            &[(F, Status::Fail, "broadcast")],
        ),
    ];
    let mut syncing = history(vec![(at(30), LineKind::WaitingForRelayReady)]);
    syncing.api_syncing = Ok(ApiSyncing {
        syncing: true,
        blocks: 900,
        height: TIP,
    });
    cases.push(case(
        "history: waiting while the relay syncs",
        "forger.link-history",
        syncing,
        &[(F, Status::Pass, "none")],
    ));
    let mut ready = history(vec![(at(30), LineKind::WaitingForRelayReady)]);
    ready.api_syncing = Ok(ApiSyncing {
        syncing: false,
        blocks: 0,
        height: TIP,
    });
    cases.push(case(
        "history: waiting for a synced relay",
        "forger.link-history",
        ready,
        &[(F, Status::Warn, "failures")],
    ));
    for (name, back, status, key) in [
        (
            "history: down, a failure 5 minutes ago",
            300_000,
            Status::Fail,
            "down",
        ),
        (
            "history: down, a failure just over 5 minutes ago",
            300_001,
            Status::Warn,
            "failures",
        ),
    ] {
        let failed = vec![(NOW_MS - back, LineKind::RelayRequestFailed)];
        let down = linked(with_log(failed), &[]);
        cases.push(case(name, "forger.link-history", down, &[(F, status, key)]));
    }
    let mut quiet = history(vec![(at(30), LineKind::WaitingForHost)]);
    let mut hidden = super::slots::log(Role::Forger, Vec::new());
    hidden.file_level = Some(Level::Error);
    quiet.logs.insert(Role::Forger, Ok(hidden));
    cases.push(case(
        "history: the log level hides warnings",
        "forger.link-history",
        quiet,
        &[(F, Status::Unknown, "unknown")],
    ));
    let mut warnings = history(Vec::new());
    let mut level = super::slots::log(Role::Forger, Vec::new());
    level.file_level = Some(Level::Warning);
    warnings.logs.insert(Role::Forger, Ok(level));
    cases.push(case(
        "history: the log level hides info lines",
        "forger.link-history",
        warnings,
        &[(F, Status::Unknown, "unknown")],
    ));
    for (name, events, status, key) in [
        (
            "history: nothing logged, the forger does not run",
            Vec::new(),
            Status::Unknown,
            "unknown",
        ),
        (
            "history: a failure logged before the forger stopped",
            vec![(NOW_MS - 1_200_000, LineKind::WaitingForHost)],
            Status::Warn,
            "failures",
        ),
    ] {
        let mut stopped = history(events);
        let facts = process(RoleState::Stopped, NOW_MS - 7_200_000);
        stopped.processes.insert(Role::Forger, Ok(facts));
        let expect = [(F, status, key)];
        cases.push(case(name, "forger.link-history", stopped, &expect));
    }

    let mut refused = view();
    let loader = unknown(Source::Config, Reason::KeysDirUnsafe);
    refused.forger_config = Err(loader);
    cases.push(case(
        "hosts: the configuration not loaded",
        "forger.hosts",
        refused,
        &[(F, Status::Unknown, "unknown")],
    ));
    let mut stopped = view();
    let not_running = unknown(Source::Sockets, Reason::NotRunning);
    stopped.role_inodes.insert(Role::Forger, Err(not_running));
    cases.push(case(
        "link: the forger does not run",
        "forger.link",
        stopped,
        &[(F, Status::Unknown, "unknown")],
    ));

    // forger.one-key-one-forger: the node writes no line for it, so the answer is unknown
    // whatever the log holds.
    cases.extend([
        absent(
            "one key: no forger on this host",
            "forger.one-key-one-forger",
        ),
        case(
            "one key: the node writes no line for it",
            "forger.one-key-one-forger",
            with_log(vec![]),
            &[(F, Status::Unknown, "unknown")],
        ),
    ]);

    // forger.signing-record
    let own = || record(SLOT - 20, block_id(1));
    let mut other_network = own();
    other_network.genesis_hash = block_id(0xcd);
    let mut unknown_format = own();
    unknown_format.known_format = false;
    let mut none = view();
    none.files.insert(NodeFile::SigningRecord, Ok(None));
    none.files.insert(NodeFile::SigningRecordKeys, Ok(None));
    // A configuration the loader refuses (writable by others): which record the chain keeps
    // cannot be told, so its absence is no pass.
    let mut unsafe_config = view();
    unsafe_config
        .files
        .insert(NodeFile::SigningRecord, Ok(None));
    unsafe_config
        .files
        .insert(NodeFile::SigningRecordKeys, Ok(None));
    unsafe_config.forger_config = Err(unknown(Source::Config, Reason::KeysDirUnsafe));
    // Key files without their marker: still a record.
    let mut keys_only = signed(0o600, 0o700, own());
    keys_only.files.insert(NodeFile::SigningRecord, Ok(None));
    let mut keys_only_wide = signed_in(0o600, 0o700, Some(0o755), own());
    keys_only_wide
        .files
        .insert(NodeFile::SigningRecord, Ok(None));
    let mut open_key = own();
    open_key.key_mode = 0o644;
    let mut unparsed = signed(0o600, 0o700, own());
    unparsed.signing_record = Err(unknown(Source::SigningRecord, Reason::Unparsed));
    let mut denied = view();
    denied.files.insert(
        NodeFile::SigningRecord,
        Err(unknown(Source::Files, Reason::Denied)),
    );
    cases.extend([
        absent("record: no forger on this host", "forger.signing-record"),
        case(
            "record: private, this network",
            "forger.signing-record",
            signed(0o600, 0o700, own()),
            &[(F, Status::Pass, "pass")],
        ),
        case(
            "record: read-only",
            "forger.signing-record",
            signed(0o400, 0o700, own()),
            &[(F, Status::Pass, "pass")],
        ),
        case(
            "record: none yet",
            "forger.signing-record",
            none,
            &[(F, Status::Pass, "absent")],
        ),
        case(
            "record: none, the configuration refused",
            "forger.signing-record",
            unsafe_config,
            &[(F, Status::Unknown, "unknown")],
        ),
        case(
            "record: group can read it",
            "forger.signing-record",
            signed(0o640, 0o700, own()),
            &[(F, Status::Fail, "wide-mode")],
        ),
        case(
            "record: others can enter its directory",
            "forger.signing-record",
            signed(0o600, 0o701, own()),
            &[(F, Status::Fail, "wide-mode")],
        ),
        case(
            "record: others can list its key files",
            "forger.signing-record",
            signed_in(0o600, 0o700, Some(0o705), own()),
            &[(F, Status::Fail, "wide-mode")],
        ),
        case(
            "record: key files without their marker, others can list them",
            "forger.signing-record",
            keys_only_wide,
            &[(F, Status::Fail, "wide-mode-keys")],
        ),
        case(
            "record: others can read a key file",
            "forger.signing-record",
            signed(0o600, 0o700, open_key),
            &[(F, Status::Fail, "wide-mode")],
        ),
        case(
            "record: the single file of an earlier version, no key files yet",
            "forger.signing-record",
            signed_in(0o600, 0o700, None, own()),
            &[(F, Status::Pass, "pass")],
        ),
        case(
            "record: key files without their marker",
            "forger.signing-record",
            keys_only,
            &[(F, Status::Pass, "pass")],
        ),
        case(
            "record: another network",
            "forger.signing-record",
            signed(0o600, 0o700, other_network),
            &[(F, Status::Fail, "other-network")],
        ),
        case(
            "record: not parsed",
            "forger.signing-record",
            unparsed,
            &[(F, Status::Fail, "unparsed")],
        ),
        case(
            "record: an unknown format",
            "forger.signing-record",
            signed(0o600, 0o700, unknown_format),
            &[(F, Status::Fail, "unparsed")],
        ),
        case(
            "record: a slot ahead of the clock",
            "forger.signing-record",
            signed(0o600, 0o700, record(SLOT + 1, block_id(1))),
            &[(F, Status::Warn, "slot-ahead")],
        ),
        case(
            "record: the current slot",
            "forger.signing-record",
            signed(0o600, 0o700, record(SLOT, block_id(1))),
            &[(F, Status::Pass, "pass")],
        ),
        case(
            "record: its metadata denied",
            "forger.signing-record",
            denied,
            &[(F, Status::Unknown, "unknown")],
        ),
    ]);

    // forger.start-errors
    let open = StartError::KeyFileTooOpen { mode: 0o644 };
    // Only the built-in supervisor writes the error capture: a forger run by a unit or in a
    // terminal has none.
    let no_capture = |state| {
        let mut view = captured(Vec::new(), state);
        let missing = unknown(Source::ErrorCapture, Reason::Missing);
        view.captures.insert(Role::Forger, Err(missing));
        view
    };
    let mut unreadable = captured(Vec::new(), RoleState::Stopped);
    unreadable.captures.insert(
        Role::Forger,
        Err(unknown(Source::ErrorCapture, Reason::Denied)),
    );
    cases.extend([
        absent("start: no forger on this host", "forger.start-errors"),
        case(
            "start: no error",
            "forger.start-errors",
            captured(Vec::new(), RoleState::Stopped),
            &[(F, Status::Pass, "none")],
        ),
        case(
            "start: an old error, running now",
            "forger.start-errors",
            captured(vec![open], RUNNING),
            &[(F, Status::Pass, "none")],
        ),
        case(
            "start: the key file is open",
            "forger.start-errors",
            captured(vec![open], RoleState::Stopped),
            &[(F, Status::Fail, "key-file-open")],
        ),
        case(
            "start: the milestones turn on a feature of the asset release",
            "forger.start-errors",
            captured(vec![StartError::SeedbedNotSupported], RoleState::Stopped),
            &[(F, Status::Fail, "seedbed-not-supported")],
        ),
        case(
            "start: another network's record",
            "forger.start-errors",
            captured(
                vec![StartError::SigningRecordOtherNetwork],
                RoleState::Errored,
            ),
            &[(F, Status::Fail, "record-other-network")],
        ),
        case(
            "start: a stopped forger, lines the doctor does not read",
            "forger.start-errors",
            unread_capture(RoleState::Stopped),
            &[(F, Status::Fail, "other")],
        ),
        case(
            "start: the key file is open, the forger keeps restarting",
            "forger.start-errors",
            {
                let mut view = captured(vec![open], RUNNING);
                if let Some(Ok(facts)) = view.processes.get_mut(&Role::Forger) {
                    facts.row.restarts = 27;
                    facts.row.uptime = Some(std::time::Duration::from_secs(0));
                }
                view
            },
            &[(F, Status::Fail, "key-file-open")],
        ),
        case(
            "start: the record does not read, the forger waits to start again",
            "forger.start-errors",
            forger_restarting(RoleState::Starting, Vec::new()),
            &[(F, Status::Fail, "record-invalid")],
        ),
        case(
            "start: the forger restarted, its newest start forges",
            "forger.start-errors",
            forger_restarting(
                RUNNING,
                vec![LineKind::ForgerStarted, LineKind::ForgerManagerStarted],
            ),
            &[(F, Status::Pass, "none")],
        ),
        case(
            "start: the forger restarted, its newest start not yet forging",
            "forger.start-errors",
            forger_restarting(
                RUNNING,
                vec![
                    LineKind::ForgerStarted,
                    LineKind::ForgerManagerStarted,
                    LineKind::ForgerStarted,
                ],
            ),
            &[(F, Status::Fail, "record-invalid")],
        ),
        case(
            "start: the forger restarted, no line since its newest start",
            "forger.start-errors",
            {
                let mut view = forger_restarting(
                    RUNNING,
                    vec![LineKind::ForgerStarted, LineKind::ForgerManagerStarted],
                );
                if let Some(Ok(facts)) = view.processes.get_mut(&Role::Forger) {
                    let supervisor = facts.supervisor.as_mut().unwrap();
                    supervisor.started_at_ms = Some(NOW_MS - 10_000);
                }
                view
            },
            &[(F, Status::Fail, "record-invalid")],
        ),
        case(
            "start: the forger restarted, its log hides info lines, a minute run",
            "forger.start-errors",
            quiet_log(60),
            &[(F, Status::Pass, "none")],
        ),
        case(
            "start: the forger restarted, its log hides info lines, 20 s run",
            "forger.start-errors",
            quiet_log(20),
            &[(F, Status::Fail, "record-invalid")],
        ),
        case(
            "start: lines the doctor does not read, running now",
            "forger.start-errors",
            unread_capture(RUNNING),
            &[(F, Status::Pass, "none")],
        ),
        case(
            "start: no capture, the forger runs",
            "forger.start-errors",
            no_capture(RUNNING),
            &[(F, Status::Pass, "none")],
        ),
        case(
            "start: no capture, the forger is down",
            "forger.start-errors",
            no_capture(RoleState::Stopped),
            &[(F, Status::Unknown, "no-capture")],
        ),
        case(
            "start: the capture unreadable",
            "forger.start-errors",
            unreadable,
            &[(F, Status::Unknown, "unknown")],
        ),
    ]);
    cases
}

#[test]
fn the_one_key_check_never_passes_on_a_log_without_a_line_the_node_does_not_write() {
    // A forger that signed, was refused by the relay's quorum and resent a block, with every line
    // the node writes: the log still gives no answer about a key on another node.
    let forged = LineKind::Forged {
        name: name_id(OURS),
        block_id: super::slots::hex_id(9),
        height: TIP - 19,
    };
    let view = with_log(vec![
        (at(20) + 1_000, forged),
        (at(19) + 1_000, LineKind::QuorumRefused),
        (at(18) + 1_000, LineKind::WillNotSign { far_slot: false }),
    ]);
    let findings = run(
        "forger.one-key-one-forger",
        &view,
        &DoctorOptions::default(),
    );
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].status, Status::Unknown);
    let reason = findings[0]
        .advice
        .values
        .iter()
        .find(|(name, _)| *name == "reason")
        .map(|(_, fact)| fact.clone());
    assert_eq!(
        reason,
        Some(heartwood_cli::doctor::report::Fact::Word(
            "the node writes no log line for this"
        ))
    );
}

#[test]
fn every_finding_of_these_areas_has_its_advice_template_and_values_and_no_log_only_fail_is_disruptive()
 {
    let docs = docs().unwrap();
    let areas = ["slots.", "forger.", "quorum."];
    let cases = super::all();
    let ours = cases
        .iter()
        .filter(|case| areas.iter().any(|a| case.check.starts_with(a)));
    let disruptive = ["another-forger", "alternating", "other-network"];
    for case in ours {
        for finding in run(case.check, &case.view, &case.options) {
            let key = finding.advice.key;
            let template = docs.template(finding.id, key);
            let template = template.unwrap_or_else(|| panic!("{}: no template {key}", case.name));
            let mut rest = template;
            while let Some((_, after)) = rest.split_once('{') {
                let (name, after) = after.split_once('}').unwrap();
                let known = finding
                    .advice
                    .values
                    .iter()
                    .any(|(value, _)| *value == name);
                assert!(
                    known,
                    "{}: {key} names {{{name}}} without a value",
                    case.name
                );
                rest = after;
            }
            let log_fail = finding.status == Status::Fail && finding.basis == Basis::Log;
            assert!(
                !(log_fail && disruptive.contains(&key)),
                "{}: {key}",
                case.name
            );
        }
    }
}
