//! The cases of the slot checks, and the builders the forger and quorum cases share: a chain whose
//! network epoch is far from the Unix epoch, a relay and a forger on this host, their logs, the
//! store window and the process table.

use std::net::SocketAddr;
use std::path::PathBuf;

use heartwood_cli::doctor::DoctorOptions;
use heartwood_cli::doctor::registry::{CheckInput, ENTRIES};
use heartwood_cli::doctor::report::{Finding, Id, IdKind, Status};
use heartwood_cli::doctor::seams::{
    AccessEntry, ChainFacts, ForgerFacts, MissedSlot, RelayFacts, RoleState, StoreWindow,
    StoredBlock, Subject, SupervisorFacts, WindowStart,
};
use heartwood_cli::doctor::sources::api::{ApiValidator, ApiValidatorStatus};
use heartwood_cli::doctor::sources::logs::{Covered, LineKind, LogEvent, LogWindow};
use heartwood_cli::doctor::view::{ProcessFacts, Reason, RolePresence, Source, Unknown};
use heartwood_cli::{Role, StatusRow, SupervisedStatus};
use heartwood_kernel::log::Level;

use super::{Case, Expect};
use crate::doctor_support::{FakeView, NOW_MS};

/// The network epoch: 2026-09-01 00:00:00 UTC, far from the Unix epoch.
pub const EPOCH_MS: i64 = 1_788_220_800_000;
/// The slot the fakes' clock falls in.
const SLOT: i64 = (NOW_MS - EPOCH_MS) / 8_000;
/// The tip's height, forged in the slot before [`NOW_MS`]'s.
pub const TIP: u32 = 10_000;
/// Our validator.
pub const OURS: &str = "genesis_1";

/// The start of the slot `back` slots before the current one, in Unix milliseconds.
pub fn at(back: i64) -> i64 {
    EPOCH_MS + (SLOT - back) * 8_000
}

/// The same slot's first second since the network epoch, as the store keeps it.
pub fn ts(back: i64) -> u32 {
    u32::try_from((SLOT - back) * 8).unwrap()
}

/// A consensus key id: 64 hex digits from `n`.
pub fn key(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

/// A block id: 64 hex digits from `n`.
pub fn block_id(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

/// A validator's address as the forger writes it (the address of the bytes 0 to 31).
pub const ADDRESS: &str = "tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj";

/// A validator, by its address or its registered name.
pub fn name_id(name: &str) -> Id {
    Id::new(IdKind::Address, name)
        .or_else(|| Id::new(IdKind::ValidatorName, name))
        .unwrap()
}

/// A block id as an id.
pub fn hex_id(n: u8) -> Id {
    Id::new(IdKind::Hex64, &block_id(n)).unwrap()
}

/// A socket address.
pub fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// The chain definition.
pub fn chain() -> ChainFacts {
    ChainFacts {
        genesis_hash: block_id(0xab),
        chain_id: 27_668,
        epoch_ms: EPOCH_MS,
        block_time_s: 8,
        active_validators: 53,
        election_upgrade: None,
    }
}

/// A relay on 127.0.0.1 that wants 20 peers.
pub fn relay() -> RelayFacts {
    RelayFacts {
        p2p: addr("0.0.0.0:6002"),
        api: Some(addr("127.0.0.1:6003")),
        remote_access: vec![AccessEntry::Address("127.0.0.1".parse().unwrap())],
        minimum_network_reach: 20,
        file_log_level: Level::Info,
        warnings: Vec::new(),
        env_names: Vec::new(),
        chain: chain(),
        store_file: PathBuf::from("/nodes/node1/data/database/blockchain.db"),
    }
}

/// A forger with `hosts`.
pub fn forger(hosts: &[&str]) -> ForgerFacts {
    ForgerFacts {
        hosts: hosts.iter().map(|host| addr(host)).collect(),
        local_address: None,
        aux_set: false,
        file_log_level: Level::Info,
        key_file: PathBuf::from("/nodes/node1/config/validators.json"),
        signing_record: PathBuf::from("/nodes/node1/data/forger/signing-record.json"),
        chain: chain(),
        warnings: Vec::new(),
    }
}

/// A log of `role` with `events` at their times, at info.
pub fn log(role: Role, events: Vec<(i64, LineKind)>) -> LogWindow {
    let times: Vec<i64> = events.iter().map(|(at, _)| *at).collect();
    let events = events
        .into_iter()
        .enumerate()
        .map(|(n, (at_ms, kind))| LogEvent {
            kind,
            level: Level::Info,
            at_ms,
            offset: u64::try_from(n).unwrap(),
            rotated: false,
        });
    LogWindow {
        role,
        events: events.collect(),
        other_lines: 0,
        untrusted_lines: 0,
        covered: Covered {
            first_ms: times.first().copied(),
            last_ms: times.last().copied(),
            whole: true,
        },
        file_level: None,
        excerpts: Vec::new(),
        capped: false,
        roster: Vec::new(),
    }
}

/// "Loaded 1 active validators: genesis_1", 53 slots ago.
pub fn loaded() -> (i64, LineKind) {
    let names = vec![name_id(OURS)];
    let kind = LineKind::ValidatorsLoaded { count: 1, names };
    (at(400), kind)
}

/// A block `back` slots ago at `height`, signed by the key of `generator`.
pub fn block(back: i64, height: u32, generator: u8, name: &str) -> StoredBlock {
    StoredBlock {
        height,
        timestamp: ts(back),
        id: block_id(generator ^ u8::try_from(height % 256).unwrap()),
        generator_key_id: key(generator),
        name: Some(name.into()),
    }
}

/// A missed slot of ours `back` slots ago.
pub fn miss(back: i64) -> MissedSlot {
    MissedSlot {
        timestamp: ts(back),
        height: TIP - u32::try_from(back).unwrap() + 1,
        name: OURS.into(),
    }
}

/// A role's process in `state`, its supervisor started at `started_ms`.
pub fn process(state: RoleState, started_ms: i64) -> ProcessFacts {
    let status = match state {
        RoleState::Running { .. } => SupervisedStatus::Online,
        _ => SupervisedStatus::Stopped,
    };
    ProcessFacts {
        row: StatusRow {
            pid: Some(4242),
            name: "solar-testnet-forger".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            status,
            uptime: None,
            restarts: 0,
            cpu_percent: None,
            rss_bytes: None,
        },
        state,
        supervisor: Some(SupervisorFacts {
            started_at_ms: Some(started_ms),
            restarts: 0,
            unstable: 0,
            version: env!("CARGO_PKG_VERSION").into(),
        }),
    }
}

/// Running since two hours ago.
pub const RUNNING: RoleState = RoleState::Running { supervised: true };

/// A relay and a forger on this host, both running for two hours; the forger's log loaded our
/// validator; the tip at [`TIP`]; an empty relay log, store window and signing record.
pub fn view() -> FakeView {
    let mut view = FakeView::new();
    view.roles_present = Ok(RolePresence {
        indexer: false,
        relay: true,
        forger: true,
    });
    view.relay_config = Ok(relay());
    view.forger_config = Ok(forger(&["127.0.0.1:6002", "127.0.0.2:6002"]));
    view.api_last_block = Ok(heartwood_cli::doctor::sources::api::ApiBlock {
        id: block_id(1),
        height: TIP,
        timestamp: Some(ts(1)),
        generator_public_key: Some(key(2)),
        name: Some("genesis_2".into()),
    });
    view.store_window = Ok(StoreWindow::default());
    view.signing_record = Ok(None);
    view.logs
        .insert(Role::Forger, Ok(log(Role::Forger, vec![loaded()])));
    view.logs
        .insert(Role::Relay, Ok(log(Role::Relay, Vec::new())));
    let started = NOW_MS - 7_200_000;
    for role in Role::SPLIT {
        view.processes.insert(role, Ok(process(RUNNING, started)));
    }
    view
}

/// The same view with the forger's log holding `events` after the "Loaded" line.
pub fn with_log(events: Vec<(i64, LineKind)>) -> FakeView {
    let mut view = view();
    let mut all = vec![loaded()];
    all.extend(events);
    view.logs.insert(Role::Forger, Ok(log(Role::Forger, all)));
    view
}

/// A case of `check` over `view` with the default options.
pub fn case(
    name: &'static str,
    check: &'static str,
    view: FakeView,
    expect: &[(Subject, Status, &'static str)],
) -> Case {
    let expect = expect.iter().map(|(subject, status, advice)| Expect {
        subject: *subject,
        status: *status,
        advice,
    });
    Case {
        name,
        check,
        view,
        options: DoctorOptions::default(),
        expect: expect.collect(),
    }
}

/// The case of `check` on a host with no forger: skipped.
pub fn absent(name: &'static str, check: &'static str) -> Case {
    let mut view = view();
    view.roles_present = Ok(RolePresence {
        indexer: false,
        relay: true,
        forger: false,
    });
    let expect = [(Subject::Forger, Status::Skipped, "skipped-absent")];
    case(name, check, view, &expect)
}

/// The findings of `check` over `view`.
pub fn run(check: &str, view: &FakeView, options: &DoctorOptions) -> Vec<Finding> {
    let entry = ENTRIES.iter().find(|entry| entry.id == check).unwrap();
    (entry.run)(&CheckInput {
        entry,
        view,
        options,
    })
}

/// An unknown source.
pub fn unknown(source: Source, reason: Reason) -> Unknown {
    Unknown::new(source, reason)
}

const F: Subject = Subject::Forger;

/// An active validator, as `/validator` gives it.
pub const ACTIVE: ApiValidator = ApiValidator {
    status: ApiValidatorStatus::Active,
    inactivity: false,
    resigned_at: None,
    earliest_revoke: None,
};
/// A validator the chain resigned for inactivity at height 9,000; a revoke from 9,107.
pub const INACTIVE: ApiValidator = ApiValidator {
    status: ApiValidatorStatus::ResignedTemporary,
    inactivity: true,
    resigned_at: Some(9_000),
    earliest_revoke: Some(9_107),
};
/// A validator that resigned for a while by its own transaction.
pub const RESIGNED: ApiValidator = ApiValidator {
    status: ApiValidatorStatus::ResignedTemporary,
    ..ACTIVE
};
/// A validator that resigned for good.
pub const PERMANENT: ApiValidator = ApiValidator {
    status: ApiValidatorStatus::ResignedPermanent,
    ..ACTIVE
};

/// A store window of our missed slots `missed` and our blocks `forged`, both by slots back.
fn store(missed: &[i64], forged: &[i64]) -> StoreWindow {
    let height = |back: &i64| TIP - u32::try_from(*back).unwrap() + 1;
    let blocks = forged
        .iter()
        .map(|back| block(*back, height(back), 1, OURS));
    let mut blocks: Vec<StoredBlock> = blocks.collect();
    blocks.sort_by_key(|block| block.height);
    StoreWindow {
        tip: Some(TIP),
        missed: missed.iter().map(|back| miss(*back)).collect(),
        blocks,
        capped: false,
    }
}

/// The view with that store window and forger log.
fn missing(missed: &[i64], forged: &[i64], events: Vec<(i64, LineKind)>) -> FakeView {
    let mut view = with_log(events);
    view.store_window = Ok(store(missed, forged));
    view
}

/// A line inside the slot `back` slots ago.
fn inside(back: i64, kind: LineKind) -> (i64, LineKind) {
    (at(back) + 1_500, kind)
}

fn quorum(back: i64) -> (i64, LineKind) {
    inside(back, LineKind::QuorumRefused)
}

fn forged(back: i64, height: u32) -> (i64, LineKind) {
    let kind = LineKind::Forged {
        name: name_id(OURS),
        block_id: hex_id(9),
        height,
    };
    inside(back, kind)
}

/// Every case of the area.
pub fn cases() -> Vec<Case> {
    let mut cases = vec![
        absent("active: no forger on this host", "slots.active"),
        absent("missed: no forger on this host", "slots.missed"),
        case(
            "active: a roster line alone shows nothing of activity",
            "slots.active",
            view(),
            &[(F, Status::Unknown, "no-evidence")],
        ),
    ];
    // slots.active
    let signed = LineKind::Forged {
        name: name_id(OURS),
        block_id: hex_id(9),
        height: 9_000,
    };
    cases.push(case(
        "active: our validator forged a block",
        "slots.active",
        with_log(vec![(at(20), signed)]),
        &[(F, Status::Pass, "active")],
    ));
    let mut view_left = view();
    view_left
        .logs
        .insert(Role::Forger, Ok(log(Role::Forger, Vec::new())));
    cases.push(case(
        "active: no validator known",
        "slots.active",
        view_left,
        &[(F, Status::Skipped, "no-validators")],
    ));
    let mut quiet = view();
    quiet
        .logs
        .insert(Role::Forger, Ok(log(Role::Forger, Vec::new())));
    let mut named = case(
        "active: named but not in the log",
        "slots.active",
        quiet,
        &[(F, Status::Unknown, "no-evidence")],
    );
    named
        .view
        .validator_addresses
        .insert(OURS.into(), ADDRESS.into());
    named.options.validators = vec![OURS.into()];
    cases.push(named);
    let mut hidden = view();
    let mut level = log(Role::Forger, vec![loaded()]);
    level.file_level = Some(Level::Warning);
    hidden.logs.insert(Role::Forger, Ok(level));
    cases.push(case(
        "active: the log level hides info",
        "slots.active",
        hidden,
        &[(F, Status::Unknown, "unknown")],
    ));

    // slots.status
    cases.push(absent("status: no forger on this host", "slots.status"));
    let mut nobody = view();
    nobody
        .logs
        .insert(Role::Forger, Ok(log(Role::Forger, Vec::new())));
    cases.push(case(
        "status: no validator known",
        "slots.status",
        nobody,
        &[(F, Status::Skipped, "no-validators")],
    ));
    cases.push(case(
        "status: the relay's API cannot be read",
        "slots.status",
        view(),
        &[(F, Status::Unknown, "unknown")],
    ));
    for (name, status, key) in [
        ("status: our validator is active", ACTIVE, "active"),
        (
            "status: resigned for inactivity",
            INACTIVE,
            "resigned-inactivity",
        ),
        (
            "status: resigned for a while",
            RESIGNED,
            "resigned-temporary",
        ),
        ("status: resigned for good", PERMANENT, "resigned-permanent"),
    ] {
        let mut on_chain = view();
        on_chain.validator_statuses.insert(OURS.into(), Ok(status));
        let status = if key == "active" {
            Status::Pass
        } else {
            Status::Fail
        };
        cases.push(case(name, "slots.status", on_chain, &[(F, status, key)]));
    }

    // slots.missed: the rules.
    cases.push(case(
        "missed: none",
        "slots.missed",
        missing(&[], &[53, 106], vec![]),
        &[(F, Status::Pass, "none")],
    ));
    let one = missing(&[60], &[7, 113], vec![quorum(60)]);
    cases.push(case(
        "missed: one in 5 rounds, no quorum",
        "slots.missed",
        one,
        &[(F, Status::Warn, "cause-quorum")],
    ));
    let edge = missing(&[264], &[7, 317], vec![]);
    cases.push(case(
        "missed: at the edge of 5 rounds",
        "slots.missed",
        edge,
        &[(F, Status::Warn, "cause-none")],
    ));
    let before = missing(&[265], &[7, 318], vec![]);
    cases.push(case(
        "missed: just before 5 rounds",
        "slots.missed",
        before,
        &[(F, Status::Pass, "cause-none")],
    ));
    let last_two = missing(&[10, 63], &[116], vec![quorum(10), quorum(63)]);
    cases.push(case(
        "missed: our last 2 slots",
        "slots.missed",
        last_two,
        &[(F, Status::Fail, "cause-quorum")],
    ));
    let three = missing(&[30, 83, 136], &[10], vec![]);
    cases.push(case(
        "missed: 3 in 5 rounds",
        "slots.missed",
        three,
        &[(F, Status::Fail, "cause-none")],
    ));
    let two = missing(&[30, 83], &[10], vec![]);
    cases.push(case(
        "missed: 2 in 5 rounds, the last forged",
        "slots.missed",
        two,
        &[(F, Status::Warn, "cause-none")],
    ));
    // The share over the window counts from 100 of our slots on.
    let older: Vec<i64> = (0..99).map(|n| 300 + n).collect();
    let share = missing(&[1_000], &older, vec![]);
    cases.push(case(
        "missed: 1% of 100 slots",
        "slots.missed",
        share,
        &[(F, Status::Warn, "cause-none")],
    ));
    let share = missing(&[1_000], &older[1..], vec![]);
    cases.push(case(
        "missed: 1 of 99 slots",
        "slots.missed",
        share,
        &[(F, Status::Pass, "cause-none")],
    ));

    // slots.missed: the causes.
    let mut stopped = missing(&[60], &[7, 113], vec![]);
    let events = vec![loaded(), (at(70), LineKind::ForgerManagerStarted)];
    stopped
        .logs
        .insert(Role::Forger, Ok(log(Role::Forger, events)));
    stopped.processes.insert(
        Role::Forger,
        Ok(process(RoleState::Stopped, NOW_MS - 7_200_000)),
    );
    cases.push(case(
        "missed: the forger was not running",
        "slots.missed",
        stopped,
        &[(F, Status::Warn, "cause-not-running")],
    ));
    let mut restarted = missing(&[60], &[7, 113], vec![]);
    restarted
        .processes
        .insert(Role::Forger, Ok(process(RUNNING, at(60) + 3_000)));
    cases.push(case(
        "missed: the forger started inside the slot",
        "slots.missed",
        restarted,
        &[(F, Status::Warn, "cause-not-running")],
    ));
    let late = LineKind::WillNotSign { far_slot: true };
    let late = missing(&[60], &[7, 113], vec![inside(60, late)]);
    cases.push(case(
        "missed: the forger was late",
        "slots.missed",
        late,
        &[(F, Status::Warn, "cause-late")],
    ));
    let mut lost = missing(&[60], &[7, 113], vec![forged(60, TIP - 59)]);
    if let Ok(store) = &mut lost.store_window {
        store.blocks.push(block(59, TIP - 59, 2, "genesis_2"));
        store.blocks.sort_by_key(|block| block.height);
    }
    cases.push(case(
        "missed: signed but not on chain",
        "slots.missed",
        lost,
        &[
            (F, Status::Warn, "cause-not-on-chain"),
            (F, Status::Warn, "not-on-chain"),
        ],
    ));
    let mut unread = missing(&[60], &[7, 113], vec![]);
    unread.logs.remove(&Role::Forger);
    let mut named = case(
        "missed: the forger's log unread",
        "slots.missed",
        unread,
        &[(F, Status::Warn, "cause-unread")],
    );
    named
        .view
        .validator_addresses
        .insert(OURS.into(), ADDRESS.into());
    named.options.validators = vec![OURS.into()];
    cases.push(named);

    // slots.missed: blocks the forger logged as forged that the chain does not hold as ours.
    let mut twice = missing(
        &[],
        &[7, 113],
        vec![forged(60, TIP - 59), forged(33, TIP - 32)],
    );
    if let Ok(store) = &mut twice.store_window {
        store.blocks.push(block(59, TIP - 59, 2, "genesis_2"));
        store.blocks.push(block(32, TIP - 32, 2, "genesis_2"));
        store.blocks.sort_by_key(|block| block.height);
    }
    cases.push(case(
        "missed: two blocks forged but not on chain",
        "slots.missed",
        twice,
        &[(F, Status::Pass, "none"), (F, Status::Fail, "not-on-chain")],
    ));

    // slots.missed: what it cannot read.
    let mut down = missing(&[60], &[7], vec![]);
    down.store_window = Err(unknown(Source::Store, Reason::NotRunning));
    cases.push(case(
        "missed: the relay does not run",
        "slots.missed",
        down,
        &[(F, Status::Unknown, "unknown")],
    ));
    let mut nobody = missing(&[60], &[7], vec![]);
    nobody
        .logs
        .insert(Role::Forger, Ok(log(Role::Forger, Vec::new())));
    cases.push(case(
        "missed: no validator known",
        "slots.missed",
        nobody,
        &[(F, Status::Unknown, "no-validators")],
    ));
    cases
}

#[test]
fn missed_slots_match_log_times_in_network_epoch_seconds_over_a_window_bounded_by_height() {
    // The epoch is 2026-09-01: read as Unix seconds, the missed slot would fall in 1970 and no
    // forger line would match it.
    let view = missing(&[60], &[7, 113], vec![quorum(60)]);
    let findings = run("slots.missed", &view, &DoctorOptions::default());
    let first = &findings[0];
    assert_eq!(first.advice.key, "cause-quorum");
    let time = first
        .facts
        .iter()
        .find(|(name, _)| *name == "time")
        .unwrap();
    assert_eq!(time.1, heartwood_cli::doctor::report::Fact::Time(at(60)));
    // The window of 60 minutes is 450 slots of 8 s: the store is read from its own tip less 451.
    let calls = view.store_calls.borrow();
    let from = WindowStart::BelowTip(451);
    assert_eq!(calls.as_slice(), [(vec![OURS.to_owned()], from)]);
}

#[test]
fn with_the_relays_api_off_the_slot_checks_and_the_floor_read_the_store() {
    use heartwood_cli::doctor::report::{Basis, Fact};
    use heartwood_cli::doctor::seams::FloorFacts;
    let off = || unknown(Source::Api, Reason::ApiOff);
    // Our last two slots missed; the store's own tip is at TIP.
    let mut view = missing(&[2, 1], &[7], vec![]);
    (view.api_address, view.api_status, view.api_last_block) = (Err(off()), Err(off()), Err(off()));
    let (refused_now, refused_from) = (false, Vec::new());
    let floor = FloorFacts {
        refused_now,
        refused_from,
    };
    view.floors
        .insert((env!("CARGO_PKG_VERSION").into(), TIP), Ok(floor));
    let options = DoctorOptions::default();
    let missed = run("slots.missed", &view, &options);
    let floor = run("version.floor", &view, &options);
    let height = ("height", Fact::Int(i64::from(TIP)));
    let judged = [&missed[0], &floor[0]].map(|f| {
        let at_tip = f.facts.contains(&height);
        (f.status, f.basis, f.advice.key, at_tip)
    });
    let judged_well = [
        (Status::Fail, Basis::Chain, "cause-none", false),
        (Status::Pass, Basis::Config, "ok", true),
    ];
    assert_eq!(judged, judged_well, "{missed:#?} {floor:#?}");
    // The window ends at the store's own tip (the 450 slots of 60 minutes, and one more), and the
    // floor asks the store as the slot checks do: one read of the store serves both.
    let window = (vec![OURS.to_owned()], WindowStart::BelowTip(451));
    assert_eq!(*view.store_calls.borrow(), [window.clone(), window]);
}

#[test]
fn our_validators_come_from_the_flag_then_the_log_and_the_signing_record_names_none() {
    use heartwood_cli::doctor::sources::fs::{SignedEntry, SigningRecordFacts};
    let mut view = missing(&[], &[7], vec![]);
    view.logs
        .insert(Role::Forger, Ok(log(Role::Forger, Vec::new())));
    view.signing_record = Ok(Some(SigningRecordFacts {
        known_format: true,
        genesis_hash: block_id(0xab),
        chain_id: Some(27_668),
        entries: vec![SignedEntry {
            key_id: key(1),
            height: TIP - 6,
            slot: SLOT - 7,
            block_id: block_id(1),
        }],
        key_mode: 0o600,
    }));
    // A key id of the record holds no name: with no flag and no line, no validator is known and
    // the store is not asked.
    let _ = run("slots.missed", &view, &DoctorOptions::default());
    let options = DoctorOptions {
        validators: vec!["genesis_9".into(), "Not A Name".into()],
        ..DoctorOptions::default()
    };
    let _ = run("slots.missed", &view, &options);
    let calls = view.store_calls.borrow();
    let names: Vec<&Vec<String>> = calls.iter().map(|(names, _)| names).collect();
    assert_eq!(names, [&vec!["genesis_9".to_owned()]]);
}

#[test]
fn blocks_logged_as_forged_that_the_chain_does_not_hold_rest_on_the_log() {
    use heartwood_cli::doctor::report::Basis;
    let mut twice = missing(
        &[60],
        &[7, 113],
        vec![forged(60, TIP - 59), forged(33, TIP - 32)],
    );
    if let Ok(store) = &mut twice.store_window {
        store.blocks.push(block(59, TIP - 59, 2, "genesis_2"));
        store.blocks.push(block(32, TIP - 32, 2, "genesis_2"));
        store.blocks.sort_by_key(|block| block.height);
    }
    let findings = run("slots.missed", &twice, &DoctorOptions::default());
    let basis = |key: &str| {
        let finding = findings.iter().find(|f| f.advice.key == key).unwrap();
        (finding.status, finding.basis)
    };
    // The missed slot is the store's; the blocks the chain does not hold are the log's alone.
    assert_eq!(basis("cause-not-on-chain"), (Status::Warn, Basis::Chain));
    assert_eq!(basis("not-on-chain"), (Status::Fail, Basis::Log));
}

#[test]
fn a_window_past_the_stores_row_cap_reads_the_latest_blocks_and_a_cut_window_is_not_judged() {
    use heartwood_cli::doctor::checks::slots::MAX_WINDOW_BLOCKS;
    use heartwood_cli::doctor::view::Window;
    // 24 hours of 8 s slots are 10,800 blocks: the store is asked for the latest 4,900.
    let mut long = missing(&[], &[7, 113], vec![]);
    long.window = Window {
        from_ms: NOW_MS - 24 * 3_600_000,
        to_ms: NOW_MS,
    };
    let _ = run("slots.missed", &long, &DoctorOptions::default());
    let calls = long.store_calls.borrow();
    assert_eq!(MAX_WINDOW_BLOCKS, 4_900);
    let from = WindowStart::BelowTip(MAX_WINDOW_BLOCKS);
    assert_eq!(calls.as_slice(), [(vec![OURS.to_owned()], from)]);
    // A cut window holds the oldest blocks and every missed row: two missed slots after its last
    // block are not "our last 2 slots".
    let mut cut = missing(&[3, 2], &[400, 300], vec![]);
    if let Ok(store) = &mut cut.store_window {
        store.capped = true;
    }
    let findings = run("slots.missed", &cut, &DoctorOptions::default());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    assert_eq!(findings[0].status, Status::Unknown);
}

#[test]
fn our_validators_come_from_the_forger_s_loaded_line_since_its_start_before_the_window_too() {
    let mut view = missing(&[], &[7], vec![]);
    let mut window = log(Role::Forger, Vec::new());
    let (at_ms, _) = loaded();
    let kind = LineKind::ValidatorsLoaded {
        count: 2,
        names: vec![name_id(OURS), name_id("genesis_3")],
    };
    window.roster = vec![LogEvent {
        kind,
        level: Level::Info,
        at_ms: at_ms - 7_200_000,
        offset: 0,
        rotated: false,
    }];
    view.logs.insert(Role::Forger, Ok(window));
    let _ = run("slots.missed", &view, &DoctorOptions::default());
    let calls = view.store_calls.borrow();
    let names: Vec<&Vec<String>> = calls.iter().map(|(names, _)| names).collect();
    assert_eq!(names, [&vec![OURS.to_owned(), "genesis_3".to_owned()]]);
    // A loaded line alone shows nothing of activity: only a block of ours in the window does.
    let active = run("slots.active", &view, &DoctorOptions::default());
    assert_eq!(
        (active.len(), active[0].status, active[0].advice.key),
        (1, Status::Unknown, "no-evidence")
    );
}

#[test]
fn a_chain_definition_at_the_limits_of_its_numbers_gives_findings_and_no_panic() {
    let limits = [
        (u32::MAX, u32::MAX),
        (1 << 31, 1 << 31),
        (100_000_000, 100_000_000),
        (u32::MAX, 53),
        (8, u32::MAX),
    ];
    for (block_time_s, active_validators) in limits {
        let mut view = missing(&[3, 2], &[7, 113], vec![quorum(3), forged(7, TIP - 6)]);
        let facts = ChainFacts {
            block_time_s,
            active_validators,
            ..chain()
        };
        if let Ok(relay) = &mut view.relay_config {
            relay.chain = facts.clone();
        }
        if let Ok(forger) = &mut view.forger_config {
            forger.chain = facts;
        }
        for entry in ENTRIES.iter() {
            let findings = run(entry.id, &view, &DoctorOptions::default());
            assert!(
                !findings.is_empty(),
                "{} at {block_time_s}/{active_validators}",
                entry.id
            );
        }
    }
}

#[test]
fn missed_percentage_reports_when_it_was_not_evaluated() {
    use heartwood_cli::doctor::render::{render_json, render_text};
    use heartwood_cli::doctor::report::{Fact, HostIdentity, Report, ReportScope};
    use heartwood_cli::doctor::{DoctorProfile, Redaction};

    for (count, missed, status) in [
        (92, vec![], Status::Pass),
        (100, vec![], Status::Pass),
        (92, vec![60], Status::Warn),
        (100, vec![300], Status::Warn),
    ] {
        let forged: Vec<i64> = (0..count - missed.len())
            .map(|n| 7 + n as i64 * 53)
            .collect();
        let view = missing(&missed, &forged, vec![]);
        let findings = run("slots.missed", &view, &DoctorOptions::default());
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.status, status);
        let report = Report {
            created_at_ms: NOW_MS,
            tool: view.build.clone(),
            scope: ReportScope {
                token: "solar".into(),
                network: "testnet".into(),
                roles: vec![Role::Forger],
                profile: DoctorProfile::Default,
                window_minutes: 60,
            },
            redaction: Redaction::default(),
            host: view.host.clone(),
            identity: HostIdentity::default(),
            findings: findings.clone(),
        };
        let json: serde_json::Value = serde_json::from_str(&render_json(&report)).unwrap();
        let facts = &json["findings"][0]["facts"];
        let text = render_text(&report, false);
        if count < 100 {
            assert_eq!(facts["percentage"], "not-evaluated");
            assert_eq!(facts["slots"], count);
            assert_eq!(facts["minimum_slots"], 100);
            assert!(text.contains(&format!(
                "The missed-slot percentage was not evaluated: the window holds {count} of our slots, fewer than the 100-slot minimum."
            )));
            assert!(!text.contains('{'));
            assert!(
                finding
                    .facts
                    .contains(&("percentage", Fact::Word("not-evaluated")))
            );
            assert!(finding.facts.contains(&("slots", Fact::Int(count as i64))));
            assert!(finding.facts.contains(&("minimum_slots", Fact::Int(100))));
        } else {
            assert!(!text.contains("not evaluated"));
            assert!(facts.get("percentage").is_none());
            assert!(!finding.facts.iter().any(|(name, _)| *name == "percentage"));
        }
    }
}

#[test]
fn an_explicit_validator_name_needs_a_matching_registration_for_address_logs() {
    use heartwood_cli::doctor::report::Fact;
    let event = LineKind::Forged {
        name: name_id(ADDRESS),
        block_id: hex_id(9),
        height: 9000,
    };
    let mut node = with_log(vec![(at(1), event)]);
    let check = |node: &FakeView, names: &[&str]| {
        let options = DoctorOptions {
            validators: names.iter().map(|s| s.to_string()).collect(),
            ..DoctorOptions::default()
        };
        run("slots.active", node, &options).remove(0)
    };
    let unknown = check(&node, &["example"]);
    assert_eq!(
        (unknown.status, unknown.advice.key),
        (Status::Unknown, "name-unresolved")
    );
    assert_eq!(check(&node, &[ADDRESS]).status, Status::Pass);
    node.validator_addresses
        .insert("example".into(), ADDRESS.into());
    assert_eq!(check(&node, &["example"]).status, Status::Pass);
    let both = check(&node, &["example", ADDRESS]);
    assert_eq!(both.facts, [("count", Fact::Int(1))]);
    node.validator_addresses.insert(
        "example".into(),
        "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5".into(),
    );
    assert_eq!(check(&node, &["example"]).advice.key, "no-evidence");
}

#[test]
fn our_validators_come_from_the_forger_s_forged_lines_when_no_loaded_line_is_read() {
    // The forger's "Loaded" line is gone (a rotated log, a forger that runs for weeks), but its
    // "forged a new block" lines in the window name the validator by its address.
    let event = LineKind::Forged {
        name: name_id(ADDRESS),
        block_id: hex_id(9),
        height: 9_000,
    };
    let mut view = missing(&[], &[7], vec![]);
    view.logs
        .insert(Role::Forger, Ok(log(Role::Forger, vec![(at(1), event)])));
    let active = run("slots.active", &view, &DoctorOptions::default());
    assert_eq!(
        (active.len(), active[0].status, active[0].advice.key),
        (1, Status::Pass, "active")
    );
    let _ = run("slots.missed", &view, &DoctorOptions::default());
    let calls = view.store_calls.borrow();
    let names: Vec<&Vec<String>> = calls.iter().map(|(names, _)| names).collect();
    assert_eq!(names, [&vec![ADDRESS.to_owned()]]);
}

#[test]
fn a_resigned_validator_of_ours_fails_with_the_revoke_and_the_height_it_is_accepted_from() {
    use heartwood_cli::doctor::report::Fact;
    use heartwood_cli::doctor::sources::logs::LineKind as K;
    // Two validators loaded: one active, one resigned for inactivity. Only the resigned one is
    // named, with the height of the resignation and the first height a revoke is accepted at.
    let mut view = view();
    let names = vec![name_id(OURS), name_id(ADDRESS)];
    let loaded = K::ValidatorsLoaded { count: 2, names };
    view.logs
        .insert(Role::Forger, Ok(log(Role::Forger, vec![(at(400), loaded)])));
    view.validator_statuses.insert(OURS.into(), Ok(ACTIVE));
    view.validator_statuses.insert(ADDRESS.into(), Ok(INACTIVE));
    let findings = run("slots.status", &view, &DoctorOptions::default());
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let finding = &findings[0];
    assert_eq!(
        (finding.status, finding.advice.key),
        (Status::Fail, "resigned-inactivity")
    );
    for fact in [
        ("validator", Fact::Id(name_id(ADDRESS))),
        ("height", Fact::Int(9_000)),
        ("earliest_revoke_height", Fact::Int(9_107)),
    ] {
        assert!(finding.facts.contains(&fact), "{fact:?}: {finding:#?}");
    }
    // A relay that gives no height for the revoke says so with a word, not a number.
    let unknown_height = ApiValidator {
        earliest_revoke: None,
        ..INACTIVE
    };
    view.validator_statuses
        .insert(ADDRESS.into(), Ok(unknown_height));
    let findings = run("slots.status", &view, &DoctorOptions::default());
    let word = ("earliest_revoke_height", Fact::Word("unknown-height"));
    assert!(findings[0].facts.contains(&word), "{findings:#?}");
    // Both active: one pass with the count.
    view.validator_statuses.insert(ADDRESS.into(), Ok(ACTIVE));
    let findings = run("slots.status", &view, &DoctorOptions::default());
    assert_eq!(
        (
            findings.len(),
            findings[0].status,
            findings[0].facts.clone()
        ),
        (1, Status::Pass, vec![("count", Fact::Int(2))])
    );
}

/// A resignation ends a validator's right to a new seat, not the seat it holds (`operations.md`,
/// `VALIDATOR_RESIGN`), and `/validator` gives the status without the seat: no text of the check
/// may say that a resigned validator is without a seat now, and each names the seat it may keep.
#[test]
fn no_text_about_a_resigned_validator_says_that_it_has_lost_its_seat_already() {
    let docs = heartwood_cli::doctor::docs::docs().unwrap();
    let entry = docs
        .checks
        .iter()
        .find(|doc| doc.id == "slots.status")
        .unwrap();
    let mut texts = vec![("fail", &entry.rules["fail"])];
    for key in [
        "resigned-inactivity",
        "resigned-temporary",
        "resigned-permanent",
    ] {
        texts.push((key, &entry.advice[key]));
    }
    for (key, text) in texts {
        for denied in [
            "holds no seat and",
            "it holds no seat",
            "forges nothing, though",
        ] {
            assert!(!text.contains(denied), "{key} says {denied:?}: {text}");
        }
        assert!(text.contains("a seat it still holds"), "{key}: {text}");
    }
}
