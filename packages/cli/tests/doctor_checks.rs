//! The doctor's checks against their case tables, the registry walk, and a whole run over a world
//! of fakes.

mod doctor_cases;
mod doctor_support;

use std::collections::BTreeSet;

use heartwood_cli::doctor::registry::{CheckInput, ENTRIES, is_not_built};
use heartwood_cli::doctor::render::render_json;
use heartwood_cli::doctor::report::Status;
use heartwood_cli::doctor::{DoctorOptions, run};

use doctor_support::{FakeView, FakeWorld, scope};

#[test]
fn every_case_gives_its_findings_and_only_statuses_its_check_declares() {
    for case in doctor_cases::all() {
        let entry = ENTRIES.iter().find(|entry| entry.id == case.check);
        let entry = entry.unwrap_or_else(|| panic!("{}: no check {}", case.name, case.check));
        let input = CheckInput {
            entry,
            view: &case.view,
            options: &case.options,
        };
        let findings = (entry.run)(&input);
        assert!(!findings.is_empty(), "{}: no finding", case.name);
        for finding in &findings {
            assert_eq!(finding.id.as_str(), entry.id, "{}", case.name);
            assert!(
                entry.statuses.contains(&finding.status),
                "{}: {:?} is not declared by {}",
                case.name,
                finding.status,
                entry.id
            );
        }
        for expect in &case.expect {
            let found = findings.iter().any(|f| {
                f.subject == expect.subject
                    && f.status == expect.status
                    && f.advice.key == expect.advice
            });
            assert!(found, "{}: no {expect:?} in {findings:#?}", case.name);
        }
    }
}

#[test]
fn every_size_is_a_count_of_bytes_under_a_name_that_says_so_and_every_word_is_one() {
    use heartwood_cli::doctor::report::Fact;
    let units = ["_kb", "_mb", "_gb", "_tb", "_kib", "_mib", "_gib", "_tib"];
    for case in doctor_cases::all() {
        let entry = ENTRIES.iter().find(|entry| entry.id == case.check).unwrap();
        let input = CheckInput {
            entry,
            view: &case.view,
            options: &case.options,
        };
        for finding in (entry.run)(&input) {
            let facts = finding.facts.len();
            let all = finding.facts.iter().chain(&finding.advice.values);
            for (n, (name, fact)) in all.enumerate() {
                let what = format!("{}: {} {name} = {fact:?}", case.name, finding.id.as_str());
                assert!(!units.iter().any(|unit| name.contains(unit)), "{what}");
                let bytes = name.ends_with("_bytes") || name.contains("_bytes_");
                assert_eq!(matches!(fact, Fact::Bytes(_)), bytes, "{what}");
                // A fixed word of the report's facts is one word; the advice shows its phrase.
                let word = |w: &str| w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
                let phrase = matches!(fact, Fact::Word(w) if !word(w));
                assert!(n >= facts || !phrase, "{what}");
            }
        }
    }
}

#[test]
fn every_duration_is_milliseconds_under_millis_or_ms_or_a_count_of_the_unit_its_name_gives() {
    use heartwood_cli::doctor::report::Fact;
    // The documented rule: milliseconds under `millis` or a `_ms` name, and nothing else under
    // them; a duration under another unit's name (`minutes`, `hours`, `days`) is a plain count.
    let counted = ["seconds", "minutes", "hours", "days"];
    for case in doctor_cases::all() {
        let entry = ENTRIES.iter().find(|entry| entry.id == case.check).unwrap();
        let input = CheckInput {
            entry,
            view: &case.view,
            options: &case.options,
        };
        for finding in (entry.run)(&input) {
            let all = finding.facts.iter().chain(&finding.advice.values);
            for (name, fact) in all {
                let what = format!("{}: {} {name} = {fact:?}", case.name, finding.id.as_str());
                let millis = *name == "millis" || name.ends_with("_ms");
                assert_eq!(matches!(fact, Fact::Millis(_)), millis, "{what}");
                let count = counted.contains(name);
                assert!(!count || matches!(fact, Fact::Int(_)), "{what}");
            }
        }
    }
}

#[test]
fn the_registry_walk_finds_a_case_for_every_status_of_every_built_check() {
    let cases = doctor_cases::all();
    let (mut not_built, mut missing) = (Vec::new(), Vec::new());
    let (view, options) = (FakeView::new(), DoctorOptions::default());
    for entry in &ENTRIES {
        let input = CheckInput {
            entry,
            view: &view,
            options: &options,
        };
        if is_not_built(&(entry.run)(&input)) {
            not_built.push(entry.id);
            continue;
        }
        for status in entry.statuses {
            let covered = cases
                .iter()
                .filter(|case| case.check == entry.id)
                .any(|case| case.expect.iter().any(|expect| expect.status == *status));
            if !covered {
                missing.push(format!("{} {}", entry.id, status.name()));
            }
        }
    }
    eprintln!(
        "checks not built yet ({}): {}",
        not_built.len(),
        not_built.join(" ")
    );
    assert!(missing.is_empty(), "statuses without a case: {missing:#?}");
}

#[test]
fn the_registry_holds_49_checks_with_unique_ids_and_declared_statuses() {
    assert_eq!(ENTRIES.len(), 49);
    let ids: BTreeSet<&str> = ENTRIES.iter().map(|entry| entry.id).collect();
    assert_eq!(ids.len(), ENTRIES.len());
    for entry in &ENTRIES {
        assert!(!entry.subjects.is_empty(), "{}", entry.id);
        assert!(!entry.statuses.is_empty(), "{}", entry.id);
        assert!(!entry.profiles.is_empty(), "{}", entry.id);
    }
    for id in ["process.core-role", "quorum.reach"] {
        let entry = ENTRIES.iter().find(|entry| entry.id == id).unwrap();
        assert_eq!(entry.statuses, [Status::Skipped], "{id}");
    }
}

#[test]
fn a_relay_only_host_with_a_stray_key_file_runs_no_forger_checks() {
    use heartwood_cli::doctor::seams::{FileFacts, FileKind, Meta, Subject, SupervisorFacts};
    use heartwood_cli::{Role, StatusRow, SupervisedStatus};
    let mut world = FakeWorld::default();
    let scope = scope("/nodes/node1");
    // The relay runs under its supervisor; no forger ever ran here (no lock, pid or state file),
    // and a key file was left in the configuration directory.
    let relay = StatusRow {
        pid: Some(4242),
        name: "solar-testnet-relay".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        status: SupervisedStatus::Online,
        uptime: None,
        restarts: 0,
        cpu_percent: None,
        rss_bytes: None,
    };
    let supervisor = SupervisorFacts {
        started_at_ms: Some(doctor_support::NOW_MS - 3_600_000),
        restarts: 0,
        unstable: 0,
        version: env!("CARGO_PKG_VERSION").into(),
    };
    world
        .processes
        .rows
        .insert(Role::Relay, (relay, Some(supervisor)));
    let key = scope.paths.config.join("validators.json");
    let own = Meta {
        kind: FileKind::File,
        mode: 0o600,
        uid: 1000,
        gid: 1000,
        size: 12,
        dev: 1,
        ino: 7,
        nlink: 1,
        modified_ms: 0,
    };
    let (target, link_target) = (None, None);
    let facts = FileFacts {
        path: key.clone(),
        own,
        target,
        link_target,
    };
    world.fs.facts.insert(key, Ok(facts));
    let report = run(&world, &scope, &DoctorOptions::default());
    assert_eq!(report.scope.roles, [Role::Relay]);
    let found = |id: &str, subject: Subject| {
        let mut found = report.findings.iter();
        let finding = found.find(|f| f.id.as_str() == id && f.subject == subject);
        finding.map(|f| (f.status, f.advice.key))
    };
    // No "start the forger": the key file alone is not a forger.
    assert_eq!(found("process.roles", Subject::Forger), None);
    assert_eq!(
        found("keys.stray", Subject::Relay),
        Some((Status::Warn, "stray"))
    );
    // A private relay reads the list of the validators it hosts: the advice says so, and that the
    // seeds are what must stay on the forger's host.
    let text = heartwood_cli::doctor::render::render_text(&report, false);
    assert!(
        text.contains("A relay reads it only to learn which validators it hosts"),
        "{text}"
    );
    assert!(!text.contains("never reads it"), "{text}");
    let absent = Some((Status::Skipped, "skipped-absent"));
    for id in [
        "keys.file",
        "slots.missed",
        "forger.link",
        "forger.signing-record",
    ] {
        assert_eq!(found(id, Subject::Forger), absent, "{id}");
    }
}

#[test]
fn a_run_over_fakes_gives_one_finding_per_check_and_the_same_json_each_time() {
    let world = FakeWorld::default();
    let scope = scope("/nodes/node1");
    let options = DoctorOptions::default();
    let report = run(&world, &scope, &options);
    let ids: BTreeSet<&str> = report.findings.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids.len(), ENTRIES.len());
    let first = render_json(&report);
    let value: serde_json::Value = serde_json::from_str(&first).unwrap();
    assert_eq!(value["format"], "heartwood-doctor-report/2");
    assert_eq!(value["redaction"]["addresses"], true);
    for _ in 0..3 {
        assert_eq!(render_json(&run(&world, &scope, &options)), first);
    }
}

#[test]
fn the_checks_declare_the_configuration_and_process_reads_they_make() {
    use heartwood_cli::doctor::view::Source::{Config, Process, SigningRecord};
    // The chain definition comes from the configuration; the process table gives a forger's or a
    // relay's start and state; the signing record names our validators when no log line does.
    let reads = [
        ("slots.missed", &[SigningRecord, Config, Process][..]),
        ("forger.one-key-one-forger", &[Config][..]),
        ("quorum.forging-allowed", &[Config, Process][..]),
        ("quorum.attestation", &[Config, Process][..]),
    ];
    for (id, sources) in reads {
        let entry = ENTRIES.iter().find(|entry| entry.id == id).unwrap();
        for source in sources {
            assert!(entry.sources.contains(source), "{id}: {source:?}");
        }
    }
}

#[test]
fn a_node_whose_api_the_doctor_does_not_read_gives_that_reason_whatever_the_options_say() {
    use heartwood_cli::doctor::report::Fact;
    use heartwood_cli::doctor::seams::Subject;
    use heartwood_cli::{Role, StatusRow, SupervisedStatus};
    let relay = StatusRow {
        pid: Some(4242),
        name: "heartwood-testnet-relay".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        status: SupervisedStatus::Online,
        uptime: None,
        restarts: 0,
        cpu_percent: None,
        rss_bytes: None,
    };
    let reason_of = |reads_api: bool| {
        let mut world = FakeWorld::default();
        world.node.reads_api = reads_api;
        // The relay's options say the API listens on a loopback address.
        world.node.relay = Ok(doctor_cases::slots::relay());
        world
            .processes
            .rows
            .insert(Role::Relay, (relay.clone(), None));
        let scope = scope("/nodes/node1");
        let report = run(&world, &scope, &DoctorOptions::default());
        let mut found = report.findings.iter();
        let finding = found.find(|f| f.id.as_str() == "peers.count" && f.subject == Subject::Relay);
        let finding = finding.expect("peers.count is in the report");
        let reason = finding
            .advice
            .values
            .iter()
            .find(|(name, _)| *name == "reason");
        (finding.status, reason.map(|(_, fact)| fact.clone()))
    };
    let (status, reason) = reason_of(false);
    assert_eq!(status, Status::Unknown);
    assert_eq!(
        reason,
        Some(Fact::Word("the doctor does not read this node's API yet"))
    );
    // The same options with a reader that speaks the node's routes do not give that reason.
    let (_, reason) = reason_of(true);
    assert_ne!(
        reason,
        Some(Fact::Word("the doctor does not read this node's API yet"))
    );
}

const API_LIST: &str = include_str!("fixtures/doctor/api/network-list.json");
const API_STATUS: &str = include_str!("fixtures/doctor/api/network-status.json");
const API_STATUS_PEERS: &str = include_str!("fixtures/doctor/api/network-status-peers.json");
const API_OPTIONS: &str = include_str!("fixtures/doctor/api/network-options.json");
const API_CONFIGURATION: &str = include_str!("fixtures/doctor/api/network-configuration.json");
const API_BLOCK_2: &str = include_str!("fixtures/doctor/api/block-2.json");
const API_BLOCK_NOT_FOUND: &str = include_str!("fixtures/doctor/api/block-not-found.json");

/// A world whose relay runs, listens on a loopback API, is configured for the chain of the stored
/// answers, and whose API gives `list` and `status` (a plain answer or an error).
fn api_world(status: Result<heartwood_cli::http::Response, heartwood_cli::HttpError>) -> FakeWorld {
    use heartwood_cli::http::Response;
    use heartwood_cli::{Role, StatusRow, SupervisedStatus};
    let relay = StatusRow {
        pid: Some(4242),
        name: "heartwood-testnet-relay".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        status: SupervisedStatus::Online,
        uptime: None,
        restarts: 0,
        cpu_percent: None,
        rss_bytes: None,
    };
    let mut world = FakeWorld::default();
    let mut facts = doctor_cases::slots::relay();
    facts.api = Some("0.0.0.0:6003".parse().unwrap());
    facts.chain.chain_id = 27_668;
    facts.chain.genesis_hash =
        "5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5".to_owned();
    world.node.relay = Ok(facts);
    world.processes.rows.insert(Role::Relay, (relay, None));
    listening_at(&mut world, "127.0.0.1:6003");
    let list = Response {
        status: 200,
        body: API_LIST.as_bytes().to_vec(),
    };
    world
        .api
        .answers
        .insert("/api/network/list".into(), Ok(list));
    world
        .api
        .answers
        .insert("/api/network/status".into(), status);
    world
}

fn plain(body: &str) -> Result<heartwood_cli::http::Response, heartwood_cli::HttpError> {
    Ok(heartwood_cli::http::Response {
        status: 200,
        body: body.as_bytes().to_vec(),
    })
}

/// The finding of `id` about the relay in a whole run over `world`.
fn relay_finding(world: &FakeWorld, id: &str) -> heartwood_cli::doctor::report::Finding {
    use heartwood_cli::doctor::seams::Subject;
    let report = run(world, &scope("/nodes/node1"), &DoctorOptions::default());
    let mut found = report.findings.into_iter();
    found
        .find(|f| f.id.as_str() == id && f.subject == Subject::Relay)
        .unwrap_or_else(|| panic!("{id} is in the report"))
}

fn reason_word(finding: &heartwood_cli::doctor::report::Finding) -> Option<&'static str> {
    use heartwood_cli::doctor::report::Fact;
    match finding
        .advice
        .values
        .iter()
        .find(|(name, _)| *name == "reason")
    {
        Some((_, Fact::Word(word))) => Some(word),
        _ => None,
    }
}

#[test]
fn sync_state_unknown_when_api_not_owned_by_relay() {
    use heartwood_cli::Role;
    use heartwood_cli::doctor::seams::{FileFacts, FileKind, Meta};
    use heartwood_cli::doctor::view::Reason;

    for (running, listener, owns_listener, reason) in [
        (false, "127.0.0.1:6003", true, Reason::NotRunning),
        (true, "127.0.0.1:6003", false, Reason::Missing),
        (true, "127.0.0.2:6003", true, Reason::Missing),
        (true, "127.0.0.1:6004", true, Reason::Missing),
    ] {
        let mut world = api_world(plain(""));
        world.api.answers.clear();
        listening_at(&mut world, listener);
        if !running {
            world.processes.rows.remove(&Role::Relay);
            let path = scope("/nodes/node1").instance(Role::Relay).lock_path();
            world.fs.facts.insert(
                path.clone(),
                Ok(FileFacts {
                    path,
                    own: Meta {
                        kind: FileKind::File,
                        mode: 0o600,
                        uid: 1000,
                        gid: 1000,
                        size: 0,
                        dev: 1,
                        ino: 2,
                        nlink: 1,
                        modified_ms: 0,
                    },
                    target: None,
                    link_target: None,
                }),
            );
        }
        if !owns_listener {
            world.procfs.fd_targets.insert(4242, Vec::new());
        }

        let finding = relay_finding(&world, "sync.state");
        assert!(world.api.requests.borrow().is_empty(), "{listener}");
        assert_eq!(finding.status, Status::Unknown);
        assert_eq!(reason_word(&finding), Some(reason.name()));
    }
}

/// Hides the descriptors of the relay (pid 4242) as Linux does for a process that is not
/// dumpable, and gives its `/proc/<pid>/status` the user id `uid`.
fn relay_not_dumpable(world: &mut FakeWorld, uid: u32) {
    use heartwood_cli::doctor::seams::ProcFile;
    world.procfs.fd_denied.push(4242);
    let status = format!("Name:\theartwood\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nVmRSS:\t1024 kB\n");
    let files = &mut world.procfs.files;
    files.insert(ProcFile::PidStatus(4242).path(), status.into_bytes());
}

#[test]
fn a_relay_whose_descriptors_are_hidden_is_matched_by_the_owner_of_its_listener() {
    use heartwood_cli::doctor::view::Reason;
    // The listener of `listening_at` belongs to user 1000, the relay's user: the API is read.
    let mut world = full_world(
        API_STATUS,
        API_OPTIONS,
        API_CONFIGURATION,
        plain(API_BLOCK_2),
    );
    relay_not_dumpable(&mut world, 1000);
    let finding = relay_finding(&world, "sync.state");
    assert_eq!(
        (finding.status, finding.advice.key),
        (Status::Pass, "synced"),
        "{finding:#?}"
    );
    for id in ["net.p2p-listen", "net.api-exposure"] {
        let finding = relay_finding(&world, id);
        assert_ne!(finding.status, Status::Unknown, "{id}: {finding:#?}");
    }
    // A listener of another user is not the relay's, so nothing is read from it.
    let mut world = api_world(plain(API_STATUS));
    world.api.answers.clear();
    relay_not_dumpable(&mut world, 1001);
    let finding = relay_finding(&world, "sync.state");
    assert!(world.api.requests.borrow().is_empty());
    assert_eq!(finding.status, Status::Unknown);
    assert_eq!(reason_word(&finding), Some(Reason::Missing.name()));
    // With the status unreadable as well, the hidden descriptors stay the reason.
    let mut world = api_world(plain(API_STATUS));
    world.procfs.fd_denied.push(4242);
    let finding = relay_finding(&world, "sync.state");
    assert_eq!(finding.status, Status::Unknown);
    assert_eq!(reason_word(&finding), Some(Reason::Denied.name()));
}

#[test]
fn a_healthy_node_passes_the_sync_state_and_the_run_reads_each_route_once() {
    let world = full_world(
        API_STATUS,
        API_OPTIONS,
        API_CONFIGURATION,
        plain(API_BLOCK_2),
    );
    let finding = relay_finding(&world, "sync.state");
    assert_eq!(
        (finding.status, finding.advice.key),
        (Status::Pass, "synced")
    );
    // The checks of the run share one read of the list, the status, the options and the
    // configuration; block 2 is read by the onboarding proof only.
    let requests = world.api.requests.borrow();
    let paths: Vec<&str> = requests.iter().map(|(_, path)| path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/api/network/list",
            "/api/network/status",
            "/api/network/options",
            "/api/network/configuration",
        ]
    );
}

#[test]
fn a_node_that_lists_no_peers_gives_the_reason_for_each_check_that_needs_them() {
    use heartwood_cli::doctor::view::Reason;
    let world = api_world(plain(API_STATUS));
    for id in ["peers.count", "peers.height", "version.peers"] {
        let finding = relay_finding(&world, id);
        assert_eq!(finding.status, Status::Unknown, "{id}");
        assert_eq!(
            reason_word(&finding),
            Some(Reason::PeersHidden.name()),
            "{id}"
        );
    }
}

#[test]
fn a_node_that_lists_its_peers_is_judged_on_them() {
    let world = api_world(plain(API_STATUS_PEERS));
    // Three peers, and the configuration wants twenty.
    let count = relay_finding(&world, "peers.count");
    assert_eq!((count.status, count.advice.key), (Status::Warn, "few"));
    // The median of the heights the peers report is the relay's own.
    let height = relay_finding(&world, "peers.height");
    assert_eq!((height.status, height.advice.key), (Status::Pass, "close"));
    let versions = relay_finding(&world, "version.peers");
    assert_ne!(versions.status, Status::Unknown);
}

#[test]
fn a_node_with_no_peer_at_all_fails_the_count() {
    let mut answer: serde_json::Value = serde_json::from_str(API_STATUS).unwrap();
    answer["peers"] = serde_json::json!([]);
    let world = api_world(plain(&answer.to_string()));
    let count = relay_finding(&world, "peers.count");
    assert_eq!((count.status, count.advice.key), (Status::Fail, "none"));
}

#[test]
fn a_node_behind_its_peers_warns_on_the_sync_state_and_the_height() {
    let mut answer: serde_json::Value = serde_json::from_str(API_STATUS_PEERS).unwrap();
    answer["sync_status"] = serde_json::json!({
        "current_index": 18, "target_index": 30, "stage": "syncing", "synced": false
    });
    answer["peers"][0]["metadata"]["height"] = serde_json::json!(30);
    answer["peers"][1]["metadata"]["height"] = serde_json::json!(30);
    let world = api_world(plain(&answer.to_string()));
    let state = relay_finding(&world, "sync.state");
    assert_eq!(
        (state.status, state.advice.key),
        (Status::Warn, "catching-up")
    );
    let height = relay_finding(&world, "peers.height");
    assert_eq!((height.status, height.advice.key), (Status::Warn, "behind"));
}

#[test]
fn an_api_of_another_chain_is_unknown_with_that_reason_for_every_check_that_reads_it() {
    use heartwood_cli::doctor::view::Reason;
    let mut answer: serde_json::Value = serde_json::from_str(API_STATUS_PEERS).unwrap();
    answer["metadata"]["chain_id"] = serde_json::json!(27_669);
    let world = api_world(plain(&answer.to_string()));
    for id in ["sync.state", "peers.count", "peers.height"] {
        let finding = relay_finding(&world, id);
        assert_eq!(finding.status, Status::Unknown, "{id}");
        assert_eq!(
            reason_word(&finding),
            Some(Reason::ChainMismatch.name()),
            "{id}"
        );
    }
    // The genesis block is held to the configuration as well.
    let mut answer: serde_json::Value = serde_json::from_str(API_STATUS).unwrap();
    answer["genesis_block_identifier"]["hash"] = serde_json::json!("ab".repeat(32));
    let world = api_world(plain(&answer.to_string()));
    let finding = relay_finding(&world, "sync.state");
    assert_eq!(reason_word(&finding), Some(Reason::ChainMismatch.name()));
}

#[test]
fn a_node_that_cannot_be_reached_or_refuses_gives_its_real_reason() {
    use heartwood_cli::HttpError;
    use heartwood_cli::doctor::view::Reason;
    use heartwood_cli::http::Response;
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], 6003));
    let cases = [
        (
            Err(HttpError::Connection {
                address,
                path: "/api/network/status".into(),
                message: "refused".into(),
            }),
            Reason::NotRunning,
        ),
        (
            Ok(Response {
                status: 503,
                body: Vec::new(),
            }),
            Reason::NodeUnavailable,
        ),
        (
            Ok(Response {
                status: 429,
                body: Vec::new(),
            }),
            Reason::RateLimited,
        ),
        (
            Err(HttpError::Timeout {
                address,
                path: "/api/network/status".into(),
            }),
            Reason::TimedOut,
        ),
    ];
    for (answer, expected) in cases {
        let world = api_world(answer);
        let finding = relay_finding(&world, "sync.state");
        assert_eq!(finding.status, Status::Unknown);
        assert_eq!(reason_word(&finding), Some(expected.name()));
        assert_ne!(reason_word(&finding), Some(Reason::ApiNotRead.name()));
    }
}

/// The world of [`api_world`] whose API gives `options`, `configuration` and `block` as well.
fn full_world(
    status: &str,
    options: &str,
    configuration: &str,
    block: Result<heartwood_cli::http::Response, heartwood_cli::HttpError>,
) -> FakeWorld {
    let mut world = api_world(plain(status));
    let answers = &mut world.api.answers;
    answers.insert("/api/network/options".into(), plain(options));
    answers.insert("/api/network/configuration".into(), plain(configuration));
    answers.insert("/api/block".into(), block);
    world
}

/// The options answer with `version.node_version` set to `version`.
fn options_of(version: &str) -> String {
    let mut answer: serde_json::Value = serde_json::from_str(API_OPTIONS).unwrap();
    answer["version"]["node_version"] = serde_json::json!(version);
    answer.to_string()
}

/// The configuration answer with `milestone.blockTime` set to `seconds`.
fn configuration_of(seconds: u32) -> String {
    let mut answer: serde_json::Value = serde_json::from_str(API_CONFIGURATION).unwrap();
    answer["milestone"]["blockTime"] = serde_json::json!(seconds);
    answer.to_string()
}

/// The relay's process listens on `address` (a socket of inode 7, as the process table shows).
fn listening_at(world: &mut FakeWorld, address: &str) {
    use heartwood_cli::doctor::seams::ProcFile;
    let (ip, port) = address.rsplit_once(':').expect("host:port");
    let ip: std::net::Ipv4Addr = ip.parse().expect("an IPv4 address");
    let port: u16 = port.parse().expect("a port");
    let [a, b, c, d] = ip.octets();
    let row = format!(
        "   0: {d:02X}{c:02X}{b:02X}{a:02X}:{port:04X} 00000000:0000 0A 00000000:00000000 \
         00:00000000 00000000  1000        0 7 1 0000000000000000 100 0 0 10 0\n"
    );
    let head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    let table = format!("{head}{row}");
    let files = &mut world.procfs.files;
    files.insert(ProcFile::NetTcp.path(), table.into_bytes());
    world
        .procfs
        .fd_targets
        .insert(4242, vec!["socket:[7]".into()]);
}

fn onboarding_finding(world: &FakeWorld) -> heartwood_cli::doctor::report::Finding {
    let options = DoctorOptions {
        profile: heartwood_cli::doctor::DoctorProfile::Onboarding,
        ..DoctorOptions::default()
    };
    let report = run(world, &scope("/nodes/node1"), &options);
    let mut found = report.findings.into_iter();
    found
        .find(|f| f.id.as_str() == "onboarding.sync-proof")
        .expect("the proof is in the report")
}

fn fact_of<'a>(
    finding: &'a heartwood_cli::doctor::report::Finding,
    name: &str,
) -> Option<&'a heartwood_cli::doctor::report::Fact> {
    finding
        .advice
        .values
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, fact)| fact)
}

#[test]
fn a_synced_node_with_a_block_2_and_an_open_api_is_ready_for_onboarding() {
    use heartwood_cli::doctor::report::Fact;
    let mut world = full_world(
        API_STATUS_PEERS,
        API_OPTIONS,
        API_CONFIGURATION,
        plain(API_BLOCK_2),
    );
    listening_at(&mut world, "0.0.0.0:6003");
    let finding = onboarding_finding(&world);
    assert_eq!(
        (finding.status, finding.advice.key),
        (Status::Pass, "ready"),
        "{finding:#?}"
    );
    // The block ids of the proof are the API's own: the tip of the status and block 2.
    let id = |text: &str| fact_of(&finding, text).map(|fact| format!("{fact:?}"));
    assert!(id("block_2_id").is_some_and(|text| text.contains("396ef640de78cc53")));
    assert!(id("tip_id").is_some_and(|text| text.contains("f089a754b9d404c1")));
    assert_eq!(fact_of(&finding, "has_block_2"), Some(&Fact::Bool(true)));
    // The proof asked for block 2 by its height.
    let bodies = world.api.bodies.borrow();
    let asked = bodies
        .iter()
        .any(|body| body.contains(r#""block_identifier":{"index":2}"#));
    assert!(asked, "{bodies:?}");
}

#[test]
fn a_chain_that_has_no_block_2_yet_is_not_ready_for_onboarding() {
    use heartwood_cli::doctor::report::Fact;
    use heartwood_cli::http::Response;
    let missing = Ok(Response {
        status: 404,
        body: API_BLOCK_NOT_FOUND.as_bytes().to_vec(),
    });
    let mut world = full_world(API_STATUS_PEERS, API_OPTIONS, API_CONFIGURATION, missing);
    listening_at(&mut world, "0.0.0.0:6003");
    let finding = onboarding_finding(&world);
    assert_eq!(
        (finding.status, finding.advice.key),
        (Status::Fail, "not-ready")
    );
    assert_eq!(fact_of(&finding, "has_block_2"), Some(&Fact::Bool(false)));
}

#[test]
fn a_node_that_is_behind_is_not_ready_for_onboarding() {
    let mut answer: serde_json::Value = serde_json::from_str(API_STATUS_PEERS).unwrap();
    answer["sync_status"] = serde_json::json!({
        "current_index": 18, "target_index": 30, "stage": "syncing", "synced": false
    });
    answer["peers"][0]["metadata"]["height"] = serde_json::json!(30);
    answer["peers"][1]["metadata"]["height"] = serde_json::json!(30);
    let mut world = full_world(
        &answer.to_string(),
        API_OPTIONS,
        API_CONFIGURATION,
        plain(API_BLOCK_2),
    );
    listening_at(&mut world, "0.0.0.0:6003");
    let finding = onboarding_finding(&world);
    assert_eq!(
        (finding.status, finding.advice.key),
        (Status::Fail, "not-ready")
    );
}

#[test]
fn onboarding_uses_the_local_sync_target_without_disclosing_peers() {
    use heartwood_cli::doctor::report::Fact;
    for (target, status) in [(18, Status::Pass), (20, Status::Pass), (21, Status::Fail)] {
        let mut answer: serde_json::Value = serde_json::from_str(API_STATUS).unwrap();
        assert!(answer.get("peers").is_none());
        answer["sync_status"]["target_index"] = target.into();
        answer["sync_status"]["synced"] = (target == 18).into();
        let mut world = full_world(
            &answer.to_string(),
            API_OPTIONS,
            API_CONFIGURATION,
            plain(API_BLOCK_2),
        );
        world.node.relay.as_mut().unwrap().api = Some("127.0.0.1:6003".parse().unwrap());
        let finding = onboarding_finding(&world);
        assert_eq!(finding.status, status, "{finding:?}");
        assert_eq!(fact_of(&finding, "behind"), Some(&Fact::Int(target - 18)));
        if status == Status::Pass {
            assert_eq!(finding.advice.key, "ready");
            assert_eq!(fact_of(&finding, "api"), Some(&Fact::Word("loopback-only")));
            assert!(fact_of(&finding, "tip_id").is_some());
            assert!(fact_of(&finding, "block_2_id").is_some());
        }
    }
}

#[test]
fn onboarding_without_block_2_read_gives_the_real_reason_and_never_the_unread_route() {
    use heartwood_cli::HttpError;
    use heartwood_cli::doctor::view::Reason;
    use heartwood_cli::http::Response;
    let cases = [
        (
            Ok(Response {
                status: 503,
                body: Vec::new(),
            }),
            Reason::NodeUnavailable,
        ),
        (
            Ok(Response {
                status: 429,
                body: Vec::new(),
            }),
            Reason::RateLimited,
        ),
        (
            Err(HttpError::Timeout {
                address: std::net::SocketAddr::from(([127, 0, 0, 1], 6003)),
                path: "/api/block".into(),
            }),
            Reason::TimedOut,
        ),
    ];
    for (answer, expected) in cases {
        let mut world = full_world(API_STATUS_PEERS, API_OPTIONS, API_CONFIGURATION, answer);
        listening_at(&mut world, "0.0.0.0:6003");
        let finding = onboarding_finding(&world);
        assert_eq!(finding.status, Status::Unknown);
        assert_eq!(reason_word(&finding), Some(expected.name()));
    }
}

#[test]
fn the_installed_version_is_judged_on_the_version_the_running_node_reports() {
    use heartwood_cli::doctor::seams::Subject;
    let build = env!("CARGO_PKG_VERSION");
    let judged = |reported: &str| {
        let world = full_world(
            API_STATUS,
            &options_of(reported),
            API_CONFIGURATION,
            plain(API_BLOCK_2),
        );
        let report = run(&world, &scope("/nodes/node1"), &DoctorOptions::default());
        let mut found = report.findings.into_iter();
        let finding = found.find(|f| f.id.as_str() == "version.installed");
        let finding = finding.filter(|f| f.subject == Subject::Relay);
        finding.expect("version.installed about the relay")
    };
    let same = judged(build);
    assert_eq!((same.status, same.advice.key), (Status::Pass, "same"));
    let older = judged("0.0.9");
    assert_eq!(
        (older.status, older.advice.key),
        (Status::Warn, "restart-pending")
    );
}

#[test]
fn the_version_floor_counts_the_time_to_a_later_milestone_in_the_api_s_block_time() {
    use heartwood_cli::doctor::report::Fact;
    use heartwood_cli::doctor::seams::FloorFacts;
    let judged = |seconds: u32| {
        let mut world = full_world(
            API_STATUS,
            API_OPTIONS,
            &configuration_of(seconds),
            plain(API_BLOCK_2),
        );
        world.node.floor = Ok(FloorFacts {
            refused_now: false,
            refused_from: vec![100],
        });
        relay_finding(&world, "version.floor")
    };
    // 82 blocks to go at the tip of 18: at one hour a block, three days and ten hours.
    let slow = judged(3_600);
    assert_eq!((slow.status, slow.advice.key), (Status::Warn, "later"));
    assert_eq!(fact_of(&slow, "days"), Some(&Fact::Int(3)));
    assert_eq!(fact_of(&slow, "hours"), Some(&Fact::Int(10)));
    // At the configured eight seconds it is eleven minutes: no whole hour.
    let quick = judged(8);
    assert_eq!(fact_of(&quick, "days"), Some(&Fact::Int(0)));
    assert_eq!(fact_of(&quick, "hours"), Some(&Fact::Int(0)));
}

#[test]
fn an_options_or_configuration_of_another_chain_is_not_taken_for_this_chain() {
    use heartwood_cli::doctor::seams::FloorFacts;
    let mut answer: serde_json::Value = serde_json::from_str(API_CONFIGURATION).unwrap();
    answer["chain_id"] = serde_json::json!(27_669);
    // The other chain's block time is far from the configured one: if it were taken, the floor
    // would say three days and ten hours.
    answer["milestone"]["blockTime"] = serde_json::json!(3_600);
    let mut world = full_world(
        API_STATUS,
        API_OPTIONS,
        &answer.to_string(),
        plain(API_BLOCK_2),
    );
    world.node.floor = Ok(FloorFacts {
        refused_now: false,
        refused_from: vec![100],
    });
    // The floor falls back on the configured block time (8 s), not the other chain's.
    let finding = relay_finding(&world, "version.floor");
    assert_eq!(finding.advice.key, "later");
    let zero = Some(&heartwood_cli::doctor::report::Fact::Int(0));
    assert_eq!(fact_of(&finding, "days"), zero);
    assert_eq!(fact_of(&finding, "hours"), zero);
}

#[test]
fn the_options_stay_in_use_when_the_configuration_cannot_be_read() {
    use heartwood_cli::doctor::seams::{FloorFacts, Subject};
    let mut world = full_world(
        API_STATUS,
        &options_of("0.0.9"),
        API_CONFIGURATION,
        plain(API_BLOCK_2),
    );
    world.api.answers.insert(
        "/api/network/configuration".into(),
        Ok(heartwood_cli::http::Response {
            status: 503,
            body: Vec::new(),
        }),
    );
    world.node.floor = Ok(FloorFacts {
        refused_now: false,
        refused_from: vec![100],
    });
    let report = run(&world, &scope("/nodes/node1"), &DoctorOptions::default());
    let find = |id: &str| {
        let mut found = report.findings.iter();
        found.find(|f| f.id.as_str() == id && f.subject == Subject::Relay)
    };
    let installed = find("version.installed").expect("version.installed");
    assert_eq!(
        (installed.status, installed.advice.key),
        (Status::Warn, "restart-pending")
    );
    // The floor falls back on the configured block time of 8 s: eleven minutes, no whole hour.
    let floor = find("version.floor").expect("version.floor");
    assert_eq!(floor.advice.key, "later");
    let zero = Some(&heartwood_cli::doctor::report::Fact::Int(0));
    assert_eq!(fact_of(floor, "hours"), zero);
}

#[test]
fn the_configuration_stays_in_use_when_the_options_cannot_be_read() {
    use heartwood_cli::doctor::seams::{FloorFacts, Subject};
    let mut world = full_world(
        API_STATUS,
        API_OPTIONS,
        &configuration_of(3_600),
        plain(API_BLOCK_2),
    );
    world.api.answers.insert(
        "/api/network/options".into(),
        Ok(heartwood_cli::http::Response {
            status: 429,
            body: Vec::new(),
        }),
    );
    world.node.floor = Ok(FloorFacts {
        refused_now: false,
        refused_from: vec![100],
    });
    let report = run(&world, &scope("/nodes/node1"), &DoctorOptions::default());
    let find = |id: &str| {
        let mut found = report.findings.iter();
        found.find(|f| f.id.as_str() == id && f.subject == Subject::Relay)
    };
    // The configured block time is in force (one hour a block): three days and ten hours.
    let floor = find("version.floor").expect("version.floor");
    assert_eq!((floor.status, floor.advice.key), (Status::Warn, "later"));
    assert_eq!(
        fact_of(floor, "days"),
        Some(&heartwood_cli::doctor::report::Fact::Int(3))
    );
    assert_eq!(
        fact_of(floor, "hours"),
        Some(&heartwood_cli::doctor::report::Fact::Int(10))
    );
    // The version falls back on the supervisor's record, which is the build's own.
    let installed = find("version.installed").expect("version.installed");
    assert_eq!(
        (installed.status, installed.advice.key),
        (Status::Pass, "same")
    );
}

#[test]
fn the_onboarding_run_reads_each_of_the_five_routes_once() {
    let mut world = full_world(
        API_STATUS_PEERS,
        API_OPTIONS,
        API_CONFIGURATION,
        plain(API_BLOCK_2),
    );
    listening_at(&mut world, "0.0.0.0:6003");
    let _ = onboarding_finding(&world);
    let requests = world.api.requests.borrow();
    let paths: Vec<&str> = requests.iter().map(|(_, path)| path.as_str()).collect();
    assert_eq!(paths.len(), 5, "{paths:?}");
    assert_eq!(paths.iter().filter(|p| **p == "/api/block").count(), 1);
}

#[test]
fn the_indexer_is_checked_independently_of_the_relay_lock_it_holds() {
    use heartwood_cli::doctor::RoleSelection;
    use heartwood_cli::doctor::seams::Subject;
    use heartwood_cli::{Role, StatusRow, SupervisedStatus};
    let mut world = FakeWorld::default();
    let scope = scope("/nodes/node1");
    let options = DoctorOptions {
        roles: RoleSelection::Indexer,
        ..DoctorOptions::default()
    };
    let missing = run(&world, &scope, &options);
    assert!(missing.scope.roles.is_empty());
    assert!(
        missing
            .findings
            .iter()
            .any(|f| f.id.as_str() == "version.installed"
                && f.subject == Subject::Indexer
                && f.status == Status::Skipped)
    );
    assert!(
        missing
            .findings
            .iter()
            .any(|f| f.id.as_str() == "process.roles"
                && f.subject == Subject::Indexer
                && f.status == Status::Unknown)
    );
    for role in [Role::Relay, Role::Indexer] {
        let row = StatusRow {
            pid: Some(4242),
            name: scope.instance(role).name(),
            version: env!("CARGO_PKG_VERSION").into(),
            status: SupervisedStatus::OnlineSystemd,
            uptime: None,
            restarts: 0,
            cpu_percent: None,
            rss_bytes: None,
        };
        world.processes.rows.insert(role, (row, None));
    }
    for options in [options, DoctorOptions::default()] {
        let report = run(&world, &scope, &options);
        assert_eq!(report.scope.roles, [Role::Indexer]);
        let found = report
            .findings
            .iter()
            .filter(|f| f.id.as_str() == "process.roles")
            .map(|f| (f.subject, f.status))
            .collect::<Vec<_>>();
        assert_eq!(found, [(Subject::Indexer, Status::Pass)]);
        let versions: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.id.as_str() == "version.installed" && f.status != Status::Skipped)
            .map(|f| (f.subject, f.status))
            .collect();
        assert_eq!(versions, [(Subject::Indexer, Status::Pass)]);
        if options.roles == RoleSelection::Indexer {
            assert!(report.findings.iter().all(|f| f.status == Status::Skipped
                || matches!(f.subject, Subject::Host | Subject::Indexer)));
        }
    }
}

#[test]
fn a_lock_held_by_an_indexer_or_a_core_is_no_role_of_its_own() {
    use heartwood_cli::doctor::seams::{FileFacts, FileKind, Meta, Subject};
    use heartwood_cli::{Role, StatusRow, SupervisedStatus};
    let scope = scope("/nodes/node1");
    let files = |roles: &[Role], world: &mut FakeWorld| {
        for role in roles {
            let path = scope.instance(*role).lock_path();
            let own = Meta {
                kind: FileKind::File,
                mode: 0o600,
                uid: 1000,
                gid: 1000,
                size: 0,
                dev: 1,
                ino: 2,
                nlink: 1,
                modified_ms: 0,
            };
            let (target, link_target) = (None, None);
            let facts = FileFacts {
                path: path.clone(),
                own,
                target,
                link_target,
            };
            world.fs.facts.insert(path, Ok(facts));
        }
    };
    let roles = |world: &FakeWorld| {
        let report = run(world, &scope, &DoctorOptions::default());
        let found = report
            .findings
            .iter()
            .filter(|f| f.id.as_str() == "process.roles");
        let found: Vec<_> = found.map(|f| (f.subject, f.status)).collect();
        (report.scope.roles, found)
    };
    // A stopped indexer leaves the relay's lock file beside its own: no relay ran here.
    let mut world = FakeWorld::default();
    files(&[Role::Relay, Role::Indexer], &mut world);
    let (present, found) = roles(&world);
    assert_eq!(present, [Role::Indexer]);
    assert_eq!(found, [(Subject::Indexer, Status::Fail)]);
    // A running core holds the relay's and the forger's locks: they read as running, unsupervised.
    let mut world = FakeWorld::default();
    files(&[Role::Relay, Role::Forger, Role::Core], &mut world);
    for (role, status) in [
        (Role::Core, SupervisedStatus::Online),
        (Role::Relay, SupervisedStatus::OnlineUnsupervised),
        (Role::Forger, SupervisedStatus::OnlineUnsupervised),
    ] {
        let row = StatusRow {
            pid: (role == Role::Core).then_some(4242),
            name: scope.instance(role).name(),
            version: env!("CARGO_PKG_VERSION").into(),
            status,
            uptime: None,
            restarts: 0,
            cpu_percent: None,
            rss_bytes: None,
        };
        world.processes.rows.insert(role, (row, None));
    }
    let (present, found) = roles(&world);
    assert!(present.is_empty(), "{present:?}");
    assert!(
        found.iter().all(|(_, s)| *s == Status::Unknown),
        "{found:?}"
    );
    // Stopped, the core's lock files stay: no relay or forger to start.
    world.processes.rows.clear();
    let (present, found) = roles(&world);
    assert!(present.is_empty(), "{present:?}");
    assert!(
        found.iter().all(|(_, s)| *s == Status::Unknown),
        "{found:?}"
    );
    // A relay of its own still counts: running, or with its pid or state file.
    files(&[Role::Relay], &mut world);
    let pid = scope.instance(Role::Relay).pid_path();
    let facts = world.fs.facts[&scope.instance(Role::Relay).lock_path()].clone();
    world.fs.facts.insert(pid, facts);
    let (present, _) = roles(&world);
    assert_eq!(present, [Role::Relay]);
}

#[test]
fn validator_lookup_checks_the_local_chain_and_the_name_record() {
    use heartwood_cli::doctor::view::{Gathered, View};
    let address = doctor_cases::slots::ADDRESS;
    for (name, validator, holder, expected) in [
        ("example", true, address, Some(address)),
        ("wrong", true, address, None),
        ("example", false, address, None),
        ("example", true, "invalid", None),
    ] {
        let mut world = api_world(plain(API_STATUS));
        let document =
            serde_json::json!({"name":{"name":name, "validator":validator, "holder":holder}});
        world
            .api
            .answers
            .insert("/api/name".into(), plain(&document.to_string()));
        let scope = scope("/nodes/node1");
        let view = Gathered::new(&world, &scope, &DoctorOptions::default());
        assert_eq!(view.validator_address("example").as_deref(), expected);
        let bodies = world.api.bodies.borrow();
        let request: serde_json::Value = serde_json::from_str(bodies.last().unwrap()).unwrap();
        assert_eq!(request["name"], "example");
        assert_eq!(request["network_identifier"]["blockchain"], "iceroot");
    }
    let mut world = api_world(plain(API_STATUS));
    world.node.relay.as_mut().unwrap().chain.chain_id += 1;
    let scope = scope("/nodes/node1");
    let view = Gathered::new(&world, &scope, &DoctorOptions::default());
    assert_eq!(view.validator_address("example"), None);
    assert!(
        !world
            .api
            .requests
            .borrow()
            .iter()
            .any(|(_, path)| path == "/api/name")
    );
}

/// `/validator` is asked by address (or by name) and read for the status and the details of an
/// automatic resignation; an answer that is not the API's shape, or an error, is unknown.
#[test]
fn a_validator_s_status_is_read_from_the_local_relay_s_validator_route() {
    use heartwood_cli::doctor::sources::api::{ApiValidator, ApiValidatorStatus};
    use heartwood_cli::doctor::view::{Gathered, View};
    let address = doctor_cases::slots::ADDRESS;
    let resigned = serde_json::json!({"validator": {
        "name": "exampleval", "address": address, "status": "resigned_temporary",
        "resignation": {"reason": "inactivity", "height": 9000, "last_inactive_round": 160,
            "earliest_revoke_height": 9107},
        "registration_height": 1,
    }});
    let active = serde_json::json!({"validator": {"name": "exampleval", "status": "active"}});
    let unrevokable = serde_json::json!({"validator": {"status": "resigned_temporary",
        "resignation": {"reason": "inactivity", "height": 9000, "earliest_revoke_height": null}}});
    let odd = serde_json::json!({"validator": {"status": "jailed"}});
    let inactive = ApiValidator {
        status: ApiValidatorStatus::ResignedTemporary,
        inactivity: true,
        resigned_at: Some(9_000),
        earliest_revoke: Some(9_107),
    };
    for (who, document, expected) in [
        (address, resigned, Some(inactive)),
        (
            "exampleval",
            active,
            Some(ApiValidator {
                status: ApiValidatorStatus::Active,
                inactivity: false,
                resigned_at: None,
                earliest_revoke: None,
            }),
        ),
        (
            address,
            unrevokable,
            Some(ApiValidator {
                earliest_revoke: None,
                ..inactive
            }),
        ),
        (address, odd, None),
    ] {
        let mut world = api_world(plain(API_STATUS));
        world
            .api
            .answers
            .insert("/api/validator".into(), plain(&document.to_string()));
        let scope = scope("/nodes/node1");
        let view = Gathered::new(&world, &scope, &DoctorOptions::default());
        assert_eq!(view.validator_status(who).ok(), expected, "{who}");
        let bodies = world.api.bodies.borrow();
        let request: serde_json::Value = serde_json::from_str(bodies.last().unwrap()).unwrap();
        let key = if who == address { "address" } else { "name" };
        assert_eq!(
            request["validator_identifier"],
            serde_json::json!({ key: who })
        );
        assert_eq!(request["network_identifier"]["blockchain"], "iceroot");
    }
}

/// A role that keeps restarting writes its start error just before each start and is started
/// again at once, so its error capture is always older than its last start: it is read from up to
/// the restart window before that start. A role that does not restart is read from its start.
#[test]
fn the_error_capture_of_a_restarting_role_is_read_from_before_its_last_start() {
    use heartwood_cli::SupervisedStatus;
    use heartwood_cli::doctor::checks::process::capture_since;
    use heartwood_cli::doctor::seams::SupervisorFacts;
    let started = doctor_support::NOW_MS - 2_000;
    let with = |restarts, uptime_s| {
        let mut facts = doctor_cases::process::facts(SupervisedStatus::Online, restarts, uptime_s);
        facts.supervisor = Some(SupervisorFacts {
            started_at_ms: Some(started),
            restarts,
            unstable: 0,
            version: env!("CARGO_PKG_VERSION").into(),
        });
        facts
    };
    assert_eq!(capture_since(&with(13, 2)), Some(started - 600_000));
    assert_eq!(capture_since(&with(1, 2)), Some(started));
    assert_eq!(capture_since(&with(13, 3_600)), Some(started));
    // A role that fails at once is starting nearly all the time, between pauses of up to a minute.
    let mut launching = with(3, 0);
    launching.state = heartwood_cli::doctor::seams::role_state(SupervisedStatus::Launching);
    launching.row.uptime = None;
    assert_eq!(capture_since(&launching), Some(started - 600_000));
    launching.row.restarts = 2;
    assert_eq!(capture_since(&launching), Some(started));
    let mut none = with(13, 2);
    none.supervisor = None;
    assert_eq!(capture_since(&none), None);
}

/// The advice says only what the doctor can know: a binary whose change time is after the start
/// was changed, or its owner or mode, and a relay on another host attests its forger as one on
/// this host does.
#[test]
fn the_installed_and_relay_advice_says_only_what_the_doctor_can_know() {
    let docs = heartwood_cli::doctor::docs::docs().unwrap();
    let doc = |id: &str| docs.checks.iter().find(|doc| doc.id == id).unwrap();
    let started = &doc("version.installed").advice["started-before"];
    assert!(started.contains("owner or mode"), "{started}");
    for id in ["forger.hosts", "quorum.attestation"] {
        let doc = doc(id);
        for text in doc.advice.values().chain(doc.rules.values()) {
            let text = text.to_lowercase();
            assert!(
                !text.contains("check that the relay attests"),
                "{id}: {text}"
            );
            assert!(
                !text.contains("check that this relay attests"),
                "{id}: {text}"
            );
            assert!(!text.contains("so it attests the forger"), "{id}: {text}");
        }
    }
}

/// A forger attests through the first ready relay of its list only, so the advice for a relay
/// that no other node holds as a peer, the relay's own warning among it, says to list a reachable
/// relay first, which also moves the forger's block calls to it, and not to add one.
#[test]
fn the_advice_for_an_unreached_relay_says_to_list_a_reachable_relay_first() {
    let advice = "list a reachable relay first in the forgers' relays, which also moves their block calls to it";
    let docs = heartwood_cli::doctor::docs::docs().unwrap();
    let mut texts: Vec<(&str, &str)> = ["net.reachable", "quorum.attestation"]
        .into_iter()
        .map(|id| {
            let doc = docs.checks.iter().find(|doc| doc.id == id).unwrap();
            (id, doc.advice["unreached"].as_str())
        })
        .collect();
    texts.push(("the relay's warning", doctor_cases::UNASKED));
    for (id, text) in texts {
        assert!(!text.contains("as well"), "{id}: {text}");
        assert!(text.contains(advice), "{id}: {text}");
    }
}
