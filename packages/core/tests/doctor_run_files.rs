mod doctor_support;

use doctor_support::Node;
use heartwood_cli::doctor::HostProcesses;
use heartwood_cli::doctor::seams::{NodeView, NodeViewError, ProcessView, WindowStart};
use heartwood_cli::{ProcessError, Role};

/// A state file as a supervisor writes it.
const STATE: &str = r#"{
  "name": "node1-devnet-relay",
  "status": "online",
  "supervisorPid": 41,
  "pid": 42,
  "argv": ["heartwood", "relay", "run"],
  "startedAt": 1700000000000,
  "restarts": 2,
  "unstable": 0,
  "lastExit": null,
  "version": "1.0.0"
}
"#;

#[test]
fn linked_run_files_are_refused_at_their_open_and_their_targets_left_unchanged() {
    let node = Node::new("run-file-links", "");
    let relay = node.instance(Role::Relay);
    std::fs::create_dir_all(relay.lock_path().parent().unwrap()).unwrap();

    // A held lock behind a link at the lock path.
    let lock_target = node.root.join("lock-target");
    std::fs::write(&lock_target, "untouched").unwrap();
    let lock = std::fs::File::open(&lock_target).unwrap();
    lock.lock().unwrap();
    std::os::unix::fs::symlink(&lock_target, relay.lock_path()).unwrap();
    assert_eq!(
        node.view()
            .store_window(&relay, &[], WindowStart::Height(1)),
        Err(NodeViewError::RelayNotRunning)
    );
    assert!(HostProcesses.status(&relay).is_err());
    // Left unchanged: these checks show nothing was written, not that nothing was read.
    assert_eq!(std::fs::read_to_string(&lock_target).unwrap(), "untouched");

    // The same valid state is read through a regular file, and refused through a link.
    std::fs::write(relay.state_path(), STATE).unwrap();
    let read = HostProcesses.supervisor(&relay).unwrap().unwrap();
    assert_eq!(
        (read.started_at_ms, read.restarts),
        (Some(1_700_000_000_000), 2)
    );
    assert_eq!(read.version, "1.0.0");
    std::fs::remove_file(relay.state_path()).unwrap();
    let state_target = node.root.join("state-target");
    std::fs::write(&state_target, STATE).unwrap();
    std::os::unix::fs::symlink(&state_target, relay.state_path()).unwrap();
    match HostProcesses.supervisor(&relay) {
        Err(ProcessError::Io { path, .. }) => assert_eq!(path, relay.state_path()),
        other => panic!("a linked state file was not refused at its open: {other:?}"),
    }
    assert_eq!(std::fs::read_to_string(&state_target).unwrap(), STATE);
}

#[test]
fn doctor_reads_per_validator_records_and_reports_a_named_missing_record() {
    use heartwood_cli::doctor::registry::CheckId;
    use heartwood_cli::doctor::{DoctorOptions, DoctorScope, HostWorld, run};
    use heartwood_forger::signing_record_by_validator::{SigningRecordByValidator, record_path};
    use heartwood_primitives::{Address, Hrp};
    use serde_json::json;
    use std::fs;

    let node = Node::new("validator-record-check", "");
    node.write(
        "crypto/network.json",
        &json!({
            "name": "devnet",
            "chainId": 1,
            "hrp": "tice",
            "epoch": "2026-01-01T00:00:00Z",
            "genesisHash": "06".repeat(32),
        })
        .to_string(),
    );
    node.write("crypto/milestones.json",
        r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8,"finality.roundsBySlot":true}]}"#);
    node.write("crypto/genesisBlock.json", "{}");
    node.write("crypto/exceptions.json", "{}");
    node.app(
        json!([]),
        json!({"relays": [
            {"address": "127.0.0.1", "port": 6102, "nodeId": "01".repeat(32)}
        ]}),
    );
    // A doctor check does not need to open the key file.
    node.write("validators.json", "unreadable as configuration");
    let mut instance = node.instance(Role::Forger);
    instance.network = "devnet".into();
    fs::create_dir_all(instance.lock_path().parent().unwrap()).unwrap();
    fs::write(instance.lock_path(), "").unwrap();
    let view = node.view();
    let facts = view.forger(&instance).unwrap();
    assert!(facts.records_by_validator());
    let scope = DoctorScope::of(&instance, None, None);
    let world = HostWorld::new(&scope, &view);
    let check = |validators| {
        let report = run(
            &world,
            &scope,
            &DoctorOptions {
                checks: vec![CheckId::parse("forger.signing-record").unwrap()],
                validators,
                ..DoctorOptions::default()
            },
        );
        let text = heartwood_cli::doctor::render::render_text(&report, false);
        if report
            .findings
            .iter()
            .any(|f| f.advice.key == "validator-missing")
        {
            for phrase in [
                "requires an existing record",
                "a synced relay shows no block",
                "never signed on this chain",
                "unpublished blocks",
                "no other forger",
                "heartwood service install --role forger",
                "heartwood core run",
                "--never-signed ADDRESS",
                "If already set, wait for the first signature",
                "unsure, stop",
                "Remove the flag after the first signature",
            ] {
                assert!(text.contains(phrase), "{phrase} missing in {text}");
            }
        } else {
            assert!(!text.contains("--never-signed"), "{text}");
        }
        report
            .findings
            .iter()
            .map(|f| f.advice.key)
            .collect::<Vec<_>>()
    };
    let address = Address::from_bytes([7; 32]);
    let missing = || Address::from_bytes([8; 32]).to_text(Hrp::Tice);
    assert_eq!(check(Vec::new()), ["validator-missing"]);

    let file = record_path(&instance.paths.data, &address);
    let dir = file.parent().unwrap();
    assert_eq!(dir, facts.signing_record);
    fs::create_dir_all(dir).unwrap();
    node.chmod(dir.parent().unwrap(), 0o700);
    node.chmod(dir, 0o700);
    let record = json!({
        "format": "heartwood-signing-record-by-validator/1",
        "chainId": facts.chain.chain_id,
        "genesisHash": facts.chain.genesis_hash,
        "validator": "07".repeat(32),
        "keyId": "08".repeat(32),
        "height": 1,
        "slot": 1,
        "blockId": "09".repeat(32),
        "bytes": "00",
        "maxHeightPreviouslyForged": 0,
        "maxHeightPrevoted": 0,
        "confirmedAt": null,
    });
    let record = SigningRecordByValidator::from_value(&record).unwrap();
    fs::write(&file, record.to_text()).unwrap();
    node.chmod(&file, 0o600);
    assert_eq!(check(vec![address.to_text(Hrp::Tice)]), ["pass"]);
    let mut keys = check(vec![missing()]);
    keys.sort_unstable();
    assert_eq!(keys, ["pass", "validator-missing"]);

    fs::write(&file, "{}").unwrap();
    assert_eq!(check(Vec::new()), ["unparsed"]);
}

#[test]
fn doctor_reads_the_election_floor_by_entry_height_even_inside_a_round() {
    use heartwood_crypto::managers::config::election_milestone;
    use serde_json::json;

    let node = Node::new("election-floor-check", "");
    let mut relay = node.instance(Role::Relay);
    relay.network = "devnet".into();
    let view = node.view();
    node.write(
        "crypto/network.json",
        &json!({
            "name": "devnet", "chainId": 1, "hrp": "tice",
            "ports": {"api": 6003, "p2p": 6002, "indexer": 6004},
            "epoch": "2026-01-01T00:00:00Z", "genesisHash": "06".repeat(32),
        })
        .to_string(),
    );
    node.write("crypto/genesisBlock.json", "{}");
    node.write("crypto/exceptions.json", "{}");
    let first = json!({
        "height": 1, "activeValidators": 53, "blockTime": 8,
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true,
        "protocolVersion": 2, "p2p.minimumVersions": [">=0.1.0"]
    });
    node.write(
        "crypto/milestones.json",
        &json!({"milestones":[first]}).to_string(),
    );
    let upgrade = || view.relay(&relay).unwrap().chain.election_upgrade;
    assert_eq!(upgrade(), None);
    let at = 80;
    node.write(
        "crypto/milestones.json",
        &json!({"milestones":[first, election_milestone(at)]}).to_string(),
    );
    assert_eq!(upgrade(), Some((at, "0.2.0".into())));
    let floor = |version, height| view.floor(&relay, version, height).unwrap();
    assert_eq!(view.build().version, "0.2.3");
    for old in ["0.1.0", "0.2.0-testnet.1"] {
        let before = floor(old, at - 1);
        assert!(!before.refused_now);
        assert_eq!(before.refused_from, vec![at]);
        assert!(floor(old, at).refused_now);
    }
    for height in [at - 1, at, at + 1] {
        let new = floor(view.build().version, height);
        assert!(!new.refused_now);
        assert!(new.refused_from.is_empty());
    }
}

#[test]
fn doctor_reports_the_warnings_of_the_forger_s_configuration() {
    use heartwood_cli::doctor::registry::CheckId;
    use heartwood_cli::doctor::{DoctorOptions, DoctorScope, HostWorld, run};
    use serde_json::json;
    use std::fs;

    let node = Node::new("forger-config-warnings", "");
    node.write(
        "crypto/network.json",
        &json!({
            "name": "devnet",
            "chainId": 1,
            "hrp": "tice",
            "epoch": "2026-01-01T00:00:00Z",
            "genesisHash": "06".repeat(32),
        })
        .to_string(),
    );
    node.write(
        "crypto/milestones.json",
        r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8}]}"#,
    );
    node.write("crypto/genesisBlock.json", "{}");
    node.write("crypto/exceptions.json", "{}");
    // A mistyped option: the forger starts on the default and warns that it does not read it.
    node.app(
        json!([]),
        json!({
            "relays": [{"address": "127.0.0.1", "port": 6102, "nodeId": "01".repeat(32)}],
            "localAdress": "127.0.0.1",
        }),
    );
    node.write("validators.json", "unreadable as configuration");
    let mut instance = node.instance(Role::Forger);
    instance.network = "devnet".into();
    fs::create_dir_all(instance.lock_path().parent().unwrap()).unwrap();
    fs::write(instance.lock_path(), "").unwrap();
    let view = node.view();
    let scope = DoctorScope::of(&instance, None, None);
    let world = HostWorld::new(&scope, &view);
    let report = run(
        &world,
        &scope,
        &DoctorOptions {
            checks: vec![CheckId::parse("config.load").unwrap()],
            ..DoctorOptions::default()
        },
    );
    let forger: Vec<_> = (report.findings.iter())
        .filter(|f| f.subject == heartwood_cli::doctor::seams::Subject::Forger)
        .collect();
    assert_eq!(forger.len(), 1, "{:#?}", report.findings);
    assert_eq!(forger[0].advice.key, "warnings", "{:#?}", forger[0]);
    let texts: Vec<&str> = forger[0]
        .untrusted
        .iter()
        .map(|u| u.text.as_str())
        .collect();
    assert!(texts.iter().any(|t| t.contains("localAdress")), "{texts:?}");
}

/// A package listed twice in a profile of `app.json`: the forger's loader refuses the file, so the
/// doctor's `config.load` fails for the forger instead of passing.
#[test]
fn doctor_fails_the_forger_s_configuration_that_lists_a_package_twice() {
    use heartwood_cli::doctor::registry::CheckId;
    use heartwood_cli::doctor::{DoctorOptions, DoctorScope, HostWorld, run};
    use serde_json::{Value, json};
    use std::fs;

    let node = Node::new("forger-config-twice", "");
    node.write(
        "crypto/network.json",
        &json!({
            "name": "devnet",
            "chainId": 1,
            "hrp": "tice",
            "epoch": "2026-01-01T00:00:00Z",
            "genesisHash": "06".repeat(32),
        })
        .to_string(),
    );
    node.write(
        "crypto/milestones.json",
        r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8}]}"#,
    );
    node.write("crypto/genesisBlock.json", "{}");
    node.write("crypto/exceptions.json", "{}");
    let relays = json!([{"address": "127.0.0.1", "port": 6102, "nodeId": "01".repeat(32)}]);
    node.app(json!([]), json!({"relays": relays}));
    let path = node.config().join("app.json");
    let mut app: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let plugins = app["forger"]["plugins"].as_array_mut().unwrap();
    plugins.push(json!({"package": "heartwood-forger", "options": {"relays": []}}));
    fs::write(&path, app.to_string()).unwrap();
    let mut instance = node.instance(Role::Forger);
    instance.network = "devnet".into();
    fs::create_dir_all(instance.lock_path().parent().unwrap()).unwrap();
    fs::write(instance.lock_path(), "").unwrap();
    let view = node.view();
    let scope = DoctorScope::of(&instance, None, None);
    let world = HostWorld::new(&scope, &view);
    let report = run(
        &world,
        &scope,
        &DoctorOptions {
            checks: vec![CheckId::parse("config.load").unwrap()],
            ..DoctorOptions::default()
        },
    );
    let forger: Vec<_> = (report.findings.iter())
        .filter(|f| f.subject == heartwood_cli::doctor::seams::Subject::Forger)
        .collect();
    assert_eq!(forger.len(), 1, "{:#?}", report.findings);
    assert_eq!(forger[0].advice.key, "refused", "{:#?}", forger[0]);
}

/// An IPv6 glob in the relay's lists that matches no peer: the relay starts with it, and the
/// doctor's `config.load` warns, naming the entry and the form that works in its printed text too,
/// where addresses are masked and an excerpt is cut. An entry the start refuses still fails.
#[test]
fn doctor_warns_of_a_list_entry_that_matches_no_peer() {
    use heartwood_cli::doctor::registry::CheckId;
    use heartwood_cli::doctor::seams::Subject;
    use heartwood_cli::doctor::{DoctorOptions, DoctorScope, HostWorld, render, run};
    use serde_json::{Value, json};
    use std::fs;

    let node = Node::new("relay-list-warnings", "");
    let network = json!({
        "name": "devnet",
        "chainId": 1,
        "hrp": "tice",
        "epoch": "2026-01-01T00:00:00Z",
        "genesisHash": "06".repeat(32),
    });
    node.write("crypto/network.json", &network.to_string());
    node.write(
        "crypto/milestones.json",
        r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8}]}"#,
    );
    node.write("crypto/genesisBlock.json", "{}");
    node.write("crypto/exceptions.json", "{}");
    node.write("peers.json", r#"{"list": []}"#);
    let mut instance = node.instance(Role::Relay);
    instance.network = "devnet".into();
    fs::create_dir_all(instance.lock_path().parent().unwrap()).unwrap();
    fs::write(instance.lock_path(), "").unwrap();
    let path = node.config().join("app.json");
    let first: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let load = |entry: &str| {
        let mut app = first.clone();
        for plugin in app["relay"]["plugins"].as_array_mut().unwrap() {
            if plugin["package"] == "heartwood-p2p" {
                plugin["options"]["blacklist"] = json!([entry]);
            } else if plugin["package"] == "heartwood-api" {
                // The network of this test names no port for it.
                plugin["options"] = json!({"server": {"http": {"port": 6103}}});
            }
        }
        fs::write(&path, app.to_string()).unwrap();
        let view = node.view();
        let scope = DoctorScope::of(&instance, None, None);
        let world = HostWorld::new(&scope, &view);
        let options = DoctorOptions {
            checks: vec![CheckId::parse("config.load").unwrap()],
            ..DoctorOptions::default()
        };
        let report = run(&world, &scope, &options);
        let relay = |f: &&heartwood_cli::doctor::report::Finding| f.subject == Subject::Relay;
        let key = report.findings.iter().find(relay).unwrap().advice.key;
        (key.to_owned(), render::render_text(&report, false))
    };
    let (key, shown) = load("2001:db8:0:0:*");
    assert_eq!(key, "warnings", "{shown}");
    for part in [
        "2001:db8:0:0:*",
        "blacklist",
        "matches no peer",
        "the first zero groups as",
        "::",
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    assert_eq!(load("203.0.113.0/24").0, "refused");
}
