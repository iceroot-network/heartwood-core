//! `config` and `service` through the `heartwood` binary, in a scratch home: a configuration
//! published and given a forger key, the same commands in their colon spellings, the units
//! written and removed, and a forger started as a systemd unit starts it (`<role> run` with the
//! unit's own environment) named by `status` and kept by `stop`.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A scratch home and its five directories.
struct Node {
    root: PathBuf,
}

impl Node {
    fn new(test: &str) -> Node {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("core-config-service")
            .join(test);
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Node { root }
    }

    /// `heartwood args` with the node's directories, its home and no service manager named.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_heartwood"));
        command
            .args(args)
            .current_dir(&self.root)
            .env("HOME", &self.root);
        command
            .env_remove("HEARTWOOD_SERVICE_MANAGER")
            .env_remove("HEARTWOOD_SERVICE_UNIT")
            .env_remove("XDG_RUNTIME_DIR");
        for xdg in ["CONFIG", "DATA", "CACHE", "STATE"] {
            command.env_remove(format!("XDG_{xdg}_HOME"));
        }
        for (kind, dir) in [
            ("CONFIG", "config"),
            ("DATA", "data"),
            ("CACHE", "cache"),
            ("LOG", "log"),
            ("TEMP", "temp"),
        ] {
            command.env(format!("HEARTWOOD_PATH_{kind}"), self.root.join(dir));
        }
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }
}

/// `head`, then `flags`, then `more`, as one argument list.
fn line_of<'a>(head: &[&'a str], flags: &[&'a str], more: &[&'a str]) -> Vec<&'a str> {
    [head, flags, more].concat()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn replaced_key_files_name_both_ids_and_the_commands_that_rewrite_the_references() {
    use heartwood_cli::key::{self, Cost, KeyKind, Passphrase};
    use heartwood_primitives::{Address, Hrp};

    let node = Node::new("replaced-sealed-keys");
    let config = node.root.join("config");
    fs::create_dir(&config).unwrap();
    let pass = Passphrase::from_text("scratch key file");
    let cost = Cost {
        memory_mib: 19,
        iterations: 2,
    };
    let seal = |path: &Path| {
        key::new(path, KeyKind::MlDsa65, cost, &pass)
            .unwrap()
            .key_id
    };
    let address = Address::ZERO.to_text(Hrp::Tice);
    let key = config.join("replacement.key");
    let expected = seal(&key);
    let replacement = config.join("new.key");
    let actual = seal(&replacement);
    let node_args = [
        "config",
        "node-key",
        "--network",
        "testnet",
        "--keystore",
        "replacement.key",
        "--force",
    ];
    let forger_args = [
        "config",
        "forger",
        "--network",
        "testnet",
        "--address",
        &address,
        "--consensus-keystore",
        "replacement.key",
        "--force",
    ];
    for config_args in [&node_args[..], &forger_args] {
        let written = node.run(config_args);
        assert!(written.status.success(), "{}", text(&written.stderr));
    }
    fs::rename(&replacement, &key).unwrap();
    let refused = node.run(&[
        "config",
        "node-key",
        "--network",
        "testnet",
        "--show-node-id",
    ]);
    let error = self::text(&refused.stderr);
    assert!(!refused.status.success(), "{error}");
    assert!(
        error.contains(&format!("node-key.json expects {expected}")),
        "{error}"
    );
    for (role, metadata, args) in [
        ("relay", "node-key.json", &node_args[..]),
        ("forger", "validators.json", &forger_args[..]),
    ] {
        let refused = node.run(&[role, "start", "--network", "testnet"]);
        let error = text(&refused.stderr);
        assert!(!refused.status.success(), "{error}");
        for part in [
            key.to_str().unwrap(),
            &format!("{metadata} expects {expected}"),
            &format!("holds key id {actual}"),
            &format!("heartwood {}", args.join(" ")),
        ] {
            assert!(error.contains(part), "{error}");
        }
        let repaired = node.run(args);
        assert!(repaired.status.success(), "{}", text(&repaired.stderr));
        let checked = node.run(&[role, "start", "--network", "testnet"]);
        assert!(
            text(&checked.stderr).contains("give --passphrase-file"),
            "{}",
            text(&checked.stderr)
        );
    }

    let pending = config.join("pending.key");
    seal(&pending);
    let pending_args = [
        "config",
        "forger",
        "--network",
        "testnet",
        "--address",
        &address,
        "--next-consensus-keystore",
        "pending.key",
    ];
    let written = node.run(&pending_args);
    assert!(written.status.success(), "{}", text(&written.stderr));
    seal(&replacement);
    fs::rename(&replacement, &pending).unwrap();
    let refused = node.run(&["forger", "start", "--network", "testnet"]);
    let error = text(&refused.stderr);
    assert!(!refused.status.success(), "{error}");
    assert!(
        error.contains(&format!("{address} (pendingConsensus)")),
        "{error}"
    );
    assert!(
        error.contains(&format!("heartwood {}", pending_args.join(" "))),
        "{error}"
    );
}

#[test]
fn service_writes_and_removes_a_unit_and_prints_the_commands() {
    let node = Node::new("service");
    let (out, flags) = (
        node.root.join("units"),
        ["--token", "t", "--network", "devnet"],
    );
    let out = out.to_str().unwrap();
    let line = |head: &[&'static str], more: &[&str]| -> Vec<String> {
        head.iter()
            .chain(&flags)
            .chain(more)
            .map(|w| (*w).to_owned())
            .collect()
    };
    let run = |args: Vec<String>| node.run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    let unit = Path::new(out).join("t-devnet-relay.service");
    let installed = run(line(
        &["service", "install", "--role", "relay"],
        &["--out", out],
    ));
    assert!(installed.status.success(), "{}", text(&installed.stderr));
    let said = text(&installed.stdout);
    assert!(
        said.contains("systemctl --user enable --now t-devnet-relay.service"),
        "{said}"
    );
    let unit_text = fs::read_to_string(&unit).unwrap();
    let program = env!("CARGO_BIN_EXE_heartwood");
    assert!(unit_text.contains(&format!(
        "ExecStart={program} relay run --token=t --network=devnet"
    )));
    assert!(unit_text.contains("Environment=HEARTWOOD_SERVICE_MANAGER=systemd"));
    // The unit names the directories the command resolved: the moved data directory here.
    let data = node.root.join("data");
    let expected = format!("Environment=HEARTWOOD_PATH_DATA={}", data.display());
    assert!(unit_text.lines().any(|l| l == expected), "{unit_text}");
    // And a data directory an XDG variable moves, which the service manager would not have.
    let xdg = node.root.join("xdg");
    let moved = node
        .command(&line_of(
            &["service", "install", "--role", "relay"],
            &flags,
            &["--out", out],
        ))
        .env_remove("HEARTWOOD_PATH_DATA")
        .env("XDG_DATA_HOME", &xdg)
        .output()
        .unwrap();
    assert!(moved.status.success(), "{}", text(&moved.stderr));
    let unit_text = fs::read_to_string(&unit).unwrap();
    let expected = format!(
        "Environment=HEARTWOOD_PATH_DATA={}",
        xdg.join("t/devnet").display()
    );
    assert!(unit_text.lines().any(|l| l == expected), "{unit_text}");
    // A system unit with no directory is printed, not written.
    let printed = run(line(
        &["service:install", "--role", "forger", "--system"],
        &[],
    ));
    assert!(printed.status.success(), "{}", text(&printed.stderr));
    let said = text(&printed.stdout);
    assert!(
        said.starts_with("[Unit]\n") && said.contains("WantedBy=multi-user.target"),
        "{said}"
    );
    assert!(!node.root.join(".config").exists());
    // A role that is no role is a usage error.
    assert!(
        !run(line(&["service", "install", "--role", "node"], &[]))
            .status
            .success()
    );
    let removed = run(line(
        &["service:uninstall", "--role", "relay"],
        &["--out", out],
    ));
    assert!(removed.status.success(), "{}", text(&removed.stderr));
    assert!(!unit.exists());
    assert!(
        !run(line(
            &["service", "uninstall", "--role", "relay"],
            &["--out", out]
        ))
        .status
        .success()
    );
    // With no directory the unit goes into the user manager's own; enabled there, uninstall
    // keeps it, exits 1 and names the step that disables it first.
    let placed = run(line(&["service", "install", "--role", "relay"], &[]));
    assert!(placed.status.success(), "{}", text(&placed.stderr));
    let own = node.root.join(".config/systemd/user");
    let unit = own.join("t-devnet-relay.service");
    assert!(unit.is_file());
    let wants = own.join("default.target.wants");
    fs::create_dir_all(&wants).unwrap();
    std::os::unix::fs::symlink(&unit, wants.join("t-devnet-relay.service")).unwrap();
    let kept = run(line(&["service", "uninstall", "--role", "relay"], &[]));
    assert_eq!(kept.status.code(), Some(1), "{}", text(&kept.stderr));
    assert!(
        text(&kept.stderr).contains("systemctl --user disable --now t-devnet-relay.service"),
        "{}",
        text(&kept.stderr)
    );
    assert!(unit.is_file());
    fs::remove_file(wants.join("t-devnet-relay.service")).unwrap();
    let removed = run(line(&["service", "uninstall", "--role", "relay"], &[]));
    assert!(removed.status.success(), "{}", text(&removed.stderr));
    assert!(!unit.exists());
}

#[test]
fn the_help_of_service_install_names_every_role_the_command_accepts() {
    let node = Node::new("help-roles");
    for sub in ["install", "uninstall"] {
        let help = node.run(&["service", sub, "--help"]);
        assert!(help.status.success(), "{}", text(&help.stderr));
        let said = text(&help.stdout);
        let line = said
            .lines()
            .find(|line| line.contains("The role the unit runs"))
            .unwrap_or_else(|| panic!("no role line in the help of service {sub}:\n{said}"));
        for role in heartwood_cli::Role::ALL {
            assert!(
                line.contains(role.name()),
                "the help of service {sub} does not name the role {role}: {line}"
            );
        }
    }
}

#[test]
fn install_persists_the_assertion_and_warns_only_about_missing_records() {
    use heartwood_forger::first_start::NEVER_SIGNED_RISK;
    use heartwood_forger::signing_record_by_validator::record_path;
    use heartwood_primitives::{Address, Hrp};
    use serde_json::json;

    let node = Node::new("never-signed");
    let config = node.root.join("config");
    let data = node.root.join("data");
    let out = node.root.join("unit files");
    let passphrase = node.root.join("pass file");
    let a = Address::from_bytes([1; 32]);
    let b = Address::from_bytes([2; 32]);
    let first = a.to_text(Hrp::Tice);
    let second = b.to_text(Hrp::Tice);
    let configured = |address: &str, id: &str| json!({"address": address, "consensus": {"keystore": "unused.key", "keyId": id.repeat(32)}});
    let crypto = config.join("crypto");
    fs::create_dir_all(&crypto).unwrap();
    fs::write(
        crypto.join("network.json"),
        r#"{"name":"devnet","chainId":1,"hrp":"tice","epoch":"2026-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    fs::write(
        crypto.join("milestones.json"),
        r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8,"finality.roundsBySlot":true}]}"#,
    ).unwrap();
    fs::write(crypto.join("genesisBlock.json"), "{}").unwrap();
    fs::write(crypto.join("exceptions.json"), "{}").unwrap();
    let keys = config.join("validators.json");
    let fixture = json!({
        "format": "heartwood-validator-keys/1",
        "validators": [configured(&first, "01"), configured(&second, "02")],
    });
    fs::write(&keys, fixture.to_string()).unwrap();
    fs::set_permissions(keys, fs::Permissions::from_mode(0o600)).unwrap();
    let record = record_path(&data, &b);
    fs::create_dir_all(record.parent().unwrap()).unwrap();
    fs::write(&record, []).unwrap();

    let args = [
        "service",
        "install",
        "--role",
        "forger",
        "--network",
        "devnet",
        "--token",
        "unit",
        "--passphrase-file",
        passphrase.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ];
    let unit = out.join("unit-devnet-forger.service");
    let preview = node.run(&[&args[..], &["--dry-run"]].concat());
    assert!(preview.status.success(), "{}", text(&preview.stderr));
    assert!(text(&preview.stderr).contains(&format!("missing signing records for {first}.")));
    assert!(text(&preview.stdout).starts_with("[Unit]\n"));
    assert!(!out.exists());

    fs::write(&out, "not a directory").unwrap();
    let failed = node.run(&args);
    assert!(!failed.status.success());
    let stderr = text(&failed.stderr);
    assert!(
        stderr.starts_with(&format!("Warning: missing signing records for {first}.")),
        "{stderr}"
    );
    fs::remove_file(&out).unwrap();

    let plain = node.run(&args);
    assert!(plain.status.success(), "{}", text(&plain.stderr));
    let warning = text(&plain.stderr);
    assert!(
        warning.contains(&format!("missing signing records for {first}.")),
        "{warning}"
    );
    assert!(warning.contains(&format!(
        "heartwood service install --role forger --token unit --network devnet --out '{}' --passphrase-file '{}' --never-signed {first}",
        out.display(), passphrase.display()
    )), "{warning}");
    assert!(!warning.contains(&second), "{warning}");
    assert!(
        !fs::read_to_string(&unit)
            .unwrap()
            .contains("--never-signed")
    );
    assert!(!record_path(&data, &a).exists());
    assert_eq!(preview.stdout, fs::read(&unit).unwrap());
    let explicit = node.run(&[&args[..], &["--dry-run", "--never-signed", &first]].concat());
    assert!(explicit.status.success(), "{}", text(&explicit.stderr));
    assert!(text(&explicit.stdout).contains(&format!("--never-signed {first}")));
    assert!(text(&explicit.stderr).contains(NEVER_SIGNED_RISK));
    assert_eq!(preview.stdout, fs::read(&unit).unwrap());

    let pair = format!("{first},{second}");
    for addresses in [
        vec![],
        vec![first.as_str(), second.as_str()],
        vec![pair.as_str()],
    ] {
        let explicit = [&args[..], &["--never-signed"], &addresses].concat();
        let installed = node.run(&explicit);
        assert!(installed.status.success(), "{}", text(&installed.stderr));
        assert_eq!(
            text(&installed.stderr).trim(),
            format!("Warning: {NEVER_SIGNED_RISK}")
        );
        let expected = if addresses.is_empty() {
            "--never-signed".to_owned()
        } else {
            format!("--never-signed {first},{second}")
        };
        let written = fs::read_to_string(&unit).unwrap();
        assert!(
            written
                .lines()
                .any(|line| line.starts_with("ExecStart=") && line.ends_with(&expected)),
            "{written}"
        );
    }
    let mut relay = args;
    relay[3] = "relay";
    let wrong_role = node.run(&[&relay[..], &["--never-signed"]].concat());
    assert!(!wrong_role.status.success());
    assert!(!out.join("unit-devnet-relay.service").exists());
}

#[cfg(feature = "devnet")]
#[test]
#[ignore = "integration"]
fn plain_service_start_signs_the_first_slot_after_a_foreground_trial() {
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};

    use heartwood_forger::signing_record_by_validator::{SigningRecordByValidator, record_path};
    use heartwood_primitives::Address;

    struct Foreground(Child);
    impl Drop for Foreground {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct Relay<'a>(&'a dyn Fn(&[&str]) -> Output);
    impl Drop for Relay<'_> {
        fn drop(&mut self) {
            (self.0)(&["stop", "--role", "relay", "--kill"]);
        }
    }

    let scratch = Node::new("first-slot");
    let root = scratch.root.join("devnet");
    let devnet = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_heartwood"))
            .args(["devnet", "--dir"])
            .arg(&root)
            .args(args)
            .env("HOME", &scratch.root)
            .output()
            .unwrap()
    };
    let success = |out: Output| {
        assert!(
            out.status.success(),
            "{}\n{}",
            text(&out.stdout),
            text(&out.stderr)
        );
    };
    // Generating the genesis and opening both sets of validator links can take several
    // dozen seconds on a shared runner. Keep slot 1 ahead of the service start.
    success(devnet(&[
        "init",
        "--validators",
        "1",
        "--rounds-by-slot",
        "--epoch-delay",
        "75",
        "--address-prefix",
        "127.13.51",
    ]));
    let _relay = Relay(&devnet);
    success(devnet(&["start", "--role", "relay", "--keep-epoch"]));
    let node = Node {
        root: root.join("node1"),
    };
    let log = node.root.join("foreground.log");
    let mut trial = Foreground(
        node.command(&[
            "forger",
            "run",
            "--token",
            "node1",
            "--network",
            "devnet",
            "--never-signed",
        ])
        .stdout(fs::File::create(&log).unwrap())
        .stderr(Stdio::null())
        .spawn()
        .unwrap(),
    );
    let records = record_path(&node.root.join("data"), &Address::ZERO);
    let records = records.parent().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !records.is_dir() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(records.is_dir(), "{}", fs::read_to_string(&log).unwrap());
    let refused = node
        .command(&[
            "forger",
            "run",
            "--token",
            "node1",
            "--network",
            "devnet",
            "--never-signed",
        ])
        .env("HEARTWOOD_SERVICE_MANAGER", "systemd")
        .env("HEARTWOOD_SERVICE_UNIT", "node1-devnet-forger.service")
        .output()
        .unwrap();
    let error = text(&refused.stderr);
    assert!(!refused.status.success(), "{error}");
    assert!(
        error.contains("node1-devnet-forger") && error.contains("started by hand"),
        "{error}"
    );
    assert!(
        error.contains("heartwood forger stop --network devnet --token node1"),
        "{error}"
    );
    assert!(
        Command::new("kill")
            .args(["-INT", &trial.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert!(trial.0.wait().unwrap().success());
    assert_eq!(records.read_dir().unwrap().count(), 0);

    success(node.run(&[
        "service",
        "install",
        "--role",
        "forger",
        "--token",
        "node1",
        "--network",
        "devnet",
        "--never-signed",
    ]));
    let bin = node.root.join("bin");
    fs::create_dir(&bin).unwrap();
    let systemctl = bin.join("systemctl");
    // The test has no service manager. Its stand-in starts the actual ExecStart from the unit.
    // The generated fixture arguments are plain words with no quoting or expansion.
    fs::write(
        &systemctl,
        r#"#!/bin/sh
set -ef
case "$2" in
    start)
        args=$(sed -n 's/^ExecStart=.* forger run //p' "$HOME/.config/systemd/user/$3")
        test -n "$args"
        HEARTWOOD_SERVICE_MANAGER=systemd HEARTWOOD_SERVICE_UNIT="$3" HEARTWOOD_SERVICE_SCOPE=user \
            "$TEST_HEARTWOOD" forger run $args </dev/null >"$HOME/installed.log" 2>&1 &
        echo "$!" > "$HOME/unit.pid"
        ;;
    is-active) echo active ;;
    show) cat "$HOME/unit.pid" ;;
    stop) kill -INT "$(cat "$HOME/unit.pid")" ;;
    *) exit 1 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(systemctl, fs::Permissions::from_mode(0o700)).unwrap();
    let systemd = |args: &[&str]| {
        let mut command = node.command(args);
        command
            .env(
                "PATH",
                std::env::join_paths([bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
                    .unwrap(),
            )
            .env("TEST_HEARTWOOD", env!("CARGO_BIN_EXE_heartwood"))
            .env("XDG_RUNTIME_DIR", &node.root)
            .env("DBUS_SESSION_BUS_ADDRESS", "test")
            .output()
            .unwrap()
    };
    // Stop the started process on assertion failure too.
    struct Unit<'a>(&'a dyn Fn(&[&str]) -> Output);
    impl Drop for Unit<'_> {
        fn drop(&mut self) {
            (self.0)(&["stop", "forger", "--token", "node1", "--network", "devnet"]);
        }
    }
    let unit = Unit(&systemd);
    success(systemd(&[
        "start",
        "forger",
        "--token",
        "node1",
        "--network",
        "devnet",
    ]));
    success(devnet(&["wait", "--height", "2", "--timeout", "120"]));
    drop(unit);

    let signed_first = records.read_dir().unwrap().flatten().any(|entry| {
        let bytes = fs::read(entry.path()).unwrap();
        let record = SigningRecordByValidator::from_text(&bytes).unwrap();
        record.last.height == 2 && record.last.slot == 1
    });
    assert!(
        signed_first,
        "{}",
        fs::read_to_string(node.root.join("installed.log")).unwrap()
    );
}
