//! `config` and `service` through the `heartwood` binary, in a scratch home: a configuration
//! published and given a forger key, the same commands in their colon spellings, the units
//! written and removed, and a forger started as a systemd unit starts it (`<role> run` with the
//! unit's own environment) named by `status` and kept by `stop`.

mod common;

use std::fs;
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
