//! `heartwood key ...` through the binary: the passphrase comes from a private file (the terminal
//! prompt opens `/dev/tty` and is not driven here), the key file is private, a wrong passphrase
//! exits with the one message that does not say which part was wrong, and no output shows a seed or
//! a passphrase. There is no flag or environment variable that carries the passphrase itself.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PASSPHRASE: &str = "a long enough passphrase";
const CHEAP: [&str; 4] = ["--memory-mib", "19", "--iterations", "2"];

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("core-key")
            .join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// A private file with `text`.
    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
}

fn heartwood(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_heartwood"))
        .args(args)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn field(out: &str, label: &str) -> String {
    let line = out.lines().find_map(|l| l.trim().strip_prefix(label));
    line.unwrap_or_else(|| panic!("no {label} in {out}"))
        .to_owned()
}

fn args<'a>(head: &[&'a str], tail: &[&'a str]) -> Vec<&'a str> {
    head.iter().chain(tail).copied().collect()
}

#[test]
fn key_new_inspect_change_passphrase_and_inspect_again() {
    let dir = Dir::new("flow");
    let pass = dir.file("pass", &format!("{PASSPHRASE}\n"));
    let key = dir.path("consensus.key");
    let (pass, key_arg) = (pass.to_str().unwrap(), key.to_str().unwrap());
    let made = heartwood(&args(
        &["key", "new", key_arg, "--passphrase-file", pass],
        &CHEAP,
    ));
    assert!(made.status.success(), "{}", text(&made.stderr));
    let out = text(&made.stdout);
    let (id, public) = (field(&out, "key id: "), field(&out, "public key: "));
    assert_eq!(id.len(), 64);
    assert!(!public.is_empty());
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!out.contains(PASSPHRASE) && !text(&made.stderr).contains(PASSPHRASE));

    // Without the passphrase: the file's own claims, no public key.
    let shown = heartwood(&["key", "inspect", key_arg]);
    let shown_out = text(&shown.stdout);
    assert!(shown.status.success());
    assert!(
        shown_out.contains(&id) && !shown_out.contains("public key"),
        "{shown_out}"
    );
    assert!(shown_out.contains("key kind: ml-dsa-65"));
    assert!(shown_out.contains("argon2id, 19 MiB, 2 passes, 1 lane"));

    // With it: the public key too.
    let opened = heartwood(&[
        "key",
        "inspect",
        key_arg,
        "--unlock",
        "--passphrase-file",
        pass,
    ]);
    assert_eq!(field(&text(&opened.stdout), "public key: "), public);

    // A second passphrase.
    let new_pass = dir.file("new-pass", "another long passphrase");
    let new_arg = new_pass.to_str().unwrap();
    let changed = heartwood(&args(
        &[
            "key",
            "change-passphrase",
            key_arg,
            "--passphrase-file",
            pass,
            "--new-passphrase-file",
            new_arg,
        ],
        &CHEAP,
    ));
    assert!(changed.status.success(), "{}", text(&changed.stderr));
    assert_eq!(field(&text(&changed.stdout), "key id: "), id);
    let old = heartwood(&[
        "key",
        "inspect",
        key_arg,
        "--unlock",
        "--passphrase-file",
        pass,
    ]);
    assert_eq!(old.status.code(), Some(1));
    assert_eq!(
        text(&old.stderr).trim(),
        "The passphrase is wrong, or the key file has been changed"
    );
    let new = heartwood(&[
        "key",
        "inspect",
        key_arg,
        "--unlock",
        "--passphrase-file",
        new_arg,
    ]);
    assert_eq!(field(&text(&new.stdout), "public key: "), public);
}

#[test]
fn key_encrypt_seals_the_relays_node_key_file_into_a_key_file_of_the_same_key() {
    let dir = Dir::new("encrypt");
    let config = dir.path("config");
    let made = Command::new(env!("CARGO_BIN_EXE_heartwood"))
        .args(["config", "node-key", "--token", "t", "--network", "devnet"])
        .env("HEARTWOOD_PATH_CONFIG", &config)
        .env("HEARTWOOD_PATH_DATA", dir.path("data"))
        .env("HEARTWOOD_PATH_CACHE", dir.path("cache"))
        .env("HEARTWOOD_PATH_LOG", dir.path("log"))
        .env("HEARTWOOD_PATH_TEMP", dir.path("temp"))
        .output()
        .unwrap();
    assert!(made.status.success(), "{}", text(&made.stderr));
    let node = text(&made.stdout);
    let plain = config.join("node-key.json");
    let pass = dir.file("pass", PASSPHRASE);
    let out = dir.path("node.key");
    let sealed = heartwood(&args(
        &[
            "key",
            "encrypt",
            plain.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--passphrase-file",
            pass.to_str().unwrap(),
        ],
        &CHEAP,
    ));
    assert!(sealed.status.success(), "{}", text(&sealed.stderr));
    let shown = text(&sealed.stdout);
    assert_eq!(field(&shown, "key id: "), field(&node, "key id: "));
    assert_eq!(field(&shown, "public key: "), field(&node, "public key: "));
    // The seed of the plain file is in no output.
    let seed = field(&fs::read_to_string(&plain).unwrap(), "\"seed\": \"");
    let seed = seed.trim_end_matches(['"', ',']);
    assert!(seed.len() >= 64, "{seed}");
    assert!(!shown.contains(seed) && !text(&sealed.stderr).contains(seed));
    assert!(plain.exists(), "the plain file is left in place");
    // A second run does not replace the key file.
    let again = heartwood(&args(
        &[
            "key",
            "encrypt",
            plain.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--passphrase-file",
            pass.to_str().unwrap(),
        ],
        &CHEAP,
    ));
    assert_eq!(again.status.code(), Some(1));
    assert!(
        text(&again.stderr).contains("exists already"),
        "{}",
        text(&again.stderr)
    );
}

#[test]
fn a_passphrase_file_others_can_read_is_refused() {
    let dir = Dir::new("open-pass");
    let pass = dir.file("pass", PASSPHRASE);
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o644)).unwrap();
    let key = dir.path("a.key");
    let made = heartwood(&args(
        &[
            "key",
            "new",
            key.to_str().unwrap(),
            "--passphrase-file",
            pass.to_str().unwrap(),
        ],
        &CHEAP,
    ));
    assert_eq!(made.status.code(), Some(1));
    assert!(
        text(&made.stderr).contains("make it private"),
        "{}",
        text(&made.stderr)
    );
    // The file is named as what it is, and the read-only mode (0400) is said too.
    let said = text(&made.stderr);
    assert!(said.contains("The passphrase file"), "{said}");
    assert!(!said.contains("The key file"), "{said}");
    assert!(said.contains("0400"), "{said}");
    assert!(!key.exists());
}

#[test]
fn a_key_file_others_can_read_is_refused_by_every_command() {
    let dir = Dir::new("open-key");
    let pass = dir.file("pass", PASSPHRASE);
    let key = dir.path("a.key");
    let (pass_arg, key_arg) = (pass.to_str().unwrap(), key.to_str().unwrap());
    assert!(
        heartwood(&args(
            &["key", "new", key_arg, "--passphrase-file", pass_arg],
            &CHEAP
        ))
        .status
        .success()
    );
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    let before = fs::read(&key).unwrap();
    for command in [
        vec!["key", "inspect", key_arg],
        vec![
            "key",
            "inspect",
            key_arg,
            "--unlock",
            "--passphrase-file",
            pass_arg,
        ],
        vec![
            "key",
            "change-passphrase",
            key_arg,
            "--passphrase-file",
            pass_arg,
            "--new-passphrase-file",
            pass_arg,
        ],
    ] {
        let out = heartwood(&command);
        assert_eq!(out.status.code(), Some(1), "{command:?}");
        assert!(
            text(&out.stderr).contains("make it private"),
            "{}",
            text(&out.stderr)
        );
    }
    assert_eq!(fs::read(&key).unwrap(), before);
}

#[test]
fn no_flag_takes_the_passphrase_and_the_environment_is_not_read() {
    let dir = Dir::new("no-flag");
    let key = dir.path("a.key");
    let key_arg = key.to_str().unwrap();
    for flag in ["--passphrase", "--password", "--passphrase-env"] {
        let out = heartwood(&["key", "new", key_arg, flag, PASSPHRASE]);
        assert_eq!(out.status.code(), Some(2), "{flag}");
    }
    let help = text(&heartwood(&["key", "new", "--help"]).stdout);
    assert!(help.contains("--passphrase-file"), "{help}");
    assert!(!help.contains("--passphrase "), "{help}");
    // With no terminal and no file, the command says so and does not read the environment.
    let detached = Command::new("setsid")
        .args([
            "--wait",
            env!("CARGO_BIN_EXE_heartwood"),
            "key",
            "new",
            key_arg,
        ])
        .env("PASSPHRASE", PASSPHRASE)
        .env("HEARTWOOD_PASSPHRASE", PASSPHRASE)
        .env("KEY_PASSPHRASE", PASSPHRASE)
        .stdin(std::process::Stdio::null())
        .output();
    if let Ok(out) = detached {
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
        assert!(
            text(&out.stderr).contains("no terminal"),
            "{}",
            text(&out.stderr)
        );
        assert!(!key.exists());
    }
}

#[test]
fn inspect_identifies_the_surviving_passphrase_before_and_after_replacement() {
    let dir = Dir::new("replacement");
    let old = dir.file("old", PASSPHRASE);
    let new = dir.file("new", "a different long passphrase");
    let key = dir.path("consensus.key");
    let (old, new, path) = (
        old.to_str().unwrap(),
        new.to_str().unwrap(),
        key.to_str().unwrap(),
    );
    let made = heartwood(&args(
        &["key", "new", path, "--passphrase-file", old],
        &CHEAP,
    ));
    assert!(made.status.success(), "{}", text(&made.stderr));
    let id = field(&text(&made.stdout), "key id: ");
    let change = |current| {
        heartwood(&args(
            &[
                "key",
                "change-passphrase",
                path,
                "--passphrase-file",
                current,
                "--new-passphrase-file",
                new,
            ],
            &CHEAP,
        ))
    };
    let inspect = |pass| {
        heartwood(&[
            "key",
            "inspect",
            path,
            "--unlock",
            "--passphrase-file",
            pass,
        ])
    };
    assert!(!change(new).status.success());
    assert_eq!(field(&text(&inspect(old).stdout), "key id: "), id);
    assert!(!inspect(new).status.success());

    // Permit the rename, then deny opening the parent for the directory sync.
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o300)).unwrap();
    let privileged = fs::File::open(&dir.0).is_ok();
    let changed = change(old);
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        changed.status.success(),
        privileged,
        "{}",
        text(&changed.stderr)
    );
    if !privileged {
        assert!(text(&changed.stderr).contains("was written but could not be made durable"));
    }
    assert_eq!(field(&text(&inspect(new).stdout), "key id: "), id);
    assert!(!inspect(old).status.success());
}
