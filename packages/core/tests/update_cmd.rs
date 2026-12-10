//! `heartwood update` as an operator types it, through the `heartwood` binary (feature
//! `test-program`), offline: each test builds a fake release in a directory (`--release-dir`): an
//! archive whose `heartwood` is a script that answers `version --verbose` as a release would,
//! `SHA256SUMS`, a channel file, and their ML-DSA-65 signatures by a key made in the test, which the
//! test build is told to trust (`--release-key`, a flag only test builds have). The binary updated
//! is a link to the built `heartwood` in the test's own directory, never the built file itself.
//!
//! Covered: `version --verbose`, `internal parse-argv`, `--check` and `--json`, the install and
//! `heartwood.prev`, `--rollback` and its refusals, the refusals of a release that is not signed by
//! the key, does not match its signed hash, or whose binary does not say it is the release, an
//! expired or missing channel file, an unstamped install without `--yes`, a second update while one
//! runs; and with a stub relay running under the supervisor: a relay whose recorded program is
//! another file is refused before any change, and a relay that does not come up on the new binary
//! is rolled back and started again on the old one.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use heartwood_primitives::mldsa::{self, MlDsaSeed};

const BIN: &str = env!("CARGO_BIN_EXE_heartwood");
const TAG: &str = "v0.1.0-testnet.3";

/// The fixed bytes before an ML-DSA-65 public key in its DER SubjectPublicKeyInfo.
const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// A release key made for one test.
struct Key(MlDsaSeed);

impl Key {
    fn new() -> Key {
        Key(MlDsaSeed::generate().unwrap())
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature = mldsa::sign_hedged(&self.0, message).unwrap();
        signature.as_bytes().to_vec()
    }

    fn spki(&self) -> Vec<u8> {
        [&SPKI_PREFIX[..], self.0.public_key().as_bytes()].concat()
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` for `secs` since 1970.
fn utc(secs: u64) -> String {
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // The civil date of a day count (the era-based algorithm).
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let (h, m, s) = (rest / 3600, rest % 3600 / 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The binary a release's archive holds: a script that says it is `release` with `features`.
fn script(release: &str, features: &str) -> String {
    format!(
        "#!/bin/sh\ncase \"$1 $2\" in\n  \"version --verbose\") printf '0.1.0\\nrelease: {release}\\ntarget: x86_64-linux\\nfeatures: {features}\\nstore_schema: 4\\n' ;;\n  \"internal parse-argv\") exit 0 ;;\n  *) echo \"new heartwood $*\" ;;\nesac\n"
    )
}

/// A scratch home: its directories, the linked binary, the release directory and the key.
struct Home {
    dir: PathBuf,
    key: Key,
}

impl Home {
    fn new(test: &str) -> Home {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("core-update-cmd")
            .join(test);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("release")).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        // A link to the built binary (the swap renames over the link's name, never into the
        // file), or a copy where a link cannot be made.
        let bin = dir.join("bin/heartwood");
        if fs::hard_link(BIN, &bin).is_err() {
            fs::copy(BIN, &bin).unwrap();
        }
        let home = Home {
            dir,
            key: Key::new(),
        };
        fs::write(home.dir.join("key.der"), home.key.spki()).unwrap();
        home
    }

    fn bin(&self) -> PathBuf {
        self.dir.join("bin/heartwood")
    }

    fn release(&self) -> PathBuf {
        self.dir.join("release")
    }

    fn update_dir(&self) -> PathBuf {
        self.dir.join("data/heartwood/update")
    }

    /// The linked binary with `args`, in this home.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(self.bin());
        command
            .args(args)
            .current_dir(&self.dir)
            .env("HOME", &self.dir)
            .env("HEARTWOOD_TEST_STUB_NODE", "1")
            .stdin(Stdio::null());
        for (name, dir) in [
            ("XDG_DATA_HOME", "data"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_CACHE_HOME", "cache"),
            ("XDG_STATE_HOME", "state"),
        ] {
            command.env(name, self.dir.join(dir));
        }
        for kind in ["CONFIG", "DATA", "CACHE", "LOG", "TEMP"] {
            command.env_remove(format!("HEARTWOOD_PATH_{kind}"));
        }
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// `heartwood update` with the release directory, the test key and `args`.
    fn update(&self, args: &[&str]) -> Output {
        let (dir, key) = (self.release(), self.dir.join("key.der"));
        let mut all = vec!["update", "--network", "testnet", "--release-dir"];
        all.extend([
            dir.to_str().unwrap(),
            "--release-key",
            key.to_str().unwrap(),
        ]);
        all.extend(args);
        self.run(&all)
    }

    /// A channel file naming `newest`, issued `issued` seconds from now and valid for `days`.
    fn channel(&self, newest: &str, issued: i64, days: u64) {
        let issued = now().checked_add_signed(issued).unwrap();
        let body = format!(
            r#"{{"format": 1, "network": "testnet", "newest": "{newest}", "lowest_supported": "v0.1.0-testnet.2", "issued": "{}", "expires": "{}"}}"#,
            utc(issued),
            utc(issued + days * 86_400)
        );
        let path = self.release().join("channel-testnet.json");
        fs::write(&path, &body).unwrap();
        let signature = self.key.sign(body.as_bytes());
        fs::write(path.with_extension("json.mldsa65.sig"), signature).unwrap();
    }

    /// The release of `TAG` with `binary` as its `heartwood`, `SHA256SUMS` signed by `signer`.
    fn publish(&self, binary: &str, signer: &Key) {
        let files = self.dir.join("files");
        fs::create_dir_all(&files).unwrap();
        fs::write(files.join("heartwood"), binary).unwrap();
        fs::set_permissions(files.join("heartwood"), fs::Permissions::from_mode(0o755)).unwrap();
        let info = format!("release: {TAG}\nfeatures: none\n");
        for (name, body) in [
            ("LICENSE", "license\n"),
            ("NOTICE", "notice\n"),
            ("BUILD-INFO.txt", info.as_str()),
        ] {
            fs::write(files.join(name), body).unwrap();
        }
        let archive = format!("heartwood-{TAG}-x86_64-unknown-linux-gnu.tar.gz");
        let archive_path = self.release().join(&archive);
        let made = Command::new("tar")
            .args(["-czf", archive_path.to_str().unwrap(), "-C"])
            .arg(&files)
            .args(["heartwood", "LICENSE", "NOTICE", "BUILD-INFO.txt"])
            .status()
            .unwrap();
        assert!(made.success());
        let digest = heartwood_primitives::hash::sha256(&fs::read(&archive_path).unwrap());
        let sums = format!("{}  {archive}\n", hex::encode(digest));
        fs::write(self.release().join("SHA256SUMS"), &sums).unwrap();
        let signature = signer.sign(sums.as_bytes());
        fs::write(self.release().join("SHA256SUMS.mldsa65.sig"), signature).unwrap();
    }

    /// A good channel file and release.
    fn good_release(&self) {
        self.channel(TAG, -86_400, 180);
        self.publish(&script(TAG, "none"), &self.key);
    }

    /// A node key for the test network, sealed with a passphrase file (a plain one is refused
    /// there); the passphrase file's path.
    fn sealed_node_key(&self) -> String {
        let pass = self.dir.join("pass");
        fs::write(&pass, "a long enough passphrase").unwrap();
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).unwrap();
        let config = self.dir.join("config/heartwood/testnet");
        let (plain, sealed) = (config.join("node-key.json"), config.join("node.key"));
        let pass = pass.to_str().unwrap().to_owned();
        ok(&self.run(&["config", "node-key", "--network", "testnet"]));
        let (plain, sealed) = (plain.to_str().unwrap(), sealed.to_str().unwrap());
        ok(&self.run(&[
            "key",
            "encrypt",
            plain,
            "--out",
            sealed,
            "--passphrase-file",
            &pass,
            "--memory-mib",
            "19",
            "--iterations",
            "2",
        ]));
        ok(&self.run(&[
            "config",
            "node-key",
            "--keystore",
            "node.key",
            "--force",
            "--network",
            "testnet",
        ]));
        pass
    }

    fn inode(&self, path: &Path) -> u64 {
        fs::metadata(path).unwrap().ino()
    }

    /// The status of `role` on the test network, as `status --json` gives it.
    fn status(&self, role: &str) -> String {
        let out = self.run(&[role, "status", "--json", "--network", "testnet"]);
        let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        rows[0]["status"].as_str().unwrap().to_owned()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.run(&["stop", "all", "--network", "testnet"]);
    }
}

/// `out` exited with `code`, saying `words` on standard error.
fn refused(out: &Output, code: i32, words: &str) {
    let stderr = text(&out.stderr);
    assert!(
        out.status.code() == Some(code) && stderr.contains(words),
        "wanted exit {code} with {words:?}; exit {:?}\nstdout: {}\nstderr: {stderr}",
        out.status.code(),
        text(&out.stdout)
    );
}

fn ok(out: &Output) -> String {
    let stdout = text(&out.stdout);
    assert!(
        out.status.success(),
        "exit {:?}\nstdout: {stdout}\nstderr: {}",
        out.status.code(),
        text(&out.stderr)
    );
    stdout
}

#[test]
fn version_verbose_names_the_release_stamp_and_the_store_schema() {
    let out = Command::new(BIN).args(["version", "--verbose"]).output();
    let stdout = ok(&out.unwrap());
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[1], "release: none (built without a release stamp)");
    assert!(lines[3].starts_with("features: ") && lines[3].contains("test-program"));
    assert!(lines[4].starts_with("store_schema: "), "{stdout}");
}

#[test]
fn internal_parse_argv_accepts_a_node_command_line_and_refuses_an_unknown_flag() {
    let parse = |argv: &[&str]| {
        let mut command = Command::new(BIN);
        command.args(["internal", "parse-argv", "--"]).args(argv);
        command.output().unwrap()
    };
    let good = [
        "/x/heartwood",
        "relay",
        "run",
        "--token",
        "a",
        "--network",
        "testnet",
    ];
    ok(&parse(&good));
    let out = parse(&["/x/heartwood", "relay", "run", "--colour", "red"]);
    refused(&out, 2, "--colour");
}

#[test]
fn check_says_what_is_newer_and_changes_nothing() {
    let home = Home::new("check");
    home.good_release();
    let stdout = ok(&home.update(&["--check"]));
    assert_eq!(stdout.trim(), format!("update available: none -> {TAG}"));
    let json = ok(&home.update(&["--check", "--json"]));
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["newest"], TAG);
    assert_eq!(value["update_available"], true);
    assert!(!home.update_dir().exists());
}

#[test]
fn an_expired_or_missing_channel_file_is_an_error_and_never_up_to_date() {
    let home = Home::new("stale");
    home.publish(&script(TAG, "none"), &home.key);
    let out = home.update(&["--check"]);
    refused(&out, 1, "could not check for updates");
    home.channel(TAG, -200 * 86_400, 180);
    for args in [&["--check"][..], &["--yes"][..]] {
        let out = home.update(args);
        refused(&out, 1, "channel file is stale");
        assert!(!text(&out.stdout).contains("up to date"));
    }
}

#[test]
fn an_update_installs_the_release_and_keeps_the_old_binary_for_a_rollback() {
    let home = Home::new("install");
    home.good_release();
    let old = home.inode(&home.bin());
    // An unstamped binary cannot tell whether the release is older: it needs --yes.
    let out = home.update(&[]);
    refused(&out, 1, "no release stamp");
    assert_eq!(home.inode(&home.bin()), old);
    let out = home.update(&["--yes", "--json"]);
    let json: serde_json::Value = serde_json::from_str(ok(&out).trim()).unwrap();
    assert_eq!(json["installed"], TAG);
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), script(TAG, "none"));
    let prev = home.dir.join("bin/heartwood.prev");
    assert_eq!(home.inode(&prev), old);
    let record = fs::read_to_string(home.update_dir().join("installed.json")).unwrap();
    let record: serde_json::Value = serde_json::from_str(&record).unwrap();
    assert_eq!(record["tag"], TAG);
    assert!(
        !home.update_dir().join(TAG).exists(),
        "the staging is removed"
    );
}

/// `heartwood update --rollback --yes` of the home's binary, run by the built binary (the file in
/// place is the release's script; a test build is told which file it replaces).
fn rollback(home: &Home) -> Output {
    let command = home.command(&["update", "--rollback", "--yes", "--network", "testnet"]);
    let mut built = Command::new(BIN);
    built.args(command.get_args());
    built.envs(command.get_envs().filter_map(|(k, v)| Some((k, v?))));
    built.env("HEARTWOOD_TEST_UPDATE_TARGET", home.bin());
    built.current_dir(&home.dir).stdin(Stdio::null());
    built.output().unwrap()
}

#[test]
fn a_rollback_puts_the_previous_binary_back_once_and_only_when_it_matches_the_record() {
    let home = Home::new("rollback");
    home.good_release();
    let old = home.inode(&home.bin());
    let prev = home.dir.join("bin/heartwood.prev");
    ok(&home.update(&["--yes"]));
    assert_eq!(home.inode(&prev), old);
    let stdout = ok(&rollback(&home));
    assert!(
        stdout.contains("rolled back to an unstamped binary"),
        "{stdout}"
    );
    assert_eq!(home.inode(&home.bin()), old);
    assert!(!prev.exists());
    // No heartwood.prev any more: a second rollback is refused.
    refused(&rollback(&home), 1, "cannot roll back");
    // A heartwood.prev that is not the one recorded is refused, and nothing changes. It is
    // replaced as a new file: the old one is a link to the built binary.
    ok(&home.update(&["--yes"]));
    fs::remove_file(&prev).unwrap();
    fs::write(&prev, b"not the binary").unwrap();
    refused(
        &rollback(&home),
        1,
        "does not match the SHA-256 in installed.json",
    );
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), script(TAG, "none"));
}

#[test]
fn a_release_not_signed_by_the_key_or_not_matching_its_hash_is_refused_and_nothing_changes() {
    let home = Home::new("signed");
    home.channel(TAG, -86_400, 180);
    let old = home.inode(&home.bin());
    home.publish(&script(TAG, "none"), &Key::new());
    let out = home.update(&["--yes"]);
    refused(
        &out,
        1,
        "SHA256SUMS is not signed by a Heartwood release key",
    );
    home.publish(&script(TAG, "none"), &home.key);
    let archive = home
        .release()
        .join(format!("heartwood-{TAG}-x86_64-unknown-linux-gnu.tar.gz"));
    let mut bytes = fs::read(&archive).unwrap();
    bytes.push(0);
    fs::write(&archive, bytes).unwrap();
    let out = home.update(&["--yes"]);
    refused(&out, 1, "SHA-256 does not match the signed SHA256SUMS");
    assert_eq!(home.inode(&home.bin()), old);
    assert!(!home.update_dir().join(TAG).exists());
    assert!(!home.dir.join("bin/heartwood.prev").exists());
}

#[test]
fn a_staged_binary_that_is_another_release_or_has_features_is_refused() {
    let home = Home::new("staged");
    home.channel(TAG, -86_400, 180);
    home.publish(&script("v0.1.0-testnet.2", "none"), &home.key);
    let out = home.update(&["--yes"]);
    refused(
        &out,
        1,
        "it says release v0.1.0-testnet.2, not v0.1.0-testnet.3",
    );
    home.publish(&script(TAG, "test-program"), &home.key);
    let out = home.update(&["--yes"]);
    refused(&out, 1, "not none");
    assert!(!home.dir.join("bin/heartwood.prev").exists());
}

#[test]
fn a_second_update_while_one_runs_is_refused() {
    let home = Home::new("lock");
    home.good_release();
    fs::create_dir_all(home.update_dir()).unwrap();
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(home.update_dir().join("lock"))
        .unwrap();
    lock.try_lock().unwrap();
    let out = home.update(&["--yes"]);
    refused(&out, 1, "another update is running");
    drop(lock);
}

#[test]
fn a_relay_started_from_another_file_is_refused_before_any_change() {
    let home = Home::new("other-file");
    home.good_release();
    let pass = home.sealed_node_key();
    // The relay runs from the built binary, not from the file update replaces.
    let mut start = Command::new(BIN);
    start
        .args([
            "relay",
            "start",
            "-q",
            "--network",
            "testnet",
            "--passphrase-file",
            &pass,
        ])
        .env("HOME", &home.dir)
        .env("HEARTWOOD_TEST_STUB_NODE", "1")
        .env("XDG_DATA_HOME", home.dir.join("data"))
        .env("XDG_CONFIG_HOME", home.dir.join("config"))
        .env("XDG_CACHE_HOME", home.dir.join("cache"))
        .env("XDG_STATE_HOME", home.dir.join("state"))
        .current_dir(&home.dir);
    ok(&start.output().unwrap());
    let old = home.inode(&home.bin());
    let out = home.update(&["--yes", "--restart-relay"]);
    refused(&out, 1, "restart would start the old file");
    assert_eq!(home.inode(&home.bin()), old);
    assert_eq!(home.status("relay"), "online");
}

#[test]
fn a_relay_that_does_not_come_up_on_the_new_binary_is_rolled_back_and_started_again() {
    let home = Home::new("roll-relay");
    home.good_release();
    let pass = home.sealed_node_key();
    let start = [
        "relay",
        "start",
        "-q",
        "--network",
        "testnet",
        "--passphrase-file",
        &pass,
    ];
    ok(&home.run(&start));
    let old = home.inode(&home.bin());
    // The new binary is the release's script: it cannot supervise a relay.
    let out = home.update(&["--yes", "--restart-relay"]);
    refused(&out, 1, "rolled back to the previous binary");
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("stopped heartwood-testnet-relay"),
        "{stdout}"
    );
    assert!(stdout.contains("put the previous binary back"), "{stdout}");
    assert_eq!(home.inode(&home.bin()), old);
    for _ in 0..100 {
        if home.status("relay") == "online" {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(home.status("relay"), "online");
}
