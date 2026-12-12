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
//! runs, `--force` and `-y`; and with stub roles running under the supervisor: each restart flag
//! and its camelCase alias choosing its role, a role whose recorded program is another file refused
//! before any change, `--no-restart`, a staged binary that refuses a role's command line, an
//! unwritable binary directory and a release the version floor refuses (each refused before
//! anything stops), a restart that succeeds, a relay restart that stops its forger first and starts
//! it only after the relay's sync, a forger restart that waits for its relay's sync, the version
//! floor of a rollback, and a relay that does not come up on the new binary rolled back and
//! started again on the old one.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use heartwood_kernel::{Clock, SystemClock};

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
    u64::try_from(SystemClock.now_ms() / 1000).unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The binary a release's archive holds: a script that says it is `release` with `features`.
fn script(release: &str, features: &str) -> String {
    script_of("0.1.0", release, features, "exit 0")
}

/// A release's binary that says it is `version` and `release` with `features`, and answers
/// `internal parse-argv` with the shell command `parse`.
fn script_of(version: &str, release: &str, features: &str, parse: &str) -> String {
    format!(
        "#!/bin/sh\ncase \"$1 $2\" in\n  \"version --verbose\") printf '{version}\\nrelease: {release}\\ntarget: x86_64-linux\\nfeatures: {features}\\nstore_schema: 4\\n' ;;\n  \"internal parse-argv\") {parse} ;;\n  *) echo \"new heartwood $*\" ;;\nesac\n"
    )
}

/// A scratch home: its directories, the linked binary, the release directory and the key, and the
/// supervisors a test runs in the foreground.
struct Home {
    dir: PathBuf,
    key: Key,
    children: Vec<Child>,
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
            children: Vec::new(),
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
        self.dir.join("bin/heartwood.d/update")
    }

    /// The linked binary with `args`, in this home.
    fn command(&self, args: &[&str]) -> Command {
        self.command_of(&self.bin(), args)
    }

    /// The built binary (whatever the home's binary is now) with `args`, in this home.
    fn built(&self, args: &[&str]) -> Command {
        self.command_of(Path::new(BIN), args)
    }

    fn command_of(&self, program: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(program);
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

    /// A sealed consensus key for the test network's forger, opened with the passphrase file of
    /// [`Home::sealed_node_key`].
    fn sealed_forger_key(&self, pass: &str) {
        let key = self.dir.join("config/heartwood/testnet/consensus.key");
        let key = key.to_str().unwrap();
        let new = ["key", "new", key, "--passphrase-file", pass];
        ok(&self.run(&[&new[..], &["--memory-mib", "19", "--iterations", "2"]].concat()));
        ok(&self.run(&[
            "config",
            "forger",
            "--network",
            "testnet",
            "--address",
            "tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj",
            "--consensus-keystore",
            "consensus.key",
        ]));
    }

    /// Start `role` from the home's binary, as an operator does.
    fn start(&self, role: &str, pass: &str) {
        let start = [role, "start", "-q", "--network", "testnet"];
        ok(&self.run(&[&start[..], &["--passphrase-file", pass]].concat()));
    }

    /// A supervisor in the foreground over the stub node of `role`, both run from the built
    /// binary (not the file update replaces), without `start`'s key checks.
    fn supervise_built(&mut self, role: &str) {
        let node = [
            BIN,
            role,
            "run",
            "--token",
            "heartwood",
            "--network",
            "testnet",
        ];
        let flags = ["supervise", "--role", role, "--token", "heartwood"];
        let mut built = self.built(&flags);
        built.args(["--network", "testnet", "--"]).args(node);
        built.stdout(Stdio::null()).stderr(Stdio::null());
        self.children.push(built.spawn().unwrap());
        self.online(role);
    }

    /// Wait until `role` is online.
    fn online(&self, role: &str) {
        for _ in 0..200 {
            if self.status(role) == "online" {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("{role} did not come online");
    }

    /// The pid of `role`'s node, as `status --json` gives it.
    fn pid(&self, role: &str) -> Option<u64> {
        let status = [role, "status", "--json", "--network", "testnet"];
        let out = self.built(&status).output().unwrap();
        let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        rows[0]["pid"].as_u64()
    }

    fn inode(&self, path: &Path) -> u64 {
        fs::metadata(path).unwrap().ino()
    }

    /// The status of `role` on the test network, as `status --json` gives it.
    fn status(&self, role: &str) -> String {
        let status = [role, "status", "--json", "--network", "testnet"];
        let out = self.built(&status).output().unwrap();
        let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        rows[0]["status"].as_str().unwrap().to_owned()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self
            .built(&["stop", "all", "--network", "testnet"])
            .output();
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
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
fn a_to_that_is_not_a_release_tag_is_a_usage_error_and_changes_nothing() {
    let home = Home::new("to-garbage");
    home.good_release();
    let before = home.inode(&home.bin());
    for tag in ["garbage", "0.1.0", "v1.2"] {
        refused(
            &home.update(&["--yes", "--to", tag]),
            2,
            "is not a release tag",
        );
    }
    assert_eq!(home.inode(&home.bin()), before);
    assert!(!home.update_dir().exists());
}

#[test]
fn check_does_not_take_a_release_to_install_and_restart_is_not_one_of_the_role_flags() {
    let home = Home::new("flag-conflicts");
    home.good_release();
    refused(
        &home.update(&["--check", "--to", TAG]),
        2,
        "cannot be used with",
    );
    for role in ["relay", "forger", "core", "indexer"] {
        let flag = format!("--restart-{role}");
        let out = home.update(&["--yes", "--restart", &flag]);
        refused(&out, 2, "cannot be used with");
    }
    assert!(!home.update_dir().exists());
}

#[test]
fn an_expired_or_missing_channel_file_is_an_error_and_never_up_to_date() {
    let home = Home::new("stale");
    home.publish(&script(TAG, "none"), &home.key);
    let out = home.update(&["--check"]);
    refused(&out, 1, "could not check for updates");
    // A channel file without its signature says so, and not what the system said.
    home.channel(TAG, -86_400, 180);
    fs::remove_file(home.release().join("channel-testnet.json.mldsa65.sig")).unwrap();
    let out = home.update(&["--check"]);
    refused(
        &out,
        1,
        "its signature channel-testnet.json.mldsa65.sig cannot be read",
    );
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("the file is not there") && !stderr.contains("os error"),
        "{stderr}"
    );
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
    rollback_with(home, &[])
}

/// [`rollback`] with `args`.
fn rollback_with(home: &Home, args: &[&str]) -> Output {
    rollback_command(home, args).output().unwrap()
}

/// The command of [`rollback_with`].
fn rollback_command(home: &Home, args: &[&str]) -> Command {
    let rollback = ["update", "--rollback", "--yes", "--network", "testnet"];
    let mut built = home.built(&[&rollback[..], args].concat());
    built.env("HEARTWOOD_TEST_UPDATE_TARGET", home.bin());
    built
}

/// `heartwood update` with `args` and the release directory and key of `home`, run by the built
/// binary and told to replace the home's binary.
fn built(home: &Home, args: &[&str]) -> Output {
    let (dir, key) = (home.release(), home.dir.join("key.der"));
    let (dir, key) = (dir.to_str().unwrap(), key.to_str().unwrap());
    let update = ["update", "--network", "testnet", "--release-dir", dir];
    let mut built = home.built(&[&update[..], &["--release-key", key], args].concat());
    built.env("HEARTWOOD_TEST_UPDATE_TARGET", home.bin());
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
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(home.update_dir())
        .unwrap();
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
fn an_update_refuses_an_aliased_or_shared_directory_for_its_private_files() {
    let home = Home::new("update-private");
    home.good_release();
    let root = home.bin().with_added_extension("d");
    let other = home.dir.join("other");
    fs::create_dir(&other).unwrap();
    std::os::unix::fs::symlink(&other, &root).unwrap();
    refused(&home.update(&["--yes"]), 1, "expected a private directory");
    assert!(fs::read_dir(&other).unwrap().next().is_none());
    fs::remove_file(&root).unwrap();
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o775)).unwrap();
    refused(&home.update(&["--yes"]), 1, "expected a private directory");
    assert!(!home.update_dir().exists());
}

#[test]
fn different_profiles_share_one_lock_record_and_rollback_across_binary_aliases() {
    let home = Home::new("shared-installation");
    home.good_release();
    let old = home.inode(&home.bin());
    let link = home.dir.join("alias");
    std::os::unix::fs::symlink(home.bin(), &link).unwrap();
    let held = heartwood_update::lock::acquire(&home.update_dir()).unwrap();
    for token in ["east", "west"] {
        refused(
            &home.update(&["--token", token, "--yes"]),
            1,
            "another update is running",
        );
    }
    drop(held);
    ok(&home.update(&["--token", "east", "--yes"]));
    let record = home.update_dir().join("installed.json");
    let installed = fs::read(&record).unwrap();
    assert_eq!(home.inode(&home.dir.join("bin/heartwood.prev")), old);
    let mut undo = rollback_command(&home, &["--token", "west"]);
    undo.env("HEARTWOOD_TEST_UPDATE_TARGET", &link);
    let held = heartwood_update::lock::acquire(&home.update_dir()).unwrap();
    refused(&undo.output().unwrap(), 1, "another update is running");
    assert_eq!(fs::read(&record).unwrap(), installed);
    drop(held);
    ok(&undo.output().unwrap());
    assert!(link.is_symlink());
    assert_eq!(home.inode(&link), old);
    assert_ne!(fs::read(&record).unwrap(), installed);
    for token in ["east", "west"] {
        assert!(!home.dir.join("data").join(token).join("update").exists());
    }
}

#[test]
fn rollback_accepts_a_matching_earlier_profile_record_only_until_a_shared_record_exists() {
    let home = Home::new("legacy-rollback");
    home.good_release();
    let old = home.inode(&home.bin());
    ok(&home.update(&["--yes"]));
    let shared = home.update_dir().join("installed.json");
    let profile = home.dir.join("data/other/update");
    fs::create_dir_all(&profile).unwrap();
    let legacy = profile.join("installed.json");
    fs::rename(&shared, &legacy).unwrap();
    let original = fs::read(&legacy).unwrap();
    let mut stale: serde_json::Value = serde_json::from_slice(&original).unwrap();
    stale["sha256"] = "00".repeat(32).into();
    fs::write(&legacy, stale.to_string()).unwrap();
    let args = ["--token", "heartwood", "--token", "other"];
    refused(&rollback_with(&home, &args), 1, "cannot roll back");
    assert!(!shared.exists());
    fs::write(&legacy, &original).unwrap();
    ok(&rollback_with(&home, &args));
    assert_eq!(home.inode(&home.bin()), old);
    assert!(shared.is_file());
    assert_eq!(fs::read(&legacy).unwrap(), original);
    refused(&rollback_with(&home, &args), 1, "cannot roll back");
}

#[test]
fn each_selected_store_is_checked_in_either_order_including_uncheckpointed_versions() {
    let home = Home::new("profile-schemas");
    home.good_release();
    let mut writers = Vec::new();
    for (token, version) in [("east", 3), ("west", 7), ("middle", 4)] {
        let dir = home.dir.join("data").join(token).join("testnet/database");
        fs::create_dir_all(&dir).unwrap();
        let db = rusqlite::Connection::open(dir.join("blockchain.db")).unwrap();
        db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; PRAGMA user_version = 4; PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        db.pragma_update(None, "user_version", version).unwrap();
        writers.push(db);
    }
    let forward = ["--token", "middle", "--token", "east", "--token", "west"];
    let reverse = ["--token", "west", "--token", "east", "--token", "middle"];
    let out = home.update(&[&forward[..], &["--yes", "--no-restart"]].concat());
    ok(&out);
    let warnings = |out: &Output| {
        let mut found = Vec::new();
        for line in text(&out.stderr)
            .lines()
            .filter(|s| s.contains("the store has schema"))
        {
            let path = line.split("/data/").nth(1).unwrap();
            found.push(path.to_owned());
        }
        found
    };
    let before = warnings(&out);
    assert_eq!(before.len(), 2, "{before:?}");
    assert!(before[0].contains("east/testnet/database/blockchain.db: the store has schema 3"));
    assert!(before[1].contains("west/testnet/database/blockchain.db: the store has schema 7"));
    for db in &writers {
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    let out = rollback_with(&home, &reverse);
    ok(&out);
    assert_eq!(warnings(&out), before);
    let out = home.update(&[&reverse[..], &["--yes", "--no-restart"]].concat());
    ok(&out);
    assert_eq!(warnings(&out), before);
}

#[test]
fn an_unknown_rollback_schema_still_checks_every_store() {
    let home = Home::new("unknown-schema");
    home.good_release();
    let old = script("v0.1.0-testnet.1", "none").replace("store_schema: 4", "");
    fs::remove_file(home.bin()).unwrap();
    fs::write(home.bin(), old).unwrap();
    fs::set_permissions(home.bin(), fs::Permissions::from_mode(0o755)).unwrap();
    ok(&built(&home, &["--yes", "--no-restart"]));
    let args = ["--token", "east", "--token", "west", "--no-restart"];
    for token in ["east", "west"] {
        let dir = home.dir.join("data").join(token).join("testnet/database");
        fs::create_dir_all(&dir).unwrap();
        rusqlite::Connection::open(dir.join("blockchain.db"))
            .unwrap()
            .pragma_update(None, "user_version", 4)
            .unwrap();
    }
    let out = rollback_with(&home, &args);
    ok(&out);
    let warnings = text(&out.stderr);
    assert_eq!(
        warnings.matches("no usable store_schema").count(),
        2,
        "{warnings}"
    );
}

#[test]
fn a_store_that_cannot_be_checked_stops_installation_even_after_a_valid_profile() {
    let home = Home::new("invalid-store");
    home.good_release();
    let old = home.inode(&home.bin());
    let dir = home.dir.join("data/west/testnet/database");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("blockchain.db"), b"not SQLite").unwrap();
    let out = home.update(&["--yes", "--token", "east", "--token", "west"]);
    refused(&out, 1, "cannot check the store schema");
    assert_eq!(home.inode(&home.bin()), old);
    assert!(!home.update_dir().join("installed.json").exists());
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
    // The relay's node and supervisor are restarted: neither is listed as left on the old file.
    assert!(!stdout.contains("also uses this binary"), "{stdout}");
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

/// The position of `line` in `stdout`, which must hold it.
fn at(stdout: &str, line: &str) -> usize {
    let found = stdout.find(line);
    found.unwrap_or_else(|| panic!("no {line:?} in:\n{stdout}"))
}

#[test]
fn each_restart_flag_and_its_camel_case_alias_choose_their_role() {
    let mut home = Home::new("flags");
    home.good_release();
    let old = home.inode(&home.bin());
    let cases = [
        ("relay", ["--restart-relay", "--restartRelay"]),
        ("forger", ["--restart-forger", "--restartForger"]),
        ("core", ["--restart-core", "--restartCore"]),
        ("indexer", ["--restart-indexer", "--restartIndexer"]),
    ];
    for (role, flags) in cases {
        // The role runs under a supervisor in the foreground, which a restart cannot start again:
        // the flag that chooses it is refused before any change, naming the role.
        home.supervise_built(role);
        let refusal = format!("heartwood-testnet-{role}: its supervisor runs in the foreground");
        for flag in flags {
            refused(&home.update(&["--yes", flag]), 1, &refusal);
        }
        assert_eq!(home.inode(&home.bin()), old);
        assert_eq!(home.status(role), "online");
        ok(&home.run(&[role, "stop", "--network", "testnet"]));
    }
}

#[test]
fn force_and_y_confirm_as_yes_does() {
    for flag in ["--force", "-y"] {
        let home = Home::new(&format!("confirm{flag}"));
        home.good_release();
        refused(&home.update(&[]), 1, "no release stamp");
        let stdout = ok(&home.update(&[flag]));
        assert!(stdout.contains(&format!("installed {TAG}")), "{stdout}");
        assert_eq!(fs::read_to_string(home.bin()).unwrap(), script(TAG, "none"));
    }
}

#[test]
fn no_restart_leaves_the_relay_on_the_old_binary_and_a_rollback_restarts_it_on_the_file() {
    let home = Home::new("no-restart");
    home.good_release();
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    let pid = home.pid("relay");
    let out = home.update(&["--yes", "--no-restart", "--restart"]);
    refused(&out, 2, "cannot be used with");
    let stdout = ok(&home.update(&["--yes", "--no-restart"]));
    assert!(stdout.contains("restart: nothing"), "{stdout}");
    assert!(stdout.contains("also uses this binary, not restarted: pid"));
    assert!(stdout.contains("still on the old binary: heartwood-testnet-relay"));
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), script(TAG, "none"));
    assert_eq!(
        (home.status("relay"), home.pid("relay")),
        ("online".into(), pid)
    );
    // The rollback restarts the relay, which comes up on the file put back.
    let stdout = ok(&rollback_with(&home, &["--restart-relay"]));
    let stopped = at(&stdout, "stopped heartwood-testnet-relay");
    assert!(stopped < at(&stdout, "started heartwood-testnet-relay"));
    assert!(
        stdout.contains("rolled back to an unstamped binary"),
        "{stdout}"
    );
    assert!(!stdout.contains("also uses this binary"), "{stdout}");
    assert_eq!(home.status("relay"), "online");
    assert_ne!(home.pid("relay"), pid);
}

/// A release's binary that says it is `release` (no features) and otherwise is the built binary:
/// what it runs is a node of the test build, as a real release's node is.
fn wrapper(release: &str) -> String {
    let said = script_of("0.1.0", release, "none", "exit 0");
    let said = said.replace(
        "*) echo \"new heartwood $*\" ;;",
        &format!("*) exec '{BIN}' \"$@\" ;;"),
    );
    assert!(said.contains("exec"), "{said}");
    said
}

/// Install the release of `TAG` that `binary` is, over the home's binary, restarting nothing.
fn install(home: &Home, binary: &str) {
    home.publish(binary, &home.key);
    ok(&built(home, &["--yes", "--no-restart", "--reinstall"]));
}

#[test]
fn an_update_restarts_a_node_that_its_user_cannot_inspect() {
    let home = Home::new("hardened");
    home.channel(TAG, -86_400, 180);
    home.publish(&wrapper(TAG), &home.key);
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    let pid = home.pid("relay").unwrap();
    // The stub node, like a node that holds keys, is not dumpable: nobody can read its exe link.
    let exe = fs::read_link(format!("/proc/{pid}/exe"));
    assert!(exe.is_err(), "the stub node is dumpable: {exe:?}");
    let out = home.update(&["--yes", "--restart"]);
    let stdout = ok(&out);
    assert!(
        stdout.contains("started heartwood-testnet-relay"),
        "{stdout}"
    );
    assert!(!stdout.contains("rolling back"), "{stdout}");
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), wrapper(TAG));
    assert_eq!(home.status("relay"), "online");
    assert_ne!(home.pid("relay").unwrap(), pid);
}

#[test]
fn a_rollback_whose_restart_fails_puts_the_replaced_binary_back_and_the_roles_run_again() {
    let home = Home::new("rollback-undone");
    home.channel(TAG, -86_400, 180);
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    // heartwood.prev will be a binary that cannot run a node; the binary in place is one that can.
    install(&home, &script(TAG, "none"));
    install(&home, &wrapper(TAG));
    let prev = home.dir.join("bin/heartwood.prev");
    let before = fs::read(&prev).unwrap();
    assert_eq!(before, script(TAG, "none").into_bytes());
    let installed = home.update_dir().join("installed.json");
    let previous_record = fs::read(&installed).unwrap();
    let pid = home.pid("relay").unwrap();
    let out = rollback_with(&home, &["--restart-relay"]);
    refused(&out, 1, "rolled back to the previous binary");
    let stdout = text(&out.stdout);
    assert!(stdout.contains("put the previous binary back"), "{stdout}");
    // The binary the rollback replaced is in place and its record is what it was; heartwood.prev
    // is the binary rolled back to again, so that the rollback can be tried again.
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), wrapper(TAG));
    assert_eq!(fs::read(&prev).unwrap(), before);
    let record = fs::read_to_string(home.update_dir().join("installed.json")).unwrap();
    assert!(record.contains("prev_sha256"), "{record}");
    let leftover = fs::read_dir(home.dir.join("bin")).unwrap();
    assert_eq!(fs::read(installed).unwrap(), previous_record);
    let mut names: Vec<_> = leftover.map(|e| e.unwrap().file_name()).collect();
    names.sort();
    assert_eq!(names, ["heartwood", "heartwood.d", "heartwood.prev"]);
    // The relay that ran before runs again, on the restored binary.
    for _ in 0..100 {
        if home.status("relay") == "online" {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(home.status("relay"), "online");
    assert_ne!(home.pid("relay").unwrap(), pid);
}

#[test]
fn a_staged_binary_that_refuses_a_roles_command_line_is_refused_before_anything_stops() {
    let home = Home::new("parse-argv");
    home.channel(TAG, -86_400, 180);
    let parse = "echo \"error: unexpected argument '--passphrase-file' found\" >&2; exit 2";
    home.publish(&script_of("0.1.0", TAG, "none", parse), &home.key);
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    let (pid, old) = (home.pid("relay"), home.inode(&home.bin()));
    let out = home.update(&["--yes", "--restart-relay"]);
    refused(
        &out,
        1,
        "heartwood-testnet-relay: the new binary refuses its command line",
    );
    refused(&out, 1, "unexpected argument '--passphrase-file'");
    assert!(!text(&out.stdout).contains("stopped"));
    assert_eq!(home.inode(&home.bin()), old);
    assert_eq!(
        (home.status("relay"), home.pid("relay")),
        ("online".into(), pid)
    );
}

#[test]
fn an_unwritable_binary_directory_is_refused_before_anything_stops() {
    let home = Home::new("unwritable");
    home.good_release();
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    let (pid, old) = (home.pid("relay"), home.inode(&home.bin()));
    let bin = home.dir.join("bin");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o555)).unwrap();
    // A user who writes anyway (root) cannot see the refusal.
    let writes = fs::write(bin.join("probe"), b"").is_ok();
    let out = home.update(&["--yes", "--restart-relay"]);
    let rolled = rollback(&home);
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    if writes {
        return;
    }
    refused(&out, 1, "cannot write in the binary's directory");
    assert!(
        !text(&out.stdout).contains("stopped"),
        "{}",
        text(&out.stdout)
    );
    refused(&rolled, 1, "cannot write in the binary's directory");
    assert_eq!(home.inode(&home.bin()), old);
    assert_eq!(
        (home.status("relay"), home.pid("relay")),
        ("online".into(), pid)
    );
    let left: Vec<_> = fs::read_dir(&bin)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["heartwood"]);
}

#[test]
fn a_release_the_version_floor_refuses_is_refused_before_anything_stops() {
    let home = Home::new("floor");
    home.channel(TAG, -86_400, 180);
    home.publish(&script_of("0.0.9", TAG, "none", "exit 0"), &home.key);
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    let (pid, old) = (home.pid("relay"), home.inode(&home.bin()));
    // The floor in force refuses 0.0.9 (a test build's stand-in for the network's files).
    let mut update = home.command(&["update", "--network", "testnet", "--yes", "--restart-relay"]);
    let (dir, key) = (home.release(), home.dir.join("key.der"));
    update
        .arg("--release-dir")
        .arg(dir)
        .arg("--release-key")
        .arg(key);
    let out = update
        .env("HEARTWOOD_TEST_FLOOR_REFUSES", "0.0.9")
        .output()
        .unwrap();
    refused(
        &out,
        1,
        "the version floor in force on testnet refuses version 0.0.9",
    );
    assert!(!text(&out.stdout).contains("stopped"));
    assert_eq!(home.inode(&home.bin()), old);
    assert_eq!(
        (home.status("relay"), home.pid("relay")),
        ("online".into(), pid)
    );
}

#[test]
fn a_relay_restart_stops_its_forger_first_and_a_forger_restart_waits_for_its_relays_sync() {
    let home = Home::new("forger-order");
    home.good_release();
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    ok(&home.update(&["--yes", "--no-restart"]));
    // Only the relay is named: its running forger stops before it, and starts only after the
    // relay's sync, which the stub relay never reaches.
    let restart = [
        "--restart-relay",
        "--sync-timeout",
        "2s",
        "--passphrase-file",
        &pass,
    ];
    let out = rollback_with(&home, &restart);
    refused(&out, 1, "not synced after 2s");
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("left stopped: heartwood-testnet-forger"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "heartwood forger start --token heartwood --network testnet --passphrase-file {pass}"
        )),
        "{stderr}"
    );
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("restart: heartwood-testnet-relay, heartwood-testnet-forger"),
        "{stdout}"
    );
    let forger = at(&stdout, "stopped heartwood-testnet-forger");
    let relay = at(&stdout, "stopped heartwood-testnet-relay");
    assert!(forger < relay && relay < at(&stdout, "started heartwood-testnet-relay"));
    assert!(
        !stdout.contains("started heartwood-testnet-forger"),
        "{stdout}"
    );
    assert!(!stdout.contains("still on the old binary"), "{stdout}");
    assert_eq!(home.status("forger"), "stopped");
    assert_eq!(home.status("relay"), "online");
    // The forger alone: the relay is left running, and the forger waits for its sync.
    home.start("forger", &pass);
    ok(&home.update(&["--yes", "--no-restart"]));
    let relay_pid = home.pid("relay");
    let restart = [
        "--restart-forger",
        "--sync-timeout",
        "2s",
        "--passphrase-file",
        &pass,
    ];
    let out = rollback_with(&home, &restart);
    refused(&out, 1, "heartwood-testnet-relay not synced after 2s");
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("stopped heartwood-testnet-forger"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("started heartwood-testnet-forger"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("stopped heartwood-testnet-relay"),
        "{stdout}"
    );
    assert_eq!(home.status("forger"), "stopped");
    assert_eq!(home.pid("relay"), relay_pid);
}

#[test]
fn update_names_each_known_stopped_forger() {
    let home = Home::new("stopped-forgers");
    home.good_release();
    for token in ["heartwood", "other"] {
        ok(&home.run(&[
            "service",
            "install",
            "--role",
            "forger",
            "--token",
            token,
            "--network",
            "testnet",
        ]));
    }
    let stdout = ok(&home.update(&[
        "--yes",
        "--restart",
        "--token",
        "heartwood",
        "--token",
        "other",
    ]));
    for token in ["heartwood", "other"] {
        assert!(
            stdout.contains(&format!(
                "{token}-testnet-forger is not running: update leaves it stopped"
            )),
            "{stdout}"
        );
        assert!(
            !stdout.contains(&format!("started {token}-testnet-forger")),
            "{stdout}"
        );
    }
}

#[test]
fn an_updater_restart_with_a_disabled_relay_api_leaves_both_processes_and_the_binary_untouched() {
    let home = Home::new("api-disabled");
    home.good_release();
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    let profile = serde_json::json!({
        "core": {"plugins": []},
        "forger": {"plugins": []},
        "relay": {"plugins": [
            {"package": "heartwood-state"},
            {"package": "heartwood-database"},
            {"package": "heartwood-transactions"},
            {"package": "heartwood-pool"},
            {"package": "heartwood-p2p"},
            {"package": "heartwood-blockchain"},
            {"package": "heartwood-api", "options": {"server": {"http": {"enabled": false}}}}
        ]}
    });
    let config = home.dir.join("config/heartwood/testnet");
    fs::write(config.join(".env"), "").unwrap();
    fs::write(config.join("peers.json"), r#"{"list":[]}"#).unwrap();
    fs::create_dir_all(config.join("crypto")).unwrap();
    for file in ["genesisBlock.json", "exceptions.json"] {
        fs::write(config.join("crypto").join(file), "{}").unwrap();
    }
    fs::write(config.join("app.json"), profile.to_string()).unwrap();
    let before = (
        home.pid("relay"),
        home.pid("forger"),
        home.inode(&home.bin()),
    );
    let out = home.update(&[
        "--yes",
        "--restart",
        "--sync-timeout",
        "1s",
        "--passphrase-file",
        &pass,
    ]);
    refused(&out, 1, "heartwood-testnet-relay: it serves no API");
    assert!(text(&out.stderr).contains("heartwood update --no-restart"));
    assert!(!text(&out.stdout).contains("stopped heartwood-testnet-"));
    assert_eq!(
        (
            home.pid("relay"),
            home.pid("forger"),
            home.inode(&home.bin())
        ),
        before
    );
    ok(&home.update(&["--yes", "--no-restart"]));
    assert_eq!(
        (home.pid("relay"), home.pid("forger")),
        (before.0, before.1)
    );
    assert_ne!(home.inode(&home.bin()), before.2);
}

#[test]
fn a_forger_stopped_while_the_question_waits_is_not_started_again() {
    let home = Home::new("forger-moved");
    home.good_release();
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    ok(&home.run(&["relay", "stop", "-q", "--network", "testnet"]));
    ok(&home.update(&["--yes", "--no-restart"]));
    // The plan is read while the forger runs; the operator stops it (moves it to another
    // machine) before the restart: the run finds it stopped and never starts it.
    let restart = ["--restart-forger", "--passphrase-file", &pass];
    let mut command = rollback_command(&home, &restart);
    command.env(
        "HEARTWOOD_TEST_AT_QUESTION",
        format!("'{BIN}' forger stop -q --network testnet"),
    );
    let stdout = ok(&command.output().unwrap());
    assert!(
        stdout.contains("restart: heartwood-testnet-forger"),
        "{stdout}"
    );
    assert!(
        stdout.contains("already stopped: heartwood-testnet-forger"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "not started: heartwood-testnet-forger was stopped before this run stopped it"
        ),
        "{stdout}"
    );
    assert!(
        !stdout.contains("started heartwood-testnet-forger"),
        "{stdout}"
    );
    assert_eq!(home.status("forger"), "stopped");
}

#[test]
fn a_rollback_to_a_binary_the_version_floor_refuses_is_refused_and_nothing_changes() {
    let home = Home::new("rollback-floor");
    home.good_release();
    home.sealed_node_key();
    // The binary in place is older than the version floor of the network allows.
    let old = script_of("0.0.9", "v0.1.0-testnet.1", "none", "exit 0");
    fs::remove_file(home.bin()).unwrap();
    fs::write(home.bin(), &old).unwrap();
    fs::set_permissions(home.bin(), fs::Permissions::from_mode(0o755)).unwrap();
    ok(&built(&home, &["--yes"]));
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), script(TAG, "none"));
    let mut rollback = rollback_command(&home, &[]);
    let out = rollback
        .env("HEARTWOOD_TEST_FLOOR_REFUSES", "0.0.9")
        .output()
        .unwrap();
    refused(
        &out,
        1,
        "the version floor in force on testnet refuses version 0.0.9",
    );
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), script(TAG, "none"));
    assert!(home.dir.join("bin/heartwood.prev").exists());
}
