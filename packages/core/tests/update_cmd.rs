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

mod hidepid_support;

const BIN: &str = env!("CARGO_BIN_EXE_heartwood");
const TAG: &str = "v0.2.0-testnet.1";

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
    script_of(env!("CARGO_PKG_VERSION"), release, features, "exit 0")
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
        self.updater(args).output().unwrap()
    }

    fn updater(&self, args: &[&str]) -> Command {
        let (dir, key) = (self.release(), self.dir.join("key.der"));
        let mut all = vec!["update", "--network", "testnet", "--release-dir"];
        all.extend([
            dir.to_str().unwrap(),
            "--release-key",
            key.to_str().unwrap(),
        ]);
        all.extend(args);
        self.command(&all)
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
        self.sealed_node_key_of("heartwood")
    }

    /// [`Home::sealed_node_key`] of `token`.
    fn sealed_node_key_of(&self, token: &str) -> String {
        let pass = self.dir.join("pass");
        fs::write(&pass, "a long enough passphrase").unwrap();
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).unwrap();
        let config = self.dir.join("config").join(token).join("testnet");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&config)
            .unwrap();
        let sealed = config.join("node.key");
        let pass = pass.to_str().unwrap().to_owned();
        let at = ["--token", token, "--network", "testnet"];
        // The testnet takes no plaintext node key: the key is made sealed.
        ok(&self.run(&[
            "key",
            "new",
            sealed.to_str().unwrap(),
            "--passphrase-file",
            &pass,
            "--memory-mib",
            "19",
            "--iterations",
            "2",
        ]));
        let keystore = ["config", "node-key", "--keystore", "node.key", "--force"];
        ok(&self.run(&[&keystore[..], &at].concat()));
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
        self.start_of(role, "heartwood", pass);
    }

    /// [`Home::start`] of `token`.
    fn start_of(&self, role: &str, token: &str, pass: &str) {
        let start = [
            role,
            "start",
            "-q",
            "--token",
            token,
            "--network",
            "testnet",
        ];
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
        self.row(role, "heartwood")["pid"].as_u64()
    }

    /// The `status --json` row of `role` of `token` on the test network.
    fn row(&self, role: &str, token: &str) -> serde_json::Value {
        let status = [
            role,
            "status",
            "--json",
            "--token",
            token,
            "--network",
            "testnet",
        ];
        let out = self.built(&status).output().unwrap();
        let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        rows[0].clone()
    }

    fn inode(&self, path: &Path) -> u64 {
        fs::metadata(path).unwrap().ino()
    }

    /// The status of `role` on the test network, as `status --json` gives it.
    fn status(&self, role: &str) -> String {
        self.row(role, "heartwood")["status"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

impl Drop for Home {
    /// Stops every role of every token this home started (a test of two tokens starts a second
    /// one's relay or indexer), also when the test fails, and the foreground supervisors.
    fn drop(&mut self) {
        let tokens = fs::read_dir(self.dir.join("data")).into_iter().flatten();
        let tokens: Vec<String> = (tokens.flatten())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        let mut stop = vec!["stop", "all", "--network", "testnet"];
        tokens
            .iter()
            .for_each(|token| stop.extend(["--token", token]));
        let _ = self.built(&stop).output();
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
fn version_verbose_names_the_release_stamp_the_store_schema_and_the_index_schema() {
    let out = Command::new(BIN).args(["version", "--verbose"]).output();
    let stdout = ok(&out.unwrap());
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "0.2.3");
    assert_eq!(lines[1], "release: none (built without a release stamp)");
    assert!(lines[3].starts_with("features: ") && lines[3].contains("test-program"));
    assert!(lines[4].starts_with("store_schema: "), "{stdout}");
    assert_eq!(lines[5], "index_schema: 8", "{stdout}");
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
fn internal_parse_argv_refuses_a_start_whose_app_json_lists_a_package_twice() {
    // A role that runs today with such a file: the update that brings this release asks this
    // binary about the role's command line before anything stops, and stops there, with the
    // package, the profile and the way out.
    let home = Home::new("parse-argv-twice");
    let config = home.dir.join("cfg");
    fs::create_dir_all(&config).unwrap();
    let relay = r#"[{"package": "heartwood-p2p"}, {"package": "heartwood-p2p"}]"#;
    let app = format!(
        r#"{{"core": {{"plugins": []}}, "relay": {{"plugins": {relay}}}, "forger": {{"plugins": []}}}}"#
    );
    fs::write(config.join("app.json"), &app).unwrap();
    let argv = [
        "/x/heartwood",
        "relay",
        "run",
        "--token",
        "a",
        "--network",
        "testnet",
    ];
    let parse = || {
        let mut command = Command::new(BIN);
        command.args(["internal", "parse-argv", "--"]).args(argv);
        command.env("HOME", home.dir.join("home"));
        command.env("HEARTWOOD_PATH_CONFIG", &config);
        command.output().unwrap()
    };
    let out = parse();
    refused(
        &out,
        2,
        "app.json lists heartwood-p2p twice in its relay profile",
    );
    let stderr = text(&out.stderr);
    assert!(stderr.contains("keep one of the two entries"), "{stderr}");
    assert!(stderr.contains("run the update again"), "{stderr}");
    assert!(stderr.contains("nothing was stopped"), "{stderr}");
    // With one entry the same command line passes.
    fs::write(
        config.join("app.json"),
        app.replace(r#", {"package": "heartwood-p2p"}"#, ""),
    )
    .unwrap();
    ok(&parse());
}

#[test]
fn internal_parse_argv_refuses_a_start_whose_lists_the_relay_would_refuse() {
    // A relay that an earlier release runs with such a list: the update that brings this release
    // stops before anything is stopped, with the entry and the way out. An entry that is only
    // warned about, a file that is not read here, and a role that reads no list pass.
    let home = Home::new("parse-argv-lists");
    let config = home.dir.join("cfg");
    fs::create_dir_all(&config).unwrap();
    let parse = |role: &str, options: &str| {
        let p2p = format!(r#"[{{"package": "heartwood-p2p", "options": {options}}}]"#);
        let app = format!(
            r#"{{"core": {{"plugins": {p2p}}}, "relay": {{"plugins": {p2p}}}, "forger": {{"plugins": []}}}}"#
        );
        fs::write(config.join("app.json"), app).unwrap();
        let mut command = Command::new(BIN);
        command.args(["internal", "parse-argv", "--", "/x/heartwood", role, "run"]);
        command.args(["--token", "a", "--network", "testnet"]);
        command.env("HOME", home.dir.join("home"));
        command.env("HEARTWOOD_PATH_CONFIG", &config);
        command.output().unwrap()
    };
    for role in ["relay", "core"] {
        for key in ["whitelist", "blacklist"] {
            for (list, named) in [
                (r#"["*", "203.0.113.0/24"]"#, "\"203.0.113.0/24\""),
                (r#"["203.0.113.1-203.0.113.9"]"#, "203.0.113.1-203.0.113.9"),
                (r#"["peer.example"]"#, "peer.example"),
                (r#"[" "]"#, "entry \" \""),
                (r#"[""]"#, "must hold non-empty strings"),
                ("[7]", "must hold non-empty strings"),
                (r#""*""#, "must be an array"),
            ] {
                let out = parse(role, &format!(r#"{{"{key}": {list}}}"#));
                refused(&out, 2, named);
                let stderr = text(&out.stderr);
                for part in [
                    "app.json: the heartwood-p2p option",
                    key,
                    "run the update again",
                    &format!("does not start the {role} with that file"),
                    "nothing was stopped",
                ] {
                    assert!(stderr.contains(part), "{part}: {stderr}");
                }
            }
            for list in [
                r#"["2001:db8:0:0:*"]"#,
                r#"["2001:0db8:*", "::ffff:203.0.113.*"]"#,
                r#"["203.0.113.*", "2001:db8::*"]"#,
                "[]",
            ] {
                ok(&parse(role, &format!(r#"{{"{key}": {list}}}"#)));
            }
        }
    }
    ok(&parse("forger", r#"{"whitelist": ["203.0.113.0/24"]}"#));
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
fn a_channel_file_issued_before_one_already_accepted_is_refused() {
    let home = Home::new("older-channel");
    home.channel(TAG, -2 * 86_400, 180);
    home.publish(&script(TAG, "none"), &home.key);
    // A run that stops after reading the channel file (no stamp, no --yes) remembers it.
    refused(&home.update(&[]), 1, "no release stamp");
    let seen = home.update_dir().join("channel-seen.json");
    assert_eq!(fs::metadata(&seen).unwrap().mode() & 0o777, 0o600);
    // A newer file is accepted, and `--check` remembers it where the directory exists.
    home.channel(TAG, -86_400, 180);
    ok(&home.update(&["--check"]));
    // An older file, still valid, is refused by `--check` and by an install.
    home.channel(TAG, -2 * 86_400, 180);
    let before = home.inode(&home.bin());
    for args in [&["--check"][..], &["--yes"][..]] {
        let out = home.update(args);
        refused(&out, 1, "before the channel file already accepted here");
        assert!(!text(&out.stdout).contains("update available"));
        // The refusal names the record and what to do.
        let said = text(&out.stderr);
        assert!(said.contains(seen.to_str().unwrap()), "{said}");
        assert!(said.contains("run again once it is current"), "{said}");
        assert!(said.contains("delete that file only if"), "{said}");
    }
    assert_eq!(home.inode(&home.bin()), before);
    assert!(!home.update_dir().join("installed.json").exists());
}

#[test]
fn a_missing_damaged_or_unreadable_channel_record_is_a_warning_and_written_anew() {
    let home = Home::new("damaged-channel-record");
    home.good_release();
    let dir = home.update_dir();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .unwrap();
    let seen = dir.join("channel-seen.json");
    let issued = |seen: &Path| {
        let record: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(seen).unwrap()).unwrap();
        record["issued"]["testnet"].as_str().map(str::to_owned)
    };
    // Missing: written, no warning.
    let out = home.update(&["--check"]);
    assert!(ok(&out).contains("update available"));
    assert!(
        !text(&out.stderr).contains("warning"),
        "{}",
        text(&out.stderr)
    );
    assert!(issued(&seen).is_some());
    // Damaged (not JSON, or a date that is no date): a warning, and the record is written anew, by
    // `--check` and by an update (which stops later here, for want of a stamp).
    for (damage, args) in [
        ("not json", &["--check"][..]),
        (r#"{"issued": {"testnet": "yesterday"}}"#, &[][..]),
    ] {
        fs::write(&seen, damage).unwrap();
        let out = home.update(args);
        let said = text(&out.stderr);
        match args.is_empty() {
            true => refused(&out, 1, "no release stamp"),
            false => assert!(ok(&out).contains("update available")),
        }
        assert!(
            said.contains("warning:") && said.contains(seen.to_str().unwrap()),
            "{said}"
        );
        assert!(said.contains("written anew"), "{said}");
        assert!(issued(&seen).is_some(), "{damage}");
    }
    // Unreadable (a directory in its place): a warning, and the check goes on.
    fs::remove_file(&seen).unwrap();
    fs::create_dir(&seen).unwrap();
    let out = home.update(&["--check"]);
    assert!(ok(&out).contains("update available"));
    assert!(
        text(&out.stderr).contains("warning:"),
        "{}",
        text(&out.stderr)
    );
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
    built_updater(home, args).output().unwrap()
}

/// The command of [`built`]. A release's wrapper in place runs the built binary, which would
/// otherwise take its own file for the one to replace.
fn built_updater(home: &Home, args: &[&str]) -> Command {
    let (dir, key) = (home.release(), home.dir.join("key.der"));
    let (dir, key) = (dir.to_str().unwrap(), key.to_str().unwrap());
    let update = ["update", "--network", "testnet", "--release-dir", dir];
    let mut built = home.built(&[&update[..], &["--release-key", key], args].concat());
    built.env("HEARTWOOD_TEST_UPDATE_TARGET", home.bin());
    built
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

/// A rollback broken off between its record and its rename (a power cut, a kill) left the record
/// naming the earlier release as installed and no previous binary, with the new binary still in
/// place: the next rollback finishes it, as `heartwood.prev` is the binary the record names.
#[test]
fn a_rollback_broken_off_between_its_record_and_its_rename_is_finished_by_the_next_one() {
    let home = Home::new("rollback-broken-off");
    home.good_release();
    let old = home.inode(&home.bin());
    let prev = home.dir.join("bin/heartwood.prev");
    ok(&home.update(&["--yes"]));
    let path = home.update_dir().join("installed.json");
    let record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let back = serde_json::json!({
        "tag": record["previous_tag"],
        "sha256": record["prev_sha256"],
        "previous_tag": null,
        "prev_sha256": null,
        "time": record["time"],
    });
    fs::write(&path, back.to_string()).unwrap();
    let stdout = ok(&rollback(&home));
    assert!(
        stdout.contains("finish the rollback to an unstamped binary"),
        "{stdout}"
    );
    assert!(
        stdout.contains("rolled back to an unstamped binary"),
        "{stdout}"
    );
    assert_eq!(home.inode(&home.bin()), old);
    assert!(!prev.exists());
    let kept: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(kept["sha256"], back["sha256"]);
    assert_eq!(kept["prev_sha256"], serde_json::Value::Null);
    // Finished: a further rollback is refused.
    refused(&rollback(&home), 1, "cannot roll back");
}

#[test]
fn a_rollback_refuses_a_binary_put_in_place_after_the_update_and_keeps_it() {
    let home = Home::new("rollback-hand-installed");
    home.good_release();
    let prev = home.dir.join("bin/heartwood.prev");
    ok(&home.update(&["--yes"]));
    // A binary installed by hand after the update, as a new file (write, then rename).
    let hand = script_of("0.3.0", "v0.3.0-testnet.1", "none", "exit 0");
    let temp = home.dir.join("bin/heartwood.new");
    fs::write(&temp, &hand).unwrap();
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o755)).unwrap();
    fs::rename(&temp, home.bin()).unwrap();
    let kept = home.inode(&prev);
    let out = rollback(&home);
    refused(&out, 1, "is not the binary update installed");
    assert!(
        !text(&out.stdout).contains("roll back"),
        "{}",
        text(&out.stdout)
    );
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), hand);
    assert_eq!(home.inode(&prev), kept);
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
    home.publish(
        &script_of("0.1.0", "v0.1.0-testnet.7", "none", "exit 0"),
        &home.key,
    );
    let out = home.update(&["--yes"]);
    refused(
        &out,
        1,
        "it says release v0.1.0-testnet.7, not v0.2.0-testnet.1",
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
    let old =
        script_of("0.1.0", "v0.1.0-testnet.1", "none", "exit 0").replace("store_schema: 4", "");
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

/// `binary` (a release's script) that also states index schema `schema`, as a release since the
/// check of the index does.
fn stating_index(binary: &str, schema: u32) -> String {
    let store = "store_schema: 4\\n";
    binary.replace(store, &format!("{store}index_schema: {schema}\\n"))
}

/// An index of `version` for `token` on the test network, made by SQLite in WAL mode and closed
/// (so checkpointed); its path.
fn index_of(home: &Home, token: &str, version: u32) -> PathBuf {
    let dir = home.dir.join("data").join(token).join("testnet/indexer");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("index.sqlite");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE meta (key TEXT PRIMARY KEY);")
        .unwrap();
    db.pragma_update(None, "user_version", version).unwrap();
    drop(db);
    path
}

/// The lines of `out`'s standard error that name an index.
fn index_lines(out: &Output) -> Vec<String> {
    let stderr = text(&out.stderr);
    let lines = stderr
        .lines()
        .filter(|s| s.contains("the index has schema"));
    lines.map(str::to_owned).collect()
}

#[test]
fn an_index_of_another_schema_is_named_before_anything_stops_and_a_matching_one_or_none_is_not() {
    let home = Home::new("index-schemas");
    home.channel(TAG, -86_400, 180);
    home.publish(&stating_index(&script(TAG, "none"), 8), &home.key);
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    let (pid, old) = (home.pid("relay"), home.inode(&home.bin()));
    let older = index_of(&home, "heartwood", 6);
    index_of(&home, "west", 8);
    let tokens = [
        "--token",
        "heartwood",
        "--token",
        "west",
        "--token",
        "middle",
    ];
    let update = |args: &[&str]| {
        let mut update = home.updater(&[&tokens[..], args].concat());
        update.env("HEARTWOOD_TEST_INSTALLED_TAG", "v0.1.0-testnet.3");
        update.env("HEARTWOOD_TEST_FLOOR_REFUSES", "0.0.9");
        update.output().unwrap()
    };
    // Without --yes: refused with the index named and the way out, before anything stops.
    let out = update(&["--restart"]);
    let named = format!(
        "{}: the index has schema 6 and the new binary reads index schema 8",
        older.display()
    );
    refused(&out, 1, &named);
    let lines = index_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    for words in [
        "no indexer of this token is known: if you run none, nothing is to be done; if you run \
         one, read operating.md section 19 before you delete anything",
        "pass --yes to go on",
    ] {
        assert!(lines[0].contains(words), "{lines:?}");
    }
    // A token shared with a relay gets no steps: a half step would leave an indexer halted as
    // behind_store, and the relay's store is never named for deletion.
    assert!(!lines[0].contains("stop it"), "{lines:?}");
    assert!(
        !text(&out.stdout).contains("stopped"),
        "{}",
        text(&out.stdout)
    );
    assert_eq!(home.inode(&home.bin()), old);
    assert!(!home.update_dir().join("installed.json").exists());
    assert_eq!(
        (home.status("relay"), home.pid("relay")),
        ("online".into(), pid)
    );
    // With --yes it is named as a warning; the matching index and the missing one give no line.
    let out = update(&["--yes", "--no-restart"]);
    ok(&out);
    let lines = index_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with(&format!("warning: {named}")),
        "{lines:?}"
    );
    assert!(!home.dir.join("data/middle/testnet/indexer").exists());
}

#[test]
fn an_index_held_open_by_another_connection_is_read_without_locking_it() {
    let home = Home::new("index-held");
    home.channel(TAG, -86_400, 180);
    home.publish(&stating_index(&script(TAG, "none"), 8), &home.key);
    let path = index_of(&home, "heartwood", 6);
    // Another process's writer holding the file: an exclusive lock and a write transaction open,
    // so that an SQLite reader of the file waits and then fails with "database is locked".
    let held = rusqlite::Connection::open(&path).unwrap();
    held.execute_batch(
        "PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; INSERT INTO meta VALUES ('held');",
    )
    .unwrap();
    let busy =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    assert!(
        busy.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .is_err()
    );
    drop(busy);
    let out = home.update(&["--yes", "--no-restart"]);
    ok(&out);
    let lines = index_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("the index has schema 6"), "{lines:?}");
    // The writer still holds its transaction and commits it.
    held.execute_batch("COMMIT;").unwrap();
    let count: i64 = held
        .query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn a_binary_that_does_not_state_an_index_schema_is_judged_as_reading_index_schema_6() {
    // The release's binary states no index schema, as one from before the statement, and reads
    // index schema 6: an update to it (as with --to) says nothing of an index of 6; a rollback to
    // this build, which states index schema 8, names it.
    let home = Home::new("index-unstated");
    home.good_release();
    index_of(&home, "heartwood", 6);
    let out = home.update(&["--yes", "--no-restart"]);
    assert_eq!(index_lines(&out), Vec::<String>::new(), "{}", ok(&out));
    let out = rollback_with(&home, &["--no-restart"]);
    let lines = index_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?} {}", ok(&out));
    assert!(lines[0].contains("the index has schema 6 and the new binary reads index schema 8"));
    // A rollback to a binary that states none says nothing of an index of 6 either.
    let home = Home::new("index-unstated-rollback");
    home.good_release();
    let old = script_of("0.1.0", "v0.1.0-testnet.1", "none", "exit 0");
    fs::remove_file(home.bin()).unwrap();
    fs::write(home.bin(), old).unwrap();
    fs::set_permissions(home.bin(), fs::Permissions::from_mode(0o755)).unwrap();
    ok(&built(&home, &["--yes", "--no-restart"]));
    index_of(&home, "heartwood", 6);
    let out = rollback_with(&home, &["--no-restart"]);
    assert_eq!(index_lines(&out), Vec::<String>::new(), "{}", ok(&out));
}

/// An updater of the tokens `heartwood` and `west` from an installed `v0.1.0-testnet.3`, with a
/// floor that refuses no version of these tests.
fn of_two_tokens(home: &Home, args: &[&str]) -> Command {
    let tokens = ["--token", "heartwood", "--token", "west"];
    let mut update = home.updater(&[&tokens[..], args].concat());
    update.env("HEARTWOOD_TEST_INSTALLED_TAG", "v0.1.0-testnet.3");
    update.env("HEARTWOOD_TEST_FLOOR_REFUSES", "0.0.9");
    update
}

/// A relay of `heartwood` and an indexer of `west`, a token of its own, both started from the
/// home's binary; the indexer's index of `version`, and the release's binary runs nodes and
/// states index schema 8.
fn relay_and_indexer(home: &Home, version: u32) -> PathBuf {
    home.channel(TAG, -86_400, 180);
    home.publish(&stating_index(&wrapper(TAG), 8), &home.key);
    let pass = home.sealed_node_key();
    home.sealed_node_key_of("west");
    home.start("relay", &pass);
    home.start_of("indexer", "west", &pass);
    index_of(home, "west", version)
}

#[test]
fn an_update_restarts_the_other_roles_and_leaves_an_indexer_whose_index_the_new_binary_does_not_read()
 {
    let home = Home::new("index-left-running");
    let index = relay_and_indexer(&home, 6);
    let (relay, indexer) = (
        home.pid("relay"),
        home.row("indexer", "west")["pid"].clone(),
    );
    let out = of_two_tokens(&home, &["--yes", "--restart"])
        .output()
        .unwrap();
    let stdout = ok(&out);
    let lines = index_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let named = format!("{}: the index has schema 6", index.display());
    assert!(lines[0].contains(&named), "{lines:?}");
    assert!(
        lines[0].contains("west-testnet-indexer is left as it is"),
        "{lines:?}"
    );
    // The relay is restarted on the new binary; the indexer runs on, as it was, and is named.
    assert!(
        stdout.contains("restart: heartwood-testnet-relay\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("started heartwood-testnet-relay"),
        "{stdout}"
    );
    assert!(!stdout.contains("stopped west-testnet-indexer"), "{stdout}");
    assert!(
        stdout.contains("still on the old binary: west-testnet-indexer"),
        "{stdout}"
    );
    assert_ne!(home.pid("relay"), relay);
    let row = home.row("indexer", "west");
    assert_eq!(
        (row["status"].as_str(), &row["pid"]),
        (Some("online"), &indexer)
    );
}

#[test]
fn an_update_with_restart_leaves_a_stopped_indexer_whose_index_the_new_binary_does_not_read_stopped()
 {
    let home = Home::new("index-left-stopped");
    relay_and_indexer(&home, 6);
    let stop = ["indexer", "stop", "--token", "west", "--network", "testnet"];
    ok(&home.run(&stop));
    let out = of_two_tokens(&home, &["--yes", "--restart"])
        .output()
        .unwrap();
    let stdout = ok(&out);
    let lines = index_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("west-testnet-indexer is left as it is"),
        "{lines:?}"
    );
    assert!(!stdout.contains("started west-testnet-indexer"), "{stdout}");
    assert!(
        stdout.contains("started heartwood-testnet-relay"),
        "{stdout}"
    );
    assert_eq!(home.row("indexer", "west")["status"], "stopped");
}

/// An indexer of `heartwood`, its token its own, started from the home's binary (which states
/// index schema 8) and said to run an earlier build; its index of `version`.
fn indexer_alone(home: &Home, version: u32) -> PathBuf {
    let pass = home.sealed_node_key();
    home.start("indexer", &pass);
    runs_version(home, "indexer", "0.1.0");
    index_of(home, "heartwood", version)
}

#[test]
fn restart_indexer_on_the_current_release_leaves_an_indexer_whose_index_it_does_not_read() {
    let home = Home::new("index-current");
    home.channel(TAG, -86_400, 180);
    let index = indexer_alone(&home, 6);
    let pid = home.pid("indexer");
    let mut update = home.updater(&["--yes", "--restart-indexer"]);
    let out = update
        .env("HEARTWOOD_TEST_INSTALLED_TAG", TAG)
        .output()
        .unwrap();
    let stdout = ok(&out);
    assert!(stdout.contains("up to date"), "{stdout}");
    let lines = index_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let named = format!(
        "{}: the index has schema 6 and the new binary reads index schema 8",
        index.display()
    );
    assert!(lines[0].contains(&named), "{lines:?}");
    assert!(
        !stdout.contains("stopped heartwood-testnet-indexer"),
        "{stdout}"
    );
    assert_eq!(
        (home.status("indexer"), home.pid("indexer")),
        ("online".into(), pid)
    );
}

#[test]
fn indexer_restart_looks_at_the_index_before_it_stops() {
    let home = Home::new("index-restart");
    let index = indexer_alone(&home, 6);
    let pid = home.pid("indexer");
    let out = home.run(&["indexer", "restart", "--network", "testnet"]);
    let named = format!(
        "{}: the index has schema 6 and {} reads index schema 8",
        index.display(),
        home.bin().display()
    );
    refused(&out, 1, &named);
    assert!(
        !text(&out.stdout).contains("restarted"),
        "{}",
        text(&out.stdout)
    );
    assert_eq!(
        (home.status("indexer"), home.pid("indexer")),
        ("online".into(), pid)
    );
    // An index of the schema the binary reads: restarted.
    fs::remove_file(&index).unwrap();
    index_of(&home, "heartwood", 8);
    ok(&home.run(&["indexer", "restart", "--network", "testnet"]));
    assert_ne!(home.pid("indexer"), pid);
}

/// `indexer start`, `start all` and `restart all` look at the index as `indexer restart` does: the
/// single start refuses an index that the binary it starts does not read, and the `all` group
/// leaves that indexer as it is and names it, while the other roles go on.
#[test]
fn the_start_commands_and_restart_all_look_at_the_index_before_they_start_an_indexer() {
    let home = Home::new("index-start-all");
    let index = indexer_alone(&home, 6);
    home.sealed_node_key_of("west");
    let pass = home.dir.join("pass");
    home.start_of("relay", "west", pass.to_str().unwrap());
    let (pid, west) = (
        home.pid("indexer"),
        home.row("relay", "west")["pid"].clone(),
    );
    let named = format!(
        "{}: the index has schema 6 and {} reads index schema 8",
        index.display(),
        home.bin().display()
    );
    let tokens = [
        "--token",
        "heartwood",
        "--token",
        "west",
        "--network",
        "testnet",
    ];
    let all = |verb: &str| home.run(&[&[verb, "all"][..], &tokens].concat());
    // `restart all`: the indexer runs on, untouched and named; the relay of the other token is
    // restarted.
    let stdout = ok(&all("restart"));
    assert!(
        stdout.contains(&format!("not restarted: {named}")),
        "{stdout}"
    );
    assert!(
        !stdout.contains("stopped heartwood-testnet-indexer"),
        "{stdout}"
    );
    assert!(stdout.contains("started west-testnet-relay"), "{stdout}");
    assert_eq!(
        (home.status("indexer"), home.pid("indexer")),
        ("online".into(), pid)
    );
    assert_ne!(home.row("relay", "west")["pid"], west);
    // A stopped indexer: `indexer start` refuses, `start all` leaves it stopped and names it.
    ok(&home.run(&["indexer", "stop", "--network", "testnet"]));
    let start = [
        "indexer",
        "start",
        "--network",
        "testnet",
        "--passphrase-file",
    ];
    let start = [&start[..], &[pass.to_str().unwrap()]].concat();
    let out = home.run(&start);
    refused(&out, 1, &format!("not started: {named}"));
    assert!(
        !text(&out.stdout).contains("started"),
        "{}",
        text(&out.stdout)
    );
    let stdout = ok(&all("start"));
    assert!(
        stdout.contains(&format!("not started: {named}")),
        "{stdout}"
    );
    assert!(
        !stdout.contains("started heartwood-testnet-indexer"),
        "{stdout}"
    );
    assert_eq!(home.status("indexer"), "stopped");
    // An index of the schema the binary reads: started.
    fs::remove_file(&index).unwrap();
    index_of(&home, "heartwood", 8);
    ok(&home.run(&start));
    assert_eq!(home.status("indexer"), "online");
    // The indexer ran after the relay of its token: `start all` would start it in the relay's
    // place. It is left, and the relay stays stopped, as the plan said.
    ok(&home.run(&["indexer", "stop", "--network", "testnet"]));
    home.start("relay", pass.to_str().unwrap());
    ok(&home.run(&["relay", "stop", "--network", "testnet"]));
    std::thread::sleep(Duration::from_millis(20));
    ok(&home.run(&start));
    ok(&home.run(&["indexer", "stop", "--network", "testnet"]));
    fs::remove_file(&index).unwrap();
    index_of(&home, "heartwood", 6);
    let stdout = ok(&all("start"));
    assert!(
        stdout.contains(&format!("not started: {named}")),
        "{stdout}"
    );
    let relay = "not started: heartwood-testnet-relay: it cannot run beside heartwood-testnet-indexer, which ran last in its place";
    assert!(stdout.contains(relay), "{stdout}");
    assert_eq!(
        (home.status("indexer"), home.status("relay")),
        ("stopped".into(), "stopped".into())
    );
}

/// A first start broken off while SQLite made the index leaves it empty. With no store beside it,
/// or a store with no block after the genesis block, nothing was indexed yet: `indexer start` and
/// `start all` start it, and the indexer makes its index. An index emptied beside a store with
/// blocks is still refused, since that indexer would halt.
#[test]
fn an_empty_index_left_by_a_broken_off_first_start_is_started_unless_its_store_has_blocks() {
    let home = Home::new("index-empty-first-start");
    let index = indexer_alone(&home, 8);
    ok(&home.run(&["indexer", "stop", "--network", "testnet"]));
    let pass = home.dir.join("pass");
    let start = [
        "indexer",
        "start",
        "--network",
        "testnet",
        "--passphrase-file",
        pass.to_str().unwrap(),
    ];
    let all = ["start", "all", "--network", "testnet"];
    let store = home.dir.join("data/heartwood/testnet/database");
    for (case, tip) in [("no store", None), ("the genesis block only", Some(1))] {
        if let Some(tip) = tip {
            store_with_tip(&home, tip);
        }
        fs::write(&index, b"").unwrap();
        ok(&home.run(&start));
        assert_eq!(home.status("indexer"), "online", "{case}");
        ok(&home.run(&["indexer", "stop", "--network", "testnet"]));
        let stdout = ok(&home.run(&all));
        assert!(
            stdout.contains("started heartwood-testnet-indexer"),
            "{case}: {stdout}"
        );
        ok(&home.run(&["indexer", "stop", "--network", "testnet"]));
    }
    fs::remove_dir_all(&store).unwrap();
    store_with_tip(&home, 3);
    let named = format!(
        "{}: the index cannot be read (the file is empty)",
        index.display()
    );
    refused(&home.run(&start), 1, &format!("not started: {named}"));
    let stdout = ok(&home.run(&all));
    assert!(
        stdout.contains(&format!("not started: {named}")),
        "{stdout}"
    );
    assert_eq!(home.status("indexer"), "stopped");
}

#[test]
fn a_rollback_to_a_binary_that_states_no_index_schema_judges_it_as_reading_6() {
    // The binary put back states no index schema, as every release before the statement: it
    // reads index schema 6, and the index of 8 that this build's indexer wrote is named.
    let home = Home::new("index-rollback-unstated");
    home.good_release();
    let old = script_of("0.1.0", "v0.1.0-testnet.1", "none", "exit 0");
    fs::remove_file(home.bin()).unwrap();
    fs::write(home.bin(), old).unwrap();
    fs::set_permissions(home.bin(), fs::Permissions::from_mode(0o755)).unwrap();
    ok(&built(&home, &["--yes", "--no-restart"]));
    let index = index_of(&home, "heartwood", 8);
    let mut home = home;
    home.supervise_built("indexer");
    let pid = home.pid("indexer");
    let named = format!(
        "{}: the index has schema 8 and the new binary reads index schema 6",
        index.display()
    );
    let mut without_yes = home.built(&["update", "--rollback", "--network", "testnet"]);
    let out = without_yes
        .args(["--restart"])
        .env("HEARTWOOD_TEST_UPDATE_TARGET", home.bin())
        .env("HEARTWOOD_TEST_FLOOR_REFUSES", "0.0.9")
        .output()
        .unwrap();
    refused(&out, 1, &named);
    assert!(text(&out.stderr).contains("pass --yes to go on"));
    let out = rollback_with(&home, &["--restart"]);
    let stdout = ok(&out);
    let lines = index_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with(&format!("warning: {named}")),
        "{lines:?}"
    );
    assert!(stdout.contains("rolled back to"), "{stdout}");
    assert_eq!(
        (home.status("indexer"), home.pid("indexer")),
        ("online".into(), pid)
    );
}

#[test]
fn the_way_out_of_an_index_of_another_schema_comes_after_the_install_and_the_guide_says_the_same() {
    let home = Home::new("index-order");
    home.channel(TAG, -86_400, 180);
    home.publish(&stating_index(&wrapper(TAG), 8), &home.key);
    let index = indexer_alone(&home, 6);
    let data = index.parent().unwrap().parent().unwrap();
    let (dir, store) = (data.join("indexer"), data.join("database"));
    let mut update = home.updater(&["--yes", "--no-restart"]);
    update.env("HEARTWOOD_TEST_INSTALLED_TAG", "v0.1.0-testnet.3");
    let out = update.output().unwrap();
    ok(&out);
    let lines = index_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    // One order: the steps come once the binary that reads the index schema is in place.
    let steps = format!(
        "heartwood-testnet-indexer is left as it is: once the binary that reads index schema 8 is \
         installed, stop it, delete {} and {} and nothing else in the data directory, and start \
         it again",
        dir.display(),
        store.display()
    );
    assert!(lines[0].contains(&steps), "{lines:?}");
    // Done as written after the install, the next update has nothing to say of the index.
    ok(&home.run(&["indexer", "stop", "--network", "testnet"]));
    fs::remove_dir_all(&dir).unwrap();
    let _ = fs::remove_dir_all(&store);
    let pass = home.dir.join("pass");
    home.start("indexer", pass.to_str().unwrap());
    let mut again = built_updater(&home, &["--yes", "--restart-indexer"]);
    let out = again
        .env("HEARTWOOD_TEST_INSTALLED_TAG", TAG)
        .output()
        .unwrap();
    assert!(ok(&out).contains("up to date"));
    assert_eq!(index_lines(&out), Vec::<String>::new());
    // Section 19 of the guide gives the same order.
    let guide = include_str!("../../../docs/operating.md");
    let section = &guide[guide.find("## 19. ").unwrap()..];
    let section = &section[..section.find("\n## 20. ").unwrap()];
    let section = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        section.contains(
            "once the binary that reads the index schema is installed, stop the indexer, delete"
        ),
        "section 19"
    );
}

#[test]
fn the_way_out_on_a_validator_never_names_the_relays_store_for_deletion() {
    let home = Home::new("index-validator");
    home.channel(TAG, -86_400, 180);
    home.publish(&stating_index(&script(TAG, "none"), 8), &home.key);
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    store_on_disk(&home);
    let index = index_of(&home, "heartwood", 6);
    let data = index.parent().unwrap().parent().unwrap();
    let (dir, store) = (data.join("indexer"), data.join("database"));
    let mut update = home.updater(&["--yes", "--no-restart"]);
    update.env("HEARTWOOD_TEST_INSTALLED_TAG", "v0.1.0-testnet.3");
    update.env("HEARTWOOD_TEST_FLOOR_REFUSES", "0.0.9");
    let out = update.output().unwrap();
    ok(&out);
    let lines = index_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains(
            "no indexer of this token is known: if you run none, nothing is to be done; if you \
             run one, read operating.md section 19 before you delete anything"
        ),
        "{lines:?}"
    );
    assert!(
        !lines[0].contains(&store.display().to_string()),
        "{lines:?}"
    );
    assert!(
        !lines[0].contains(&format!("and {} and nothing else", store.display())),
        "{lines:?}"
    );
    assert!(
        !lines[0].contains(&format!("delete {} and", dir.display())),
        "{lines:?}"
    );
}

#[test]
fn an_index_that_cannot_be_read_never_stops_an_update_and_is_named_as_a_warning() {
    let home = Home::new("index-unreadable");
    home.channel(TAG, -86_400, 180);
    home.publish(&stating_index(&wrapper(TAG), 8), &home.key);
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    let index = index_of(&home, "heartwood", 6);
    // Run by the built binary: the release's wrapper, once in place, runs it.
    let update = |args: &[&str]| {
        let mut update = built_updater(&home, args);
        update.env("HEARTWOOD_TEST_INSTALLED_TAG", "v0.1.0-testnet.3");
        update.env("HEARTWOOD_TEST_FLOOR_REFUSES", "0.0.9");
        update.output().unwrap()
    };
    let warned = |out: &Output| {
        let stderr = text(&out.stderr);
        let line = format!("warning: {}: the index cannot be read", index.display());
        assert!(stderr.contains(&line), "{stderr}");
        assert!(
            !stderr.contains("cannot check the index schema"),
            "{stderr}"
        );
    };
    let mut kinds: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("cut short", b"SQLite format 3\0\x10\0".to_vec()),
        ("not a database", vec![7_u8; 4096]),
    ];
    kinds.push(("no permission", fs::read(&index).unwrap()));
    for (kind, bytes) in kinds {
        fs::write(&index, &bytes).unwrap();
        let mode = if kind == "no permission" {
            0o000
        } else {
            0o600
        };
        fs::set_permissions(&index, fs::Permissions::from_mode(mode)).unwrap();
        if kind == "no permission" && fs::File::open(&index).is_ok() {
            continue; // Run as root: no file is unreadable.
        }
        // Without --yes the update is not refused for the index: it asks its question, and there is
        // no terminal to ask at.
        let out = update(&["--no-restart"]);
        refused(&out, 1, "no terminal to confirm on");
        warned(&out);
        let out = update(&["--yes", "--no-restart"]);
        ok(&out);
        warned(&out);
        assert!(index.exists(), "{kind}");
    }
    // A validator's update with --yes --restart: the relay is restarted, with a warning.
    fs::set_permissions(&index, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&index, b"").unwrap();
    let pid = home.pid("relay");
    let out = update(&["--yes", "--restart"]);
    let stdout = ok(&out);
    warned(&out);
    assert!(
        stdout.contains("started heartwood-testnet-relay"),
        "{stdout}"
    );
    assert_ne!(home.pid("relay"), pid);
    assert_eq!(fs::read(&index).unwrap(), b"");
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

/// The copy of the new binary beside the old one is made before anything stops: one that cannot
/// be made (here its name is taken, as a full disk refuses it) is refused with the relay running on.
#[test]
fn a_copy_of_the_new_binary_that_cannot_be_made_is_refused_before_anything_stops() {
    let home = Home::new("copy-before-stop");
    home.good_release();
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    let (old, pid) = (home.inode(&home.bin()), home.pid("relay"));
    let mut update = home.updater(&["--yes", "--restart-relay"]);
    // Run by the update at its question: `$PPID` is the update's process.
    update.env(
        "HEARTWOOD_TEST_AT_QUESTION",
        "mkdir bin/.heartwood.new.$PPID",
    );
    let out = update.output().unwrap();
    refused(&out, 1, "nothing was stopped");
    let stdout = text(&out.stdout);
    assert!(
        !stdout.contains("stopped heartwood-testnet-relay"),
        "{stdout}"
    );
    assert_eq!(home.inode(&home.bin()), old);
    assert!(!home.dir.join("bin/heartwood.prev").exists());
    assert_eq!(
        (home.status("relay"), home.pid("relay")),
        ("online".into(), pid)
    );
}

/// The staged files are removed before the new binary is put in place, so that their room is free
/// for the swap and the start: when the new binary first runs, they are gone.
#[test]
fn the_staged_files_are_gone_when_the_new_binary_first_runs() {
    let home = Home::new("staged-gone");
    home.channel(TAG, -86_400, 180);
    let (staged, seen) = (home.update_dir().join(TAG), home.dir.join("seen"));
    let (staged, seen) = (staged.display(), seen.display());
    let look = format!("if [ -e '{staged}' ]; then echo there; else echo gone; fi >> '{seen}'");
    let binary = script(TAG, "none").replace("echo \"new heartwood $*\"", &look);
    assert_ne!(binary, script(TAG, "none"));
    home.publish(&binary, &home.key);
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    // The new binary cannot supervise a relay: the update is undone, after it ran.
    let out = home.update(&["--yes", "--restart-relay"]);
    refused(&out, 1, "rolled back to the previous binary");
    let seen = fs::read_to_string(home.dir.join("seen")).unwrap();
    assert!(
        !seen.is_empty() && seen.lines().all(|l| l == "gone"),
        "{seen}"
    );
    assert!(!home.update_dir().join(TAG).exists());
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
    let said = script(release, "none");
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

/// With `/proc` mounted `hidepid=2` the node, which holds keys, is hidden from its own user
/// ([`hidepid_support`]): the update still restarts it and keeps the new binary, judging the
/// restart from the node's supervisor, which holds no keys and started after the replacement. A
/// host that allows no such mount without root says that it skipped the run, and why.
#[test]
fn an_update_restarts_a_node_hidden_where_proc_is_mounted_hidepid() {
    let home = Home::new("hidepid");
    home.channel(TAG, -86_400, 180);
    home.publish(&wrapper(TAG), &home.key);
    let pass = home.sealed_node_key();
    let start = ["relay", "start", "-q", "--network", "testnet"];
    let pid_file = home.dir.join("data/heartwood/testnet/run/relay.pid");
    let commands = [
        home.command(&[&start[..], &["--passphrase-file", &pass]].concat()),
        hidepid_support::hidden(&pid_file),
        home.updater(&["--yes", "--restart"]),
    ];
    let steps = match hidepid_support::run(&home.dir, &commands) {
        Ok(steps) => steps,
        Err(why) => {
            eprintln!("skipped, /proc mounted hidepid=2: {why}");
            return;
        }
    };
    assert_eq!(steps[0].code, Some(0), "{}", steps[0].stderr);
    assert_eq!(steps[1].code, Some(0), "the stub node is not hidden");
    let update = &steps[2];
    assert!(
        update.code == Some(0) && update.stdout.contains("started heartwood-testnet-relay"),
        "exit {:?}\nstdout: {}\nstderr: {}",
        update.code,
        update.stdout,
        update.stderr
    );
    assert!(!update.stdout.contains("rolling back"), "{}", update.stdout);
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), wrapper(TAG));
}

/// A stand-in for `systemctl --user` over the units of a home: `start` runs the unit's `ExecStart`
/// in the background with its `Environment=` lines, as the manager does (its process is the unit's
/// main process), and writes the service manager's record a node under its unit writes (the stub
/// node writes none); `restart` stops, then starts; `stop` sends the main process SIGTERM (a job in the
/// background of a script ignores the unit's SIGINT, and the stub node has no handler for it) and
/// waits for it to end; `is-active` says `active` while the main process runs; `show` gives the main
/// process, when it started on the monotonic clock (read just before it is started), and the
/// unit's state and count of restarts. Every call is logged. An `early` file makes the start
/// reported a second after boot (before any replacement), a `crashing` file makes every look at
/// the unit's state count one more restart, as for a node the manager starts again and again, and a
/// `reload` file makes the manager say that the unit's files changed since it read them
/// (`NeedDaemonReload=yes`).
const UNIT_STAND_IN: &str = r#"#!/bin/sh
dir="$FAKE_SYSTEMD"
echo "systemctl $*" >> "$dir/calls.log"
[ "$1" = --user ] && shift
verb="$1"
for unit; do :; done
pid=$(cat "$dir/$unit.pid" 2>/dev/null)
alive() {
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && ! grep -qs ') Z ' "/proc/$pid/stat"
}
stop() {
  if alive; then
    kill -TERM "$pid"
    n=0
    while alive && [ "$n" -lt 600 ]; do sleep 0.05; n=$((n + 1)); done
  fi
  rm -f "$dir/$unit.pid"
  pid=
}
run() {
  file="$XDG_CONFIG_HOME/systemd/user/$unit"
  python3 -c 'import time; print(time.monotonic_ns() // 1000)' > "$dir/$unit.at"
  sed -n 's/^Environment=//p' "$file" | sed 's/^"\(.*\)"$/\1/' | sed "s/%n/$unit/" > "$dir/$unit.env"
  (
    set -f
    while IFS= read -r pair; do export "$pair"; done < "$dir/$unit.env"
    role=${unit%.service}
    record='{"manager":"systemd","unit":"%s","scope":"user"}'
    printf "$record" "$unit" > "$HEARTWOOD_PATH_DATA/run/${role##*-}.manager.json"
    exec $(sed -n 's/^ExecStart=//p' "$file")
  ) </dev/null >>"$dir/$unit.log" 2>&1 &
  echo "$!" > "$dir/$unit.pid"
  pid=$!
}
case "$verb" in
  start) alive || run ;;
  restart) stop; run ;;
  stop) stop ;;
  is-active) if alive; then echo active; else echo inactive; exit 3; fi ;;
  show)
    case "$*" in
      *--property=MainPID,ExecMainStartTimestampMonotonic*)
        at=$(cat "$dir/$unit.at" 2>/dev/null || echo 0)
        [ -f "$dir/early" ] && at=1000000
        printf 'MainPID=%s\nExecMainStartTimestampMonotonic=%s\n' "${pid:-0}" "$at" ;;
      *--property=MainPID*) echo "${pid:-0}" ;;
      *--property=NeedDaemonReload*)
        if [ -f "$dir/reload" ]; then echo NeedDaemonReload=yes; else echo NeedDaemonReload=no; fi ;;
      *--property=ActiveState,NRestarts,Result*)
        n=$(cat "$dir/$unit.restarts" 2>/dev/null || echo 0)
        [ -f "$dir/crashing" ] && n=$((n + 1)) && echo "$n" > "$dir/$unit.restarts"
        state=inactive
        alive && state=active
        printf 'ActiveState=%s\nNRestarts=%s\nResult=success\n' "$state" "$n" ;;
    esac ;;
esac
exit 0
"#;

/// The directory of the unit stand-in ([`UNIT_STAND_IN`]) of `home`, made: its `bin` (with the
/// stand-in as `systemctl`) and a login session's runtime directory.
fn unit_stand_in(home: &Home) -> PathBuf {
    let dir = home.dir.join("units");
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(dir.join("runtime")).unwrap();
    let path = bin.join("systemctl");
    fs::write(&path, UNIT_STAND_IN).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// `command` with the unit stand-in at `dir` first on `PATH` and a login session's variables.
fn under_units(mut command: Command, dir: &Path) -> Command {
    let mut path = dir.join("bin").into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    command
        .env("PATH", path)
        .env("FAKE_SYSTEMD", dir)
        .env("XDG_RUNTIME_DIR", dir.join("runtime"))
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus");
    command
}

/// `service install` of the relay on the test network with the passphrase file `pass`: a user unit
/// in the home's `XDG_CONFIG_HOME`; and the run directory a node its unit runs takes its locks in.
fn install_relay_unit(home: &Home, pass: &str) {
    let install = [
        "service",
        "install",
        "--role",
        "relay",
        "--network",
        "testnet",
    ];
    ok(&home.run(&[&install[..], &["--passphrase-file", pass]].concat()));
    let run = home.dir.join("data/heartwood/testnet/run");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(run)
        .unwrap();
}

/// With `/proc` mounted `hidepid=2` and the relay under its user unit (the unit stand-in,
/// [`UNIT_STAND_IN`]), the node, which holds keys, is hidden from its own user and has no
/// supervisor to be judged by: an update and then a rollback, each with `--restart`, judge its
/// restart from the unit's manager (the unit's main process is the started node, and it started
/// after the replacement) and keep the binary they put in place. A manager that says the main
/// process started before the replacement is refused, and that update is undone. A host that
/// allows no such mount without root says that it skipped the run, and why.
#[test]
fn an_update_and_a_rollback_restart_a_unit_node_hidden_where_proc_is_mounted_hidepid() {
    let home = Home::new("hidepid-unit");
    home.channel(TAG, -86_400, 180);
    home.publish(&wrapper(TAG), &home.key);
    let pass = home.sealed_node_key();
    install_relay_unit(&home, &pass);
    let units = unit_stand_in(&home);
    let built = fs::read(home.bin()).unwrap();
    let pid_file = home.dir.join("data/heartwood/testnet/run/relay.pid");
    let early = units.join("early");
    let commands = [
        under_units(
            home.command(&["relay", "start", "--network", "testnet"]),
            &units,
        ),
        hidepid_support::hidden(&pid_file),
        under_units(home.updater(&["--yes", "--restart"]), &units),
        under_units(rollback_command(&home, &["--restart"]), &units),
        under_units(
            home.command_of(Path::new("touch"), &[early.to_str().unwrap()]),
            &units,
        ),
        under_units(built_updater(&home, &["--yes", "--restart"]), &units),
    ];
    let steps = match hidepid_support::run(&home.dir, &commands) {
        Ok(steps) => steps,
        Err(why) => {
            eprintln!("skipped, /proc mounted hidepid=2: {why}");
            return;
        }
    };
    let step = |n: usize| {
        let step = &steps[n];
        format!(
            "step {n}: exit {:?}\nstdout: {}\nstderr: {}",
            step.code, step.stdout, step.stderr
        )
    };
    assert_eq!(steps[0].code, Some(0), "{}", step(0));
    assert_eq!(steps[1].code, Some(0), "the stub node is not hidden");
    for n in [2, 3] {
        assert_eq!(steps[n].code, Some(0), "{}", step(n));
        assert!(
            steps[n]
                .stdout
                .contains("started heartwood-testnet-relay (pid ")
                && !steps[n].stdout.contains("rolling back"),
            "{}",
            step(n)
        );
    }
    // The last update is refused by the manager's answer and undone: the binary rolled back to is
    // in place again.
    assert_eq!(steps[5].code, Some(1), "{}", step(5));
    assert!(
        steps[5]
            .stderr
            .contains("started before the binary was replaced")
            && steps[5].stdout.contains("put the previous binary back"),
        "{}",
        step(5)
    );
    assert_eq!(fs::read(home.bin()).unwrap(), built);
}

/// Stops the roles of a home under the unit stand-in, also when the test fails.
struct UnitRoles<'a>(&'a Home, &'a Path);

impl Drop for UnitRoles<'_> {
    fn drop(&mut self) {
        let stop = self.0.built(&["stop", "all", "--network", "testnet"]);
        let _ = under_units(stop, self.1).output();
    }
}

/// A relay under its user unit (the unit stand-in, [`UNIT_STAND_IN`]) whose node keeps ending after
/// the update, which the manager starts again and again: the wait for its sync ends once the
/// manager has started it again three times, not at `--sync-timeout`, naming the unit and its
/// journal, and the update is undone as after a failed start: the earlier binary is put back.
#[test]
fn a_relay_its_unit_keeps_starting_again_during_the_sync_wait_of_an_update_is_undone() {
    let home = Home::new("unit-keeps-failing");
    home.channel(TAG, -86_400, 180);
    home.publish(&wrapper(TAG), &home.key);
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    install_relay_unit(&home, &pass);
    let units = unit_stand_in(&home);
    let _roles = UnitRoles(&home, &units);
    ok(&under_units(
        home.command(&["relay", "start", "--network", "testnet"]),
        &units,
    )
    .output()
    .unwrap());
    let forger = [
        "forger",
        "start",
        "-q",
        "--network",
        "testnet",
        "--passphrase-file",
        &pass,
    ];
    ok(&under_units(home.command(&forger), &units).output().unwrap());
    let old = home.inode(&home.bin());
    fs::write(units.join("crashing"), "").unwrap();
    let restart = [
        "--yes",
        "--restart",
        "--sync-timeout",
        "600s",
        "--passphrase-file",
        &pass,
    ];
    let began = SystemClock.now_ms();
    let out = under_units(home.updater(&restart), &units)
        .output()
        .unwrap();
    let unit = "heartwood-testnet-relay.service";
    refused(
        &out,
        1,
        &format!(
            "its unit {unit} has started its node again 3 times since this command started it"
        ),
    );
    refused(&out, 1, &format!("journalctl --user -u {unit} -n 50"));
    refused(&out, 1, "rolled back to the previous binary");
    let took = SystemClock.now_ms() - began;
    // Far from the timeout, also where hashing the test build's binaries takes most of a minute.
    assert!(took < 300_000, "{took} ms");
    assert_eq!(home.inode(&home.bin()), old);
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
    home.publish(
        &script_of(env!("CARGO_PKG_VERSION"), TAG, "none", parse),
        &home.key,
    );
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
        "--no-restart",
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

/// The testnet relay's profile, with `http` as its API's `server.http` options.
fn relay_api(home: &Home, http: serde_json::Value) {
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
            {"package": "heartwood-api", "options": {"server": {"http": http}}}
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
}

#[test]
fn an_updater_restart_with_a_disabled_relay_api_leaves_both_processes_and_the_binary_untouched() {
    let home = Home::new("api-disabled");
    home.good_release();
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    relay_api(&home, serde_json::json!({"enabled": false}));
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
fn a_relay_api_on_a_private_address_is_refused_before_restart_all_or_update_stops_anything() {
    let home = Home::new("api-private");
    home.good_release();
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    relay_api(&home, serde_json::json!({"host": "10.11.12.13"}));
    let before = (
        home.pid("relay"),
        home.pid("forger"),
        home.inode(&home.bin()),
    );
    let why = "its API is on 10.11.12.13, not on a loopback address, so its sync cannot be read from here";
    let out = home.run(&[
        "restart",
        "all",
        "--network",
        "testnet",
        "--sync-timeout",
        "1s",
        "--passphrase-file",
        &pass,
    ]);
    refused(&out, 1, why);
    refused(&out, 1, "nothing was stopped or started");
    assert!(!text(&out.stdout).contains("stopped heartwood-testnet-"));
    let out = home.update(&[
        "--yes",
        "--restart",
        "--sync-timeout",
        "1s",
        "--passphrase-file",
        &pass,
    ]);
    refused(&out, 1, why);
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
    assert_eq!(home.status("forger"), "online");
}

/// Give the test network's signing record a file that any user may read, as a copy or a
/// `chmod -R` leaves it, in the directory of each layout, so that a forger refuses to open it;
/// with `wide` false, the files go and the empty directories stay: a record a forger opens.
fn wide_record(home: &Home, wide: bool) {
    let forger = home.dir.join("data/heartwood/testnet/forger");
    for layout in ["signing-record-by-validator", "signing-record-by-key"] {
        let dir = forger.join(layout);
        let mut made = fs::DirBuilder::new();
        made.recursive(true).mode(0o700).create(&dir).unwrap();
        let file = dir.join(format!("{}.json", "00".repeat(32)));
        let _ = fs::remove_file(&file);
        if wide {
            fs::write(&file, "{}").unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
}

#[test]
fn a_signing_record_that_does_not_read_is_refused_before_a_restart_or_an_update_stops_anything() {
    let home = Home::new("record-unread");
    home.good_release();
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    // The network's crypto files load (the test network's own two are stand-ins), so the record's
    // chain is known.
    let crypto = home.dir.join("config/heartwood/testnet/crypto");
    fs::create_dir_all(&crypto).unwrap();
    for file in ["genesisBlock.json", "exceptions.json"] {
        fs::write(crypto.join(file), "{}").unwrap();
    }
    home.start("forger", &pass);
    let (forger, inode) = (home.pid("forger"), home.inode(&home.bin()));
    wide_record(&home, true);
    let (net, wide) = (["--network", "testnet"], "its mode is 644");
    let with = |line: &[&'static str]| -> Vec<String> {
        let flags = [&net[..], &["--passphrase-file"]].concat();
        let mut all: Vec<String> = line.iter().chain(&flags).map(|w| (*w).to_owned()).collect();
        all.push(pass.clone());
        all
    };
    let run = |line: Vec<String>| {
        home.command(&line.iter().map(String::as_str).collect::<Vec<_>>())
            .output()
            .unwrap()
    };
    refused(
        &home.run(&["forger", "restart", "--network", "testnet"]),
        1,
        wide,
    );
    let all = run(with(&["restart", "all"]));
    refused(&all, 1, wide);
    refused(&all, 1, "nothing was stopped or started");
    let update = home.update(&["--yes", "--restart-forger", "--passphrase-file", &pass]);
    refused(&update, 1, wide);
    refused(&update, 1, "nothing was stopped or replaced");
    assert_eq!(
        (home.pid("forger"), home.inode(&home.bin())),
        (forger, inode)
    );
    assert_eq!(home.status("forger"), "online");
    // A record that reads is not refused.
    wide_record(&home, false);
    ok(&home.run(&["forger", "restart", "-q", "--network", "testnet"]));
    assert_ne!(home.pid("forger"), forger);
    // A stopped forger is not started by `start all --forger`, and nothing else is.
    ok(&home.run(&["forger", "stop", "-q", "--network", "testnet"]));
    wide_record(&home, true);
    let start = run(with(&["start", "all", "--forger", "--sync-timeout", "1s"]));
    refused(&start, 1, wide);
    refused(&start, 1, "nothing was stopped or started");
    assert_eq!(
        (home.status("forger"), home.status("relay")),
        ("stopped".into(), "stopped".into())
    );
    // The core role's forger reads the same record.
    wide_record(&home, false);
    home.start("core", &pass);
    let core = home.pid("core");
    wide_record(&home, true);
    refused(
        &home.run(&["core", "restart", "--network", "testnet"]),
        1,
        wide,
    );
    refused(&run(with(&["restart", "all"])), 1, wide);
    assert_eq!(home.pid("core"), core);
    assert_eq!(home.status("core"), "online");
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

#[test]
fn a_rollback_with_the_relay_stopped_is_not_refused_by_a_floor_that_is_only_scheduled() {
    let home = Home::new("rollback-floor-scheduled");
    home.good_release();
    home.sealed_node_key();
    let old = script_of("0.0.9", "v0.1.0-testnet.1", "none", "exit 0");
    fs::remove_file(home.bin()).unwrap();
    fs::write(home.bin(), &old).unwrap();
    fs::set_permissions(home.bin(), fs::Permissions::from_mode(0o755)).unwrap();
    ok(&built(&home, &["--yes"]));
    // A floor scheduled from height 36,000 refuses 0.0.9, and no tip can be read (the relay is
    // stopped): the floor in force is not known, so the rollback needs `--yes` and goes on with it.
    let floor = ("HEARTWOOD_TEST_FLOOR_FROM", "0.0.9@36000");
    let mut asked = home.built(&["update", "--rollback", "--network", "testnet"]);
    asked.env("HEARTWOOD_TEST_UPDATE_TARGET", home.bin());
    let out = asked.env(floor.0, floor.1).output().unwrap();
    refused(&out, 1, "from height 36000");
    refused(&out, 1, "pass --yes to go on");
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), script(TAG, "none"));
    let stdout = ok(&rollback_command(&home, &[])
        .env(floor.0, floor.1)
        .output()
        .unwrap());
    assert!(stdout.contains("rolled back to"), "{stdout}");
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), old);
}

/// The stopped testnet relay's store of `home`, with the plain blocks 1 to `tip` (no transactions).
fn store_with_tip(home: &Home, tip: u32) {
    use heartwood_database::{BlockRow, ChainWrite, Database, Settings, StoredBlock};
    let settings = Settings::in_data_dir(&home.dir.join("data/heartwood/testnet"));
    let mut store = Database::open(&settings).unwrap();
    let mut chunk = store.begin().unwrap();
    let id = |height: u32| {
        let mut id = [0xB0; 32];
        id[..4].copy_from_slice(&height.to_le_bytes());
        id
    };
    for height in 1..=tip {
        let block = BlockRow {
            height,
            id: id(height),
            version: 1,
            timestamp: height * 8,
            previous_block: id(height - 1),
            number_of_transactions: 0,
            total_fee: 0,
            reward: 0,
            payload_length: 0,
            payload_root: [0x11; 32],
            witness_root: [0x12; 32],
            economics_hash: [0x13; 32],
            producer: [0x14; 32],
            max_height_previously_forged: 0,
            max_height_prevoted: 0,
            validator_set_hash: [0; 32],
            witness: vec![0, 0, 0],
        };
        let transactions = Vec::new();
        chunk
            .put_block(&StoredBlock {
                block,
                transactions,
            })
            .unwrap();
    }
    chunk.commit().unwrap();
}

#[test]
fn a_rollback_with_the_relay_stopped_reads_the_tip_from_its_store_for_the_floor() {
    let home = Home::new("rollback-floor-store-tip");
    home.good_release();
    home.sealed_node_key();
    let old = script_of("0.0.9", "v0.1.0-testnet.1", "none", "exit 0");
    fs::remove_file(home.bin()).unwrap();
    fs::write(home.bin(), &old).unwrap();
    fs::set_permissions(home.bin(), fs::Permissions::from_mode(0o755)).unwrap();
    ok(&built(&home, &["--yes"]));
    // The relay is stopped and serves no API; its store's tip is 12.
    store_with_tip(&home, 12);
    // A floor that refuses 0.0.9 from the tip or below is in force: refused, even with `--yes`.
    for from in ["0.0.9@12", "0.0.9@5"] {
        let out = rollback_command(&home, &[])
            .env("HEARTWOOD_TEST_FLOOR_FROM", from)
            .output()
            .unwrap();
        refused(
            &out,
            1,
            "the version floor in force on testnet refuses version 0.0.9",
        );
        assert_eq!(fs::read_to_string(home.bin()).unwrap(), script(TAG, "none"));
    }
    // One scheduled above the tip is not in force: rolled back, with no word of an unknown tip.
    let out = rollback_command(&home, &[])
        .env("HEARTWOOD_TEST_FLOOR_FROM", "0.0.9@13")
        .output()
        .unwrap();
    let stdout = ok(&out);
    assert!(stdout.contains("rolled back to"), "{stdout}");
    assert!(
        !text(&out.stderr).contains("tip cannot be read"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), old);
}

/// A server on a loopback port that stands in for another local process on the stopped relay's
/// API port: it answers `/network/list` and `/network/status` with a tip of `tip`. Its port, how
/// many status requests it answered, and the closure that stops it.
fn api_answering_tip(
    tip: u32,
) -> (
    u16,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    impl FnOnce(),
) {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let address = listener.local_addr().expect("its address");
    let asked = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (counted, stopping) = (Arc::clone(&asked), Arc::clone(&stop));
    let server = std::thread::spawn(move || {
        for socket in listener.incoming() {
            if stopping.load(Ordering::SeqCst) {
                return;
            }
            let Ok(mut socket) = socket else { continue };
            let Ok(read_half) = socket.try_clone() else {
                continue;
            };
            let mut reader = BufReader::new(read_half);
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            let path = first.split_whitespace().nth(1).unwrap_or("").to_owned();
            let mut length = 0_usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0_u8; length];
            let _ = reader.read_exact(&mut body);
            let json = match path.as_str() {
                "/api/network/list" => {
                    r#"{"network_identifiers":[{"blockchain":"iceroot","network":"testnet"}]}"#
                        .to_owned()
                }
                "/api/network/status" => {
                    counted.fetch_add(1, Ordering::SeqCst);
                    format!(
                        r#"{{"current_block_identifier":{{"index":{tip},"hash":"{}"}},"sync_status":{{"current_index":{tip},"synced":true}}}}"#,
                        "ab".repeat(32)
                    )
                }
                _ => "{}".to_owned(),
            };
            let _ = write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
        }
    });
    let finish = move || {
        stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(address);
        let _ = server.join();
    };
    (address.port(), asked, finish)
}

#[test]
fn a_low_tip_on_the_api_port_does_not_override_a_higher_store_tip_for_the_floor() {
    let home = Home::new("rollback-floor-api-below-store");
    home.good_release();
    home.sealed_node_key();
    let old = script_of("0.0.9", "v0.1.0-testnet.1", "none", "exit 0");
    fs::remove_file(home.bin()).unwrap();
    fs::write(home.bin(), &old).unwrap();
    fs::set_permissions(home.bin(), fs::Permissions::from_mode(0o755)).unwrap();
    ok(&built(&home, &["--yes"]));
    // The relay is stopped; its store's tip is 12, and a floor that refuses 0.0.9 from height 5 is
    // in force there. An API on the relay's port that reports the store's tip, then another local
    // process there that reports a tip of 1: the rollback is refused both times, even with --yes.
    store_with_tip(&home, 12);
    for tip in [12, 1] {
        let (port, asked, finish) = api_answering_tip(tip);
        relay_api(
            &home,
            serde_json::json!({"host": "127.0.0.1", "port": port}),
        );
        let out = rollback_command(&home, &[])
            .env("HEARTWOOD_TEST_FLOOR_FROM", "0.0.9@5")
            .output()
            .unwrap();
        finish();
        let asked = asked.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            asked > 0,
            "the updater read the tip from the API on port {port}"
        );
        refused(
            &out,
            1,
            "the version floor in force on testnet refuses version 0.0.9",
        );
        assert_eq!(fs::read_to_string(home.bin()).unwrap(), script(TAG, "none"));
    }
}

#[test]
fn yes_restart_with_closed_stdin_starts_a_stopped_supervised_role() {
    for role in ["relay", "forger"] {
        let home = Home::new(&format!("restart-stopped-{role}"));
        let pass = home.sealed_node_key();
        if role == "forger" {
            home.sealed_forger_key(&pass);
        }
        home.start(role, &pass);
        ok(&home.run(&[role, "stop", "--network", "testnet"]));
        assert_eq!(home.status(role), "stopped");
        home.channel(TAG, -86_400, 180);
        home.publish(&wrapper(TAG), &home.key);
        let stdout = ok(&home.update(&["--yes", "--restart"]));
        assert!(
            !stdout.contains("go on?") && !stdout.contains("restart: nothing"),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!("started heartwood-testnet-{role}")),
            "{stdout}"
        );
        assert_eq!(home.status(role), "online");
    }
}

#[test]
fn only_an_install_moves_the_selected_join_copies_and_keeps_every_byte() {
    let home = Home::new("join-copies");
    let crypto = home.dir.join("config/heartwood/testnet/crypto");
    fs::create_dir_all(&crypto).unwrap();
    let milestone = crypto.join("milestones.json");
    let network = crypto.join("network.json");
    let extra = crypto.join("genesisBlock.json");
    let other = home.dir.join("config/other/testnet/crypto");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("network.json"), "untouched").unwrap();
    fs::write(&milestone, b"earlier milestones\n").unwrap();
    fs::write(&network, b"earlier network\n").unwrap();
    fs::write(&extra, b"genesis").unwrap();
    home.good_release();
    ok(&home.update(&["--check", "--yes", "--restart"]));
    assert!(network.exists() && milestone.exists());
    let refusal = home.update(&["--restart"]);
    assert!(!refusal.status.success());
    assert!(network.exists() && milestone.exists());
    let out = home.update(&["--yes", "--restart"]);
    ok(&out);
    assert!(!network.exists() && !milestone.exists());
    let saved = fs::read_dir(&crypto)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    assert!(text(&out.stderr).contains(saved.to_str().unwrap()));
    assert_eq!(
        fs::read(saved.join("network.json")).unwrap(),
        b"earlier network\n"
    );
    assert_eq!(
        fs::read(saved.join("milestones.json")).unwrap(),
        b"earlier milestones\n"
    );
    fs::write(&network, b"another copy").unwrap();
    ok(&rollback(&home));
    assert!(!network.exists());
    assert_eq!(
        fs::read(saved.join("network.json")).unwrap(),
        b"earlier network\n"
    );
    assert_eq!(fs::read(&extra).unwrap(), b"genesis");
    assert_eq!(fs::read(other.join("network.json")).unwrap(), b"untouched");
}

#[test]
fn a_non_file_in_the_join_bundle_refuses_the_swap_before_moving_any_copy() {
    let home = Home::new("join-nonfile");
    let crypto = home.dir.join("config/heartwood/testnet/crypto");
    fs::create_dir_all(&crypto).unwrap();
    let network = crypto.join("network.json");
    fs::write(&network, "unchanged").unwrap();
    std::os::unix::fs::symlink(&network, crypto.join("milestones.json")).unwrap();
    home.good_release();
    let before = home.inode(&home.bin());
    refused(
        &home.update(&["--yes", "--restart"]),
        1,
        "regular join bundle file",
    );
    assert_eq!(home.inode(&home.bin()), before);
    assert_eq!(fs::read(network).unwrap(), b"unchanged");
}

#[test]
fn restart_on_the_current_release_starts_a_stopped_relay_without_reinstalling() {
    let home = Home::new("up-to-date-start");
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    ok(&home.run(&["relay", "stop", "--network", "testnet"]));
    let before = home.inode(&home.bin());
    home.channel(TAG, -86_400, 180);
    let restart = || {
        let mut cmd = home.updater(&["--yes", "--restart"]);
        ok(&cmd
            .env("HEARTWOOD_TEST_INSTALLED_TAG", TAG)
            .output()
            .unwrap())
    };
    let out = restart();
    assert!(out.contains("up to date"), "{out}");
    assert!(out.contains("started heartwood-testnet-relay"), "{out}");
    assert_eq!(home.status("relay"), "online");
    let again = restart();
    assert!(!again.contains("started"), "{again}");
    assert_eq!(home.inode(&home.bin()), before);
}

#[test]
fn a_role_flag_on_the_current_release_restarts_that_running_role_only_on_an_earlier_build() {
    let home = Home::new("up-to-date-role");
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    home.channel(TAG, -86_400, 180);
    let update = |args: &[&str]| {
        let mut cmd = home.updater(&[args, &["--sync-timeout", "2s"]].concat());
        ok(&cmd
            .env("HEARTWOOD_TEST_INSTALLED_TAG", TAG)
            .output()
            .unwrap())
    };
    let (relay, forger) = ("heartwood-testnet-relay", "heartwood-testnet-forger");
    // Both run the installed release: as from a timer, no flag stops either, and each says so.
    let before = (home.pid("relay"), home.pid("forger"));
    for flag in ["--restart-relay", "--restart-forger"] {
        let out = update(&["--yes", flag]);
        assert!(!out.contains("stopped heartwood-testnet-"), "{out}");
        assert!(out.contains("up to date"), "{out}");
        let name = if flag == "--restart-relay" {
            relay
        } else {
            forger
        };
        let left = format!("not restarted: {name}: it already runs the installed release");
        assert!(out.contains(&left), "{out}");
    }
    assert_eq!((home.pid("relay"), home.pid("forger")), before);
    // A relay an earlier release started is restarted, once: the second run has nothing to do.
    ok(&home.run(&["forger", "stop", "--network", "testnet"]));
    runs_version(&home, "relay", "0.1.0");
    let before = home.pid("relay");
    let out = update(&["--yes", "--restart-relay"]);
    assert!(out.contains(&format!("restart: {relay}")), "{out}");
    assert!(out.contains(&format!("stopped {relay}")), "{out}");
    assert!(out.contains(&format!("started {relay}")), "{out}");
    assert_eq!(home.status("relay"), "online");
    assert_ne!(home.pid("relay"), before);
    let before = home.pid("relay");
    let out = update(&["--yes", "--restart-relay"]);
    assert!(!out.contains(&format!("stopped {relay}")), "{out}");
    assert_eq!(home.pid("relay"), before);
}

#[test]
fn restart_leaves_a_forger_whose_relay_an_indexer_replaced_and_says_why() {
    let home = Home::new("indexer-forger");
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    ok(&home.run(&["stop", "all", "--network", "testnet"]));
    // The indexer ran last on the token: `--restart` takes it in the relay's place.
    std::thread::sleep(Duration::from_millis(20));
    home.start("indexer", &pass);
    ok(&home.run(&["indexer", "stop", "--network", "testnet"]));
    home.channel(TAG, -86_400, 180);
    let mut cmd = home.updater(&["--yes", "--restart", "--sync-timeout", "2s"]);
    let cmd = cmd.env("HEARTWOOD_TEST_INSTALLED_TAG", TAG);
    let out = ok(&cmd.output().unwrap());
    assert!(out.contains("started heartwood-testnet-indexer"), "{out}");
    let (forger, relay) = ("heartwood-testnet-forger", "heartwood-testnet-relay");
    let note = format!("not started: {forger}: its relay {relay} stays stopped beside");
    assert!(out.contains(&note), "{out}");
    assert!(!out.contains(&format!("started {forger}")), "{out}");
    assert_eq!(home.status("forger"), "stopped");
}

#[test]
fn with_its_indexer_running_start_all_and_restart_leave_a_forger_whose_relay_stays_stopped() {
    let home = Home::new("indexer-runs-forger");
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    ok(&home.run(&["stop", "all", "--network", "testnet"]));
    // The indexer runs, and holds the relay's lock: the relay reads as running.
    home.start("indexer", &pass);
    let (forger, relay) = ("heartwood-testnet-forger", "heartwood-testnet-relay");
    let note = format!("not started: {forger}: its relay {relay} stays stopped beside");
    let start = ["start", "all", "--forger", "--network", "testnet"];
    let start = [
        &start[..],
        &["--sync-timeout", "2s", "--passphrase-file", &pass],
    ]
    .concat();
    let out = ok(&home.run(&start));
    assert!(out.contains(&note), "{out}");
    assert!(!out.contains(&format!("started {forger}")), "{out}");
    assert_eq!(home.status("forger"), "stopped");
    home.channel(TAG, -86_400, 180);
    let mut cmd = home.updater(&["--yes", "--restart", "--sync-timeout", "2s"]);
    let cmd = cmd.env("HEARTWOOD_TEST_INSTALLED_TAG", TAG);
    let out = ok(&cmd.output().unwrap());
    assert!(out.contains(&note), "{out}");
    assert!(!out.contains(&format!("started {forger}")), "{out}");
    assert_eq!(home.status("forger"), "stopped");
    assert_eq!(home.status("indexer"), "online");
}

/// The supervisor of `role` says it runs `version`, as one an earlier release started says its own.
fn runs_version(home: &Home, role: &str, version: &str) {
    use heartwood_cli::supervisor::state::SupervisorState;
    let state = home
        .dir
        .join(format!("data/heartwood/testnet/run/{role}.state.json"));
    let mut recorded = SupervisorState::read(&state).unwrap().unwrap();
    recorded.version = version.into();
    recorded.write(&state).unwrap();
}

/// `heartwood update` with `args` at a terminal that answers `y` to its question.
fn at_a_terminal(home: &Home, args: &[&str]) -> Output {
    let update = home.updater(args);
    let terminal = r#"import os, pty, sys
master, slave = pty.openpty()
os.dup2(slave, 0)
os.set_inheritable(master, True)
os.write(master, b"y\n")
os.execv(sys.argv[1], sys.argv[1:])
"#;
    home.command_of(Path::new("python3"), &["-c", terminal])
        .arg(update.get_program())
        .args(update.get_args())
        .env("HEARTWOOD_TEST_INSTALLED_TAG", TAG)
        .output()
        .unwrap()
}

#[test]
fn a_role_flag_at_a_terminal_on_the_current_release_restarts_a_running_relay_beside_its_store() {
    let home = Home::new("current-terminal");
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    store_on_disk(&home);
    home.channel(TAG, -86_400, 180);
    // A relay an earlier release started, so that the flag restarts it.
    runs_version(&home, "relay", "0.1.0");
    let before = home.pid("relay");
    let out = at_a_terminal(&home, &["--restart-relay"]);
    let stdout = ok(&out);
    assert!(
        stdout.contains("started heartwood-testnet-relay"),
        "{stdout}"
    );
    assert_eq!(home.status("relay"), "online");
    assert_ne!(home.pid("relay"), before);
}

#[test]
fn a_relay_or_forger_flag_on_the_current_release_waits_for_a_running_relay_before_it_stops_the_forger()
 {
    let home = Home::new("up-to-date-relay-old-forger");
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    home.channel(TAG, -86_400, 180);
    let update = |flag: &str| {
        let flags = ["--yes", flag, "--sync-timeout", "2s"];
        let mut cmd = home.updater(&[&flags[..], &["--passphrase-file", &pass]].concat());
        cmd.env("HEARTWOOD_TEST_INSTALLED_TAG", TAG)
            .output()
            .unwrap()
    };
    let (relay, forger) = ("heartwood-testnet-relay", "heartwood-testnet-forger");
    // The relay runs the installed release and its forger an earlier one. The relay, left running,
    // is waited for before the forger stops; the stub relay never gets in sync, so nothing stops.
    runs_version(&home, "forger", "0.1.0");
    let before = (home.pid("relay"), home.pid("forger"));
    for flag in ["--restart-relay", "--restart-forger"] {
        let out = update(flag);
        refused(&out, 1, &format!("{relay} not synced after 2s"));
        refused(&out, 1, "nothing was stopped");
        let stdout = text(&out.stdout);
        if flag == "--restart-relay" {
            let left = format!("not restarted: {relay}: it already runs the installed release");
            assert!(stdout.contains(&left), "{stdout}");
        }
        assert!(stdout.contains(&format!("restart: {forger}")), "{stdout}");
        assert!(!stdout.contains(&format!("stopped {forger}")), "{stdout}");
        assert!(
            !text(&out.stderr).contains("left stopped"),
            "{}",
            text(&out.stderr)
        );
        assert_eq!((home.pid("relay"), home.pid("forger")), before);
        assert_eq!(home.status("forger"), "online");
    }
    // A relay that is restarted itself stops its forger first, as on a new release; the forger it
    // leaves stopped is named with the command that starts it.
    runs_version(&home, "relay", "0.1.0");
    let out = update("--restart-relay");
    refused(&out, 1, &format!("left stopped: {forger}"));
    let start = format!(
        "start the forger with `heartwood forger start --token heartwood --network testnet --passphrase-file {pass}`"
    );
    refused(&out, 1, &start);
    let stdout = text(&out.stdout);
    assert!(at(&stdout, &format!("stopped {forger}")) < at(&stdout, &format!("stopped {relay}")));
    assert_eq!(home.status("forger"), "stopped");
    // The next run finds the forger that run left stopped, and names it.
    let out = update("--restart-relay");
    let stdout = ok(&out);
    assert!(stdout.contains("up to date"), "{stdout}");
    let stopped = format!("{forger} is not running: update leaves it stopped");
    assert!(stdout.contains(&stopped), "{stdout}");
}

/// On the installed release, the start checks of the plan come before any wait for a relay, and a
/// relay that keeps running is waited for early only when the plan stops its own forger: a relay
/// that is behind does not keep the other stopped roles from starting, and the stopped forger it
/// leaves is named with the command that starts it.
#[test]
fn on_the_current_release_the_start_checks_come_first_and_a_relay_behind_waits_early_only_for_its_stopped_forger()
 {
    let home = Home::new("up-to-date-checks-first");
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.sealed_node_key_of("west");
    home.start("relay", &pass);
    home.start("forger", &pass);
    home.start_of("relay", "west", &pass);
    let west = ["--token", "west", "--network", "testnet"];
    ok(&home.run(&[&["relay", "stop"][..], &west].concat()));
    home.channel(TAG, -86_400, 180);
    let missing = home.dir.join("no-such-passphrase-file");
    let missing = missing.to_str().unwrap();
    let update = |flags: &[&str], file: &str| {
        let tokens = ["--token", "heartwood", "--token", "west", "--yes"];
        let mut cmd = home.updater(&[&tokens[..], flags, &["--passphrase-file", file]].concat());
        cmd.env("HEARTWOOD_TEST_INSTALLED_TAG", TAG)
            .output()
            .unwrap()
    };
    let (relay, forger) = ("heartwood-testnet-relay", "heartwood-testnet-forger");
    // A passphrase file that is not there is refused at once, not after the relay's wait, with a
    // forger on an earlier build to restart and with a stopped forger to start.
    runs_version(&home, "forger", "0.1.0");
    let before = (home.pid("relay"), home.pid("forger"));
    let out = update(&["--restart-forger", "--sync-timeout", "20s"], missing);
    refused(&out, 1, missing);
    refused(&out, 1, "nothing was stopped or started");
    assert!(
        !text(&out.stderr).contains("not synced"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!((home.pid("relay"), home.pid("forger")), before);
    ok(&home.run(&["forger", "stop", "--network", "testnet"]));
    let out = update(&["--restart", "--sync-timeout", "20s"], missing);
    refused(&out, 1, missing);
    refused(&out, 1, "nothing was stopped or started");
    assert_eq!(home.row("relay", "west")["status"], "stopped");
    // The plan stops no forger, so no wait comes first: the relay of the other token is started,
    // and the forger that the relay behind keeps stopped is named with its start command.
    let out = update(&["--restart", "--sync-timeout", "2s"], &pass);
    refused(&out, 1, &format!("left stopped: {forger}"));
    let start = format!(
        "start the forger with `heartwood forger start --token heartwood --network testnet --passphrase-file {pass}`"
    );
    refused(&out, 1, &start);
    assert!(
        !text(&out.stderr).contains("nothing was stopped"),
        "{}",
        text(&out.stderr)
    );
    let stdout = text(&out.stdout);
    assert!(stdout.contains("started west-testnet-relay"), "{stdout}");
    assert_eq!(home.row("relay", "west")["status"], "online");
    assert_eq!(home.pid("relay"), before.0);
    assert_eq!(home.status("forger"), "stopped");
    assert!(!stdout.contains(&format!("stopped {relay}")), "{stdout}");
}

/// A store on disk for the test network's relay, core and indexer.
fn store_on_disk(home: &Home) {
    let dir = home.dir.join("data/heartwood/testnet/database");
    fs::create_dir_all(&dir).unwrap();
    let db = rusqlite::Connection::open(dir.join("blockchain.db")).unwrap();
    db.pragma_update(None, "user_version", 4).unwrap();
}

#[test]
fn restart_at_a_terminal_on_the_current_release_starts_a_stopped_relay_beside_its_running_forger() {
    let home = Home::new("current-terminal-forger");
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    ok(&home.run(&["relay", "stop", "-q", "--network", "testnet"]));
    store_on_disk(&home);
    home.channel(TAG, -86_400, 180);
    let forger = home.pid("forger");
    // The forger runs and holds its lock: no question about the store's history is asked.
    let out = at_a_terminal(&home, &["--restart", "--sync-timeout", "2s"]);
    let stdout = ok(&out);
    assert!(
        stdout.contains("started heartwood-testnet-relay"),
        "{stdout}"
    );
    assert_eq!(home.status("relay"), "online");
    assert_eq!(home.pid("forger"), forger);
}

#[test]
fn yes_on_a_terminal_skips_role_selection_and_never_prompts_for_data_changes() {
    use std::io::IsTerminal;

    let home = Home::new("yes-terminal");
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    home.channel(TAG, -86_400, 180);
    home.publish(&wrapper(TAG), &home.key);
    let tty = fs::File::open("/dev/ptmx").unwrap();
    assert!(tty.is_terminal());
    let out = home.updater(&["--yes"]).stdin(tty).output().unwrap();
    let stdout = ok(&out);
    assert!(!stdout.contains("(y/N)"), "{stdout}");
    assert!(stdout.contains("restart: nothing"), "{stdout}");
    assert_eq!(home.status("relay"), "online");
}

#[test]
fn the_candidate_refuses_to_offer_chain_changes_without_a_terminal() {
    let home = Home::new("offer-terminal");
    let out = home.run(&[
        "internal",
        "offer-rollback",
        "--token",
        "heartwood",
        "--network",
        "testnet",
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(out.stdout.is_empty());
}

#[test]
fn a_refused_offer_from_the_staged_release_restores_the_original_relay_before_swap() {
    let home = Home::new("offer-declined");
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    let before = home.inode(&home.bin());
    let old_pid = home.pid("relay");
    let dir = home.dir.join("data/heartwood/testnet/database");
    fs::create_dir_all(&dir).unwrap();
    let db = rusqlite::Connection::open(dir.join("blockchain.db")).unwrap();
    db.pragma_update(None, "user_version", 4).unwrap();
    drop(db);
    home.channel(TAG, -86_400, 180);
    let release = wrapper(TAG).replace(
        "case \"$1 $2\" in",
        "case \"$1 $2\" in\n  \"internal offer-rollback\") echo \"$*\" > \"$HOME/offer\"; exit 1 ;;",
    );
    home.publish(&release, &home.key);
    // Answer only the install question on a terminal. The candidate refuses recovery.
    let update = home.updater(&["--restart"]);
    let terminal = r#"import os, pty, sys
master, slave = pty.openpty()
os.dup2(slave, 0)
os.set_inheritable(master, True)
os.write(master, b"y\n")
os.execv(sys.argv[1], sys.argv[1:])
"#;
    let out = home
        .command_of(Path::new("python3"), &["-c", terminal])
        .arg(update.get_program())
        .args(update.get_args())
        .env("HEARTWOOD_TEST_INSTALLED_TAG", "v0.1.0-testnet.7")
        .env("HEARTWOOD_TEST_FLOOR_REFUSES", "none")
        .output()
        .unwrap();
    refused(&out, 1, "chain recovery did not complete");
    let args = fs::read_to_string(home.dir.join("offer")).unwrap();
    assert_eq!(
        args.trim(),
        "internal offer-rollback --token heartwood --network testnet"
    );
    assert_eq!(home.inode(&home.bin()), before);
    assert_eq!(home.status("relay"), "online");
    assert_ne!(home.pid("relay"), old_pid);
}

/// Run `cmd` as the leader of its own process group, as a shell runs a job, and while the home's
/// relay is down after it was online (from its stop to its start), send the group SIGINT and SIGHUP
/// every few milliseconds, as a terminal's Ctrl-C and hang-up reach each process of its foreground
/// group; its output.
fn signalled_while_the_relay_is_down(home: &Home, mut cmd: Command) -> Output {
    use std::os::unix::process::CommandExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    cmd.process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().unwrap();
    let group = format!("-{}", child.id());
    let state = home.dir.join("data/heartwood/testnet/run/relay.state.json");
    let done = Arc::new(AtomicBool::new(false));
    let ended = Arc::clone(&done);
    let sender = std::thread::spawn(move || {
        let online = || {
            let text = fs::read_to_string(&state).unwrap_or_default();
            let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
            value["status"] == "online"
        };
        let (mut down, mut sent) = (false, 0);
        while !ended.load(Ordering::Relaxed) {
            let up = online();
            if down && up {
                break;
            }
            down |= !up;
            if down {
                for signal in ["INT", "HUP"] {
                    let kill = ["-s", signal, "--", &group];
                    let _ = Command::new("kill")
                        .args(kill)
                        .stderr(Stdio::null())
                        .status();
                }
                sent += 1;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        sent
    });
    let out = child.wait_with_output().unwrap();
    done.store(true, Ordering::Relaxed);
    assert!(sender.join().unwrap() > 0, "no signal was sent");
    out
}

/// A relay of the test network running under the supervisor, the installed release `TAG`, and the
/// passphrase file.
fn running_relay(test: &str) -> (Home, String) {
    let home = Home::new(test);
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    home.channel(TAG, -86_400, 180);
    (home, pass)
}

/// Ctrl-C and a closing terminal between the stop of a role and its start do not end `restart
/// all`, `relay restart` or `update`: the signals are held from the first stop to the last start,
/// and the supervisor that the restart spawns drops one that reached it before it left the
/// terminal's process group.
#[test]
fn a_ctrl_c_or_a_hang_up_between_a_stop_and_its_start_never_leaves_the_role_stopped() {
    let (home, _pass) = running_relay("signals-held");
    let net = ["--network", "testnet"];
    let restart_all = home.command(&[&["restart", "all"][..], &net].concat());
    let relay_restart = home.command(&[&["relay", "restart"][..], &net].concat());
    let mut update = home.updater(&["--yes", "--restart-relay"]);
    update.env("HEARTWOOD_TEST_INSTALLED_TAG", TAG);
    for (what, cmd) in [
        ("restart all", restart_all),
        ("relay restart", relay_restart),
        ("update", update),
    ] {
        runs_version(&home, "relay", "0.1.0");
        let before = home.pid("relay");
        let out = signalled_while_the_relay_is_down(&home, cmd);
        let stderr = text(&out.stderr);
        assert!(!stderr.contains("panicked"), "{what}: {stderr}");
        assert_eq!(
            (home.status("relay"), out.status.code()),
            ("online".to_owned(), Some(0)),
            "{what}: {stderr}\n{}",
            text(&out.stdout)
        );
        assert_ne!(home.pid("relay"), before, "{what}");
    }
}

/// A Ctrl-C or SIGTERM during the wait for a relay's sync ends the wait as a timeout does, naming
/// the forger left stopped; a hang-up ends nothing.
#[test]
fn a_sigterm_during_the_sync_wait_ends_it_naming_the_forger_and_a_hang_up_ends_nothing() {
    use std::io::{BufRead, BufReader, Read};
    let (home, pass) = running_relay("signals-wait");
    home.sealed_forger_key(&pass);
    home.start("forger", &pass);
    let all = [
        "restart",
        "all",
        "--network",
        "testnet",
        "--sync-timeout",
        "1m",
    ];
    let mut cmd = home.command(&[&all[..], &["--passphrase-file", &pass]].concat());
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id().to_string();
    let kill = |signal: &str| {
        let status = Command::new("kill").args(["-s", signal, &pid]).status();
        assert!(status.unwrap().success());
    };
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let started = "started heartwood-testnet-relay";
    let mut stdout = String::new();
    for line in lines.by_ref() {
        let line = line.unwrap();
        stdout.push_str(&line);
        stdout.push('\n');
        if line.starts_with(started) {
            break;
        }
    }
    assert!(stdout.contains(started), "{stdout}");
    std::thread::sleep(Duration::from_millis(500));
    kill("HUP");
    std::thread::sleep(Duration::from_secs(3));
    assert!(child.try_wait().unwrap().is_none(), "{stdout}");
    let at = SystemClock.now_ms();
    kill("TERM");
    lines.for_each(|line| stdout.push_str(&format!("{}\n", line.unwrap())));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    assert!(SystemClock.now_ms() - at < 20_000, "{stderr}");
    assert_eq!(status.code(), Some(1), "{stdout}\n{stderr}");
    let ended = "heartwood-testnet-relay not synced: the wait was ended by SIGTERM";
    assert!(stderr.contains(ended), "{stderr}");
    assert!(
        stderr.contains("left stopped: heartwood-testnet-forger"),
        "{stderr}"
    );
    // As after a timeout of `restart all`: the forger is named, not started.
    assert!(
        !stdout.contains("started heartwood-testnet-forger"),
        "{stdout}"
    );
    assert_eq!(home.status("forger"), "stopped");
}

/// A relay that this update started stays up for its first second, and its supervisor then gives
/// up on it during the wait for its sync (as when another program takes its P2P port as soon as it
/// stopped): the wait ends at its next look with the reason a failed start gives, not at
/// `--sync-timeout`, and the update is undone: the earlier binary is put back and the relay is
/// started on it.
#[test]
fn a_relay_given_up_during_the_sync_wait_of_an_update_ends_the_wait_and_the_update_is_undone() {
    use heartwood_cli::seams::SupervisedStatus;
    use heartwood_cli::supervisor::state::SupervisorState;
    use std::io::{BufRead, BufReader, Read, Write};
    let home = Home::new("given-up-in-wait");
    home.channel(TAG, -86_400, 180);
    home.publish(&wrapper(TAG), &home.key);
    let pass = home.sealed_node_key();
    home.sealed_forger_key(&pass);
    home.start("relay", &pass);
    home.start("forger", &pass);
    let old = home.inode(&home.bin());
    let restart = ["--yes", "--restart", "--sync-timeout", "8s"];
    let mut update = home.updater(&[&restart[..], &["--passphrase-file", &pass]].concat());
    let mut child = update
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let started = "started heartwood-testnet-relay";
    let mut stdout = String::new();
    for line in lines.by_ref() {
        let line = line.unwrap();
        stdout.push_str(&line);
        stdout.push('\n');
        if line.starts_with(started) {
            break;
        }
    }
    assert!(stdout.contains(started), "{stdout}");
    // Past the check of the file the relay runs: the update waits for its sync.
    std::thread::sleep(Duration::from_secs(1));
    // The supervisor gives up: it ends, its lock is released and its record says `errored`, with
    // the node's last words in the error log.
    let path = home.dir.join("data/heartwood/testnet/run/relay.state.json");
    let mut state = SupervisorState::read(&path).unwrap().unwrap();
    let group = format!("-{}", state.supervisor_pid);
    let killed = Command::new("kill")
        .args(["-s", "KILL", "--", &group])
        .status();
    assert!(killed.unwrap().success());
    let gone = Path::new("/proc").join(state.supervisor_pid.to_string());
    for _ in 0..100 {
        if !gone.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    state.status = SupervisedStatus::Errored;
    state.pid = None;
    state.last_exit = Some("exit status: 1".into());
    state.write(&path).unwrap();
    let why = "the P2P server cannot listen on 127.0.0.1:27668: Address already in use";
    let log = home
        .dir
        .join("state/heartwood/testnet/heartwood-testnet-relay-error.log");
    let mut log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .unwrap();
    writeln!(log, "{why}").unwrap();
    lines.for_each(|line| stdout.push_str(&format!("{}\n", line.unwrap())));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(1), "{stdout}\n{stderr}");
    let failed = format!("heartwood-testnet-relay: it exited at its start (exit status: 1): {why}");
    assert!(stderr.contains(&failed), "{stderr}");
    assert!(stdout.contains("put the previous binary back"), "{stdout}");
    assert!(
        stderr.contains("rolled back to the previous binary"),
        "{stderr}"
    );
    assert_eq!(home.inode(&home.bin()), old);
    assert_eq!(home.status("relay"), "online");
}

/// A Ctrl-C or SIGTERM that the caller ignores (a script's `trap '' INT TERM`, or a background job
/// of a script) does not end the wait for a relay's sync: the run goes on as if none came, here to
/// its timeout, since the stub relay never syncs.
#[test]
fn a_signal_the_caller_ignores_never_ends_the_sync_wait() {
    use std::io::{BufRead, BufReader, Read};
    let (home, pass) = running_relay("signals-ignored");
    home.sealed_forger_key(&pass);
    home.start("forger", &pass);
    let all = [
        "restart",
        "all",
        "--network",
        "testnet",
        "--sync-timeout",
        "6s",
    ];
    let restart = home.command(&[&all[..], &["--passphrase-file", &pass]].concat());
    let mut cmd = home.command_of(
        Path::new("sh"),
        &["-c", "trap '' INT TERM; exec \"$0\" \"$@\""],
    );
    let mut child = cmd
        .arg(restart.get_program())
        .args(restart.get_args())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id().to_string();
    let kill = |signal: &str| {
        let status = Command::new("kill").args(["-s", signal, &pid]).status();
        assert!(status.unwrap().success());
    };
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let started = "started heartwood-testnet-relay";
    let mut stdout = String::new();
    for line in lines.by_ref() {
        let line = line.unwrap();
        stdout.push_str(&line);
        stdout.push('\n');
        if line.starts_with(started) {
            break;
        }
    }
    assert!(stdout.contains(started), "{stdout}");
    std::thread::sleep(Duration::from_millis(500));
    kill("INT");
    kill("TERM");
    lines.for_each(|line| stdout.push_str(&format!("{}\n", line.unwrap())));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(1), "{stdout}\n{stderr}");
    assert!(!stderr.contains("the wait was ended by"), "{stderr}");
    assert!(
        stderr.contains("heartwood-testnet-relay not synced after 6s"),
        "{stderr}"
    );
}

/// A reader that ended (or a terminal that closed) does not end a restart between a stop and its
/// start, and the next update names each known role that does not run, also when it is up to date.
#[test]
fn a_closed_reader_never_ends_a_restart_and_the_next_update_names_every_stopped_role() {
    let (home, _pass) = running_relay("closed-reader");
    let closed = || {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        writer
    };
    let mut update = home.updater(&["--yes", "--restart-relay"]);
    update.env("HEARTWOOD_TEST_INSTALLED_TAG", TAG);
    let restart_all = home.command(&["restart", "all", "--network", "testnet"]);
    for (what, mut cmd) in [("restart all", restart_all), ("update", update)] {
        runs_version(&home, "relay", "0.1.0");
        let before = home.pid("relay");
        let out = cmd
            .stdout(closed())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let stderr = text(&out.stderr);
        assert!(!stderr.contains("panicked"), "{what}: {stderr}");
        assert_eq!(out.status.code(), Some(0), "{what}: {stderr}");
        assert_eq!(home.status("relay"), "online", "{what}");
        assert_ne!(home.pid("relay"), before, "{what}");
    }
    // A relay left stopped (as by a kill of an earlier run) is named by the next update.
    ok(&home.run(&["relay", "stop", "--network", "testnet"]));
    let mut update = home.updater(&[]);
    let stdout = ok(&update
        .env("HEARTWOOD_TEST_INSTALLED_TAG", TAG)
        .output()
        .unwrap());
    assert!(stdout.contains("up to date"), "{stdout}");
    let named = "heartwood-testnet-relay is not running: update leaves it stopped";
    assert!(stdout.contains(named), "{stdout}");
    // The commands name the token and the network, as the other start commands the updater
    // prints: a config.json that names no network would leave `heartwood start all` without one.
    let advice = "start what is stopped with `heartwood start all --token heartwood --network testnet`, and a forger or a core with `heartwood start all --token heartwood --network testnet --forger` only if";
    assert!(stdout.contains(advice), "{stdout}");
}

/// `command` run in the systemd service `hw.service` of the user manager (its control group,
/// `HEARTWOOD_TEST_CGROUP`), with a `systemctl` first on `PATH` that says how that service ends:
/// `show` (`MainPID=self` names the command that asks).
fn in_service(home: &Home, mut command: Command, show: &str) -> Command {
    let dir = home.dir.join("caller");
    fs::create_dir_all(&dir).unwrap();
    let cgroup = dir.join("cgroup");
    let path = "/user.slice/user-1000.slice/user@1000.service/app.slice/hw.service";
    fs::write(&cgroup, format!("0::{path}\n")).unwrap();
    let said = show.replace("MainPID=self", "MainPID=$PPID");
    let fake = format!("#!/bin/sh\ncat <<END\n{said}END\n");
    let systemctl = dir.join("systemctl");
    fs::write(&systemctl, fake).unwrap();
    fs::set_permissions(&systemctl, fs::Permissions::from_mode(0o755)).unwrap();
    let mut path = dir.into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    command
        .env("PATH", path)
        .env("HEARTWOOD_TEST_CGROUP", cgroup)
        .env("XDG_RUNTIME_DIR", &home.dir)
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus");
    command
}

/// `update --yes --restart` run by a timer's oneshot service, or as a service's main process,
/// would restart the relay under the supervisor inside that service, which systemd stops a moment
/// after the update said it restarted: refused before anything stops or is replaced, naming the
/// cure. With `KillMode=process` in that service, the update goes on and the relay runs on the new
/// binary.
#[test]
fn an_update_from_a_service_that_ends_with_it_is_refused_before_anything_stops() {
    let home = Home::new("timer-service");
    home.channel(TAG, -86_400, 180);
    home.publish(&wrapper(TAG), &home.key);
    let pass = home.sealed_node_key();
    home.start("relay", &pass);
    let (pid, old) = (home.pid("relay"), home.inode(&home.bin()));
    let ends = [
        "KillMode=control-group\nType=oneshot\nRemainAfterExit=no\nMainPID=0\nTriggeredBy=hw.timer\n",
        "KillMode=mixed\nType=exec\nRemainAfterExit=no\nMainPID=self\nTriggeredBy=\n",
    ];
    for show in ends {
        let mut update = in_service(&home, home.updater(&["--yes", "--restart"]), show);
        let out = update.output().unwrap();
        refused(&out, 1, "set KillMode=process in hw.service");
        refused(&out, 1, "nothing was stopped or replaced");
        assert!(
            !text(&out.stdout).contains("stopped"),
            "{}",
            text(&out.stdout)
        );
        assert_eq!(home.inode(&home.bin()), old);
        assert_eq!(
            (home.status("relay"), home.pid("relay")),
            ("online".into(), pid)
        );
    }
    let kept =
        "KillMode=process\nType=oneshot\nRemainAfterExit=no\nMainPID=0\nTriggeredBy=hw.timer\n";
    let mut update = in_service(&home, home.updater(&["--yes", "--restart"]), kept);
    let stdout = ok(&update.output().unwrap());
    assert!(
        stdout.contains("started heartwood-testnet-relay"),
        "{stdout}"
    );
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), wrapper(TAG));
    assert_eq!(home.status("relay"), "online");
    assert_ne!(home.pid("relay"), pid);
}

/// A drop-in of the relay's unit that resets `ExecStart=` and runs the same program with an
/// argument the new release no longer accepts: the update hands the new binary the unit's command
/// line as systemd runs it, the drop-in included, and is refused before anything stops. A unit whose
/// files changed since systemd read them (`NeedDaemonReload=yes`) runs what the files no longer say:
/// refused before anything stops, with the command that reloads them. The other side: the drop-in
/// without that argument, the unit read again, is let through and the relay runs on the new binary.
#[test]
fn a_drop_in_argument_the_new_binary_refuses_and_a_unit_to_reload_are_refused_before_any_stop() {
    let home = Home::new("drop-in-argument");
    home.channel(TAG, -86_400, 180);
    let parse = r#"case " $* " in *" --old-flag "*) echo "error: unexpected argument '--old-flag' found" >&2; exit 2 ;; esac"#;
    let release = script_of(env!("CARGO_PKG_VERSION"), TAG, "none", parse);
    let release = release.replace(
        "*) echo \"new heartwood $*\" ;;",
        &format!("*) exec '{BIN}' \"$@\" ;;"),
    );
    assert!(release.contains("exec"), "{release}");
    home.publish(&release, &home.key);
    let pass = home.sealed_node_key();
    install_relay_unit(&home, &pass);
    let units = unit_stand_in(&home);
    let _roles = UnitRoles(&home, &units);
    let start = home.command(&["relay", "start", "--network", "testnet"]);
    ok(&under_units(start, &units).output().unwrap());
    let unit = home
        .dir
        .join("config/systemd/user/heartwood-testnet-relay.service");
    let text_of_unit = fs::read_to_string(&unit).unwrap();
    let line = text_of_unit.lines().find(|l| l.starts_with("ExecStart="));
    let line = line.unwrap().to_owned();
    let drop_ins = home
        .dir
        .join("config/systemd/user/heartwood-testnet-relay.service.d");
    fs::create_dir_all(&drop_ins).unwrap();
    let drop_in = drop_ins.join("override.conf");
    fs::write(
        &drop_in,
        format!("[Service]\nExecStart=\n{line} --old-flag\n"),
    )
    .unwrap();
    let (pid, old) = (home.pid("relay"), home.inode(&home.bin()));
    let update = || {
        let out = under_units(home.updater(&["--yes", "--restart"]), &units).output();
        out.unwrap()
    };
    let out = update();
    refused(
        &out,
        1,
        "heartwood-testnet-relay: the new binary refuses its command line",
    );
    refused(&out, 1, "unexpected argument '--old-flag'");
    let unchanged = |out: &Output| {
        assert!(
            !text(&out.stdout).contains("stopped"),
            "{}",
            text(&out.stdout)
        );
        assert_eq!(home.inode(&home.bin()), old);
        let row = (home.status("relay"), home.pid("relay"));
        assert_eq!(row, ("online (systemd)".into(), pid));
    };
    unchanged(&out);
    fs::write(&drop_in, format!("[Service]\nExecStart=\n{line}\n")).unwrap();
    fs::write(units.join("reload"), "").unwrap();
    let out = update();
    refused(&out, 1, "NeedDaemonReload=yes");
    refused(
        &out,
        1,
        "run `systemctl --user daemon-reload` and try again",
    );
    unchanged(&out);
    fs::remove_file(units.join("reload")).unwrap();
    let stdout = ok(&update());
    assert!(
        stdout.contains("started heartwood-testnet-relay"),
        "{stdout}"
    );
    assert_eq!(fs::read_to_string(home.bin()).unwrap(), release);
    assert_ne!(home.pid("relay"), pid);
}
