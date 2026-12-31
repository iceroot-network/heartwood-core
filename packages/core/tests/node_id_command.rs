//! `heartwood config node-key --show-node-id` through the binary: the node id of the relay's node
//! key, alone on a line, for a key in plaintext (a development network) and for a key sealed in an
//! encrypted key file (opened with the passphrase from a private file; the terminal prompt opens
//! `/dev/tty` and is not driven here). The id is the one the node derives from the same key, the
//! command writes and changes nothing, and no output shows a seed or a passphrase.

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
            .join("core-node-id")
            .join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn config(&self) -> PathBuf {
        self.path("config")
    }

    /// A file with `text` and `mode`.
    fn file(&self, name: &str, text: &str, mode: u32) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    /// `heartwood` with the instance's directories in this directory.
    fn heartwood(&self, network: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_heartwood"))
            .args(args)
            .args(["--token", "t", "--network", network])
            .env("HEARTWOOD_PATH_CONFIG", self.config())
            .env("HEARTWOOD_PATH_DATA", self.path("data"))
            .env("HEARTWOOD_PATH_CACHE", self.path("cache"))
            .env("HEARTWOOD_PATH_LOG", self.path("log"))
            .env("HEARTWOOD_PATH_TEMP", self.path("temp"))
            .output()
            .unwrap()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn field(out: &str, label: &str) -> String {
    let line = out.lines().find_map(|l| l.trim().strip_prefix(label));
    line.unwrap_or_else(|| panic!("no {label} in {out}"))
        .to_owned()
}

/// Every file of `dir` with its bytes and mode, in name order.
fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>, u32)> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let mode = entry.metadata().unwrap().permissions().mode();
            let name = entry.file_name().to_string_lossy().into_owned();
            (name, fs::read(entry.path()).unwrap(), mode)
        })
        .collect();
    files.sort();
    files
}

/// A plain node key made by `config node-key` on a development network; its node id, as the
/// command prints it when it makes the key, and the seed's digits.
fn plain_key(dir: &Dir) -> (String, String) {
    let made = dir.heartwood("devnet", &["config", "node-key"]);
    assert!(made.status.success(), "{}", text(&made.stderr));
    let node_id = field(&text(&made.stdout), "node id: ");
    assert_eq!(node_id.len(), 64);
    let file = fs::read_to_string(dir.config().join("node-key.json")).unwrap();
    let seed = field(&file, "\"seed\": \"");
    (node_id, seed.trim_end_matches(['"', ',']).to_owned())
}

/// The plain key sealed as `node.key` in the configuration directory and named by `node-key.json`.
fn seal(dir: &Dir) -> PathBuf {
    let pass = dir.file("pass", PASSPHRASE, 0o600);
    let plain = dir.config().join("node-key.json");
    let sealed = dir.config().join("node.key");
    let mut args = vec![
        "key",
        "encrypt",
        plain.to_str().unwrap(),
        "--out",
        sealed.to_str().unwrap(),
        "--passphrase-file",
        pass.to_str().unwrap(),
    ];
    args.extend(CHEAP);
    let made = Command::new(env!("CARGO_BIN_EXE_heartwood"))
        .args(&args)
        .output()
        .unwrap();
    assert!(made.status.success(), "{}", text(&made.stderr));
    let named = dir.heartwood(
        "devnet",
        &["config", "node-key", "--keystore", "node.key", "--force"],
    );
    assert!(named.status.success(), "{}", text(&named.stderr));
    pass
}

#[test]
fn a_sealed_node_key_gives_the_node_id_the_node_derives_and_nothing_changes() {
    let dir = Dir::new("sealed");
    let (node_id, seed) = plain_key(&dir);
    // The id the node derives from the plain key, by the function the relay loads its key with.
    let copy = Dir::new("sealed-copy");
    fs::create_dir_all(copy.config()).unwrap();
    let plain = dir.config().join("node-key.json");
    fs::copy(&plain, copy.config().join("node-key.json")).unwrap();
    let derived = heartwood_p2p::identity::load(&copy.config()).unwrap();
    assert_eq!(derived.node_id().to_string(), node_id);

    let pass = seal(&dir);
    let before = snapshot(&dir.config());
    let shown = dir.heartwood(
        "devnet",
        &[
            "config",
            "node-key",
            "--show-node-id",
            "--passphrase-file",
            pass.to_str().unwrap(),
        ],
    );
    assert!(shown.status.success(), "{}", text(&shown.stderr));
    // The id and nothing else, on one line.
    assert_eq!(text(&shown.stdout), format!("{node_id}\n"));
    assert_eq!(text(&shown.stderr), "");
    let both = text(&shown.stdout) + &text(&shown.stderr);
    assert!(!both.contains(PASSPHRASE) && !both.contains(&seed));
    // The key files are as they were, byte for byte, and no file was added.
    assert_eq!(snapshot(&dir.config()), before);
}

#[test]
fn a_wrong_passphrase_gives_no_node_id() {
    let dir = Dir::new("wrong");
    plain_key(&dir);
    seal(&dir);
    let wrong = dir.file("wrong-pass", "another long passphrase", 0o600);
    let before = snapshot(&dir.config());
    let shown = dir.heartwood(
        "devnet",
        &[
            "config",
            "node-key",
            "--show-node-id",
            "--passphrase-file",
            wrong.to_str().unwrap(),
        ],
    );
    assert_eq!(shown.status.code(), Some(1));
    assert_eq!(text(&shown.stdout), "");
    let said = text(&shown.stderr);
    assert!(said.contains("passphrase is wrong"), "{said}");
    assert!(!said.contains("another long passphrase") && !said.contains(PASSPHRASE));
    assert_eq!(snapshot(&dir.config()), before);
}

#[test]
fn a_missing_node_key_file_and_a_passphrase_file_others_can_read_give_no_node_id() {
    let dir = Dir::new("missing");
    fs::create_dir_all(dir.config()).unwrap();
    let pass = dir.file("pass", PASSPHRASE, 0o600);
    let shown = dir.heartwood(
        "devnet",
        &[
            "config",
            "node-key",
            "--show-node-id",
            "--passphrase-file",
            pass.to_str().unwrap(),
        ],
    );
    assert_eq!(shown.status.code(), Some(1));
    assert_eq!(text(&shown.stdout), "");
    assert!(
        text(&shown.stderr).contains("is missing"),
        "{}",
        text(&shown.stderr)
    );
    assert!(snapshot(&dir.config()).is_empty());

    plain_key(&dir);
    seal(&dir);
    let open = dir.file("open-pass", PASSPHRASE, 0o644);
    let shown = dir.heartwood(
        "devnet",
        &[
            "config",
            "node-key",
            "--show-node-id",
            "--passphrase-file",
            open.to_str().unwrap(),
        ],
    );
    assert_eq!(shown.status.code(), Some(1));
    assert_eq!(text(&shown.stdout), "");
    assert!(!text(&shown.stderr).contains(PASSPHRASE));
}

#[test]
fn a_plain_node_key_gives_its_node_id_on_a_development_network_only() {
    let dir = Dir::new("plain");
    let (node_id, seed) = plain_key(&dir);
    let before = snapshot(&dir.config());
    let shown = dir.heartwood("devnet", &["config", "node-key", "--show-node-id"]);
    assert!(shown.status.success(), "{}", text(&shown.stderr));
    assert_eq!(text(&shown.stdout), format!("{node_id}\n"));
    assert!(!text(&shown.stderr).contains(&seed));
    // Elsewhere the relay refuses the plain key, and so does the command.
    let refused = dir.heartwood("testnet", &["config", "node-key", "--show-node-id"]);
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(text(&refused.stdout), "");
    let said = text(&refused.stderr);
    assert!(said.contains("plaintext"), "{said}");
    assert!(!said.contains(&seed));
    assert_eq!(snapshot(&dir.config()), before);
}

#[test]
fn the_flag_stands_beside_neither_force_nor_keystore_and_the_passphrase_file_needs_it() {
    let dir = Dir::new("flags");
    let pass = dir.file("pass", PASSPHRASE, 0o600);
    let pass = pass.to_str().unwrap();
    for args in [
        &["config", "node-key", "--show-node-id", "--force"][..],
        &[
            "config",
            "node-key",
            "--show-node-id",
            "--keystore",
            "node.key",
        ][..],
        &["config", "node-key", "--passphrase-file", pass][..],
    ] {
        let refused = dir.heartwood("devnet", args);
        assert!(!refused.status.success(), "{args:?}");
        assert_eq!(text(&refused.stdout), "", "{args:?}");
    }
    assert!(!dir.config().exists());
}

#[test]
fn the_help_of_the_node_key_command_names_both_uses() {
    let dir = Dir::new("help");
    let listed = dir.heartwood("devnet", &["config", "--help"]);
    assert!(listed.status.success());
    let listed = text(&listed.stdout);
    let line = listed
        .lines()
        .find(|l| l.trim_start().starts_with("node-key"))
        .unwrap_or_else(|| panic!("no node-key line in {listed}"));
    assert!(line.contains("node id"), "{line}");
    assert!(line.contains("--show-node-id"), "{line}");
    assert!(!dir.config().exists());
}

#[test]
fn a_plain_node_key_is_not_written_where_the_relay_refuses_one() {
    let dir = Dir::new(&format!("plain-refused-{}", std::process::id()));
    for network in ["testnet", "mainnet"] {
        let refused = dir.heartwood(network, &["config", "node-key"]);
        assert_eq!(refused.status.code(), Some(1), "{network}");
        assert_eq!(text(&refused.stdout), "", "{network}");
        let said = text(&refused.stderr);
        assert!(said.contains("plaintext node key"), "{said}");
        assert!(said.contains("nothing was written"), "{said}");
        assert!(said.contains("heartwood key new"), "{said}");
        assert!(
            said.contains(&format!(
                "heartwood config node-key --network {network} --keystore node.key --token t`"
            )),
            "{said}"
        );
        assert!(!dir.config().join("node-key.json").exists(), "{network}");
    }
    let _ = fs::remove_dir_all(&dir.0);
}
