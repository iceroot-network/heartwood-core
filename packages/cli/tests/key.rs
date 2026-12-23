//! `key new|encrypt|change-passphrase|inspect` as the library behind the commands runs them: the
//! file written is private and opens only with its passphrase, the plain seed file is read through
//! the checked descriptor and left alone, a failed change leaves the file as it was, and no report
//! or error shows a seed or a passphrase. The terminal prompt is not driven here (it opens
//! `/dev/tty`); the binary's tests give the passphrases by file.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use heartwood_cli::key::{
    self, Cost, KeyError, KeyKind, PassphraseFrom, change_passphrase, encrypt, inspect, new,
};
use heartwood_cli::node_key;
use heartwood_keystore::{KdfParams, KeystoreError, Passphrase};
use heartwood_primitives::hex;

const CHEAP: Cost = Cost {
    memory_mib: 19,
    iterations: 2,
};
const GOOD: &str = "a good passphrase";
const SEED: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

fn scratch(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("cli-key")
        .join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn pass(text: &str) -> Passphrase {
    Passphrase::from_text(text)
}

fn private(path: &Path, text: &str, mode: u32) {
    let _ = fs::remove_file(path);
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn a_new_key_is_a_private_file_that_opens_with_its_passphrase_only() {
    let dir = scratch("new");
    let path = dir.join("consensus.key");
    let kind = KeyKind::MlDsa65;
    {
        let _ = fs::remove_file(&path);
        let made = new(&path, kind, CHEAP, &pass(GOOD)).unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_eq!(made.kind, kind);
        let public = made.public_key.clone().unwrap();
        // Without the passphrase the file shows its id and kind and no public key.
        let shown = inspect(&path, None).unwrap();
        assert_eq!(
            (shown.key_id.clone(), shown.public_key),
            (made.key_id.clone(), None)
        );
        let opened = inspect(&path, Some(&pass(GOOD))).unwrap();
        assert_eq!(opened.public_key.as_deref(), Some(public.as_str()));
        let wrong = inspect(&path, Some(&pass("not the passphrase"))).unwrap_err();
        assert_eq!(wrong, KeyError::Keystore(KeystoreError::Decrypt));
    }
}

#[test]
fn a_new_key_never_replaces_a_file() {
    let dir = scratch("new-exists");
    let path = dir.join("a.key");
    new(&path, KeyKind::MlDsa65, CHEAP, &pass(GOOD)).unwrap();
    let before = fs::read(&path).unwrap();
    let again = new(&path, KeyKind::MlDsa65, CHEAP, &pass(GOOD)).unwrap_err();
    assert!(
        matches!(again, KeyError::Keystore(KeystoreError::Exists(_))),
        "{again:?}"
    );
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn a_plain_seed_file_is_sealed_into_a_key_file_that_makes_the_same_key_and_is_left_alone() {
    let dir = scratch("encrypt");
    // The relay's node key file, as `config node-key` writes it.
    let written = node_key::generate(&dir, false).unwrap();
    let plain = dir.join(node_key::FILE_NAME);
    let before = fs::read(&plain).unwrap();
    let out = dir.join("node.key");
    let made = encrypt(&plain, &out, KeyKind::MlDsa65, CHEAP, &pass(GOOD)).unwrap();
    assert_eq!(made.key_id, hex::encode(&written.key_id.0));
    assert_eq!(
        made.public_key.unwrap(),
        hex::encode(written.public.as_bytes())
    );
    assert_eq!(
        fs::read(&plain).unwrap(),
        before,
        "the plain file is not touched"
    );
    assert_eq!(mode(&out), 0o600);
}

#[test]
fn a_hexadecimal_seed_file_is_read_with_or_without_a_newline() {
    let dir = scratch("encrypt-hex");
    let ids: Vec<String> = ["", "\n", "  \r\n"]
        .iter()
        .enumerate()
        .map(|(n, tail)| {
            let plain = dir.join(format!("seed{n}"));
            private(&plain, &format!("{SEED}{tail}"), 0o600);
            let out = dir.join(format!("out{n}.key"));
            encrypt(&plain, &out, KeyKind::MlDsa65, CHEAP, &pass(GOOD))
                .unwrap()
                .key_id
        })
        .collect();
    assert!(ids.iter().all(|id| *id == ids[0]));
}

#[test]
fn a_seed_file_that_is_not_a_seed_is_refused_and_no_key_file_is_made() {
    let dir = scratch("encrypt-bad");
    let out = dir.join("out.key");
    let cases: [(&str, &str); 8] = [
        ("short", "00112233"),
        ("long", &format!("{SEED}00")),
        ("not hex", &"zz".repeat(32)),
        // `u8::from_str_radix` takes a leading plus sign: 64 characters of this are not 32 bytes.
        ("plus signs", &"+1".repeat(32)),
        ("json without a seed", "{\"format\": \"x\"}"),
        ("json with a short seed", "{\"seed\": \"00\"}"),
        ("json that is not json", "{\"seed\": "),
        ("empty", ""),
    ];
    for (name, text) in cases {
        let plain = dir.join(name.replace(' ', "-"));
        private(&plain, text, 0o600);
        let error = encrypt(&plain, &out, KeyKind::MlDsa65, CHEAP, &pass(GOOD)).unwrap_err();
        assert!(matches!(error, KeyError::Input(_)), "{name}: {error:?}");
        assert!(!out.exists(), "{name}");
        // The text of the error shows none of the seed file.
        assert!(
            !format!("{error}").contains(text) || text.is_empty() || text.len() < 4,
            "{name}"
        );
    }
}

#[test]
fn a_seed_file_others_can_read_or_a_link_is_refused() {
    let dir = scratch("encrypt-perms");
    let out = dir.join("out.key");
    let plain = dir.join("seed");
    private(&plain, SEED, 0o644);
    let error = encrypt(&plain, &out, KeyKind::MlDsa65, CHEAP, &pass(GOOD)).unwrap_err();
    assert!(
        matches!(error, KeyError::Keystore(KeystoreError::Unsafe(_))),
        "{error:?}"
    );
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.join("link");
    symlink(&plain, &link).unwrap();
    let error = encrypt(&link, &out, KeyKind::MlDsa65, CHEAP, &pass(GOOD)).unwrap_err();
    assert!(
        matches!(error, KeyError::Keystore(KeystoreError::Unsafe(_))),
        "{error:?}"
    );
    assert!(!out.exists());
}

#[test]
fn changing_the_passphrase_keeps_the_key_and_leaves_the_file_whole() {
    let dir = scratch("change");
    let path = dir.join("a.key");
    let made = new(&path, KeyKind::MlDsa65, CHEAP, &pass(GOOD)).unwrap();
    let changed = change_passphrase(&path, &pass(GOOD), &pass("another good one"), CHEAP).unwrap();
    assert_eq!(changed.key_id, made.key_id);
    assert_eq!(
        changed.public_key, None,
        "the file is not opened a second time"
    );
    assert_eq!(mode(&path), 0o600);
    assert_eq!(
        inspect(&path, Some(&pass("another good one")))
            .unwrap()
            .public_key,
        made.public_key
    );
    assert!(inspect(&path, Some(&pass(GOOD))).is_err());
    inspect(&path, Some(&pass("another good one"))).unwrap();
    // No temporary file is left beside it (the lock file stays, private).
    let names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
    assert_eq!(mode(&dir.join(".a.key.lock")), 0o600);
}

#[test]
fn a_failed_change_of_passphrase_changes_nothing() {
    let dir = scratch("change-fail");
    let path = dir.join("a.key");
    new(&path, KeyKind::MlDsa65, CHEAP, &pass(GOOD)).unwrap();
    let before = fs::read(&path).unwrap();
    let attempts = [
        change_passphrase(
            &path,
            &pass("the wrong one"),
            &pass("another good one"),
            CHEAP,
        ),
        change_passphrase(&path, &pass(GOOD), &pass("short"), CHEAP),
        change_passphrase(
            &path,
            &pass(GOOD),
            &pass("another good one"),
            Cost {
                memory_mib: 1,
                iterations: 1,
            },
        ),
    ];
    for attempt in attempts {
        assert!(attempt.is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let open = change_passphrase(&path, &pass(GOOD), &pass("another good one"), CHEAP);
    assert!(matches!(
        open,
        Err(KeyError::Keystore(KeystoreError::Unsafe(_)))
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn a_passphrase_file_gives_the_text_without_its_line_end_and_is_checked_like_a_key_file() {
    let dir = scratch("passfile");
    let file = dir.join("pass");
    let from = PassphraseFrom::File(file.clone());
    let key_file = dir.join("a.key");
    new(&key_file, KeyKind::MlDsa65, CHEAP, &pass(GOOD)).unwrap();
    for tail in ["", "\n", "\r\n"] {
        private(&file, &format!("{GOOD}{tail}"), 0o600);
        let secret = key::passphrase(&from, "Passphrase", false).unwrap();
        inspect(&key_file, Some(&secret)).unwrap();
    }
    // Only one line end is taken off: a passphrase may end in a space.
    private(&file, &format!("{GOOD} \n"), 0o600);
    let secret = key::passphrase(&from, "Passphrase", false).unwrap();
    assert!(inspect(&key_file, Some(&secret)).is_err());
    // Mode 0400, as a service manager's credential has, is accepted; a readable file is not.
    private(&file, GOOD, 0o400);
    key::passphrase(&from, "Passphrase", false).unwrap();
    private(&file, GOOD, 0o640);
    let error = key::passphrase(&from, "Passphrase", false).err().unwrap();
    assert!(
        matches!(&error, KeyError::Input(why) if why.starts_with("The passphrase file ")),
        "{error:?}"
    );
    assert!(matches!(
        key::passphrase(&PassphraseFrom::File(dir.join("none")), "Passphrase", false),
        Err(KeyError::Keystore(KeystoreError::Missing(_)))
    ));
    // A file above the 64 KiB the command reads is named as the passphrase file it is.
    private(&file, &"x".repeat(64 * 1024 + 1), 0o600);
    let error = key::passphrase(&from, "Passphrase", false).unwrap_err();
    let wanted = format!(
        "The passphrase file {} is longer than 64 KiB",
        file.display()
    );
    assert!(
        matches!(&error, KeyError::Input(why) if why.starts_with(&wanted)),
        "{error:?}"
    );
}

#[test]
fn no_report_and_no_error_shows_a_seed_or_a_passphrase() {
    let dir = scratch("no-secret");
    let plain = dir.join("seed");
    private(&plain, SEED, 0o600);
    let out = dir.join("a.key");
    let secret = "the passphrase nobody may see";
    let mut texts = vec![];
    let made = encrypt(&plain, &out, KeyKind::MlDsa65, CHEAP, &pass(secret)).unwrap();
    texts.push(made.to_string());
    texts.push(format!("{made:?}"));
    texts.push(inspect(&out, None).unwrap().to_string());
    texts.push(
        inspect(&out, Some(&pass("a wrong passphrase")))
            .unwrap_err()
            .to_string(),
    );
    texts.push(
        encrypt(&plain, &out, KeyKind::MlDsa65, CHEAP, &pass(secret))
            .unwrap_err()
            .to_string(),
    );
    texts.push(
        change_passphrase(&out, &pass("a wrong passphrase"), &pass(secret), CHEAP)
            .unwrap_err()
            .to_string(),
    );
    let seed_bytes = "5a5a5a5a";
    for text in texts {
        assert!(!text.contains(SEED) && !text.contains(seed_bytes), "{text}");
        assert!(!text.contains(secret), "{text}");
        assert!(!text.contains("a wrong passphrase"), "{text}");
    }
}

#[test]
fn the_cost_flags_are_checked_before_anything_is_written() {
    let dir = scratch("cost");
    let path = dir.join("a.key");
    for cost in [
        Cost {
            memory_mib: 0,
            iterations: 3,
        },
        Cost {
            memory_mib: 18,
            iterations: 3,
        },
        Cost {
            memory_mib: 256,
            iterations: 1,
        },
        Cost {
            memory_mib: 4096,
            iterations: 3,
        },
        Cost {
            memory_mib: u32::MAX,
            iterations: 3,
        },
    ] {
        assert!(
            new(&path, KeyKind::MlDsa65, cost, &pass(GOOD)).is_err(),
            "{cost:?}"
        );
        assert!(!path.exists());
    }
}

#[test]
fn two_commands_do_not_change_one_key_file_at_once() {
    let dir = scratch("lock");
    let path = dir.join("a.key");
    new(&path, KeyKind::MlDsa65, CHEAP, &pass(GOOD)).unwrap();
    let before = fs::read(&path).unwrap();
    let held = heartwood_keystore::file::lock(&path).unwrap();
    let second = change_passphrase(&path, &pass(GOOD), &pass("another good one"), CHEAP);
    assert!(
        matches!(second, Err(KeyError::Keystore(KeystoreError::Busy(_)))),
        "{second:?}"
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(held);
    change_passphrase(&path, &pass(GOOD), &pass("another good one"), CHEAP).unwrap();
}

#[test]
fn a_link_in_the_lock_files_place_is_refused() {
    let dir = scratch("lock-link");
    let path = dir.join("a.key");
    new(&path, KeyKind::MlDsa65, CHEAP, &pass(GOOD)).unwrap();
    let elsewhere = dir.join("elsewhere");
    private(&elsewhere, "", 0o600);
    symlink(&elsewhere, dir.join(".a.key.lock")).unwrap();
    let attempt = change_passphrase(&path, &pass(GOOD), &pass("another good one"), CHEAP);
    assert!(
        matches!(attempt, Err(KeyError::Keystore(KeystoreError::Unsafe(_)))),
        "{attempt:?}"
    );
}

#[test]
fn the_default_cost_is_the_librarys() {
    assert_eq!(Cost::default().params(), Ok(KdfParams::DEFAULT));
    assert_eq!(Cost::default().params().unwrap().check_new(), Ok(()));
}
