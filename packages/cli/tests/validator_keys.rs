//! `config forger` for `validators.json` and `config node-key`, at the library level: what the
//! files hold (read back as JSON; the forger's own loader reads them in the node's tests, which
//! the CLI may not link), their mode, that a write is whole or absent, that a link is never
//! written through, and that commands that read the file and write it back never lose each
//! other's change.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use heartwood_cli::config::ConfigError;
use heartwood_cli::config_forger::{
    self as v, ValidatorFlags, add_next_consensus_seed_for, promote_pending_consensus_seed,
    seed_from_file,
};
use heartwood_cli::node_key;
use heartwood_primitives::address::{Address, Hrp};
use heartwood_primitives::hex;
use heartwood_primitives::mldsa::MlDsaSeed;
use serde_json::Value;
use zeroize::Zeroizing;

/// The pending consensus seed of `address`, for a network that takes plaintext secrets.
fn add_next_consensus_seed(
    dir: &Path,
    address: &str,
    seed: Option<&str>,
) -> Result<heartwood_primitives::keyid::KeyId, ConfigError> {
    add_next_consensus_seed_for(dir, address, seed, None)
}

fn dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("heartwood-cli-keys-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The text of the address of validator `n` on a development network.
fn address(n: u8) -> String {
    Address::from_bytes([n; 32]).to_text(Hrp::Tice)
}

fn flags(n: u8) -> ValidatorFlags {
    ValidatorFlags {
        address: Some(address(n)),
        ..ValidatorFlags::default()
    }
}

fn read(dir: &Path) -> Value {
    serde_json::from_slice(&fs::read(v::path(dir)).unwrap()).unwrap()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn message(error: ConfigError) -> String {
    error.to_string()
}

fn id_of(seed: u8) -> String {
    let key = MlDsaSeed::from_bytes(Zeroizing::new([seed; 32])).public_key();
    hex::encode(&key.key_id().0)
}

#[test]
fn a_written_file_holds_the_format_the_addresses_and_seeds_with_the_ids_they_make() {
    let dir = dir("write");
    let given = ValidatorFlags {
        consensus_seed: Some("0b".repeat(32)),
        ..flags(1)
    };
    v::write(&dir, &[given, flags(2)], false).unwrap();
    assert_eq!(mode(&v::path(&dir)), 0o600);
    assert_eq!(v::path(&dir), dir.join("validators.json"));
    let file = read(&dir);
    assert_eq!(file["format"], v::FORMAT);
    let validators = file["validators"].as_array().unwrap();
    assert_eq!(validators.len(), 2);
    assert_eq!(validators[0]["address"], address(1).as_str());
    assert_eq!(validators[0]["consensus"]["seed"], "0b".repeat(32));
    assert_eq!(validators[0]["consensus"]["keyId"], id_of(0x0b));
    // A generated seed names the key it makes.
    let seed = validators[1]["consensus"]["seed"].as_str().unwrap();
    let bytes: [u8; 32] = hex::decode_array(seed).unwrap();
    let made = MlDsaSeed::from_bytes(Zeroizing::new(bytes)).public_key();
    assert_eq!(
        validators[1]["consensus"]["keyId"].as_str().unwrap(),
        hex::encode(&made.key_id().0)
    );
    // Nothing else is in the file: an address and a consensus entry, and no attestation secret.
    assert!(validators.iter().all(|d| d.as_object().unwrap().len() == 2));
    let shown = v::describe(&dir).unwrap();
    assert_eq!(shown[0].address, address(1));
    assert_eq!(
        hex::encode(&shown[0].enacted.as_ref().unwrap().0.0),
        id_of(0x0b)
    );
    assert!(shown[0].pending.is_none());
}

#[test]
fn an_address_is_bech32m_text_of_either_prefix_and_is_stored_as_the_canonical_text() {
    let dir = dir("address");
    let mainnet = Address::from_bytes([3; 32]).to_text(Hrp::Ice);
    let upper = ValidatorFlags {
        address: Some(address(4).to_uppercase()),
        ..ValidatorFlags::default()
    };
    let main = ValidatorFlags {
        address: Some(mainnet.clone()),
        ..ValidatorFlags::default()
    };
    v::write(&dir, &[main, upper], false).unwrap();
    let file = read(&dir);
    assert_eq!(file["validators"][0]["address"], mainnet.as_str());
    assert_eq!(file["validators"][1]["address"], address(4).as_str());
    // Another text is no address, and nothing is written for it.
    let other = dir.join("other");
    for bad in [
        "",
        "ice1",
        "0x1234",
        "tice1qqqqqq",
        &mainnet[..mainnet.len() - 1],
    ] {
        let said = message(
            v::write(
                &other,
                &[ValidatorFlags {
                    address: Some(bad.to_owned()),
                    ..ValidatorFlags::default()
                }],
                false,
            )
            .unwrap_err(),
        );
        assert!(said.contains("is not an address"), "{bad:?}: {said}");
    }
    assert!(!other.exists());
}

#[test]
fn a_file_is_never_replaced_without_force_or_written_through_a_link() {
    let dir = dir("force");
    v::write(&dir, &[flags(1)], false).unwrap();
    let before = fs::read(v::path(&dir)).unwrap();
    assert!(matches!(
        v::write(&dir, &[flags(1)], false),
        Err(ConfigError::Exists { .. })
    ));
    assert_eq!(fs::read(v::path(&dir)).unwrap(), before);
    v::write(&dir, &[flags(1)], true).unwrap();
    assert_ne!(fs::read(v::path(&dir)).unwrap(), before);
    // A link, even with force, and even for an addition.
    let target = dir.join("target.json");
    fs::write(&target, "keep").unwrap();
    fs::remove_file(v::path(&dir)).unwrap();
    symlink(&target, v::path(&dir)).unwrap();
    assert!(v::write(&dir, &[flags(1)], true).is_err());
    assert!(add_next_consensus_seed(&dir, &address(1), None).is_err());
    assert!(promote_pending_consensus_seed(&dir, &address(1)).is_err());
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    assert!(fs::symlink_metadata(v::path(&dir)).unwrap().is_symlink());
}

#[test]
fn flags_that_make_no_file_are_refused_with_a_reason_and_write_nothing() {
    let dir = dir("refusals");
    let refused =
        |validators: &[ValidatorFlags]| message(v::write(&dir, validators, false).unwrap_err());
    assert!(refused(&[]).contains("at least one validator"));
    assert!(refused(&[ValidatorFlags::default()]).contains("address"));
    assert!(refused(&[flags(1), flags(1)]).contains("listed twice"));
    let seed = |text: &str| ValidatorFlags {
        consensus_seed: Some(text.into()),
        ..flags(1)
    };
    for bad in [
        "",
        "0",
        &"0g".repeat(32),
        &"0b".repeat(31),
        &"0b".repeat(33),
    ] {
        assert!(
            refused(&[seed(bad)]).contains("64 hexadecimal digits"),
            "{bad:?}"
        );
    }
    let both = ValidatorFlags {
        consensus_keystore: Some("c.key".into()),
        ..seed(&"0b".repeat(32))
    };
    assert!(refused(&[both]).contains("not both"));
    assert!(!v::path(&dir).exists());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
}

#[test]
fn a_pending_seed_is_added_once_checked_against_every_key_held_and_promoted_when_enacted() {
    let dir = dir("pending");
    v::write(&dir, &[flags(1), flags(2)], false).unwrap();
    let before = read(&dir);
    let enacted = before["validators"][0]["consensus"]["keyId"].clone();
    let id = add_next_consensus_seed(&dir, &address(1), Some(&"0c".repeat(32))).unwrap();
    assert_eq!(hex::encode(&id.0), id_of(0x0c));
    let file = read(&dir);
    assert_eq!(
        file["validators"][0]["pendingConsensus"]["keyId"],
        id_of(0x0c)
    );
    assert_eq!(file["validators"][0]["consensus"]["keyId"], enacted);
    assert!(file["validators"][1].get("pendingConsensus").is_none());
    assert_eq!(mode(&v::path(&dir)), 0o600);
    // Once; a key the file holds is not added again, for any validator.
    let again = add_next_consensus_seed(&dir, &address(1), None).unwrap_err();
    assert!(message(again).contains("pending consensus seed already"));
    let held = add_next_consensus_seed(&dir, &address(2), Some(&"0c".repeat(32))).unwrap_err();
    assert!(message(held).contains("holds that consensus key already"));
    let own = v::describe(&dir).unwrap()[1].enacted.clone().unwrap().0;
    assert_ne!(own.0, id.0);
    // A stranger, and a validator without a pending seed to promote.
    let stranger = add_next_consensus_seed(&dir, &address(9), None).unwrap_err();
    assert!(message(stranger).contains("lists no validator"));
    let none = promote_pending_consensus_seed(&dir, &address(2)).unwrap_err();
    assert!(message(none).contains("no pending consensus seed"));
    // Promotion makes the pending seed the enacted one and frees the place.
    assert_eq!(
        promote_pending_consensus_seed(&dir, &address(1)).unwrap(),
        id
    );
    let file = read(&dir);
    assert_eq!(file["validators"][0]["consensus"]["keyId"], id_of(0x0c));
    assert!(file["validators"][0].get("pendingConsensus").is_none());
    add_next_consensus_seed(&dir, &address(1), None).unwrap();
}

#[test]
fn a_file_of_another_format_is_not_changed_and_a_missing_file_is_named() {
    let dir = dir("foreign");
    let file = v::path(&dir);
    for text in [
        // Another version of this format.
        r#"{"format": "heartwood-validator-keys/2", "validators": []}"#,
        // This format without its list.
        r#"{"format": "heartwood-validator-keys/1"}"#,
        // This format with a list, and then more text.
        r#"{"format": "heartwood-validator-keys/1", "validators": []} trailing"#,
    ] {
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            add_next_consensus_seed(&dir, &address(1), None).is_err(),
            "{text}"
        );
        assert!(
            promote_pending_consensus_seed(&dir, &address(1)).is_err(),
            "{text}"
        );
        assert!(v::describe(&dir).is_err(), "{text}");
        assert_eq!(fs::read_to_string(&file).unwrap(), text);
    }
    fs::remove_file(&file).unwrap();
    let absent = add_next_consensus_seed(&dir, &address(1), None).unwrap_err();
    assert!(matches!(absent, ConfigError::Absent(_)), "{absent:?}");
    assert!(message(absent).contains("validators.json does not exist"));
}

#[test]
fn a_write_whole_or_absent_leaves_no_temporary_file() {
    let dir = dir("whole");
    v::write(&dir, &[flags(1)], false).unwrap();
    add_next_consensus_seed(&dir, &address(1), None).unwrap();
    promote_pending_consensus_seed(&dir, &address(1)).unwrap();
    let mut names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    // The file, and the lock's file that a command that changes it leaves; no temporary file.
    assert_eq!(
        names,
        [format!(".{}.lock", v::FILE_NAME), v::FILE_NAME.to_owned()]
    );
}

#[test]
fn a_node_key_file_holds_a_seed_and_the_id_of_the_key_it_makes_and_is_private() {
    let dir = dir("node-key");
    let written = node_key::generate(&dir, false).unwrap();
    let file = dir.join(node_key::FILE_NAME);
    assert_eq!(mode(&file), 0o600);
    let value: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(value["format"], node_key::FORMAT);
    assert_eq!(
        value["keyId"].as_str().unwrap(),
        hex::encode(&written.key_id.0)
    );
    let seed: [u8; 32] = hex::decode_array(value["seed"].as_str().unwrap()).unwrap();
    let key = MlDsaSeed::from_bytes(Zeroizing::new(seed)).public_key();
    assert_eq!(key, written.public);
    assert_eq!(key.key_id(), written.key_id);
    assert_eq!(value.as_object().unwrap().len(), 3);
    // Never replaced without force; replaced with it, by another key.
    let before = fs::read(&file).unwrap();
    assert!(matches!(
        node_key::generate(&dir, false),
        Err(ConfigError::Exists { .. })
    ));
    assert_eq!(fs::read(&file).unwrap(), before);
    let second = node_key::generate(&dir, true).unwrap();
    assert_ne!(second.key_id, written.key_id);
    // A link is not written through.
    let target = dir.join("target.json");
    fs::write(&target, "keep").unwrap();
    fs::remove_file(&file).unwrap();
    symlink(&target, &file).unwrap();
    assert!(node_key::generate(&dir, true).is_err());
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
}

#[test]
fn a_file_the_forger_would_refuse_for_a_key_held_twice_or_too_many_validators_is_not_written() {
    let dir = dir("held-twice");
    let seed = |n: u8, seed: &str| ValidatorFlags {
        consensus_seed: Some(seed.into()),
        ..flags(n)
    };
    let shared = "0b".repeat(32);
    let error = v::write(&dir, &[seed(1, &shared), seed(2, &shared)], false).unwrap_err();
    assert!(message(error).contains("holds a key another validator holds"));
    let many: Vec<ValidatorFlags> = (0..=v::MAX_VALIDATORS)
        .map(|n| ValidatorFlags {
            address: Some(
                Address::from_bytes({
                    let mut bytes = [0u8; 32];
                    bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
                    bytes
                })
                .to_text(Hrp::Tice),
            ),
            ..ValidatorFlags::default()
        })
        .collect();
    let error = v::write(&dir, &many, false).unwrap_err();
    assert!(message(error).contains("at most 256 validators"));
    assert!(!v::path(&dir).exists());
    // Two different keys for two validators are written.
    v::write(&dir, &[seed(1, &shared), seed(2, &"0c".repeat(32))], false).unwrap();
}

#[test]
fn creation_without_force_never_replaces_a_file_however_many_commands_race() {
    for round in 0..5 {
        let dir = dir(&format!("race-{round}"));
        let started = std::sync::Barrier::new(8);
        let results: Vec<Result<(), ConfigError>> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8u8)
                .map(|n| {
                    let (dir, started) = (&dir, &started);
                    scope.spawn(move || {
                        started.wait();
                        v::write(dir, &[flags(n + 1)], false)
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).collect()
        });
        let won: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
        assert_eq!(won.len(), 1, "round {round}: {results:?}");
        assert!(
            results
                .iter()
                .filter(|r| r.is_err())
                .all(|r| matches!(r, Err(ConfigError::Exists { .. })))
        );
        // The file is the winner's whole file, and no temporary file is left.
        let file = read(&dir);
        assert_eq!(file["validators"].as_array().unwrap().len(), 1);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        // The same for the node key.
        let started = std::sync::Barrier::new(8);
        let results: Vec<_> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    let (dir, started) = (&dir, &started);
                    scope.spawn(move || {
                        started.wait();
                        node_key::generate(dir, false)
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).collect()
        });
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "node key {round}"
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    }
}

#[test]
fn a_directory_that_cannot_be_synced_is_reported_and_the_file_is_the_new_one() {
    let dir = dir("durable");
    v::write(&dir, &[flags(1)], false).unwrap();
    // The directory can be written and searched but not opened to be synced.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o300)).unwrap();
    let error = add_next_consensus_seed(&dir, &address(1), Some(&"0c".repeat(32)));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(message(error.unwrap_err()).contains("could not be made durable"));
    // The file was replaced, and says so: the command did not claim a success it could not keep.
    assert_eq!(
        read(&dir)["validators"][0]["pendingConsensus"]["keyId"],
        id_of(0x0c)
    );
}

#[test]
fn commands_that_read_and_write_back_the_file_never_lose_each_others_change() {
    for round in 0..6 {
        let dir = dir(&format!("lock-{round}"));
        let validators: Vec<ValidatorFlags> = (1..=8).map(flags).collect();
        v::write(&dir, &validators, false).unwrap();
        let started = std::sync::Barrier::new(8);
        let results: Vec<_> = std::thread::scope(|scope| {
            let workers: Vec<_> = (1..=8u8)
                .map(|n| {
                    let (dir, started) = (&dir, &started);
                    scope.spawn(move || {
                        started.wait();
                        (n, add_next_consensus_seed(dir, &address(n), None))
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).collect()
        });
        // Every command that said it succeeded is in the file; one that did not was told why.
        let file = read(&dir);
        let mut won = 0;
        for (n, result) in &results {
            let pending = &file["validators"][usize::from(*n) - 1]["pendingConsensus"];
            match result {
                Ok(id) => {
                    won += 1;
                    assert_eq!(
                        pending["keyId"].as_str().unwrap(),
                        hex::encode(&id.0),
                        "round {round} validator {n}"
                    );
                }
                Err(error) => {
                    assert!(
                        message(error.clone()).contains("another command is changing"),
                        "{error:?}"
                    );
                    assert!(pending.is_null(), "round {round} validator {n}");
                }
            }
        }
        assert!(won >= 1, "round {round}");
        // Beside the file there is the lock's file and nothing else.
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names.len(), 2, "round {round}: {names:?}");
    }
}

#[test]
fn a_command_that_finds_the_file_locked_is_refused_and_the_lock_dies_with_its_holder() {
    let dir = dir("held-lock");
    v::write(&dir, &[flags(1)], false).unwrap();
    let lock = dir.join(format!(".{}.lock", v::FILE_NAME));
    let before = fs::read(v::path(&dir)).unwrap();
    // Another open of the lock file holds it, as a running command does: the command is refused
    // and the file is as it was.
    let holder = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock)
        .unwrap();
    holder
        .set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
    holder.lock().unwrap();
    for refused in [
        add_next_consensus_seed(&dir, &address(1), None),
        promote_pending_consensus_seed(&dir, &address(1)),
    ] {
        assert!(message(refused.unwrap_err()).contains("another command is changing"));
    }
    assert_eq!(fs::read(v::path(&dir)).unwrap(), before);
    // Once the holder is gone (the file closed, as when its process ends) the command goes on, and
    // nothing of the holder's remains to be cleaned: a crash leaves no stale lock.
    drop(holder);
    add_next_consensus_seed(&dir, &address(1), None).unwrap();
    add_next_consensus_seed(&dir, &address(1), None).unwrap_err();
    promote_pending_consensus_seed(&dir, &address(1)).unwrap();
    // A link in the lock's place is refused.
    fs::remove_file(&lock).unwrap();
    let elsewhere = dir.join("elsewhere");
    fs::write(&elsewhere, "keep").unwrap();
    symlink(&elsewhere, &lock).unwrap();
    let error = add_next_consensus_seed(&dir, &address(1), None).unwrap_err();
    assert!(message(error).contains("cannot be read or written"));
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "keep");
    // A lock file that others can reach is refused, not repaired.
    fs::remove_file(&lock).unwrap();
    fs::write(&lock, "").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o666)).unwrap();
    let error = add_next_consensus_seed(&dir, &address(1), None).unwrap_err();
    assert!(message(error).contains("only its user can reach"));
    assert_eq!(mode(&lock), 0o666);
}

#[test]
fn a_command_refuses_a_key_file_others_can_reach_and_leaves_it_as_it_is() {
    let dir = dir("open-mode");
    v::write(&dir, &[flags(1)], false).unwrap();
    for open in [0o640, 0o620, 0o604, 0o602, 0o610] {
        fs::set_permissions(v::path(&dir), fs::Permissions::from_mode(open)).unwrap();
        let before = fs::read(v::path(&dir)).unwrap();
        for refused in [
            add_next_consensus_seed(&dir, &address(1), None),
            promote_pending_consensus_seed(&dir, &address(1)),
        ] {
            let text = message(refused.unwrap_err());
            assert!(
                text.contains("read or written by others"),
                "{open:o}: {text}"
            );
        }
        v::describe(&dir).unwrap_err();
        // Neither written back private nor changed.
        assert_eq!(fs::read(v::path(&dir)).unwrap(), before);
        assert_eq!(mode(&v::path(&dir)), open);
    }
    fs::set_permissions(v::path(&dir), fs::Permissions::from_mode(0o600)).unwrap();
    // A link in the file's place is not read, whatever the file it names.
    let moved = dir.join("moved");
    fs::rename(v::path(&dir), &moved).unwrap();
    symlink(&moved, v::path(&dir)).unwrap();
    add_next_consensus_seed(&dir, &address(1), None).unwrap_err();
    assert!(fs::symlink_metadata(v::path(&dir)).unwrap().is_symlink());
    fs::remove_file(v::path(&dir)).unwrap();
    fs::rename(&moved, v::path(&dir)).unwrap();
    add_next_consensus_seed(&dir, &address(1), None).unwrap();
}

#[test]
fn a_forced_write_takes_the_lock_the_commands_that_write_back_the_file_hold() {
    let dir = dir("force-lock");
    v::write(&dir, &[flags(1)], false).unwrap();
    let lock = dir.join(format!(".{}.lock", v::FILE_NAME));
    let before = fs::read(v::path(&dir)).unwrap();
    let holder = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock)
        .unwrap();
    holder
        .set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
    holder.lock().unwrap();
    // A command that reads the file to write it back is running: the forced write waits for no one
    // and replaces nothing.
    let refused = v::write(&dir, &[flags(2)], true).unwrap_err();
    assert!(message(refused).contains("another command is changing"));
    assert_eq!(fs::read(v::path(&dir)).unwrap(), before);
    // Without force the write never reads or replaces the file, and needs no lock.
    let exists = v::write(&dir, &[flags(2)], false).unwrap_err();
    assert!(matches!(exists, ConfigError::Exists { .. }), "{exists:?}");
    drop(holder);
    v::write(&dir, &[flags(2)], true).unwrap();
    assert_ne!(fs::read(v::path(&dir)).unwrap(), before);
}

#[test]
fn a_seed_with_a_bad_digit_after_good_ones_is_refused_with_the_usual_reason() {
    let dir = dir("trailing");
    v::write(&dir, &[flags(1)], false).unwrap();
    let given = format!("{}zz", "0b".repeat(32));
    let error = add_next_consensus_seed(&dir, &address(1), Some(&given)).unwrap_err();
    assert!(message(error).contains("64 hexadecimal digits"));
}

#[test]
fn a_seed_file_is_private_and_holds_64_digits_or_a_seed_member() {
    let dir = dir("seed-file");
    let seed = "0d".repeat(32);
    let path = dir.join("seed");
    let write = |text: &str, open: u32| {
        let _ = fs::remove_file(&path);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(open)).unwrap();
    };
    // 64 hexadecimal digits with white space around them.
    write(&format!("  {seed}\n"), 0o600);
    assert_eq!(seed_from_file(&path).unwrap().as_str(), seed);
    // A JSON object with a `seed` member, as `key encrypt` reads one.
    write(&format!(r#"{{"seed": "{seed}"}}"#), 0o600);
    assert_eq!(seed_from_file(&path).unwrap().as_str(), seed);
    // The seed from a file is a seed for the key file.
    let flags = ValidatorFlags {
        consensus_seed: Some(seed_from_file(&path).unwrap().as_str().to_owned()),
        ..flags(1)
    };
    v::write(&dir.join("keys"), &[flags], false).unwrap();
    assert_eq!(
        read(&dir.join("keys"))["validators"][0]["consensus"]["keyId"],
        id_of(0x0d)
    );
    // A file others can reach, a file with too few digits and one without the member are refused.
    write(&seed, 0o644);
    assert!(message(seed_from_file(&path).unwrap_err()).contains("others"));
    write(&seed[..62], 0o600);
    assert!(message(seed_from_file(&path).unwrap_err()).contains("64 hexadecimal digits"));
    write(r#"{"other": 1}"#, 0o600);
    assert!(message(seed_from_file(&path).unwrap_err()).contains("`seed` member"));
    // A link is not followed.
    write(&seed, 0o600);
    let link = dir.join("link");
    symlink(&path, &link).unwrap();
    assert!(seed_from_file(&link).is_err());
    assert!(seed_from_file(&dir.join("absent")).is_err());
}
