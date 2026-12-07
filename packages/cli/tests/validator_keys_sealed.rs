//! `config forger` with encrypted key files and the plaintext policy, at the library level: what
//! the file holds for a sealed entry (a name and a key id, never a secret), what a network that
//! refuses plaintext lets through, and what `describe` shows.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use heartwood_cli::config_forger::{
    self as v, ValidatorFlags, add_next_consensus_keystore, add_next_consensus_seed_for,
    plaintext_allowed,
};
use heartwood_keystore::{KdfParams, KeyKind, Keystore, Passphrase};
use heartwood_primitives::address::{Address, Hrp};
use heartwood_primitives::hex;
use serde_json::Value;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "heartwood-cli-sealed-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn address(n: u8) -> String {
    Address::from_bytes([n; 32]).to_text(Hrp::Tice)
}

/// Seal the seed made of the byte `secret` as `name` in `dir`, mode 0600.
fn seal(dir: &Path, name: &str, secret: u8) {
    let pass = Passphrase::from_text("a passphrase for the tests");
    let store = Keystore::seal(KeyKind::MlDsa65, &[secret; 32], &pass, KdfParams::MIN).unwrap();
    let path = dir.join(name);
    fs::write(&path, store.encode()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn sealed(n: u8, consensus: &str) -> ValidatorFlags {
    ValidatorFlags {
        address: Some(address(n)),
        consensus_keystore: Some(consensus.into()),
        ..ValidatorFlags::default()
    }
}

fn read(dir: &Path) -> Value {
    serde_json::from_slice(&fs::read(v::path(dir)).unwrap()).unwrap()
}

#[test]
fn the_policy_is_the_devnet_names() {
    for name in ["devnet", "devnet-lab"] {
        assert!(plaintext_allowed(name), "{name}");
    }
    for name in ["testnet", "mainnet", "unknown", "devnetx", ""] {
        assert!(!plaintext_allowed(name), "{name}");
    }
}

#[test]
fn a_sealed_entry_holds_a_name_and_a_key_id_and_no_secret() {
    let dir = dir("entry");
    seal(&dir, "c.key", 6);
    // Written for a network that refuses plaintext: sealed entries are what it accepts.
    v::write_for(&dir, &[sealed(1, "c.key")], false, Some("mainnet")).unwrap();
    let file = read(&dir);
    let entry = &file["validators"][0];
    assert_eq!(entry["consensus"]["keystore"], "c.key");
    let id = heartwood_keystore::file::read(&dir.join("c.key"))
        .unwrap()
        .info()
        .key_id;
    assert_eq!(entry["consensus"]["keyId"], hex::encode(&id.0).as_str());
    let text = fs::read_to_string(v::path(&dir)).unwrap();
    assert!(!text.contains("seed"), "{text}");
    assert_eq!(
        fs::metadata(v::path(&dir)).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // What `describe` shows names the file and shows no key it cannot know.
    let shown = v::describe(&dir).unwrap();
    assert_eq!(shown[0].enacted.as_ref().unwrap().0, id);
    assert!(shown[0].enacted.as_ref().unwrap().1.contains("c.key"));
}

#[test]
fn a_network_that_refuses_plaintext_refuses_a_given_or_a_generated_seed() {
    let dir = dir("refused");
    seal(&dir, "c.key", 6);
    let generated = ValidatorFlags {
        address: Some(address(1)),
        ..ValidatorFlags::default()
    };
    let given = ValidatorFlags {
        consensus_seed: Some("0b".repeat(32)),
        ..generated.clone()
    };
    for flags in [generated, given] {
        let said = v::write_for(&dir, &[flags], false, Some("testnet"))
            .unwrap_err()
            .to_string();
        assert!(
            said.contains("testnet") && said.contains("key encrypt"),
            "{said}"
        );
        assert!(!v::path(&dir).exists());
    }
    // The same flags on a devnet write plaintext as before.
    let plain = ValidatorFlags {
        address: Some(address(1)),
        ..ValidatorFlags::default()
    };
    v::write_for(&dir, &[plain], false, None).unwrap();
}

#[test]
fn a_seed_and_a_key_file_for_one_key_are_refused_and_so_is_a_bad_name_or_a_file_others_reach() {
    let dir = dir("refusals");
    seal(&dir, "c.key", 6);
    let message = |flags: ValidatorFlags| {
        v::write_for(&dir, &[flags], false, None)
            .unwrap_err()
            .to_string()
    };
    let base = sealed(1, "c.key");
    let both = ValidatorFlags {
        consensus_seed: Some("0b".repeat(32)),
        ..base.clone()
    };
    assert!(message(both).contains("not both"));
    for bad in ["../c.key", "sub/c.key", ".c.key", ""] {
        assert!(
            message(sealed(1, bad)).contains("not a plain file name"),
            "{bad}"
        );
    }
    assert!(message(sealed(1, "missing.key")).contains("does not exist"));
    // A key file others can reach.
    fs::set_permissions(dir.join("c.key"), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(message(base).contains("others"));
}

#[test]
fn the_pending_seed_comes_from_a_key_file_and_a_plaintext_one_is_refused_off_a_devnet() {
    let dir = dir("pending");
    seal(&dir, "c.key", 6);
    seal(&dir, "n.key", 7);
    v::write_for(&dir, &[sealed(1, "c.key")], false, Some("testnet")).unwrap();
    let said = add_next_consensus_seed_for(&dir, &address(1), None, Some("testnet")).unwrap_err();
    assert!(said.to_string().contains("key encrypt"));
    assert!(
        read(&dir)["validators"][0]
            .get("pendingConsensus")
            .is_none()
    );
    let id = add_next_consensus_keystore(&dir, &address(1), "n.key").unwrap();
    let file = read(&dir);
    assert_eq!(
        file["validators"][0]["pendingConsensus"]["keystore"],
        "n.key"
    );
    assert_eq!(
        file["validators"][0]["pendingConsensus"]["keyId"],
        hex::encode(&id.0).as_str()
    );
    // One pending seed at a time.
    assert!(add_next_consensus_keystore(&dir, &address(1), "n.key").is_err());
    // It promotes like any pending entry.
    let promoted = v::promote_pending_consensus_seed(&dir, &address(1)).unwrap();
    assert_eq!(promoted, id);
    assert_eq!(
        read(&dir)["validators"][0]["consensus"]["keystore"],
        "n.key"
    );
}

#[test]
fn a_pending_key_file_that_holds_a_key_the_file_holds_already_is_refused() {
    let dir = dir("pending-twice");
    for (name, n) in [("c1.key", 2), ("c2.key", 4), ("n.key", 5)] {
        seal(&dir, name, n);
    }
    let validators = [sealed(1, "c1.key"), sealed(2, "c2.key")];
    v::write_for(&dir, &validators, false, Some("testnet")).unwrap();
    add_next_consensus_keystore(&dir, &address(1), "n.key").unwrap();
    let before = fs::read(v::path(&dir)).unwrap();
    // The other validator may not take the key another validator has pending, or enacted.
    for name in ["n.key", "c1.key"] {
        let said = add_next_consensus_keystore(&dir, &address(2), name).unwrap_err();
        assert!(
            said.to_string().contains("holds that consensus key"),
            "{said}"
        );
    }
    assert_eq!(fs::read(v::path(&dir)).unwrap(), before);
}

#[test]
fn a_plaintext_seed_and_a_sealed_key_that_are_one_key_are_found_before_the_file_is_written() {
    let dir = dir("same-key");
    seal(&dir, "c.key", 0x0b);
    let plain = ValidatorFlags {
        address: Some(address(1)),
        consensus_seed: Some("0b".repeat(32)),
        ..ValidatorFlags::default()
    };
    let in_file = sealed(2, "c.key");
    let said = v::write_for(&dir, &[plain, in_file], false, None)
        .unwrap_err()
        .to_string();
    assert!(said.contains("another validator holds"), "{said}");
}
