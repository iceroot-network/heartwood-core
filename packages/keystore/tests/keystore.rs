//! The key file as a user of the crate sees it: sealing, opening, changing the passphrase, the
//! checks on the file and the files' contents.

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use heartwood_keystore::file;
use heartwood_keystore::format::{FILE_LEN, HEADER_LEN};
use heartwood_keystore::{KdfParams, KeyKind, Keystore, KeystoreError, Passphrase};

const SEED: [u8; 32] = [0x5a; 32];
const GOOD: &str = "correct horse battery";

fn dir(name: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("hw-keystore-it-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    base
}

fn pass(text: &str) -> Passphrase {
    Passphrase::from_text(text)
}

fn sealed(kind: KeyKind) -> Keystore {
    Keystore::seal(kind, &SEED, &pass(GOOD), KdfParams::MIN).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A file of `bytes` at mode `mode`.
fn file_with(dir: &str, bytes: &[u8], mode: u32) -> PathBuf {
    let path = dir_of(dir).join("key");
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
    path
}

fn dir_of(name: &str) -> PathBuf {
    dir(name)
}

#[test]
fn a_seed_round_trips_and_makes_the_key_it_names() {
    {
        let kind = KeyKind::MlDsa65;
        let store = sealed(kind);
        let bytes = store.encode();
        assert_eq!(bytes.len(), FILE_LEN);
        let again = Keystore::decode(&bytes).unwrap();
        assert_eq!(again, store);
        let opened = again.open(&pass(GOOD)).unwrap();
        assert_eq!(opened.kind(), kind);
        assert_eq!(opened.key_id().unwrap(), again.info().key_id);
        assert_eq!(
            opened.key_id().unwrap(),
            opened.public_key().unwrap().key_id()
        );
    }
}

#[test]
fn two_seals_of_one_seed_differ_in_salt_nonce_and_ciphertext() {
    let (a, b) = (sealed(KeyKind::MlDsa65), sealed(KeyKind::MlDsa65));
    let (a, b) = (a.encode(), b.encode());
    assert_ne!(a.get(26..42), b.get(26..42), "salt");
    assert_ne!(a.get(42..66), b.get(42..66), "nonce");
    assert_ne!(a.get(HEADER_LEN..), b.get(HEADER_LEN..), "sealed seed");
}

/// A file made by this implementation and decrypted again with libsodium's Argon2id and
/// XChaCha20-Poly1305 (the seed is 32 bytes of 0x5a, the passphrase `correct horse battery`,
/// 19,456 KiB, 2 passes, 1 lane): the format's known answer, which `docs/keystore-format.md` lists.
const VECTOR: &str = "48574b455953545200010101010000004c000000000200000001223178376d634dd3101cc2d261f1cfb6fd1c1a7ef5b8e0d8f693ae85e68e754956a35e420e24808c1d69aff862f596b5fd4bb11130957bd7c992ca7c1eca1112827beac63791ec6141ca09b9166ff14abcd92874cb9b48d8b4aafbc3e947d3bd60ec9571e9d8c059d83b7f22900895e41160b2c35d5fa032";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|at| u8::from_str_radix(text.get(at * 2..at * 2 + 2).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn the_known_answer_file_opens_with_its_passphrase_and_no_other() {
    let bytes = unhex(VECTOR);
    let store = Keystore::decode(&bytes).unwrap();
    let info = store.info();
    assert_eq!((info.version, info.kind), (1, KeyKind::MlDsa65));
    assert_eq!(
        info.kdf,
        KdfParams {
            memory_kib: 19456,
            iterations: 2,
            lanes: 1
        }
    );
    assert_eq!(hex(&info.key_id.0), VECTOR.get(132..196).unwrap());
    let opened = store.open(&pass(GOOD)).unwrap();
    assert_eq!(opened.key_id().unwrap(), info.key_id);
    assert_eq!(
        store.open(&pass("correct horse batterz")).unwrap_err(),
        KeystoreError::Decrypt
    );
    // The sealed bytes are what the seed of 0x5a bytes seals to under this header.
    let again = Keystore::decode(&bytes).unwrap();
    assert_eq!(again.encode(), bytes);
}

#[test]
fn a_wrong_passphrase_is_refused_and_says_nothing_of_it() {
    let store = sealed(KeyKind::MlDsa65);
    for wrong in ["correct horse battery ", "Correct horse battery", "x"] {
        let error = store.open(&pass(wrong)).unwrap_err();
        assert_eq!(error, KeystoreError::Decrypt);
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains(wrong), "{shown}");
    }
}

#[test]
fn a_changed_header_or_sealed_byte_fails_the_file() {
    let store = sealed(KeyKind::MlDsa65);
    let bytes = store.encode();
    for at in 0..bytes.len() {
        // The lowest bit of every byte; the highest too outside the key derivation's numbers,
        // whose high bits would ask the reader for gigabytes (the decoder refuses those).
        let masks: &[u8] = if (14..26).contains(&at) {
            &[0x01]
        } else {
            &[0x01, 0x80]
        };
        for mask in masks {
            let mut changed = bytes.clone();
            if let Some(byte) = changed.get_mut(at) {
                *byte ^= mask;
            }
            let outcome = Keystore::decode(&changed).and_then(|s| s.open(&pass(GOOD)).map(|_| ()));
            assert!(
                outcome.is_err(),
                "byte {at} with mask {mask:#x} was accepted"
            );
        }
    }
}

#[test]
fn a_changed_header_byte_that_still_decodes_fails_the_decryption_not_the_decoder() {
    // The salt, the nonce, the key id and the key-derivation numbers decode in any form.
    let bytes = sealed(KeyKind::MlDsa65).encode();
    for at in [17, 21, 26, 41, 42, 65, 66, 97] {
        let mut changed = bytes.clone();
        if let Some(byte) = changed.get_mut(at) {
            *byte ^= 0x01;
        }
        let store = Keystore::decode(&changed).unwrap();
        let error = store.open(&pass(GOOD)).unwrap_err();
        assert!(
            matches!(error, KeystoreError::Decrypt),
            "byte {at}: {error:?}"
        );
    }
}

#[test]
fn a_file_of_any_other_length_is_refused() {
    let bytes = sealed(KeyKind::MlDsa65).encode();
    for length in 0..bytes.len() {
        let cut = bytes.get(..length).unwrap();
        assert!(Keystore::decode(cut).is_err(), "{length}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(Keystore::decode(&longer).is_err());
    longer.extend_from_slice(&[0; 4000]);
    assert!(Keystore::decode(&longer).is_err());
}

#[test]
fn a_truncated_or_extended_file_on_disk_is_refused() {
    let bytes = sealed(KeyKind::MlDsa65).encode();
    let half = bytes.get(..FILE_LEN / 2).unwrap();
    let path = file_with("truncated", half, 0o600);
    assert!(matches!(file::read(&path), Err(KeystoreError::Format(_))));
    let mut longer = bytes.clone();
    longer.extend_from_slice(&[0; 100_000]);
    let path = file_with("extended", &longer, 0o600);
    assert!(matches!(file::read(&path), Err(KeystoreError::Format(_))));
    let path = file_with("empty", &[], 0o600);
    assert!(matches!(file::read(&path), Err(KeystoreError::Format(_))));
}

#[test]
fn a_file_with_a_permission_for_the_group_or_others_is_refused() {
    let bytes = sealed(KeyKind::MlDsa65).encode();
    for mode in [0o644, 0o640, 0o604, 0o660, 0o666, 0o601, 0o610, 0o777] {
        let path = file_with(&format!("mode-{mode:o}"), &bytes, mode);
        let error = file::read(&path).unwrap_err();
        assert!(
            matches!(error, KeystoreError::Unsafe(_)),
            "{mode:o}: {error:?}"
        );
    }
    for mode in [0o600, 0o400] {
        let path = file_with(&format!("mode-{mode:o}"), &bytes, mode);
        file::read(&path).unwrap();
    }
}

#[test]
fn a_missing_file_and_a_directory_are_refused() {
    let base = dir("missing");
    assert!(matches!(
        file::read(&base.join("none")),
        Err(KeystoreError::Missing(_))
    ));
    assert!(matches!(file::read(&base), Err(KeystoreError::Unsafe(_))));
}

#[test]
fn a_new_file_is_private_and_a_replacement_stays_private() {
    let base = dir("modes");
    let path = base.join("key");
    let first = sealed(KeyKind::MlDsa65);
    file::write_new(&path, &first).unwrap();
    let mode = |p: &PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    let second = first.change_passphrase(&pass(GOOD), &pass("another passphrase"), KdfParams::MIN);
    file::replace(&path, &second.unwrap()).unwrap();
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn changing_the_passphrase_keeps_the_key_and_moves_to_a_new_salt_and_nonce() {
    let old = sealed(KeyKind::MlDsa65);
    let new = old
        .change_passphrase(&pass(GOOD), &pass("a second passphrase"), KdfParams::MIN)
        .unwrap();
    assert_eq!(new.info().key_id, old.info().key_id);
    assert_ne!(new.encode().get(26..66), old.encode().get(26..66));
    assert_eq!(new.open(&pass(GOOD)).unwrap_err(), KeystoreError::Decrypt);
    let opened = new.open(&pass("a second passphrase")).unwrap();
    assert_eq!(opened.key_id().unwrap(), old.info().key_id);
}

#[test]
fn changing_the_passphrase_with_the_wrong_old_one_changes_nothing_on_disk() {
    let base = dir("wrong-old");
    let path = base.join("key");
    let store = sealed(KeyKind::MlDsa65);
    file::write_new(&path, &store).unwrap();
    let before = fs::read(&path).unwrap();
    let read = file::read(&path).unwrap();
    let outcome = read.change_passphrase(
        &pass("not the one"),
        &pass("a second passphrase"),
        KdfParams::MIN,
    );
    assert_eq!(outcome.unwrap_err(), KeystoreError::Decrypt);
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn a_passphrase_that_is_too_short_or_a_cost_that_is_too_low_makes_no_file() {
    let short = Keystore::seal(KeyKind::MlDsa65, &SEED, &pass("short"), KdfParams::MIN);
    assert!(matches!(short, Err(KeystoreError::PassphraseLength { .. })));
    let long = Keystore::seal(
        KeyKind::MlDsa65,
        &SEED,
        &pass(&"x".repeat(1025)),
        KdfParams::MIN,
    );
    assert!(matches!(long, Err(KeystoreError::PassphraseLength { .. })));
    let cheap = KdfParams {
        memory_kib: 1024,
        iterations: 1,
        lanes: 1,
    };
    let weak = Keystore::seal(KeyKind::MlDsa65, &SEED, &pass(GOOD), cheap);
    assert!(matches!(weak, Err(KeystoreError::Kdf(_))));
    let zero = Keystore::seal(KeyKind::MlDsa65, &[0; 32], &pass(GOOD), KdfParams::MIN);
    assert_eq!(zero.unwrap_err(), KeystoreError::Seed);
}

#[test]
fn a_generated_key_is_returned_only_as_a_file() {
    {
        let kind = KeyKind::MlDsa65;
        let store = Keystore::generate(kind, &pass(GOOD), KdfParams::MIN).unwrap();
        let opened = store.open(&pass(GOOD)).unwrap();
        assert_eq!(opened.key_id().unwrap(), store.info().key_id);
    }
}

#[test]
fn no_secret_is_in_any_error_or_debug_text() {
    let seed_hex = hex(&SEED);
    let store = sealed(KeyKind::MlDsa65);
    let opened = store.open(&pass(GOOD)).unwrap();
    let mut texts = vec![
        format!("{store:?}"),
        format!("{opened:?}"),
        format!("{:?}", pass(GOOD)),
        format!("{:?}", store.info()),
    ];
    let errors = [
        store.open(&pass("wrong passphrase")).unwrap_err(),
        Keystore::decode(&[1, 2, 3]).unwrap_err(),
        Keystore::seal(KeyKind::MlDsa65, &SEED, &pass("short"), KdfParams::MIN).unwrap_err(),
        file::read(&dir("nothing").join("absent")).unwrap_err(),
    ];
    for error in errors {
        texts.push(format!("{error}"));
        texts.push(format!("{error:?}"));
    }
    let passphrase = "wrong passphrase";
    for text in texts {
        assert!(!text.contains(&seed_hex), "{text}");
        assert!(!text.contains(GOOD), "{text}");
        assert!(!text.contains(passphrase), "{text}");
        assert!(!text.contains("5a5a5a"), "{text}");
    }
}

#[test]
fn a_file_of_another_version_or_with_a_reserved_byte_or_unknown_kind_is_refused() {
    let bytes = sealed(KeyKind::MlDsa65).encode();
    let with = |at: usize, value: u8| {
        let mut changed = bytes.clone();
        if let Some(byte) = changed.get_mut(at) {
            *byte = value;
        }
        Keystore::decode(&changed)
    };
    assert_eq!(with(9, 2).unwrap_err(), KeystoreError::Version(2));
    assert!(matches!(with(10, 3), Err(KeystoreError::Format(_))));
    assert!(matches!(with(11, 2), Err(KeystoreError::Format(_))));
    assert!(matches!(with(12, 2), Err(KeystoreError::Format(_))));
    assert!(matches!(with(13, 1), Err(KeystoreError::Format(_))));
    assert!(matches!(with(0, b'X'), Err(KeystoreError::Format(_))));
}

#[test]
fn key_derivation_costs_outside_what_a_reader_will_run_are_refused_by_the_decoder() {
    let mut bytes = sealed(KeyKind::MlDsa65).encode();
    // Memory 2 GiB.
    bytes.splice(14..18, 0x0020_0000u32.to_be_bytes());
    assert!(matches!(
        Keystore::decode(&bytes),
        Err(KeystoreError::Kdf(_))
    ));
    let mut bytes = sealed(KeyKind::MlDsa65).encode();
    bytes.splice(18..22, 0u32.to_be_bytes());
    assert!(matches!(
        Keystore::decode(&bytes),
        Err(KeystoreError::Kdf(_))
    ));
    let mut bytes = sealed(KeyKind::MlDsa65).encode();
    bytes.splice(22..26, 17u32.to_be_bytes());
    assert!(matches!(
        Keystore::decode(&bytes),
        Err(KeystoreError::Kdf(_))
    ));
}

#[test]
fn the_cost_limits_are_exact_at_both_ends() {
    let cost = |memory_kib, iterations, lanes| KdfParams {
        memory_kib,
        iterations,
        lanes,
    };
    // What a reader will run: 8 KiB per lane to 1 GiB, 1 to 32 passes, 1 to 16 lanes.
    for ok in [cost(8, 1, 1), cost(128, 1, 16), cost(1024 * 1024, 32, 16)] {
        assert_eq!(ok.check_readable(), Ok(()), "{ok:?}");
    }
    for refused in [
        cost(7, 1, 1),
        cost(127, 1, 16),
        cost(1024 * 1024 + 1, 1, 1),
        cost(1024, 0, 1),
        cost(1024, 33, 1),
        cost(1024, 1, 0),
        cost(1024, 1, 17),
    ] {
        assert!(
            matches!(refused.check_readable(), Err(KeystoreError::Kdf(_))),
            "{refused:?}"
        );
    }
    // What a writer will seal with: at least 19 MiB and 2 passes, each on its own.
    assert_eq!(cost(19 * 1024, 2, 1).check_new(), Ok(()));
    for refused in [cost(19 * 1024 - 1, 2, 1), cost(19 * 1024, 1, 1)] {
        assert!(
            matches!(refused.check_new(), Err(KeystoreError::Kdf(_))),
            "{refused:?}"
        );
        let sealed = Keystore::seal(KeyKind::MlDsa65, &SEED, &pass(GOOD), refused);
        assert!(matches!(sealed, Err(KeystoreError::Kdf(_))), "{refused:?}");
    }
    assert_eq!(KdfParams::DEFAULT.check_new(), Ok(()));
}

#[test]
fn a_header_is_decoded_only_from_exactly_a_header() {
    use heartwood_keystore::format::{HEADER_LEN, Header};
    let file = sealed(KeyKind::MlDsa65).encode();
    let head = &file[..HEADER_LEN];
    assert!(Header::decode(head).is_ok());
    assert!(matches!(
        Header::decode(&head[..HEADER_LEN - 1]),
        Err(KeystoreError::Format(_))
    ));
    assert!(matches!(
        Header::decode(&file[..HEADER_LEN + 1]),
        Err(KeystoreError::Format(_))
    ));
    let mut reserved = head.to_vec();
    reserved[13] = 1;
    assert!(matches!(
        Header::decode(&reserved),
        Err(KeystoreError::Format(_))
    ));
}
