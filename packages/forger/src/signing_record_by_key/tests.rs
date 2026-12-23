//! The record by key id's unit tests: the decisions against the earlier record by public key (the
//! model it must decide as), a crash at every step of a write, the order of a write's steps, the
//! refusals of a start, and the memory the record holds.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use heartwood_crypto::blocks::BlockId;
use heartwood_kernel::config::names::OLD_RECORD_KEYS;
use heartwood_primitives::Hrp;

use super::*;
use crate::signing_record::temporary;
use crate::signing_record::tests::{steps_of, synced_by};

const CHAIN: ChainIdentity = ChainIdentity {
    chain_id: 27_668,
    genesis_hash: [0xc9; 32],
    hrp: Hrp::Tice,
};

/// A data directory of its own, removed when dropped.
struct Data(PathBuf);

impl Data {
    fn new(name: &str) -> Data {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let tag = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "heartwood-record-by-key-unit-{name}-{}-{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        Data(dir)
    }

    fn marker(&self) -> PathBuf {
        path(&self.0)
    }

    fn keys(&self) -> PathBuf {
        self.0.join(common::DIRECTORY).join(KEYS)
    }

    fn open(&self) -> Result<KeyIdRecord, RecordError> {
        KeyIdRecord::open(&self.marker(), &CHAIN)
    }

    fn open_limited(&self, limit: usize) -> Result<KeyIdRecord, RecordError> {
        KeyIdRecord::open_with_limit(&self.marker(), &CHAIN, limit)
    }

    /// Every file under the record's directories, with its bytes.
    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        for dir in [self.0.join(common::DIRECTORY), self.keys()] {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                if entry.path().is_file() {
                    files.insert(entry.path(), fs::read(entry.path()).unwrap());
                }
            }
        }
        files
    }
}

impl Drop for Data {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key(n: u8) -> KeyId {
    KeyId([n; 32])
}

fn block(slot: i64, byte: u8, size: usize) -> Signed {
    Signed {
        height: u32::try_from(slot.rem_euclid(1_000)).unwrap() + 1,
        slot,
        id: BlockId::from_bytes([byte; 32]),
        bytes: vec![byte; size],
    }
}

/// The file of `key` in `data`.
fn file_of(data: &Data, key: &KeyId) -> PathBuf {
    data.keys().join(format!(
        "{}.json",
        heartwood_primitives::hex::encode(&key.0)
    ))
}

#[test]
fn the_keys_of_one_validator_are_recorded_apart() {
    // The enacted key and the key that replaces it are two ids: a slot signed by the first says
    // nothing about the second, and each is re-sent or refused by its own record.
    let data = Data::new("two-keys");
    let mut record = data.open().unwrap();
    record.record(&key(1), block(10, 1, 100)).unwrap();
    assert_eq!(record.decide(&key(2), 10, 10), Decision::SignNew);
    record.record(&key(2), block(11, 2, 100)).unwrap();
    assert_eq!(
        record.decide(&key(1), 10, 10),
        Decision::Resend(block(10, 1, 100))
    );
    assert_eq!(
        record.decide(&key(2), 11, 11),
        Decision::Resend(block(11, 2, 100))
    );
    assert_eq!(
        record.decide(&key(2), 10, 10),
        Decision::Refuse { recorded_slot: 11 }
    );
    drop(record);
    let record = data.open().unwrap();
    assert_eq!(record.last(&key(1)), Some(&block(10, 1, 100)));
    assert_eq!(record.last(&key(2)), Some(&block(11, 2, 100)));
    assert_eq!(fs::read_dir(data.keys()).unwrap().count(), 2);
}

#[test]
fn a_write_passes_its_steps_in_order_and_carries_its_own_key_only() {
    let data = Data::new("steps");
    let mut record = data.open().unwrap();
    let keys: Vec<_> = (1..=9).map(key).collect();
    for (slot, key) in keys.iter().enumerate() {
        record.record(key, block(slot as i64, 7, 23_350)).unwrap();
    }
    let before = data.files();
    let ((written, steps), synced) =
        synced_by(|| steps_of(None, || record.record(&keys[4], block(50, 8, 23_350))));
    written.unwrap();
    let order = [
        "started",
        "written",
        "synced",
        "renamed",
        "directory synced",
    ];
    assert_eq!(steps, order);
    // The temporary file is synced before it is renamed, then the directory that holds it.
    let file = file_of(&data, &keys[4]);
    assert_eq!(synced, [temporary(&file), data.keys()]);
    let after = data.files();
    let changed: Vec<_> = (after.iter())
        .filter(|(file, bytes)| before.get(*file) != Some(bytes))
        .collect();
    assert_eq!(changed.len(), 1, "one file changes");
    assert_eq!(*changed[0].0, file);
    // Its block's bytes in hex and the fields: about 46.8 KB, whatever the other keys hold.
    let length = changed[0].1.len();
    assert!((46_700..47_300).contains(&length), "{length}");
}

#[test]
fn a_crash_at_any_step_of_a_write_leaves_the_old_or_the_new_block_and_no_slot_is_signed_twice() {
    for kill in 1..=5 {
        let data = Data::new("crash-write");
        let (a, b) = (key(1), key(2));
        let mut record = data.open().unwrap();
        record.record(&a, block(10, 1, 300)).unwrap();
        record.record(&b, block(10, 2, 300)).unwrap();
        let (written, steps) = steps_of(Some(kill), || record.record(&a, block(11, 3, 300)));
        assert!(written.is_err(), "stopped at {}", steps[kill - 1]);
        // The process goes on deciding after the error, and signs nothing more for the slot whose
        // write failed, or an earlier one, with this key: the file may have been replaced before
        // the error, and the block of the failed write was never sent. The next slot signs.
        assert_eq!(record.last(&a), Some(&block(10, 1, 300)), "kill {kill}");
        assert_eq!(
            record.decide(&a, 10, 10),
            Decision::Refuse { recorded_slot: 11 }
        );
        assert_eq!(
            record.decide(&a, 11, 11),
            Decision::Refuse { recorded_slot: 11 },
            "kill {kill}"
        );
        assert_eq!(record.decide(&a, 12, 12), Decision::SignNew, "kill {kill}");
        assert_eq!(record.decide(&b, 11, 11), Decision::SignNew, "kill {kill}");
        drop(record);
        let record = data.open().unwrap();
        // Slot 10 was signed: it is re-sent or refused, never signed again.
        assert_ne!(record.decide(&a, 10, 10), Decision::SignNew, "kill {kill}");
        let last = record.last(&a).unwrap();
        assert!(*last == block(10, 1, 300) || *last == block(11, 3, 300));
        // The block of slot 11 is either recorded whole (and re-sent) or was never sent.
        match kill {
            1..=3 => assert_eq!(record.decide(&a, 11, 11), Decision::SignNew),
            _ => assert_eq!(
                record.decide(&a, 11, 11),
                Decision::Resend(block(11, 3, 300))
            ),
        }
        assert_eq!(record.last(&b), Some(&block(10, 2, 300)));
        let leftovers = fs::read_dir(data.keys()).unwrap().flatten();
        assert!(
            leftovers
                .into_iter()
                .all(|e| e.path().extension().unwrap() == "json")
        );
    }
}

#[test]
fn a_crash_while_the_first_block_of_a_key_is_written_leaves_nothing_or_the_whole_block() {
    for kill in 1..=5 {
        let data = Data::new("crash-first");
        let mut record = data.open().unwrap();
        let (written, _) = steps_of(Some(kill), || record.record(&key(1), block(10, 1, 300)));
        assert!(written.is_err());
        assert_eq!(record.last(&key(1)), None, "kill {kill}");
        drop(record);
        let record = data.open().unwrap();
        match kill {
            1..=3 => assert_eq!(record.last(&key(1)), None, "kill {kill}"),
            _ => assert_eq!(
                record.last(&key(1)),
                Some(&block(10, 1, 300)),
                "kill {kill}"
            ),
        }
    }
}

#[test]
fn a_failed_write_leaves_the_block_on_record_and_refuses_its_slot_for_the_rest_of_the_process() {
    let data = Data::new("failed-write");
    let mut record = data.open().unwrap();
    let (first, next) = (block(10, 1, 50), block(11, 2, 50));
    record.record(&key(1), first.clone()).unwrap();
    let held = |record: &KeyIdRecord, why: &str| {
        assert_eq!(record.last(&key(1)), Some(&first), "{why}");
        assert_eq!(record.last(&key(2)), None, "{why}");
        // Slot 10 is still re-sent as recorded; slots 11 and below, which a failed write
        // refused, are not signed; the next slot is.
        assert_eq!(
            record.decide(&key(1), 11, 11),
            Decision::Refuse { recorded_slot: 11 },
            "{why}"
        );
        assert_eq!(
            record.decide(&key(1), 10, 10),
            Decision::Refuse { recorded_slot: 11 },
            "{why}"
        );
        assert_eq!(record.decide(&key(1), 12, 12), Decision::SignNew, "{why}");
        // Another key is its own.
        assert_eq!(record.decide(&key(2), 11, 11), Decision::SignNew, "{why}");
    };
    // A disk that cannot take the write: a directory stands where the key's temporary file goes,
    // and a write neither follows a link nor removes a directory.
    let full = temporary(&file_of(&data, &key(1)));
    fs::create_dir(&full).unwrap();
    let error = record.record(&key(1), next.clone()).unwrap_err();
    assert!(matches!(error, RecordError::Io { .. }), "{error:?}");
    held(&record, "a disk that cannot take the write");
    fs::remove_dir(&full).unwrap();
    for kill in 1..=5 {
        let (written, _) = steps_of(Some(kill), || record.record(&key(1), next.clone()));
        assert!(written.is_err(), "kill {kill}");
        held(&record, &format!("kill {kill}"));
    }
    // A start reads what is on disk, and decides from it alone.
    drop(record);
    let record = data.open().unwrap();
    assert_eq!(
        record.decide(&key(1), 11, 11),
        Decision::Resend(next.clone())
    );
    // The next slot's write goes on from there.
    let mut record = data.open().unwrap();
    record.record(&key(1), block(12, 3, 50)).unwrap();
    assert_eq!(
        record.decide(&key(1), 12, 12),
        Decision::Resend(block(12, 3, 50))
    );
}

#[test]
fn the_validator_s_keys_are_one_validator_across_a_failed_write_a_restart_and_a_key_leaving_the_file()
 {
    let validator = Address::from_bytes([90; 32]);
    let other = Address::from_bytes([91; 32]);
    let data = Data::new("validator-keys");
    let mut record = data.open().unwrap();
    // Key 1 signs slot 20 for the validator; key 3 signs slot 22 for another one.
    record
        .record_for(Some(&validator), &key(1), block(20, 1, 40))
        .unwrap();
    record
        .record_for(Some(&other), &key(3), block(22, 3, 40))
        .unwrap();
    assert_eq!(record.validator_through(&validator, &key(2)), Some(20));
    assert_eq!(record.validator_through(&validator, &key(1)), None);
    assert_eq!(record.validator_through(&other, &key(2)), Some(22));
    // A record written without a validator belongs to none.
    record.record(&key(4), block(30, 4, 40)).unwrap();
    assert_eq!(record.validator_through(&validator, &key(2)), Some(20));
    // A write that fails for key 2 counts at once, on the failed slot, and after a restart the
    // file on disk (replaced or not) is what counts.
    let (written, _) = steps_of(Some(4), || {
        record.record_for(Some(&validator), &key(2), block(25, 2, 40))
    });
    assert!(written.is_err());
    assert_eq!(record.validator_through(&validator, &key(1)), Some(25));
    drop(record);
    let record = data.open().unwrap();
    assert_eq!(
        record.validator_through(&validator, &key(1)),
        Some(25),
        "renamed before the stop"
    );
    assert_eq!(record.validator_through(&validator, &key(2)), Some(20));
    // The names survive in the files: key 1's record says whose it is whatever the key file holds.
    let text = fs::read_to_string(file_of(&data, &key(1))).unwrap();
    assert!(
        text.contains(
            &validator
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ),
        "{text}"
    );
    // The file names the validator under the key `validator`, and holds no key of the earlier
    // layout.
    assert!(text.contains("\"validator\":"), "{text}");
    for (old, _) in OLD_RECORD_KEYS {
        assert!(!text.contains(&format!("\"{old}\"")), "{text}");
    }
    // A file that names something that is not an address stops the start.
    let file = file_of(&data, &key(1));
    fs::write(
        &file,
        text.replace(
            &validator
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "not an address",
        ),
    )
    .unwrap();
    assert_eq!(
        data.open().unwrap_err(),
        corrupt(&file, "the validator is not an address")
    );
}

#[test]
fn a_file_with_a_key_of_the_earlier_layout_or_any_other_stops_the_start_naming_the_new_key() {
    let data = Data::new("old-keys");
    let validator = Address::from_bytes([90; 32]);
    data.open()
        .unwrap()
        .record_for(Some(&validator), &key(1), block(3, 1, 9))
        .unwrap();
    let file = file_of(&data, &key(1));
    let key_file = fs::read_to_string(&file).unwrap();
    let marker = fs::read_to_string(data.marker()).unwrap();
    for (path, good) in [(data.marker(), &marker), (file.clone(), &key_file)] {
        let with = |name: &str| {
            let mut value: Value = serde_json::from_str(good).unwrap();
            value[name] = "00".into();
            value.to_string()
        };
        for (old, new) in OLD_RECORD_KEYS {
            fs::write(&path, with(old)).unwrap();
            let error = data.open().unwrap_err();
            let reason = match &error {
                RecordError::Corrupt { reason, .. } => reason.clone(),
                other => panic!("{other:?}"),
            };
            assert!(reason.contains(old) && reason.contains(new), "{reason}");
            assert!(reason.contains("not read"), "{reason}");
        }
        fs::write(&path, with("somethingElse")).unwrap();
        let error = data.open().unwrap_err();
        assert!(
            matches!(&error, RecordError::Corrupt { reason, .. } if reason.contains("somethingElse is not a key")),
            "{error:?}"
        );
        fs::write(&path, good).unwrap();
    }
    data.open().unwrap();
}

#[test]
fn the_record_of_the_earlier_layout_beside_the_marker_is_neither_read_nor_a_reason_to_stop() {
    let data = Data::new("single-file");
    let earlier = data.0.join(common::DIRECTORY).join(common::FILE);
    fs::create_dir_all(earlier.parent().unwrap()).unwrap();
    fs::write(&earlier, "kept as it is").unwrap();
    let mut record = data.open().unwrap();
    record.record(&key(1), block(3, 1, 9)).unwrap();
    drop(record);
    data.open().unwrap();
    assert_eq!(fs::read_to_string(&earlier).unwrap(), "kept as it is");
}

#[test]
fn the_memory_the_record_holds_is_one_block_per_key() {
    let data = Data::new("memory");
    let mut record = data.open().unwrap();
    let keys: Vec<_> = (1..=9).map(key).collect();
    for round in 0..40i64 {
        for (n, key) in keys.iter().enumerate() {
            let size = 100 + (round as usize * 37 + n * 11) % 23_000;
            record
                .record(key, block(round * 53 + n as i64, n as u8, size))
                .unwrap();
        }
        let held: usize = record
            .entries
            .values()
            .map(|entry| entry.signed.bytes.len())
            .sum();
        let last: usize = (keys.iter())
            .map(|key| record.last(key).unwrap().bytes.len())
            .sum();
        assert_eq!((record.entries.len(), held), (9, last), "round {round}");
    }
}

#[test]
fn a_key_directory_of_too_many_files_or_a_file_of_another_kind_stops_the_start() {
    let data = Data::new("bounds");
    data.open()
        .unwrap()
        .record(&key(1), block(3, 1, 9))
        .unwrap();
    for n in 0..16 {
        fs::write(data.keys().join(format!("{n}.json.tmp")), b"{").unwrap();
    }
    let error = data.open_limited(16).unwrap_err();
    assert_eq!(error, corrupt(&data.keys(), "it holds more than 16 files"));
    for n in 0..16 {
        let _ = fs::remove_file(data.keys().join(format!("{n}.json.tmp")));
    }
    // A key file under another key's name.
    let renamed = file_of(&data, &key(2));
    fs::copy(file_of(&data, &key(1)), &renamed).unwrap();
    assert_eq!(
        data.open().unwrap_err(),
        corrupt(&renamed, "the entry is not valid")
    );
    // A file of the earlier record's kind.
    fs::write(&renamed, b"{\"format\":\"heartwood-signing-record-key/2\"}").unwrap();
    assert_eq!(
        data.open().unwrap_err(),
        corrupt(&renamed, "not a key's signing record")
    );
    fs::remove_file(&renamed).unwrap();
    // A key file of another genesis hash, then of another chain id.
    let file = file_of(&data, &key(1));
    let good = fs::read_to_string(&file).unwrap();
    let other = ChainIdentity {
        genesis_hash: [0xab; 32],
        ..CHAIN
    };
    fs::write(&file, good.replace(&"c9".repeat(32), &"ab".repeat(32))).unwrap();
    let expected = RecordError::Network {
        path: file.clone(),
        recorded: Bound::of(&other).describe(),
        expected: Bound::of(&CHAIN).describe(),
    };
    assert_eq!(data.open().unwrap_err(), expected);
    fs::write(&file, good.replace("27668", "17668")).unwrap();
    let error = data.open().unwrap_err();
    assert!(
        matches!(&error, RecordError::Network { recorded, .. } if recorded.starts_with("chain id 17668, ")),
        "{error:?}"
    );
    fs::write(&file, good).unwrap();
    // A key file that is not JSON, or a block longer than a key file can be.
    let dot = data.keys().join(".tmp");
    fs::write(&dot, b"{").unwrap();
    fs::set_permissions(&dot, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    assert_eq!(data.open().unwrap_err(), corrupt(&dot, "not JSON"));
    fs::remove_file(&dot).unwrap();
    data.open().unwrap();
    let other = ChainIdentity {
        chain_id: 7_668,
        genesis_hash: [0; 32],
        hrp: Hrp::Tice,
    };
    let error = KeyIdRecord::open(&data.marker(), &other).unwrap_err();
    assert!(matches!(error, RecordError::Network { .. }), "{error:?}");
}

#[test]
fn a_record_that_names_no_chain_id_or_no_genesis_hash_is_not_this_releases() {
    let data = Data::new("unbound");
    data.open()
        .unwrap()
        .record(&key(1), block(3, 1, 9))
        .unwrap();
    let marker = fs::read_to_string(data.marker()).unwrap();
    let file = file_of(&data, &key(1));
    let key_file = fs::read_to_string(&file).unwrap();
    let genesis = format!(",\"genesisHash\":\"{}\"", "c9".repeat(32));
    let chain_id = ",\"chainId\":27668";
    for (path, good) in [(data.marker(), &marker), (file, &key_file)] {
        let without = |part: &str| {
            assert!(good.contains(part), "{good}");
            good.replace(part, "")
        };
        for broken in [
            without(chain_id),
            without(&genesis),
            good.replace("27668", "\"27668\""),
            good.replace(&"c9".repeat(32), &"C9".repeat(32)),
            good.replace(&"c9".repeat(32), "c9"),
        ] {
            fs::write(&path, &broken).unwrap();
            let error = data.open().unwrap_err();
            assert!(
                matches!(&error, RecordError::Corrupt { reason, .. } if reason.contains("not a record of this release")),
                "{broken}: {error:?}"
            );
            // The error names the chain and says nothing of the keys of the earlier layout.
            let text = error.to_string().to_lowercase();
            for (old, _) in OLD_RECORD_KEYS {
                assert!(!text.contains(&old.to_lowercase()), "{text}");
            }
        }
        fs::write(&path, good).unwrap();
    }
    data.open().unwrap();
}

#[test]
fn a_temporary_file_left_by_a_write_that_did_not_finish_is_removed_at_the_next_start() {
    let data = Data::new("temporary");
    let mut record = data.open().unwrap();
    record.record(&key(1), block(3, 1, 9)).unwrap();
    let left = temporary(&file_of(&data, &key(1)));
    fs::write(&left, b"{\"half").unwrap();
    let marker_left = temporary(&data.marker());
    fs::write(&marker_left, b"{\"half").unwrap();
    drop(record);
    let record = data.open().unwrap();
    assert!(!left.exists() && !marker_left.exists());
    assert_eq!(record.last(&key(1)), Some(&block(3, 1, 9)));
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_or_a_file_open_to_group_or_others_is_not_a_record() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let data = Data::new("links-and-modes");
    let mut record = data.open().unwrap();
    record.record(&key(1), block(3, 1, 9)).unwrap();
    drop(record);
    let outside = data.0.join("outside.json");
    // A symbolic link in place of a key file.
    let file = file_of(&data, &key(1));
    let kept = data.0.join("kept.json");
    fs::rename(&file, &kept).unwrap();
    symlink(&kept, &file).unwrap();
    assert_eq!(
        data.open().unwrap_err(),
        corrupt(&file, "it is a symbolic link")
    );
    fs::remove_file(&file).unwrap();
    fs::rename(&kept, &file).unwrap();
    // A key file the group can read.
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    let error = data.open().unwrap_err();
    assert!(error.to_string().contains("mode is 640"), "{error}");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    // A symbolic link in place of the marker, and a marker others can write.
    let marker = data.marker();
    fs::rename(&marker, &outside).unwrap();
    symlink(&outside, &marker).unwrap();
    assert_eq!(
        data.open().unwrap_err(),
        corrupt(&marker, "it is a symbolic link")
    );
    fs::remove_file(&marker).unwrap();
    fs::rename(&outside, &marker).unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o602)).unwrap();
    let error = data.open().unwrap_err();
    assert!(error.to_string().contains("mode is 602"), "{error}");
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(data.open().unwrap().last(&key(1)), Some(&block(3, 1, 9)));
}

#[test]
fn a_marker_without_its_key_files_directory_stops_the_start() {
    let data = Data::new("marker-alone");
    let mut record = data.open().unwrap();
    record.record(&key(1), block(50, 1, 10)).unwrap();
    drop(record);
    fs::remove_dir_all(data.keys()).unwrap();
    let error = data.open().unwrap_err();
    assert_eq!(
        error,
        corrupt(&data.keys(), "the key files' directory is missing")
    );
    assert!(!data.keys().exists(), "made by the refused start");
    // A new record, and a forger directory with nothing in it, start.
    let fresh = Data::new("marker-fresh");
    fresh.open().unwrap();
    assert_eq!(fs::read_dir(fresh.keys()).unwrap().count(), 0);
    fresh.open().unwrap();
    let empty = Data::new("marker-empty-forger-directory");
    fs::create_dir_all(empty.0.join(common::DIRECTORY)).unwrap();
    empty.open().unwrap();
}

#[test]
fn a_start_stopped_between_its_directory_and_its_marker_starts_the_next_time() {
    // The directory exists, the marker was never written: nothing was signed on that record.
    let data = Data::new("no-marker");
    create_directory(&data.keys()).unwrap();
    let record = data.open().unwrap();
    assert!(data.marker().exists());
    assert_eq!(record.last(&key(1)), None);
}

#[test]
fn a_start_syncs_the_key_files_directory_it_read_before_it_returns() {
    let data = Data::new("start-sync");
    data.open().unwrap();
    let (opened, synced) = synced_by(|| data.open());
    opened.unwrap();
    assert!(synced.contains(&data.keys()), "{synced:?}");
}

#[test]
fn a_record_cannot_take_a_key_past_the_files_a_directory_holds() {
    let data = Data::new("full");
    let mut record = data.open_limited(8).unwrap();
    for n in 0..8u8 {
        record.record(&KeyId([n; 32]), block(1, 1, 1)).unwrap();
    }
    let mut last = [0u8; 32];
    last[2] = 9;
    let error = record.record(&KeyId(last), block(2, 1, 1)).unwrap_err();
    assert!(matches!(error, RecordError::Corrupt { .. }), "{error:?}");
    assert_eq!(record.last(&KeyId(last)), None);
    // A key the directory holds is still written.
    record.record(&KeyId([0; 32]), block(5, 2, 1)).unwrap();
    // A start reads a directory of exactly as many files, and refuses one with one more.
    drop(record);
    assert_eq!(data.open_limited(8).unwrap().entries.len(), 8);
    assert!(data.open_limited(7).is_err());
    // The default holds many more keys than a long rotation history leaves.
    const { assert!(MAX_KEY_FILES >= 16_384) };
}

#[test]
fn a_retired_key_keeps_its_slot_and_its_validator_and_loses_its_block() {
    let validator = Address::from_bytes([90; 32]);
    let data = Data::new("retire");
    let mut record = data.open().unwrap();
    // Three keys of one validator over time: the first two have left the key file.
    record
        .record_for(Some(&validator), &key(1), block(10, 1, 4_000))
        .unwrap();
    record
        .record_for(Some(&validator), &key(2), block(70, 2, 4_000))
        .unwrap();
    record
        .record_for(Some(&validator), &key(3), block(130, 3, 4_000))
        .unwrap();
    let before = fs::metadata(file_of(&data, &key(1))).unwrap().len();
    assert_eq!(record.retire_except(&[key(3)]).unwrap(), 2);
    let after = fs::metadata(file_of(&data, &key(1))).unwrap().len();
    assert!(before > 8_000 && after < 700, "{before} {after}");
    // A retired key's slot is refused, not re-sent; its later slots are the record's as ever.
    assert_eq!(
        record.decide(&key(1), 10, 10),
        Decision::Refuse { recorded_slot: 10 }
    );
    assert_eq!(
        record.decide(&key(1), 9, 9),
        Decision::Refuse { recorded_slot: 10 }
    );
    // The validator's other keys still see the slot of every key, retired or not.
    assert_eq!(record.validator_through(&validator, &key(3)), Some(70));
    assert_eq!(record.validator_through(&validator, &key(1)), Some(130));
    // The key that is held keeps its block, and nothing is rewritten the second time.
    assert_eq!(record.last(&key(3)), Some(&block(130, 3, 4_000)));
    assert_eq!(record.retire_except(&[key(3)]).unwrap(), 0);
    drop(record);
    // After a start the same holds, from the files alone.
    let record = data.open().unwrap();
    assert_eq!(
        record.decide(&key(2), 70, 70),
        Decision::Refuse { recorded_slot: 70 }
    );
    assert_eq!(record.validator_through(&validator, &key(3)), Some(70));
    assert_eq!(record.last(&key(3)), Some(&block(130, 3, 4_000)));
    assert!(
        record
            .last(&key(1))
            .is_some_and(|signed| signed.bytes.is_empty() && signed.slot == 10)
    );
}

#[test]
fn a_crash_while_a_key_is_retired_leaves_its_old_block_or_none() {
    for kill in 1..=5 {
        let data = Data::new("retire-crash");
        let mut record = data.open().unwrap();
        record.record(&key(1), block(10, 1, 300)).unwrap();
        record.record(&key(2), block(20, 2, 300)).unwrap();
        let (retired, _) = steps_of(Some(kill), || record.retire_except(&[key(2)]));
        assert!(retired.is_err(), "kill {kill}");
        drop(record);
        let record = data.open().unwrap();
        let last = record.last(&key(1)).unwrap();
        assert!(
            *last == block(10, 1, 300) || last.bytes.is_empty(),
            "kill {kill}"
        );
        assert_eq!(last.slot, 10);
        assert_eq!(record.last(&key(2)), Some(&block(20, 2, 300)));
    }
}

#[test]
fn a_block_within_reach_of_a_restart_in_its_slot_is_never_dropped_and_an_old_file_is_forgotten() {
    let validator = Address::from_bytes([90; 32]);
    let data = Data::new("retire-reach");
    let mut record = data.open().unwrap();
    record
        .record_for(Some(&validator), &key(1), block(500, 1, 300))
        .unwrap();
    record
        .record_for(Some(&validator), &key(2), block(502, 2, 300))
        .unwrap();
    // The key file does not hold key 1 (a premature promotion). The latest slot signed is 502: key
    // 1's block, at 500, is within reach of a restart in its slot, and is kept.
    assert_eq!(record.retire_except(&[key(2)]).unwrap(), 0);
    for own in [499, 500, 501] {
        assert_eq!(
            record.decide(&key(1), 500, own),
            Decision::Resend(block(500, 1, 300))
        );
    }
    // Once a later slot is signed, the block goes and the slot stays.
    record
        .record_for(Some(&validator), &key(2), block(503, 2, 300))
        .unwrap();
    assert_eq!(record.retire_except(&[key(2)]).unwrap(), 1);
    assert!(record.last(&key(1)).unwrap().bytes.is_empty());
    assert_eq!(record.validator_through(&validator, &key(2)), Some(500));
    // The reference is what the record holds, not a clock: nothing is dropped from a record that
    // has signed nothing later, whatever time it is.
    let fresh = Data::new("retire-no-clock");
    let mut other = fresh.open().unwrap();
    other
        .record_for(Some(&validator), &key(1), block(500, 1, 300))
        .unwrap();
    assert_eq!(other.retire_except(&[key(2)]).unwrap(), 0);
    assert_eq!(other.last(&key(1)), Some(&block(500, 1, 300)));
    // Long past, the file is forgotten: the record holds no trace of the key, and the directory
    // has one file fewer, after a restart as well.
    record
        .record_for(
            Some(&validator),
            &key(2),
            block(500 + FORGET_AFTER_SLOTS + 1, 2, 300),
        )
        .unwrap();
    assert_eq!(record.retire_except(&[key(2)]).unwrap(), 1);
    assert!(record.last(&key(1)).is_none() && !file_of(&data, &key(1)).exists());
    assert_eq!(record.validator_through(&validator, &key(2)), None);
    // The key of the file is never touched, however old.
    assert_eq!(record.retire_except(&[key(2)]).unwrap(), 0);
    assert!(
        record
            .last(&key(2))
            .is_some_and(|signed| !signed.bytes.is_empty())
    );
    drop(record);
    let record = data.open().unwrap();
    assert!(record.last(&key(1)).is_none());
    assert!(record.last(&key(2)).is_some());
}

#[test]
fn a_key_the_key_file_holds_is_never_touched_however_far_behind_another_validator_s_key_it_is() {
    let (a, b) = (Address::from_bytes([90; 32]), Address::from_bytes([91; 32]));
    let data = Data::new("retire-held");
    let mut record = data.open().unwrap();
    // A validator that has not been chosen to forge for a long while holds a key of the file at an
    // old slot, while another validator's key signs far later: the old key's block is kept.
    record
        .record_for(Some(&a), &key(1), block(100, 1, 300))
        .unwrap();
    record
        .record_for(
            Some(&b),
            &key(2),
            block(100 + FORGET_AFTER_SLOTS + 50, 2, 300),
        )
        .unwrap();
    assert_eq!(record.retire_except(&[key(1), key(2)]).unwrap(), 0);
    assert_eq!(record.last(&key(1)), Some(&block(100, 1, 300)));
    assert_eq!(
        record.decide(&key(1), 100, 100),
        Decision::Resend(block(100, 1, 300))
    );
    assert!(file_of(&data, &key(1)).exists());
    // The same key, once it has left the file, is forgotten.
    assert_eq!(record.retire_except(&[key(2)]).unwrap(), 1);
    assert!(record.last(&key(1)).is_none());
}

#[cfg(unix)]
#[test]
fn a_temporary_file_planted_as_a_link_is_replaced_and_its_target_is_left_alone() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let data = Data::new("planted-link");
    let mut record = data.open().unwrap();
    let victim = data.0.join("victim");
    fs::write(&victim, b"keep").unwrap();
    let file = file_of(&data, &key(1));
    symlink(&victim, temporary(&file)).unwrap();
    record.record(&key(1), block(10, 1, 100)).unwrap();
    assert_eq!(fs::read(&victim).unwrap(), b"keep");
    let found = fs::symlink_metadata(&file).unwrap();
    assert!(found.file_type().is_file());
    assert_eq!(found.permissions().mode() & 0o777, 0o600);
    assert!(fs::symlink_metadata(temporary(&file)).is_err());
    drop(record);
    assert_eq!(data.open().unwrap().last(&key(1)), Some(&block(10, 1, 100)));
}

#[cfg(unix)]
#[test]
fn a_temporary_file_planted_with_a_wide_mode_does_not_give_its_mode_to_the_record() {
    use std::os::unix::fs::PermissionsExt;
    let data = Data::new("planted-mode");
    let mut record = data.open().unwrap();
    let file = file_of(&data, &key(1));
    fs::write(temporary(&file), b"planted").unwrap();
    fs::set_permissions(temporary(&file), fs::Permissions::from_mode(0o644)).unwrap();
    record.record(&key(1), block(10, 1, 100)).unwrap();
    let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    drop(record);
    assert!(data.open().is_ok(), "the next start reads the record");
}

#[cfg(unix)]
#[test]
fn a_key_directory_open_to_group_or_others_or_linked_stops_the_start() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let wide = Data::new("directory-mode");
    fs::create_dir_all(wide.keys()).unwrap();
    fs::set_permissions(wide.keys(), fs::Permissions::from_mode(0o755)).unwrap();
    let error = wide.open().unwrap_err().to_string();
    assert!(error.contains("its mode is 755"), "{error}");
    let linked = Data::new("directory-link");
    let real = linked.0.join("elsewhere");
    fs::create_dir_all(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir_all(linked.0.join(common::DIRECTORY)).unwrap();
    symlink(&real, linked.keys()).unwrap();
    let error = linked.open().unwrap_err().to_string();
    assert!(error.contains("symbolic link"), "{error}");
    // A directory made by the record is for its user only and starts.
    let plain = Data::new("directory-plain");
    plain.open().unwrap();
    let mode = fs::metadata(plain.keys()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    assert!(plain.open().is_ok());
}

/// The check of a running forger's record: in every state a start accepts and in each it refuses,
/// it answers as the start does, and it changes nothing, a temporary file of a write under way
/// included.
#[cfg(unix)]
#[test]
fn the_check_answers_as_a_start_in_every_state_and_changes_nothing() {
    use crate::signing_record::tests::checks_as_opens;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    let private = |dir: &Path| {
        let mut made = fs::DirBuilder::new();
        made.recursive(true).mode(0o700).create(dir).unwrap();
    };
    let mode = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    let validator = Address::from_bytes([90; 32]);
    let recorded = |data: &Data| {
        let mut record = data.open().unwrap();
        record.record(&key(1), block(3, 1, 9)).unwrap();
        record
    };
    /// A state of the record: its name, whether a start accepts it, and how it is made.
    type State<'a> = (&'a str, bool, Box<dyn Fn(&Data) + 'a>);
    let states: Vec<State> = vec![
        ("no data directory", true, Box::new(|_| {})),
        ("an empty data directory", true, Box::new(|d| private(&d.0))),
        (
            "the forger's directory only",
            true,
            Box::new(|d| private(&d.0.join(common::DIRECTORY))),
        ),
        (
            "the key files' directory and no marker",
            true,
            Box::new(|d| private(&d.keys())),
        ),
        (
            "a record of no key yet",
            true,
            Box::new(|d| drop(d.open().unwrap())),
        ),
        ("one key", true, Box::new(|d| drop(recorded(d)))),
        (
            "keys of a validator, one retired",
            true,
            Box::new(move |d| {
                let mut record = d.open().unwrap();
                record
                    .record_for(Some(&validator), &key(1), block(10, 1, 9))
                    .unwrap();
                record
                    .record_for(Some(&validator), &key(2), block(70, 2, 9))
                    .unwrap();
                record.retire_except(&[key(2)]).unwrap();
            }),
        ),
        (
            "a write under way",
            true,
            Box::new(|d| {
                drop(recorded(d));
                fs::write(temporary(&file_of(d, &key(2))), b"{\"half").unwrap();
            }),
        ),
        (
            "the marker's write under way",
            true,
            Box::new(|d| {
                drop(recorded(d));
                fs::write(temporary(&d.marker()), b"{\"half").unwrap();
            }),
        ),
        (
            "the earlier layout beside it",
            true,
            Box::new(|d| {
                drop(recorded(d));
                fs::write(d.0.join(common::DIRECTORY).join(common::FILE), "kept").unwrap();
            }),
        ),
        (
            "a key file any user may read",
            false,
            Box::new(|d| {
                drop(recorded(d));
                mode(&file_of(d, &key(1)), 0o644).unwrap();
            }),
        ),
        (
            "a key files' directory any user may read",
            false,
            Box::new(|d| {
                drop(recorded(d));
                mode(&d.keys(), 0o755).unwrap();
            }),
        ),
        (
            "a key file that is not JSON",
            false,
            Box::new(|d| {
                drop(recorded(d));
                fs::write(file_of(d, &key(1)), "{").unwrap();
            }),
        ),
        (
            "a key file that is a link",
            false,
            Box::new(|d| {
                drop(recorded(d));
                let (file, kept) = (file_of(d, &key(1)), d.0.join("kept.json"));
                fs::rename(&file, &kept).unwrap();
                symlink(&kept, &file).unwrap();
            }),
        ),
        (
            "a marker without its key files",
            false,
            Box::new(|d| {
                drop(recorded(d));
                fs::remove_dir_all(d.keys()).unwrap();
            }),
        ),
        (
            "a marker of another chain",
            false,
            Box::new(|d| {
                let other = ChainIdentity {
                    chain_id: 1,
                    ..CHAIN
                };
                drop(KeyIdRecord::open(&d.marker(), &other).unwrap());
            }),
        ),
    ];
    let good = states.iter().filter(|(_, good, _)| *good).count();
    assert_eq!(good, 10, "the states a start accepts");
    for (name, good, make) in &states {
        let data = Data::new("check");
        make(&data);
        let (check, open) = (
            || KeyIdRecord::check(&data.marker(), &CHAIN),
            || data.open(),
        );
        checks_as_opens(name, &data.0, *good, check, open);
    }
}
