//! The record's unit tests: its names and text, its reader on plain values, the directory of
//! files (a start, a write, a crash at every step of a write, a file of another chain, the links
//! and the modes), and the decisions by validator.

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use heartwood_crypto::blocks::BlockId;
use heartwood_kernel::Clock;
use heartwood_primitives::{ChainIdentity, Hrp};

use super::*;
use crate::errors::RecordError;
use crate::signing_record::tests::steps_of;
use crate::signing_record::{self as common, Decision};

const CHAIN: ChainIdentity = ChainIdentity {
    chain_id: 7,
    genesis_hash: [1; 32],
    hrp: Hrp::Tice,
};

fn record(confirmed_at: Option<u32>) -> SigningRecordByValidator {
    SigningRecordByValidator {
        chain_id: 7,
        genesis_hash: [1; 32],
        validator: Address::from_bytes([2; 32]),
        key_id: KeyId([3; 32]),
        last: Signed {
            height: 40,
            slot: 41,
            id: BlockId::from_bytes([4; 32]),
            bytes: vec![5, 6],
        },
        max_height_previously_forged: 39,
        max_height_prevoted: 30,
        confirmed_at,
    }
}

/// A record of `validator` (a byte) for the block `height` of `slot`.
fn of(validator: u8, height: u32, slot: i64) -> SigningRecordByValidator {
    SigningRecordByValidator {
        validator: Address::from_bytes([validator; 32]),
        last: Signed {
            height,
            slot,
            id: BlockId::from_bytes([validator; 32]),
            bytes: vec![validator, 9],
        },
        max_height_previously_forged: height.saturating_sub(1),
        max_height_prevoted: 0,
        ..record(None)
    }
}

/// A data directory of its own, removed when dropped.
struct Data(PathBuf);

impl Data {
    fn new(name: &str) -> Data {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let tag = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "heartwood-record-by-validator-unit-{name}-{}-{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        Data(dir)
    }

    fn open(&self) -> Result<ValidatorRecords, RecordError> {
        ValidatorRecords::open(&self.0, &CHAIN)
    }

    fn file(&self, validator: u8) -> PathBuf {
        record_path(&self.0, &Address::from_bytes([validator; 32]))
    }
}

/// Write `text` as a file only the user running the forger can read, as the writer makes a record.
fn put(path: &Path, text: &str) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

impl Drop for Data {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_names_are_the_rulings() {
    assert_eq!(RECORD_FORMAT, "heartwood-signing-record-by-validator/1");
    assert_eq!(RECORD_DIRECTORY, "signing-record-by-validator");
}

#[test]
fn the_text_has_each_documented_key_once_and_the_documented_values() {
    let value = record(None).to_value();
    let object = value.as_object().expect("an object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut documented = RECORD_KEYS;
    documented.sort_unstable();
    assert_eq!(keys, documented);
    assert_eq!(value["format"], RECORD_FORMAT);
    assert_eq!(value["chainId"], 7);
    assert_eq!(value["genesisHash"], "01".repeat(32));
    assert_eq!(value["validator"], "02".repeat(32));
    assert_eq!(value["keyId"], "03".repeat(32));
    assert_eq!(value["height"], 40);
    assert_eq!(value["slot"], 41);
    assert_eq!(value["blockId"], "04".repeat(32));
    assert_eq!(value["bytes"], "0506");
    assert_eq!(value["maxHeightPreviouslyForged"], 39);
    assert_eq!(value["maxHeightPrevoted"], 30);
    assert_eq!(value["confirmedAt"], Value::Null);
    assert_eq!(record(Some(44)).to_value()["confirmedAt"], 44);
}

#[test]
fn the_text_has_sorted_members_and_no_spaces() {
    assert_eq!(
        record(Some(44)).to_text(),
        format!(
            concat!(
                r#"{{"blockId":"{}","bytes":"0506","chainId":7,"confirmedAt":44,"#,
                r#""format":"heartwood-signing-record-by-validator/1","genesisHash":"{}","#,
                r#""height":40,"keyId":"{}","maxHeightPreviouslyForged":39,"#,
                r#""maxHeightPrevoted":30,"slot":41,"validator":"{}"}}"#,
                "\n"
            ),
            "04".repeat(32),
            "01".repeat(32),
            "03".repeat(32),
            "02".repeat(32)
        )
    );
}

/// The text as it was made: the value of the record, written by serde, and a newline.
fn to_text_by_value(rec: &SigningRecordByValidator) -> String {
    let mut text = rec.to_value().to_string();
    text.push('\n');
    text
}

/// A record whose block is `size` filler bytes of every value.
fn of_size(
    size: usize,
    height: u32,
    slot: i64,
    confirmed_at: Option<u32>,
) -> SigningRecordByValidator {
    let mut rec = record(confirmed_at);
    rec.last.bytes = (0..size).map(|i| (i % 256) as u8).collect();
    rec.last.height = height;
    rec.last.slot = slot;
    rec
}

#[test]
fn text_is_byte_identical_to_the_value_form() {
    let mut records = vec![];
    for size in [1, 2, 4_097, 810_000, 4 * 1024 * 1024] {
        for confirmed_at in [None, Some(0), Some(77), Some(u32::MAX)] {
            for (height, slot) in [(1, 1), (u32::MAX, i64::from(u32::MAX)), (40, 0)] {
                records.push(of_size(size, height, slot, confirmed_at));
            }
        }
    }
    let mut edge = of_size(3, 1, 1, None);
    edge.chain_id = MAX_CHAIN_ID - 1;
    records.push(edge);
    // The text does not check the record: a slot or chain id the check refuses is still written
    // as the value form writes it.
    let mut odd = of_size(3, 9, -12, Some(1));
    odd.chain_id = u64::MAX;
    records.push(odd);
    let mut seeded = Seeded(0x2545_f491_4f6c_dd1d);
    for _ in 0..200 {
        let mut rec = of_size((seeded.next() % 40) as usize, 1, 1, None);
        rec.chain_id = seeded.next();
        rec.genesis_hash = seeded.next().to_le_bytes().repeat(4).try_into().unwrap();
        rec.validator =
            Address::from_bytes(seeded.next().to_be_bytes().repeat(4).try_into().unwrap());
        rec.key_id = KeyId(seeded.next().to_be_bytes().repeat(4).try_into().unwrap());
        rec.last.id =
            BlockId::from_bytes(seeded.next().to_le_bytes().repeat(4).try_into().unwrap());
        rec.last.bytes = seeded.next().to_le_bytes()[..(seeded.next() % 9) as usize].to_vec();
        rec.last.height = seeded.next() as u32;
        rec.last.slot = seeded.next() as i64;
        rec.max_height_previously_forged = seeded.next() as u32;
        rec.max_height_prevoted = seeded.next() as u32;
        rec.confirmed_at = seeded
            .next()
            .is_multiple_of(2)
            .then(|| seeded.next() as u32);
        records.push(rec);
    }
    for rec in &records {
        let size = rec.last.bytes.len();
        assert!(
            rec.to_text() == to_text_by_value(rec),
            "size {size}, height {}, slot {}, confirmed {:?}",
            rec.last.height,
            rec.last.slot,
            rec.confirmed_at
        );
    }
}

#[test]
fn text_is_one_exact_buffer() {
    for size in [1, 4_097, 810_000, 4 * 1024 * 1024] {
        let text = of_size(size, 40, 41, None).to_text();
        assert!(
            text.capacity() <= text.len() + 64,
            "size {size}: {} bytes in a buffer of {}",
            text.len(),
            text.capacity()
        );
    }
}

#[test]
fn the_slot_of_a_record_is_a_u32_or_nothing() {
    let mut rec = record(None);
    assert_eq!(rec.slot_u32(), Some(41));
    rec.last.slot = i64::from(u32::MAX);
    assert_eq!(rec.slot_u32(), Some(u32::MAX));
    rec.last.slot = i64::from(u32::MAX) + 1;
    assert_eq!(rec.slot_u32(), None);
    rec.last.slot = -1;
    assert_eq!(rec.slot_u32(), None);
}

#[test]
fn the_file_is_named_by_the_validator_in_its_own_directory() {
    let path = record_path(Path::new("/data"), &Address::from_bytes([0xab; 32]));
    assert_eq!(
        path,
        Path::new("/data/forger/signing-record-by-validator")
            .join(format!("{}.json", "ab".repeat(32)))
    );
}

#[test]
fn a_record_is_read_back_as_it_is_written() {
    for rec in [record(None), record(Some(44))] {
        let text = rec.to_text();
        assert_eq!(
            SigningRecordByValidator::from_text(text.as_bytes()),
            Ok(rec)
        );
    }
}

#[test]
fn the_writer_refuses_the_records_the_reader_refuses() {
    // Plain values of a record: no key, signature or block material is altered.
    let mut rec = record(None);
    assert_eq!(rec.check(), Ok(()));
    rec.last.height = 0;
    assert_eq!(rec.check(), Err(RecordRefusal::BadHeight));
    let mut rec = record(None);
    rec.last.slot = i64::from(u32::MAX) + 1;
    assert_eq!(rec.check(), Err(RecordRefusal::BadSlot));
    rec.last.slot = -1;
    assert_eq!(rec.check(), Err(RecordRefusal::BadSlot));
    let mut rec = record(None);
    rec.last.bytes.clear();
    assert_eq!(rec.check(), Err(RecordRefusal::BadBytes));
    let mut rec = record(None);
    rec.max_height_previously_forged = 41;
    assert_eq!(rec.check(), Err(RecordRefusal::TripleAboveHeight));
    rec.confirmed_at = Some(41);
    assert_eq!(
        rec.check(),
        Ok(()),
        "only a confirmation sets a bound above the block"
    );
}

#[test]
fn a_record_the_reader_would_refuse_for_its_length_is_not_written() {
    // Plain values: only the number of block bytes in the record is large.
    let limit = usize::try_from(common::MAX_FILE).expect("a length");
    let small = record(None);
    let overhead = small.to_text().len() - 2 * small.last.bytes.len();
    let fits = (limit - overhead) / 2;
    let mut rec = record(None);
    rec.last.bytes = vec![7; fits];
    assert!(rec.to_text().len() <= limit);
    assert_eq!(rec.check(), Ok(()), "a file the reader reads is written");
    rec.last.bytes = vec![7; fits + 1];
    assert!(rec.to_text().len() > limit);
    assert_eq!(rec.check(), Err(RecordRefusal::BadBytes));
    // Through the directory: refused, and no file is made.
    let data = Data::new("too-long");
    let mut records = data.open().expect("a start");
    rec.validator = Address::from_bytes([2; 32]);
    assert!(records.record(rec).is_err());
    assert!(
        !data.file(2).exists(),
        "nothing the reader would refuse is on disk"
    );
    assert!(data.open().is_ok(), "the next start is not stopped by it");
}

/// Make the file `path` look as if it was last written `age` ago.
fn written_ago(path: &Path, age: std::time::Duration) {
    let now = std::time::Duration::from_millis(
        u64::try_from(heartwood_kernel::SystemClock.now_ms()).expect("a time"),
    );
    let then = std::time::UNIX_EPOCH + (now - age);
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("the record file");
    file.set_modified(then).expect("a modification time");
}

#[test]
fn a_record_older_than_the_threshold_is_warned_of_at_open() {
    let data = Data::new("stale");
    {
        let mut records = data.open().expect("a start");
        records.record(of(2, 40, 41)).expect("a record");
        records.record(of(3, 40, 41)).expect("a record");
        assert!(
            records.stale_at_open().is_empty(),
            "a new directory has none"
        );
    }
    // Both were just written: neither is old.
    assert!(data.open().expect("a start").stale_at_open().is_empty());
    // One was last written three days ago, the other a minute ago.
    written_ago(&data.file(2), std::time::Duration::from_secs(3 * 24 * 3600));
    written_ago(&data.file(3), std::time::Duration::from_secs(60));
    let opened = data.open().expect("a start");
    let stale = opened.stale_at_open();
    assert_eq!(stale.len(), 1, "{stale:?}");
    assert_eq!(stale[0].0, Address::from_bytes([2; 32]));
    assert!(stale[0].1 >= std::time::Duration::from_secs(3 * 24 * 3600));
    // A file dated in the future (a clock that stepped back) is not old.
    let now = std::time::Duration::from_millis(
        u64::try_from(heartwood_kernel::SystemClock.now_ms()).expect("a time"),
    );
    let future = std::time::UNIX_EPOCH + now + std::time::Duration::from_secs(3600);
    fs::OpenOptions::new()
        .write(true)
        .open(data.file(2))
        .expect("the file")
        .set_modified(future)
        .expect("a time");
    assert!(data.open().expect("a start").stale_at_open().is_empty());
}

/// The writer's check as it was: the reader over the value of the record.
fn check_by_text(rec: &SigningRecordByValidator) -> Result<(), RecordRefusal> {
    SigningRecordByValidator::from_value(&rec.to_value()).map(drop)
}

/// A small generator of fixed seeds, so a failure repeats.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// One of the edge values of a range, or a random one.
    fn pick(&mut self, edges: &[u64]) -> u64 {
        let n = self.next();
        if n.is_multiple_of(3) {
            n
        } else {
            edges[(n >> 8) as usize % edges.len()]
        }
    }
}

#[test]
fn check_agrees_with_the_reader() {
    let edges = |extra: &[u64]| {
        let mut all = vec![
            0,
            1,
            2,
            39,
            40,
            41,
            u64::from(u32::MAX) - 1,
            u64::from(u32::MAX),
        ];
        all.extend_from_slice(extra);
        all
    };
    let heights = edges(&[u64::from(u32::MAX) + 1]);
    let slots = edges(&[u64::from(u32::MAX) + 1, u64::MAX >> 1, u64::MAX]);
    let chains = [
        0,
        7,
        MAX_CHAIN_ID - 1,
        MAX_CHAIN_ID,
        MAX_CHAIN_ID + 1,
        u64::MAX,
    ];
    // Every refusal the writer can hit, and the records that pass.
    let mut table = vec![
        record(None),
        record(Some(44)),
        record(Some(0)),
        record(Some(u32::MAX)),
    ];
    let mut with = |change: &dyn Fn(&mut SigningRecordByValidator)| {
        let mut rec = record(None);
        change(&mut rec);
        table.push(rec);
    };
    with(&|r| r.chain_id = MAX_CHAIN_ID);
    with(&|r| r.chain_id = MAX_CHAIN_ID - 1);
    with(&|r| r.chain_id = u64::MAX);
    with(&|r| r.last.bytes.clear());
    with(&|r| r.last.height = 0);
    with(&|r| r.last.slot = -1);
    with(&|r| r.last.slot = i64::MIN);
    with(&|r| r.last.slot = i64::from(u32::MAX));
    with(&|r| r.last.slot = i64::from(u32::MAX) + 1);
    with(&|r| r.max_height_previously_forged = 41);
    with(&|r| {
        r.max_height_previously_forged = 41;
        r.confirmed_at = Some(41);
    });
    // Two refusals at once: the order of the reader decides which is named.
    with(&|r| {
        r.chain_id = MAX_CHAIN_ID;
        r.last.bytes.clear();
        r.last.height = 0;
        r.last.slot = -1;
        r.max_height_previously_forged = 99;
    });
    with(&|r| {
        r.last.bytes.clear();
        r.last.height = 0;
    });
    with(&|r| {
        r.last.height = 0;
        r.last.slot = -1;
    });
    with(&|r| {
        r.last.slot = -1;
        r.max_height_previously_forged = 99;
    });
    let mut seeded = Seeded(0x9e37_79b9_7f4a_7c15);
    for _ in 0..500 {
        let mut rec = record(None);
        rec.chain_id = seeded.pick(&chains);
        rec.last.height = seeded.pick(&heights) as u32;
        rec.last.slot = seeded.pick(&slots) as i64;
        rec.last.bytes = vec![7; (seeded.next() % 3) as usize];
        rec.max_height_previously_forged = seeded.pick(&heights) as u32;
        rec.max_height_prevoted = seeded.pick(&heights) as u32;
        rec.confirmed_at = seeded
            .next()
            .is_multiple_of(2)
            .then(|| seeded.pick(&heights) as u32);
        table.push(rec);
    }
    let mut refused = std::collections::BTreeSet::new();
    for rec in &table {
        assert_eq!(rec.check(), check_by_text(rec), "{rec:?}");
        assert_eq!(rec.check(), rec.check_fields(), "{rec:?}");
        if let Err(refusal) = rec.check() {
            refused.insert(refusal.reason());
        }
    }
    // The table reaches every refusal a record can make of its fields.
    for reason in [
        "bad_chainId",
        "bad_bytes",
        "bad_height",
        "bad_slot",
        "triple_above_height",
    ] {
        assert!(refused.contains(reason), "{reason} {refused:?}");
    }
}

#[test]
fn the_chain_id_is_below_two_to_the_fifty_third() {
    let mut rec = record(None);
    rec.chain_id = MAX_CHAIN_ID - 1;
    assert_eq!(rec.check(), Ok(()));
    rec.chain_id = MAX_CHAIN_ID;
    assert_eq!(rec.check(), Err(RecordRefusal::BadChainId));
    rec.chain_id = u64::MAX;
    assert_eq!(rec.check(), Err(RecordRefusal::BadChainId));
}

#[test]
fn a_confirmation_writes_the_bounds_it_is_given_never_lowers_one_and_keeps_the_block() {
    let rec = record(None);
    let confirmed = rec
        .confirmed(
            ConfirmValues {
                height: 90,
                prevoted: 80,
            },
            95,
        )
        .unwrap();
    assert_eq!(confirmed.last, rec.last);
    assert_eq!(confirmed.max_height_previously_forged, 90);
    assert_eq!(confirmed.max_height_prevoted, 80);
    assert_eq!(confirmed.confirmed_at, Some(95));
    assert_eq!(confirmed.height_bound(), 90);
    // A confirmation never lowers a bound on file: the larger of the two is kept.
    let lower = confirmed
        .confirmed(
            ConfirmValues {
                height: 50,
                prevoted: 10,
            },
            96,
        )
        .unwrap();
    assert_eq!(
        (
            lower.max_height_previously_forged,
            lower.max_height_prevoted,
            lower.confirmed_at
        ),
        (90, 80, Some(96))
    );
}

#[test]
fn a_start_creates_the_directory_private_and_an_empty_one_has_no_records() {
    let data = Data::new("create");
    let records = data.open().unwrap();
    assert_eq!(records.validators().count(), 0);
    assert!(!records.earlier_layout_present());
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(records.directory())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[cfg(unix)]
#[test]
fn a_directory_or_a_record_open_to_group_or_others_stops_the_start() {
    use std::os::unix::fs::PermissionsExt;
    let data = Data::new("modes");
    let mut records = data.open().unwrap();
    records.record(of(1, 10, 20)).unwrap();
    let directory = records.directory().to_owned();
    drop(records);
    // A directory the group can enter.
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o750)).unwrap();
    let error = data.open().unwrap_err();
    assert!(error.to_string().contains("mode is 750"), "{error}");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    let error = data.open().unwrap_err();
    assert!(error.to_string().contains("mode is 755"), "{error}");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    // A record the group can read, and one others can write.
    fs::set_permissions(data.file(1), fs::Permissions::from_mode(0o640)).unwrap();
    let error = data.open().unwrap_err();
    assert!(error.to_string().contains("mode is 640"), "{error}");
    fs::set_permissions(data.file(1), fs::Permissions::from_mode(0o602)).unwrap();
    let error = data.open().unwrap_err();
    assert!(error.to_string().contains("mode is 602"), "{error}");
    // The modes of the user running the forger are read: 0600 as written, and a read-only 0400.
    fs::set_permissions(data.file(1), fs::Permissions::from_mode(0o400)).unwrap();
    assert!(
        data.open()
            .unwrap()
            .get(&Address::from_bytes([1; 32]))
            .is_some()
    );
    fs::set_permissions(data.file(1), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(data.open().is_ok());
}

#[test]
fn a_write_makes_a_private_file_the_next_start_reads() {
    let data = Data::new("write");
    let mut records = data.open().unwrap();
    records.record(of(1, 10, 20)).unwrap();
    records.record(of(2, 11, 21)).unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(data.file(1)).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(
        fs::read_to_string(data.file(1)).unwrap(),
        of(1, 10, 20).to_text()
    );
    drop(records);
    let records = data.open().unwrap();
    assert_eq!(
        records.get(&Address::from_bytes([1; 32])),
        Some(&of(1, 10, 20))
    );
    assert_eq!(
        records.get(&Address::from_bytes([2; 32])),
        Some(&of(2, 11, 21))
    );
    assert_eq!(records.get(&Address::from_bytes([3; 32])), None);
}

#[test]
fn the_decisions_are_the_slots_by_validator() {
    let data = Data::new("decide");
    let mut records = data.open().unwrap();
    let (one, two) = (Address::from_bytes([1; 32]), Address::from_bytes([2; 32]));
    assert_eq!(records.decide(&one, 20, 20), Decision::SignNew);
    records.record(of(1, 10, 20)).unwrap();
    assert_eq!(
        records.decide(&one, 20, 20),
        Decision::Resend(of(1, 10, 20).last)
    );
    assert_eq!(records.decide(&one, 21, 21), Decision::SignNew);
    assert_eq!(
        records.decide(&one, 19, 20),
        Decision::Refuse { recorded_slot: 20 }
    );
    assert_eq!(records.decide(&two, 20, 20), Decision::SignNew);
    // A slot more than one away from the forger's own clock is not signed or sent.
    assert_eq!(
        records.decide(&one, 22, 20),
        Decision::OutOfWindow { own_slot: 20 }
    );
}

#[test]
fn a_crash_at_any_step_of_a_write_leaves_the_old_or_the_new_record_and_no_slot_is_signed_twice() {
    for kill in 1..=5 {
        let data = Data::new("crash");
        let mut records = data.open().unwrap();
        records.record(of(1, 10, 20)).unwrap();
        let (written, steps) = steps_of(Some(kill), || records.record(of(1, 11, 21)));
        assert!(written.is_err(), "stopped at {}", steps[kill - 1]);
        let one = Address::from_bytes([1; 32]);
        // The process goes on after the error and signs nothing more for the slot whose write
        // failed, or an earlier one; the next slot signs.
        assert_eq!(records.get(&one), Some(&of(1, 10, 20)), "kill {kill}");
        assert_eq!(
            records.decide(&one, 21, 21),
            Decision::Refuse { recorded_slot: 21 },
            "kill {kill}"
        );
        assert_eq!(
            records.decide(&one, 20, 21),
            Decision::Refuse { recorded_slot: 21 },
            "kill {kill}"
        );
        assert_eq!(
            records.decide(&one, 22, 22),
            Decision::SignNew,
            "kill {kill}"
        );
        drop(records);
        let records = data.open().unwrap();
        let last = records.get(&one).unwrap();
        assert!(
            *last == of(1, 10, 20) || *last == of(1, 11, 21),
            "kill {kill}"
        );
        assert_ne!(
            records.decide(&one, 20, 20),
            Decision::SignNew,
            "kill {kill}"
        );
        let leftovers = fs::read_dir(records.directory()).unwrap().flatten();
        assert!(
            leftovers
                .into_iter()
                .all(|e| e.path().extension().unwrap() == "json"),
            "kill {kill}: a start removes the temporary file"
        );
    }
}

#[test]
fn a_record_of_another_chain_stops_the_start_and_is_not_written() {
    let data = Data::new("network");
    let mut records = data.open().unwrap();
    let mut other = of(1, 10, 20);
    other.chain_id = 8;
    let error = records.record(other.clone()).unwrap_err();
    assert!(matches!(error, RecordError::Network { .. }), "{error}");
    assert!(!data.file(1).exists());
    drop(records);
    // A file of another chain on disk: the whole start stops and says which chain it is for.
    put(&data.file(1), &other.to_text());
    let error = data.open().unwrap_err();
    assert!(matches!(error, RecordError::Network { .. }), "{error}");
    assert!(error.to_string().contains("chain id 8"), "{error}");
}

#[test]
fn a_valid_record_under_another_validators_name_stops_the_start() {
    let data = Data::new("invalid");
    drop(data.open().unwrap());
    // A record the writer made for validator 2, found under validator 1's name.
    put(&data.file(1), &of(2, 10, 20).to_text());
    let error = data.open().unwrap_err();
    assert!(
        error.to_string().contains("named by its validator"),
        "{error}"
    );
}

#[test]
fn a_symbolic_link_is_not_read_and_not_written_over() {
    let data = Data::new("link");
    let mut records = data.open().unwrap();
    let outside = data.0.join("outside.json");
    fs::write(&outside, "kept").unwrap();
    std::os::unix::fs::symlink(&outside, data.file(1)).unwrap();
    let error = records.record(of(1, 10, 20)).unwrap_err();
    assert!(error.to_string().contains("symbolic link"), "{error}");
    assert_eq!(fs::read_to_string(&outside).unwrap(), "kept");
    drop(records);
    let error = data.open().unwrap_err();
    assert!(error.to_string().contains("symbolic link"), "{error}");
    fs::remove_file(data.file(1)).unwrap();
    // The temporary file of a write that is a link is replaced, not followed.
    let mut records = data.open().unwrap();
    std::os::unix::fs::symlink(&outside, common::temporary(&data.file(1))).unwrap();
    records.record(of(1, 10, 20)).unwrap();
    assert_eq!(fs::read_to_string(&outside).unwrap(), "kept");
    assert_eq!(
        fs::read_to_string(data.file(1)).unwrap(),
        of(1, 10, 20).to_text()
    );
}

#[test]
fn a_record_never_takes_a_validator_below_its_slot_or_puts_another_block_in_it() {
    let data = Data::new("monotonic");
    let mut records = data.open().unwrap();
    records.record(of(1, 10, 20)).unwrap();
    let error = records.record(of(1, 9, 19)).unwrap_err();
    assert!(error.to_string().contains("below its slot"), "{error}");
    let mut other = of(1, 10, 20);
    other.last.id = BlockId::from_bytes([0xee; 32]);
    assert!(records.record(other).is_err());
    assert_eq!(
        fs::read_to_string(data.file(1)).unwrap(),
        of(1, 10, 20).to_text()
    );
    // The same block with other bounds (a confirmation), and a later slot, are taken.
    let confirmed = of(1, 10, 20)
        .confirmed(
            ConfirmValues {
                height: 30,
                prevoted: 5,
            },
            31,
        )
        .unwrap();
    records.record(confirmed.clone()).unwrap();
    records.record(of(1, 31, 32)).unwrap();
    assert_eq!(
        records.get(&Address::from_bytes([1; 32])),
        Some(&of(1, 31, 32))
    );
}

#[cfg(unix)]
#[test]
fn an_entry_that_is_not_a_regular_file_stops_the_start() {
    let data = Data::new("not-a-file");
    drop(data.open().unwrap());
    // A directory in the place of a record; a pipe would hold the start in the same way.
    fs::create_dir(data.file(1)).unwrap();
    let error = data.open().unwrap_err();
    assert!(error.to_string().contains("not a regular file"), "{error}");
}

#[test]
fn files_of_the_earlier_layout_are_noticed_and_never_read() {
    let data = Data::new("earlier");
    let forger = data.0.join(common::DIRECTORY);
    fs::create_dir_all(&forger).unwrap();
    assert!(!data.open().unwrap().earlier_layout_present());
    fs::write(forger.join(crate::signing_record_by_key::FILE), "{}").unwrap();
    let records = data.open().unwrap();
    assert!(records.earlier_layout_present());
    assert_eq!(records.validators().count(), 0);
}

#[test]
fn an_authenticated_header_is_a_bound_and_never_a_resend() {
    use heartwood_crypto::blocks::{BlockWitness, HEADER_V1_LEN, encode_block_witness};
    use heartwood_crypto::transactions::public_key_of;
    use heartwood_primitives::mldsa::{MlDsaSeed, selftest};
    use heartwood_primitives::signing::sign;
    use heartwood_primitives::{AnySecretKey, SigningContext, SigningScope, SigningTag};
    selftest::run().unwrap();
    let scope = SigningScope {
        chain: CHAIN,
        context: SigningContext::Chain,
    };
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().unwrap());
    let mut header = vec![0; HEADER_V1_LEN];
    header[0] = 1;
    header[1..5].copy_from_slice(&(41_u32 * 8).to_le_bytes());
    header[5..9].copy_from_slice(&40_u32.to_le_bytes());
    header[HEADER_V1_LEN - 72..HEADER_V1_LEN - 40].fill(2);
    let mut rec = record(None);
    rec.last.id = BlockId::of_header_bytes(&header);
    let message = scope.message(SigningTag::Block, rec.last.id.as_bytes());
    let signature = sign(&secret, &message).unwrap();
    header.extend(encode_block_witness(&BlockWitness::Signature(signature)));
    assert!(crate::first_start::witness_is_held(&scope, &header, 40, &[]).is_err());
    crate::first_start::witness_is_held(&scope, &header, 40, &[public_key_of(&secret)]).unwrap();
    rec.last.bytes = crate::first_start::header_bound(&header).unwrap();
    let mut value = rec.to_value();
    value["format"] = Value::from(BOUND_FORMAT);
    assert_eq!(
        SigningRecordByValidator::read_record(&value, false),
        Err(RecordRefusal::Format)
    );
    let recovered = SigningRecordByValidator::read_record(&value, true).unwrap();
    assert_eq!(recovered, rec);
    value["height"] = Value::from(39);
    assert_eq!(
        SigningRecordByValidator::read_record(&value, true),
        Err(RecordRefusal::BadBytes)
    );

    let allowed = |slot| ValidatorRecords::signed_slot_decision(Some(&recovered), slot, true);
    assert_eq!(allowed(40), Decision::Refuse { recorded_slot: 41 });
    assert_eq!(allowed(41), Decision::Refuse { recorded_slot: 41 });
    assert_eq!(allowed(42), Decision::SignNew);
}

/// The check of a running forger's record: in every state a start accepts and in each it refuses,
/// it answers as the start does, and it changes nothing, a temporary file of a write under way
/// included.
#[test]
fn the_check_answers_as_a_start_in_every_state_and_changes_nothing() {
    use crate::signing_record::tests::checks_as_opens;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    let private = |dir: &Path| {
        let mut made = fs::DirBuilder::new();
        made.recursive(true).mode(0o700).create(dir).unwrap();
    };
    let mode = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    let recorded = |data: &Data, records: &[SigningRecordByValidator]| {
        let mut opened = data.open().unwrap();
        records
            .iter()
            .for_each(|r| opened.record(r.clone()).unwrap());
    };
    let one = |data: &Data| recorded(data, &[of(1, 10, 20)]);
    /// A state of the record: its name, whether a start accepts it, and how it is made.
    type State<'a> = (&'a str, bool, Box<dyn Fn(&Data) + 'a>);
    let states: Vec<State> = vec![
        ("no data directory", true, Box::new(|_| {})),
        ("an empty data directory", true, Box::new(|d| private(&d.0))),
        (
            "the forger's directory only",
            true,
            Box::new(|d| private(&d.0.join(DIRECTORY))),
        ),
        ("no record yet", true, Box::new(|d| drop(d.open().unwrap()))),
        ("one record", true, Box::new(one)),
        (
            "records of three validators",
            true,
            Box::new(|d| {
                recorded(d, &[of(1, 10, 20), of(2, 11, 21), of(3, 12, 22)]);
            }),
        ),
        (
            "a confirmed record",
            true,
            Box::new(|d| recorded(d, &[record(Some(41))])),
        ),
        (
            "a write under way",
            true,
            Box::new(|d| {
                one(d);
                fs::write(common::temporary(&d.file(2)), b"{\"half").unwrap();
            }),
        ),
        (
            "a record last written two days ago",
            true,
            Box::new(|d| {
                one(d);
                written_ago(&d.file(1), super::store::STALE_AFTER * 2);
            }),
        ),
        (
            "the earlier layout beside it",
            true,
            Box::new(|d| {
                one(d);
                let marker = crate::signing_record_by_key::path(&d.0);
                fs::write(marker, "kept").unwrap();
            }),
        ),
        (
            "a record any user may read",
            false,
            Box::new(|d| {
                one(d);
                mode(&d.file(1), 0o644).unwrap();
            }),
        ),
        (
            "a directory any user may read",
            false,
            Box::new(|d| {
                one(d);
                mode(d.file(1).parent().unwrap(), 0o755).unwrap();
            }),
        ),
        (
            "a record that is not JSON",
            false,
            Box::new(|d| {
                one(d);
                put(&d.file(1), "{");
            }),
        ),
        (
            "a record that is a link",
            false,
            Box::new(|d| {
                drop(d.open().unwrap());
                fs::write(d.0.join("outside.json"), of(1, 10, 20).to_text()).unwrap();
                symlink(d.0.join("outside.json"), d.file(1)).unwrap();
            }),
        ),
        (
            "a record under another validator's name",
            false,
            Box::new(|d| {
                drop(d.open().unwrap());
                put(&d.file(1), &of(2, 10, 20).to_text());
            }),
        ),
        (
            "a record of another chain",
            false,
            Box::new(|d| {
                drop(d.open().unwrap());
                put(
                    &d.file(1),
                    &SigningRecordByValidator {
                        chain_id: 8,
                        ..of(1, 10, 20)
                    }
                    .to_text(),
                );
            }),
        ),
    ];
    let good = states.iter().filter(|(_, good, _)| *good).count();
    assert_eq!(good, 10, "the states a start accepts");
    for (name, good, make) in &states {
        let data = Data::new("check");
        make(&data);
        let (check, open) = (|| ValidatorRecords::check(&data.0, &CHAIN), || data.open());
        checks_as_opens(name, &data.0, *good, check, open);
    }
}
