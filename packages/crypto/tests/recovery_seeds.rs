//! The seeds of the fuzz target `recovery_entry_decode`, stored in
//! `fuzz/seeds/recovery_entry_decode`: records built by the production constructor
//! (`Recovery::new`) and written by the production encoder (`Recovery::encode`), each after the
//! target's selector byte (the seats minus one). A test here reads them back with the production
//! reader. The encoder is deterministic, so the stored bytes are the bytes built now; set
//! `HEARTWOOD_WRITE_SEEDS=1` to write them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::managers::Recovery;
use heartwood_primitives::Address;

/// The directory of the stored seeds.
fn seed_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/recovery_entry_decode")
}

fn accounts(seats: u32, step: u8) -> Vec<Address> {
    (1..=seats)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes[0] = u8::try_from(i).unwrap();
            bytes[31] = step;
            Address::from_bytes(bytes)
        })
        .collect()
}

/// A seed: its file name, its seats and its record.
fn seeds() -> Vec<(&'static str, u32, Recovery)> {
    let record = |round, set_id, height, id: u8, seats, step| {
        let validators = accounts(seats, step);
        Recovery::new(
            round,
            set_id,
            height,
            BlockId::from_bytes([id; 32]),
            validators,
            seats,
        )
        .unwrap()
    };
    vec![
        ("one-seat.bin", 1, record(9, 2, 40, 0x11, 1, 0x22)),
        ("three-seats.bin", 3, record(2900, 7, 117_301, 0xab, 3, 0)),
        (
            "public-seats.bin",
            53,
            record(120, 2, 6_000, 0x5c, 53, 0x7e),
        ),
        ("lowest-values.bin", 4, record(2, 1, 1, 0, 4, 1)),
        (
            "highest-values.bin",
            7,
            record(u32::MAX, u32::MAX, u32::MAX - 1, 0xff, 7, 0xff),
        ),
    ]
}

/// The bytes of a seed: the selector byte, then the record's canonical text.
fn bytes(seats: u32, record: &Recovery) -> Vec<u8> {
    let mut out = vec![u8::try_from(seats - 1).unwrap()];
    out.extend_from_slice(record.encode().as_bytes());
    out
}

#[test]
fn the_stored_seeds_are_the_encoder_s_records_and_read_back() {
    let dir = seed_dir();
    let seeds = seeds();
    if std::env::var_os("HEARTWOOD_WRITE_SEEDS").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        for (name, seats, record) in &seeds {
            std::fs::write(dir.join(name), bytes(*seats, record)).unwrap();
        }
    }
    for (name, seats, record) in &seeds {
        let stored = std::fs::read(dir.join(name))
            .unwrap_or_else(|error| panic!("{name}: {error} (HEARTWOOD_WRITE_SEEDS=1 writes it)"));
        assert_eq!(stored, bytes(*seats, record), "{name}");
        let (selector, text) = stored.split_first().unwrap();
        // The target's reading of the selector.
        assert_eq!(u32::from(selector % 53) + 1, *seats, "{name}");
        assert_eq!(
            Recovery::decode(text, *seats).as_ref(),
            Ok(record),
            "{name}"
        );
    }
    let mut stored: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    stored.sort();
    let mut names: Vec<&str> = seeds.iter().map(|(name, ..)| *name).collect();
    names.sort_unstable();
    assert_eq!(
        stored, names,
        "the seed directory holds these seeds and nothing else"
    );
}
