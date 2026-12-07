//! The seeds of the fuzz target `evidence_decode`, stored in `fuzz/seeds/evidence_decode`: objects
//! of the production encoder over legal headers signed by the production signer (the test support
//! of `tests/support/signed.rs`), one or more of each kind. A test here reads them back with the
//! production decoder and checks their structure and their witnesses. Set
//! `HEARTWOOD_WRITE_SEEDS=1` to write them (the signatures are hedged, so a new set has other
//! bytes).

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/signed.rs"]
mod signed;

use std::path::PathBuf;

use heartwood_crypto::blocks::BlockHeader;
use heartwood_finality::Contradiction;
use heartwood_finality::evidence::Evidence;
use heartwood_primitives::{Address, AnyPublicKey};
use signed::{CHAIN, Fields, POLICY, double_sign, key, object, signed, verifier_ready};

/// The directory of the stored seeds.
fn seed_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/evidence_decode")
}

/// A seed: its file name, its object, the kind it holds and the height from which its producer
/// signs with its second key (the seed 30 before, 31 from it).
struct Seed {
    name: &'static str,
    object: Evidence,
    kind: Contradiction,
    rotation: u32,
}

fn f(height: u32, mhpf: u32, mhp: u32, content: u8) -> Fields {
    Fields {
        producer: 30,
        height,
        mhpf,
        mhp,
        content,
    }
}

fn seeds() -> Vec<Seed> {
    let never = u32::MAX;
    let (a, b) = double_sign(30, 2, 0, 0);
    let (c, d) = double_sign(30, 5_000, 4_999, 4_900);
    vec![
        Seed {
            name: "double-forge-height-2.bin",
            object: object(&a, &b, 30),
            kind: Contradiction::DoubleForge,
            rotation: never,
        },
        Seed {
            name: "double-forge.bin",
            object: object(&c, &d, 30),
            kind: Contradiction::DoubleForge,
            rotation: never,
        },
        Seed {
            name: "double-forge-lower-second.bin",
            object: object(&f(100, 40, 20, 1), &f(90, 80, 20, 1), 30),
            kind: Contradiction::DoubleForge,
            rotation: never,
        },
        Seed {
            name: "overlapping-votes.bin",
            object: object(&f(50, 10, 5, 1), &f(70, 49, 6, 1), 30),
            kind: Contradiction::OverlappingVotes,
            rotation: never,
        },
        Seed {
            name: "prevoted-decreased.bin",
            object: object(&f(50, 10, 8, 1), &f(70, 50, 7, 1), 30),
            kind: Contradiction::PrevotedDecreased,
            rotation: never,
        },
        Seed {
            name: "across-a-rotation.bin",
            object: Evidence::new(
                signed(&f(150, 140, 120, 1), 30),
                signed(&f(250, 145, 200, 1), 31),
            )
            .unwrap(),
            kind: Contradiction::OverlappingVotes,
            rotation: 200,
        },
    ]
}

/// The stored seeds are objects of the encoder that read back to their bytes, hold their kind
/// and verify under the producer's keys.
#[test]
fn the_stored_seed_objects_read_back_and_verify() {
    let dir = seed_dir();
    let seeds = seeds();
    if std::env::var_os("HEARTWOOD_WRITE_SEEDS").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        for seed in &seeds {
            std::fs::write(dir.join(seed.name), seed.object.encode()).unwrap();
        }
    }
    verifier_ready();
    for seed in &seeds {
        let name = seed.name;
        let stored = std::fs::read(dir.join(name))
            .unwrap_or_else(|error| panic!("{name}: {error} (HEARTWOOD_WRITE_SEEDS=1 writes it)"));
        let e = Evidence::decode(&stored).unwrap_or_else(|error| panic!("{name}: {error:?}"));
        assert_eq!(e.encode(), stored, "{name}");
        // the same pair of unsigned headers as the one built now
        assert_eq!(e.pair(), seed.object.pair(), "{name}");
        let rotation = seed.rotation;
        let keys = move |_: &Address, h: &BlockHeader| -> Option<AnyPublicKey> {
            Some(key(if h.height < rotation { 30 } else { 31 }))
        };
        assert_eq!(e.verify(2, &CHAIN, &POLICY, &keys), Ok(seed.kind), "{name}");
    }
    let mut stored: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    stored.sort();
    let mut names: Vec<&str> = seeds.iter().map(|s| s.name).collect();
    names.sort_unstable();
    assert_eq!(
        stored, names,
        "the seed directory holds these seeds and nothing else"
    );
}
