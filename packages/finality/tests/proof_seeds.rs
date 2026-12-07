//! The seeds of the fuzz target `proof_decode`, stored in `fuzz/seeds/proof_decode`: proofs and
//! trusted points of the production encoder over legal chains signed by the production signer (the
//! chain of `tests/support/proof_chain.rs`), each behind the selector byte the target reads (even:
//! a proof; odd: a trusted point of `1 + selector / 2` seats). A test here reads them back with the
//! production decoders and verifies every proof against the chain it came from. Set
//! `HEARTWOOD_WRITE_SEEDS=1` to write them (the signatures are hedged, so a new set has other
//! bytes).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "support/signed.rs"]
mod signed;

#[path = "support/proof_chain.rs"]
mod proof_chain;

use std::path::PathBuf;

use heartwood_finality::proof::TrustedPoint;
use heartwood_finality::proof::codec::Proof;
use heartwood_finality::proof::verify::{Target, verify};
use proof_chain::{Chain, PARAMS};
use signed::{CHAIN, POLICY, verifier_ready};

/// The selector of a proof.
const PROOF: u8 = 0;
/// The selector of a trusted point of four seats.
const POINT_OF_FOUR: u8 = (3 << 1) | 1;

/// The directory of the stored seeds.
fn seed_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/proof_decode")
}

/// What a seed is: a proof of `target` on the chain with `updates`, asked with or without the
/// extension, or a trusted point.
enum Kind {
    Proof {
        updates: &'static [(u32, u8, u8)],
        target: u32,
        successor: bool,
    },
    Point {
        updates: &'static [(u32, u8, u8)],
        target: Option<u32>,
    },
}

const SEEDS: &[(&str, Kind)] = &[
    (
        "proof-no-change.bin",
        Kind::Proof {
            updates: &[],
            target: 6,
            successor: false,
        },
    ),
    (
        "proof-one-update.bin",
        Kind::Proof {
            updates: &[(9, 2, 52)],
            target: 12,
            successor: false,
        },
    ),
    (
        "proof-with-the-extension.bin",
        Kind::Proof {
            updates: &[(7, 1, 51)],
            target: 8,
            successor: true,
        },
    ),
    (
        "point-genesis.bin",
        Kind::Point {
            updates: &[],
            target: None,
        },
    ),
    (
        "point-successor-with-a-pending-key.bin",
        Kind::Point {
            updates: &[(9, 2, 52)],
            target: Some(9),
        },
    ),
];

/// The chain of a seed: heights 2 to 40.
fn chain_of(updates: &[(u32, u8, u8)]) -> Chain {
    Chain::with(40, updates)
}

/// The proof of `target` from its first needed block to the finalizing height, or, with the
/// extension, to the first header at which the successor point is given.
fn proof_of(chain: &Chain, updates: &[(u32, u8, u8)], target: u32, successor: bool) -> Proof {
    let from = updates
        .iter()
        .map(|(at, _, _)| *at)
        .chain([target])
        .min()
        .expect("a height");
    let f = chain.full_replay(target);
    if !successor {
        return chain.proof(target, from, f);
    }
    (f..=chain.top())
        .map(|to| chain.proof(target, from, to))
        .find(|p| {
            chain
                .verify(&chain.point, p, target, true)
                .is_ok_and(|v| v.successor.is_some())
        })
        .expect("a proof with the extension")
}

/// The bytes of a seed, the selector first.
fn make(kind: &Kind) -> Vec<u8> {
    verifier_ready();
    match kind {
        Kind::Proof {
            updates,
            target,
            successor,
        } => {
            let chain = chain_of(updates);
            let mut bytes = vec![PROOF];
            bytes.extend(
                proof_of(&chain, updates, *target, *successor)
                    .encode()
                    .expect("within the limits"),
            );
            bytes
        }
        Kind::Point { updates, target } => {
            let chain = chain_of(updates);
            let point = match target {
                None => chain.point.clone(),
                Some(target) => {
                    let proof = proof_of(&chain, updates, *target, true);
                    chain
                        .verify(&chain.point, &proof, *target, true)
                        .expect("verifies")
                        .successor
                        .expect("a successor point")
                }
            };
            let mut bytes = vec![POINT_OF_FOUR];
            bytes.extend(point.encode().expect("a valid point"));
            bytes
        }
    }
}

#[test]
fn write_the_seeds_when_asked() {
    if std::env::var_os("HEARTWOOD_WRITE_SEEDS").is_none() {
        return;
    }
    std::fs::create_dir_all(seed_dir()).expect("the seed directory");
    for (name, kind) in SEEDS {
        std::fs::write(seed_dir().join(name), make(kind)).expect("a seed");
    }
}

#[test]
fn every_stored_seed_reads_back_and_every_proof_verifies() {
    verifier_ready();
    for (name, kind) in SEEDS {
        let bytes = std::fs::read(seed_dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let (selector, rest) = bytes.split_first().expect("a selector");
        match kind {
            Kind::Proof {
                updates,
                target,
                successor,
            } => {
                assert_eq!(*selector, PROOF, "{name}");
                let proof = Proof::decode(rest).unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(proof.encode().expect("within the limits"), rest, "{name}");
                assert_eq!(proof.target_height, *target, "{name}");
                // the chain is made again for its trusted point, which is the same every time; a
                // transaction's signature is hedged, so the block ids of a chain with an update are
                // not, and the target is the one the stored proof names
                let chain = chain_of(updates);
                let named = Target {
                    height: *target,
                    id: proof.target_id,
                };
                let verified = verify(
                    rest,
                    &chain.point,
                    &CHAIN,
                    &PARAMS,
                    named,
                    &POLICY,
                    *successor,
                )
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(verified.successor.is_some(), *successor, "{name}");
                assert!(verified.finalizing_height > *target, "{name}");
            }
            Kind::Point { updates, target } => {
                assert_eq!(*selector, POINT_OF_FOUR, "{name}");
                let point =
                    TrustedPoint::decode(rest, 4).unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(point.encode().expect("a valid point"), rest, "{name}");
                let chain = chain_of(updates);
                match target {
                    None => assert_eq!(point, chain.point, "{name}"),
                    Some(target) => {
                        assert_eq!(point.height, *target, "{name}");
                        assert!(!point.pending.is_empty(), "{name}: a pending key");
                    }
                }
            }
        }
    }
}
