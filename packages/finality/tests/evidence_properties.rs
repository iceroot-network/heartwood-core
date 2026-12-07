//! Property tests of the evidence object (FIN plan section 6.3), on legal signed headers only.
//!
//! - P-F6, the evidence part: an object of two drawn headers reads back to itself, read alone
//!   and at the start of a longer input; the two orders of the arguments give one object and one
//!   encoding, with A first in the order of section 8; the object has 7,127 bytes. (P-F6's
//!   "every mutated byte" half changes bytes by hand: it is not written here.)
//! - P-F9, identity across rotation: every header of a pool is signed by two keys of its
//!   producer, the one before a rotation and the one after. An object of two headers has the same
//!   structure verdict and the same recorded pair (the two block ids) whichever key signed each
//!   header, and its evidence id differs exactly when a witness does. On a smaller count the
//!   witnesses are verified too: under the key of each header's own round an object verifies with
//!   the verdict of the same pair signed by one key.
//!
//! The counts default to the numbers below, which keep a debug run short, and follow
//! `EVIDENCE_PF6_CASES`, `EVIDENCE_PF9_CASES` and `EVIDENCE_PF9_SIGNED_CASES` when they are set;
//! each run prints the count it used.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/signed.rs"]
mod signed;

use std::cmp::Ordering;

use heartwood_crypto::blocks::BlockHeader;
use heartwood_finality::evidence::{Evidence, OBJECT_LEN, SignedHeader};
use heartwood_finality::evidence_predicate::evidence_order;
use heartwood_primitives::{Address, AnyPublicKey};
use signed::{CHAIN, Fields, POLICY, Rng, drawn, key, signed, verifier_ready};

fn cases(variable: &str, default: usize) -> usize {
    std::env::var(variable)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Two drawn headers that are not the same header.
fn drawn_pair(rng: &mut Rng) -> (Fields, Fields) {
    loop {
        let (x, y) = (drawn(rng), drawn(rng));
        let same = (x.producer, x.height, x.mhpf, x.mhp, x.content)
            == (y.producer, y.height, y.mhpf, y.mhp, y.content);
        if !same {
            return (x, y);
        }
    }
}

#[test]
fn p_f6_an_object_reads_back_to_itself_and_has_one_encoding() {
    let count = cases("EVIDENCE_PF6_CASES", 48);
    let mut rng = Rng(0x0F6E_71DE);
    for case in 0..count {
        let (x, y) = drawn_pair(&mut rng);
        let signer = 50 + u8::try_from(case % 4).unwrap();
        let (sx, sy) = (signed(&x, signer), signed(&y, signer));
        let e = Evidence::new(sx.clone(), sy.clone()).unwrap();
        let bytes = e.encode();
        assert_eq!(bytes.len(), OBJECT_LEN, "case {case}");
        assert_eq!(Evidence::decode(&bytes).as_ref(), Ok(&e), "case {case}");
        let (read, rest) = Evidence::read(&bytes).unwrap();
        assert!(rest.is_empty() && read == e, "case {case}");
        let reversed = Evidence::new(sy, sx).unwrap();
        assert_eq!(reversed.encode(), bytes, "case {case}: one encoding");
        assert_eq!(
            evidence_order(&e.first().votes(), &e.second().votes()),
            Ordering::Less,
            "case {case}"
        );
        assert_eq!(Evidence::decode(&bytes).unwrap().encode(), bytes);
    }
    eprintln!("P-F6 (evidence): {count} cases");
}

/// A pool of drawn headers, each signed by the producer's key before the rotation and by its key
/// after it. The key of producer `p` is the seed `p` before and the seed `p + 100` after.
struct Pool {
    before: Vec<SignedHeader>,
    after: Vec<SignedHeader>,
}

fn pool(rng: &mut Rng, size: usize) -> Pool {
    let mut before = Vec::with_capacity(size);
    let mut after = Vec::with_capacity(size);
    while before.len() < size {
        let fields = drawn(rng);
        let x = signed(&fields, fields.producer);
        if before.iter().any(|b: &SignedHeader| b.bytes() == x.bytes()) {
            continue;
        }
        after.push(signed(&fields, fields.producer + 100));
        before.push(x);
    }
    Pool { before, after }
}

/// The key of the producer for a header when it rotated at `rotation`: the key before below that
/// height, the key after from it.
fn history(rotation: u32) -> impl Fn(&Address, &BlockHeader) -> Option<AnyPublicKey> {
    move |producer: &Address, header: &BlockHeader| {
        let p = producer.as_bytes()[0];
        Some(key(if header.height < rotation { p } else { p + 100 }))
    }
}

/// The key before the rotation for every header.
fn one_key(producer: &Address, _: &BlockHeader) -> Option<AnyPublicKey> {
    Some(key(producer.as_bytes()[0]))
}

#[test]
fn p_f9_the_verdict_and_the_pair_do_not_depend_on_the_key_that_signed() {
    let count = cases("EVIDENCE_PF9_CASES", 4_000);
    let signed_count = cases("EVIDENCE_PF9_SIGNED_CASES", 6);
    let size = if count > 100_000 { 1_024 } else { 96 };
    let mut rng = Rng(0x0F9_0F9);
    let pool = pool(&mut rng, size);
    let n = u32::try_from(size).unwrap();
    let mut verdicts = std::collections::BTreeMap::<String, usize>::new();
    // a draw of one header twice is drawn again and not counted: `case` counts judged pairs only
    let mut case = 0;
    while case < count {
        let (i, j) = (rng.below(n) as usize, rng.below(n) as usize);
        if i == j {
            continue;
        }
        // one key for both, then a rotation between the two, then the key after for both
        let one = Evidence::new(pool.before[i].clone(), pool.before[j].clone()).unwrap();
        let across = Evidence::new(pool.before[i].clone(), pool.after[j].clone()).unwrap();
        let after = Evidence::new(pool.after[i].clone(), pool.after[j].clone()).unwrap();
        let first = 2 + rng.below(60);
        let verdict = one.check_structure(first);
        for other in [&across, &after] {
            let again = Evidence::decode(&other.encode()).unwrap();
            assert_eq!(again.check_structure(first), verdict, "case {case}");
            assert_eq!(again.pair(), one.pair(), "case {case}");
            assert_ne!(again.id(&CHAIN), one.id(&CHAIN), "case {case}");
        }
        *verdicts.entry(format!("{verdict:?}")).or_default() += 1;
        case += 1;
    }
    // the count printed is the count judged
    assert_eq!(verdicts.values().sum::<usize>(), count);
    eprintln!(
        "P-F9 (structure and pair across a rotation): {count} cases over a pool of {size} headers, by verdict {verdicts:?}"
    );

    verifier_ready();
    let mut verified = 0;
    while verified < signed_count {
        let (i, j) = (rng.below(n) as usize, rng.below(n) as usize);
        let (hi, hj) = (
            pool.before[i].header().height,
            pool.before[j].header().height,
        );
        if i == j || hi == hj {
            continue;
        }
        // the rotation between the two heights: the lower header by the key before, the higher
        // by the key after
        let rotation = hi.max(hj);
        let (low, high) = if hi < hj { (i, j) } else { (j, i) };
        let one = Evidence::new(pool.before[low].clone(), pool.before[high].clone()).unwrap();
        let across = Evidence::new(pool.before[low].clone(), pool.after[high].clone()).unwrap();
        assert_eq!(
            across.verify(2, &CHAIN, &POLICY, &history(rotation)),
            one.verify(2, &CHAIN, &POLICY, &one_key),
            "signed case {verified}"
        );
        assert_eq!(
            across.check_witnesses(&CHAIN, &POLICY, &history(rotation)),
            Ok(())
        );
        verified += 1;
    }
    eprintln!("P-F9 (witnesses across a rotation): {signed_count} cases");
}
