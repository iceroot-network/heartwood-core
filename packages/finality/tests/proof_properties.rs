//! Property tests of the finality proof on signed chains (FIN plan section 6.3, level L1; group 4.3).
//!
//! - P-F6 (proof part), the codec: a proof and a trusted point read back to themselves and to their
//!   bytes. A proof is the production encoder's over an honest signed chain; a trusted point is the
//!   chain's own, and the successor point a verified proof returns.
//! - P-F8 (signed half), the proof against the full replay: for a chain drawn from a seed (four
//!   validators, up to three consensus-key updates, a target), the honest proof verifies and its
//!   finalizing height is the height at which the replay of every header from the trusted point
//!   makes the target final; the successor point it returns verifies the next proof, built from the
//!   same chain. (The abstract half, the reference's chains and edits, is `difftest finality compare
//!   proof`; the proofs a node serves are judged by `difftest finality proof-real`.)
//!
//! Every chain is made of legal blocks signed by the production signer, so a case costs one
//! signature per header: the cases per property default to 6 and follow `PROPTEST_CASES` when it
//! is set, with no upper cap: a run at the gate's count signs that many chains.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "support/signed.rs"]
mod signed;

#[path = "support/proof_chain.rs"]
mod proof_chain;

use heartwood_finality::proof::TrustedPoint;
use heartwood_finality::proof::codec::Proof;
use heartwood_finality::proof::verify::verify;
use proof_chain::{Chain, PARAMS};
use proptest::prelude::*;
use signed::{CHAIN, POLICY, verifier_ready};

fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// A small deterministic generator (SplitMix64) for the chain a case draws from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A drawn case: the chain, the target, the height of the first change and the finalizing height.
struct Case {
    chain: Chain,
    target: u32,
    from: u32,
    finalizing: u32,
    /// The heights of the updates the chain carries.
    updates: Vec<u32>,
}

/// The chain of a seed: heights 2 to `top` (40 to 64), up to three consensus-key updates of
/// distinct validators at drawn heights, and a target with room above it for finality.
fn draw(seed: u64) -> Case {
    verifier_ready();
    let mut rng = Rng(seed);
    let top = 40 + u32::try_from(rng.below(25)).expect("small");
    let mut validators = vec![1u8, 2, 3, 4];
    let mut updates = Vec::new();
    for _ in 0..rng.below(4) {
        let v =
            validators.remove(usize::try_from(rng.below(validators.len() as u64)).expect("small"));
        let at = 3 + u32::try_from(rng.below(u64::from(top - 3 - 18))).expect("small");
        updates.push((at, v, v + 50));
    }
    let chain = Chain::with(top, &updates);
    let target = 2 + u32::try_from(rng.below(u64::from(top - 2 - 16))).expect("small");
    let from = updates
        .iter()
        .map(|(at, _, _)| *at)
        .chain([target])
        .min()
        .expect("a height");
    let finalizing = chain.full_replay(target);
    assert!(
        finalizing > target,
        "seed {seed}: the target is final above itself"
    );
    Case {
        chain,
        target,
        from,
        finalizing,
        updates: updates.iter().map(|(at, _, _)| *at).collect(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases(6)))]

    /// A proof and a trusted point read back to themselves, and an accepted encoding is the
    /// encoder's: the decoder reads exactly what the encoder wrote.
    #[test]
    fn p_f6_a_proof_and_a_trusted_point_read_back_to_themselves(seed in any::<u64>()) {
        let case = draw(seed);
        let proof = case.chain.proof(case.target, case.from, case.finalizing);
        let bytes = proof.encode().expect("within the limits");
        let again = Proof::decode(&bytes).expect("an honest proof reads");
        prop_assert_eq!(&again, &proof);
        prop_assert_eq!(again.encode().expect("within the limits"), bytes);

        let point = &case.chain.point;
        let point_bytes = point.encode().expect("a valid point");
        let read = TrustedPoint::decode(&point_bytes, 4).expect("the point reads");
        prop_assert_eq!(&read, point);
        prop_assert_eq!(read.encode().expect("a valid point"), point_bytes);

        // the successor point a verified proof returns is a trusted point of the same form
        let top = case.chain.top();
        let long = case.chain.proof(case.target, case.from, top);
        if let Some(next) = case.chain.verify(point, &long, case.target, true).expect("verifies").successor {
            let next_bytes = next.encode().expect("a valid point");
            let read = TrustedPoint::decode(&next_bytes, 4).expect("the successor reads");
            prop_assert_eq!(&read, &next);
            prop_assert_eq!(read.encode().expect("a valid point"), next_bytes);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases(6)))]

    /// The honest proof of a drawn chain verifies at the height the full replay finalizes the
    /// target, with and without the extension, and the successor point verifies the next proof.
    #[test]
    fn p_f8_an_honest_proof_of_a_signed_chain_equals_the_full_replay(seed in any::<u64>()) {
        let case = draw(seed);
        let chain = &case.chain;
        let proof = chain.proof(case.target, case.from, case.finalizing);
        let verified = chain
            .verify(&chain.point, &proof, case.target, false)
            .expect("the honest proof verifies");
        prop_assert_eq!(verified.finalizing_height, case.finalizing);
        prop_assert!(verified.successor.is_none());

        // asked with the extension, the finalizing height is the same
        let long = chain.proof(case.target, case.from, chain.top());
        let extended = chain
            .verify(&chain.point, &long, case.target, true)
            .expect("the extended proof verifies");
        prop_assert_eq!(extended.finalizing_height, case.finalizing);

        // the successor point, when the proof gives one, is the state at the target: it verifies
        // the proof of a later target of the same chain, to the later target's full replay
        if let Some(next) = extended.successor {
            prop_assert_eq!((next.height, next.block_id), (case.target, chain.entry(case.target).header.id()));
            let later = case.target + 6;
            if later + 14 <= chain.top() {
                let f = chain.full_replay(later);
                let from = case.updates.iter().copied().filter(|at| *at > case.target).chain([later]).min().expect("a height");
                let mut again = chain.proof(later, from, f);
                again.trusted_height = next.height;
                again.trusted_id = next.block_id;
                let got = verify(
                    &again.encode().expect("within the limits"),
                    &next,
                    &CHAIN,
                    &PARAMS,
                    chain.target(later),
                    &POLICY,
                    false,
                );
                prop_assert_eq!(got.map(|v| v.finalizing_height).ok(), Some(f));
            }
        }
    }
}
