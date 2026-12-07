//! The evidence object of docs/finality.md section 9.1 on legal signed headers: the codec's round
//! trip and its one encoding per pair, the structure of the three kinds, the witness check under
//! keys the test supplies, and the encoder's refusals of plain values.
//!
//! The decoder's refusals of bytes are replayed from the reference's stored records
//! (`tests/vectors.rs`); a refusal that would need bytes changed by hand is not written here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/signed.rs"]
mod signed;

use heartwood_crypto::blocks::{BlockHeader, BlockWitness};
use heartwood_finality::Contradiction;
use heartwood_finality::evidence::{
    BuildError, Evidence, OBJECT_LEN, Side, SignedHeader, VerifyError, WitnessError,
};
use heartwood_primitives::hash::sha256;
use heartwood_primitives::{Address, AnyPublicKey};
use signed::{CHAIN, Fields, POLICY, double_sign, key, object, signed, verifier_ready};

/// The keys of a validator that signs every header with the seed `n`.
fn one_key(n: u8) -> impl Fn(&Address, &BlockHeader) -> Option<AnyPublicKey> {
    move |_: &Address, _: &BlockHeader| Some(key(n))
}

#[test]
fn an_object_reads_back_to_itself_and_has_one_encoding() {
    let (x, y) = double_sign(9, 120, 119, 100);
    let sx = signed(&x, 9);
    let sy = signed(&y, 9);
    let e = Evidence::new(sx.clone(), sy.clone()).unwrap();
    let bytes = e.encode();
    assert_eq!(bytes.len(), OBJECT_LEN);
    assert_eq!(Evidence::decode(&bytes), Ok(e.clone()));
    let (read, rest) = Evidence::read(&bytes).unwrap();
    assert_eq!((read, rest), (e.clone(), &[][..]));
    // either order of the arguments gives the same object and the same bytes
    let reversed = Evidence::new(sy, sx).unwrap();
    assert_eq!(reversed, e);
    assert_eq!(reversed.encode(), bytes);
    // the first is the lower in the order of section 8
    assert!(e.first().id().as_bytes() < e.second().id().as_bytes());
    assert_eq!(e.pair(), (e.first().id(), e.second().id()));
    // each header reads back as its header and its witness as the signer wrote it
    assert_eq!(e.first().bytes().len(), 249);
    assert_eq!(e.first().witness().len(), 3_312);
    assert_eq!(e.first().witness()[..3], [0x02, 0xed, 0x0c]);
}

/// The evidence id is `TH("heartwood/evidence/v1", u64 chain_id || genesis_hash || bytes)`.
#[test]
fn the_id_is_the_tagged_hash_of_the_chain_and_the_bytes() {
    let (x, y) = double_sign(9, 50, 49, 30);
    let e = object(&x, &y, 9);
    let tag = b"heartwood/evidence/v1";
    let mut preimage = vec![u8::try_from(tag.len()).unwrap()];
    preimage.extend_from_slice(tag);
    preimage.extend_from_slice(&CHAIN.chain_id.to_le_bytes());
    preimage.extend_from_slice(&CHAIN.genesis_hash);
    preimage.extend_from_slice(&e.encode());
    assert_eq!(e.id(&CHAIN), sha256(&preimage));
}

/// The three kinds from legal pairs: a double sign at one height, a second header whose previous
/// forged height is below the first's height, and a second header whose prevoted height is lower.
#[test]
fn the_structure_names_the_kind_of_each_legal_pair() {
    let (x, y) = double_sign(9, 100, 40, 20);
    let cases = [
        (x, y, Contradiction::DoubleForge),
        (
            Fields {
                producer: 9,
                height: 50,
                mhpf: 10,
                mhp: 5,
                content: 1,
            },
            Fields {
                producer: 9,
                height: 70,
                mhpf: 49,
                mhp: 6,
                content: 1,
            },
            Contradiction::OverlappingVotes,
        ),
        (
            Fields {
                producer: 9,
                height: 50,
                mhpf: 10,
                mhp: 8,
                content: 1,
            },
            Fields {
                producer: 9,
                height: 70,
                mhpf: 50,
                mhp: 7,
                content: 1,
            },
            Contradiction::PrevotedDecreased,
        ),
    ];
    verifier_ready();
    for (a, b, kind) in cases {
        let e = object(&a, &b, 9);
        assert_eq!(e.check_structure(2), Ok(kind));
        assert_eq!(e.verify(2, &CHAIN, &POLICY, &one_key(9)), Ok(kind));
        // the decoded object judges the same
        let again = Evidence::decode(&e.encode()).unwrap();
        assert_eq!(again.verify(2, &CHAIN, &POLICY, &one_key(9)), Ok(kind));
    }
}

#[test]
fn the_witnesses_verify_under_the_signers_key() {
    verifier_ready();
    let (x, y) = double_sign(9, 300, 299, 250);
    let e = object(&x, &y, 9);
    assert_eq!(e.check_witnesses(&CHAIN, &POLICY, &one_key(9)), Ok(()));
}

/// A valid key of another validator: the witnesses are not its signatures.
#[test]
fn another_legal_key_is_refused() {
    verifier_ready();
    let (x, y) = double_sign(9, 300, 299, 250);
    let e = object(&x, &y, 9);
    assert_eq!(
        e.check_witnesses(&CHAIN, &POLICY, &one_key(10)),
        Err(WitnessError::Rejected(Side::A))
    );
    assert!(matches!(
        e.verify(2, &CHAIN, &POLICY, &one_key(10)),
        Err(VerifyError::Witness(WitnessError::Rejected(Side::A)))
    ));
}

/// A validator rotated its key between two heights: each header verifies under the key of its
/// own round, and a key of another round is refused.
#[test]
fn each_header_is_judged_under_the_key_of_its_round() {
    verifier_ready();
    // key 21 below height 200, key 22 from it; header A at 150 by key 21, B at 250 by key 22
    let a = Fields {
        producer: 9,
        height: 150,
        mhpf: 140,
        mhp: 120,
        content: 1,
    };
    let b = Fields {
        producer: 9,
        height: 250,
        mhpf: 145,
        mhp: 200,
        content: 1,
    };
    let e = Evidence::new(signed(&a, 21), signed(&b, 22)).unwrap();
    assert_eq!(e.first().header().height, 150);
    let history = |_: &Address, h: &BlockHeader| Some(key(if h.height < 200 { 21 } else { 22 }));
    assert_eq!(
        e.verify(2, &CHAIN, &POLICY, &history),
        Ok(Contradiction::OverlappingVotes)
    );
    // the key of the other round for each header
    let swapped = |_: &Address, h: &BlockHeader| Some(key(if h.height < 200 { 22 } else { 21 }));
    assert_eq!(
        e.check_witnesses(&CHAIN, &POLICY, &swapped),
        Err(WitnessError::Rejected(Side::A))
    );
    // the first key for both: header B was not signed by it
    assert_eq!(
        e.check_witnesses(&CHAIN, &POLICY, &one_key(21)),
        Err(WitnessError::Rejected(Side::B))
    );
    // no key known for the second header
    let partial = |_: &Address, h: &BlockHeader| (h.height < 200).then(|| key(21));
    assert_eq!(
        e.check_witnesses(&CHAIN, &POLICY, &partial),
        Err(WitnessError::NoKey(Side::B))
    );
}

/// The keys are asked for the header's producer.
#[test]
fn the_keys_are_asked_for_the_producer_of_each_header() {
    verifier_ready();
    let (x, y) = double_sign(9, 80, 79, 60);
    let e = object(&x, &y, 9);
    let by_account =
        |v: &Address, _: &BlockHeader| (*v == Address::from_bytes([9; 32])).then(|| key(9));
    assert_eq!(e.check_witnesses(&CHAIN, &POLICY, &by_account), Ok(()));
    let none = |_: &Address, _: &BlockHeader| None;
    assert_eq!(
        e.check_witnesses(&CHAIN, &POLICY, &none),
        Err(WitnessError::NoKey(Side::A))
    );
}

/// The encoder's refusals of plain values: the same signed header twice, and the genesis
/// block's witness, which holds no signature.
#[test]
fn the_encoder_refuses_one_header_twice_and_a_witness_without_a_signature() {
    let (x, _) = double_sign(9, 40, 39, 30);
    let sx = signed(&x, 9);
    assert_eq!(Evidence::new(sx.clone(), sx), Err(BuildError::Identical));
    assert_eq!(
        SignedHeader::new(&signed::header(&x), &BlockWitness::Genesis),
        Err(BuildError::NotSigned)
    );
}
