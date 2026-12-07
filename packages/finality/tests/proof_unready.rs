//! A verifier that has not passed its self-test does not judge a proof: this binary never runs the
//! self-test, so the signature verifier answers `Unavailable`, and the proof verifier answers
//! `verifier_unavailable`, never an acceptance and never a refusal about the proof.

use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BlockWitness, HEADER_VERSION_1, genesis_economics_hash, header_id,
    validator_set_hash,
};
use heartwood_crypto::transactions::address_of_key;
use heartwood_finality::Params;
use heartwood_finality::evidence::SignedHeader;
use heartwood_finality::proof::codec::{Entry, Proof};
use heartwood_finality::proof::verify::{ProofParams, Target, verify};
use heartwood_finality::proof::{Record, RefusalCode, TrustedPoint, TrustedSeat};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling};
use heartwood_primitives::{
    Address, AnySecretKey, ChainIdentity, Hrp, KeyId, SigningContext, SigningMessage, SigningTag,
    sign,
};
use zeroize::Zeroizing;

const CHAIN: ChainIdentity = ChainIdentity {
    chain_id: 27_668,
    genesis_hash: [7; 32],
    hrp: Hrp::Tice,
};

#[test]
fn a_verifier_that_has_not_passed_its_self_test_does_not_judge_a_proof() {
    let seed = |n: u8| MlDsaSeed::from_bytes(Zeroizing::new([n; 32]));
    let account = |n: u8| Address::from_bytes(address_of_key(&seed(n + 100).public_key()));
    let params = ProofParams {
        finality: Params::scaled(4),
        block_time: 8,
    };
    let seats: Vec<TrustedSeat> = {
        let mut s: Vec<TrustedSeat> = (1..=4)
            .map(|n| TrustedSeat {
                account: account(n),
                consensus_key: seed(n).public_key().key_id(),
                record: Record::Unrecorded,
            })
            .collect();
        s.sort_by_key(|x| x.account);
        s
    };
    let pairs: Vec<(Address, KeyId)> = seats.iter().map(|s| (s.account, s.consensus_key)).collect();
    let set_hash = validator_set_hash(CHAIN.chain_id, &CHAIN.genesis_hash, 0, &pairs);
    let point = TrustedPoint {
        chain_id: CHAIN.chain_id,
        genesis_hash: CHAIN.genesis_hash,
        height: 1,
        round: 1,
        block_id: BlockId::from_bytes([0xb1; 32]),
        set_hash,
        sequence: 0,
        records_from: 1,
        seats: seats.clone(),
        pending: vec![],
        election: None,
    };
    // one legal signed header above the trusted block, by the first seat
    let n = (1..=4u8)
        .find(|n| account(*n) == seats[0].account)
        .expect("a seat");
    let header = BlockHeader {
        version: HEADER_VERSION_1,
        timestamp: 40,
        height: 2,
        previous_block: [0xb1; 32],
        number_of_transactions: 0,
        total_fee: 0,
        reward: 0,
        payload_length: 0,
        payload_root: [0; 32],
        witness_root: [0x22; 32],
        economics_hash: genesis_economics_hash(),
        producer: *seats[0].account.as_bytes(),
        max_height_previously_forged: 0,
        max_height_prevoted: 0,
        validator_set_hash: set_hash,
    };
    let id = header_id(&header).expect("version 1");
    let message = SigningMessage::new(
        SigningTag::Block,
        &CHAIN,
        SigningContext::Chain,
        id.as_bytes(),
    );
    let signature = sign(&AnySecretKey::MlDsa65(seed(n)), &message).expect("signs");
    let entry = Entry {
        header: SignedHeader::new(&header, &BlockWitness::Signature(signature)).expect("signed"),
        events: vec![],
    };
    let proof = Proof {
        chain_id: CHAIN.chain_id,
        genesis_hash: CHAIN.genesis_hash,
        trusted_height: 1,
        trusted_id: point.block_id,
        target_height: 2,
        target_id: entry.header.id(),
        keys: vec![seed(n).public_key()],
        segments: vec![vec![entry.clone()]],
    };
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };
    let target = Target {
        height: 2,
        id: entry.header.id(),
    };
    let verdict = verify(
        &proof.encode().expect("within the limits"),
        &point,
        &CHAIN,
        &params,
        target,
        &policy,
        false,
    );
    assert_eq!(
        verdict.map_err(|e| e.code),
        Err(RefusalCode::VerifierUnavailable)
    );
}
