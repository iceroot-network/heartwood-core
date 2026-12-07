//! Finality proofs of signed chains: headers of version 1 made from plain field values by the
//! production header type and encoder and signed by the production signer, consensus-key updates and
//! account-record changes made by the production transaction builder and signed under the account's
//! record by the production signer, each shown with its path in the payload root, and proofs written
//! by the production encoder. Every block is a legal block; a refused proof here is one whose plain
//! values break a rule (another trusted point, another target, another chain, a key nobody reads, a
//! dictionary without a key the replay needs, a segment that stops before finality, a trusted point
//! of the caller with another table or of a shape no verifier starts from).

#[path = "support/signed.rs"]
mod signed;

use std::collections::BTreeMap;

use heartwood_crypto::blocks::merkle::{inclusion_proof, payload_root};
use heartwood_crypto::blocks::{
    BLOCK_WITNESS_LEN, BlockHeader, BlockId, BlockWitness, HEADER_V1_LEN, HEADER_VERSION_1,
    genesis_economics_hash, header_id, validator_set_hash,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::signer::MemberKey;
use heartwood_crypto::transactions::types::{Operation, RotateTarget};
use heartwood_crypto::transactions::{Transaction, TxRules, UnsignedTransaction, address_of_key};
use heartwood_finality::Params;
use heartwood_finality::evidence::SignedHeader;
use heartwood_finality::proof::codec::{Entry, Event, Proof, TxRef};
use heartwood_finality::proof::verify::{ProofParams, Target, Verified, verify};
use heartwood_finality::proof::{Cause, Record, Refusal, RefusalCode, TrustedPoint, TrustedSeat};
use heartwood_primitives::{
    Address, Amount, AnyPublicKey, AnySecretKey, ChainIdentity, KeyId, KeyRole, SigningContext,
    SigningMessage, SigningScope, SigningTag, sign,
};
use signed::{CHAIN, POLICY, key, seed, verifier_ready};

const PARAMS: ProofParams = ProofParams {
    finality: Params::scaled(4),
    block_time: 8,
};

const SCOPE: SigningScope = SigningScope {
    chain: CHAIN,
    context: SigningContext::Chain,
};

fn timestamp(height: u32) -> u32 {
    8 * (height + 3)
}

fn round(height: u32) -> u32 {
    PARAMS.round_of(timestamp(height))
}

fn secret(n: u8) -> AnySecretKey {
    AnySecretKey::MlDsa65(seed(n))
}

/// The account of validator `v`: the address of its first account key, the seed `v + 100`.
fn account(v: u8) -> Address {
    Address::from_bytes(address_of_key(&key(v + 100)))
}

/// A change one block carries for a validator.
#[derive(Debug, Clone, Copy)]
enum Change {
    /// A `VALIDATOR_UPDATE` of its consensus key to the seed `n`.
    Rotation(u8),
    /// A `KEY_ROTATE` of its account key to the seed `n`.
    AccountKey(u8),
    /// A `SECOND_KEY_REGISTER` of the seed `n`.
    SecondKey(u8),
    /// A `MULTISIG_REGISTER` of 2 of the seeds `n`, `n + 1` and `n + 2`.
    Multisig(u8),
}

/// The signers of an account record, by seed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Signers {
    Key(u8),
    KeyAndSecond(u8, u8),
    Multisig(u8, Vec<u8>),
}

impl Signers {
    fn record(&self) -> Record {
        match self {
            Signers::Key(k) => Record::Key(key(*k).key_id()),
            Signers::KeyAndSecond(k, s) => Record::KeyAndSecond(key(*k).key_id(), key(*s).key_id()),
            Signers::Multisig(t, members) => Record::Multisig {
                threshold: *t,
                members: members.iter().map(|m| key(*m).key_id()).collect(),
            },
        }
    }

    /// The keys a verifier reads to judge a transaction under the record.
    fn keys(&self) -> Vec<AnyPublicKey> {
        match self {
            Signers::Key(k) => vec![key(*k)],
            Signers::KeyAndSecond(k, s) => vec![key(*k), key(*s)],
            Signers::Multisig(_, members) => members.iter().map(|m| key(*m)).collect(),
        }
    }

    /// `unsigned` signed by the record's signers: the account key, both keys, or the first
    /// threshold members.
    fn sign(
        &self,
        builder: &Builder<'_>,
        unsigned: &UnsignedTransaction<Operation>,
    ) -> Transaction<Operation> {
        let secrets: Vec<(u8, AnySecretKey)> = match self {
            Signers::Key(k) => vec![(0, secret(*k))],
            Signers::KeyAndSecond(k, s) => vec![(0, secret(*k)), (1, secret(*s))],
            Signers::Multisig(t, members) => (0..*t)
                .map(|i| (i, secret(members[usize::from(i)])))
                .collect(),
        };
        let keys: Vec<MemberKey<'_>> = secrets
            .iter()
            .map(|(member, secret)| MemberKey {
                member: *member,
                secret,
            })
            .collect();
        builder.sign(unsigned, &keys).expect("signed")
    }
}

/// A signed chain of four validators above a trusted block at height 1.
struct Chain {
    point: TrustedPoint,
    entries: Vec<Entry>,
    /// The consensus seed each header was signed with, by height.
    signer: BTreeMap<u32, u8>,
    /// The keys the verifier reads to judge the transactions of a block, by height.
    needs: BTreeMap<u32, Vec<AnyPublicKey>>,
}

impl Chain {
    /// Heights 2 to `top`; with `rotation`, the validator `v` updates its consensus key to the seed
    /// `v + 50` in the block at height `at` (its account key signs the update).
    fn build(top: u32, rotation: Option<(u32, u8)>) -> Chain {
        let changes: Vec<(u32, u8, Change)> = rotation
            .map(|(at, v)| (at, v, Change::Rotation(v + 50)))
            .into_iter()
            .collect();
        Chain::with(top, &changes)
    }

    /// Heights 2 to `top`, the block at height `h` carrying the changes `(h, v, change)` of
    /// `changes` in their order, each made by the validator `v` under its record at that point.
    fn with(top: u32, changes: &[(u32, u8, Change)]) -> Chain {
        let mut table: BTreeMap<Address, u8> = (1..=4).map(|n| (account(n), n)).collect();
        let order: Vec<Address> = table.keys().copied().collect();
        let hash = |t: &BTreeMap<Address, u8>| {
            let seats: Vec<(Address, KeyId)> =
                t.iter().map(|(a, n)| (*a, key(*n).key_id())).collect();
            validator_set_hash(CHAIN.chain_id, &CHAIN.genesis_hash, 0, &seats)
        };
        let point = TrustedPoint {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            height: 1,
            round: round(1),
            block_id: BlockId::from_bytes([0xb1; 32]),
            set_hash: hash(&table),
            sequence: 0,
            records_from: 1,
            seats: table
                .iter()
                .map(|(a, n)| TrustedSeat {
                    account: *a,
                    consensus_key: key(*n).key_id(),
                    record: Record::Key(key(*n + 100).key_id()),
                })
                .collect(),
            pending: vec![],
            election: None,
        };
        let mut records: BTreeMap<u8, Signers> =
            (1..=4).map(|v| (v, Signers::Key(v + 100))).collect();
        let mut nonces: BTreeMap<u8, u64> = (1..=4).map(|v| (v, 2)).collect();
        let rules = TxRules::default();
        let mut entries = Vec::new();
        let mut signer = BTreeMap::new();
        let mut needs: BTreeMap<u32, Vec<AnyPublicKey>> = BTreeMap::new();
        let mut prev = point.block_id;
        let mut own: BTreeMap<Address, u32> = BTreeMap::new();
        let mut pending: Vec<(u32, Address, u8)> = Vec::new();
        for height in 2..=top {
            let rnd = round(height);
            for (_, a, n) in pending.iter().filter(|(effect, _, _)| *effect <= rnd) {
                table.insert(*a, *n);
            }
            pending.retain(|(effect, _, _)| *effect > rnd);
            let producer = order[height as usize % order.len()];
            let mut txs: Vec<(Transaction<Operation>, bool)> = Vec::new();
            for (_, v, change) in changes.iter().filter(|(at, _, _)| *at == height) {
                let nonce = nonces.get_mut(v).expect("a validator");
                let builder = Builder::new(account(*v), *nonce, Amount::ZERO, &SCOPE, &rules);
                *nonce += 1;
                let before = records[v].clone();
                needs.entry(height).or_default().extend(before.keys());
                let unsigned = match *change {
                    Change::Rotation(n) => builder.validator_update(
                        KeyRole::Consensus,
                        builder
                            .prove(KeyRole::Consensus, &secret(n))
                            .expect("a proof"),
                    ),
                    Change::AccountKey(n) => builder.key_rotate(
                        RotateTarget::Account,
                        builder
                            .prove(KeyRole::Account, &secret(n))
                            .expect("a proof"),
                    ),
                    Change::SecondKey(n) => builder.second_key_register(
                        builder.prove(KeyRole::Second, &secret(n)).expect("a proof"),
                    ),
                    Change::Multisig(n) => {
                        builder.multisig_register(2, &[key(n), key(n + 1), key(n + 2)])
                    }
                }
                .expect("a transaction");
                txs.push((
                    before.sign(&builder, &unsigned),
                    matches!(change, Change::Rotation(_)),
                ));
                let after = match (*change, before) {
                    (Change::Rotation(n), before) => {
                        let last_of_round = round(height + 1) > rnd;
                        pending.push((rnd + if last_of_round { 2 } else { 1 }, account(*v), n));
                        before
                    }
                    (Change::AccountKey(n), Signers::Key(_)) => Signers::Key(n),
                    (Change::AccountKey(n), Signers::KeyAndSecond(_, s)) => {
                        Signers::KeyAndSecond(n, s)
                    }
                    (Change::SecondKey(n), Signers::Key(k)) => Signers::KeyAndSecond(k, n),
                    (Change::Multisig(n), _) => Signers::Multisig(2, vec![n, n + 1, n + 2]),
                    (change, before) => panic!("{change:?} is not a change of {before:?}"),
                };
                records.insert(*v, after);
            }
            let ids: Vec<[u8; 32]> = txs.iter().map(|(tx, _)| tx.id().0).collect();
            let root = if ids.is_empty() {
                [0u8; 32]
            } else {
                payload_root(&ids)
            };
            let events: Vec<Event> = txs
                .into_iter()
                .enumerate()
                .map(|(i, (transaction, rotation))| {
                    let shown = TxRef {
                        path: inclusion_proof(&ids, i).expect("in range"),
                        transaction,
                    };
                    if rotation {
                        Event::Rotation(shown)
                    } else {
                        Event::Record(shown)
                    }
                })
                .collect();
            let header = BlockHeader {
                version: HEADER_VERSION_1,
                timestamp: timestamp(height),
                height,
                previous_block: *prev.as_bytes(),
                number_of_transactions: u32::try_from(events.len()).expect("small"),
                total_fee: 0,
                reward: 0,
                payload_length: 0,
                payload_root: root,
                witness_root: [0x22; 32],
                economics_hash: genesis_economics_hash(),
                producer: *producer.as_bytes(),
                max_height_previously_forged: own.get(&producer).copied().unwrap_or(0),
                max_height_prevoted: 0,
                validator_set_hash: hash(&table),
            };
            let n = table[&producer];
            let id = header_id(&header).expect("version 1");
            let message = SigningMessage::new(
                SigningTag::Block,
                &CHAIN,
                SigningContext::Chain,
                id.as_bytes(),
            );
            let signature = sign(&secret(n), &message).expect("signs");
            let header = SignedHeader::new(&header, &BlockWitness::Signature(signature))
                .expect("a signed header");
            prev = header.id();
            own.insert(producer, height);
            signer.insert(height, n);
            entries.push(Entry { header, events });
        }
        Chain {
            point,
            entries,
            signer,
            needs,
        }
    }

    fn entry(&self, height: u32) -> &Entry {
        &self.entries[(height - 2) as usize]
    }

    fn target(&self, height: u32) -> Target {
        Target {
            height,
            id: self.entry(height).header.id(),
        }
    }

    /// The proof of `target` with one segment of the heights `from..=to`, carrying the keys its
    /// headers and events read.
    fn proof(&self, target: u32, from: u32, to: u32) -> Proof {
        self.segments(target, &[(from, to)], true)
    }

    /// The proof of `target` with the segments `ranges`, carrying the producers' keys and, with
    /// `account_keys`, the keys the transactions' records read.
    fn segments(&self, target: u32, ranges: &[(u32, u32)], account_keys: bool) -> Proof {
        let mut keys: Vec<AnyPublicKey> = Vec::new();
        let mut segments = Vec::new();
        for (from, to) in ranges {
            segments.push((*from..=*to).map(|h| self.entry(h).clone()).collect());
            for h in *from..=*to {
                keys.push(key(self.signer[&h]));
                if account_keys {
                    keys.extend(self.needs.get(&h).into_iter().flatten().cloned());
                }
            }
        }
        keys.sort_by_key(AnyPublicKey::key_id);
        keys.dedup();
        Proof {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            trusted_height: self.point.height,
            trusted_id: self.point.block_id,
            target_height: target,
            target_id: self.entry(target).header.id(),
            keys,
            segments,
        }
    }

    fn verify(&self, proof: &Proof, target: u32, successor: bool) -> Result<Verified, Refusal> {
        self.verify_from(&self.point, proof, target, successor)
    }

    fn verify_from(
        &self,
        point: &TrustedPoint,
        proof: &Proof,
        target: u32,
        successor: bool,
    ) -> Result<Verified, Refusal> {
        verify(
            &proof.encode().expect("within the limits"),
            point,
            &CHAIN,
            &PARAMS,
            self.target(target),
            &POLICY,
            successor,
        )
    }

    /// The finalizing height of `target` by the replay of every header from height 2.
    fn full_replay(&self, target: u32) -> u32 {
        let top = self.entries.len() as u32 + 1;
        self.verify(&self.proof(target, 2, top), target, false)
            .expect("the whole chain verifies")
            .finalizing_height
    }

    /// The trusted point with the record of validator `v` replaced by `record`.
    fn point_with(&self, v: u8, record: Record) -> TrustedPoint {
        let mut point = self.point.clone();
        for seat in &mut point.seats {
            if seat.account == account(v) {
                seat.record = record.clone();
            }
        }
        point
    }
}

fn code(r: Result<Verified, Refusal>) -> Result<u32, RefusalCode> {
    r.map(|v| v.finalizing_height).map_err(|e| e.code)
}

#[test]
fn an_honest_proof_with_no_change_verifies_and_equals_the_full_replay() {
    verifier_ready();
    let chain = Chain::build(40, None);
    for target in [6, 13, 20] {
        let f = chain.full_replay(target);
        assert!(f > target, "the target is final above itself");
        assert_eq!(
            code(chain.verify(&chain.proof(target, target, f), target, false)),
            Ok(f)
        );
    }
}

#[test]
fn an_honest_proof_across_a_rotation_verifies_and_equals_the_full_replay() {
    verifier_ready();
    // a block in the middle of its round and one that is the last of its round
    for at in [9, 12] {
        let chain = Chain::build(48, Some((at, 2)));
        let target = at + 9;
        let f = chain.full_replay(target);
        assert_eq!(
            code(chain.verify(&chain.proof(target, at, f), target, false)),
            Ok(f),
            "the update at {at} shown in a segment that runs on to the target"
        );
    }
}

#[test]
fn a_rotation_left_out_is_refused_by_the_set_hash() {
    verifier_ready();
    let chain = Chain::build(48, Some((9, 2)));
    let target = 18;
    let f = chain.full_replay(target);
    assert_eq!(
        code(chain.verify(&chain.proof(target, target, f), target, false)),
        Err(RefusalCode::SetHashMismatch)
    );
}

#[test]
fn a_successor_proof_returns_the_point_at_the_target_and_it_verifies_the_next_proof() {
    verifier_ready();
    let chain = Chain::build(60, None);
    let target = 10;
    let next = chain
        .verify(&chain.proof(target, target, 60), target, true)
        .expect("verifies")
        .successor
        .expect("a successor");
    assert_eq!(
        (next.height, next.block_id, next.round),
        (
            target,
            chain.entry(target).header.id(),
            PARAMS.round_of(timestamp(target))
        )
    );
    assert_eq!(next.seats, chain.point.seats);
    let bytes = next.encode().expect("a valid point");
    assert_eq!(TrustedPoint::decode(&bytes, 4), Ok(next.clone()));
    let later = 30;
    let f = chain.full_replay(later);
    let mut proof = chain.proof(later, later, f);
    proof.trusted_height = next.height;
    proof.trusted_id = next.block_id;
    let verified = verify(
        &proof.encode().expect("within the limits"),
        &next,
        &CHAIN,
        &PARAMS,
        chain.target(later),
        &POLICY,
        false,
    );
    assert_eq!(code(verified), Ok(f));
}

#[test]
fn a_proof_without_the_extension_returns_no_successor() {
    verifier_ready();
    let chain = Chain::build(40, None);
    let target = 10;
    let f = chain.full_replay(target);
    let verified = chain
        .verify(&chain.proof(target, target, f), target, true)
        .expect("verifies");
    assert_eq!(verified.successor, None);
}

#[test]
fn a_proof_for_another_trusted_point_is_trust_mismatch() {
    verifier_ready();
    let chain = Chain::build(30, None);
    let f = chain.full_replay(8);
    let mut proof = chain.proof(8, 8, f);
    proof.trusted_id = BlockId::from_bytes([0xb2; 32]);
    assert_eq!(
        code(chain.verify(&proof, 8, false)),
        Err(RefusalCode::TrustMismatch)
    );
}

#[test]
fn another_target_id_is_target_id() {
    verifier_ready();
    let chain = Chain::build(30, None);
    let f = chain.full_replay(8);
    let proof = chain.proof(8, 8, f);
    let other = Target {
        height: 8,
        id: chain.entry(9).header.id(),
    };
    let verdict = verify(
        &proof.encode().expect("within the limits"),
        &chain.point,
        &CHAIN,
        &PARAMS,
        other,
        &POLICY,
        false,
    );
    assert_eq!(code(verdict), Err(RefusalCode::TargetId));
}

#[test]
fn another_chain_identity_and_another_genesis_hash_are_binding() {
    verifier_ready();
    let chain = Chain::build(30, None);
    let f = chain.full_replay(8);
    let bytes = chain.proof(8, 8, f).encode().expect("within the limits");
    for other in [
        ChainIdentity {
            chain_id: CHAIN.chain_id + 1,
            ..CHAIN
        },
        ChainIdentity {
            genesis_hash: [8; 32],
            ..CHAIN
        },
    ] {
        let mut point = chain.point.clone();
        point.chain_id = other.chain_id;
        point.genesis_hash = other.genesis_hash;
        point.set_hash = point.table_hash();
        let verdict = verify(
            &bytes,
            &point,
            &other,
            &PARAMS,
            chain.target(8),
            &POLICY,
            false,
        );
        assert_eq!(
            code(verdict),
            Err(RefusalCode::Binding),
            "the proof's own binding"
        );
    }
}

#[test]
fn a_trusted_point_of_another_chain_is_binding() {
    verifier_ready();
    let chain = Chain::build(30, None);
    let f = chain.full_replay(8);
    let mut point = chain.point.clone();
    point.genesis_hash = [8; 32];
    point.set_hash = point.table_hash();
    let verdict = verify(
        &chain.proof(8, 8, f).encode().expect("within the limits"),
        &point,
        &CHAIN,
        &PARAMS,
        chain.target(8),
        &POLICY,
        false,
    );
    assert_eq!(code(verdict), Err(RefusalCode::Binding));
}

#[test]
fn a_dictionary_key_nobody_reads_is_key_unreferenced() {
    verifier_ready();
    let chain = Chain::build(30, None);
    let f = chain.full_replay(8);
    let mut proof = chain.proof(8, 8, f);
    proof.keys.push(seed(9).public_key());
    proof.keys.sort_by_key(AnyPublicKey::key_id);
    assert_eq!(
        code(chain.verify(&proof, 8, false)),
        Err(RefusalCode::KeyUnreferenced)
    );
}

#[test]
fn a_segment_that_stops_before_the_finalizing_header_is_target_not_final() {
    verifier_ready();
    let chain = Chain::build(30, None);
    let f = chain.full_replay(8);
    assert_eq!(
        code(chain.verify(&chain.proof(8, 8, f - 1), 8, false)),
        Err(RefusalCode::TargetNotFinal)
    );
}

#[test]
fn a_trusted_point_with_another_table_is_set_hash_mismatch() {
    verifier_ready();
    let chain = Chain::build(30, None);
    let f = chain.full_replay(8);
    let mut point = chain.point.clone();
    point.seats[0].consensus_key = seed(9).public_key().key_id();
    point.set_hash = point.table_hash();
    let verdict = verify(
        &chain.proof(8, 8, f).encode().expect("within the limits"),
        &point,
        &CHAIN,
        &PARAMS,
        chain.target(8),
        &POLICY,
        false,
    );
    assert_eq!(code(verdict), Err(RefusalCode::SetHashMismatch));
}

/// Four seats, threshold 3, producers in turn, each `MHPF` its own last height: a cold tally
/// anchored below the target `t` sees its prevotes at `t`, `t + 1`, `t + 2` and its precommits at
/// `t + 3`, `t + 4`, `t + 5`, so `t` is final at `t + 5` and not at `t + 4`. A segment that starts
/// right above the trusted block names that block.
#[test]
fn a_target_is_final_five_headers_above_it_and_follows_the_trusted_block() {
    verifier_ready();
    let chain = Chain::build(40, None);
    for t in [2u32, 3, 6, 13, 20] {
        assert_eq!(
            code(chain.verify(&chain.proof(t, t, t + 5), t, false)),
            Ok(t + 5),
            "target {t}"
        );
        assert_eq!(
            code(chain.verify(&chain.proof(t, t, t + 4), t, false)),
            Err(RefusalCode::TargetNotFinal),
            "target {t} one header short"
        );
    }
    let mut point = chain.point.clone();
    point.block_id = BlockId::from_bytes([0xb3; 32]);
    let mut proof = chain.proof(2, 2, 7);
    proof.trusted_id = point.block_id;
    let refused = chain
        .verify_from(&point, &proof, 2, false)
        .expect_err("another trusted block");
    assert_eq!(
        (refused.code, refused.segment, refused.header),
        (RefusalCode::Link, Some(0), Some(0))
    );
}

/// The rotation of validator 2 at height 9 (round 4, not its last block) is in force from round 5;
/// 9 is final at 14 and the target 18 at 23. Shown in its own segment, the state is kept at 9 and the
/// key enacted at 18; at height 12 (the last block of round 4) it is in force from round 6.
#[test]
fn a_rotation_shown_in_a_segment_of_its_own_verifies() {
    verifier_ready();
    let chain = Chain::build(48, Some((9, 2)));
    assert_eq!(
        code(chain.verify(&chain.segments(18, &[(9, 14), (18, 23)], true), 18, false)),
        Ok(23)
    );
    assert_eq!(
        code(chain.verify(&chain.segments(18, &[(9, 13), (18, 23)], true), 18, false)),
        Err(RefusalCode::SegmentNotFinal),
        "the rotation's block is not final in its segment"
    );
    let last = Chain::build(48, Some((12, 2)));
    assert_eq!(
        code(last.verify(&last.segments(21, &[(12, 17), (21, 26)], true), 21, false)),
        Ok(26)
    );
}

/// Under record `00` the key whose address is the account authorizes: the rotation signed by the
/// validator's first account key verifies from a point that holds no record for it.
#[test]
fn a_rotation_under_record_00_is_authorized_by_the_key_of_its_address() {
    verifier_ready();
    let chain = Chain::build(48, Some((9, 2)));
    let point = chain.point_with(2, Record::Unrecorded);
    let proof = chain.segments(18, &[(9, 14), (18, 23)], true);
    assert_eq!(code(chain.verify_from(&point, &proof, 18, false)), Ok(23));
}

/// A proof whose dictionary lacks the account key of the rotating validator: under its record `01`
/// the key is unknown (`authorization`); under record `00` no key of the proof has its address
/// (`record_unknown`). Both at the rotation's block, the first of the segment.
#[test]
fn a_rotation_whose_record_key_the_proof_lacks_is_unauthorized() {
    verifier_ready();
    let chain = Chain::build(48, Some((9, 2)));
    let proof = chain.segments(18, &[(9, 23)], false);
    for (point, cause) in [
        (chain.point.clone(), Cause::Authorization),
        (
            chain.point_with(2, Record::Unrecorded),
            Cause::RecordUnknown,
        ),
    ] {
        let refused = chain
            .verify_from(&point, &proof, 18, false)
            .expect_err("refused");
        assert_eq!(
            (refused.code, refused.cause, refused.segment, refused.header),
            (
                RefusalCode::EventUnauthorized,
                Some(cause),
                Some(0),
                Some(0)
            )
        );
    }
}

/// From the successor point at 10: a segment at or below it is `segment_order`; a segment above it
/// that does not hold the target is `target_missing`.
#[test]
fn a_target_at_or_below_the_trusted_point_is_refused() {
    verifier_ready();
    let chain = Chain::build(60, None);
    let next = chain
        .verify(&chain.proof(10, 10, 60), 10, true)
        .expect("verifies")
        .successor
        .expect("a successor");
    let from_next = |target: u32, from: u32, to: u32| {
        let mut proof = chain.proof(target, from, to);
        proof.trusted_height = next.height;
        proof.trusted_id = next.block_id;
        code(chain.verify_from(&next, &proof, target, false))
    };
    assert_eq!(from_next(8, 8, 13), Err(RefusalCode::SegmentOrder));
    assert_eq!(from_next(10, 10, 15), Err(RefusalCode::SegmentOrder));
    assert_eq!(from_next(8, 12, 17), Err(RefusalCode::TargetMissing));
    assert_eq!(from_next(12, 12, 17), Ok(17));
}

/// The caller's trusted point is re-read by its own rules: records taken above its height, or a
/// stored set hash of another sequence, is `trust_shape`.
#[test]
fn a_callers_point_of_a_shape_no_verifier_starts_from_is_trust_shape() {
    verifier_ready();
    let chain = Chain::build(30, None);
    let proof = chain.proof(8, 8, 13);
    let mut point = chain.point.clone();
    point.records_from = 2;
    assert_eq!(
        code(chain.verify_from(&point, &proof, 8, false)),
        Err(RefusalCode::TrustShape)
    );
    let mut point = chain.point.clone();
    point.sequence = 1;
    assert_eq!(
        code(chain.verify_from(&point, &proof, 8, false)),
        Err(RefusalCode::TrustShape)
    );
}

/// The caller's point is re-read with the network's seat count: the chain's point of four seats
/// with a fifth seat of plain values (its set hash the hash of the five) is `trust_shape` on the
/// network of four seats; the point of four verifies (every honest test).
#[test]
fn a_callers_point_of_more_seats_than_the_network_has_is_trust_shape() {
    verifier_ready();
    let chain = Chain::build(30, None);
    let proof = chain.proof(8, 8, 13);
    let mut point = chain.point.clone();
    point.seats.push(TrustedSeat {
        account: account(5),
        consensus_key: key(5).key_id(),
        record: Record::Unrecorded,
    });
    point.seats.sort_by_key(|s| s.account);
    point.set_hash = point.table_hash();
    assert_eq!(
        code(chain.verify_from(&point, &proof, 8, false)),
        Err(RefusalCode::TrustShape)
    );
}

/// Validator 2 rotates its account key, registers a second key and updates its consensus key in one
/// block (each judged under the record the one before leaves), converts to a multisig account from
/// the two keys four blocks later and updates its consensus key again under the multisig record. The
/// proof verifies as the full replay does, and the successor holds the new record and key.
#[test]
fn record_changes_in_block_order_and_a_conversion_from_two_keys_verify() {
    verifier_ready();
    let chain = Chain::with(
        34,
        &[
            (9, 2, Change::AccountKey(160)),
            (9, 2, Change::SecondKey(161)),
            (9, 2, Change::Rotation(52)),
            (13, 2, Change::Multisig(170)),
            (14, 2, Change::Rotation(53)),
        ],
    );
    let target = 20;
    let f = chain.full_replay(target);
    assert_eq!(
        code(chain.verify(&chain.proof(target, 9, f), target, false)),
        Ok(f)
    );
    let next = chain
        .verify(&chain.proof(target, 9, 34), target, true)
        .expect("verifies")
        .successor
        .expect("a successor");
    let seat = next
        .seats
        .iter()
        .find(|s| s.account == account(2))
        .expect("seated");
    assert_eq!(
        (seat.consensus_key, &seat.record),
        (
            key(53).key_id(),
            &Signers::Multisig(2, vec![170, 171, 172]).record()
        )
    );
    assert_eq!(next.records_from, 1);
}

/// The successor is given only when the opener of round `max(round(F) + 1, round(target) + 2)` is
/// final in the proof: for the target 10 (round 4, final at 15 in round 5) that opener is 17, final
/// at 22.
#[test]
fn a_successor_needs_the_opener_of_its_round_final() {
    verifier_ready();
    let chain = Chain::build(30, None);
    let successor = |to: u32| {
        chain
            .verify(&chain.proof(10, 10, to), 10, true)
            .expect("verifies")
            .successor
    };
    assert_eq!(successor(21), None, "17 is not final at 21");
    assert!(successor(22).is_some(), "17 is final at 22");
}

/// The size of a proof with no events: a fixed part of 116 bytes, a `c` per segment, an entry per
/// header with its event count, a scheme byte and the key per key. The three `proof_size` records of
/// V-F6 (counts only) and an honest proof of the codec follow it.
#[test]
fn the_proof_size_records_and_an_honest_proof_follow_one_formula() {
    verifier_ready();
    let key_len = key(1).as_bytes().len();
    let size = |segments: usize, headers: usize, keys: usize| {
        116 + 2 * segments
            + headers * (HEADER_V1_LEN + BLOCK_WITNESS_LEN + 1)
            + keys * (1 + key_len)
    };
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/finality-ref/vectors/vf6.jsonl"
    );
    let text = std::fs::read_to_string(path).expect("vf6.jsonl");
    let mut checked = 0;
    for line in text.lines() {
        let rec: serde_json::Value = serde_json::from_str(line).expect("JSON");
        if rec["op"] != "proof_size" {
            continue;
        }
        let out = &rec["output"];
        let n = |f: &str| usize::try_from(out[f].as_u64().expect("a count")).expect("small");
        let (headers, keys, segments) = (n("headers"), n("distinct_keys"), n("segments"));
        assert_eq!(
            n("bytes_249"),
            headers * (HEADER_V1_LEN + BLOCK_WITNESS_LEN) + keys * key_len
        );
        assert_eq!(
            size(segments, headers, keys),
            116 + 2 * segments + n("bytes_249") + headers + keys
        );
        checked += 1;
    }
    assert_eq!(checked, 3);
    assert_eq!(size(1, 82, 55), 399_617, "the worked record");
    let chain = Chain::build(30, None);
    let proof = chain.segments(13, &[(6, 11), (13, 18)], true);
    let bytes = proof.encode().expect("within the limits");
    assert_eq!(bytes.len(), size(2, 12, proof.keys.len()));
}
