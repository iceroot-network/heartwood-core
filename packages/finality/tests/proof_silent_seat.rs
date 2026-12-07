//! The silent seat (docs/finality.md section 15) on signed bytes. A seat that entered by election is
//! unbound: the verifier holds no record of it that the chain binds, so it judges the seat's updates
//! and record changes by their inclusion and possession only, a record change has no effect, and the
//! seat's headers add no votes while a key update of it is in force and its block is not yet final.
//!
//! Every block here is made from plain field values by the production header type and encoder and
//! signed by the production signer with test seeds; every transaction is made by the production
//! transaction builder and signed normally with test seeds; proofs are written by the production
//! encoder. Nothing is edited after signing. The forged branches are chains of their own: a prover
//! that holds the keys of seat 4 signs, above the finalized height, a block of seat 4 that carries a
//! consensus-key update of the unbound seat 3, signed by a key of the prover's choice or under the
//! record of another account, and then signs the branch with seat 4's key and the forged key.

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::missing_panics_doc
)]

#[path = "support/signed.rs"]
mod signed;

use std::collections::BTreeMap;

use heartwood_crypto::blocks::merkle::{inclusion_proof, payload_root};
use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BlockWitness, HEADER_VERSION_1, genesis_economics_hash, header_id,
    validator_set_hash,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::signer::MemberKey;
use heartwood_crypto::transactions::{TxRules, address_of_key};
use heartwood_finality::Params;
use heartwood_finality::evidence::SignedHeader;
use heartwood_finality::proof::codec::{Entry, Event, Proof, TxRef};
use heartwood_finality::proof::verify::{ProofParams, Target, Verified, verify};
use heartwood_finality::proof::{Record, Refusal, RefusalCode, TrustedPoint, TrustedSeat};
use heartwood_primitives::{
    Address, Amount, AnyPublicKey, AnySecretKey, KeyId, KeyRole, SigningContext, SigningMessage,
    SigningScope, SigningTag, sign,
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

/// The unbound seat, the prover's seat, the forged consensus key and the prover's own account key.
const UNBOUND: u8 = 3;
const PROVER: u8 = 4;
const FORGED: u8 = 60;
const CHOICE: u8 = 77;

fn secret(n: u8) -> AnySecretKey {
    AnySecretKey::MlDsa65(seed(n))
}

/// The account of validator `v`: the address of its first account key, the seed `v + 100`.
fn account(v: u8) -> Address {
    Address::from_bytes(address_of_key(&key(v + 100)))
}

/// A block of the chain: the slot it is forged in (its round is `1 + slot / 4`), its producer, and
/// the consensus-key updates it carries `(validator, new consensus seed, signing account seed,
/// record change)`: with `record`, a `SECOND_KEY_REGISTER` of that seed instead of an update.
#[derive(Clone, Copy, Debug)]
struct Block {
    slot: u32,
    producer: u8,
    change: Option<(u8, u8, u8, bool)>,
}

fn round_of_slot(slot: u32) -> u32 {
    PARAMS.round_of(8 * slot)
}

/// A signed chain above the trusted block at height 1 (slot 3), the blocks at heights 2 and up.
struct Chain {
    point: TrustedPoint,
    entries: Vec<Entry>,
    signer: Vec<u8>,
}

fn table_hash(table: &BTreeMap<Address, u8>) -> [u8; 32] {
    let seats: Vec<(Address, KeyId)> = table.iter().map(|(a, n)| (*a, key(*n).key_id())).collect();
    validator_set_hash(CHAIN.chain_id, &CHAIN.genesis_hash, 0, &seats)
}

/// The trusted point: four seats, each signing with the seed of its number; seat 3 unbound, the
/// others recorded by their account keys; `record` replaces seat 3's.
fn point(record: Record) -> TrustedPoint {
    let table: BTreeMap<Address, u8> = (1..=4).map(|n| (account(n), n)).collect();
    TrustedPoint {
        chain_id: CHAIN.chain_id,
        genesis_hash: CHAIN.genesis_hash,
        height: 1,
        round: round_of_slot(3),
        block_id: BlockId::from_bytes([0xb1; 32]),
        set_hash: table_hash(&table),
        sequence: 0,
        records_from: 1,
        seats: table
            .iter()
            .map(|(a, n)| TrustedSeat {
                account: *a,
                consensus_key: key(*n).key_id(),
                record: if *n == UNBOUND {
                    record.clone()
                } else {
                    Record::Key(key(*n + 100).key_id())
                },
            })
            .collect(),
        pending: vec![],
        election: None,
    }
}

impl Chain {
    fn build(blocks: &[Block]) -> Chain {
        let point = point(Record::Unbound);
        let mut table: BTreeMap<Address, u8> = (1..=4).map(|n| (account(n), n)).collect();
        let mut nonces: BTreeMap<u8, u64> = (1..=4).map(|v| (v, 2)).collect();
        let rules = TxRules::default();
        let (mut entries, mut signer) = (Vec::new(), Vec::new());
        let mut prev = point.block_id;
        let mut own: BTreeMap<Address, u32> = BTreeMap::new();
        let mut pending: Vec<(u32, Address, u8)> = Vec::new();
        for (i, b) in blocks.iter().enumerate() {
            let height = u32::try_from(i).unwrap() + 2;
            let rnd = round_of_slot(b.slot);
            for (_, a, n) in pending.iter().filter(|(effect, _, _)| *effect <= rnd) {
                table.insert(*a, *n);
            }
            pending.retain(|(effect, _, _)| *effect > rnd);
            let mut txs = Vec::new();
            if let Some((v, n, by, record)) = b.change {
                let nonce = nonces.get_mut(&v).expect("a validator");
                let builder = Builder::new(account(v), *nonce, Amount::ZERO, &SCOPE, &rules);
                *nonce += 1;
                let unsigned = if record {
                    builder.second_key_register(builder.prove(KeyRole::Second, &secret(n)).unwrap())
                } else {
                    builder.validator_update(
                        KeyRole::Consensus,
                        builder.prove(KeyRole::Consensus, &secret(n)).unwrap(),
                    )
                }
                .expect("a transaction");
                let by = secret(by);
                let tx = builder
                    .sign(
                        &unsigned,
                        &[MemberKey {
                            member: 0,
                            secret: &by,
                        }],
                    )
                    .expect("signed");
                if !record {
                    let last_of_round = blocks
                        .get(i + 1)
                        .is_some_and(|next| round_of_slot(next.slot) > rnd);
                    pending.push((rnd + if last_of_round { 2 } else { 1 }, account(v), n));
                }
                txs.push((tx, !record));
            }
            let ids: Vec<[u8; 32]> = txs.iter().map(|(tx, _)| tx.id().0).collect();
            let root = if ids.is_empty() {
                [0; 32]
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
            let producer = account(b.producer);
            let header = BlockHeader {
                version: HEADER_VERSION_1,
                timestamp: 8 * b.slot,
                height,
                previous_block: *prev.as_bytes(),
                number_of_transactions: u32::try_from(events.len()).unwrap(),
                total_fee: 0,
                reward: 0,
                payload_length: 0,
                payload_root: root,
                witness_root: [0x22; 32],
                economics_hash: genesis_economics_hash(),
                producer: *producer.as_bytes(),
                max_height_previously_forged: own.get(&producer).copied().unwrap_or(0),
                max_height_prevoted: 0,
                validator_set_hash: table_hash(&table),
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
            let header = SignedHeader::new(&header, &BlockWitness::Signature(signature)).unwrap();
            prev = header.id();
            own.insert(producer, height);
            signer.push(n);
            entries.push(Entry { header, events });
        }
        Chain {
            point,
            entries,
            signer,
        }
    }

    fn top(&self) -> u32 {
        u32::try_from(self.entries.len()).unwrap() + 1
    }

    fn target(&self, height: u32) -> Target {
        Target {
            height,
            id: self.entries[(height - 2) as usize].header.id(),
        }
    }

    /// The proof of `target` in one segment of the heights `from..=to`, with the producers' keys and
    /// `extra` keys.
    fn proof(&self, target: u32, from: u32, to: u32, extra: &[AnyPublicKey]) -> Vec<u8> {
        let mut keys: Vec<AnyPublicKey> = (from..=to)
            .map(|h| key(self.signer[(h - 2) as usize]))
            .chain(extra.iter().cloned())
            .collect();
        keys.sort_by_key(AnyPublicKey::key_id);
        keys.dedup();
        Proof {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            trusted_height: 1,
            trusted_id: self.point.block_id,
            target_height: target,
            target_id: self.target(target).id,
            keys,
            segments: vec![
                (from..=to)
                    .map(|h| self.entries[(h - 2) as usize].clone())
                    .collect(),
            ],
        }
        .encode()
        .expect("within the limits")
    }

    fn verify(
        &self,
        point: &TrustedPoint,
        bytes: &[u8],
        target: u32,
        successor: bool,
    ) -> Result<Verified, Refusal> {
        verify(
            bytes,
            point,
            &CHAIN,
            &PARAMS,
            self.target(target),
            &POLICY,
            successor,
        )
    }

    /// The finalizing height of `target` from the trusted point with every header of the chain.
    fn finalizing(
        &self,
        point: &TrustedPoint,
        target: u32,
        extra: &[AnyPublicKey],
    ) -> Result<u32, RefusalCode> {
        self.verify(
            point,
            &self.proof(target, 2, self.top(), extra),
            target,
            false,
        )
        .map(|v| v.finalizing_height)
        .map_err(|r| r.code)
    }
}

/// Round robin over the seats in `slots` (seat `slot % 4 + 1`), skipping each seat of `down` from
/// its slot on.
fn schedule(slots: std::ops::Range<u32>, down: &[(u32, u8)]) -> Vec<Block> {
    slots
        .filter_map(|slot| {
            let producer = u8::try_from(slot % 4).unwrap() + 1;
            (!down.iter().any(|(from, v)| slot >= *from && *v == producer)).then_some(Block {
                slot,
                producer,
                change: None,
            })
        })
        .collect()
}

/// The unbound seat updates its consensus key (signed by its real account key, which the verifier
/// never reads) and registers a second key. It is proven at every target from the trusted point;
/// the update counts no votes until its block is final, so the finalizing header is never earlier
/// than with the seat counted, and later for some targets; the record change leaves it unbound.
#[test]
fn an_unbound_seats_own_update_and_record_change_are_proven_and_its_headers_wait() {
    verifier_ready();
    let mut blocks = schedule(4..60, &[]);
    let at = blocks
        .iter()
        .position(|b| b.producer == 2 && b.slot > 12)
        .unwrap();
    blocks[at].change = Some((UNBOUND, 50, UNBOUND + 100, false));
    let at2 = blocks
        .iter()
        .position(|b| b.producer == 1 && b.slot > 30)
        .unwrap();
    blocks[at2].change = Some((UNBOUND, 51, UNBOUND + 100, true));
    let chain = Chain::build(&blocks);
    let unbound = chain.point.clone();
    // the same chain judged from a point that holds the seat's real record: its votes always count
    let bound = point(Record::Key(key(UNBOUND + 100).key_id()));
    let real = [key(UNBOUND + 100)];
    let (mut checked, mut later) = (0, 0);
    for target in (2..chain.top() - 12).step_by(2) {
        let silent = chain.finalizing(&unbound, target, &[]).expect("proven");
        let counted = chain.finalizing(&bound, target, &real).expect("proven");
        assert!(
            silent >= counted,
            "target {target}: {silent} before {counted}"
        );
        later += usize::from(silent > counted);
        checked += 1;
    }
    assert!(
        checked > 15 && later > 0,
        "{checked} targets, {later} later"
    );
    // a proof cut at the counted finalizing header is not final for the verifier of the unbound seat
    let target = (2..chain.top() - 12)
        .find(|t| chain.finalizing(&unbound, *t, &[]) != chain.finalizing(&bound, *t, &real))
        .unwrap();
    let counted = chain.finalizing(&bound, target, &real).unwrap();
    assert_eq!(
        chain
            .verify(
                &unbound,
                &chain.proof(target, 2, counted, &[]),
                target,
                false
            )
            .map_err(|r| r.code),
        Err(RefusalCode::TargetNotFinal)
    );
    // the successor after the record change keeps the seat unbound
    let last = chain.top() - 20;
    let v = chain
        .verify(
            &unbound,
            &chain.proof(last, 2, chain.top(), &[]),
            last,
            true,
        )
        .expect("verifies");
    let next = v.successor.expect("a successor");
    let seat = next
        .seats
        .iter()
        .find(|s| s.account == account(UNBOUND))
        .unwrap();
    assert_eq!(
        (seat.record.clone(), seat.consensus_key),
        (Record::Unbound, key(50).key_id())
    );
}

/// The honest chain: round robin, then seats 1, 2 and 3 offline for three rounds (only the prover's
/// seat 4 forges), then all back. A forged branch: the same blocks up to `x - 1`, then the prover's
/// seat at `x` with a forged update of seat 3 to the key `FORGED` signed by `by`, again in the same
/// round, then the forged key and seat 4 two to a round.
fn honest_and_forged(x: u32, by: u8) -> (Chain, Chain) {
    let stall = 24;
    let mut honest = schedule(4..stall, &[]);
    honest.extend((0..3).map(|r| Block {
        slot: stall + 4 * r + 3,
        producer: PROVER,
        change: None,
    }));
    honest.extend(schedule(stall + 12..stall + 40, &[]));
    let keep = (x - 2) as usize;
    let mut forged: Vec<Block> = honest[..keep].to_vec();
    let mut slot = forged.last().unwrap().slot + 1;
    forged.push(Block {
        slot,
        producer: PROVER,
        change: Some((UNBOUND, FORGED, by, false)),
    });
    slot += 1;
    if round_of_slot(slot) != round_of_slot(slot - 1) {
        panic!("the fork must leave a slot of its round");
    }
    forged.push(Block {
        slot,
        producer: PROVER,
        change: None,
    });
    let mut next_round = 4 * round_of_slot(slot);
    for i in 0..16 {
        let producer = if i % 2 == 0 { UNBOUND } else { PROVER };
        forged.push(Block {
            slot: next_round + i % 2,
            producer,
            change: None,
        });
        if i % 2 == 1 {
            next_round += 4;
        }
    }
    // the forged key signs as seat 3 once in force: the encoder takes the table's key
    (Chain::build(&honest), Chain::build(&forged))
}

fn forged_cases(by: u8) {
    verifier_ready();
    let unbound = point(Record::Unbound);
    let option_one = point(Record::Key(key(by).key_id()));
    let (honest, _) = honest_and_forged(20, by);
    let targets: Vec<(u32, u32)> = [15, 17, 19]
        .iter()
        .map(|t| {
            (
                *t,
                honest
                    .finalizing(&unbound, *t, &[])
                    .expect("the honest chain proves it"),
            )
        })
        .collect();
    let last = targets.iter().map(|(_, f)| f + 1).max().unwrap();
    let (mut not_final, mut unchanged, mut counted) = (0, 0, 0);
    for x in 16..=last {
        let s = honest.entries[(x - 3) as usize].header.header().timestamp / 8;
        if round_of_slot(s + 2) != round_of_slot(s) {
            continue;
        }
        let (_, forged) = honest_and_forged(x, by);
        for &(target, f) in targets.iter().filter(|(t, f)| *t < x && x <= f + 1) {
            let bytes = forged.proof(target, 2, forged.top(), &[]);
            match forged.verify(&unbound, &bytes, target, false) {
                Ok(v) => {
                    assert_eq!(
                        v.finalizing_height, f,
                        "target {target} fork {x}: unchanged"
                    );
                    unchanged += 1;
                }
                Err(r) => {
                    assert_eq!(
                        r.code,
                        RefusalCode::TargetNotFinal,
                        "target {target} fork {x}"
                    );
                    not_final += 1;
                    // the forged signer carried as the seat's record: the forged key counts
                    let carried = forged.proof(target, 2, forged.top(), &[key(by)]);
                    if forged.verify(&option_one, &carried, target, false).is_ok() {
                        counted += 1;
                    }
                }
            }
        }
    }
    eprintln!(
        "forged by seed {by}: not final {not_final}, unchanged {unchanged}, counted with a carried record {counted}"
    );
    assert!(not_final > 0 && unchanged > 0 && counted > 0);
}

/// A forged update of the unbound seat signed by a key of the prover's choice.
#[test]
fn a_forged_update_signed_by_a_key_of_the_provers_choice_never_gives_an_earlier_height() {
    forged_cases(CHOICE);
}

/// The same branches with a key of another account's record (seat 2's account key) as the
/// forger's signer. The seat is unbound, so the verifier passes no record and never reads the
/// witness: this covers the same path as the test above with another seed, and says nothing about
/// a record check (that is the test of a bound seat below).
#[test]
fn a_forged_update_of_an_unbound_seat_signed_by_another_accounts_key_never_gives_an_earlier_height()
{
    forged_cases(2 + 100);
}

/// The same forged update of a seat the chain binds: the verifier holds the seat's real record, so
/// an update signed with another account's key is judged by the witness check and refused as
/// unauthorized, whatever the proof carries, before any vote is counted.
#[test]
fn a_forged_update_of_a_bound_seat_signed_under_another_accounts_key_is_event_unauthorized() {
    verifier_ready();
    let by = 2 + 100;
    let unbound = point(Record::Unbound);
    let bound = point(Record::Key(key(UNBOUND + 100).key_id()));
    let (honest, _) = honest_and_forged(20, by);
    let f = honest
        .finalizing(&unbound, 15, &[])
        .expect("the honest chain proves it");
    let mut refused = 0;
    for x in 16..=f + 1 {
        let s = honest.entries[(x - 3) as usize].header.header().timestamp / 8;
        if round_of_slot(s + 2) != round_of_slot(s) {
            continue;
        }
        let (_, forged) = honest_and_forged(x, by);
        let bytes = forged.proof(15, 2, forged.top(), &[key(by)]);
        let err = forged
            .verify(&bound, &bytes, 15, false)
            .expect_err("the forged update is refused");
        assert_eq!(err.code, RefusalCode::EventUnauthorized, "fork {x}");
        assert_eq!(
            err.cause,
            Some(heartwood_finality::proof::Cause::Authorization),
            "fork {x}"
        );
        refused += 1;
    }
    assert!(
        refused > 0,
        "some fork point leaves room for the forged update"
    );
}
