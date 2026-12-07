//! Finality proofs of signed chains with set changes: elections, 53 seats that all update their
//! consensus keys in one block, a stall of eight rounds, and branches whose headers name a table the
//! chain did not have.
//!
//! Every header is made from plain field values by the production header type and encoder and
//! signed normally by the production signer; every key update is made by the production transaction
//! builder and signed by the production signer with the account's key, and shown with its path in
//! the block's payload root; every proof is written by the production encoder. A branch here is one
//! that seated validators sign: its headers carry, as a plain value set before the normal signing,
//! the set hash of a table the chain did not have (an effect before its election block is final,
//! two seats changed at one effect, one more seat at every round start), or it is produced by a
//! minority of the seats. Nothing is edited after signing.
//!
//! The finalizing height a proof must give is the one of a tally run over every header from the
//! trusted block (the crate's tally, not the proof rules), and a successor must be the state the
//! builder kept at the target.

#[path = "support/signed.rs"]
mod signed;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::blocks::merkle::{inclusion_proof, payload_root};
use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BlockWitness, HEADER_VERSION_1, genesis_economics_hash, header_id,
    validator_set_hash,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::signer::MemberKey;
use heartwood_crypto::transactions::{TxRules, address_of_key};
use heartwood_finality::evidence::SignedHeader;
use heartwood_finality::proof::codec::{Entry, Event, Proof, TxRef};
use heartwood_finality::proof::verify::{ProofParams, Target, Verified, verify};
use heartwood_finality::proof::{
    PendingElection, PendingKey, Record, Refusal, RefusalCode, TrustedPoint, TrustedSeat,
};
use heartwood_finality::{HeaderVotes, Params, Tally};
use heartwood_primitives::{
    Address, Amount, AnyPublicKey, AnySecretKey, KeyRole, SigningContext, SigningMessage,
    SigningScope, SigningTag, sign,
};
use signed::{CHAIN, POLICY, key, seed, verifier_ready};

const SCOPE: SigningScope = SigningScope {
    chain: CHAIN,
    context: SigningContext::Chain,
};

fn secret(n: u8) -> AnySecretKey {
    AnySecretKey::MlDsa65(seed(n))
}

/// The public key of the seed `n`, derived once per thread.
fn pk(n: u8) -> AnyPublicKey {
    thread_local! {
        static KEYS: RefCell<BTreeMap<u8, AnyPublicKey>> = const { RefCell::new(BTreeMap::new()) };
    }
    KEYS.with(|k| k.borrow_mut().entry(n).or_insert_with(|| key(n)).clone())
}

/// The account of validator `v`: the address of its account key, the seed `v + 100`.
fn account(v: u8) -> Address {
    Address::from_bytes(address_of_key(&pk(v + 100)))
}

/// The consensus seed validator `v` updates its key to.
fn rotated(v: u8) -> u8 {
    v + 160
}

/// The set hash of a table of consensus seeds at a sequence.
fn hash(sequence: u32, t: &BTreeMap<Address, u8>) -> [u8; 32] {
    let seats: Vec<_> = t.iter().map(|(a, s)| (*a, pk(*s).key_id())).collect();
    validator_set_hash(CHAIN.chain_id, &CHAIN.genesis_hash, sequence, &seats)
}

/// What a chain carries.
#[derive(Debug, Clone, Default)]
struct Plan {
    /// Validators 1 to `seats` are seated at the trusted block; each signs with the seed of its
    /// number.
    seats: u8,
    /// `finality.electionCheckRounds`.
    checks: u32,
    /// The last height.
    top: u32,
    /// `(height, v)`: validator `v` updates its consensus key to `rotated(v)` in that block.
    rotations: Vec<(u32, u8)>,
    /// `(round, leaving, entering)`: an election recorded by the block that opens the round.
    elections: Vec<(u32, u8, u8)>,
    /// `(height, rounds)`: the slots of `rounds` rounds after the block at `height` stay empty.
    stall: Option<(u32, u32)>,
    /// `(height, producers)`: from that height only these validators produce; the slots of the
    /// others stay empty.
    minority: Option<(u32, Vec<u8>)>,
    /// The header at a height names, as a plain value set before signing, the table it starts
    /// from (before an effect at that header) with these seats changed `(leaving, entering)`, at
    /// the next sequence (the one an effect at that header gives).
    named: BTreeMap<u32, Vec<(u8, u8)>>,
    /// Rounds at whose opening header the pending election takes effect whether or not its block
    /// is final: the branch of a prover that forces the effect, whose headers name the table after
    /// the election and are signed by the entrant.
    forced: Vec<u32>,
}

/// An election and the header at which its block became final.
#[derive(Debug, Clone, Copy)]
struct Elect {
    height: u32,
    leaving: u8,
    entering: u8,
    fin: Option<(u32, u32)>,
}

/// The builder's state after a header.
#[derive(Debug, Clone)]
struct Snap {
    round: u32,
    /// The consensus seed of each seat.
    table: BTreeMap<Address, u8>,
    sequence: u32,
    /// `(effect round, account, consensus seed)`.
    pending: Vec<(u32, Address, u8)>,
    election: Option<usize>,
    /// The seats that entered by election: record `00`.
    entrants: BTreeSet<Address>,
}

/// A signed chain above a trusted block at height 1.
struct Net {
    params: ProofParams,
    point: TrustedPoint,
    /// Validator numbers by account.
    who: BTreeMap<Address, u8>,
    entries: Vec<Entry>,
    /// The consensus seed each header was signed with.
    signer: BTreeMap<u32, u8>,
    /// The account keys a block's updates are judged by.
    needs: BTreeMap<u32, Vec<AnyPublicKey>>,
    /// The header at which each height became final, by a tally over every header from height 2.
    final_at: BTreeMap<u32, u32>,
    /// The same by the node's count, which adds the votes of an entrant from its first header.
    counted: BTreeMap<u32, u32>,
    states: BTreeMap<u32, Snap>,
    elections: Vec<Elect>,
    /// The heights of the headers that seat an entrant: its headers add no votes for the verifier
    /// until the header is final.
    effects: Vec<u32>,
}

impl Net {
    #[allow(
        clippy::too_many_lines,
        reason = "one block after another, step by step"
    )]
    fn build(plan: &Plan) -> Net {
        let params = ProofParams {
            finality: Params {
                election_check_rounds: plan.checks,
                ..Params::scaled(plan.seats)
            },
            block_time: 8,
        };
        let n = u32::from(plan.seats);
        let round_of_slot = |slot: u32| params.round_of(8 * slot);
        let who: BTreeMap<Address, u8> = (1..=plan.seats + 3).map(|v| (account(v), v)).collect();
        let mut table: BTreeMap<Address, u8> = (1..=plan.seats).map(|v| (account(v), v)).collect();
        let mut order: Vec<u8> = (1..=plan.seats).collect();
        let mut point = TrustedPoint {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            height: 1,
            round: round_of_slot(n),
            block_id: BlockId::from_bytes([0xb1; 32]),
            set_hash: [0; 32],
            sequence: 0,
            records_from: 1,
            seats: table
                .iter()
                .map(|(a, v)| TrustedSeat {
                    account: *a,
                    consensus_key: pk(*v).key_id(),
                    record: Record::Key(pk(*v + 100).key_id()),
                })
                .collect(),
            pending: vec![],
            election: None,
        };
        point.set_hash = point.table_hash();
        let members: Vec<Address> = table.keys().copied().collect();
        let mut tally = Tally::anchored(&params.finality, 1, &members).expect("a tally");
        let rules = TxRules::default();
        let mut net = Net {
            params,
            point,
            who,
            entries: Vec::new(),
            signer: BTreeMap::new(),
            needs: BTreeMap::new(),
            final_at: BTreeMap::new(),
            counted: BTreeMap::new(),
            states: BTreeMap::new(),
            elections: Vec::new(),
            effects: Vec::new(),
        };
        // the node's count (an election's effect follows it) and the verifier's (`final_at`)
        let mut verifier = tally.clone();
        let mut mute: BTreeMap<Address, u32> = BTreeMap::new();
        let mut sequence = 0u32;
        let mut pending: Vec<(u32, Address, u8)> = Vec::new();
        let mut election: Option<usize> = None;
        let mut entrants: BTreeSet<Address> = BTreeSet::new();
        let mut nonces: BTreeMap<u8, u64> = BTreeMap::new();
        let mut own: BTreeMap<Address, u32> = BTreeMap::new();
        let mut prev = net.point.block_id;
        let mut prev_round = net.point.round;
        let mut slot = n;
        let next_slot = |height: u32, slot: u32, order: &[u8]| {
            let mut s = slot + 1;
            if let Some((after, rounds)) = plan.stall
                && height == after
            {
                s += rounds * n;
            }
            if let Some((from, producers)) = &plan.minority
                && height + 1 >= *from
            {
                while !producers.contains(&order[(s % n) as usize]) {
                    s += 1;
                }
            }
            s
        };
        for height in 2..=plan.top {
            slot = next_slot(height - 1, slot, &order);
            let rnd = round_of_slot(slot);
            let opens = rnd > prev_round;
            // 1. the key updates that are due
            for (_, a, s) in pending.iter().filter(|(r, _, _)| *r <= rnd) {
                if let Some(k) = table.get_mut(a) {
                    *k = *s;
                }
            }
            pending.retain(|(r, _, _)| *r > rnd);
            // the table and sequence before an effect at this header: a named table is changed
            // from these, at the sequence an effect gives
            let (before, before_sequence) = (table.clone(), sequence);
            // 2. the election's effect: the first round start whose parent is final over its block
            let gated = |e: &Elect| {
                e.fin
                    .is_some_and(|(fin_height, fin_round)| height > fin_height && rnd > fin_round)
            };
            if let Some(i) = election
                && opens
                && (gated(&net.elections[i]) || plan.forced.contains(&rnd))
            {
                let e = net.elections[i];
                let (leaving, entering) = (account(e.leaving), account(e.entering));
                table.remove(&leaving);
                table.insert(entering, e.entering);
                sequence += 1;
                election = None;
                pending.retain(|(_, a, _)| *a != leaving);
                entrants.insert(entering);
                tally
                    .seat_change(leaving, entering, height)
                    .expect("a seat change");
                verifier
                    .seat_change(leaving, entering, height)
                    .expect("a seat change");
                mute.insert(entering, height);
                net.effects.push(height);
                for o in &mut order {
                    if *o == e.leaving {
                        *o = e.entering;
                    }
                }
            }
            // 3. the set hash the header names
            let set_hash = match plan.named.get(&height) {
                Some(changes) => {
                    let mut t = before;
                    for (l, e) in changes {
                        t.remove(&account(*l));
                        t.insert(account(*e), *e);
                    }
                    hash(before_sequence + 1, &t)
                }
                None => hash(sequence, &table),
            };
            let producer = account(order[(slot % n) as usize]);
            let consensus = table[&producer];
            // 4. the changes the block carries: the election first, then the updates
            let mut events = Vec::new();
            if opens {
                for (_, l, e) in plan.elections.iter().filter(|(r, _, _)| *r == rnd) {
                    assert!(election.is_none(), "one election at a time");
                    election = Some(net.elections.len());
                    net.elections.push(Elect {
                        height,
                        leaving: *l,
                        entering: *e,
                        fin: None,
                    });
                    events.push(Event::Election {
                        leaving: account(*l),
                        entering: account(*e),
                        entrant_key: pk(*e).key_id(),
                    });
                }
            }
            let last_of_round = round_of_slot(next_slot(height, slot, &order)) > rnd;
            let mut txs = Vec::new();
            for (_, v) in plan.rotations.iter().filter(|(h, _)| *h == height) {
                let nonce = nonces.entry(*v).or_insert(2);
                let builder = Builder::new(account(*v), *nonce, Amount::ZERO, &SCOPE, &rules);
                *nonce += 1;
                let unsigned = builder
                    .validator_update(
                        KeyRole::Consensus,
                        builder
                            .prove(KeyRole::Consensus, &secret(rotated(*v)))
                            .expect("a proof"),
                    )
                    .expect("a transaction");
                let account_key = secret(*v + 100);
                let signers = [MemberKey {
                    member: 0,
                    secret: &account_key,
                }];
                txs.push(builder.sign(&unsigned, &signers).expect("signed"));
                net.needs.entry(height).or_default().push(pk(*v + 100));
                pending.push((
                    rnd + if last_of_round { 2 } else { 1 },
                    account(*v),
                    rotated(*v),
                ));
            }
            let ids: Vec<[u8; 32]> = txs.iter().map(|tx| tx.id().0).collect();
            let root = if ids.is_empty() {
                [0u8; 32]
            } else {
                payload_root(&ids)
            };
            for (i, transaction) in txs.into_iter().enumerate() {
                events.push(Event::Rotation(TxRef {
                    path: inclusion_proof(&ids, i).expect("in range"),
                    transaction,
                }));
            }
            let mhpf = own.get(&producer).copied().unwrap_or(0);
            let header = BlockHeader {
                version: HEADER_VERSION_1,
                timestamp: 8 * slot,
                height,
                previous_block: *prev.as_bytes(),
                number_of_transactions: u32::try_from(ids.len()).expect("small"),
                total_fee: 0,
                reward: 0,
                payload_length: 0,
                payload_root: root,
                witness_root: [0x22; 32],
                economics_hash: genesis_economics_hash(),
                producer: *producer.as_bytes(),
                max_height_previously_forged: mhpf,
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
            let signature = sign(&secret(consensus), &message).expect("signs");
            let header = SignedHeader::new(&header, &BlockWitness::Signature(signature))
                .expect("a signed header");
            // 5. the tally over every header, and the verifier's, in which an entrant adds no votes
            // until the header that seats it is final
            let votes = HeaderVotes {
                height,
                producer,
                max_height_previously_forged: mhpf,
                max_height_prevoted: 0,
                block_id: header.id(),
            };
            tally.apply(&votes).expect("a contiguous header");
            if mute
                .get(&producer)
                .is_some_and(|until| *until > verifier.finalized_height())
            {
                verifier.pass_over(&votes).expect("a contiguous header");
            } else {
                verifier.apply(&votes).expect("a contiguous header");
            }
            let finalized = tally.finalized_height();
            for h in 2..=finalized {
                net.counted.entry(h).or_insert(height);
            }
            for h in 2..=verifier.finalized_height() {
                net.final_at.entry(h).or_insert(height);
            }
            if let Some(i) = election
                && net.elections[i].fin.is_none()
                && finalized >= net.elections[i].height
            {
                net.elections[i].fin = Some((height, rnd));
            }
            prev = header.id();
            prev_round = rnd;
            own.insert(producer, height);
            net.signer.insert(height, consensus);
            net.entries.push(Entry { header, events });
            net.states.insert(
                height,
                Snap {
                    round: rnd,
                    table: table.clone(),
                    sequence,
                    pending: pending.clone(),
                    election,
                    entrants: entrants.clone(),
                },
            );
        }
        net
    }

    fn entry(&self, height: u32) -> &Entry {
        &self.entries[(height - 2) as usize]
    }

    fn round(&self, height: u32) -> u32 {
        self.states[&height].round
    }

    fn target(&self, height: u32) -> Target {
        Target {
            height,
            id: self.entry(height).header.id(),
        }
    }

    fn has_election(&self, height: u32) -> bool {
        self.entry(height)
            .events
            .iter()
            .any(|e| matches!(e, Event::Election { .. }))
    }

    /// The height of the header that opens `round`.
    fn opener(&self, round: u32) -> u32 {
        (2..=self.entries.len() as u32 + 1)
            .find(|h| self.round(*h) >= round)
            .expect("the chain reaches the round")
    }

    /// The honest proof of `target` from the point at `from` (height and id): a segment from every
    /// block above the point that carries a change (an election's one header earlier, to show the
    /// round's opening) to the header at which it became final, and one from the target (or the
    /// header before it) to the header at which the target became final; with `successor`, on to
    /// the header at which the opener `R*` of the round `max(round(F) + 1, round(target) + 2)`
    /// became final. Segments that touch are merged.
    fn honest(&self, from: (u32, BlockId), target: u32, successor: bool) -> Proof {
        let start = |h: u32| (h - u32::from(self.has_election(h))).max(from.0 + 1);
        let mut ranges: Vec<(u32, u32)> = (from.0 + 1..target)
            .filter(|h| !self.entry(*h).events.is_empty())
            .filter_map(|h| self.final_at.get(&h).map(|f| (start(h), *f)))
            .collect();
        // an effect below the target is shown too, to the header at which it is final: the entrant adds
        // no votes until then, which a segment that starts after it would count from its own first header
        for e in self.effects.iter().filter(|e| from.0 < **e && **e < target) {
            if let Some(f) = self.final_at.get(e) {
                ranges.push(((*e - 1).max(from.0 + 1), *f));
            }
        }
        let mut f = self.final_at[&target];
        if successor {
            let need = (self.round(f) + 1).max(self.round(target) + 2);
            f = f.max(self.final_at[&self.opener(need)]);
        }
        ranges.push((start(target), f));
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::new();
        for (s, e) in ranges {
            match merged.last_mut() {
                Some(last) if s <= last.1 + 1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        self.proof(from, target, &merged)
    }

    /// The proof of `target` from the point `from` with the segments `ranges`, carrying the
    /// producers' keys and the account keys the updates are judged by.
    fn proof(&self, from: (u32, BlockId), target: u32, ranges: &[(u32, u32)]) -> Proof {
        let mut keys: Vec<AnyPublicKey> = Vec::new();
        let mut segments = Vec::new();
        for (lo, hi) in ranges {
            segments.push((*lo..=*hi).map(|h| self.entry(h).clone()).collect());
            for h in *lo..=*hi {
                keys.push(pk(self.signer[&h]));
                keys.extend(self.needs.get(&h).into_iter().flatten().cloned());
            }
        }
        keys.sort_by_key(AnyPublicKey::key_id);
        keys.dedup();
        Proof {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            trusted_height: from.0,
            trusted_id: from.1,
            target_height: target,
            target_id: self.entry(target).header.id(),
            keys,
            segments,
        }
    }

    fn verify(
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
            &self.params,
            self.target(target),
            &POLICY,
            successor,
        )
    }

    fn start(&self) -> (u32, BlockId) {
        (self.point.height, self.point.block_id)
    }

    /// The honest proof of `target` from the trusted block, verified: its finalizing height.
    fn finalizing(&self, target: u32) -> Result<u32, RefusalCode> {
        self.verify(
            &self.point,
            &self.honest(self.start(), target, false),
            target,
            false,
        )
        .map(|v| v.finalizing_height)
        .map_err(|r| r.code)
    }

    /// The state the builder kept at `height`, as a trusted point.
    fn point_at(&self, height: u32) -> TrustedPoint {
        let s = &self.states[&height];
        let mut pending: Vec<PendingKey> = s
            .pending
            .iter()
            .map(|(r, a, k)| PendingKey {
                effect_round: *r,
                account: *a,
                key: pk(*k).key_id(),
            })
            .collect();
        pending.sort_by_key(|p| (p.account, p.effect_round, p.key));
        let mut point = TrustedPoint {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            height,
            round: s.round,
            block_id: self.entry(height).header.id(),
            set_hash: [0; 32],
            sequence: s.sequence,
            records_from: self.point.records_from,
            seats: s
                .table
                .iter()
                .map(|(a, k)| TrustedSeat {
                    account: *a,
                    consensus_key: pk(*k).key_id(),
                    record: if s.entrants.contains(a) {
                        Record::Unbound
                    } else {
                        Record::Key(pk(self.who[a] + 100).key_id())
                    },
                })
                .collect(),
            pending,
            election: s.election.map(|i| {
                let e = self.elections[i];
                let (fin_height, fin_round) = e.fin.expect("final");
                PendingElection {
                    height: e.height,
                    leaving: account(e.leaving),
                    entering: account(e.entering),
                    entrant_key: pk(e.entering).key_id(),
                    fin_height,
                    fin_round,
                }
            }),
        };
        point.set_hash = point.table_hash();
        point
    }

    /// The successor of the honest extended proof of `target`, checked against the builder's state
    /// at the target; then the proof of `later` from it verifies with the full replay's height.
    fn successor_holds(&self, target: u32, later: u32) -> TrustedPoint {
        let proof = self.honest(self.start(), target, true);
        let verified = self
            .verify(&self.point, &proof, target, true)
            .expect("verifies");
        assert_eq!(
            verified.finalizing_height, self.final_at[&target],
            "target {target}"
        );
        let next = verified.successor.expect("a successor");
        assert_eq!(next, self.point_at(target), "the successor at {target}");
        let from = (next.height, next.block_id);
        let again = self
            .verify(&next, &self.honest(from, later, false), later, false)
            .expect("the next proof verifies");
        assert_eq!(
            again.finalizing_height, self.final_at[&later],
            "from {target} to {later}"
        );
        next
    }
}

/// Four seats with an election check every second round: one seat changes at round 4, another at
/// round 12, and a continuing seat updates its key while the first election is pending.
fn elections() -> Net {
    Net::build(&Plan {
        seats: 4,
        checks: 2,
        top: 110,
        rotations: vec![(15, 3)],
        elections: vec![(4, 1, 5), (12, 2, 6)],
        ..Plan::default()
    })
}

/// The height at which the sequence first reaches `sequence`.
fn effect(net: &Net, sequence: u32) -> u32 {
    (2..=net.entries.len() as u32 + 1)
        .find(|h| net.states[h].sequence >= sequence)
        .expect("an effect")
}

#[test]
fn signed_elections_verify_and_equal_the_full_replay() {
    verifier_ready();
    let net = elections();
    let (first, second) = (net.elections[0], net.elections[1]);
    let (one, two) = (effect(&net, 1), effect(&net, 2));
    assert!(first.height < one && one < second.height && second.height < two);
    assert_eq!(net.round(first.height), 4);
    assert_eq!(net.round(second.height), 12);
    let top = net.entries.len() as u32 + 1;
    let mut checked = 0;
    for target in first.height - 1..=two + 4 {
        if net.final_at.get(&target).is_none_or(|f| *f > top) {
            continue;
        }
        assert_eq!(
            net.finalizing(target),
            Ok(net.final_at[&target]),
            "target {target}"
        );
        checked += 1;
    }
    assert!(checked > 30, "{checked} targets");
    // the entrants are seated unbound after the effects
    let after = net.point_at(two);
    assert_eq!(after.sequence, 2);
    for v in [5, 6] {
        let seat = after
            .seats
            .iter()
            .find(|s| s.account == account(v))
            .expect("seated");
        assert_eq!(
            (seat.consensus_key, &seat.record),
            (pk(v).key_id(), &Record::Unbound)
        );
    }
}

#[test]
fn an_election_left_out_of_a_signed_proof_is_refused_at_its_effect() {
    verifier_ready();
    let net = elections();
    let one = effect(&net, 1);
    let f = net.final_at[&one];
    assert_eq!(
        net.verify(
            &net.point,
            &net.proof(net.start(), one, &[(one, f)]),
            one,
            false
        )
        .map_err(|r| r.code),
        Err(RefusalCode::SetHashMismatch),
        "the proof shows no election and the header at the effect names the new table"
    );
}

#[test]
fn a_successor_holds_a_signed_election_from_its_record_to_its_effect() {
    verifier_ready();
    let net = elections();
    let first = net.elections[0];
    let one = effect(&net, 1);
    let later = net.elections[1].height + 2;
    let mut pending = 0;
    for target in first.height..one + 2 {
        let next = net.successor_holds(target, later);
        pending += usize::from(next.election.is_some());
        assert_eq!(next.election.is_some(), target < one, "target {target}");
    }
    assert!(
        pending >= 3,
        "{pending} successors hold the pending election"
    );
}

#[test]
fn fifty_three_seats_update_their_keys_in_one_block() {
    verifier_ready();
    let at = 60;
    let net = Net::build(&Plan {
        seats: 53,
        checks: 24,
        top: 330,
        rotations: (1..=53).map(|v| (at, v)).collect(),
        ..Plan::default()
    });
    assert_eq!(net.entry(at).events.len(), 53);
    let effect_round = net.round(at) + 1;
    let after = net.opener(effect_round + 1);
    for target in [at, after] {
        assert_eq!(
            net.finalizing(target),
            Ok(net.final_at[&target]),
            "target {target}"
        );
    }
    // the point at the block holds the 53 updates; the one after their round holds the new keys
    let next = net.successor_holds(at, after);
    assert_eq!(next.pending.len(), 53);
    let point = net.point_at(after);
    assert!(point.pending.is_empty());
    assert!(
        point
            .seats
            .iter()
            .all(|s| s.consensus_key == pk(rotated(net.who[&s.account])).key_id())
    );
}

#[test]
fn a_target_after_a_stall_of_eight_rounds_verifies() {
    verifier_ready();
    let net = Net::build(&Plan {
        seats: 4,
        checks: 2,
        top: 60,
        rotations: vec![(18, 2)],
        elections: vec![(6, 1, 5)],
        stall: Some((20, 8)),
        ..Plan::default()
    });
    let e = net.elections[0].height;
    assert!(
        e < 20 && effect(&net, 1) > 21,
        "an election recorded before the stall takes effect after it"
    );
    assert_eq!(
        net.round(21),
        net.round(20) + 9,
        "eight rounds without a block"
    );
    assert!(
        net.final_at[&18] > 20,
        "a block before the stall is final after it"
    );
    for target in [18, 20, 21, 25] {
        assert_eq!(
            net.finalizing(target),
            Ok(net.final_at[&target]),
            "target {target}"
        );
    }
    assert!(net.successor_holds(e, 40).election.is_some());
    net.successor_holds(18, 40);
    net.successor_holds(21, 40);
}

/// The forged branches: a plain set hash value given to the header before the normal signing.
fn refused(net: &Net, ranges: &[(u32, u32)], target: u32) -> Option<(RefusalCode, u32)> {
    let err = net
        .verify(
            &net.point,
            &net.proof(net.start(), target, ranges),
            target,
            false,
        )
        .err()?;
    let (s, h) = (usize::from(err.segment?), usize::from(err.header?));
    Some((err.code, ranges[s].0 + h as u32))
}

#[test]
fn a_header_that_names_the_table_after_an_election_ahead_of_its_gate_is_read_and_the_headers_after_it_are_refused()
 {
    verifier_ready();
    let honest = elections();
    let e = honest.elections[0].height;
    // the header after the election block, and the next round start, which comes before the
    // election block is final: the table after the election is ahead of its gate at both. The
    // verifier reads the effect there (it does not hold the election block final yet), so what
    // refuses these headers is what follows: the leaving seat still producing, or a set hash that
    // names the table before the election again
    let early = honest.opener(honest.round(e) + 1);
    assert!(early > e + 1 && honest.final_at[&e] >= early);
    for at in [e + 1, early] {
        let mut plan = Plan {
            seats: 4,
            checks: 2,
            top: 110,
            rotations: vec![(15, 3)],
            elections: vec![(4, 1, 5), (12, 2, 6)],
            ..Plan::default()
        };
        plan.named.insert(at, vec![(1, 5)]);
        let net = Net::build(&plan);
        let f = net.final_at[&at];
        let refusal = refused(&net, &[(e - 1, f)], at);
        assert!(
            matches!(refusal, Some((RefusalCode::UnknownProducer | RefusalCode::SetHashMismatch, h)) if h >= at),
            "the table after the election named at {at}: {refusal:?}"
        );
    }
}

#[test]
fn a_header_that_names_two_seats_changed_at_an_effect_is_refused() {
    verifier_ready();
    let honest = elections();
    let one = effect(&honest, 1);
    let e = honest.elections[0].height;
    let mut plan = Plan {
        seats: 4,
        checks: 2,
        top: 110,
        rotations: vec![(15, 3)],
        elections: vec![(4, 1, 5), (12, 2, 6)],
        ..Plan::default()
    };
    plan.named.insert(one, vec![(1, 5), (2, 6)]);
    let net = Net::build(&plan);
    assert_eq!(effect(&net, 1), one);
    // the named table is the honest one after the effect with one more seat changed, at the
    // sequence the effect gives: two seats away from the table before it, at sequence 1
    let mut two = honest.states[&one].table.clone();
    two.remove(&account(2));
    two.insert(account(6), 6);
    assert_eq!(honest.states[&one].sequence, 1);
    assert_eq!(
        net.entry(one).header.header().validator_set_hash,
        hash(1, &two)
    );
    let f = net.final_at[&one];
    assert_eq!(
        refused(&net, &[(e - 1, f)], one),
        Some((RefusalCode::SetHashMismatch, one))
    );
}

/// 53 seats, an election check every round; from the block after `honest_to` only validators 1
/// to 17 produce.
fn minority(named: BTreeMap<u32, Vec<(u8, u8)>>, honest_to: u32) -> Net {
    Net::build(&Plan {
        seats: 53,
        checks: 1,
        top: honest_to + 120,
        minority: Some((honest_to + 1, (1..=17).collect())),
        named,
        ..Plan::default()
    })
}

#[test]
fn a_branch_of_seventeen_keys_of_fifty_three_does_not_make_its_blocks_final() {
    verifier_ready();
    let honest_to = 150;
    let net = minority(BTreeMap::new(), honest_to);
    let top = net.entries.len() as u32 + 1;
    let first = (2..=top)
        .find(|h| !net.final_at.contains_key(h))
        .expect("a height the branch never finalizes");
    assert!(first <= honest_to + 1);
    let target = honest_to + 10;
    assert!(!net.final_at.contains_key(&target));
    assert_eq!(
        refused(&net, &[(2, top)], target).map(|r| r.0),
        Some(RefusalCode::TargetNotFinal)
    );
}

#[test]
fn a_branch_of_seventeen_keys_naming_one_more_seat_at_each_round_start_is_refused_at_the_first_set_hash()
 {
    verifier_ready();
    let honest_to = 150;
    let plain = minority(BTreeMap::new(), honest_to);
    let top = plain.entries.len() as u32 + 1;
    let openers: Vec<u32> = (honest_to + 1..=top)
        .filter(|h| plain.round(*h) > plain.round(h - 1))
        .take(3)
        .collect();
    assert_eq!(openers.len(), 3);
    let mut named = BTreeMap::new();
    let mut changes = Vec::new();
    for (i, h) in openers.iter().enumerate() {
        changes.push((18 + i as u8, 54 + i as u8));
        named.insert(*h, changes.clone());
    }
    let net = minority(named, honest_to);
    let target = openers[2];
    assert_eq!(
        refused(&net, &[(2, top)], target),
        Some((RefusalCode::SetHashMismatch, openers[0]))
    );
}

/// A prover shows an election the chain never recorded (the verifier takes the event without a
/// transaction), forces its effect at the next round start with headers that name the table after
/// it, and signs the branch with two seats it holds (below the three votes of four seats) and the
/// entrant key it chose. The node's count adds the entrant's votes from its first header and makes
/// the branch final; the verifier's count adds none until the header that seats it is final, which
/// needs three seats that are not silent, so no target on the branch is final: the silence of the
/// entrant is the only defence, and the proofs are refused for it.
#[test]
fn a_forged_election_signed_for_by_its_entrant_is_refused_because_the_entrant_is_silent() {
    verifier_ready();
    let net = Net::build(&Plan {
        seats: 4,
        checks: 2,
        top: 60,
        elections: vec![(4, 4, 5)],
        forced: vec![5],
        minority: Some((2, vec![1, 2, 5])),
        ..Plan::default()
    });
    let top = net.entries.len() as u32 + 1;
    let opening = net.elections[0].height;
    assert_eq!(net.round(opening), 4);
    assert!(net.has_election(opening));
    // the effect is forced one round start after the election, before its block is final, and the
    // header that names the new table is the entrant's seating header
    let seated = effect(&net, 1);
    assert_eq!(net.round(seated), 5);
    assert!(
        net.counted.get(&opening).is_none_or(|f| *f >= seated),
        "the election block is not final at the effect"
    );
    let entrant_headers = (seated..=top).filter(|h| net.signer[h] == 5).count();
    assert!(
        entrant_headers >= 4,
        "{entrant_headers} headers of the entrant"
    );
    assert!(
        (2..seated).all(|h| matches!(net.signer[&h], 1 | 2)),
        "two seats hold the branch before the effect"
    );
    // the node's count, which adds the entrant, finalizes the branch; the verifier's never does
    assert!(net.final_at.is_empty(), "{:?}", net.final_at);
    let targets: Vec<u32> = [opening, seated, seated + 1, seated + 4]
        .into_iter()
        .filter(|t| net.counted.get(t).is_some_and(|f| *f <= top))
        .collect();
    assert!(
        targets.contains(&opening) && targets.contains(&seated),
        "{targets:?}"
    );
    for target in targets {
        assert_eq!(
            refused(&net, &[(2, top)], target).map(|r| r.0),
            Some(RefusalCode::TargetNotFinal),
            "target {target}"
        );
    }
}
