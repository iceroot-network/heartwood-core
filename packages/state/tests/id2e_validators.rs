//! Validator records and their keys: the pending consensus key and its enactment, the set's
//! invariants, the key index against the records, and a property over random sequences of
//! registrations, updates, resignations and account-side introductions. Keys are synthetic public
//! keys (the specification's example keys); no signature or proof is made or checked.

use std::collections::BTreeSet;

use heartwood_primitives::hash::sha256;
use heartwood_primitives::{Address, AnyPublicKey, KeyId, Name, SchemeId};
use heartwood_state::StateError;
use heartwood_state::key_index::{Introduction, KeyIndex, Membership, MembershipRole};
use heartwood_state::round_state::{enactment_round, round_of};
use heartwood_state::validators::{
    KeyRecord, ShareTerms, ValidatorRecord, ValidatorSet, ValidatorStatus,
};

fn key(label: &str) -> AnyPublicKey {
    let seed = format!("spec-example/key/{label}");
    let mut bytes = Vec::new();
    let mut counter = 0u32;
    while bytes.len() < 1952 {
        let mut input = seed.clone().into_bytes();
        input.extend_from_slice(&counter.to_le_bytes());
        bytes.extend_from_slice(&sha256(&input));
        counter += 1;
    }
    bytes.truncate(1952);
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).expect("an example key")
}

/// The keys `k0` to `k9`, made once.
fn pool(index: u64) -> AnyPublicKey {
    static POOL: std::sync::OnceLock<Vec<AnyPublicKey>> = std::sync::OnceLock::new();
    let keys = POOL.get_or_init(|| (0..KEYS).map(|i| key(&format!("k{i}"))).collect());
    keys[usize::try_from(index).unwrap()].clone()
}

fn account(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn record(byte: u8, consensus: &str, node: &str, height: u32) -> ValidatorRecord {
    ValidatorRecord::registered_at(
        account(byte),
        Name::new(&format!("validator{}", char::from(b'a' + byte))).expect("a name"),
        key(consensus),
        key(node),
        height,
    )
}

fn pending(record: &mut ValidatorRecord, label: &str, since: u32, round: u32) {
    record.keys.pending_consensus = Some((
        KeyRecord {
            key: key(label),
            since,
        },
        round,
    ));
}

#[test]
fn a_registration_record_is_active_with_both_keys_at_its_height() {
    let record = record(1, "c1", "n1", 7);
    assert_eq!(record.status, ValidatorStatus::Active);
    assert_eq!(record.registered, 7);
    assert_eq!(record.resigned, 0);
    assert_eq!(record.keys.consensus.since, 7);
    assert_eq!(record.keys.node.since, 7);
    assert!(record.keys.pending_consensus.is_none());
    assert!(record.terms.is_none());
    assert_eq!(record.production.produced, 0);
    assert_eq!(record.production.last_block, None);
}

#[test]
fn enacting_a_round_promotes_exactly_the_pending_keys_of_that_round() {
    let mut set = ValidatorSet::new();
    let mut a = record(1, "c1", "n1", 1);
    let mut b = record(2, "c2", "n2", 1);
    let c = record(3, "c3", "n3", 1);
    let mut d = record(4, "c4", "n4", 1);
    pending(&mut a, "c1b", 2, 2);
    pending(&mut b, "c2b", 10, 3);
    pending(&mut d, "c4b", 5, 2);
    for r in [a, b, c, d] {
        set.put(r);
    }
    let before = set.clone();
    // Round 2: accounts 1 and 4, ascending; the key keeps its registration height.
    assert_eq!(set.enact_pending(2).unwrap(), vec![account(1), account(4)]);
    let one = set.get(&account(1)).unwrap();
    assert_eq!(one.keys.consensus.key, key("c1b"));
    assert_eq!(one.keys.consensus.since, 2);
    assert!(one.keys.pending_consensus.is_none());
    assert_eq!(set.consensus_key(&account(4)), Some(&key("c4b")));
    // Node keys, the other records and the pending key of round 3 are untouched.
    assert_eq!(one.keys.node, before.get(&account(1)).unwrap().keys.node);
    assert_eq!(set.get(&account(3)), before.get(&account(3)));
    assert_eq!(set.get(&account(2)), before.get(&account(2)));
    // Enacting the same round again changes nothing; round 3 enacts the last one.
    assert!(set.enact_pending(2).unwrap().is_empty());
    assert_eq!(set.enact_pending(3).unwrap(), vec![account(2)]);
    assert!(set.iter().all(|r| r.keys.pending_consensus.is_none()));
}

#[test]
fn a_round_start_that_skipped_a_pending_key_is_an_invariant_error_and_changes_nothing() {
    let mut set = ValidatorSet::new();
    let mut a = record(1, "c1", "n1", 1);
    let mut b = record(2, "c2", "n2", 1);
    pending(&mut a, "c1b", 2, 2);
    pending(&mut b, "c2b", 60, 3);
    set.put(a);
    set.put(b);
    let before = set.clone();
    assert!(matches!(
        set.enact_pending(3),
        Err(StateError::Invariant(_))
    ));
    assert_eq!(set, before, "the set is left as it was");
}

#[test]
fn the_set_checks_pending_rounds_distinct_keys_and_terms() {
    let seats = 53u8;
    let mut ok = record(1, "c1", "n1", 1);
    // An update carried at height 53 (the last block of round 1) is enacted at round 3.
    pending(&mut ok, "c1b", 53, enactment_round(53, seats).unwrap());
    let mut set = ValidatorSet::new();
    set.put(ok.clone());
    set.put(record(2, "c2", "n2", 1));
    assert_eq!(enactment_round(53, seats).unwrap(), 3);
    set.check(seats).unwrap();

    let broken = |change: &dyn Fn(&mut ValidatorRecord)| {
        let mut r = ok.clone();
        change(&mut r);
        let mut set = ValidatorSet::new();
        set.put(r);
        set.check(seats)
    };
    // The wrong round: the one for a height in the middle of a round.
    assert!(broken(&|r| pending(r, "c1b", 53, 2)).is_err());
    assert!(broken(&|r| pending(r, "c1b", 10, 3)).is_err());
    assert!(broken(&|r| pending(r, "c1b", 10, 2)).is_ok());
    // The same key twice in one record.
    assert!(broken(&|r| r.keys.node.key = key("c1")).is_err());
    assert!(broken(&|r| pending(r, "n1", 10, 2)).is_err());
    assert!(broken(&|r| pending(r, "c1", 10, 2)).is_err());
    // Terms out of range.
    let terms = |share_bp, interval_days| ShareTerms {
        share_bp,
        interval_days,
        payout: account(9),
        changed_at: 3,
    };
    assert!(broken(&|r| r.terms = Some(terms(10_000, 7))).is_ok());
    assert!(broken(&|r| r.terms = Some(terms(10_001, 7))).is_err());
    assert!(broken(&|r| r.terms = Some(terms(0, 2))).is_err());
    assert!(broken(&|r| r.terms = Some(terms(500, 1))).is_ok());
}

/// The index of a set of validators, with the memberships the registrations and updates give.
fn index_of(set: &ValidatorSet) -> KeyIndex {
    let mut index = KeyIndex::new();
    for r in set.iter() {
        index.add(
            r.keys.consensus.key_id(),
            Membership::new(MembershipRole::Consensus, r.account),
        );
        index.add(
            r.keys.node.key_id(),
            Membership::new(MembershipRole::Node, r.account),
        );
        if let Some((p, _)) = &r.keys.pending_consensus {
            index.add(
                p.key_id(),
                Membership::new(MembershipRole::Consensus, r.account),
            );
        }
    }
    index
}

#[test]
fn the_index_is_checked_against_the_validator_records() {
    let mut set = ValidatorSet::new();
    let mut a = record(1, "c1", "n1", 1);
    pending(&mut a, "c1b", 2, 2);
    set.put(a);
    // Two validators share one node key.
    set.put(record(2, "c2", "n1", 1));
    let index = index_of(&set);
    index.check_validators(&set).unwrap();

    // A missing membership, for each of the three keys.
    for label in ["c1", "n1", "c1b"] {
        let mut broken = index.clone();
        let id = key(label).key_id();
        let held: Vec<Membership> = broken.memberships(&id).unwrap().iter().copied().collect();
        for m in held {
            broken.remove(&id, &m);
        }
        assert!(broken.check_validators(&set).is_err(), "{label}");
    }
    // A server membership of an account that is not a validator.
    let mut stray = index.clone();
    stray.add(
        key("n9").key_id(),
        Membership::new(MembershipRole::Node, account(9)),
    );
    assert!(stray.check_validators(&set).is_err());
    // A server key that is also an account key, a second consensus holder, a node key on a consensus key.
    let mut crossed = index.clone();
    crossed.add(
        key("c2").key_id(),
        Membership::new(MembershipRole::Account, account(5)),
    );
    assert!(crossed.check_validators(&set).is_err());
    let mut shared = index.clone();
    shared.add(
        key("c2").key_id(),
        Membership::new(MembershipRole::Consensus, account(1)),
    );
    assert!(shared.check_validators(&set).is_err());
    let mut mixed = index.clone();
    mixed.add(
        key("c2").key_id(),
        Membership::new(MembershipRole::Node, account(1)),
    );
    assert!(mixed.check_validators(&set).is_err());
    // A replaced key keeps its membership, and an account-side key may be anywhere else.
    let mut extra = index.clone();
    extra.add(
        key("old").key_id(),
        Membership::new(MembershipRole::Consensus, account(1)),
    );
    extra.add(
        key("a1").key_id(),
        Membership::new(MembershipRole::Account, account(5)),
    );
    extra.add(
        key("a1").key_id(),
        Membership::new(MembershipRole::Member, account(6)),
    );
    extra.check_validators(&set).unwrap();
}

// ---- the property ------------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A small world: validators, the key index, and the height. Effects are those of the handlers.
struct World {
    set: ValidatorSet,
    index: KeyIndex,
    height: u32,
    seats: u8,
    next_round: u32,
}

const KEYS: u64 = 10;
const SENDERS: u64 = 5;

impl World {
    fn new(seats: u8) -> World {
        World {
            set: ValidatorSet::new(),
            index: KeyIndex::new(),
            height: 1,
            seats,
            next_round: 2,
        }
    }

    fn step(&mut self, rng: &mut Rng) {
        let sender = account(1 + u8::try_from(rng.below(SENDERS)).unwrap());
        let k = pool(rng.below(KEYS));
        let id = k.key_id();
        let carried = (rng.below(5) == 0).then(|| pool(rng.below(KEYS)).key_id());
        match rng.below(8) {
            // VALIDATOR_REGISTER with two keys.
            0 | 1 => {
                let other = pool(rng.below(KEYS));
                if self.set.get(&sender).is_some() || other.key_id() == id {
                    return;
                }
                let ok = self
                    .index
                    .check_introduction(&id, &Introduction::ConsensusKey { carried })
                    .and_then(|()| {
                        self.index
                            .check_introduction(&other.key_id(), &Introduction::NodeKey { carried })
                    });
                if ok.is_ok() {
                    let r = ValidatorRecord::registered_at(
                        sender,
                        Name::new("abc").unwrap(),
                        k,
                        other.clone(),
                        self.height,
                    );
                    self.index
                        .add(id, Membership::new(MembershipRole::Consensus, sender));
                    self.index.add(
                        other.key_id(),
                        Membership::new(MembershipRole::Node, sender),
                    );
                    self.set.put(r);
                }
            }
            // VALIDATOR_UPDATE, node key (replaced at once) or consensus key (pending).
            2..=4 => {
                let Some(current) = self.set.get(&sender).cloned() else {
                    return;
                };
                let consensus = rng.below(2) == 0;
                let (now, introduction) = if consensus {
                    (
                        current.keys.consensus.key_id(),
                        Introduction::ConsensusKey { carried },
                    )
                } else {
                    (
                        current.keys.node.key_id(),
                        Introduction::NodeKey { carried },
                    )
                };
                if id == now || self.index.check_introduction(&id, &introduction).is_err() {
                    return;
                }
                if consensus && current.keys.pending_consensus.is_some() {
                    return;
                }
                let mut updated = current;
                let record = KeyRecord {
                    key: k,
                    since: self.height,
                };
                if consensus {
                    let round = enactment_round(self.height, self.seats).unwrap();
                    updated.keys.pending_consensus = Some((record, round));
                    self.index
                        .add(id, Membership::new(MembershipRole::Consensus, sender));
                } else {
                    updated.keys.node = record;
                    self.index
                        .add(id, Membership::new(MembershipRole::Node, sender));
                }
                self.set.put(updated);
            }
            // Account-side introductions: a first key, a second key, a multisig member.
            5 => {
                if self
                    .index
                    .check_introduction(&id, &Introduction::FirstTransactionKey)
                    .is_ok()
                {
                    self.index
                        .add(id, Membership::new(MembershipRole::Account, sender));
                }
            }
            6 => {
                if self
                    .index
                    .check_introduction(&id, &Introduction::SecondOrRotationKey)
                    .is_ok()
                {
                    self.index
                        .add(id, Membership::new(MembershipRole::Second, sender));
                    self.index
                        .add(id, Membership::new(MembershipRole::Proven, sender));
                }
            }
            _ => {
                let intro = Introduction::MultisigMember {
                    account_key: None,
                    second_key: None,
                    carried,
                };
                if self.index.check_introduction(&id, &intro).is_ok() {
                    self.index
                        .add(id, Membership::new(MembershipRole::Member, sender));
                }
            }
        }
    }

    /// Advance the height by one block; at a round start enact that round's keys.
    fn advance(&mut self) {
        self.height += 1;
        let round = round_of(self.height, self.seats).unwrap();
        while self.next_round <= round {
            self.set.enact_pending(self.next_round).unwrap();
            self.next_round += 1;
        }
    }

    fn check(&self) {
        self.set.check(self.seats).unwrap();
        self.index.check_validators(&self.set).unwrap();
    }
}

#[test]
fn random_sequences_keep_every_invariant_of_the_keys() {
    let mut accepted_updates = 0u64;
    let mut shared_node_keys = 0u64;
    let mut enacted = 0u64;
    for seed in 0..2_000u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let seats = [1u8, 2, 3, 5][usize::try_from(seed % 4).unwrap()];
        let mut world = World::new(seats);
        for _ in 0..60 {
            world.step(&mut rng);
            if rng.below(3) == 0 {
                let before: BTreeSet<_> = world
                    .set
                    .iter()
                    .filter(|r| r.keys.pending_consensus.is_some())
                    .map(|r| r.account)
                    .collect();
                world.advance();
                let after = world
                    .set
                    .iter()
                    .filter(|r| r.keys.pending_consensus.is_some())
                    .count();
                enacted += u64::try_from(before.len().saturating_sub(after)).unwrap();
                world.check();
            }
        }
        world.check();
        accepted_updates += u64::try_from(
            world
                .set
                .iter()
                .filter(|r| r.keys.node.since > r.registered)
                .count(),
        )
        .unwrap();
        // Count validators that share a node key at the end.
        let mut seen = BTreeSet::<KeyId>::new();
        for r in world.set.iter() {
            if !seen.insert(r.keys.node.key_id()) {
                shared_node_keys += 1;
            }
        }
    }
    // The generator reaches the interesting cases.
    assert!(accepted_updates > 100, "{accepted_updates} node updates");
    assert!(shared_node_keys > 20, "{shared_node_keys} shared node keys");
    assert!(enacted > 100, "{enacted} enactments");
}

#[test]
fn an_update_takes_effect_at_the_round_the_specification_tables() {
    // operations.md, VALIDATOR_UPDATE: the height from which the new key is in force, for an update
    // carried at the height, with 53 seats; round r starts at height (r - 1) * 53 + 1.
    let table = [
        (2u32, 54u32),
        (52, 54),
        (53, 107),
        (54, 107),
        (105, 107),
        (106, 160),
        (107, 160),
        (159, 213),
        (160, 213),
    ];
    for (carried, effective) in table {
        let round = enactment_round(carried, 53).unwrap();
        assert_eq!((round - 1) * 53 + 1, effective, "carried at {carried}");
        // The key is never in force in the very next block.
        assert!((round - 1) * 53 + 1 > carried + 1);
    }
    // The same rule for another number of seats: the first, a middle and the last block of a round.
    for seats in [1u8, 2, 3, 7] {
        let l = u32::from(seats);
        for carried in 1..=(5 * l) {
            let round = enactment_round(carried, seats).unwrap();
            let own = round_of(carried, seats).unwrap();
            let last = carried % l == 0;
            assert_eq!(
                round,
                own + if last { 2 } else { 1 },
                "{seats} seats, height {carried}"
            );
        }
    }
}
