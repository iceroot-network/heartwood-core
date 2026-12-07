//! The node's round answer against the processor's rule 4, on a chain by slot whose finality
//! fields are lifted at height 1.
//!
//! Every lifted block carries the set hash of the seats and keys that the relay's round answer
//! names, and the processor judges that hash against the seats and keys it derives from the state
//! (`expected_set_hash`). If the two ever disagree, every lifted block fails rule 4 and the chain
//! stops at the lift. Here the answer is the node's own (`heartwood_core::app::rounds::
//! current_round`, over the committed view the node publishes), asked in every slot of a chain that
//! the forger and the processor build with the production paths; its `validators`, hashed as the
//! forger hashes them, are compared with `expected_set_hash` for the block of that slot.
//!
//! The chain is the lifted stand-in of the forger's tests (a real state, real blocks signed with
//! the keys in force, the processor taking each one), so a rule 4 that did not hold would stop the
//! chain as well. Every input is legal: the production builders for the transactions, the keys the
//! chain registered or the replacement a key update carried, the clock of the slot. No byte of a
//! block is altered.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../forger/tests/support/lifted_chain.rs"]
mod lifted_chain;

use std::sync::{Arc, PoisonError};

use common::Scratch;
use heartwood_blockchain::Committed;
use heartwood_blockchain::chain_state::{params_for_next, round_rules};
use heartwood_blockchain::processor::header_fields::expected_set_hash;
use heartwood_core::app::rounds::current_round;
use heartwood_crypto::Network;
use heartwood_crypto::blocks::{BlockHeader, BodySummary, validator_set_hash};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_forger::ForgerService;
use heartwood_forger::forger_service::AttemptEnd;
use heartwood_kernel::Clock;
use heartwood_p2p::chain::ChainBlock;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, AnySecretKey, Hrp, KeyId};
use lifted_chain::{
    BLOCK_TIME, HeldKey, LiftedRelay, World, chain_of, first_start_service, hold_all,
    register_validator, replace_key,
};

/// 2026-01-01T00:00:00Z, the network's epoch, in milliseconds since the Unix epoch. The stand-in's
/// clock counts from its own epoch 0, so the node's clock is the stand-in's shifted by this.
const EPOCH_MS: i64 = 1_767_225_600_000;

/// What one comparison saw.
#[derive(Debug, Clone, Copy)]
struct Seen {
    slot: u32,
    /// The height of the tip the question was asked at.
    tip: u32,
    /// The slot was asked about from a tip many slots behind it (a peek ahead).
    ahead: bool,
    /// The hash both sides agreed on.
    hash: [u8; 32],
    /// The round of the slot, and the round the state is in.
    round: u32,
    state_round: u32,
    /// How many validators are registered, and how many the round seats.
    registered: usize,
    seated: usize,
    /// The answer seats the account the probe watches (see [`Probe::watch`]).
    watched_seated: bool,
}

impl Seen {
    /// The block of the slot opens a round the state is not yet in.
    fn opens(&self) -> bool {
        self.round > self.state_round
    }

    /// The block of the slot opens a round that is more than one past the state's: a round
    /// between stayed empty.
    fn opens_after_a_gap(&self) -> bool {
        self.round > self.state_round + 1
    }
}

/// The node's committed view of the stand-in's chain, kept the way the node keeps its own: built at
/// the genesis block and advanced block by block, and the round answer asked of it and of a view
/// built afresh from the state (a node that just started).
struct Probe {
    network: Network,
    committed: Committed,
    /// An account whose seat in the answer is recorded in [`Seen::watched_seated`].
    watch: Option<Address>,
}

impl Probe {
    fn new(world: &World) -> Probe {
        let network = Network::load(
            r#"{"name": "devnet", "chainId": 27668, "hrp": "tice", "genesisHash": null,
            "epoch": "2026-01-01T00:00:00Z", "token": {"symbol": "ROOT", "decimals": 18},
            "slip44": 1, "ports": {"p2p": 27668, "api": 27669, "indexer": 27670}}"#,
        )
        .expect("a network");
        let committed = world.relay.with_state(|state| {
            Committed::from_state(state, &world.net.milestones, Vec::new()).expect("a view")
        });
        Probe {
            network,
            committed,
            watch: None,
        }
    }

    /// The view follows the state, which is at most one block ahead of it.
    fn follow(&mut self, world: &World) {
        let state = (world.relay.state.lock()).unwrap_or_else(PoisonError::into_inner);
        if state.height() == self.committed.tip.height {
            return;
        }
        assert_eq!(state.height(), self.committed.tip.height + 1);
        self.committed = (self.committed)
            .advance(&state, &world.net.milestones, Vec::new(), true)
            .expect("the view advances");
    }

    /// The set hash of the node's round answer in `slot`, and the processor's expected set hash
    /// for the block of that slot: equal, or the test fails.
    fn check(&mut self, world: &World, slot: u32) -> Seen {
        self.follow(world);
        world.clock.set_slot(slot);
        let now_ms = EPOCH_MS + world.clock.now_ms();
        let milestones = &world.net.milestones;
        let state = (world.relay.state.lock()).unwrap_or_else(PoisonError::into_inner);
        let tip_bytes = match state.height() {
            1 => world.net.genesis.bytes.clone(),
            height => world.relay.blocks.lock().unwrap()[&height].clone(),
        };
        let tip = ChainBlock::decode(&tip_bytes).expect("the tip");
        let answer = current_round(&self.committed, &tip, milestones, &self.network, now_ms)
            .expect("the round answer");
        let fresh = Committed::from_state(&state, milestones, Vec::new()).expect("a view");
        let restarted =
            current_round(&fresh, &tip, milestones, &self.network, now_ms).expect("an answer");

        // What the forger hashes: the seated validators of the answer with the key id each names.
        let seats = |round: &heartwood_p2p_wire::internal::CurrentRound| -> Vec<(Address, KeyId)> {
            (round.validators.iter())
                .map(|wallet| {
                    (
                        wallet.address(Hrp::Tice).expect("an address"),
                        wallet
                            .enacted_consensus_key_id()
                            .expect("a key id")
                            .expect("a key"),
                    )
                })
                .collect()
        };
        assert_eq!(
            seats(&answer),
            seats(&restarted),
            "slot {slot}: the view kept block by block and the view of a started node differ"
        );
        let chain = chain_of(&world.net);
        let production =
            validator_set_hash(chain.chain_id, &chain.genesis_hash, 0, &seats(&answer));

        // What the processor expects of the block of the slot after the tip.
        let height = state.height() + 1;
        let timestamp = slot * BLOCK_TIME;
        let header = BlockHeader {
            height,
            timestamp,
            ..BlockHeader::genesis(
                [0; 32],
                &BodySummary {
                    count: 0,
                    payload_length: 0,
                    payload_root: [0; 32],
                    witness_root: [0; 32],
                },
            )
        };
        let rules = round_rules(milestones, height).expect("round rules");
        let params = params_for_next(milestones, &rules, &state, timestamp).expect("values");
        let rule = expected_set_hash(
            &state,
            &rules,
            params,
            (chain.chain_id, &chain.genesis_hash),
            &header,
        )
        .expect("the expected set hash");
        assert_eq!(
            production, rule,
            "slot {slot} (height {height}): the node's round answer and rule 4 name different sets"
        );
        Seen {
            slot,
            tip: state.height(),
            ahead: false,
            hash: rule,
            round: u32::try_from(answer.current).expect("a round"),
            state_round: state.round().number(),
            registered: answer.all_validators.len(),
            seated: answer.validators.len(),
            watched_seated: self.watch.is_some_and(|watched| {
                answer
                    .validators
                    .iter()
                    .any(|wallet| wallet.address(Hrp::Tice).ok() == Some(watched))
            }),
        }
    }
}

/// Walk slots 1 to `to`: before each, the comparison for that slot and for the slot nine on (two
/// rounds ahead, past a round that may stay empty); then the forger forges the slot, unless it is
/// `missed` or scheduled to a validator the forger does not hold, and the processor takes the
/// block. `pool_at` gives the transactions the relay offers for the slot. The slots of validators
/// the forger does not hold come back with the comparisons.
async fn walk(
    world: &World,
    probe: &mut Probe,
    service: &ForgerService<LiftedRelay>,
    missed: &[u32],
    to: u32,
    pool_at: impl Fn(&World, u32) -> Vec<Transaction<Operation>>,
) -> (Vec<Seen>, Vec<u32>) {
    let mut seen = Vec::new();
    let mut not_held = Vec::new();
    let mut forged = 0;
    for slot in 1..=to {
        world.relay.set_pool(&pool_at(world, slot));
        seen.push(probe.check(world, slot));
        seen.push(Seen {
            ahead: true,
            ..probe.check(world, slot + 9)
        });
        if missed.contains(&slot) {
            continue;
        }
        match world.attempt(service, slot).await {
            Ok(AttemptEnd::Forged { .. }) => forged += 1,
            Ok(AttemptEnd::NotOurs) => not_held.push(slot),
            other => panic!("slot {slot}: {other:?}"),
        }
    }
    world.accepted(forged);
    (seen, not_held)
}

/// A forger that holds every validator of the network, with the replacement `held` when given.
fn forger(
    world: &World,
    name: &str,
    held: Option<(usize, &Arc<HeldKey>, u32)>,
) -> (ForgerService<LiftedRelay>, Scratch) {
    let dir = Scratch::new(name);
    let validators = hold_all(&world.net, held);
    let service = first_start_service(&world.net, &world.relay, &world.clock, &dir, validators);
    (service, dir)
}

fn replacement() -> Arc<HeldKey> {
    Arc::new(HeldKey {
        secret: AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
    })
}

fn no_pool(_: &World, _: u32) -> Vec<Transaction<Operation>> {
    Vec::new()
}

/// The comparisons that must have happened for a run to say anything: a slot inside the state's
/// round, an opener, and an opener after a round that stayed empty.
fn covered(seen: &[Seen]) {
    assert!(seen.iter().any(|s| !s.opens()), "no slot inside a round");
    assert!(seen.iter().any(Seen::opens), "no opener");
    assert!(
        seen.iter().any(Seen::opens_after_a_gap),
        "no opener after an empty round"
    );
    assert!(seen.iter().any(|s| s.round >= 3), "no later round");
}

/// Inside a round, at openers, after missed slots and after empty rounds, with a validator that
/// registers in the second slot and that a later round seats: the round answer names the set the
/// processor expects, a seat joining the set included, and the list of every registered validator
/// is not the list of seats.
#[tokio::test]
async fn the_round_answer_names_the_set_the_processor_expects_in_a_round_and_at_openers() {
    let world = World::new(true);
    let mut probe = Probe::new(&world);
    let consensus = replacement();
    let node = AnySecretKey::MlDsa65(MlDsaSeed::generate().unwrap());
    // The newcomer is a fresh account whose address sorts below every genesis validator's. No
    // account carries a vote weight on this network, so the ranking falls back to the address, and
    // the newcomer ranks first and is seated by every round planned after its registration.
    let lowest = (world.net.validators.iter())
        .map(|validator| validator.account.address)
        .min()
        .expect("a validator");
    let newcomer = std::iter::repeat_with(common::actor)
        .take(10_000)
        .find(|account| account.address < lowest)
        .expect("an account below the lowest validator");
    probe.watch = Some(newcomer.address);
    let (service, _dir) = forger(&world, "fin2c-plain", None);
    // The forger does not hold the newcomer's key, so the slots it is scheduled for pass.
    let (seen, not_held) = walk(
        &world,
        &mut probe,
        &service,
        &[3, 8, 9, 10, 11],
        20,
        |world, slot| match slot {
            1 => vec![world.relay.with_state(|state| {
                world
                    .net
                    .transfer(state, 0, newcomer.address, common::SUPPLY / 100)
            })],
            2 => vec![world.relay.with_state(|state| {
                register_validator(
                    &world.net,
                    state,
                    &newcomer,
                    "newcomer",
                    (&consensus.secret, &node),
                )
            })],
            _ => Vec::new(),
        },
    )
    .await;
    covered(&seen);
    // From the block of slot 2 (height 3) on, five validators are registered and four are seated.
    let (early, late): (Vec<&Seen>, Vec<&Seen>) = seen.iter().partition(|s| s.tip < 3);
    assert!(early.len() >= 4 && late.len() > 20);
    assert!(early.iter().all(|s| (s.registered, s.seated) == (4, 4)));
    assert!(late.iter().all(|s| (s.registered, s.seated) == (5, 4)));
    // The newcomer is seated by no answer before its registration, and by every opener after it:
    // the seat joins the set, and the set the rounds name changes with it.
    assert!(early.iter().all(|s| !s.watched_seated));
    assert!(
        seen.iter()
            .filter(|s| s.tip >= 3 && s.opens())
            .all(|s| s.watched_seated),
        "an opener after the registration does not seat the newcomer"
    );
    assert!(
        seen.iter().any(|s| s.tip >= 3 && s.opens()),
        "no opener after the registration"
    );
    assert!(
        seen.iter()
            .any(|s| s.watched_seated && s.hash != seen[0].hash)
    );
    // Its scheduled slots in the full rounds 4 and 5 (slots 12 to 19) come back as not held.
    assert!(
        not_held.iter().any(|slot| (12..20).contains(slot)),
        "the newcomer holds no slot of a full round"
    );
}

/// A consensus-key update made with the normal builder in the first round, enacted by the start of
/// the second: inside the first round the answer still names the registered key, at the opener of
/// the second it names the replacement, and the processor agrees at each slot.
#[tokio::test]
async fn the_round_answer_names_the_key_the_round_start_enacts_at_the_next_opener() {
    let world = World::new(true);
    let mut probe = Probe::new(&world);
    let held = replacement();
    let (service, _dir) = forger(&world, "fin2c-update", Some((1, &held, 2)));
    let (seen, not_held) = walk(
        &world,
        &mut probe,
        &service,
        &[3],
        12,
        |world, slot| match slot {
            1 => vec![
                world
                    .relay
                    .with_state(|state| replace_key(&world.net, state, 1, &held.secret)),
            ],
            _ => Vec::new(),
        },
    )
    .await;
    let at = |slot: u32| seen.iter().find(|s| s.slot == slot && !s.ahead).unwrap();
    // Round 1 holds slots 0 to 3, round 2 slots 4 to 7: the replacement changes the set from the
    // opener of round 2.
    assert!(!at(2).opens() && at(4).opens());
    assert_eq!(at(1).hash, at(3).hash);
    assert_ne!(at(3).hash, at(4).hash, "the round start enacts the key");
    assert_eq!(at(4).hash, at(7).hash);
    assert!(not_held.is_empty());
    covered(&seen);
}

/// The update is made in the second round and enacted by the start of the third; the block of the
/// update is not the last of its round.
#[tokio::test]
async fn an_update_made_in_a_later_round_is_named_from_the_round_that_enacts_it() {
    let world = World::new(true);
    let mut probe = Probe::new(&world);
    let held = replacement();
    let (service, _dir) = forger(&world, "fin2c-later", Some((2, &held, 3)));
    let (seen, not_held) = walk(
        &world,
        &mut probe,
        &service,
        &[6],
        14,
        |world, slot| match slot {
            5 => vec![
                world
                    .relay
                    .with_state(|state| replace_key(&world.net, state, 2, &held.secret)),
            ],
            _ => Vec::new(),
        },
    )
    .await;
    let at = |slot: u32| seen.iter().find(|s| s.slot == slot && !s.ahead).unwrap();
    assert_eq!(at(4).hash, at(7).hash, "round 2 keeps the registered key");
    assert_ne!(
        at(7).hash,
        at(8).hash,
        "the opener of round 3 enacts the key"
    );
    assert_eq!(at(8).hash, at(11).hash);
    assert!(not_held.is_empty());
    covered(&seen);
}

/// The update is made in the last slot of the first round and the second round is filled: the
/// opener of the second round does not enact it (the update's block is the last of its round), the
/// opener of the third does, and the processor agrees at each slot.
#[tokio::test]
async fn an_update_in_the_last_block_of_a_round_is_named_from_the_round_after_the_next() {
    let world = World::new(true);
    let mut probe = Probe::new(&world);
    let held = replacement();
    let (service, _dir) = forger(&world, "fin2c-last", Some((3, &held, 3)));
    let (seen, not_held) = walk(
        &world,
        &mut probe,
        &service,
        &[],
        12,
        |world, slot| match slot {
            3 => vec![
                world
                    .relay
                    .with_state(|state| replace_key(&world.net, state, 3, &held.secret)),
            ],
            _ => Vec::new(),
        },
    )
    .await;
    let at = |slot: u32| seen.iter().find(|s| s.slot == slot && !s.ahead).unwrap();
    assert!(at(4).opens());
    assert_eq!(
        at(3).hash,
        at(4).hash,
        "the opener of round 2 keeps the old key"
    );
    assert_eq!(at(4).hash, at(7).hash);
    assert_ne!(
        at(7).hash,
        at(8).hash,
        "the opener of round 3 enacts the key"
    );
    assert_eq!(at(8).hash, at(12).hash);
    assert!(not_held.is_empty());
    covered(&seen);
}

/// The update is made in the last slot of the first round, the second and third rounds stay empty,
/// and the first block after them opens the fourth: the round start of the second round does not
/// enact the key (one round after the carrying block), the third does (a whole round stayed
/// empty), and the opener of the fourth, which the processor takes, names it.
#[tokio::test]
async fn an_update_waits_through_empty_rounds_and_is_named_at_the_opener_that_follows_them() {
    let world = World::new(true);
    let mut probe = Probe::new(&world);
    let held = replacement();
    let (service, _dir) = forger(&world, "fin2c-empty", Some((3, &held, 3)));
    let missed: Vec<u32> = (4..=11).collect();
    let (seen, not_held) = walk(
        &world,
        &mut probe,
        &service,
        &missed,
        17,
        |world, slot| match slot {
            3 => vec![
                world
                    .relay
                    .with_state(|state| replace_key(&world.net, state, 3, &held.secret)),
            ],
            _ => Vec::new(),
        },
    )
    .await;
    let at = |slot: u32| seen.iter().find(|s| s.slot == slot && !s.ahead).unwrap();
    assert_eq!(at(3).hash, at(1).hash);
    assert_eq!(
        at(7).hash,
        at(3).hash,
        "round 2 is one round after the carrying block"
    );
    assert_ne!(at(8).hash, at(7).hash, "round 3 is two rounds after it");
    assert_eq!(at(8).hash, at(11).hash);
    assert!(at(12).opens_after_a_gap());
    assert_eq!(at(12).hash, at(8).hash);
    assert_eq!(at(16).hash, at(12).hash);
    assert!(not_held.is_empty());
    covered(&seen);
}
