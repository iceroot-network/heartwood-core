//! The stall rule inside the state (`docs/finality.md` section 13) on a chain whose milestone sets
//! `finality.rulesFrom` with the gate devnet's thresholds (the alert at 1 round, the pause at 2),
//! built of real blocks by slot (valid signatures, the real handlers, the finality fields an honest
//! forger writes).
//!
//! Five seats (`T = 4`). In rounds 1 to 3 only three validators produce, so no height reaches four
//! prevotes and the finalized height stays at the anchor; from round 4 every validator produces and
//! finality resumes. At every block:
//! - the record of the last advance before it is the one the specification gives from the chain
//!   prefix (the newest block whose application advanced the finalized height, else the genesis
//!   block, which applies the anchor), and so is the record after it;
//! - the state's pause of a block of its round is the one the specification gives: paused from 2
//!   rounds after the round of the last advance.
//!
//! The blocks of the pause carry only kinds of the pause list (a validator key update and a
//! registration), and the block after the first advance carries a vote, which the pause would
//! refuse. Whether a block that carries a refused kind is a test of this kind is not settled: no
//! such block is made here. Nothing here alters a byte or a signature.

mod fin12_world;

use fin12_world::{POLICY, World, milestones_with};
use heartwood_crypto::transactions::builders::{Builder, genesis_issue};
use heartwood_crypto::transactions::types::{Operation, ResignKind, RotateTarget};
use heartwood_crypto::transactions::{MemberKey, public_key_of};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Amount, AnyPublicKey, AnySecretKey, KeyRole};
use heartwood_state::State;
use heartwood_state::errors::ApplyError;
use heartwood_state::finality::stall::{
    LastAdvance, Level, Pause, PauseKind, StallStatus, pause_kind,
};
use heartwood_transactions::Handlers;

const SEATS: u8 = 5;
const ALERT: u32 = 1;
const PAUSE: u32 = 2;

/// What one block of the chain was: its height and round, the pause it was judged under, and
/// whether its application advanced the finalized height.
#[derive(Debug, Clone, Copy)]
struct Step {
    height: u32,
    round: u32,
    pause: Pause,
    advanced: bool,
}

/// The record the specification gives after `steps`: the newest block whose application advanced
/// the finalized height, else the genesis block (round 1, height 1).
fn expected(steps: &[Step]) -> LastAdvance {
    (steps.iter().rev().find(|step| step.advanced)).map_or(LastAdvance::at_anchor(1, 1), |step| {
        LastAdvance {
            round: step.round,
            height: step.height,
        }
    })
}

fn pause_of(round: u32, record: LastAdvance) -> Pause {
    if round.saturating_sub(record.round) >= PAUSE {
        Pause::Paused
    } else {
        Pause::Free
    }
}

struct Chain {
    world: World,
    steps: Vec<Step>,
}

impl Chain {
    fn step(
        &mut self,
        slot: u32,
        transactions: Vec<heartwood_crypto::transactions::Transaction<Operation>>,
    ) {
        let world = &mut self.world;
        let round = world.round_of_slot(slot);
        let record = expected(&self.steps);
        let want = pause_of(round, record);
        assert_eq!(world.state.last_advance(), Some(record), "slot {slot}");
        assert_eq!(world.state.pause_at(round), want, "slot {slot}");
        let before = world.state.finalized_height().expect("a tally");
        world.step(slot, transactions);
        let after = world.state.finalized_height().expect("a tally");
        self.steps.push(Step {
            height: world.state.height(),
            round,
            pause: want,
            advanced: after > before,
        });
        assert_eq!(
            world.state.last_advance(),
            Some(expected(&self.steps)),
            "slot {slot}"
        );
    }

    /// The state at `height` as the chain made it.
    fn at(&self, height: u32) -> &State {
        &self.world.history[usize::try_from(height - 1).expect("an index")]
    }

    /// The first height whose block advanced the finalized height.
    fn first_advance(&self) -> u32 {
        (self.steps.iter().find(|step| step.advanced))
            .expect("finality resumed")
            .height
    }
}

/// The chain of the module documentation: a vote for each validator in round 1, a stall of three
/// rounds with a key update and a registration in the pause, then every slot until finality has
/// advanced and two more blocks, the first of them with a vote.
fn build() -> Chain {
    let world = World::enforcing(SEATS, 5, 1, ALERT, PAUSE);
    let mut chain = Chain {
        world,
        steps: Vec::new(),
    };
    let validators: Vec<Address> = chain.world.validators.iter().map(|v| v.address).collect();
    let few = &validators[..3];
    // Each voter names one validator, so that every seat has a weight and the registered spare
    // account (no weight) takes none.
    let mut votes: Vec<_> = (0..5)
        .map(|voter| {
            let name = chain.world.name_of(&validators[voter]);
            chain.world.vote(voter, &name)
        })
        .collect();
    let mut key_update = None;
    let mut registered = false;
    for slot in 1..15 {
        if !few.contains(&chain.world.producer_of(slot)) {
            continue;
        }
        let round = chain.world.round_of_slot(slot);
        let transactions = if round == 1 {
            std::mem::take(&mut votes)
        } else if round == 3 && key_update.is_none() {
            let (tx, _fresh) = chain.world.key_update(&validators[3]);
            key_update = Some(slot);
            vec![tx]
        } else if round == 3 && !registered {
            registered = true;
            vec![chain.world.register(0, "spareone")]
        } else {
            vec![]
        };
        chain.step(slot, transactions);
    }
    assert!(votes.is_empty(), "round 1 carried the votes");
    assert!(key_update.is_some() && registered, "round 3 carried both");
    assert_eq!(chain.world.state.finalized_height(), Some(1), "the stall");
    // Every slot from round 4 until the block after the first advance, which carries a vote.
    let mut slot = 15;
    let mut after_advance = 0;
    while after_advance < 3 {
        assert!(
            slot < 60,
            "finality resumes within the rounds the chain has"
        );
        let transactions = if after_advance == 1 {
            let name = chain.world.name_of(&validators[1]);
            vec![chain.world.vote(0, &name)]
        } else {
            vec![]
        };
        chain.step(slot, transactions);
        if after_advance > 0 || chain.steps.last().is_some_and(|step| step.advanced) {
            after_advance += 1;
        }
        slot += 1;
    }
    chain
}

#[test]
fn the_record_and_the_pause_follow_the_chain_prefix() {
    let chain = build();
    let genesis = &chain.world.genesis;
    assert_eq!(genesis.last_advance(), Some(LastAdvance::at_anchor(1, 1)));
    assert_eq!(
        genesis.stall_status(),
        Some(StallStatus {
            level: Level::Ok,
            rounds_since_progress: 0,
            last_finalized_at: 1,
        })
    );
    // Round 2 is reported stalled and round 3 is paused before any finalization.
    let in_round = |round: u32| chain.steps.iter().filter(move |s| s.round == round);
    assert!(
        in_round(1)
            .chain(in_round(2))
            .all(|s| s.pause == Pause::Free)
    );
    assert!(in_round(3).count() > 0 && in_round(3).all(|s| s.pause == Pause::Paused));
    let stalled = chain.at(in_round(2).next_back().expect("a block").height);
    assert_eq!(
        stalled.stall_status().map(|s| s.level),
        Some(Level::Stalled)
    );
    // The block that advances the finalized height is still judged under the pause; the one after
    // it is free and carried a vote.
    let first = chain.first_advance();
    let index = chain
        .steps
        .iter()
        .position(|s| s.height == first)
        .expect("a step");
    assert_eq!(chain.steps[index].pause, Pause::Paused);
    assert_eq!(chain.steps[index + 1].pause, Pause::Free);
    eprintln!(
        "{} blocks; rounds 1 to 3 hold {} of them; the first advance at height {first} in round {}; \
         {} blocks paused",
        chain.steps.len(),
        chain.steps.iter().filter(|s| s.round <= 3).count(),
        chain.steps[index].round,
        chain
            .steps
            .iter()
            .filter(|s| s.pause == Pause::Paused)
            .count()
    );
    let tip = chain.world.state.stall_status().expect("a status");
    assert_eq!(tip.level, Level::Ok);
    assert_eq!(
        Some(tip.last_finalized_at),
        chain.world.state.last_advance().map(|l| l.height)
    );
}

#[test]
fn a_revert_and_a_new_apply_give_back_the_record_across_the_pause_and_its_lift() {
    let chain = build();
    let mut state = chain.world.state.clone();
    while state.height() > 1 {
        state.revert_last_block().expect("reverted");
        assert_eq!(
            &state,
            chain.at(state.height()),
            "height {}",
            state.height()
        );
        assert_eq!(
            state.last_advance(),
            chain.at(state.height()).last_advance()
        );
    }
    for block in &chain.world.blocks {
        chain.world.apply_to(&mut state, block).expect("applied");
        assert_eq!(&state, chain.at(state.height()));
    }
}

#[test]
fn a_block_under_values_that_disagree_with_the_state_on_the_rule_is_an_invariant_error() {
    let chain = build();
    let lifted = milestones_with(SEATS, true);
    let mut state = chain.at(1).clone();
    let block = &chain.world.blocks[0];
    let refused = state.apply_block_in(
        &chain.world.rules,
        &Handlers,
        lifted.at(2),
        &chain.world.scope,
        &POLICY,
        &block.input(),
    );
    assert!(matches!(refused, Err(ApplyError::State(_))), "{refused:?}");
    assert_eq!(&state, chain.at(1));
}

#[test]
fn each_operation_is_of_the_pause_list_or_not_as_the_list_says() {
    let mut world = World::enforcing(SEATS, 1, 1, ALERT, PAUSE);
    let validator = world.validators[0].address;
    let name = world.name_of(&validator);
    let (update, _) = world.key_update(&validator);
    let vote = world.vote(0, &name);
    let registration = world.register(0, "spareone");
    let kind = |tx: &heartwood_crypto::transactions::Transaction<Operation>| {
        pause_kind(&tx.unsigned().operation)
    };
    assert_eq!(kind(&update), Some(PauseKind::ValidatorUpdate));
    assert_eq!(kind(&registration), Some(PauseKind::ValidatorRegistration));
    assert_eq!(kind(&vote), None);
    let resign = |k| pause_kind(&Operation::ValidatorResign(k));
    assert_eq!(
        [
            resign(ResignKind::Temporary),
            resign(ResignKind::Permanent),
            resign(ResignKind::Revoke)
        ],
        [
            Some(PauseKind::ValidatorResignation),
            Some(PauseKind::ValidatorResignation),
            Some(PauseKind::ValidatorResignationRevoke)
        ]
    );
    assert_eq!(pause_kind(&Operation::NameRegister("anyname".into())), None);
    // Every operation that is not on the list, each the unsigned operation of a production builder.
    let off_list = off_list_operations(&world);
    assert_eq!(off_list.len(), 10);
    for (label, operation) in &off_list {
        assert_eq!(pause_kind(operation), None, "{label}");
        assert!(!Pause::Paused.allows(operation), "{label}");
        assert!(Pause::Free.allows(operation), "{label}");
    }
    assert!(Pause::Free.allows(&vote.unsigned().operation));
    assert!(!Pause::Paused.allows(&vote.unsigned().operation));
    assert!(Pause::Paused.allows(&update.unsigned().operation));
}

/// The ten operations of this release that are not of the pause list (`docs/finality.md` section
/// 13), each as the unsigned operation of a production builder, by the first validator of `world`
/// (the keys it carries are fresh and proved by the builder; nothing is signed or altered here
/// beyond what the builder does).
fn off_list_operations(world: &World) -> Vec<(&'static str, Operation)> {
    let sender = &world.validators[0];
    let holder = &world.validators[1];
    let other = world.validators[2].address;
    let fresh = || AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let b = Builder::new(
        sender.address,
        1,
        Amount::ZERO,
        &world.scope,
        &world.tx_rules,
    );
    let prove = |role| b.prove(role, &fresh()).expect("a proof");
    let issuance = genesis_issue(&[(other, Amount::new(5))], &world.tx_rules).expect("an issuance");
    let members: Vec<AnyPublicKey> = [fresh(), fresh()].iter().map(public_key_of).collect();
    let authorization = b
        .authorize_name_claim(
            "heldname",
            holder.address,
            1,
            100,
            &[MemberKey {
                member: 0,
                secret: &holder.secret,
            }],
        )
        .expect("an authorization");
    let unsigned = [
        ("transfer", b.transfer(&[(other, Amount::new(10))])),
        ("burn", b.burn(Amount::new(1))),
        ("vote", b.vote(&[("anyname", 10_000)])),
        (
            "secondKeyRegister",
            b.second_key_register(prove(KeyRole::Second)),
        ),
        (
            "keyRotate",
            b.key_rotate(RotateTarget::Account, prove(KeyRole::Account)),
        ),
        ("multisigRegister", b.multisig_register(2, &members)),
        ("nameRegister", b.name_register("anyname")),
        (
            "nameClaim",
            b.name_claim("heldname", holder.address, 1, 100, authorization),
        ),
        ("shareDeclare", b.share_declare(1000, 7, other)),
    ];
    let mut operations = vec![("genesisIssue", issuance.operation)];
    for (label, built) in unsigned {
        operations.push((label, built.expect(label).operation));
    }
    operations
}

/// The finality-rules section of the digest along the chain: none at the genesis block, then at
/// every height the hash of the rules record of the state, whose record reads back to itself; at
/// the tip every validator has a key history, the validator whose key update the start of round 4
/// enacted has its replaced key's id with rounds 1 to 3, and the validator registered in round 3
/// has its key since round 3.
#[test]
fn the_finality_rules_section_is_the_hash_of_the_rules_record_from_the_lift() {
    use heartwood_finality::rules_record::{IdHistory, RulesRecord};
    use heartwood_state::digest::{FINALITY_RULES_SECTION, csd2, section_hash};
    use heartwood_state::finality::penalties::penalty_params;
    let chain = build();
    let genesis = csd2(&chain.world.genesis).expect("a digest");
    assert_eq!((genesis.finality, genesis.finality_rules), (None, None));
    let params = penalty_params(chain.world.milestones.at(1));
    for state in &chain.world.history[1..] {
        let record = state.rules().expect("an enforcing chain").record();
        let digest = csd2(state).expect("a digest");
        let section = section_hash(FINALITY_RULES_SECTION, &record.payload());
        assert_eq!(
            digest.finality_rules,
            Some(section),
            "height {}",
            state.height()
        );
        assert_eq!(RulesRecord::decode(&record.encode(), &params), Ok(record));
    }
    let tip = &chain.world.state;
    let record = tip.rules().expect("an enforcing chain").record();
    let accounts: Vec<Address> = tip
        .ledger()
        .validators()
        .iter()
        .map(|v| v.account)
        .collect();
    assert!(record.history.keys().eq(accounts.iter()));
    assert_eq!(accounts.len(), usize::from(SEATS) + 1);
    let updated = chain.world.validators[3].address;
    let old = (chain.world.genesis.ledger().validators().get(&updated))
        .expect("a validator")
        .keys
        .consensus
        .key_id();
    let want = IdHistory {
        since_round: 4,
        entries: vec![(old, 1, 3)],
    };
    assert_eq!(record.history.get(&updated), Some(&want));
    let first = chain.world.genesis.ledger().validators();
    let spare = (accounts.iter())
        .find(|a| first.get(a).is_none())
        .expect("the registered validator");
    let registered = IdHistory {
        since_round: 3,
        entries: Vec::new(),
    };
    assert_eq!(record.history.get(spare), Some(&registered));
    assert_eq!(Some(record.stall), tip.last_advance());
}

/// The same blocks under the milestone that only lifts the fields (no `finality.rulesFrom`) make a
/// chain with no rules state, no record of the last advance and no pause at any stall length, whose
/// digest has the same eight section hashes and the same finality section hash as the enforcing
/// chain at every height: the record of the enforcing chain is in its tenth section only. At the
/// genesis block, where no chain has a finality or a finality-rules section, the two digests are
/// equal; above it they differ by the tenth section.
#[test]
fn the_enforcing_chain_has_the_sections_of_the_lifted_chain_of_the_same_blocks_and_its_own_tenth() {
    use heartwood_state::ApplyContext;
    use heartwood_state::digest::csd2;
    let chain = build();
    let lifted = milestones_with(SEATS, true);
    let genesis = &chain.world.genesis_block;
    let scope = fin12_world::ceremony_scope();
    let ctx = ApplyContext {
        height: 1,
        params: lifted.at(1),
        scope: &scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    };
    let mut state = State::from_genesis(&Handlers, &ctx, &genesis.input()).expect("genesis");
    assert_eq!(state.last_advance(), None);
    assert!(state.rules().is_none());
    let digest = csd2(&state).expect("a digest");
    assert_eq!(digest, csd2(&chain.world.genesis).expect("a digest"));
    for block in &chain.world.blocks {
        assert_eq!(state.pause_at(u32::MAX), Pause::Free);
        state
            .apply_block_in(
                &chain.world.rules,
                &Handlers,
                lifted.at(block.header.height),
                &chain.world.scope,
                &POLICY,
                &block.input(),
            )
            .expect("applied");
        assert_eq!(state.stall_status(), None);
        assert!(state.rules().is_none());
        let height = state.height();
        let ours = csd2(&state).expect("a digest");
        let theirs = csd2(chain.at(height)).expect("a digest");
        assert_eq!(
            ours.section_hashes, theirs.section_hashes,
            "height {height}"
        );
        assert!(ours.finality.is_some(), "height {height}");
        assert_eq!(ours.finality, theirs.finality, "height {height}");
        assert_eq!(ours.finality_rules, None, "height {height}");
        assert!(theirs.finality_rules.is_some(), "height {height}");
        assert_ne!(ours.height_digest, theirs.height_digest, "height {height}");
    }
    assert_eq!(state.height(), chain.world.state.height());
}

/// The rules parts in the stored records: the chain record of every tip from the lift holds the set
/// change's part and the record of the last advance of the state, the genesis tip's none; the undo
/// record of every block reads back with its rules part, and the chain taken back block by block
/// through the records read back from their bytes, with no record held in memory, is the chain
/// as it was made, digest included. The state records of every height import to the state of that
/// height, the rules state included.
#[test]
fn the_stored_records_carry_the_rules_parts_and_revert_through_them() {
    use heartwood_state::digest::csd2;
    use heartwood_state::persist::{
        StoreForms, chain_record, decode_block_undo, decode_chain, encode_block_undo,
        export_records, import_records,
    };
    let chain = build();
    let forms = StoreForms::of(&chain.world.milestones).expect("the forms");
    assert!(forms.rules.is_some());
    for state in &chain.world.history {
        let record = chain_record(state).expect("the chain record");
        let (_, _, _, _, rules) = decode_chain(&record, &forms).expect("it reads back");
        let want = (state.rules().filter(|_| state.height() > 1))
            .map(|r| (*r.set_change(), r.stall().last()));
        assert_eq!(rules, want, "height {}", state.height());
    }
    for state in &chain.world.history {
        let records = export_records(state).expect("the records");
        let back = import_records(&records, &forms).expect("the import");
        assert_eq!(&back, state, "height {}", state.height());
        assert_eq!(back.last_advance(), state.last_advance());
    }
    let mut state = chain.world.state.clone_without_journal();
    while state.height() > 1 {
        let height = state.height();
        let undo = chain.at(height).undo_at(height).expect("held");
        let bytes = encode_block_undo(undo).expect("encoded");
        let read = decode_block_undo(&bytes, height, &forms).expect("decoded");
        assert_eq!(&read, undo, "height {height}");
        state.push_undo(height, read).expect("put back");
        state
            .revert_last_block()
            .expect("a revert through the stored record");
        let want = chain.at(height - 1);
        assert_eq!(&state, want, "height {}", height - 1);
        assert_eq!(
            csd2(&state).expect("a digest"),
            csd2(want).expect("a digest")
        );
    }
}
