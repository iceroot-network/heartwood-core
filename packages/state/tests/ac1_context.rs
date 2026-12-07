//! The values a transaction is judged with besides the ledger (`docs/spec/assets.md` section 10):
//! the slot of the block's own header and the finalized height as of the parent block.
//!
//! The chains are built of real blocks (valid signatures, the production builders, the real
//! handlers) with one vote in every block; a recording handler wraps the real one and keeps what
//! each transaction was handed. Slots are left empty on purpose, so the block's slot is not its
//! height less one. Nothing here alters a byte or a signature.

mod fin12_world;

use std::cell::RefCell;

use fin12_world::{POLICY, World};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_state::machine::State;
use heartwood_state::{ApplyContext, BlockScope, Ledger};
use heartwood_transactions::Handlers;
use heartwood_transactions::errors::TxError;

/// What one transaction was handed: the height, the slot and the finalized height of its context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    height: u32,
    slot: u32,
    finalized: Option<u32>,
}

/// The real handlers, with a note of the context of every call.
struct Recording {
    seen: RefCell<Vec<Seen>>,
}

impl heartwood_state::TransactionHandlers for Recording {
    type Error = TxError;

    fn apply(
        &self,
        ctx: &ApplyContext<'_>,
        ledger: &mut Ledger,
        transaction: &Transaction<Operation>,
        block: &mut BlockScope<'_>,
    ) -> Result<(), TxError> {
        self.seen.borrow_mut().push(Seen {
            height: ctx.height,
            slot: ctx.slot,
            finalized: ctx.finalized_height,
        });
        heartwood_state::TransactionHandlers::apply(&Handlers, ctx, ledger, transaction, block)
    }
}

/// Apply the block of `slot` with one vote on a copy of the world's state, through the recording
/// handler, then step the world itself. Returns what the transaction saw, the state before the
/// block and the block's slot.
fn step_recorded(world: &mut World, slot: u32, index: usize) -> (Seen, State, u32) {
    // Voter `index % 5` votes, and each voter alternates between two validators, so that no vote
    // repeats the voter's last one (`vote_unchanged`).
    let voter = index % 5;
    let target = world.validators[(index / 5) % 2].address;
    let name = world.name_of(&target);
    let transactions = vec![world.vote(voter, &name)];
    let block = world.block_at(slot, transactions);
    let before = world.state.clone();
    let recording = Recording {
        seen: RefCell::new(Vec::new()),
    };
    let mut copy = before.clone();
    copy.apply_block_in(
        &world.rules,
        &recording,
        world.milestones.at(block.header.height),
        &world.scope,
        &POLICY,
        &block.input(),
    )
    .expect("the block applies through the recording handler");
    let seen = recording.seen.into_inner();
    assert_eq!(seen.len(), 1, "one transaction, one call");
    world.step_block(block.clone());
    assert_eq!(
        copy, world.state,
        "the recording handler changes no outcome"
    );
    (seen[0], before, block.slot())
}

#[test]
fn a_transaction_sees_its_blocks_own_slot_and_the_parents_finalized_height() {
    let mut world = World::enforcing(4, 5, 0, 1_000, 2_000);
    let mut slot_is_not_height = false;
    let mut advanced = 0;
    for (index, slot) in (1..60_u32)
        .filter(|slot| slot % 3 != 0)
        .take(30)
        .enumerate()
    {
        let (seen, before, block_slot) = step_recorded(&mut world, slot, index);
        assert_eq!(seen.slot, block_slot, "the block's own slot at slot {slot}");
        assert_eq!(seen.height, before.height() + 1);
        slot_is_not_height |= seen.slot != seen.height - 1;
        // The parent's value, never the block's own: the state before the block says it.
        assert_eq!(seen.finalized, before.finalized_height(), "slot {slot}");
        assert!(seen.finalized.is_some(), "this chain keeps a tally");
        if world.state.finalized_height() > before.finalized_height() {
            advanced += 1;
            assert!(
                seen.finalized < world.state.finalized_height(),
                "a block that advances the finalized height still reads the value before it"
            );
        }
    }
    assert!(
        slot_is_not_height,
        "slots were left empty, so slot != height - 1"
    );
    assert!(
        advanced > 0,
        "the finalized height advanced inside the chain"
    );
}

#[test]
fn a_chain_without_a_tally_hands_none() {
    let mut world = World::new(4, 5, 0);
    let mut slot_is_not_height = false;
    for (index, slot) in (1..40_u32)
        .filter(|slot| slot % 4 != 0)
        .take(20)
        .enumerate()
    {
        let (seen, before, block_slot) = step_recorded(&mut world, slot, index);
        assert_eq!(seen.slot, block_slot);
        assert_eq!(seen.finalized, None);
        assert_eq!(before.finalized_height(), None);
        slot_is_not_height |= seen.slot != seen.height - 1;
    }
    assert!(slot_is_not_height);
}
