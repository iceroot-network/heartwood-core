//! The relay's answers to `getOwnLatest`, the height of a validator's latest block on the node's
//! current chain, and to `getFinalityView`.
//!
//! The state keeps the id of the latest block each validator produced, and a revert of the state
//! takes it back with the block, so the id is a block of the current chain. Its height is read
//! from the blocks held in memory, then from the store.
//!
//! The finality view is the tip and the finalized height of the state's tally as the view
//! published them, the expected prevoted height and the set sequence of the block after the tip in
//! the slot asked for (`Committed::expected_prevoted_in_slot` and `Committed::set_sequence_in_slot`
//! of the same view: the tally's expected height and the round's sequence, or, in a slot whose
//! round start applies a recovery record, the record's anchor and set id), and
//! the latest block of each validator asked, in the order asked, with its withheld bound
//! ([`withheld_until_round`]: the rewards of its blocks whose round is below it are withheld). A
//! node whose chain keeps no tally (its milestone values do not set `finality.fieldsFrom`) answers
//! "finality view unavailable", and so does a node that cannot read a validator's latest block from
//! its store: every failure of the view is the graceful refusal that keeps the forger's link open
//! (a forger that has no view does not forge), none is an internal error that would close it.

use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::BlockId;
use heartwood_p2p::errors::LookupError;
use heartwood_p2p_wire::internal::finality_view::{FinalityView, ViewEntry};
use heartwood_primitives::Address;

use super::chain::{Published, Store};

/// The height of `validator`'s latest block on the chain `published` shows: 0 when it has produced
/// none, an error when the state names a block that neither memory nor the store holds.
pub fn own_latest(
    published: &Published,
    store: &dyn Store,
    validator: &Address,
) -> Result<u32, LookupError> {
    let record =
        (published.committed.validators.iter()).find(|record| record.account == *validator);
    let Some(id) = record.and_then(|record| record.production.last_block) else {
        return Ok(0);
    };
    let id = BlockId::from_bytes(id);
    if let Some(block) = published.last_blocks.iter().find(|block| block.id == id) {
        return Ok(block.height());
    }
    let found = store.blocks_by_ids(&[id])?;
    found.first().map(|block| block.height).ok_or_else(|| {
        LookupError("the latest block of the validator is not in the store".to_owned())
    })
}

/// `validator`'s withheld bound at the tip of `published` (`docs/finality.md` section 9.3: the
/// rewards of its blocks whose round is below it are withheld), 0 when none are: the bound the
/// committed view took from the penalty book (`Committed::withheld_until_round`). The one place the
/// finality view reads it from; always 0 on a network that does not enforce finality.
pub fn withheld_until_round(published: &Published, validator: &Address) -> u32 {
    (published.committed).withheld_until_round(validator.as_bytes())
}

/// The finality view of the chain `published` shows for `validators`, with `set_sequence` as the
/// set sequence of the round of the block after the tip and the tally's expected prevoted height
/// after the tip, or "unavailable".
pub fn finality_view(
    published: &Published,
    store: &dyn Store,
    validators: &[Address],
    set_sequence: u32,
) -> Result<FinalityView, LookupError> {
    view_with(published, store, validators, (set_sequence, None))
}

/// The finality view of the chain `published` shows for `validators`, for the block after the tip
/// in `slot`: its set sequence and its expected prevoted height are those the committed view plans
/// for the round of that slot (`docs/finality.md` section 14.2: at a slot whose round start applies
/// a recovery record, the record's set id and its anchor), or "unavailable".
pub fn finality_view_in_slot(
    published: &Published,
    store: &dyn Store,
    validators: &[Address],
    (milestones, slot): (&Milestones, i64),
) -> Result<FinalityView, LookupError> {
    let committed = &published.committed;
    let sequence = committed.set_sequence_in_slot(milestones, slot);
    let expected = committed.expected_prevoted_in_slot(milestones, slot);
    view_with(published, store, validators, (sequence, expected))
}

/// The view with the set sequence `set_sequence` and the expected prevoted height `expected` of the
/// block after the tip (`None`: the tally's after the tip).
fn view_with(
    published: &Published,
    store: &dyn Store,
    validators: &[Address],
    (set_sequence, expected): (u32, Option<u32>),
) -> Result<FinalityView, LookupError> {
    let unavailable = || LookupError("finality view unavailable".to_owned());
    let facts = published.committed.finality.ok_or_else(unavailable)?;
    let mut own = Vec::with_capacity(validators.len());
    for validator in validators {
        let height = own_latest(published, store, validator).map_err(|_| unavailable())?;
        own.push(ViewEntry {
            validator: *validator,
            height,
            withheld_until_round: withheld_until_round(published, validator),
        });
    }
    let tip = published.committed.tip;
    let expected = expected.unwrap_or(facts.expected_max_height_prevoted);
    let finalized = facts.finalized_height;
    FinalityView::with_entries(tip.height, tip.id, expected, finalized, set_sequence, own)
        .map_err(|_| unavailable())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use heartwood_database::StoredBlock;
    use heartwood_p2p::view::BlockRef;

    use super::*;
    use crate::app::chain::Published;
    use crate::app::testing::node;

    /// A store that knows the blocks it was given.
    struct Known(Vec<BlockRef>);

    impl Store for Known {
        fn block_id_at(&self, _: u32) -> Result<Option<[u8; 32]>, LookupError> {
            Ok(None)
        }
        fn round(&self, _: u32) -> Result<Option<Vec<Address>>, LookupError> {
            Ok(None)
        }
        fn blocks(&self, _: u32, _: u32) -> Result<Vec<StoredBlock>, LookupError> {
            Ok(Vec::new())
        }
        fn blocks_by_ids(&self, ids: &[BlockId]) -> Result<Vec<BlockRef>, LookupError> {
            Ok(self
                .0
                .iter()
                .filter(|b| ids.contains(&b.id))
                .cloned()
                .collect())
        }
    }

    /// The published chain of the genesis node, with `last` as the latest block of its first
    /// validator.
    fn published_with(last: Option<[u8; 32]>) -> (Published, Address) {
        let node = node("own-latest");
        let genesis = &node.genesis;
        let validator = *genesis.state.round().order().first().expect("a validator");
        let mut committed = (*genesis.committed).clone();
        let mut set = (*committed.validators).clone();
        let mut record = set.get(&validator).expect("a record").clone();
        record.production.last_block = last;
        set.put(record);
        committed.validators = Arc::new(set);
        let published =
            Published::new(Arc::new(committed), vec![Arc::clone(&genesis.block)]).expect("a view");
        (published, validator)
    }

    #[test]
    fn a_validator_that_has_produced_nothing_has_height_zero() {
        let (published, validator) = published_with(None);
        let store = Known(Vec::new());
        assert_eq!(own_latest(&published, &store, &validator), Ok(0));
        // An account that is no validator has none either.
        let stranger = Address::from_bytes([0xee; 32]);
        assert_eq!(own_latest(&published, &store, &stranger), Ok(0));
    }

    #[test]
    fn the_height_is_read_from_the_blocks_in_memory_then_from_the_store() {
        let (published, validator) = published_with(None);
        let tip = published.tip().expect("a tip").clone();
        let (published, _) = published_with(Some(*tip.id.as_bytes()));
        let store = Known(Vec::new());
        assert_eq!(
            own_latest(&published, &store, &validator),
            Ok(tip.height()),
            "the tip is in memory"
        );
        let older = BlockId::from_bytes([7; 32]);
        let (published, validator) = published_with(Some(*older.as_bytes()));
        let store = Known(vec![BlockRef {
            height: 41,
            id: older,
        }]);
        assert_eq!(own_latest(&published, &store, &validator), Ok(41));
    }

    #[test]
    fn a_chain_without_a_tally_has_no_finality_view() {
        let (published, validator) = published_with(None);
        assert_eq!(published.committed.finality, None);
        let error = finality_view(&published, &Known(Vec::new()), &[validator], 0).unwrap_err();
        assert_eq!(error.0, "finality view unavailable");
    }

    #[test]
    fn the_finality_view_is_the_tally_s_facts_and_the_latest_blocks_in_the_order_asked() {
        use heartwood_blockchain::committed::TipFinality;

        let older = BlockId::from_bytes([7; 32]);
        let (with, validator) = published_with(Some(*older.as_bytes()));
        let mut committed = (*with.committed).clone();
        committed.finality = Some(TipFinality {
            finalized_height: 3,
            expected_max_height_prevoted: 5,
        });
        let tip = committed.tip;
        let published =
            Published::new(Arc::new(committed), with.last_blocks.clone()).expect("a view");
        let store = Known(vec![BlockRef {
            height: 41,
            id: older,
        }]);
        let stranger = Address::from_bytes([0xee; 32]);
        let view =
            finality_view(&published, &store, &[stranger, validator], 0).expect("a finality view");
        assert_eq!(view.tip_height(), tip.height);
        assert_eq!(view.tip_id(), tip.id);
        assert_eq!(view.expected_max_height_prevoted(), 5);
        assert_eq!(view.finalized_height(), 3);
        let own: Vec<(Address, u32)> = (view.own_latest().iter())
            .map(|entry| (entry.validator, entry.height))
            .collect();
        assert_eq!(own, vec![(stranger, 0), (validator, 41)]);
        assert_eq!(view.set_sequence(), 0);
        // The set sequence is the one given, and no penalty is published: 0 for each entry.
        let view = finality_view(&published, &store, &[stranger, validator], 7).expect("a view");
        assert_eq!(view.set_sequence(), 7);
        for account in [stranger, validator] {
            assert_eq!(view.withheld_until_round_of(&account), Some(0));
            assert_eq!(withheld_until_round(&published, &account), 0);
        }
        // A bound the committed view publishes is the entry's, and only that validator's.
        let mut committed = (*published.committed).clone();
        committed.withheld = vec![(*validator.as_bytes(), 9)];
        let published =
            Published::new(Arc::new(committed), with.last_blocks.clone()).expect("a view");
        let view = finality_view(&published, &store, &[stranger, validator], 7).expect("a view");
        assert_eq!(view.withheld_until_round_of(&validator), Some(9));
        assert_eq!(view.withheld_until_round_of(&stranger), Some(0));
        assert_eq!(withheld_until_round(&published, &validator), 9);
        // A latest block the store cannot give makes the whole view unavailable.
        let error = finality_view(&published, &Known(Vec::new()), &[validator], 7).unwrap_err();
        assert_eq!(error.0, "finality view unavailable");
    }

    #[test]
    fn a_block_the_state_names_and_nothing_holds_is_an_error_not_a_height() {
        let (published, validator) = published_with(Some([9; 32]));
        let error = own_latest(&published, &Known(Vec::new()), &validator).unwrap_err();
        assert!(error.0.contains("not in the store"), "{error}");
    }
}
