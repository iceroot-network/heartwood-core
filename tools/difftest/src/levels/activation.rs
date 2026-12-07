//! The block at which a milestone entry takes effect, and the values in force for each block of a
//! chain, asked of the node's own round rules.
//!
//! An entry takes effect at the first block at or after its height that opens a round
//! (`docs/spec/assets.md` section 7). Where rounds are counted by slot, that block is not the
//! block at the entry's height unless it happens to open a round, so a height is never compared
//! with an entry's height here to say what is in force:
//!
//! - [`effective_block`] reads the block from a chain's own blocks with the node's round rule. The
//!   runners that judge an activation call it; its witness is the finality reference's stored
//!   records, not the asset model.
//! - [`Schedule`] follows the blocks of a `replay` record that carries a milestone file and asks
//!   the state crate, block by block, which values are in force (`params_after`, the round-aware
//!   function the state machine uses for the block after a tip).

use std::collections::BTreeMap;

use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::{Address, Hrp};
use heartwood_state::StateError;
use heartwood_state::milestone_values::{opened_by_slot, params_after, params_at_tip, round_rules};
use heartwood_state::round_state::RoundState;
use heartwood_state::slot_rounds::RoundRules;
use serde_json::{Map, Value, json};

/// The first block of `chain` (heights and slots in chain order) at or after `entry_height` that
/// opens a round under `rules`: a block opens a round when its round is above its parent's, and the
/// first block's parent is in `parent_round`. `None` when no block of the chain does.
pub fn effective_block(
    rules: &RoundRules,
    parent_round: u32,
    chain: &[(u32, u32)],
    entry_height: u32,
) -> Result<Option<u32>, StateError> {
    let mut round = parent_round;
    for (height, slot) in chain {
        let number = rules.round_of_block(*height, *slot)?;
        let opens = number > round;
        round = number;
        if opens && *height >= entry_height {
            return Ok(Some(*height));
        }
    }
    Ok(None)
}

/// An entry of a record's milestone member, written as an entry of a milestone file: the height
/// and every key of `set` as it stands, except the model's flat surcharge keys
/// `dynamicFees.addonBytes.<name>`, which are gathered as names of the one object the file has.
pub fn file_entry(entry: &Value) -> Result<Map<String, Value>, String> {
    const FLAT: &str = "dynamicFees.addonBytes.";
    let mut out = Map::new();
    out.insert("height".to_owned(), entry["height"].clone());
    let mut surcharges = Map::new();
    for (key, value) in entry["set"].as_object().ok_or("an entry without a set")? {
        match key.strip_prefix(FLAT) {
            Some(name) => surcharges.insert(name.to_owned(), value.clone()),
            None => out.insert(key.clone(), value.clone()),
        };
    }
    if !surcharges.is_empty() {
        out.insert(
            "dynamicFees.addonBytes".to_owned(),
            Value::Object(surcharges),
        );
    }
    Ok(out)
}

/// The text of the milestone file of a record's member in its first form (`active_validators`,
/// `rounds`, `entries`): the first entry `first`, which the caller builds for a node (the model
/// keeps the validator count and the kind of rounds beside the entries, a node reads both from the
/// first entry), with the keys the record's own first entry sets, then the later entries as stored.
pub fn file_of_entries(mut first: Map<String, Value>, entries: &Value) -> Result<String, String> {
    let entries = entries
        .as_array()
        .ok_or("a milestone member without entries")?;
    let (own_first, later) = entries.split_first().ok_or("no entry")?;
    if own_first["height"] != 1 {
        return Err("the first entry of a milestone member is not at height 1".to_owned());
    }
    for (key, value) in file_entry(own_first)? {
        first.insert(key, value);
    }
    let mut list = vec![Value::Object(first)];
    for entry in later {
        list.push(Value::Object(file_entry(entry)?));
    }
    Ok(json!({ "milestones": list }).to_string())
}

/// The blocks of a chain followed under a milestone file: the round the chain is in and its tip.
#[derive(Debug)]
pub struct Schedule {
    milestones: Milestones,
    round: RoundState,
    tip: u32,
    producer: Address,
}

impl Schedule {
    /// The schedule of the file `text` on the chain `chain_id`, loaded by the production loader,
    /// at the parent block (`height`, `slot`) of a record's first block. The parent is the one
    /// block known of its round, so it is taken as the block that opened it.
    pub fn at_parent(
        text: &str,
        chain_id: u64,
        height: u32,
        slot: u32,
    ) -> Result<Schedule, String> {
        let milestones = Milestones::load_seedbed(text, Hrp::Tice, chain_id)
            .map_err(|e| format!("the milestone file does not load: {}", e.code()))?;
        let rules = round_rules(&milestones, height.max(1)).map_err(|e| format!("{e}"))?;
        let number = (rules.round_of_block(height, slot)).map_err(|e| format!("{e}"))?;
        // Who produced a block is no part of what is in force: one account stands for all.
        let producer = Address::from_bytes([0; 32]);
        let round = RoundState::from_parts(
            number,
            Vec::new(),
            Vec::new(),
            BTreeMap::from([(producer, 1)]),
        );
        Ok(Schedule {
            milestones,
            round,
            tip: height,
            producer,
        })
    }

    /// How many entries of the file the node has in force at the tip: those at or below the height
    /// that opened the tip's round (by height, at or below the tip).
    pub fn entries_in_force(&self) -> usize {
        let opened = opened_by_slot(&self.milestones, &self.round, self.tip).unwrap_or(self.tip);
        let all = self.milestones.all();
        all.iter()
            .filter(|params| params.height() <= opened)
            .count()
    }

    /// Enter the block at `height` in `slot`, which extends the tip, and answer the values the node
    /// has in force for it.
    pub fn enter(&mut self, height: u32, slot: u32) -> Result<&Params, String> {
        if self.tip.checked_add(1) != Some(height) {
            return Err(format!(
                "the block at height {height} does not extend the tip at {}",
                self.tip
            ));
        }
        let state = |e: StateError| format!("the block at height {height}: {e}");
        let rules = round_rules(&self.milestones, height).map_err(state)?;
        let block_time = (params_at_tip(&self.milestones, &self.round, self.tip).block_time)
            .ok_or("blockTime is unset")?;
        let timestamp = (slot.checked_mul(u32::from(block_time)))
            .ok_or("the slot's time does not fit 32 bits")?;
        let number = rules.round_of_block(height, slot).map_err(state)?;
        let params = params_after(&self.milestones, &rules, &self.round, self.tip, timestamp)
            .map_err(state)?;
        if number > self.round.number() {
            self.round = RoundState::from_parts(number, Vec::new(), Vec::new(), BTreeMap::new());
        }
        (self.round.record_block(self.producer)).map_err(state)?;
        self.tip = height;
        Ok(params)
    }
}
