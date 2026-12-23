//! A separate verifier for a contiguous historical prefix and its full finalizing tail.
//! No path from a peer enters the live processor as sealed input.
use super::{
    ChainRead, Database, HistoryBlock, MARGIN, Tx, decode_row, execution::Historical, proof::Proof,
};
use crate::branch::{chain_block, stored_bytes};
use crate::chain_state::{
    check_round_opening, crossing_after_tip, params_at_tip, params_for_next, round_rules,
};
use crate::processor::body::{BodyLimits, decode_transactions};
use crate::processor::finality_rules::{ChainReader, check_rules, latest_within_reach};
use crate::processor::header_fields::{check_fields, expected_set_hash_at};
use crate::{
    BlockProcess, BlockProcessor, ChainRules, IncomingBlock, PinnedGenesis, ProcessContext,
    check_conservation, state_from_genesis,
};
use heartwood_crypto::blocks::merkle::{payload_root, root};
use heartwood_crypto::blocks::{Block, decode_block, decode_block_head};
use heartwood_crypto::managers::config::FinalityParameters;
use heartwood_crypto::transactions::TxRules;
use heartwood_state::State;
use heartwood_state::block_witness::WitnessVerdict;
use heartwood_state::machine::{Applied, BlockInput};
use heartwood_state::slot_rounds::slot_of;
use heartwood_transactions::pool_query::tx_rules;
use std::collections::BTreeSet;

fn body(block: &Block<'_>, rules: &TxRules) -> Result<Vec<Tx>, String> {
    let mut seen = BTreeSet::new();
    let (mut txs, mut ids, mut digests) = (Vec::new(), Vec::new(), Vec::new());
    let mut fees = 0u128;
    for row in &block.transactions {
        let (tx, d) = decode_row(row, rules)?;
        if !seen.insert(tx.id()) {
            return Err("duplicate historical id".into());
        }
        fees = fees.checked_add(tx.unsigned().fee).ok_or("fee overflow")?;
        ids.push(tx.id().0);
        digests.push(d);
        txs.push(tx);
    }
    let h = &block.header;
    if fees != h.total_fee
        || payload_root(&ids) != h.payload_root
        || root(&digests) != h.witness_root
    {
        return Err("historical body mismatch".into());
    }
    Ok(txs)
}

/// A provisional state. Any failure permanently invalidates this stage.
pub struct Stage {
    state: State,
    proof: Proof,
    failed: bool,
    live: bool,
    boundary: bool,
    through: u32,
    genesis: [u8; 32],
    chain: u64,
}

type Checked<T> = Result<T, Box<dyn std::error::Error>>;

impl Stage {
    /// Initialize exclusively from local pinned genesis.
    pub fn new(
        rules: &impl ChainRules,
        pin: &PinnedGenesis,
        genesis: &[u8],
    ) -> Result<Self, String> {
        let state = state_from_genesis(rules, pin, genesis)
            .map_err(|e| e.to_string())?
            .state;
        let proof = Proof::start(&state)?;
        Ok(Self {
            state,
            proof,
            failed: false,
            live: false,
            boundary: false,
            through: 0,
            genesis: pin.genesis_hash,
            chain: rules.block_context(2).scope.chain.chain_id,
        })
    }

    pub(super) fn at_boundary(&self) -> bool {
        self.boundary
    }

    pub(crate) fn into_state(self) -> State {
        self.state
    }

    /// Provisional execution for checking the next record, never for serving or signing.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Independent proof coverage. A changed tally or recovery requires a new trusted point.
    pub fn covered(&self) -> u32 {
        self.proof.tally.finalized_height()
    }

    /// Apply one record using only the already checked ancestry. Once the live tail
    /// starts, no more projected records are allowed.
    pub fn push(
        &mut self,
        rules: &impl ChainRules,
        bytes: &[u8],
        sealed: bool,
        lookup: ChainReader<'_>,
    ) -> Result<(Applied, Vec<Tx>), String> {
        if self.failed || (sealed && self.live) {
            self.failed = true;
            return Err("discard invalid stage".into());
        }
        self.failed = true;
        let outcome = self
            .step(rules, bytes, sealed, lookup)
            .map_err(|e| e.to_string())?;
        self.failed = false;
        self.live = !sealed;
        if sealed {
            self.through = self.state.height();
        }
        Ok(outcome)
    }

    fn step(
        &mut self,
        preset: &impl ChainRules,
        bytes: &[u8],
        sealed: bool,
        lookup: ChainReader<'_>,
    ) -> Checked<(Applied, Vec<Tx>)> {
        let height = self
            .state
            .height()
            .checked_add(1)
            .ok_or("height overflow")?;
        let listed = |v, h| v == 1 && h == height;
        if bytes.len() > 5 * 1024 * 1024 {
            return Err("history frame length".into());
        }
        let head = decode_block_head(bytes, listed, true)?;
        let h = &head.header;
        let ms = preset.milestones();
        let rules = round_rules(ms, height)?;
        let params = params_for_next(ms, &rules, &self.state, h.timestamp)?;
        let limits = BodyLimits::of(params).ok_or("missing limits")?;
        if !rules.is_by_slot()
            || !params.lifts_finality_fields()
            || !ms.enforces_finality_rules_at(height)
            || !params.lists_header_version(h.version)
            || h.previous_block != *self.state.tip().id.as_bytes()
            || h.number_of_transactions > 150
            || h.payload_length > 4_194_304
            || !limits.holds(h.number_of_transactions, h.payload_length)
        {
            return Err("unsupported or discontinuous history".into());
        }
        let prior = params_at_tip(ms, self.state.round(), self.state.height());
        let changed = FinalityParameters::of(prior) != FinalityParameters::of(params);
        let ctx = preset.block_context_in(height, params);
        let chain = &ctx.scope.chain;
        if chain.genesis_hash != self.genesis || chain.chain_id != self.chain {
            return Err("history identity mismatch".into());
        }
        let block = decode_block(bytes, listed, true)?;
        let tx_rules = tx_rules(params);
        let (applied, txs) = if sealed {
            let time = params.block_time.ok_or("missing block time")?;
            let round = rules.round_of_block(height, slot_of(h.timestamp, time)?)?;
            let crossing =
                crossing_after_tip(&rules, &self.state, (height, h.timestamp, time), |at| {
                    Ok(lookup(at)?.map(|b| b.id))
                })?;
            self.state.judge_header_at(&rules, &crossing, params, h)?;
            let set = expected_set_hash_at(
                &self.state,
                (&rules, &crossing),
                params,
                (chain.chain_id, &chain.genesis_hash),
                h,
            )?;
            check_fields(true, h, &set)?;
            let expected = self
                .state
                .expected_prevoted_at(&rules, &crossing, round, params)?
                .ok_or("missing prevote")?;
            let reach = self.state.tally().ok_or("missing tally")?.params().reach;
            let prev = latest_within_reach(&h.producer, height, reach, lookup)?;
            check_rules(
                (h.max_height_previously_forged, h.max_height_prevoted),
                expected,
                || prev,
            )?;
            let txs = body(&block, &tx_rules)?;
            if !matches!(
                self.state.verify_block_witness_in(
                    &rules,
                    time,
                    ctx.scope,
                    ctx.policy,
                    h,
                    &block.id,
                    &block.witness
                )?,
                WitnessVerdict::Accepted
            ) {
                return Err("producer signature unavailable or invalid".into());
            }
            let handlers = Historical::new(&tx_rules, txs.len(), h.payload_length)?;
            let input = BlockInput {
                header: h,
                id: block.id,
                transactions: &txs,
            };
            let before = self.state.round().number();
            let applied = self
                .state
                .apply_block_at(
                    &rules, &crossing, &handlers, params, ctx.scope, ctx.policy, &input,
                )
                .map_err(|e| e.to_string())?;
            if before != self.state.round().number() {
                check_round_opening(&self.state, &rules, height)?;
            }
            check_conservation(&self.state, height)?;
            (applied, txs)
        } else {
            let ctx = ProcessContext::new(preset, height, u32::MAX).with_chain(lookup);
            let result = BlockProcessor.process(
                &mut self.state,
                &ctx,
                &IncomingBlock {
                    bytes: bytes.to_vec(),
                },
            )?;
            let txs =
                decode_transactions(&block.transactions, &tx_rules).map_err(|(_, code)| code)?;
            (result.applied, txs)
        };
        if changed || applied.recovery.iter().any(|r| r.applied) {
            self.boundary = true;
        }
        if !self.boundary {
            self.proof
                .count(&self.state, h, applied.round_started.is_some())?;
        }
        Ok((applied, txs))
    }

    /// Require all sealed heights to have independent coverage and the full margin.
    pub fn verify(&self, cursor: u32) -> Result<(), String> {
        self.verify_local(cursor, 0)
    }

    // Only the local database may supply a previously verified finality point.
    // Removing a suffix can remove votes without undoing the finalized block.
    pub(crate) fn verify_local(&self, cursor: u32, local: u32) -> Result<(), String> {
        if self.failed
            || local > self.state.height()
            || self.through != if cursor > 1 { cursor } else { 0 }
            || cursor > self.covered()
            || cursor
                > self
                    .state
                    .finalized_height()
                    .unwrap_or(0)
                    .max(local)
                    .saturating_sub(MARGIN)
        {
            return Err("history coverage, boundary or margin mismatch".into());
        }
        self.state.check().map_err(|e| e.to_string())
    }
}

/// Verify mixed history in order for a stopped derived rebuild. The visitor writes
/// only into a provisional index until this call succeeds.
pub fn replay_history(
    db: &Database,
    rules: &impl ChainRules,
    pin: &PinnedGenesis,
    genesis: &[u8],
    mut visit: impl FnMut(&State, &HistoryBlock, Option<&Applied>, &[Tx]) -> Result<(), String>,
) -> Result<(), String> {
    let mut stage = Stage::new(rules, pin, genesis)?;
    let cursor = db
        .seal_cursor()
        .map_err(|e| e.to_string())?
        .ok_or("history is disabled")?;
    let tip = db
        .tip_height()
        .map_err(|e| e.to_string())?
        .ok_or("missing history")?;
    for h in 1..=tip {
        let row = db
            .history_at(h)
            .map_err(|e| e.to_string())?
            .ok_or("missing history row")?;
        let bytes = stored_bytes(&row.stored)?;
        if h == 1 {
            if bytes != genesis {
                return Err("genesis bytes differ".into());
            }
            let tx_rules = tx_rules(rules.milestones().at(1)).for_genesis();
            let txs = row
                .stored
                .transactions
                .iter()
                .map(|t| Tx::decode(&t.bytes, &tx_rules).map_err(|e| e.code().to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            visit(stage.state(), &row, None, &txs)?;
        } else {
            let (applied, txs) = stage.push(rules, &bytes, row.sealed, &|at| {
                chain_block(db.producer_at(at))
            })?;
            if stage.state.tip().id.as_bytes() != &row.stored.block.id {
                return Err("history header mismatch".into());
            }
            visit(stage.state(), &row, Some(&applied), &txs)?;
        }
    }
    stage.verify_local(cursor, db.history_floor().map_err(|e| e.to_string())?)
}
