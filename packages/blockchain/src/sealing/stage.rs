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
use std::collections::{BTreeSet, VecDeque};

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

/// Replay context of one externally authenticated finalized successor.
/// The caller binds the chain, settings, predecessor and signatures before
/// supplying this value through [`ChainRules::history_refresh`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refresh {
    /// Height in the contiguous replay.
    pub height: u32,
    /// Canonical block id, committing to its ancestry.
    pub id: [u8; 32],
    /// Validator set sequence after execution.
    pub sequence: u32,
    /// CSD-2 height digest, including the roster, keys and pending changes.
    pub context: [u8; 32],
}

impl Refresh {
    /// Derive the fields to compare at this height. This grants no trust.
    pub fn at(state: &State) -> Result<Self, String> {
        Ok(Self {
            height: state.height(),
            id: *state.tip().id.as_bytes(),
            sequence: state.set_sequence(),
            context: heartwood_state::digest::csd2(state)
                .map_err(|e| e.to_string())?
                .height_digest,
        })
    }
}

/// A provisional state. Any failure permanently invalidates this stage.
pub struct Stage {
    state: State,
    proof: Proof,
    pending: VecDeque<Refresh>,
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
        Self::initialized(rules, pin, genesis).map(|(stage, _)| stage)
    }

    pub(super) fn initialized(
        rules: &impl ChainRules,
        pin: &PinnedGenesis,
        genesis: &[u8],
    ) -> Result<(Self, super::StoredBlock), String> {
        let crate::Genesis { state, block, .. } =
            state_from_genesis(rules, pin, genesis).map_err(|e| e.to_string())?;
        let proof = Proof::start(&state)?;
        let refresh = rules.history_refresh();
        let mut prior = (state.height(), state.set_sequence());
        for point in refresh {
            if point.height <= prior.0 || point.sequence < prior.1 {
                return Err("nonmonotonic history refresh".into());
            }
            prior = (point.height, point.sequence);
        }
        Ok((
            Self {
                state,
                proof,
                pending: refresh.iter().cloned().collect(),
                failed: false,
                live: false,
                boundary: false,
                through: 0,
                genesis: pin.genesis_hash,
                chain: rules.block_context(2).scope.chain.chain_id,
            },
            block,
        ))
    }

    pub(super) fn awaiting_refresh(&self) -> bool {
        !self.pending.is_empty()
    }

    pub(super) fn stalled(&self) -> bool {
        self.boundary && !self.awaiting_refresh()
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
        self.push_block(rules, bytes, sealed, lookup)
            .map(|(applied, txs, _)| (applied, txs))
    }

    // Keep the exact checked body slices for provisional persistence.
    pub(super) fn push_block<'a>(
        &mut self,
        rules: &impl ChainRules,
        bytes: &'a [u8],
        sealed: bool,
        lookup: ChainReader<'_>,
    ) -> Result<(Applied, Vec<Tx>, Block<'a>), String> {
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

    fn step<'a>(
        &mut self,
        preset: &impl ChainRules,
        bytes: &'a [u8],
        sealed: bool,
        lookup: ChainReader<'_>,
    ) -> Checked<(Applied, Vec<Tx>, Block<'a>)> {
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
        if let Some(point) = self.pending.front().filter(|p| p.height == height) {
            if point != &Refresh::at(&self.state)? {
                return Err("history refresh conflicts with replay".into());
            }
            // Anchor after execution. The opener and all earlier votes contribute
            // no weight. Only later headers may advance this independent tally.
            self.proof = Proof::start(&self.state)?;
            self.pending.pop_front();
            self.boundary = false;
        } else if !self.boundary {
            self.proof
                .count(&self.state, h, applied.round_started.is_some())?;
        }
        Ok((applied, txs, block))
    }

    /// Cold adoption needs every cut resolved and every successor finalized
    /// by the supplied tail, without credit from a local store.
    pub fn verify(&self, cursor: u32) -> Result<(), String> {
        if self.boundary {
            return Err("missing history refresh after proof boundary".into());
        }
        self.verify_local(cursor, self.state.finalized_height().unwrap_or(0))
    }

    // Only the local database may supply a previously verified finality point.
    // Removing a suffix can remove votes without undoing the finalized block.
    pub(crate) fn verify_local(&self, cursor: u32, local: u32) -> Result<(), String> {
        if self.awaiting_refresh() || self.proof.tally.anchor() > local.max(1) {
            return Err("history refresh outside finalized ancestry".into());
        }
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
