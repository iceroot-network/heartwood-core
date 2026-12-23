//! The committed view: what readers (the peer-to-peer server, the forger's round answers, the API
//! later) read of the chain without asking the node thread, and without copying the ledger.
//!
//! The node thread publishes an [`Committed`] after each commit, never between two blocks of a
//! job. It holds the tip, the round the state is in, the round the next block opens when it opens
//! one (planned once per commit), the validator set (an `Arc` that is rebuilt only after a block
//! that touched a validator record or started a round, so readers that kept the old one are not
//! disturbed and a commit that changes none costs no copy), the orders of the last few rounds, and
//! the newest blocks. The orders are FORGING orders: the entry at `slot mod seats` is the
//! producer of the slot.
//!
//! The view also keeps the ranking table of the round the state is in (and of the last few
//! rounds): the node API's derived read of the round's snapshot. The node thread takes the table
//! at the block that takes a round's snapshot and hands it to the view
//! ([`Committed::advance_with`]); a view built without one (a node that just started, a caller of
//! [`Committed::advance`]) takes it from the state as of that block: the state itself
//! when it is at that block, else a copy of it taken back through the undo records the state
//! holds. A state whose records do not reach that block leaves the view with no table for the
//! round (the API answers that it holds none) and never a table of a later state.
//!
//! On a chain whose milestone values set `finality.fieldsFrom` the view also holds the finality
//! facts of the tip from the state's tally ([`Committed::finality`]): the finalized height and the
//! expected prevoted height the next header carries. On a chain whose first entry sets
//! `finality.rulesFrom` it holds the rules state after the tip and the stall rule's figures at the
//! tip ([`Committed::rules`], [`Committed::stall`]), which the finality routes of the API read,
//! and beside each ranking table the round-start ranking of every registered validator
//! ([`StartRanking`]), made from the same state taken back to the round's snapshot. On a chain
//! that enforces finality it also holds the withheld bound of each validator whose rewards a block
//! after the tip can still withhold ([`Committed::withheld_until_round`], `docs/finality.md`
//! section 9.3).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::{Milestones, Params};
use heartwood_database::{ChainRead, DatabaseError, StoredBlock};
use heartwood_finality::recovery::{NotApplicable, RecordId};
use heartwood_pool::ValidatorVersions;
use heartwood_state::accounts::VoteWeightRules;
use heartwood_state::dpos::forging_order;
use heartwood_state::dpos::{RankTable, RankedValidator, rank_all_validators, rank_table};
use heartwood_state::finality::recovery::Crossing;
use heartwood_state::finality::{JailView, RulesState, stall::StallStatus};
use heartwood_state::machine::Tip;
use heartwood_state::refusal::Refusal;
use heartwood_state::round_keys::{RoundKeyTable, SeatedKey};
use heartwood_state::round_state::{RoundState, plan_round, round_of, starts_round};
use heartwood_state::slot_rounds::RoundRules;
use heartwood_state::validators::{ValidatorSet, ValidatorStatus};
use heartwood_state::{State, StateError};
use heartwood_transactions::pool_query::VoteProduction;

use crate::chain_state::{
    params_after_tip_at, params_at_round_start, params_at_tip, params_next_either,
    params_of_header, params_of_round, round_rules,
};
use crate::rules::ChainRules;

/// The newest blocks the view keeps, at most.
pub const LAST_BLOCKS: usize = 100;

/// The bytes of the newest blocks the view keeps, at most (the tip is always kept).
pub const LAST_BLOCKS_BYTES: usize = 32 * 1024 * 1024;

/// The rounds whose forging order the view keeps, the current round included.
pub const ROUND_HISTORY: usize = 8;

/// The finality facts of the tip, from the state's tally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipFinality {
    /// The finalized height.
    pub finalized_height: u32,
    /// The expected prevoted height: the `maxHeightPrevoted` the next header carries.
    pub expected_max_height_prevoted: u32,
}

impl TipFinality {
    /// The facts of `state`, on a chain that keeps a tally.
    pub fn of(state: &State) -> Option<TipFinality> {
        state.tally().map(|tally| TipFinality {
            finalized_height: tally.finalized_height(),
            expected_max_height_prevoted: tally.expected_max_height_prevoted(),
        })
    }
}

/// The ranking of every registered validator at the start of a round of a chain that enforces
/// finality (`docs/finality.md` section 11: the election check's ranking, the resigned and the
/// jailed included), taken on the state after the parent of the round's opening block, and whether
/// each was eligible there: active and not jailed in the round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartRanking {
    /// The round.
    pub round: u32,
    /// The validators in rank order (rank 1 first), with their weights at the round's snapshot.
    pub ranked: Arc<[RankedValidator]>,
    /// For each entry of `ranked`, whether it was eligible.
    pub eligible: Arc<[bool]>,
}

/// A ranking table with the round-start ranking made from the same state, on a chain that enforces
/// finality.
pub(crate) type Snapshot = (RankTable, Option<StartRanking>);

/// The chain as of the last commit.
#[derive(Debug, Clone)]
pub struct Committed {
    /// The tip.
    pub tip: Tip,
    /// The round the state is in.
    pub round: RoundState,
    /// The round the block after the tip opens, when it opens one.
    pub next_round: Option<RoundState>,
    /// The set sequence of the round the state is in, which the validator-set hash of a block of
    /// that round carries: the count of gated changes on a chain that enforces finality, 0
    /// elsewhere.
    pub set_sequence: u32,
    /// The set sequence of [`Committed::next_round`], the round a block after the tip opens (also a
    /// later round opened by the same block: the change that is due is decided by the tip's
    /// finalized height); 0 when no round is planned and on a chain that does not enforce finality,
    /// and the tip's ([`Committed::set_sequence`]) where a recovery record that is not applicable
    /// keeps a block from opening the round.
    pub next_set_sequence: u32,
    /// The validators, as of the tip.
    pub validators: Arc<ValidatorSet>,
    /// The forging orders of the rounds the state was in at the last commits, oldest first, the
    /// state's round last (a job of many blocks records the round it ended in).
    pub orders: Vec<(u32, Arc<[[u8; 32]]>)>,
    /// The key tables of the rounds the state was in at the last commits, oldest first, the
    /// state's round last (kept under rounds by slot only; a job of many blocks records the round
    /// it ended in, and a node that just started holds the state's round alone).
    pub key_tables: Vec<(u32, Arc<RoundKeyTable>)>,
    /// The consensus key id of every registered validator in the rounds of `key_tables`, in the
    /// shape of a key table, as of the view's last commit in that round (by slot only). A key
    /// table lists the seated validators; a validator that waited for a seat held a key in the
    /// round too, and an attestation of the round is verified with it (`docs/spec/wire.md`).
    pub registered_keys: Vec<(u32, Arc<RoundKeyTable>)>,
    /// The ranking tables of the rounds the state was in at the last commits, oldest first, the
    /// state's round last when a table could be made (the table of a round is the one taken at
    /// its snapshot).
    pub rankings: Vec<(u32, Arc<RankTable>)>,
    /// The round-start rankings of the same rounds as `rankings`, on a chain that enforces
    /// finality, oldest first.
    pub start_rankings: Vec<StartRanking>,
    /// The round a table was last made for from the round's snapshot (the state taken back to the
    /// block that took it), whether it succeeded or not: a state that cannot be ranked is not
    /// ranked again at every commit of the round.
    pub ranking_tried: u32,
    /// The newest blocks, oldest first, the tip last once the node has committed a block (a node
    /// that just started holds the ones it read back).
    pub last_blocks: Vec<Arc<StoredBlock>>,
    /// The finality facts of the tip, on a chain whose milestone values set `finality.fieldsFrom`;
    /// `None` on every other chain.
    pub finality: Option<TipFinality>,
    /// The state of the rules of enforced finality after the tip, on a chain whose first milestone
    /// entry sets `finality.rulesFrom`; `None` on every other chain.
    pub rules: Option<Arc<RulesState>>,
    /// The stall rule's level, rounds since progress and last advance at the tip, on such a chain;
    /// `None` on every other chain.
    pub stall: Option<StallStatus>,
    /// The withheld bounds of the penalty book at the tip ([`withheld_bounds`]), by validator
    /// account bytes, ascending: empty on a chain that does not enforce finality.
    pub withheld: Vec<([u8; 32], u32)>,
    /// How many times the view was published.
    pub revision: u64,
    /// The newest second blocks of a slot the node took in (docs/finality.md section 7,
    /// Demotion), each with its number, oldest first: the follower sends each once to the peers,
    /// as it sends a block the node applies.
    pub pair_news: Vec<(u64, Arc<StoredBlock>)>,
    /// The newest `EVIDENCE` transactions the node's own evidence observer offered and its pool
    /// took, each with its number, its id and its bytes, oldest first: the relay offers each once
    /// to the peers, as it offers a transaction submitted through the API.
    pub evidence_news: Vec<EvidenceNews>,
    /// The rounds past [`Committed::next_round`] at which a recovery record of the milestone file
    /// falls due for a block after the tip, ascending (`docs/finality.md` section 14.2): from each,
    /// a block opens the round planned there. Empty on a chain whose milestone file names no
    /// record.
    crossings: Vec<Planned>,
    /// The expected prevoted height of the header of the block that opens
    /// [`Committed::next_round`] under rounds by slot: the tip's, or the anchor of the last recovery
    /// record its round start applies; `None` by height and where no round is planned.
    next_expected: Option<u32>,
    /// The recovery record that keeps a block from opening [`Committed::next_round`], with the
    /// reason: `None` where the round is planned.
    next_refused: Option<Unplanned>,
}

/// A due recovery record that is not applicable on the chain of the tip, with the reason
/// (`docs/finality.md` section 14.2): no block opens a round from the record's round on.
pub type Unplanned = (RecordId, NotApplicable);

/// A round a block after the tip opens from round `from` on, planned with the recovery records due
/// there: `None` when one of them is not applicable on the chain (the block that would open it is
/// refused `recovery_not_applicable`, so no round is planned).
#[derive(Debug, Clone)]
struct Planned {
    /// The first round number at which these records are due.
    from: u32,
    /// The planned round of number `from`, with its set sequence and the expected prevoted height
    /// of its opening block's header (the anchor of the last record it applies).
    round: Option<(RoundState, u32, u32)>,
    /// Where no round is planned: the record that is not applicable, with the reason.
    refused: Option<Unplanned>,
}

/// A reader of the id of the block of the chain at a height at or below the tip (`Ok(None)`: the
/// chain holds none there): the facts the planner gives a round start with a recovery record.
pub type IdReader<'a> = &'a mut dyn FnMut(u32) -> Result<Option<[u8; 32]>, String>;

/// The reader of a caller that gives no ids: a chain whose milestone file names no record never
/// asks it, and on one that does the plan fails closed.
fn no_ids(_: u32) -> Result<Option<[u8; 32]>, String> {
    Err("the caller gave no ids of the chain".to_owned())
}

/// An `EVIDENCE` the node's evidence observer offered and its pool took: its number, its id and its
/// bytes.
pub type EvidenceNews = (u64, [u8; 32], Arc<Vec<u8>>);

/// The blocks read at a time when the newest are read back.
const READ_WINDOW: u32 = 4;

/// The newest blocks of the store up to `tip`, oldest first, within the view's count and byte
/// bounds (the tip is always read): they are read a few at a time, newest first, so a store of
/// large blocks is never held whole in memory.
pub fn recent_blocks<D: ChainRead + ?Sized>(
    database: &D,
    tip: u32,
) -> Result<Vec<Arc<StoredBlock>>, DatabaseError> {
    let mut newest_first: Vec<Arc<StoredBlock>> = Vec::new();
    let mut bytes = 0_usize;
    let mut high = tip;
    'windows: while high >= 1 && newest_first.len() < LAST_BLOCKS {
        let low = high.saturating_sub(READ_WINDOW.saturating_sub(1)).max(1);
        let rows = database.blocks(low, high, READ_WINDOW)?;
        if rows.is_empty() {
            break;
        }
        for row in rows.into_iter().rev() {
            bytes = bytes.saturating_add(block_size(&row));
            if !newest_first.is_empty()
                && (bytes > LAST_BLOCKS_BYTES || newest_first.len() >= LAST_BLOCKS)
            {
                break 'windows;
            }
            newest_first.push(Arc::new(row));
        }
        if low <= 1 {
            break;
        }
        high = low.saturating_sub(1);
    }
    newest_first.reverse();
    Ok(newest_first)
}

/// The approximate bytes a block takes in memory.
pub fn block_size(block: &StoredBlock) -> usize {
    let transactions = block
        .transactions
        .iter()
        .fold(0_usize, |sum, row| sum.saturating_add(row.bytes.len()));
    transactions
        .saturating_add(block.block.witness.len())
        .saturating_add(512)
}

impl Committed {
    /// The milestone values in force at the tip ([`params_at_tip`]).
    pub fn params_at_tip<'a>(&self, milestones: &'a Milestones) -> &'a Params {
        params_at_tip(milestones, &self.round, self.tip.height)
    }

    /// The two sets of values the block after the tip can be under ([`params_next_either`]).
    pub fn params_next_either<'a>(&self, milestones: &'a Milestones) -> [&'a Params; 2] {
        params_next_either(milestones, &self.round, self.tip.height)
    }

    /// The values the block with `height` and `timestamp` is judged under ([`params_of_header`]).
    pub fn params_of_header<'a>(
        &self,
        milestones: &'a Milestones,
        height: u32,
        timestamp: u32,
    ) -> Option<&'a Params> {
        params_of_header(milestones, &self.round, self.tip.height, height, timestamp)
    }

    /// The values the block after the tip is judged under when the clock reads `now_ms`
    /// ([`params_after_tip_at`]).
    pub fn params_after_tip_at<'a>(
        &self,
        milestones: &'a Milestones,
        now_ms: i64,
        epoch_seconds: i64,
    ) -> &'a Params {
        params_after_tip_at(
            milestones,
            &self.round,
            self.tip.height,
            now_ms,
            epoch_seconds,
        )
    }

    /// The view of `state` with `blocks` as its newest blocks (oldest first), for a node that
    /// has just started: the validator set is copied once.
    pub fn from_state(
        state: &State,
        milestones: &Milestones,
        blocks: Vec<Arc<StoredBlock>>,
    ) -> Result<Committed, StateError> {
        Committed::from_state_at(state, milestones, blocks, &mut no_ids)
    }

    /// The view of `state` before its plan and tables are recorded: with the history of `from`
    /// (its orders, key tables, rankings, last blocks and news, and the next revision), or empty.
    fn started(
        state: &State,
        validators: Arc<ValidatorSet>,
        from: Option<&Committed>,
    ) -> Committed {
        Committed {
            tip: *state.tip(),
            round: state.round().clone(),
            next_round: None,
            set_sequence: state.set_sequence(),
            next_set_sequence: 0,
            validators,
            orders: from.map_or_else(|| vec![order_of(state.round())], |old| old.orders.clone()),
            key_tables: from.map(|old| old.key_tables.clone()).unwrap_or_default(),
            registered_keys: (from.map(|old| old.registered_keys.clone())).unwrap_or_default(),
            rankings: from.map(|old| old.rankings.clone()).unwrap_or_default(),
            start_rankings: from
                .map(|old| old.start_rankings.clone())
                .unwrap_or_default(),
            ranking_tried: from.map_or(0, |old| old.ranking_tried),
            last_blocks: from.map(|old| old.last_blocks.clone()).unwrap_or_default(),
            finality: TipFinality::of(state),
            rules: state.rules().cloned().map(Arc::new),
            stall: state.stall_status(),
            withheld: withheld_bounds(state),
            revision: from.map_or(0, |old| old.revision.wrapping_add(1)),
            pair_news: from.map(|old| old.pair_news.clone()).unwrap_or_default(),
            evidence_news: from
                .map(|old| old.evidence_news.clone())
                .unwrap_or_default(),
            crossings: Vec::new(),
            next_expected: None,
            next_refused: None,
        }
    }

    /// [`Committed::from_state`] with `ids`, the ids of the stored chain, which the plan of a
    /// round start with a due recovery record reads.
    pub fn from_state_at(
        state: &State,
        milestones: &Milestones,
        blocks: Vec<Arc<StoredBlock>>,
        ids: IdReader<'_>,
    ) -> Result<Committed, StateError> {
        let validators = Arc::new(state.ledger().validators().clone());
        let mut committed = Committed::started(state, validators, None);
        committed.plan(state, milestones, ids)?;
        committed.record_key_table(state, milestones, false);
        if let Some((round, table, keys)) = previous_key_table(state, milestones) {
            committed.key_tables.insert(0, (round, Arc::new(table)));
            committed.registered_keys.insert(0, (round, keys));
        }
        committed.record_ranking(state, milestones);
        committed.push_blocks(blocks);
        Ok(committed)
    }

    /// The view after a commit that left the chain at `state`: `blocks` are the blocks the commit
    /// added (none for a revert); `validators_changed` is whether a block of the commit touched a
    /// validator record or started a round (or a block was reverted that did), which is when the
    /// validator set is copied again.
    pub fn advance(
        &self,
        state: &State,
        milestones: &Milestones,
        blocks: Vec<Arc<StoredBlock>>,
        validators_changed: bool,
    ) -> Result<Committed, StateError> {
        self.advance_with(state, milestones, blocks, validators_changed, Vec::new())
    }

    /// As [`Committed::advance`], with the ranking tables the node thread took at the blocks of
    /// the commit that started a round (oldest first): they are the snapshots, and replace what
    /// the view holds for those rounds.
    pub fn advance_with(
        &self,
        state: &State,
        milestones: &Milestones,
        blocks: Vec<Arc<StoredBlock>>,
        validators_changed: bool,
        taken: Vec<RankTable>,
    ) -> Result<Committed, StateError> {
        let taken = taken.into_iter().map(|table| (table, None)).collect();
        self.advance_taken(
            state,
            milestones,
            blocks,
            validators_changed,
            taken,
            &mut no_ids,
        )
    }

    /// As [`Committed::advance_with`], each table taken with its round-start ranking, with `ids`
    /// as for [`Committed::from_state_at`].
    pub(crate) fn advance_taken(
        &self,
        state: &State,
        milestones: &Milestones,
        blocks: Vec<Arc<StoredBlock>>,
        validators_changed: bool,
        taken: Vec<Snapshot>,
        ids: IdReader<'_>,
    ) -> Result<Committed, StateError> {
        let validators = if validators_changed {
            Arc::new(state.ledger().validators().clone())
        } else {
            Arc::clone(&self.validators)
        };
        let mut next = Committed::started(state, validators, Some(self));
        next.record_order(state.round());
        // Blocks that extend the tip, as opposed to a revert or a switch of branch.
        let extends =
            (blocks.first()).is_some_and(|b| b.block.previous_block == *self.tip.id.as_bytes());
        next.record_key_table(state, milestones, extends);
        next.record_rankings(state, milestones, taken);
        next.plan(state, milestones, ids)?;
        next.drop_above(state.tip().height);
        next.push_blocks(blocks);
        Ok(next)
    }

    /// `validator`'s withheld bound for a block after the tip (`docs/finality.md` section 9.3, `r + R`
    /// for evidence in round `r`): the rewards of its blocks whose round is below it are withheld;
    /// 0 when none are.
    pub fn withheld_until_round(&self, validator: &[u8; 32]) -> u32 {
        let found = (self.withheld).binary_search_by_key(validator, |(account, _)| *account);
        let entry = found.ok().and_then(|index| self.withheld.get(index));
        entry.map_or(0, |(_, bound)| *bound)
    }

    /// The table of [`Committed::registered_keys`] for `round`, when the view holds one.
    pub fn registered_keys_in(&self, round: u32) -> Option<&Arc<RoundKeyTable>> {
        let found = self.registered_keys.iter().find(|(held, _)| *held == round);
        found.map(|(_, table)| table)
    }

    /// The ranking table of the round the state is in, when the view holds one.
    pub fn ranking(&self) -> Option<&Arc<RankTable>> {
        self.rankings
            .iter()
            .rev()
            .find(|(number, _)| *number == self.round.number())
            .map(|(_, table)| table)
    }

    /// The round-start ranking of the round the state is in, when the view holds one.
    pub fn start_ranking(&self) -> Option<&StartRanking> {
        (self.start_rankings.iter().rev()).find(|start| start.round == self.round.number())
    }

    /// The accounts seated in the state's round and in the round the block after the tip opens:
    /// the validators a vote is held to the online rule for.
    pub fn seated_now_or_next(&self) -> BTreeSet<[u8; 32]> {
        let next = self.next_round.iter();
        let rounds = std::iter::once(&self.round).chain(next);
        let seats = rounds.flat_map(|round| round.seated().iter().chain(round.order()));
        seats.map(|account| *account.as_bytes()).collect()
    }

    /// Read the canonical suffix once per publication, outside the online lock. The view's
    /// body cache can be shorter than three rounds. A failed read gives no production credit.
    pub(crate) fn update_vote_view(
        &self,
        online: &Mutex<ValidatorVersions>,
        database: &dyn ChainRead,
        rules: &impl ChainRules,
        state: &State,
    ) {
        let milestones = rules.milestones();
        let count = VoteProduction::ROUNDS.saturating_mul(milestones.seats());
        let start = self.tip.height.saturating_sub(count).max(1);
        let rows = database
            .block_rows(start, self.tip.height, count.saturating_add(1))
            .unwrap_or_default();
        let blocks = rows.iter().map(|b| {
            (
                b.height,
                b.timestamp,
                b.producer,
                b.id,
                b.witness.as_slice(),
            )
        });
        let production = VoteProduction::new(
            milestones,
            self.tip,
            state.ledger().validators(),
            &rules.block_context(self.tip.height.max(2)),
            blocks,
        );
        let seats = self.seated_now_or_next();
        online
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .set_vote_view(seats, production);
    }

    /// The round the block after the tip is in: the round it opens, else the state's round.
    pub fn round_of_next_block(&self) -> &RoundState {
        self.next_round.as_ref().unwrap_or(&self.round)
    }

    /// The set sequence that the validator-set hash of a block after the tip in round `number`
    /// carries: the state's round's ([`Committed::set_sequence`]) for that round or an earlier
    /// number, else that of the round the block opens ([`Committed::next_set_sequence`]). Where a
    /// recovery record that is not applicable keeps a block from opening round `number`, the
    /// tip's: no round is planned there and the chain's sequence is still the state's.
    pub fn set_sequence_of(&self, number: u32) -> u32 {
        if number <= self.round.number() {
            return self.set_sequence;
        }
        match self.crossing_at(number) {
            Some(planned) => planned
                .round
                .as_ref()
                .map_or(self.set_sequence, |(_, sequence, _)| *sequence),
            None => self.next_set_sequence,
        }
    }

    /// The expected prevoted height that the header of a block after the tip in round `number`
    /// carries (`docs/finality.md` section 5, rule 2): the tip's, or, from the round at which a
    /// recovery record falls due, the anchor of the last record the opening block applies; the
    /// tip's where a record that is not applicable keeps a block from opening the round.
    /// `None` on a chain that keeps no tally.
    pub fn expected_prevoted_of(&self, number: u32) -> Option<u32> {
        let tip = self.finality?.expected_max_height_prevoted;
        let planned = (number > self.round.number())
            .then(|| self.crossing_at(number))
            .flatten();
        Some(match planned {
            Some(planned) => planned.round.as_ref().map_or(tip, |(_, _, mhp)| *mhp),
            None if number > self.round.number() => self.next_expected.unwrap_or(tip),
            None => tip,
        })
    }

    /// The plan of the last round at or below `number` at which a recovery record falls due past
    /// [`Committed::next_round`].
    fn crossing_at(&self, number: u32) -> Option<&Planned> {
        self.crossings
            .iter()
            .rev()
            .find(|planned| planned.from <= number)
    }

    /// The set sequence of the round that a block after the tip in `slot` is in, which its
    /// validator-set hash carries ([`Committed::set_sequence_of`]): under rounds by slot the round
    /// of `slot` (the state's round for a slot before the network's first one), by height the round
    /// of the block after the tip, whatever the slot. 0 on a chain that does not enforce finality.
    pub fn set_sequence_in_slot(&self, milestones: &Milestones, slot: i64) -> u32 {
        self.set_sequence_of(self.round_in_slot(milestones, slot))
    }

    /// The expected prevoted height that the header of a block after the tip in `slot` carries
    /// ([`Committed::expected_prevoted_of`] for the round of [`Committed::set_sequence_in_slot`]):
    /// the tip's in every slot but one whose round start applies a recovery record, where it is
    /// the record's anchor. `None` on a chain that keeps no tally.
    pub fn expected_prevoted_in_slot(&self, milestones: &Milestones, slot: i64) -> Option<u32> {
        self.expected_prevoted_of(self.round_in_slot(milestones, slot))
    }

    /// The recovery record that keeps a block after the tip in `slot` from opening its round, with
    /// the reason, for the relay's log; `None` where the round of the slot is the state's or is
    /// planned.
    pub fn unplanned_in_slot(&self, milestones: &Milestones, slot: i64) -> Option<Unplanned> {
        let number = self.round_in_slot(milestones, slot);
        if number <= self.round.number() {
            return None;
        }
        match self.crossing_at(number) {
            Some(planned) => planned.refused,
            None => self.next_refused,
        }
    }

    /// The round of a block after the tip in `slot`: under rounds by slot the round of `slot`
    /// (the state's round for a slot before the network's first one), by height the round of the
    /// block after the tip, whatever the slot.
    fn round_in_slot(&self, milestones: &Milestones, slot: i64) -> u32 {
        let rules = round_rules(milestones, self.tip.height.saturating_add(1)).ok();
        match rules.filter(|rules| rules.is_by_slot()) {
            Some(rules) => u32::try_from(slot)
                .ok()
                .and_then(|slot| rules.scheme().round_of_slot(slot, u32::from(rules.seats())))
                .unwrap_or_else(|| self.round.number()),
            None => self.round_of_next_block().number(),
        }
    }

    /// The round that a block in `number` (a round past the state's) opens under rounds by slot:
    /// the seated validators of the planned round, shuffled for `number`. The ranking is that of
    /// the state at the tip, which is the state a block after the tip opens its round on, so a
    /// round that no block opened in between gives the same seated set with its own order. `None`
    /// by height (the planned round is [`Committed::next_round`]), for the state's own round and
    /// before it.
    pub fn round_for_slot(&self, number: u32) -> Option<RoundState> {
        if number <= self.round.number() {
            return None;
        }
        // From the round at which a recovery record falls due, the round planned there.
        let planned = match self.crossing_at(number) {
            Some(crossing) => crossing.round.as_ref().map(|(round, _, _)| round)?,
            None => self.next_round.as_ref()?,
        };
        if planned.number() == number {
            return Some(planned.clone());
        }
        let order = forging_order(number, planned.seated()).ok()?;
        Some(RoundState::from_parts(
            number,
            planned.seated().to_vec(),
            order,
            std::collections::BTreeMap::new(),
        ))
    }

    /// The validators seated in `round`, in forging order, when the view holds that round: the
    /// round the state is in, the round the next block opens, or one the state was in at one of the last commits.
    pub fn round_order(&self, round: u32) -> Option<Vec<[u8; 32]>> {
        if let Some(next) = self
            .next_round
            .as_ref()
            .filter(|next| next.number() == round)
        {
            return Some(next.order().iter().map(|a| *a.as_bytes()).collect());
        }
        self.orders
            .iter()
            .find(|(number, _)| *number == round)
            .map(|(_, order)| order.to_vec())
    }

    /// Keep the tables of the rounds up to the state's, the ones just `taken` replacing those of
    /// their rounds, and make one from the state when the state's round has none.
    fn record_rankings(&mut self, state: &State, milestones: &Milestones, taken: Vec<Snapshot>) {
        let current = state.round().number();
        // A revert can bring an earlier round back: tables of later rounds are dropped, the
        // earlier round's own table stays (its snapshot did not change).
        self.rankings.retain(|(number, _)| *number <= current);
        self.start_rankings.retain(|start| start.round <= current);
        for (table, start) in taken {
            let (round, keep) = (table.round, table.round <= current);
            self.put_ranking(round, (table, start), keep);
        }
        self.rankings.sort_by_key(|(number, _)| *number);
        let excess = self.rankings.len().saturating_sub(ROUND_HISTORY);
        self.rankings.drain(..excess);
        self.start_rankings.sort_by_key(|start| start.round);
        let excess = self.start_rankings.len().saturating_sub(ROUND_HISTORY);
        self.start_rankings.drain(..excess);
        let whole = self.start_ranking().is_some() || state.rules().is_none();
        if (self.ranking().is_none() || !whole) && self.ranking_tried != current {
            self.record_ranking(state, milestones);
        }
    }

    /// Make the table of the state's round from the state as of the block that took the round's
    /// snapshot. A state that cannot be ranked (the milestone sets no seats, the ledger fails its
    /// own invariants) or whose records do not reach that block leaves the view with no table for
    /// the round.
    fn record_ranking(&mut self, state: &State, milestones: &Milestones) {
        let number = state.round().number();
        self.ranking_tried = number;
        if let Some(snapshot) = snapshot_table(state, milestones) {
            self.put_ranking(number, snapshot, true);
        }
    }

    /// Replace what the view holds for `round` by `snapshot`, kept only when `keep`.
    fn put_ranking(&mut self, round: u32, (table, start): Snapshot, keep: bool) {
        self.rankings.retain(|(held, _)| *held != round);
        self.start_rankings.retain(|held| held.round != round);
        if keep {
            self.rankings.push((round, Arc::new(table)));
            self.start_rankings.extend(start);
        }
    }

    /// Plan the round the block after the tip opens ([`Committed::next_round`]) and, on a chain
    /// by slot whose milestone file names recovery records, the round planned from each later
    /// round at which a record falls due.
    fn plan(
        &mut self,
        state: &State,
        milestones: &Milestones,
        ids: IdReader<'_>,
    ) -> Result<(), StateError> {
        let next = next_round(state, milestones, ids)?;
        self.next_refused = match next {
            Some(_) => None,
            None => refused_at(
                state,
                milestones,
                state.round().number().saturating_add(1),
                ids,
            ),
        };
        // Where a record keeps the next round from being opened, the sequence is the tip's.
        (self.next_round, self.next_set_sequence, self.next_expected) =
            next.unwrap_or((None, state.set_sequence(), None));
        self.crossings = later_crossings(state, milestones, ids)?;
        Ok(())
    }

    /// Keep the key table of the state's round under rounds by slot (a revert can bring an earlier
    /// round back: the tables of later rounds are dropped), with the registered keys of the round.
    /// Blocks that `extends` the last tip inside its round enact no key (keys are enacted at a
    /// round start) and remove no validator, so the registered keys change only when a
    /// registration adds one: the table of the last commit is shared while the count is the same.
    fn record_key_table(&mut self, state: &State, milestones: &Milestones, extends: bool) {
        let by_slot = round_rules(milestones, state.height().saturating_add(1))
            .is_ok_and(|rules| rules.is_by_slot());
        if !by_slot {
            return;
        }
        let number = state.round().number();
        self.key_tables.retain(|(held, _)| *held < number);
        if let Ok(table) = state.round_keys() {
            self.key_tables.push((number, Arc::new(table)));
        }
        let excess = self.key_tables.len().saturating_sub(ROUND_HISTORY);
        self.key_tables.drain(..excess);
        let validators = state.ledger().validators();
        let kept = (self.registered_keys.last())
            .filter(|(held, table)| extends && *held == number && table.len() == validators.len())
            .map(|(_, table)| Arc::clone(table));
        self.registered_keys.retain(|(held, _)| *held < number);
        let table = kept.or_else(|| registered_keys_of(number, validators).map(Arc::new));
        if let Some(table) = table {
            self.registered_keys.push((number, table));
        }
        let excess = self.registered_keys.len().saturating_sub(ROUND_HISTORY);
        self.registered_keys.drain(..excess);
    }

    fn record_order(&mut self, round: &RoundState) {
        // A revert can bring an earlier round back: orders of later rounds are dropped.
        self.orders.retain(|(number, _)| *number < round.number());
        self.orders.push(order_of(round));
        let excess = self.orders.len().saturating_sub(ROUND_HISTORY);
        self.orders.drain(..excess);
    }

    /// Drop the blocks above `height` (a revert).
    fn drop_above(&mut self, height: u32) {
        self.last_blocks
            .retain(|block| block.block.height <= height);
    }

    fn push_blocks(&mut self, blocks: Vec<Arc<StoredBlock>>) {
        self.last_blocks.extend(blocks);
        let mut bytes = self
            .last_blocks
            .iter()
            .fold(0_usize, |sum, block| sum.saturating_add(block_size(block)));
        while self.last_blocks.len() > LAST_BLOCKS
            || (bytes > LAST_BLOCKS_BYTES && self.last_blocks.len() > 1)
        {
            if self.last_blocks.is_empty() {
                break;
            }
            let dropped = self.last_blocks.remove(0);
            bytes = bytes.saturating_sub(block_size(&dropped));
        }
    }
}

/// The withheld bound of each validator whose rewards a block after the tip of `state` can still
/// withhold, ascending by account bytes: the bound of its last penalty when it is above the round of
/// the tip. The book read is the one after the tip, which the block after it is judged by, and that
/// block is above the height of every recorded evidence; a block after the tip is in the tip's
/// round or a later one, so a bound at or below the tip's round withholds none of them. Empty on a
/// chain that does not enforce finality.
pub fn withheld_bounds(state: &State) -> Vec<([u8; 32], u32)> {
    let round = state.round().number();
    let Some(rules) = state.rules() else {
        return Vec::new();
    };
    let mut bounds: Vec<([u8; 32], u32)> = (rules.penalties().records())
        .filter(|(_, record)| record.withheld_until > round)
        .map(|(account, record)| (*account.as_bytes(), record.withheld_until))
        .collect();
    bounds.sort_unstable();
    bounds
}

fn order_of(round: &RoundState) -> (u32, Arc<[[u8; 32]]>) {
    let order: Vec<[u8; 32]> = round.order().iter().map(|a| *a.as_bytes()).collect();
    (round.number(), Arc::from(order))
}

/// The ranking table of the round `state` is in, taken at the block that took the round's
/// snapshot: the last block of the round before it, or the genesis block for the first round.
/// A state that stands at that block is ranked as it is; any other is copied and taken back
/// through its undo records to that block, and `None` when they do not reach it. Under rounds by
/// slot the round-start ranking is made from the same state.
pub(crate) fn snapshot_table(state: &State, milestones: &Milestones) -> Option<Snapshot> {
    let number = state.round().number();
    if let Ok(rules) = round_rules(milestones, state.height().saturating_add(1))
        && let Some(origin) = rules.scheme().origin()
    {
        return snapshot_table_by_slot(state, milestones, origin.round);
    }
    if at_round_start(state) {
        return rank_table(
            state.ledger(),
            number,
            params_at_round_start(milestones, state.height()),
        )
        .ok()
        .map(|table| (table, None));
    }
    let mut back = state.clone();
    while !at_round_start(&back) {
        back.newest_undo()?;
        back.revert_last_block().ok()?;
    }
    if back.round().number() != number {
        return None;
    }
    rank_table(
        back.ledger(),
        number,
        params_at_round_start(milestones, back.height()),
    )
    .ok()
    .map(|table| (table, None))
}

/// The key table of the round before the state's under rounds by slot, with the key ids of every
/// validator registered then, for a view built from a state that has just started: the state is
/// copied and taken back through its undo records to the block before the one that opened its
/// round. `None` by height, in the first round, or when
/// the records do not reach it.
fn previous_key_table(
    state: &State,
    milestones: &Milestones,
) -> Option<(u32, RoundKeyTable, Arc<RoundKeyTable>)> {
    let rules = round_rules(milestones, state.height().saturating_add(1)).ok()?;
    let origin = rules.scheme().origin()?;
    let number = state.round().number();
    if number == origin.round {
        return None;
    }
    let mut back = state.clone();
    while back.round().number() >= number {
        back.newest_undo()?;
        back.revert_last_block().ok()?;
    }
    let number = back.round().number();
    let keys = registered_keys_of(number, back.ledger().validators())?;
    Some((number, back.round_keys().ok()?, Arc::new(keys)))
}

/// The consensus key id of every validator of `validators` in round `number`, in the shape of a
/// key table (a key belongs to one account, so no two entries share one).
fn registered_keys_of(number: u32, validators: &ValidatorSet) -> Option<RoundKeyTable> {
    let keys = validators.iter().map(|record| SeatedKey {
        validator: record.account,
        consensus_key: record.keys.consensus.key_id(),
    });
    RoundKeyTable::from_seats(number, keys.collect()).ok()
}

/// The ranking table of the round `state` is in under rounds by slot. The block that opens a round
/// ranks on the state after its parent, before its own transactions, so the snapshot is the state
/// one block before the opener (the genesis state for the first round, `origin_round`, which the
/// genesis block opens); the state is copied and taken back through its undo records to it, and
/// `None` when they do not reach it. The round-start ranking is made from the same state.
fn snapshot_table_by_slot(
    state: &State,
    milestones: &Milestones,
    origin_round: u32,
) -> Option<Snapshot> {
    let number = state.round().number();
    let mut back = state.clone();
    let mut recovery = false;
    while if number == origin_round {
        back.height() > 1
    } else {
        back.round().number() >= number
    } {
        let (_, undo) = back.newest_undo()?;
        recovery = undo.tally.as_ref().is_some_and(|part| part.is_reanchor());
        back.revert_last_block().ok()?;
    }
    let opener = if number == origin_round {
        1
    } else {
        back.height().checked_add(1)?
    };
    let params = params_at_round_start(milestones, opener);
    let table = rank_table(back.ledger(), number, params).ok()?;
    let mut start = start_ranking(&back, number, params);
    // Keep the parent vote snapshot. Only election eligibility sees
    // automatic departures before transaction zero of the opener.
    if number != origin_round
        && params.inactivity_rounds.is_some()
        && let Some(start) = &mut start
    {
        let tip = *back.tip();
        let previous = back.round().clone();
        let observation = heartwood_state::finality::inactivity::Observation {
            tip: &tip,
            previous: &previous,
            number,
            seated: state.round().seated(),
            recovery,
            finalized: back.finalized_height()?,
        };
        let inactive = back
            .with_scratch(|ledger| observation.apply(ledger, params))
            .ok()?
            .ok()?;
        for (entry, eligible) in start.ranked.iter().zip(Arc::make_mut(&mut start.eligible)) {
            if inactive.iter().any(|(a, _)| *a == entry.account) {
                *eligible = false;
            }
        }
    }
    Some((table, start))
}

/// The round-start ranking of round `number` on `back`, the state after the parent of the round's
/// opening block (the genesis state for the first round), under the values `params` the round
/// start ranks with: the inputs of the election check (`docs/finality.md` section 11). `None` on a
/// chain that does not enforce finality.
fn start_ranking(back: &State, number: u32, params: &Params) -> Option<StartRanking> {
    let rules = back.rules()?;
    let weights = VoteWeightRules::from_params(params).ok()?;
    let ranked = rank_all_validators(back.ledger(), &weights).ok()?;
    let validators = back.ledger().validators();
    let eligible = (ranked.iter())
        .map(|entry| {
            let active = validators.get(&entry.account);
            active.is_some_and(|record| record.status == ValidatorStatus::Active)
                && !rules.is_jailed(&entry.account, number)
        })
        .collect();
    Some(StartRanking {
        round: number,
        ranked: ranked.into(),
        eligible,
    })
}

/// Whether the state stands at the block that took its round's snapshot: the genesis block, or a
/// block whose undo record carries the start of a round.
fn at_round_start(state: &State) -> bool {
    state.height() <= 1
        || state
            .newest_undo()
            .is_some_and(|(_, undo)| undo.round_start.is_some())
}

/// The round the block after the tip opens, planned from the ledger, when it opens one, with the
/// set sequence its set hash carries (0 when it opens none) and, under rounds by slot, the expected
/// prevoted height of its header (the anchor of a recovery record it applies). `None` when a
/// record due at its round start is not applicable on the chain whose ids `ids` reads: no block
/// opens that round.
fn next_round(
    state: &State,
    milestones: &Milestones,
    ids: IdReader<'_>,
) -> Result<Option<NextRound>, StateError> {
    let Some(height) = state.height().checked_add(1) else {
        return Ok(Some((None, 0, None)));
    };
    let rules = round_rules(milestones, height)?;
    if rules.is_by_slot() {
        // Whether the block opens a round depends on its slot, which is not known yet: the round
        // planned is the one after the state's, the round a block in the next slot round opens.
        // A reader that knows the slot of the block takes it with [`Committed::round_for_slot`].
        let number = state
            .round()
            .number()
            .checked_add(1)
            .ok_or(StateError::Invariant("the round number overflows"))?;
        // On a chain that enforces finality the seats are the gated set's (the tip round's with the
        // change that is due applied); the effect is decided by the tip's finalized height, so a
        // later round opened by the same block has the same seats.
        let params = params_of_round(milestones, height);
        let planned = plan_crossing(state, (&rules, params), number, ids)?;
        return Ok(
            planned.map(|(round, sequence, expected)| (Some(round), sequence, Some(expected)))
        );
    }
    let params = milestones.at(height);
    let seats = rules.seats();
    if !starts_round(height, seats)? {
        return Ok(Some((None, 0, None)));
    }
    let number = round_of(height, seats)?;
    plan_round(state.ledger(), number, params).map(|round| Some((Some(round), 0, None)))
}

/// The round the block after the tip opens, its set sequence and, under rounds by slot, the expected
/// prevoted height its header carries.
type NextRound = (Option<RoundState>, u32, Option<u32>);

/// Round `number` opened by a block after the tip of a chain by slot, planned with the recovery
/// records due at its round start (the ids of the chain at their anchors read with `ids`), with its
/// set sequence and the expected prevoted height of the opening block's header; `None` when a due
/// record is not applicable (`recovery_not_applicable`).
fn plan_crossing(
    state: &State,
    (rules, params): (&RoundRules, &Params),
    number: u32,
    ids: IdReader<'_>,
) -> Result<Option<(RoundState, u32, u32)>, StateError> {
    let crossing = Crossing::gather(rules.recoveries(), state.round().number(), number, |at| {
        ids(at).map(|id| id.map(BlockId::from_bytes))
    })
    .map_err(|_| StateError::Invariant("the ids of the chain at an anchor cannot be read"))?;
    let (round, sequence) = match state.plan_opening_at(rules, &crossing, number, params) {
        Ok(planned) => planned,
        Err(StateError::Refused(Refusal::RecoveryNotApplicable)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let expected = state.expected_prevoted_at(rules, &crossing, number, params)?;
    Ok(Some((round, sequence, expected.unwrap_or(0))))
}

/// The recovery record that keeps a block after the tip from opening round `number` on a chain by
/// slot, with the reason; `None` when none is refused or the chain cannot be read.
fn refused_at(
    state: &State,
    milestones: &Milestones,
    number: u32,
    ids: IdReader<'_>,
) -> Option<Unplanned> {
    let rules = round_rules(milestones, state.height().checked_add(1)?).ok()?;
    let crossing = Crossing::gather(rules.recoveries(), state.round().number(), number, |at| {
        ids(at).map(|id| id.map(BlockId::from_bytes))
    })
    .ok()?;
    (state
        .recovery_not_applicable_at(&rules, &crossing, number)
        .ok())
    .flatten()
}

/// The rounds past the next one at which a recovery record of the milestone file falls due for a
/// block after the tip of a chain by slot, each with the round planned there; empty on a chain by
/// height and where no record lies past the next round. Once a record is not applicable every later
/// round is unplanned too (the record stays due).
fn later_crossings(
    state: &State,
    milestones: &Milestones,
    ids: IdReader<'_>,
) -> Result<Vec<Planned>, StateError> {
    let Some(height) = state.height().checked_add(1) else {
        return Ok(Vec::new());
    };
    let rules = round_rules(milestones, height)?;
    let next = state.round().number().saturating_add(1);
    let mut rounds: Vec<u32> = (rules.recoveries().iter())
        .map(|record| record.round())
        .filter(|round| *round > next)
        .collect();
    if !rules.is_by_slot() || rounds.is_empty() {
        return Ok(Vec::new());
    }
    rounds.sort_unstable();
    rounds.dedup();
    let params = params_of_round(milestones, height);
    let mut out: Vec<Planned> = Vec::with_capacity(rounds.len());
    for from in rounds {
        let earlier = out.last().filter(|planned| planned.round.is_none());
        let round = match earlier {
            Some(_) => None,
            None => plan_crossing(state, (&rules, params), from, ids)?,
        };
        let refused = match (&round, earlier) {
            (Some(_), _) => None,
            (None, Some(earlier)) => earlier.refused,
            (None, None) => refused_at(state, milestones, from, ids),
        };
        out.push(Planned {
            from,
            round,
            refused,
        });
    }
    Ok(out)
}
