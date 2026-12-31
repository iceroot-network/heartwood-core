//! The pool: admission of the transactions of the IceRoot operations, per-sender nonce order, the
//! re-add after a revert, clean-up and collation.
//!
//! The pool is synchronous: every operation takes `&mut self` and returns what it added and
//! removed; the node runs it in a task of its own and turns the results into events.
//!
//! **What is held.** Per sender a queue of transactions with consecutive nonces, each judged on
//! the view the queue before it leaves (`view`). Per holder at most one pending name claim, which
//! is judged on the confirmed state only and is the one entry whose sender's queue is not its
//! view (`operations.md` 7.12, pool policy). `pool.sqlite` mirrors the queues.
//!
//! **Admission.** [`Pool::add_batch`] takes at most the pool's per-request count of entries, and
//! judges each in the cheap order of `admission`: size and decode, duplicate, the pause of the
//! stall rule (`paused`: in a pause only the kinds of the pause list), the fee floor,
//! the rules without signatures, the pool's policy, the signatures, then room (the sender's share
//! and the pool's size). A transaction that is valid but finds no room is refused with a code that
//! [`PoolCode::is_excess`] names.
//!
//! **Evidence.** An `EVIDENCE` has no sender: the pool holds at most one per accused validator
//! (`evidence_pending`), judged by stage 3 with the round and height of the next block, then by
//! its witnesses (`api.md` section 3). It does not count against the pool's size, is never taken
//! out to make room, and a block's candidates take the pooled evidence first, in ascending order of
//! the accused; a clean-up judges it again on the new tip.
//!
//! **Which refusals count against the sender of a post.** [`Refusal::attributable`].

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use heartwood_crypto::Params;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TransactionId};
use heartwood_state::finality::penalties::{
    EvidenceScope, PenaltyBook, PenaltyDelta, penalty_params,
};
use heartwood_state::finality::stall::Pause;
use heartwood_state::slot_rounds::RoundRules;
use heartwood_state::{ApplyContext, BlockScope, Ledger, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::pool_query::swap::{maker_of, offer_id_of};
use heartwood_transactions::pool_query::{
    OnlineValidators, SlotBounds, claim_holder, confirmed_nonce, judge_unsigned, recipients,
    tx_rules,
};

use crate::admission::{self, Judgement};
use crate::check_budgets::{OffNonceChecks, Source, UncheckedViews};
use crate::errors::{AddError, PoolCode, Refusal, StorageError};
use crate::evidence_checks::EvidenceChecks;
use crate::index::{Index, Pooled, Walk, escrow_claim_ids};
use crate::nonce_reservation::SwapVerdict;
use crate::options::{OVER_LIMIT_PER_SENDER, Options};
use crate::rows::{self, BlockWork, Work};
use crate::storage::{Storage, StoredTransaction};
use crate::validator_versions::ValidatorVersions;
use crate::view::{ViewError, Views};

/// The most transactions a reply to `getUnconfirmedTransactions` carries (`wire.md`).
pub const UNCONFIRMED_REPLY_MAX: usize = 1_000;

/// How many refusals no one is blamed for (stage 3 and 4 verdicts of a transaction whose witness
/// was verified before its view and holds) a sender may have at one tip before the pool answers it
/// `view_unavailable` (`Retry`) without building its view (`docs/spec/operations.md` section 3). A
/// swap refused for its offer's signature counts among them, although its sender is blamed. A
/// refusal of a transaction whose witness was not verified first is not counted.
pub const REFUSAL_BUDGET: usize = 8;

/// `block.maxTransactions` when the milestone does not set it.
const DEFAULT_MAX_TRANSACTIONS: usize = 150;

/// `block.maxPayload` when the milestone does not set it.
const DEFAULT_MAX_PAYLOAD: usize = 4_194_304;

/// What admission reads: the rules of the next block, the confirmed state (the tip's) and the
/// node-local online record for votes and revocations.
///
/// The ledger is lent for one call. The pool builds its views in place, inside undo scopes it
/// restores before it returns, so the ledger is what it was when the call ends; the holder of the
/// ledger lends it inside its own scope (`State::with_scratch`), which is what makes a failed
/// restore harmless.
pub struct PoolContext<'a> {
    /// The height whose rules apply (the tip plus one), the milestone, the signing scope and the
    /// verification policy.
    pub apply: ApplyContext<'a>,
    /// The slots the time-locked rules are judged at (`docs/spec/assets.md` sections 10 and 13):
    /// for admission, claims at the tip's slot plus 1 and transfers at the clock's slot; for the
    /// collation, claims at the tip's slot plus 1 and transfers at the highest slot the
    /// requesting forger can sign for. `apply.finalized_height` is the tip's.
    pub slots: SlotBounds,
    /// The confirmed state at the tip.
    pub ledger: &'a mut Ledger,
    /// Verified announcements and recent producers for the offline checks.
    pub online: &'a ValidatorVersions,
    /// The pause of the stall rule for the block after the tip, judged with the round of the
    /// clock's slot (`docs/finality.md` section 13): admission and collation take only the kinds of
    /// the pause list while it is [`Pause::Paused`]. The views of a sender's pending transactions,
    /// the clean-up, the re-add and the restore do not read it: what was admitted before a pause
    /// waits in the pool.
    pub pause: Pause,
    /// On a chain that enforces finality, what an `EVIDENCE` is judged with; `None` elsewhere,
    /// where none decodes.
    pub finality: Option<PoolFinality<'a>>,
}

/// What the pool reads of a chain that enforces finality to judge an `EVIDENCE`: the book of the
/// penalties after the tip, the keys the next block's round start replaces, the round of the next
/// block (the clock's, never one before the tip's), the chain's rounds and `blockTime`.
#[derive(Debug, Clone, Copy)]
pub struct PoolFinality<'a> {
    /// The book of the penalties after the tip.
    pub book: &'a PenaltyBook,
    /// What the round start of the next block writes in the book before its transactions: the
    /// consensus keys it replaces, each kept with the rounds it was in force. Empty when the next
    /// block opens no round. The ledger the pool is lent holds the keys that start enacts.
    pub opening: &'a PenaltyDelta,
    /// The round of the next block.
    pub round: u32,
    /// The rounds of the chain.
    pub rounds: &'a RoundRules,
    /// `blockTime`.
    pub block_time: u16,
}

impl PoolFinality<'_> {
    /// The changes the next block holds before its first transaction: its round start's.
    pub(crate) fn opened(&self) -> PenaltyDelta {
        self.opening.clone()
    }

    /// The scope of the next block at `height` under `params`, recording into `delta`.
    pub(crate) fn scope<'d>(
        &'d self,
        delta: &'d mut PenaltyDelta,
        height: u32,
        params: &Params,
    ) -> EvidenceScope<'d> {
        EvidenceScope {
            base: self.book,
            delta,
            round: self.round,
            height,
            rounds: self.rounds,
            block_time: self.block_time,
            params: penalty_params(params),
        }
    }
}

impl std::fmt::Debug for PoolContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolContext")
            .field("height", &self.apply.height)
            .finish_non_exhaustive()
    }
}

/// What a call reads besides the ledger.
#[derive(Clone, Copy)]
struct Env<'a> {
    apply: ApplyContext<'a>,
    slots: SlotBounds,
    online: &'a ValidatorVersions,
    pause: Pause,
    finality: Option<PoolFinality<'a>>,
}

impl Env<'_> {
    /// The height of the tip.
    fn tip(&self) -> u32 {
        self.apply.height.saturating_sub(1)
    }
}

impl<'a> PoolContext<'a> {
    /// What the call reads and the views over the lent ledger.
    fn split(&mut self) -> (Env<'a>, Views<'_>) {
        let env = Env {
            apply: self.apply,
            slots: self.slots,
            online: self.online,
            pause: self.pause,
            finality: self.finality,
        };
        (env, Views::new(&mut *self.ledger))
    }
}

/// One entry of a batch: a transaction's wire bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The transaction's bytes.
    pub bytes: Vec<u8>,
}

/// A refused entry of a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The entry's position in the batch.
    pub index: usize,
    /// The id, when the entry decoded.
    pub id: Option<TransactionId>,
    /// Why.
    pub refusal: Refusal,
}

/// The result of a batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchResult {
    /// The admitted transactions, in order.
    pub accepted: Vec<TransactionId>,
    /// The admitted transactions that pass the broadcast rule: every admitted transaction does,
    /// since the pool's only fee rule is the floor, which admission has already applied.
    pub broadcast: Vec<TransactionId>,
    /// The refused entries.
    pub refused: Vec<Refused>,
    /// The transactions taken out to make room for the batch's, or because a holder's own
    /// transaction arrived while a claim for it was pending.
    pub evicted: Vec<TransactionId>,
}

/// What a re-add or a clean-up removed and kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    /// Transactions put back or admitted.
    pub added: Vec<TransactionId>,
    /// Transactions taken out.
    pub removed: Vec<TransactionId>,
    /// The transactions taken out because the tip moved under them (a time-lock whose unlock slot
    /// passed, a hash lock whose expiry became final, a swap whose maker's nonce moved), each
    /// with the refusal code its rule gave: the log of evictions. A later query for the
    /// transaction answers "dropped" with that code.
    pub dropped: Vec<(TransactionId, &'static str)>,
}

/// The transactions of a block candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collated {
    /// The transactions' wire bytes, in block order.
    pub candidates: Vec<Vec<u8>>,
    /// The transactions removed because they failed (and the later ones of their senders).
    pub removed: Vec<TransactionId>,
}

/// The offline rule when the stored transactions are put back: the node-local record of online
/// validators is empty after a restart and fills as attestations arrive, so it says nothing yet.
struct EveryoneOnline;

impl OnlineValidators for EveryoneOnline {
    fn is_online(&self, _validator: &[u8; 32]) -> bool {
        true
    }
}

/// Why a held transaction was taken out to make way for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cause {
    /// The pool was full and the other had a higher fee.
    Room,
    /// The other is a transaction of the holder a claim was pending for.
    Holder,
    /// The other is a swap for the same offer with a higher fee.
    Replaced,
    /// The other is the maker's own transaction: the maker's cancellation wins.
    Cancelled,
    /// The other is a claim of the same escrow entry with a higher fee.
    ClaimReplaced,
}

/// A held transaction taken out, and why.
#[derive(Debug, Clone, Copy)]
struct Evicted {
    id: TransactionId,
    cause: Cause,
}

/// The outcome of one entry.
enum Admission {
    Added {
        id: TransactionId,
        evicted: Vec<Evicted>,
    },
    Refused {
        id: Option<TransactionId>,
        refusal: Refusal,
    },
}

fn refused(id: Option<TransactionId>, refusal: Refusal) -> Result<Admission, StorageError> {
    Ok(Admission::Refused { id, refusal })
}

/// The pool.
#[derive(Debug)]
pub struct Pool {
    options: Options,
    storage: Storage,
    index: Index,
    evidence_checks: EvidenceChecks,
    /// The refusals no one is blamed for that each sender has had at `refusals_tip`.
    refusals: BTreeMap<[u8; 32], usize>,
    /// The tip `refusals` counts at.
    refusals_tip: u32,
    /// How many sender views the pool has built to judge a transaction.
    views_built: AtomicU64,
    /// The witness checks left at the tip for transactions whose nonce is not their sender's next.
    off_nonce: OffNonceChecks,
    /// The views each peer has had built at the tip for transactions whose witness was not
    /// verified first.
    unchecked_views: UncheckedViews,
    /// How many witnesses the pool has verified before a sender's view.
    witness_checks: u64,
}

impl Pool {
    /// Open the pool: its storage, emptied first when the clear marker exists. The pool starts
    /// empty in memory; [`Pool::restore`] puts the stored transactions back.
    pub fn open(options: Options, clear_marker: Option<&Path>) -> Result<Pool, StorageError> {
        let storage = Storage::open(&options.storage, clear_marker)?;
        Ok(Pool {
            options,
            storage,
            index: Index::default(),
            evidence_checks: EvidenceChecks::keeping(),
            refusals: BTreeMap::new(),
            refusals_tip: 0,
            views_built: AtomicU64::new(0),
            off_nonce: OffNonceChecks::default(),
            unchecked_views: UncheckedViews::default(),
            witness_checks: 0,
        })
    }

    /// How many times the pool built a sender's view (the sender's pending transactions applied
    /// to the confirmed state) to judge a transaction: the work a refused entry can cost.
    pub fn views_built(&self) -> u64 {
        self.views_built.load(AtomicOrdering::Relaxed)
    }

    /// How many witnesses the pool verified against a confirmed record before building a view.
    pub fn witness_checks(&self) -> u64 {
        self.witness_checks
    }

    /// The pool's settings.
    pub fn options(&self) -> &Options {
        &self.options
    }

    /// Put back the transactions the storage holds, judged again under `ctx` in the order they
    /// were stored (what a restarted node does first), with the offline rule left out: the record
    /// of online validators is empty until attestations arrive. The ones that no longer apply are
    /// dropped from the storage; the rest are written again, in one storage transaction. A pool
    /// that is off puts nothing back and leaves the storage alone.
    pub fn restore(&mut self, ctx: &mut PoolContext<'_>) -> Result<Changes, AddError> {
        if !self.options.enabled {
            // Nothing is held while the pool is off, and nothing stored is thrown away.
            return Ok(Changes::default());
        }
        let rows = self.storage.all()?;
        self.index.clear();
        let (mut env, mut views) = ctx.split();
        // The stored transactions were admitted before: a pause does not drop them, they wait.
        env.pause = Pause::Free;
        self.storage.begin()?;
        let outcome = self.restore_rows(&rows, &env, &mut views);
        self.finish(outcome).map_err(AddError::from)
    }

    fn restore_rows(
        &mut self,
        rows: &[StoredTransaction],
        ctx: &Env<'_>,
        views: &mut Views<'_>,
    ) -> Result<Changes, StorageError> {
        self.storage.flush()?;
        // A stored transaction keeps the height it was admitted at, so a restart does not make it
        // younger. The rows are in the order they were stored, which is the order they were
        // admitted in, or the order of a sender's queue after a re-add.
        for row in rows {
            self.admit(
                Source::Local,
                &row.serialised,
                row.height,
                &EveryoneOnline,
                ctx,
                views,
            )?;
        }
        let mut changes = Changes::default();
        for row in rows {
            if self.index.contains(&row.id) {
                changes.added.push(row.id);
            } else {
                changes.removed.push(row.id);
            }
        }
        Ok(changes)
    }

    /// Admit a batch against the next block's rules. A batch longer than the pool's per-request
    /// count ([`Options::max_transactions_per_request`]) is refused as a whole; a peer's batch may
    /// hold [`crate::options::PEER_BATCH`] when that count is lower.
    pub fn add_batch(
        &mut self,
        entries: &[Entry],
        ctx: &mut PoolContext<'_>,
    ) -> Result<BatchResult, AddError> {
        self.add_batch_from(Source::Local, entries, ctx)
    }

    /// [`Pool::add_batch`] for a batch that came from `source`: the checks the pool runs to
    /// refuse an entry are bounded for each peer (`EVIDENCE_CHECK_BUDGET`,
    /// `OFF_NONCE_CHECK_BUDGET_PER_PEER`).
    pub fn add_batch_from(
        &mut self,
        source: Source,
        entries: &[Entry],
        ctx: &mut PoolContext<'_>,
    ) -> Result<BatchResult, AddError> {
        let max = self.options.max_transactions_per_request;
        let max = match source {
            Source::Peer(_) => max.max(crate::options::PEER_BATCH),
            Source::Local => max,
        };
        if entries.len() > max {
            return Err(AddError::TooManyEntries {
                count: entries.len(),
                max,
            });
        }
        let (env, mut views) = ctx.split();
        self.storage.begin()?;
        let outcome = self.admit_all(source, entries, &env, &mut views);
        self.finish(outcome).map_err(AddError::from)
    }

    fn admit_all(
        &mut self,
        source: Source,
        entries: &[Entry],
        ctx: &Env<'_>,
        views: &mut Views<'_>,
    ) -> Result<BatchResult, StorageError> {
        let mut result = BatchResult::default();
        let mut position: BTreeMap<TransactionId, usize> = BTreeMap::new();
        for (index, entry) in entries.iter().enumerate() {
            match self.admit(source, &entry.bytes, ctx.tip(), ctx.online, ctx, views)? {
                Admission::Added { id, evicted } => {
                    result.accepted.push(id);
                    result.broadcast.push(id);
                    position.insert(id, index);
                    for gone in evicted {
                        // One this very batch admitted is no longer held: it is refused, with the
                        // reason a later arrival in the other order would have met, and was never
                        // announced as accepted.
                        match position.get(&gone.id) {
                            Some(&at) => {
                                result.accepted.retain(|id| *id != gone.id);
                                result.broadcast.retain(|id| *id != gone.id);
                                result.refused.push(Refused {
                                    index: at,
                                    id: Some(gone.id),
                                    refusal: displaced(gone.cause),
                                });
                            }
                            None => result.evicted.push(gone.id),
                        }
                    }
                }
                Admission::Refused { id, refusal } => {
                    result.refused.push(Refused { index, id, refusal })
                }
            }
        }
        result.refused.sort_by_key(|refused| refused.index);
        Ok(result)
    }

    /// Commit the storage transaction when `outcome` is a success, roll it back when not.
    fn finish<T>(&mut self, outcome: Result<T, StorageError>) -> Result<T, StorageError> {
        match outcome {
            Ok(value) => {
                self.storage.commit()?;
                Ok(value)
            }
            Err(error) => {
                let _ = self.storage.roll_back();
                Err(error)
            }
        }
    }

    /// Judge one entry and, if it passes, hold it.
    fn admit(
        &mut self,
        source: Source,
        bytes: &[u8],
        height: u32,
        online: &dyn OnlineValidators,
        ctx: &Env<'_>,
        views: &mut Views<'_>,
    ) -> Result<Admission, StorageError> {
        if !self.options.enabled {
            return refused(
                None,
                Refusal::new(
                    PoolCode::Other,
                    "pool_disabled",
                    "pool_disabled: the pool is switched off",
                ),
            );
        }
        let transaction = match admission::decode(bytes, &tx_rules(ctx.apply.params)) {
            Ok(transaction) => transaction,
            Err(refusal) => return refused(None, refusal),
        };
        let id = transaction.id();
        if self.index.contains(&id) {
            return refused(
                Some(id),
                Refusal::new(
                    PoolCode::Duplicate,
                    "already_in_pool",
                    "already_in_pool: the transaction is already in the pool",
                ),
            );
        }
        if !ctx.pause.allows(&transaction.unsigned().operation) {
            return refused(
                Some(id),
                Refusal::new(
                    PoolCode::Apply,
                    "paused",
                    "paused: the chain is paused by the stall rule; only the kinds of the pause list are taken",
                ),
            );
        }
        if matches!(transaction.unsigned().operation, Operation::Evidence(_)) {
            return self.admit_evidence(source, transaction, height, ctx, views);
        }
        if let Err(refusal) = admission::check_fee(&ctx.apply, &transaction) {
            return refused(Some(id), refusal);
        }
        let max_rows = self.options.max_touched_balance_rows;
        let work = (views.confirmed()).map(|ledger| Work::of(ledger, &transaction));
        if let Some(work) = work.filter(|work| work.refused(max_rows)) {
            return refused(Some(id), work.refusal(max_rows));
        }
        let sender = transaction.unsigned().sender;
        let is_claim = claim_holder(&transaction.unsigned().operation).is_some();
        if is_claim && self.index.queue_len(&sender) > 0 {
            // A claim is the claimant's first transaction: its nonce is taken.
            return refused(
                Some(id),
                Refusal::new(
                    PoolCode::Apply,
                    "bad_nonce",
                    "bad_nonce: the claimant already has a transaction in the pool",
                ),
            );
        }
        let replaced = match self.reservation_verdict(&transaction) {
            Ok(replaced) => replaced,
            Err(refusal) => return refused(Some(id), refusal),
        };
        let claims_replaced = match self.escrow_claim_verdict(&transaction) {
            Ok(replaced) => replaced,
            Err(refusal) => return refused(Some(id), refusal),
        };
        // The witness is the cheapest decisive check: it is verified against the confirmed record
        // before the sender's view is built, and the refusal of one that does not hold counts
        // against whoever sent the transaction. Where it is not verified first, the sender's name
        // in the bytes proves nothing, and the refusals of such a transaction are not counted
        // against that sender.
        let witness_checked = match self.witness_first(source, &transaction, ctx, views) {
            Ok(checked) => checked,
            Err(refusal) => return refused(Some(id), refusal),
        };
        // A nonce the confirmed state has already used is refused at stage 4 whatever the sender
        // has pending, so it is judged on the confirmed state alone: no view is built, and it is
        // not counted, so a replay of a confirmed transaction of the sender spends none of its
        // budget.
        let stale = views
            .confirmed()
            .is_some_and(|ledger| transaction.unsigned().nonce <= confirmed_nonce(ledger, &sender));
        let alone = is_claim || stale;
        // A sender whose other counted refusals at this tip passed the budget is answered Retry,
        // without a view.
        if self.refusals_tip != ctx.tip() {
            self.refusals.clear();
            self.refusals_tip = ctx.tip();
        }
        if self.refusals.get(&sender).copied().unwrap_or(0) >= REFUSAL_BUDGET {
            return refused(Some(id), admission::refusal_budget_spent());
        }
        // A transaction of the holder voids the authorization of a claim for it, and the claimant's
        // later transactions with it; the room they leave counts.
        let voided = self
            .index
            .claim_for(&sender)
            .map(|claim| self.chain_from(&claim))
            .unwrap_or_default();
        // A swap for the same offer with a higher fee replaces the reserved one, and a transaction
        // of the maker evicts the swap that reserves its next nonce (the maker's cancellation
        // always wins; a claim's holder is handled above). What leaves that way makes room for
        // the newcomer, so the room is judged without it.
        let mut leaving: Vec<(TransactionId, Cause)> = Vec::new();
        for (old, cause) in replaced
            .into_iter()
            .map(|old| (old, Cause::Replaced))
            .chain(
                claims_replaced
                    .into_iter()
                    .map(|old| (old, Cause::ClaimReplaced)),
            )
        {
            for gone in self.chain_from(&old) {
                if !leaving.iter().any(|(held, _)| *held == gone) {
                    leaving.push((gone, cause));
                }
            }
        }
        if let Some(swap) = self.index.reservation().swap_on(&sender)
            && swap != id
        {
            for gone in self.chain_from(&swap) {
                if !leaving.iter().any(|(held, _)| *held == gone) {
                    leaving.push((gone, Cause::Cancelled));
                }
            }
        }
        let mut going: Vec<TransactionId> = voided.clone();
        going.extend(
            leaving
                .iter()
                .map(|(gone, _)| *gone)
                .filter(|gone| !voided.contains(gone)),
        );
        // The room (the sender's share, the pool's size) does not depend on the view, so a
        // transaction at its sender's next nonce is answered on it before the view is built. Any
        // other nonce is judged on its view first: its answer is its nonce's, room or not.
        let next = views
            .confirmed()
            .is_some_and(|ledger| transaction.unsigned().nonce == self.next_nonce(ledger, &sender));
        let room = self
            .room_for(&transaction, &going)
            .and_then(|victim| match views.confirmed() {
                Some(ledger) if work.is_some_and(|work| work.over(max_rows)) => {
                    self.work_room(ledger, &transaction).map(|()| victim)
                }
                _ => Ok(victim),
            });
        let room = match room {
            Err(refusal) if next => return refused(Some(id), refusal),
            room => room,
        };
        // Refusals of a transaction whose witness was not verified first are not counted against
        // its sender, so the views built for the sender's held queue are bounded for the peer.
        if !witness_checked
            && !alone
            && self.index.queue_len(&sender) > 0
            && !self.unchecked_views.take(source, ctx.tip())
        {
            return refused(Some(id), admission::unchecked_views_spent());
        }
        if let Err(refusal) = self.judge(&transaction, alone, witness_checked, online, ctx, views) {
            // A swap's failed offer counts too, although its sender is blamed: the node's own API
            // blames nobody.
            let counted = !refusal.attributable || refusal.reason == "offer_invalid_signature";
            if witness_checked && !stale && counted {
                *self.refusals.entry(sender).or_insert(0) += 1;
            }
            return refused(Some(id), refusal);
        }
        let mut evicted = Vec::new();
        match room {
            Err(refusal) => return refused(Some(id), refusal),
            Ok(Some(victim)) => {
                evicted.extend(self.remove_with_dependants(&victim)?.into_iter().map(|id| {
                    Evicted {
                        id,
                        cause: Cause::Room,
                    }
                }))
            }
            Ok(None) => {}
        }
        for (gone, cause) in leaving {
            if self.index.contains(&gone) {
                self.index.remove(&gone);
                self.storage.remove(&gone)?;
            }
            evicted.push(Evicted { id: gone, cause });
        }
        for gone in &voided {
            self.index.remove(gone);
            self.storage.remove(gone)?;
            evicted.push(Evicted {
                id: *gone,
                cause: Cause::Holder,
            });
        }
        let seq = self.index.take_seq();
        let pooled = Pooled::new(transaction, seq, height);
        self.storage.add(&stored(&pooled))?;
        self.index.insert(pooled);
        Ok(Admission::Added { id, evicted })
    }

    /// An `EVIDENCE` on the confirmed state: stage 3, one per accused (`evidence_pending`), then
    /// its witnesses; held by its accused, outside the pool's size.
    fn admit_evidence(
        &mut self,
        source: Source,
        transaction: Transaction<Operation>,
        height: u32,
        ctx: &Env<'_>,
        views: &mut Views<'_>,
    ) -> Result<Admission, StorageError> {
        let id = transaction.id();
        let verdict = match views.confirmed() {
            Some(ledger) => admission::judge_evidence(
                &ctx.apply,
                ctx.finality.as_ref(),
                ledger,
                &transaction,
                |accused| self.index.evidence_for(accused).is_some(),
                &mut self.evidence_checks,
                source,
            ),
            None => Err(admission::view_unavailable()),
        };
        if let Err(refusal) = verdict {
            return refused(Some(id), refusal);
        }
        let pooled = Pooled::new(transaction, self.index.take_seq(), height);
        self.storage.add(&stored(&pooled))?;
        self.index.insert(pooled);
        Ok(Admission::Added {
            id,
            evicted: Vec::new(),
        })
    }

    /// The witness of `transaction` against the confirmed record, when that check applies
    /// ([`admission::witness_first`]): whether it was verified.
    fn witness_first(
        &mut self,
        source: Source,
        transaction: &Transaction<Operation>,
        ctx: &Env<'_>,
        views: &Views<'_>,
    ) -> Result<bool, Refusal> {
        let Some(confirmed) = views.confirmed() else {
            return Ok(false);
        };
        let pending = self.index.queue(&transaction.unsigned().sender);
        let key_change = admission::key_change_among(pending.iter().map(|p| &p.tx));
        let next_nonce = self.next_nonce(confirmed, &transaction.unsigned().sender);
        let tip = ctx.tip();
        let off_nonce = &mut self.off_nonce;
        let outcome = admission::witness_first(
            &ctx.apply,
            confirmed,
            transaction,
            key_change,
            next_nonce,
            || off_nonce.take(source, tip),
        );
        // A witness that held, or failed, was verified; `Ok(false)` ran nothing.
        if !matches!(outcome, Ok(false)) {
            self.witness_checks = self.witness_checks.saturating_add(1);
        }
        outcome
    }

    /// The transaction on its view: the sender's queue applied, or for a claim or a used nonce
    /// the confirmed state alone.
    fn judge(
        &self,
        transaction: &Transaction<Operation>,
        alone: bool,
        witness_checked: bool,
        online: &dyn OnlineValidators,
        ctx: &Env<'_>,
        views: &mut Views<'_>,
    ) -> Result<(), Refusal> {
        let sender = transaction.unsigned().sender;
        let pending = if alone {
            Vec::new()
        } else {
            self.index.queue(&sender)
        };
        let judgement = Judgement {
            ctx: &ctx.apply,
            slots: ctx.slots,
            transaction,
            pool: &self.index,
            online,
            key_change_pending: admission::key_change_among(pending.iter().map(|p| &p.tx)),
            witness_checked,
        };
        if !pending.is_empty() {
            self.views_built.fetch_add(1, AtomicOrdering::Relaxed);
        }
        match views.with_pending(&ctx.apply, ctx.slots, &pending, |ledger| {
            admission::judge(&judgement, ledger)
        }) {
            Ok(verdict) => verdict,
            Err(ViewError::Stale(..) | ViewError::Poisoned) => Err(admission::view_unavailable()),
        }
    }

    /// What the reservation of next nonces says to `transaction` (`docs/spec/assets.md` section
    /// 13): a swap is refused (`nonce_reserved`) when its maker has a transaction of its own in the
    /// pool, or when its maker's next nonce is reserved by a name claim, by a swap for another
    /// offer, or by a swap for the same offer at the same or a higher fee; it replaces the reserved
    /// swap of the same offer when its fee is higher (the swaps returned). A claim is refused when
    /// a swap is pending on its holder. A swap is taken only as the first pending transaction of its
    /// taker.
    fn reservation_verdict(
        &self,
        transaction: &Transaction<Operation>,
    ) -> Result<Vec<TransactionId>, Refusal> {
        let operation = &transaction.unsigned().operation;
        let reserved = |what: &'static str| {
            Refusal::new(
                PoolCode::Apply,
                "nonce_reserved",
                format!("nonce_reserved: {what}"),
            )
        };
        if let (Some(maker), Some(offer)) = (maker_of(operation), offer_id_of(operation)) {
            // A swap reserves the maker's nonce, or replaces the swap that does, only as the
            // first pending transaction of its taker: behind another it could wait unpaid.
            if self.index.queue_len(&transaction.unsigned().sender) > 0 {
                return Err(reserved(
                    "a swap is the first pending transaction of its taker or it waits",
                ));
            }
            if self.index.queue_len(&maker) > 0 {
                return Err(reserved(
                    "the maker has a transaction of its own in the pool",
                ));
            }
            return match self.index.reservation().judge_swap(
                &maker,
                &offer,
                transaction.unsigned().fee,
            ) {
                SwapVerdict::Free => Ok(Vec::new()),
                SwapVerdict::Replaces(old) => Ok(vec![old]),
                SwapVerdict::Refused(_) => Err(reserved(
                    "the maker's next nonce is reserved by a pending transaction",
                )),
            };
        }
        if let Some(holder) = claim_holder(operation)
            && self.index.reservation().swap_on(&holder).is_some()
        {
            return Err(reserved("a swap is pending on the holder"));
        }
        Ok(Vec::new())
    }

    /// What the pending claims of escrow entries say to `transaction` (`docs/spec/assets.md`
    /// section 13): a `TIME_LOCK_CLAIM` or `HTLC_CLAIM` is the claim of an entry anyone may send,
    /// and only one claim of an entry pays, so the pool holds one pending claim of each entry. A
    /// claim naming an entry that a claim of another sender names is refused
    /// (`escrow_claim_pending`) unless its fee is higher than the fee of every such claim, which
    /// it then replaces (the claims returned).
    fn escrow_claim_verdict(
        &self,
        transaction: &Transaction<Operation>,
    ) -> Result<Vec<TransactionId>, Refusal> {
        let unsigned = transaction.unsigned();
        let mut conflicting: BTreeSet<TransactionId> = BTreeSet::new();
        for entry in escrow_claim_ids(&unsigned.operation) {
            if let Some(other) = self.index.escrow_claim_on(&entry)
                && self
                    .index
                    .get(&other)
                    .is_some_and(|held| held.sender != unsigned.sender)
            {
                conflicting.insert(other);
            }
        }
        let outbids = conflicting
            .iter()
            .filter_map(|other| self.index.get(other))
            .all(|held| unsigned.fee > held.fee);
        if outbids {
            Ok(conflicting.into_iter().collect())
        } else {
            Err(Refusal::new(
                PoolCode::Apply,
                "escrow_claim_pending",
                "escrow_claim_pending: a claim of the same escrow entry is in the pool at the same or a higher fee",
            ))
        }
    }

    /// Room for `transaction`, with `voided` the transactions that leave with it: the sender's
    /// share, then the pool's size. At the size a transaction enters only with a fee per byte
    /// strictly above the lowest one in the pool (the newest of equals): that transaction is the
    /// victim returned, to be evicted with the later transactions of its sender, which cannot apply
    /// without it. The newcomer's own sender and what already leaves with the newcomer are not
    /// victims. It reads the pool alone, not the sender's view.
    fn room_for(
        &self,
        transaction: &Transaction<Operation>,
        voided: &[TransactionId],
    ) -> Result<Option<TransactionId>, Refusal> {
        let unsigned = transaction.unsigned();
        let sender = unsigned.sender;
        let allowed = self.options.allowed_senders.contains(&sender);
        if !allowed && self.index.queue_len(&sender) >= self.options.max_transactions_per_sender {
            return Err(Refusal::new(
                PoolCode::ExceedsMaxCount,
                "sender_pool_limit",
                "sender_pool_limit: the sender has as many transactions in the pool as it may",
            ));
        }
        if self.index.counted_len().saturating_sub(voided.len())
            < self.options.max_transactions_in_pool
        {
            return Ok(None);
        }
        // The chain of a victim runs to the end of its sender's queue, so a transaction at or
        // below the highest nonce already leaving for its sender would take one of those with it.
        let mut leaving: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        for id in voided {
            if let Some(held) = self.index.get(id) {
                let highest = leaving.entry(held.sender).or_insert(held.nonce);
                *highest = (*highest).max(held.nonce);
            }
        }
        let victim = self
            .index
            .queued()
            .filter(|held| {
                held.sender != sender
                    && leaving
                        .get(&held.sender)
                        .is_none_or(|highest| held.nonce > *highest)
            })
            .min_by(|a, b| {
                fee_rate_order((a.fee, a.tx.len()), (b.fee, b.tx.len())).then(b.seq.cmp(&a.seq))
            })
            .map(|held| (held.id(), (held.fee, held.tx.len())));
        let newcomer = (unsigned.fee, transaction.len());
        match victim {
            Some((id, rate)) if fee_rate_order(newcomer, rate) == Ordering::Greater => Ok(Some(id)),
            _ => Err(displaced(Cause::Room)),
        }
    }

    /// Room for `transaction`, whose work on balances is over the limit, behind what its sender has
    /// waiting: the bound of [`rows::fitting`], read on the confirmed state.
    fn work_room(
        &self,
        ledger: &Ledger,
        transaction: &Transaction<Operation>,
    ) -> Result<(), Refusal> {
        let sender = transaction.unsigned().sender;
        let queue = self.index.queue(&sender);
        let waiting = (queue.iter().map(|held| &held.tx)).chain([transaction]);
        if self.options.allowed_senders.contains(&sender)
            || self.fitting(ledger, OVER_LIMIT_PER_SENDER, waiting) > queue.len()
        {
            Ok(())
        } else {
            Err(rows::no_room())
        }
    }

    /// [`rows::fitting`] with the pool's settings and at most `count` transactions over the limit.
    fn fitting<'a>(
        &self,
        ledger: &Ledger,
        count: usize,
        queue: impl Iterator<Item = &'a Transaction<Operation>>,
    ) -> usize {
        let (max, share) = (
            self.options.max_touched_balance_rows,
            self.options.max_transactions_per_sender,
        );
        rows::fitting(ledger, max, share, count, queue)
    }

    /// The nonce `sender`'s next transaction carries: after its pooled ones and its confirmed one.
    fn next_nonce(&self, confirmed: &Ledger, sender: &[u8; 32]) -> u64 {
        self.index
            .highest_nonce(sender)
            .unwrap_or(0)
            .max(confirmed_nonce(confirmed, sender))
            .saturating_add(1)
    }

    /// Take `id` out of the index and the storage, and with it the later transactions of its
    /// sender, which cannot apply without it. Returns every id removed.
    fn remove_with_dependants(
        &mut self,
        id: &TransactionId,
    ) -> Result<Vec<TransactionId>, StorageError> {
        let ids = self.chain_from(id);
        for id in &ids {
            self.index.remove(id);
            self.storage.remove(id)?;
        }
        Ok(ids)
    }

    /// `id` and the later transactions of its sender, in nonce order; empty when `id` is not held.
    fn chain_from(&self, id: &TransactionId) -> Vec<TransactionId> {
        let Some(held) = self.index.get(id) else {
            return Vec::new();
        };
        if matches!(held.tx.unsigned().operation, Operation::Evidence(_)) {
            return vec![*id];
        }
        let (sender, nonce) = (held.sender, held.nonce);
        self.index
            .queue(&sender)
            .into_iter()
            .filter(|later| later.nonce >= nonce)
            .map(Pooled::id)
            .collect()
    }

    /// Put back the transactions of a reverted block, in their order, ahead of what their senders
    /// already have in the pool. They were valid in a block, so their signatures and the offline
    /// rule are not judged again; the rules of the state are (the fee floor among them), in
    /// sequence on the confirmed state the revert left. A re-added transaction whose nonce the
    /// confirmed state has used is dropped first, and what the sender holds stays; the first
    /// transaction of a sender that no longer applies ends that sender's queue there. The pool's limits hold: a sender's
    /// share and the pool's size cut the sender's queue, the re-added run first and then what it
    /// held, and what follows the cut goes. A claim comes back only when
    /// its holder has nothing in the pool, and a transaction of a holder puts a pending claim
    /// out. A pool that is off puts nothing back.
    pub fn readd(
        &mut self,
        entries: &[Entry],
        ctx: &mut PoolContext<'_>,
    ) -> Result<Changes, AddError> {
        if !self.options.enabled {
            return Ok(Changes::default());
        }
        // A revert changes the state the evidence was judged on.
        self.evidence_checks.forget();
        let rules = tx_rules(ctx.apply.params);
        let mut by_sender: BTreeMap<[u8; 32], Vec<Transaction<Operation>>> = BTreeMap::new();
        let mut evidence = Vec::new();
        for entry in entries {
            match admission::decode(&entry.bytes, &rules) {
                Ok(transaction)
                    if matches!(transaction.unsigned().operation, Operation::Evidence(_)) =>
                {
                    evidence.push(entry.bytes.clone());
                }
                Ok(transaction) => by_sender
                    .entry(transaction.unsigned().sender)
                    .or_default()
                    .push(transaction),
                Err(_) => {}
            }
        }
        let (env, mut views) = ctx.split();
        self.storage.begin()?;
        let outcome = self.readd_senders(by_sender, &env, &mut views);
        // The evidence of the reverted block is judged again, as on arrival.
        let outcome = outcome.and_then(|mut changes| {
            for bytes in &evidence {
                if let Admission::Added { id, .. } = self.admit(
                    Source::Local,
                    bytes,
                    env.tip(),
                    &EveryoneOnline,
                    &env,
                    &mut views,
                )? {
                    changes.added.push(id);
                }
            }
            Ok(changes)
        });
        self.finish(outcome).map_err(AddError::from)
    }

    fn readd_senders(
        &mut self,
        by_sender: BTreeMap<[u8; 32], Vec<Transaction<Operation>>>,
        ctx: &Env<'_>,
        views: &mut Views<'_>,
    ) -> Result<Changes, StorageError> {
        let mut changes = Changes::default();
        for (sender, mut reverted) in by_sender {
            reverted.retain(|transaction| {
                !self.index.contains(&transaction.id())
                    && claim_holder(&transaction.unsigned().operation).is_none_or(|holder| {
                        self.index.queue_len(&holder) == 0
                            && self.index.claim_for(&holder).is_none()
                    })
            });
            // A nonce the confirmed state has used is done with, as in a clean-up: what the sender
            // holds after it does not depend on it and stays.
            let Some(ledger) = views.confirmed() else {
                // The view could not be built: leave the sender as it was.
                continue;
            };
            let used = confirmed_nonce(ledger, &sender);
            reverted.retain(|transaction| transaction.unsigned().nonce > used);
            let held: Vec<Pooled> = self.index.queue(&sender).into_iter().cloned().collect();
            // The sender's share and the pool's size cut the run; what follows the cut cannot
            // apply without it and goes too.
            let share = if self.options.allowed_senders.contains(&sender) {
                usize::MAX
            } else {
                self.options.max_transactions_per_sender
            };
            let room = self
                .options
                .max_transactions_in_pool
                .saturating_sub(self.index.counted_len().saturating_sub(held.len()));
            let limit = share.min(room);
            reverted.truncate(limit);
            if reverted.is_empty() {
                continue;
            }
            let last = reverted
                .last()
                .map(|transaction| transaction.unsigned().nonce);
            // A pooled transaction at a nonce the block used is no longer the sender's next.
            let (queue, mut dropped): (Vec<_>, Vec<_>) = match last {
                Some(last) => held.iter().cloned().partition(|held| held.nonce > last),
                None => (held.clone(), Vec::new()),
            };
            let fresh = reverted.len();
            let mut combined: Vec<Pooled> = reverted
                .into_iter()
                .map(|transaction| Pooled::new(transaction, self.index.take_seq(), ctx.tip()))
                .collect();
            combined.extend(queue);
            // The held transactions after the re-added run count against the same limits. The bound
            // on the rows of what waits over the limit holds too; its count does not, or the revert
            // of one block would take what a sender near it already holds.
            let limit = match views.confirmed() {
                Some(ledger) if share != usize::MAX => {
                    let run = combined.iter().map(|entry| &entry.tx);
                    limit.min(self.fitting(ledger, usize::MAX, run))
                }
                _ => limit,
            };
            let run = combined.get(..limit).unwrap_or(&combined);
            let Some((applying, _)) = longest_applying(views, &ctx.apply, ctx.slots, run) else {
                // The view could not be built: leave the sender as it was.
                continue;
            };
            for gone in held.iter().map(Pooled::id) {
                self.index.remove(&gone);
            }
            let mut kept = Vec::new();
            for (position, entry) in combined.into_iter().enumerate() {
                if position < applying {
                    kept.push(entry);
                } else if position >= fresh {
                    dropped.push(entry);
                }
            }
            for gone in &dropped {
                self.storage.remove(&gone.id())?;
                changes.removed.push(gone.id());
            }
            // The rows follow the queue's order, so that a restart takes them back in it.
            for entry in kept {
                if kept_row(&held, &entry) {
                    self.storage.remove(&entry.id())?;
                } else {
                    changes.added.push(entry.id());
                }
                self.storage.add(&stored(&entry))?;
                self.index.insert(entry);
            }
            if self.index.queue_len(&sender) > 0
                && let Some(claim) = self.index.claim_for(&sender)
            {
                changes.removed.extend(self.remove_with_dependants(&claim)?);
            }
        }
        // What this call put back and then took out again was never held.
        let overlap: BTreeSet<TransactionId> = changes
            .added
            .iter()
            .filter(|id| changes.removed.contains(id))
            .copied()
            .collect();
        changes.added.retain(|id| !overlap.contains(id));
        changes.removed.retain(|id| !overlap.contains(id));
        Ok(changes)
    }

    /// Remove the transactions a block forged, and the ones it made stale.
    pub fn remove_forged(
        &mut self,
        forged: &[TransactionId],
        ctx: &mut PoolContext<'_>,
    ) -> Result<Changes, AddError> {
        let (env, mut views) = ctx.split();
        self.storage.begin()?;
        let outcome = self.sweep(forged, &env, &mut views);
        self.finish(outcome).map_err(AddError::from)
    }

    /// Remove what no longer applies to the confirmed state, and what is too old.
    pub fn clean_up(&mut self, ctx: &mut PoolContext<'_>) -> Result<Changes, AddError> {
        let (env, mut views) = ctx.split();
        self.storage.begin()?;
        let outcome = self.sweep(&[], &env, &mut views);
        self.finish(outcome).map_err(AddError::from)
    }

    /// Remove `forged`, the claims that no longer stand, the transactions older than
    /// [`Options::max_transaction_age`] blocks, from each sender's queue the transactions whose
    /// nonce the confirmed state has used, and then the first transaction that no longer applies
    /// on the confirmed state, with the ones after it. The check is the rules of the state without
    /// signatures: the collation verifies them again.
    fn sweep(
        &mut self,
        forged: &[TransactionId],
        ctx: &Env<'_>,
        views: &mut Views<'_>,
    ) -> Result<Changes, StorageError> {
        let mut changes = Changes::default();
        for id in forged {
            if self.index.contains(id) {
                self.index.remove(id);
                self.storage.remove(id)?;
                changes.removed.push(*id);
            }
        }
        let tip = ctx.tip();
        let age = self.options.max_transaction_age;
        let old: Vec<TransactionId> = self
            .index
            .all()
            .filter(|held| held.height.saturating_add(age) <= tip)
            .map(Pooled::id)
            .collect();
        for id in old {
            changes.removed.extend(self.remove_with_dependants(&id)?);
        }
        // Pooled evidence stands while stage 3 still takes it on the confirmed state: a block that
        // jailed its accused or recorded its pair takes it out. A judgement that could not be made
        // (`Retry`: the signature verifier unavailable) says nothing against it: it stays, as
        // the collation keeps a transaction it could not judge.
        let stale: Vec<TransactionId> = match views.confirmed() {
            Some(ledger) => (self.index.evidence().into_iter())
                .filter(|held| {
                    admission::evidence_stage_three(
                        &ctx.apply,
                        ctx.finality.as_ref(),
                        ledger,
                        &held.tx,
                    )
                    .is_err_and(|refusal| refusal.code != PoolCode::Retry)
                })
                .map(Pooled::id)
                .collect(),
            None => Vec::new(),
        };
        for id in stale {
            changes.removed.extend(self.remove_with_dependants(&id)?);
        }
        // A claim stands while its holder has nothing in the pool and the rules still take it on
        // the confirmed state: the holder's nonce, the name's holder and the expiry.
        for (holder, claim) in self.index.claims() {
            // A ledger that cannot be trusted any more judges nothing: the claim stays.
            let Some(ledger) = views.confirmed() else {
                break;
            };
            let stands = self.index.queue_len(&holder) == 0
                && self
                    .index
                    .get(&claim)
                    .is_some_and(|held| judge_unsigned(&ctx.apply, ledger, &held.tx).is_ok());
            if !stands {
                changes.removed.extend(self.remove_with_dependants(&claim)?);
            }
        }
        for sender in self.index.senders() {
            let Some(ledger) = views.confirmed() else {
                break;
            };
            // The nonces the confirmed state has used are done with, whoever's transactions used
            // them; the rest of the queue must still apply, in order, on what is confirmed now.
            let used = confirmed_nonce(ledger, &sender);
            let spent: Vec<TransactionId> = self
                .index
                .queue(&sender)
                .into_iter()
                .filter(|held| held.nonce <= used)
                .map(Pooled::id)
                .collect();
            for id in spent {
                self.index.remove(&id);
                self.storage.remove(&id)?;
                changes.removed.push(id);
            }
            let queue: Vec<Pooled> = self.index.queue(&sender).into_iter().cloned().collect();
            let Some((applying, why)) = longest_applying(views, &ctx.apply, ctx.slots, &queue)
            else {
                // The view could not be built: the queue stays until the next clean-up.
                continue;
            };
            if let Some(first_stale) = queue.get(applying) {
                changes
                    .removed
                    .extend(self.remove_with_dependants(&first_stale.id())?);
                if let Some(code) = why {
                    changes.dropped.push((first_stale.id(), code));
                }
            }
        }
        Ok(changes)
    }

    /// Choose the transactions of a block candidate under the block's limits: the highest fee
    /// first among the next transaction of each sender, each applied with the rules of a block,
    /// signatures included, on a copy of the confirmed state, so that the candidates are valid in
    /// this order. One that fails is removed with the later ones of its sender; one that the
    /// verifier could not judge, one in `exclude`, one that does not fit (the block's limits, or the
    /// bound on work over the limit of balance rows), or one of a kind that the
    /// pause of the block leaves out leaves its sender's queue out of this candidate and stays.
    pub fn collate(
        &mut self,
        ctx: &mut PoolContext<'_>,
        exclude: &[TransactionId],
    ) -> Result<Collated, AddError> {
        let (max_transactions, max_payload) = block_limits(ctx.apply.params);
        let excluded: BTreeSet<TransactionId> = exclude.iter().copied().collect();
        let max_rows = self.options.max_touched_balance_rows;
        let mut collated = Collated::default();
        let mut failed = Vec::new();
        {
            let (env, mut views) = ctx.split();
            let mut walk = Walk::new(&self.index);
            // Views that cannot be trusted any more choose nothing further: what is chosen stands.
            let finality = env.finality;
            let mut delta = finality.map_or_else(PenaltyDelta::default, |f| f.opened());
            let mut block = BlockScope {
                pause: env.pause,
                evidence: (finality.as_ref())
                    .map(|f| f.scope(&mut delta, env.apply.height, env.apply.params)),
            };
            let mut evidence = self.index.evidence().into_iter();
            let mut room = BlockWork::new(max_rows, max_transactions);
            let _ = views.scoped(|ledger| {
                let mut payload = 0usize;
                while collated.candidates.len() < max_transactions {
                    // The pooled evidence first, in ascending order of the accused.
                    let (held, from_walk) = match evidence.next() {
                        Some(held) => (held, false),
                        None => match walk.pop_best() {
                            Some(held) => (held, true),
                            None => break,
                        },
                    };
                    let length = held.tx.len();
                    if excluded.contains(&held.id())
                        || payload.saturating_add(length) > max_payload
                        || !env.pause.allows(&held.tx.unsigned().operation)
                    {
                        continue;
                    }
                    let work = from_walk.then(|| Work::of(ledger, &held.tx));
                    if let Some(work) = work {
                        if work.refused(max_rows) {
                            // Too much work on balances for this node's blocks: out, with the later
                            // transactions of its sender.
                            failed.push(held.id());
                            continue;
                        }
                        if work.over(max_rows) && !room.fits(work) {
                            // This block has as much of it as it may: a later block takes it.
                            continue;
                        }
                    }
                    ledger.begin_scope();
                    // The context of the block being built: the slot of the transaction's rule.
                    let own = env.slots.context(&env.apply, &held.tx.unsigned().operation);
                    let verdict = Handlers.apply(&own, ledger, &held.tx, &mut block);
                    let log = ledger.end_scope();
                    match verdict {
                        Ok(()) => {
                            collated.candidates.push(held.tx.bytes().to_vec());
                            payload = payload.saturating_add(length);
                            if let Some(work) = work.filter(|work| work.over(max_rows)) {
                                room.take(work);
                            }
                            if from_walk {
                                walk.advance(&held.sender);
                            }
                        }
                        Err(error) => {
                            if ledger.restore(&log).is_err() {
                                // The ledger cannot be trusted any more: what was chosen stands.
                                break;
                            }
                            if !heartwood_state::Rejection::is_unjudged(&error)
                                && !waits_for_a_slot(&held.tx, &error)
                            {
                                failed.push(held.id());
                            }
                        }
                    }
                }
            });
        }
        self.storage.begin()?;
        let outcome = self.remove_failed(&failed, &mut collated);
        self.finish(outcome).map_err(AddError::from)?;
        Ok(collated)
    }

    fn remove_failed(
        &mut self,
        failed: &[TransactionId],
        collated: &mut Collated,
    ) -> Result<(), StorageError> {
        for id in failed {
            collated.removed.extend(self.remove_with_dependants(id)?);
        }
        Ok(())
    }

    /// Empty the pool and its storage.
    pub fn flush(&mut self) -> Result<(), StorageError> {
        self.storage.flush()?;
        self.index.clear();
        Ok(())
    }

    /// How many times the pool verified the witnesses of an `EVIDENCE` it judged.
    pub fn evidence_verifications(&self) -> u64 {
        self.evidence_checks.verified()
    }

    /// The number of transactions held.
    pub fn size(&self) -> usize {
        self.index.len()
    }

    /// Whether the transaction `id` is held.
    pub fn contains(&self, id: &TransactionId) -> bool {
        self.index.contains(id)
    }

    /// The bytes of the transaction `id`, if it is held.
    pub fn get(&self, id: &TransactionId) -> Option<&[u8]> {
        self.index.get(id).map(|held| held.tx.bytes())
    }

    /// The transactions held, in the order they are offered to a peer or a block, highest
    /// priority first, as wire bytes.
    pub fn from_highest_priority(&self) -> Vec<Vec<u8>> {
        let mut walk = Walk::new(&self.index);
        let mut all: Vec<Vec<u8>> = (self.index.evidence().into_iter())
            .map(|held| held.tx.bytes().to_vec())
            .collect();
        while let Some(held) = walk.pop_best() {
            all.push(held.tx.bytes().to_vec());
            walk.advance(&held.sender);
        }
        all
    }

    /// The transactions of one sender, in nonce order, as wire bytes.
    pub fn by_sender(&self, sender: &[u8; 32]) -> Vec<Vec<u8>> {
        self.index
            .queue(sender)
            .into_iter()
            .map(|held| held.tx.bytes().to_vec())
            .collect()
    }

    /// The highest nonce `sender` has in the pool: the API's `mempool_nonce` when it is held.
    pub fn highest_nonce(&self, sender: &[u8; 32]) -> Option<u64> {
        self.index.highest_nonce(sender)
    }

    /// `limit` transaction ids in the order of arrival from `offset`: the API's `/mempool`.
    pub fn by_arrival(&self, offset: usize, limit: usize) -> Vec<TransactionId> {
        self.index.arrival_page(offset, limit)
    }

    /// What a reply to `getUnconfirmedTransactions` carries: the pool in priority order without
    /// the transactions in `exclude`, at most [`UNCONFIRMED_REPLY_MAX`] and at most the
    /// milestone's `block.maxTransactions` of them, and no more bytes than `block.maxPayload`, so
    /// that a reply never holds more than a block can.
    pub fn unconfirmed(&self, exclude: &[TransactionId], params: &Params) -> Vec<Vec<u8>> {
        let (count, bytes) = block_limits(params);
        let count = count.min(UNCONFIRMED_REPLY_MAX);
        let excluded: BTreeSet<&TransactionId> = exclude.iter().collect();
        let mut reply = Vec::new();
        let mut size = 0usize;
        for held in self.index.evidence() {
            let length = held.tx.len();
            if reply.len() < count
                && !excluded.contains(&held.id())
                && size.saturating_add(length) <= bytes
            {
                size = size.saturating_add(length);
                reply.push(held.tx.bytes().to_vec());
            }
        }
        let mut walk = Walk::new(&self.index);
        while reply.len() < count {
            let Some(held) = walk.pop_best() else {
                break;
            };
            if excluded.contains(&held.id()) {
                // The peer has it, so the sender's next may follow.
                walk.advance(&held.sender);
                continue;
            }
            let length = held.tx.len();
            if size.saturating_add(length) > bytes {
                // Its sender's later transactions would arrive without it: they wait too.
                continue;
            }
            walk.advance(&held.sender);
            size = size.saturating_add(length);
            reply.push(held.tx.bytes().to_vec());
        }
        reply
    }
}

/// How many of `queue`, in order, apply to the confirmed state without a signature checked: the
/// whole queue, or the position of the first that does not. `None` when the view could not be
/// built (twice): nothing is known, and the caller leaves the queue as it is.
fn longest_applying(
    views: &mut Views<'_>,
    ctx: &ApplyContext<'_>,
    slots: SlotBounds,
    queue: &[Pooled],
) -> Option<(usize, Option<&'static str>)> {
    let held: Vec<&Pooled> = queue.iter().collect();
    for _ in 0..2 {
        match views.with_pending(ctx, slots, &held, |_| ()) {
            Ok(()) => return Some((queue.len(), None)),
            Err(ViewError::Stale(id, code)) => {
                let at = queue.iter().position(|entry| entry.id() == id).unwrap_or(0);
                return Some((at, Some(code)));
            }
            Err(ViewError::Poisoned) => {}
        }
    }
    None
}

/// Whether `entry` was already one of `held`, the transactions a sender had in the pool.
fn kept_row(held: &[Pooled], entry: &Pooled) -> bool {
    held.iter().any(|before| before.id() == entry.id())
}

/// The refusal of a transaction that this very batch admitted and then took out again.
fn displaced(cause: Cause) -> Refusal {
    match cause {
        Cause::Room => Refusal::new(
            PoolCode::PoolFull,
            "pool_full",
            "pool_full: the pool is full and the fee is not above the lowest",
        ),
        Cause::Holder => Refusal::new(
            PoolCode::Apply,
            "holder_pending",
            "holder_pending: a transaction of the holder of the name followed the claim",
        ),
        Cause::Replaced => Refusal::new(
            PoolCode::Apply,
            "nonce_reserved",
            "nonce_reserved: a swap for the same offer with a higher fee replaced it",
        ),
        Cause::Cancelled => Refusal::new(
            PoolCode::Apply,
            "nonce_reserved",
            "nonce_reserved: the maker sent a transaction of its own, which cancels the swap",
        ),
        Cause::ClaimReplaced => Refusal::new(
            PoolCode::Apply,
            "escrow_claim_pending",
            "escrow_claim_pending: a claim of the same escrow entry with a higher fee replaced it",
        ),
    }
}

/// Whether a time-locked transaction that failed in the collation fails only at the safe bound of
/// the slot (`docs/spec/assets.md` section 13): a transfer whose unlock slot is not after the
/// highest slot the forger can sign for, a claim whose entries unlock after the earliest slot of the
/// next block. Such a transaction is left out of this candidate and stays in the pool: a block at
/// another slot may carry it, and the re-validation at the next tip evicts it when it is truly stale.
fn waits_for_a_slot(
    transaction: &Transaction<Operation>,
    error: &heartwood_transactions::TxError,
) -> bool {
    matches!(
        (&transaction.unsigned().operation, error.code()),
        (Operation::TimeLockTransfer(_), Some("unlock_not_in_future"))
            | (Operation::TimeLockClaim(_), Some("time_lock_not_unlocked"))
    )
}

/// `block.maxTransactions` and `block.maxPayload` of `params`, with the defaults for a value the
/// milestone does not set.
fn block_limits(params: &Params) -> (usize, usize) {
    let count = params
        .max_transactions
        .and_then(|count| usize::try_from(count).ok())
        .unwrap_or(DEFAULT_MAX_TRANSACTIONS);
    let bytes = params
        .max_payload
        .and_then(|bytes| usize::try_from(bytes).ok())
        .unwrap_or(DEFAULT_MAX_PAYLOAD);
    (count, bytes)
}

/// `fee * size` without overflow, as (high, low) 128-bit halves of the 192-bit product.
fn widened(fee: u128, size: usize) -> (u128, u128) {
    let size = size as u128;
    let low_part = (fee & u128::from(u64::MAX)) * size;
    let high_part = (fee >> 64) * size;
    let carry = (low_part >> 64) + (high_part & u128::from(u64::MAX));
    let high = (high_part >> 64) + (carry >> 64);
    let low = (low_part & u128::from(u64::MAX)) | ((carry & u128::from(u64::MAX)) << 64);
    (high, low)
}

/// How the fee per byte of `a` compares with that of `b`, each given as (fee, size in bytes): the
/// fees are compared as `fee_a * size_b` against `fee_b * size_a`, so that nothing is rounded.
fn fee_rate_order(a: (u128, usize), b: (u128, usize)) -> Ordering {
    widened(a.0, b.1).cmp(&widened(b.0, a.1))
}

/// The row of `pooled` in `pool.sqlite`.
fn stored(pooled: &Pooled) -> StoredTransaction {
    StoredTransaction {
        height: pooled.height,
        id: pooled.id(),
        recipient_id: recipients(&pooled.tx.unsigned().operation)
            .iter()
            .map(hex32)
            .collect::<Vec<_>>()
            .join(","),
        sender_id: hex32(&pooled.sender),
        serialised: pooled.tx.bytes().to_vec(),
    }
}

fn hex32(bytes: &[u8; 32]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fees_per_byte_compare_without_rounding_or_overflow() {
        assert_eq!(fee_rate_order((10, 2), (5, 1)), Ordering::Equal);
        assert_eq!(fee_rate_order((11, 2), (5, 1)), Ordering::Greater);
        assert_eq!(fee_rate_order((9, 2), (5, 1)), Ordering::Less);
        // A fee past 64 bits, and the largest fee against the largest size.
        let big = u128::MAX;
        assert_eq!(fee_rate_order((big, 3), (big, 2)), Ordering::Less);
        assert_eq!(fee_rate_order((big, 2), (big, 3)), Ordering::Greater);
        assert_eq!(fee_rate_order((big, 7), (big, 7)), Ordering::Equal);
        assert_eq!(fee_rate_order((1 << 100, 4), (1 << 98, 1)), Ordering::Equal);
        assert_eq!(widened(u128::MAX, 1), (0, u128::MAX));
        assert_eq!(widened(u128::MAX, 2), (1, u128::MAX - 1));
    }
}
