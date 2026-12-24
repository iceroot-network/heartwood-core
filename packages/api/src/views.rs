//! What the routes read, as traits: the committed view of the chain, the state at the tip, the
//! pool, the submission path, and the peers and sync status. The routes are written against
//! these, so they are tested without a node thread; `heartwood-core` implements them over the
//! node handle, the store and the pool.
//!
//! Every read is of one height: the tip of [`ChainView::tip`] at the time of the call. Reads that
//! can wait on the store or on the node thread return a [`BoxFuture`]; reads of the committed
//! view do not.
//!
//! A read that can be large is paged inside the trait, so an implementation never hands a route
//! more rows than the page it asked for ([`StateView::voters`]), and a table that every request
//! reads is shared and not copied ([`StateView::ranking`]).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use heartwood_database::StoredBlock;
use heartwood_pool::{BatchResult, Entry, VersionEntry};
use heartwood_primitives::{Address, AssetId, Name};
use heartwood_state::accounts::{Account, split_shares};
use heartwood_state::assets::record::AssetRecord;
use heartwood_state::dpos::RankedValidator;
use heartwood_state::finality::RulesState;
use heartwood_state::finality::stall::StallStatus;
use heartwood_state::machine::Tip;
use heartwood_state::names::NameRecord;
use heartwood_state::round_state::RoundState;
use heartwood_state::supply::SupplyCounters;
use heartwood_state::validators::{ValidatorRecord, ValidatorSet};
use thiserror::Error;

use crate::errors::ApiError;
use crate::plugins::rate_limit::ClientKey;

/// A future the trait objects of this module return.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A read could not be answered.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ViewError {
    /// The node thread has stopped or is not yet running: the API answers `unavailable`.
    #[error("the node is not running")]
    Stopped,
    /// The read could not be made now and may be asked again: every reader of the store was in
    /// use, the node's inbox was full, or the chain kept moving under the read. The API answers
    /// `unavailable`.
    #[error("the node is busy")]
    Busy,
    /// The store or the node failed: the cause is logged and the API answers `internal_error`.
    #[error("{0}")]
    Failed(String),
}

impl From<ViewError> for ApiError {
    fn from(error: ViewError) -> ApiError {
        match error {
            ViewError::Stopped | ViewError::Busy => ApiError::unavailable(),
            ViewError::Failed(cause) => {
                heartwood_kernel::error!("API read failed: {cause}");
                ApiError::internal()
            }
        }
    }
}

/// The result of a read.
pub type Read<T> = Result<T, ViewError>;

/// A single snapshot of a block and its storage tag. Only historical readers may
/// interpret compact rows, never a pool submission or a live block validator.
pub type History = (Arc<StoredBlock>, bool);

/// The committed view of the chain: the tip, the round, the validator set and the blocks.
pub trait ChainView: Send + Sync {
    /// The tip as of the last commit (height 0 before the genesis block).
    fn tip(&self) -> Tip;
    /// The round the state is in.
    fn round(&self) -> RoundState;
    /// The validators as of the tip.
    fn validators(&self) -> Arc<ValidatorSet>;
    /// The block at `height` of the canonical chain, with its transactions.
    fn block_at(&self, height: u32) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>>;
    /// The block with this id, when it is on the canonical chain.
    fn block_by_id(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>>;
    /// Whether history version 1 is available on this chain.
    fn history_enabled(&self) -> bool {
        false
    }
    /// One history read, selected by id when given or by height otherwise.
    fn history(&self, height: u32, id: Option<[u8; 32]>) -> BoxFuture<'_, Read<Option<History>>> {
        Box::pin(async move {
            let block = match id {
                Some(id) => self.block_by_id(id).await?,
                None => self.block_at(height).await?,
            };
            Ok(block.map(|stored| (stored, false)))
        })
    }
    /// Where the node's finality figures are read for `/finality/status`: `None` while the node
    /// supplies none, and then the route answers `unavailable`. The node's integration of the
    /// tally overrides this to return the source it holds.
    fn finality_source(&self) -> Option<&dyn FinalityStatusSource> {
        None
    }
    /// Where the routes of enforced finality (sections 4.23 to 4.27) read the rules state and the
    /// stall figures of the tip: `None` while the node supplies none. The node's integration
    /// overrides this; every other view answers that it holds none.
    fn finality_rules(&self) -> Option<&dyn FinalityRulesSource> {
        None
    }
    /// Where `/finality/proof` (section 4.28) has its proofs built: `None` while the node supplies
    /// no builder, and then the route answers `unavailable` on a network that enforces finality.
    fn finality_proofs(&self) -> Option<&dyn FinalityProofSource> {
        None
    }
}

/// A block of the canonical chain, named by its height and its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockAt {
    /// The height.
    pub height: u32,
    /// The block id.
    pub id: [u8; 32],
}

/// What `/finality/proof` asks the node for: a proof that `target` is final, for a verifier that
/// trusts `trusted`, read at `tip`. The route has found both blocks on the chain of `tip` and
/// `trusted` below `target`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofQuery {
    /// The tip the route read: the builder answers only at that tip.
    pub tip: Tip,
    /// The block to prove final.
    pub target: BlockAt,
    /// The verifier's trusted point.
    pub trusted: BlockAt,
    /// Whether the proof is extended so that it yields the successor point (`docs/finality.md`
    /// section 15).
    pub successor: bool,
}

/// A proof as the builder made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltProof {
    /// The block the proof proves final: the target asked for, or, when the proof stops at a
    /// limit, an intermediate block below it.
    pub target: BlockAt,
    /// The height of the header at which that block became final.
    pub finalizing_height: u32,
    /// Whether the proof reaches the target asked for.
    pub complete: bool,
    /// Whether the proof was extended for the successor point.
    pub successor: bool,
    /// The proof's bytes (`docs/finality.md` section 15).
    pub bytes: Vec<u8>,
}

/// The builder's answer to a [`ProofQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofOutcome {
    /// The target or the trusted block is above the finalized height: no proof.
    NotFinal,
    /// The proof.
    Proof(BuiltProof),
    /// A recovery record was applied in round `round`, above the trusted block and at or below the
    /// header at which the target becomes final: no proof crosses it.
    CrossesRecovery {
        /// The round of the recovery.
        round: u32,
    },
    /// A finality milestone took effect within the proof span. Refresh the trusted point.
    CrossesMilestone {
        /// The opening block that applied the new rules.
        height: u32,
    },
    /// The change at `height` is followed by more headers before it is final than a proof holds,
    /// or one block's changes pass a limit of a proof (`height` is then the target's).
    SegmentOverLimit {
        /// The height of the change, or of the target.
        height: u32,
    },
    /// More than `margin` (`N - T`) seats are silent in the proof verifier's count at the tip, so
    /// that fewer than `T` seats can vote and the target never becomes final in that count
    /// (`docs/finality.md` section 15, limit 3).
    TooManySilentSeats {
        /// The seats silent at the tip.
        silent: u32,
        /// The most seats that may be silent: the seats minus the threshold.
        margin: u32,
    },
}

/// What the builder read, with the tip and the finalized height it read them at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofRead {
    /// The tip of the read: the route answers only when it is the tip it asked at.
    pub tip: Tip,
    /// The finalized height of the node's tally at that tip.
    pub finalized_height: u32,
    /// The outcome.
    pub outcome: ProofOutcome,
}

/// The node's builder of finality proofs. It reads the store at the tip of the query and answers
/// [`ViewError::Busy`] when the chain has moved from it (the request may be repeated).
pub trait FinalityProofSource: Send + Sync {
    /// The proof for `query`.
    fn finality_proof(&self, query: ProofQuery) -> BoxFuture<'_, Read<ProofRead>>;
}

/// The counters of the shadow recorder of the finality release (`docs/finality.md`), counted since the node started
/// recording: the names and the set are those of the recorder's five lists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShadowCounters {
    /// (a) Moves of the tip below the shadow finalized height: would-be safety events.
    pub tip_below_finalized: u64,
    /// (b) Headers whose prevoted height differs from the expected value: would-be invalid blocks.
    pub prevote_unexpected: u64,
    /// (c) Contradicting header pairs observed: would-be evidence.
    pub contradicting_pairs: u64,
    /// (d) Branch comparisons whose verdict differs from the outcome the node took.
    pub branch_verdict_differs: u64,
    /// (e) Headers whose previously forged height is below the producer's latest block on the
    /// chain they extend, within the reach: would-be violations of the header rule 3.
    pub previous_forged_below_latest: u64,
}

/// The finality figures of the node's tally at its tip, in shadow mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalityTally {
    /// The tip the figures are of: the route answers only when it is the chain's own tip.
    pub tip: Tip,
    /// The highest height the tally holds final.
    pub finalized_height: u32,
    /// The tally's expected maximum prevoted height for the next header.
    pub expected_max_height_prevoted: u32,
    /// The height at which the tally was anchored.
    pub anchor: u32,
    /// The recorder's counters; `None` while no recorder runs.
    pub counters: Option<ShadowCounters>,
}

/// What the node's tally knows at its tip, for `/finality/status`.
pub trait FinalityStatusSource: Send + Sync {
    /// The figures of the tally, `None` while the node keeps no tally (the route is then
    /// `unavailable`).
    fn finality_status(&self) -> Read<Option<FinalityTally>>;
}

/// What a node of a network that enforces finality holds of its tip for the finality routes, read
/// together from one committed view.
#[derive(Debug, Clone)]
pub struct EnforcedTip {
    /// The tip the figures are of: a route answers only when it is the chain's own tip.
    pub tip: Tip,
    /// The round the state is in at that tip.
    pub round: RoundState,
    /// The state of the rules of enforced finality after the tip (the set sequence and the
    /// pending change), shared and not copied per call.
    pub rules: Arc<RulesState>,
    /// The stall rule's level, rounds since progress and last advance at the tip.
    pub stall: StallStatus,
    /// The validators at that tip.
    pub validators: Arc<ValidatorSet>,
    /// The round-start ranking of the tip's round, when the node holds it.
    pub start: Option<StartRanking>,
    /// The finalized height of the node's tally at that tip.
    pub finalized_height: u32,
}

/// The ranking of every registered validator at the start of a round of a network that enforces
/// finality (`docs/finality.md` section 11: the election check's ranking, the resigned and the
/// jailed included), and whether each was eligible there: active and not jailed in the round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartRanking {
    /// The round.
    pub round: u32,
    /// The validators in rank order (rank 1 first), with their weights at the round's snapshot.
    pub ranked: Arc<[RankedValidator]>,
    /// For each entry of `ranked`, whether it was eligible.
    pub eligible: Arc<[bool]>,
}

/// What the node holds of its tip for the routes of enforced finality.
pub trait FinalityRulesSource: Send + Sync {
    /// The figures of the tip, `None` while the node holds none (a network that does not enforce
    /// finality).
    fn enforced_tip(&self) -> Read<Option<EnforcedTip>>;
}

/// The validator directory's two readings of the same relay record.
pub struct ValidatorLiveness {
    /// The newest announcement in the display window.
    pub attestation: Option<VersionEntry>,
    /// Whether the vote pool's offline rule would refuse this target, when known.
    pub vote_offline: Option<bool>,
}

/// The state at the tip: the records the state routes show.
pub trait StateView: Send + Sync {
    /// The account at `address`, `None` when it has never been credited.
    fn account(&self, address: Address) -> BoxFuture<'_, Read<Option<Account>>>;
    /// The record of `name`.
    fn name(&self, name: Name) -> BoxFuture<'_, Read<Option<NameRecord>>>;
    /// The assets that exist, ordered by asset id.
    fn assets(&self) -> BoxFuture<'_, Read<Vec<AssetId>>>;
    /// The supply counters of `asset`.
    fn supply(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<SupplyCounters>>>;
    /// One page of the accounts whose recorded vote names the validator `name`, by weight
    /// descending then address, as light rows (never whole accounts). [`voter_page`] builds the
    /// answer from the accounts an implementation holds.
    fn voters(&self, name: Name, offset: usize, limit: usize) -> BoxFuture<'_, Read<VoterPage>>;
    /// The ranking of the current round's snapshot, shared and not copied per call.
    fn ranking(&self) -> BoxFuture<'_, Read<Arc<Ranking>>>;
    /// The newest attestation this node holds of the validator at `account`.
    fn attestation(&self, account: Address) -> BoxFuture<'_, Read<Option<VersionEntry>>>;
    /// Views without a pool policy can report only the attestation.
    fn liveness(&self, record: &ValidatorRecord) -> BoxFuture<'_, Read<ValidatorLiveness>> {
        let entry = self.attestation(record.account);
        Box::pin(async move {
            Ok(ValidatorLiveness {
                attestation: entry.await?,
                vote_offline: None,
            })
        })
    }
    /// The finalized height of the state's tally at the tip, on a chain whose milestone values set
    /// `finality.fieldsFrom`; `None` on every other chain. The default is a view that keeps no
    /// tally.
    fn finalized_height(&self) -> BoxFuture<'_, Read<Option<u32>>> {
        Box::pin(async { Ok(None) })
    }
    /// The stored `EVIDENCE` transactions of the chain at the tip, oldest first (by height, then by
    /// place in the block), one page of at most `limit` of them after the place `after` (the place
    /// of the last row of the page before; `None` starts at the first). A page that reports a place
    /// in [`EvidencePage::next`] may be followed by another, read after that place. The default is
    /// a view that holds none.
    fn evidence_rows(
        &self,
        after: Option<EvidencePlace>,
        limit: usize,
    ) -> BoxFuture<'_, Read<EvidencePage>> {
        let _ = (after, limit);
        Box::pin(async { Ok(EvidencePage::default()) })
    }
    /// Whether the state at the tip holds the asset layer (`docs/spec/assets.md` section 9): from the
    /// block at which `seedbed.assets` first took effect. The default is a view without it, which
    /// answers every route as the release before the asset layer did.
    fn asset_layer(&self) -> BoxFuture<'_, Read<bool>> {
        Box::pin(async { Ok(false) })
    }
    /// The record of the asset `asset` (ROOT's included once the layer is present), `None` when the
    /// layer is absent or the asset is not registered. The default is a view that holds none.
    fn asset_record(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<AssetRecord>>> {
        let _ = asset;
        Box::pin(async { Ok(None) })
    }
    /// One page of the registered assets in the order of the asset id (ROOT included), those that
    /// pass the filters of `query`, and how many pass in all: the answer of `/asset/list` read
    /// with the filters and the page pushed into the read, so that its cost is the page's and not
    /// the number of assets. `None` is a view that has no such read; the route then reads the
    /// assets one by one. The default is that view.
    fn asset_page(&self, query: AssetQuery) -> BoxFuture<'_, Read<Option<AssetPage>>> {
        let _ = query;
        Box::pin(async { Ok(None) })
    }
    /// The creation of the native asset `asset` from the store's asset index.
    fn asset_created(&self, asset: AssetId) -> BoxFuture<'_, Read<Option<AssetCreated>>> {
        let _ = asset;
        Box::pin(async { Ok(None) })
    }
    /// One page of the exits of `asset` in block order, from the store's exit index.
    fn asset_exits(
        &self,
        asset: AssetId,
        offset: usize,
        limit: usize,
    ) -> BoxFuture<'_, Read<ExitPage>> {
        let _ = (asset, offset, limit);
        Box::pin(async { Ok(ExitPage::default()) })
    }
    /// The units of `asset` in open locks.
    fn asset_locked(&self, asset: AssetId) -> BoxFuture<'_, Read<u128>> {
        let _ = asset;
        Box::pin(async { Ok(0) })
    }
    /// The lock `id`, open (from the state) or closed (from the store's escrow index).
    fn lock(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<LockRecord>>> {
        let _ = id;
        Box::pin(async { Ok(None) })
    }
    /// One page of the open locks of `query.address` in the order of the lock id.
    fn account_locks(&self, query: LockQuery) -> BoxFuture<'_, Read<LockPage>> {
        let _ = query;
        Box::pin(async { Ok(LockPage::default()) })
    }
}

/// The filters and the page of an asset list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetQuery {
    /// Only the assets this account created, when given.
    pub creator: Option<Address>,
    /// Account currently holding the asset authority.
    pub holder: Option<Address>,
    /// Account proposed as the next asset authority.
    pub pending: Option<Address>,
    /// Only the assets with this symbol, when given.
    pub symbol: Option<String>,
    /// The first entry of the page.
    pub offset: usize,
    /// The most entries of the page.
    pub limit: usize,
}

/// A page of assets by asset id and the number that pass the filters in all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssetPage {
    /// The assets of the page.
    pub assets: Vec<AssetId>,
    /// The number of assets that pass the filters.
    pub total: usize,
}

/// The creation of a native asset, as the store's asset index holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetCreated {
    /// The id of the creating transaction.
    pub transaction_id: [u8; 32],
    /// The height of its block.
    pub height: u32,
    /// The creator.
    pub creator: Address,
}

/// One exit of an asset, as the store's exit index holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitRow {
    /// The id of the exit transaction.
    pub transaction_id: [u8; 32],
    /// The height of its block.
    pub height: u32,
    /// The sender.
    pub sender: Address,
    /// The units that left.
    pub amount: u128,
    /// The memo of the transaction, the bytes it carries.
    pub memo: Vec<u8>,
}

/// A page of exits and the number of exits of the asset in all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitPage {
    /// The rows of the page, in block order.
    pub rows: Vec<ExitRow>,
    /// The exits of the asset in all.
    pub total: usize,
}

/// What releases a lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockKind {
    /// A time lock, claimable from its unlock slot.
    TimeLock {
        /// The first slot at which it may be claimed.
        unlock_slot: u32,
    },
    /// A hash lock.
    Htlc {
        /// The hash a claim's secret must give.
        hash_lock: [u8; 32],
        /// The height from which the sender may refund it.
        expiry_height: u32,
    },
}

/// Where a lock stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockState {
    /// In escrow.
    Open,
    /// Claimed by or for the recipient.
    Claimed,
    /// Refunded to the sender.
    Refunded,
}

/// The block and transaction that opened or closed a lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockEvent {
    /// The transaction.
    pub transaction_id: [u8; 32],
    /// The height of its block.
    pub height: u32,
}

/// One lock, open or closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockRecord {
    /// The escrow id.
    pub id: [u8; 32],
    /// What releases it.
    pub kind: LockKind,
    /// The asset held.
    pub asset: AssetId,
    /// The units held.
    pub amount: u128,
    /// The account that opened it.
    pub sender: Address,
    /// The account a claim credits.
    pub recipient: Address,
    /// Where it stands.
    pub state: LockState,
    /// The transaction that opened it.
    pub created: LockEvent,
    /// The transaction that claimed or refunded it.
    pub closed: Option<LockEvent>,
    /// The secret a claim of a hash lock revealed.
    pub secret: Option<[u8; 32]>,
}

/// Which of an account's locks a query asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockRole {
    /// The locks the account opened.
    Sender,
    /// The locks payable to the account.
    Recipient,
}

/// A query of the open locks of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockQuery {
    /// The account.
    pub address: Address,
    /// The role asked for, or both.
    pub role: Option<LockRole>,
    /// The kind asked for: `true` a hash lock, `false` a time lock, `None` both.
    pub htlc: Option<bool>,
    /// The first row of the page.
    pub offset: usize,
    /// The most rows of the page.
    pub limit: usize,
}

/// A page of locks and the number that match in all. A lock the account holds in both roles
/// appears once for each role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockPage {
    /// The rows of the page with the role each is held in.
    pub rows: Vec<(LockRole, LockRecord)>,
    /// The number of rows that match.
    pub total: usize,
}

/// A stored `EVIDENCE` transaction: the height of its block, its id and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRow {
    /// The height of the block that holds it.
    pub height: u32,
    /// The transaction id.
    pub id: [u8; 32],
    /// The transaction's bytes.
    pub bytes: Vec<u8>,
}

/// The place of a stored transaction in the chain: the height of its block and its position in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EvidencePlace {
    /// The height of the block.
    pub height: u32,
    /// The position in the block, from 0.
    pub sequence: u32,
}

/// One page of stored `EVIDENCE` transactions, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidencePage {
    /// The rows of the page.
    pub rows: Vec<EvidenceRow>,
    /// The place to read the next page after, when the page was full and more may follow; `None`
    /// after the last page.
    pub next: Option<EvidencePlace>,
}

/// One voter of a validator: what `/validator/voters` shows, and nothing of the account's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoterRow {
    /// The voter's address.
    pub address: Address,
    /// The voter's ROOT balance, in base units.
    pub balance: u128,
    /// The share of the balance the vote gives this validator, in basis points.
    pub basis_points: u16,
    /// The weight this vote carries for the validator, in base units.
    pub weight: u128,
}

/// A page of voters and the number of voters in all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VoterPage {
    /// The rows of the page.
    pub rows: Vec<VoterRow>,
    /// The voters of the validator in all.
    pub total: usize,
}

/// The row `account` makes in the voters of `name`: `None` when its recorded vote does not name
/// the validator. Accounts are read one at a time and only the light row is kept.
pub fn voter_row(account: &Account, name: &Name) -> Read<Option<VoterRow>> {
    let Some(vote) = account.vote() else {
        return Ok(None);
    };
    let Some(position) = vote.iter().position(|entry| &entry.validator == name) else {
        return Ok(None);
    };
    let balance = account.balance(AssetId::ROOT);
    let shares = split_shares(balance, vote)
        .map_err(|error| ViewError::Failed(format!("a vote cannot be split: {error}")))?;
    Ok(Some(VoterRow {
        address: *account.address(),
        balance: balance.units(),
        basis_points: vote.get(position).map_or(0, |entry| entry.basis_points),
        weight: shares.get(position).map_or(0, |share| share.units()),
    }))
}

/// The page `offset`/`limit` of `rows`, which this orders by weight descending then by the bytes
/// of the address, and the number of rows in all.
pub fn page_of_voters(mut rows: Vec<VoterRow>, offset: usize, limit: usize) -> VoterPage {
    rows.sort_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then_with(|| a.address.cmp(&b.address))
    });
    let total = rows.len();
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    let rows = rows.get(start..end).unwrap_or_default().to_vec();
    VoterPage { rows, total }
}

/// The page `offset`/`limit` of the voters of `name` among `accounts`, ordered by weight
/// descending then by the bytes of the address. Accounts are read by reference and only the light
/// rows are kept, so the memory is a few dozen bytes per voter.
pub fn voter_page<'a>(
    accounts: impl IntoIterator<Item = &'a Account>,
    name: &Name,
    offset: usize,
    limit: usize,
) -> Read<VoterPage> {
    let mut rows = Vec::new();
    for account in accounts {
        if let Some(row) = voter_row(account, name)? {
            rows.push(row);
        }
    }
    Ok(page_of_voters(rows, offset, limit))
}

/// The ranking of the current round (`votes.md`): a derived table, not part of the state digest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ranking {
    /// The round of the snapshot.
    pub round: u32,
    /// One entry per validator that was active, and so ranked, at the snapshot (those with no
    /// weight included), in no particular order. A validator with no entry was not ranked.
    pub entries: Vec<RankEntry>,
    /// The accounts that exceeded the supply threshold at the snapshot (at most 19).
    pub over_threshold: Vec<Address>,
}

/// A validator's place in a [`Ranking`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankEntry {
    /// The validator's name.
    pub name: Name,
    /// The rank among the active validators; `None` for a validator that was not active.
    pub rank: Option<u32>,
    /// Whether the rank was within the seats.
    pub seated: bool,
    /// The weight, in base units.
    pub vote_weight: u128,
    /// The accounts that carried weight for it.
    pub voters: u32,
}

/// The transaction pool, read.
pub trait PoolView: Send + Sync {
    /// `limit` ids of the pooled transactions by arrival, from `offset`, and the number of
    /// transactions the pool held when they were read: both from one moment of the pool.
    fn by_arrival(
        &self,
        offset: usize,
        limit: usize,
    ) -> BoxFuture<'_, Read<(Vec<[u8; 32]>, usize)>>;
    /// The wire bytes of the pooled transaction `id`.
    fn get(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Vec<u8>>>>;
    /// The highest nonce among the pooled transactions of `sender`.
    fn highest_nonce(&self, sender: Address) -> BoxFuture<'_, Read<Option<u64>>>;
    /// The refusal code the pool took the transaction `id` out with because the tip moved under
    /// it, when the node's log of such evictions holds it. A view without the log has none.
    fn dropped(&self, _id: [u8; 32]) -> BoxFuture<'_, Read<Option<String>>> {
        Box::pin(async { Ok(None) })
    }
}

/// The way a submission reaches the pool: the node thread's `post_transactions`.
pub trait Submitter: Send + Sync {
    /// The most transactions one submission carries (the pool's per-request count).
    fn max_per_request(&self) -> usize;
    /// Offer `entries` to the pool, in order, for `client` (the client of the rate limit): a view
    /// may share its places among clients by it.
    fn submit(&self, client: ClientKey, entries: Vec<Entry>) -> BoxFuture<'_, Read<BatchResult>>;
    /// Whether the transaction `id` is already on the canonical chain (`already_confirmed`).
    fn confirmed(&self, id: [u8; 32]) -> BoxFuture<'_, Read<bool>>;
}

/// A connected peer as the status route shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRecord {
    /// The peer's node id.
    pub node_id: [u8; 32],
    /// The software version it announced.
    pub version: Option<String>,
    /// Its tip height.
    pub height: Option<u32>,
}

/// How far the node has caught up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncView {
    /// Whether the node is syncing (its queue or a download is working).
    pub syncing: bool,
    /// The median of known, nonzero peer heights, capped by the node's clock when it can bound
    /// the chain height. `None` when no peer reports a known, nonzero height.
    pub target_height: Option<u32>,
    /// Whether the node is far enough behind its peers that it refuses transactions.
    pub far_behind: bool,
    /// The activation seated validators announce that the node's software does not know: the one
    /// the node holds for, else the one the most seats announce, when there is one.
    pub unknown_activation: Option<UnknownActivation>,
}

/// An activation that seated validators announce and the node's software does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownActivation {
    /// The height it takes effect at.
    pub height: u32,
    /// The protocol version from that height.
    pub protocol_version: u16,
    /// The seated validators that announce it.
    pub seats: u32,
    /// The network's seats.
    pub of: u32,
    /// The seats that make the node hold for it: the finality supermajority of `of`.
    pub quorum: u32,
    /// Whether the node holds for it: at least `quorum` seats announce it and the node's next block
    /// is at or above `height`, so the node applies no block until it runs software that knows
    /// the activation.
    pub upgrade_required: bool,
}

/// The peers and the sync status.
pub trait NetworkView: Send + Sync {
    /// The sync status.
    fn sync(&self) -> SyncView;
    /// The connected peers.
    fn peers(&self) -> Vec<PeerRecord>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::ApiCode;

    #[test]
    fn a_busy_node_and_a_stopped_one_are_unavailable_and_a_failure_is_internal() {
        assert_eq!(ApiError::from(ViewError::Busy).code, ApiCode::Unavailable);
        assert_eq!(
            ApiError::from(ViewError::Stopped).code,
            ApiCode::Unavailable
        );
        assert_eq!(ApiError::from(ViewError::Busy).status(), 503);
        assert_ne!(
            ApiError::from(ViewError::Failed("x".into())).code,
            ApiCode::Unavailable
        );
    }

    #[test]
    fn a_page_of_voters_is_ordered_by_weight_then_address_and_is_cut_at_the_total() {
        let row = |byte: u8, weight: u128| VoterRow {
            address: Address::from_bytes([byte; 32]),
            balance: weight,
            basis_points: 10_000,
            weight,
        };
        let rows = vec![row(3, 5), row(1, 9), row(2, 5), row(4, 1)];
        let page = page_of_voters(rows.clone(), 0, 2);
        assert_eq!(page.total, 4);
        assert_eq!(
            page.rows
                .iter()
                .map(|r| r.address.as_bytes()[0])
                .collect::<Vec<_>>(),
            [1, 2]
        );
        let second = page_of_voters(rows.clone(), 2, 10);
        assert_eq!(
            second
                .rows
                .iter()
                .map(|r| r.address.as_bytes()[0])
                .collect::<Vec<_>>(),
            [3, 4]
        );
        assert!(page_of_voters(rows, 9, 5).rows.is_empty());
    }
}
