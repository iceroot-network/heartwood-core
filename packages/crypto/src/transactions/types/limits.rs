//! The milestone values the body readers need.

use crate::assets::TimeLockBounds;

/// The milestone values that bound an operation's body: the transaction size limit, the vote
/// limits, the multisig size and the time-lock bounds. [`BodyLimits::fresh`] holds the values of
/// the fresh genesis; the milestone loader fills the struct for the height of a block. There is no
/// `Default`: a caller that wants the fresh values says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyLimits {
    /// `block.maxTransactionBytes`: bounds a genesis issuance record's lines.
    pub max_transaction_bytes: u32,
    /// `vote.minEntries`: the fewest entries of a vote that names validators.
    pub vote_min_entries: usize,
    /// `vote.maxEntries`: the most entries.
    pub vote_max_entries: usize,
    /// `vote.maxBasisPointsPerValidator`: the most basis points for one validator.
    pub vote_max_basis_points: u16,
    /// `vote.maxContentBytes`: the most bytes of a vote body.
    pub vote_max_content_bytes: usize,
    /// `multisig.maxKeys`: the most members of a multisig account, and the most entries of a
    /// swap offer's witness.
    pub multisig_max_keys: usize,
    /// The bounds of a time-locked transfer (`timeLocks.maxEntries` and the last slot of the block
    /// time), `None` where the milestone sets no time-lock parameters: no count is then in range.
    pub time_locks: Option<TimeLockBounds>,
    /// Whether an asset other than ROOT is accepted by a `TRANSFER` and a `BURN`
    /// (`seedbed.assets` in force); elsewhere it is `asset_not_accepted`.
    pub other_assets: bool,
}

impl BodyLimits {
    /// The values of the fresh genesis.
    pub const fn fresh() -> BodyLimits {
        BodyLimits {
            max_transaction_bytes: 32_768,
            vote_min_entries: 20,
            vote_max_entries: 53,
            vote_max_basis_points: 500,
            vote_max_content_bytes: 1_280,
            multisig_max_keys: 5,
            time_locks: None,
            other_assets: false,
        }
    }
}
