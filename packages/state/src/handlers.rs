//! The seam between the state and the transaction rules.
//!
//! [`TransactionHandlers`] is how the state applies a transaction without depending on
//! `heartwood-transactions`, which depends on this crate. It has exactly one implementation,
//! `heartwood_transactions::Handlers`, chosen at compile time: no registration and no trait object,
//! so no plugin can replace a rule. A handler reads and writes the [`Ledger`], whose every write is
//! journaled; reverting a transaction is the ledger restoring its undo log, so the trait has no
//! revert.

use heartwood_crypto::Params;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::SigningScope;
use heartwood_primitives::mldsa::CrossCheckPolicy;

use crate::errors::StateError;
use crate::finality::EvidenceScope;
use crate::finality::stall::Pause;
use crate::ledger::Ledger;

/// What a transaction is judged and applied with.
///
/// For block `H`: `height` is `H`, `params` the milestone at `H`, `scope` the chain and the signing
/// context (the genesis hash, or the ceremony id inside block 1) and `policy` the cross-check
/// policy of the signature verifier. For the pool, `height` is the tip plus one.
#[derive(Debug, Clone, Copy)]
pub struct ApplyContext<'a> {
    /// The height whose rules apply.
    pub height: u32,
    /// The merged milestone at `height`.
    pub params: &'a Params,
    /// The chain identity and signing context.
    pub scope: &'a SigningScope,
    /// How accepted signatures are cross-checked.
    pub policy: &'a CrossCheckPolicy,
    /// The slot of the block whose rules apply (`docs/spec/assets.md` section 10), which the
    /// time-locked rules of the asset release read. `State::apply_block_in` fills it from the
    /// block's header; the contexts the chain rules and the pool build for a view write 0 until
    /// the pool's and the collation's groups fill them.
    pub slot: u32,
    /// The finalized height as of the parent block, as `State::finalized_height` gives it (`None`
    /// where no tally is kept), which the hash time-locked rules of the asset release read.
    /// `State::apply_block_in` fills it before the block applies; the contexts the chain rules
    /// and the pool build for a view write `None` until the pool's and the collation's groups
    /// fill them.
    pub finalized_height: Option<u32>,
}

impl ApplyContext<'_> {
    /// Whether the block is the genesis block (height 1).
    pub fn in_genesis(&self) -> bool {
        self.height == 1
    }
}

/// A transaction refusal as the handlers report it: a typed error that names a stable code.
pub trait Rejection: std::error::Error + Clone + PartialEq + Eq + From<StateError> {
    /// The stable refusal code (`operations.md`, section 11); `None` when the transaction was not
    /// judged (a missing implementation, an invariant error).
    fn code(&self) -> Option<&'static str>;

    /// Whether the refusal says nothing against whoever sent the transaction: this node could not
    /// judge it (its signature verifier is unavailable), so another node may accept it.
    fn is_unjudged(&self) -> bool {
        false
    }
}

/// What a transaction reads and writes of its block besides the ledger: the pause of the stall
/// rule and, on a chain that enforces finality, the book of the penalties with the block's changes
/// (`None` on every other chain, where no `EVIDENCE` decodes).
#[derive(Debug)]
pub struct BlockScope<'a> {
    /// The block's pause of the stall rule (`docs/finality.md` section 13).
    pub pause: Pause,
    /// What an `EVIDENCE` reads and records.
    pub evidence: Option<EvidenceScope<'a>>,
}

impl BlockScope<'_> {
    /// The scope of a block of a chain that does not enforce finality, or of a view that records
    /// no evidence: `pause` and no book.
    pub fn plain(pause: Pause) -> BlockScope<'static> {
        BlockScope {
            pause,
            evidence: None,
        }
    }
}

/// The transaction rules, as the state calls them.
pub trait TransactionHandlers {
    /// Why a transaction is refused.
    type Error: Rejection;

    /// Judge `transaction` in the stages of `operations.md` section 3 and, if it passes, apply its
    /// effects (section 4) to `ledger`. The caller has opened a scope on the ledger and restores it
    /// when this returns an error, so a handler need not leave the ledger unchanged on refusal.
    /// `block` is what the transaction reads of its block: under [`Pause::Paused`] the first
    /// check of stage 3 refuses a kind that is not on the pause list; an `EVIDENCE` reads and
    /// records the penalties through it.
    fn apply(
        &self,
        ctx: &ApplyContext<'_>,
        ledger: &mut Ledger,
        transaction: &Transaction<Operation>,
        block: &mut BlockScope<'_>,
    ) -> Result<(), Self::Error>;
}
