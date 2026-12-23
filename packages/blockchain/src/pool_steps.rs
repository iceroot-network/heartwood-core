//! The pool, as the node thread drives it.
//!
//! The pool is synchronous and lives on the node thread (it reads the committed state in place:
//! the thread lends it the state's ledger for the length of one call, inside a scratch scope of
//! the state, and the pool leaves the ledger as it found it).
//! The node asks it through [`PoolSteps`], so that the thread is tested
//! with a double and with the real one (`heartwood_pool::Pool`, which implements the trait by
//! forwarding); a node without a pool runs with none, and posting then answers
//! [`crate::NodeError::PoolDisabled`]. The pool writes its storage as each call finishes. Every call is given the [`PoolContext`] of the next block: its rules and the
//! confirmed ledger, lent.

use heartwood_crypto::Params;
use heartwood_crypto::transactions::TransactionId;
use heartwood_pool::{AddError, BatchResult, Changes, Collated, Entry, Pool, PoolContext, Source};

/// What the node thread asks of the pool.
pub trait PoolSteps: Send {
    /// Put back the transactions the storage holds, judged again under `ctx` (at start).
    fn restore(&mut self, ctx: &mut PoolContext<'_>) -> Result<Changes, AddError>;

    /// Admit a batch against the next block's rules.
    fn add_batch(
        &mut self,
        entries: &[Entry],
        ctx: &mut PoolContext<'_>,
    ) -> Result<BatchResult, AddError>;

    /// Admit a batch that came from `source`. A pool that does not tell sources apart (a double)
    /// admits it as [`PoolSteps::add_batch`] does.
    fn add_batch_from(
        &mut self,
        _source: Source,
        entries: &[Entry],
        ctx: &mut PoolContext<'_>,
    ) -> Result<BatchResult, AddError> {
        self.add_batch(entries, ctx)
    }

    /// Choose the transactions of a block candidate, without those of `exclude`.
    fn collate(
        &mut self,
        ctx: &mut PoolContext<'_>,
        exclude: &[TransactionId],
    ) -> Result<Collated, AddError>;

    /// The held transactions a peer asked for, without those of `exclude`, within the limits of a
    /// block and not validated against the state.
    fn unconfirmed(&self, exclude: &[TransactionId], params: &Params) -> Vec<Vec<u8>>;

    /// Remove the transactions a block forged, and the ones it made stale.
    fn remove_forged(
        &mut self,
        forged: &[TransactionId],
        ctx: &mut PoolContext<'_>,
    ) -> Result<Changes, AddError>;

    /// Put back the transactions of blocks that were removed from the chain, in chain order.
    fn readd(&mut self, entries: &[Entry], ctx: &mut PoolContext<'_>) -> Result<Changes, AddError>;

    /// The number of transactions held.
    fn size(&self) -> usize;

    /// `limit` ids of the held transactions in the order of arrival, from `offset`.
    fn by_arrival(&self, offset: usize, limit: usize) -> Vec<TransactionId>;

    /// The wire bytes of the held transaction `id`.
    fn get(&self, id: &TransactionId) -> Option<Vec<u8>>;

    /// The highest nonce `sender` has among the held transactions.
    fn highest_nonce(&self, sender: &[u8; 32]) -> Option<u64>;
}

impl PoolSteps for Pool {
    fn restore(&mut self, ctx: &mut PoolContext<'_>) -> Result<Changes, AddError> {
        Pool::restore(self, ctx)
    }

    fn add_batch(
        &mut self,
        entries: &[Entry],
        ctx: &mut PoolContext<'_>,
    ) -> Result<BatchResult, AddError> {
        Pool::add_batch(self, entries, ctx)
    }

    fn add_batch_from(
        &mut self,
        source: Source,
        entries: &[Entry],
        ctx: &mut PoolContext<'_>,
    ) -> Result<BatchResult, AddError> {
        Pool::add_batch_from(self, source, entries, ctx)
    }

    fn collate(
        &mut self,
        ctx: &mut PoolContext<'_>,
        exclude: &[TransactionId],
    ) -> Result<Collated, AddError> {
        Pool::collate(self, ctx, exclude)
    }

    fn remove_forged(
        &mut self,
        forged: &[TransactionId],
        ctx: &mut PoolContext<'_>,
    ) -> Result<Changes, AddError> {
        Pool::remove_forged(self, forged, ctx)
    }

    fn readd(&mut self, entries: &[Entry], ctx: &mut PoolContext<'_>) -> Result<Changes, AddError> {
        Pool::readd(self, entries, ctx)
    }

    fn unconfirmed(&self, exclude: &[TransactionId], params: &Params) -> Vec<Vec<u8>> {
        Pool::unconfirmed(self, exclude, params)
    }

    fn size(&self) -> usize {
        Pool::size(self)
    }

    fn by_arrival(&self, offset: usize, limit: usize) -> Vec<TransactionId> {
        Pool::by_arrival(self, offset, limit)
    }

    fn get(&self, id: &TransactionId) -> Option<Vec<u8>> {
        Pool::get(self, id).map(<[u8]>::to_vec)
    }

    fn highest_nonce(&self, sender: &[u8; 32]) -> Option<u64> {
        Pool::highest_nonce(self, sender)
    }
}
