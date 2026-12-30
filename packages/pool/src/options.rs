//! The pool's settings and their defaults.

use std::path::{Path, PathBuf};

/// The most transactions the pool takes in one batch from a peer when `maxTransactionsPerRequest`
/// is lower: the batch every relay posts in (heartwood-p2p's `POST_BATCH`).
pub const PEER_BATCH: usize = 40;

/// The most transactions over [`Options::max_touched_balance_rows`] one sender may have waiting,
/// unless it is in `allowed_senders`. Together they hold at most the rows its whole share
/// ([`Options::max_transactions_per_sender`]) would hold at that limit, and so does a block with its
/// own count.
pub const OVER_LIMIT_PER_SENDER: usize = 16;

/// The pool's settings. The fee floor is not here: it is the milestone's (`fees.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Whether the pool runs.
    pub enabled: bool,
    /// The file of the pool's storage, `pool.sqlite`.
    pub storage: PathBuf,
    /// When the pool holds this many transactions, a new one enters only with a fee above the
    /// lowest, which it then evicts.
    pub max_transactions_in_pool: usize,
    /// The most transactions a sender may have in the pool, unless it is in `allowed_senders`.
    pub max_transactions_per_sender: usize,
    /// The senders without a per-sender limit (addresses).
    pub allowed_senders: Vec<[u8; 32]>,
    /// The most transactions one request may carry (read by the API and P2P): the pool's
    /// per-request count, 40 by default. A batch from a peer may also hold [`PEER_BATCH`].
    pub max_transactions_per_request: usize,
    /// How many blocks a transaction may stay in the pool.
    pub max_transaction_age: u32,
    /// The threads that decode and verify a batch: `min(max(1, ⌊cpus / 2⌋), 3)` by default. The
    /// setting is parsed and carried here, but the pool is synchronous and starts no threads: it
    /// reads no worker count.
    pub worker_count: usize,
    /// The most balance rows the accounts a transaction writes may hold in all, those of an account
    /// counted once for each credit it gets (the recipients of a transfer or a creation; the maker
    /// of a swap once) and the sender's for at most half of the limit: a transaction over it is
    /// refused at admission and left out of a collation. An account's balances are one record, so a
    /// write costs in proportion to the assets the account holds, which anyone can raise. What is
    /// over it by the sender's own rows alone, and a claim or a refund, is taken within bounds
    /// ([`OVER_LIMIT_PER_SENDER`]). 4,096 by default.
    pub max_touched_balance_rows: usize,
    /// How many valid signature verifications the pool would remember: 32 bytes each, the oldest
    /// forgotten first. No option sets it (only this default); the pool keeps no such cache
    /// and reads no entry count.
    pub verification_cache_entries: usize,
}

impl Options {
    /// The defaults for a node with data directory `data_dir` and `cpus` processors. Reading the
    /// operator's variables is the node configuration's work, not the pool's.
    pub fn defaults(data_dir: &Path, cpus: usize) -> Options {
        Options {
            enabled: true,
            storage: data_dir.join("pool").join("pool.sqlite"),
            max_transactions_in_pool: 15_000,
            max_transactions_per_sender: 150,
            allowed_senders: Vec::new(),
            max_transactions_per_request: 40,
            max_transaction_age: 2_700,
            worker_count: (cpus / 2).clamp(1, 3),
            max_touched_balance_rows: 4_096,
            verification_cache_entries: 65_536,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_the_documented_ones() {
        let options = Options::defaults(Path::new("/data"), 8);
        assert!(options.enabled);
        assert_eq!(options.storage, PathBuf::from("/data/pool/pool.sqlite"));
        assert_eq!(options.max_transactions_per_request, 40);
        assert_eq!(options.worker_count, 3);
        assert_eq!(Options::defaults(Path::new("/data"), 1).worker_count, 1);
    }
}
