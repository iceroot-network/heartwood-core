//! The seated set at a height, read from the store ([`SetAtHeight`], `docs/finality.md` section 4):
//! the seats of the stored block's round (`rounds`, in forging order) with the consensus key each
//! holds for the round (`round_keys`, by the same position), the round's first stored height and
//! the set sequence.
//!
//! - The round of a block is the round of its slot ([`round_of_timestamp`]); a chain whose rounds
//!   are counted by height keeps no key table, and its sets are not known here.
//! - The sequence is 0 on a chain that does not enforce finality. On one that does, it is the
//!   sequence `s`, from the caller's current sequence down to 0, for which the validator-set hash
//!   of the seats under `s` is the stored header's set hash: rule 4 judged that hash when the block
//!   was applied, so exactly one `s` matches. The genesis block (height 1) carries no set hash; its
//!   set has sequence 0.
//!
//! No stored format is read beyond the rows the node writes already, and nothing is written.

use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::validator_set_hash;
use heartwood_database::{ChainRead, DatabaseError, StoredBlock};
use heartwood_finality::{Seat, SeatedSet, SetAtHeight};

use crate::chain_state::round_of_timestamp;

/// The seated sets of the blocks of a store.
pub struct StoredSets<'r> {
    /// The store.
    pub read: &'r dyn ChainRead,
    /// The chain whose set hashes the headers carry: its id and its genesis hash.
    pub chain: (u64, [u8; 32]),
    /// The chain's milestones: the block time and the seats that place a block in its round.
    pub milestones: &'r Milestones,
    /// Whether the chain enforces finality (`finality.rulesFrom`).
    pub enforced: bool,
    /// The set sequence at the store's tip: no stored header carries a higher one.
    pub current_sequence: u32,
}

impl StoredSets<'_> {
    /// The seated set of the stored block at `height`: `None` when no block is stored there, when
    /// its round has no stored seats or key table, or when no sequence up to the current one gives
    /// the header's set hash.
    pub fn read_set(&self, height: u32) -> Result<Option<SeatedSet>, DatabaseError> {
        let Some(block) = self.read.block_at(height)? else {
            return Ok(None);
        };
        let Some(round) = self.round_of(&block) else {
            return Ok(None);
        };
        let (Some(row), Some(keys)) = (self.read.round(round)?, self.read.round_keys(round)?)
        else {
            return Ok(None);
        };
        if row.validators.len() != keys.len() {
            return Ok(None);
        }
        let mut seats = Vec::with_capacity(keys.len());
        for (position, validator) in row.validators.iter().enumerate() {
            let key = keys
                .iter()
                .find(|k| usize::try_from(k.position).is_ok_and(|p| p == position));
            let Some(key) = key else {
                return Ok(None);
            };
            seats.push(Seat::from_bytes(*validator, key.key_id));
        }
        let Some(sequence) = self.sequence_of(&block, &seats) else {
            return Ok(None);
        };
        let first = self.first_height_of(height, round)?;
        Ok(SeatedSet::new(sequence, first, seats).ok())
    }

    fn round_of(&self, block: &StoredBlock) -> Option<u32> {
        round_of_timestamp(self.milestones, block.block.timestamp)
    }

    /// The sequence whose set hash of `seats` the header of `block` carries.
    fn sequence_of(&self, block: &StoredBlock, seats: &[Seat]) -> Option<u32> {
        if block.block.height <= 1 || !self.enforced {
            return Some(0);
        }
        let hashed: Vec<_> = seats
            .iter()
            .map(|s| (s.validator, s.consensus_key))
            .collect();
        let (chain_id, genesis_hash) = &self.chain;
        (0..=self.current_sequence).rev().find(|&s| {
            validator_set_hash(*chain_id, genesis_hash, s, &hashed)
                == block.block.validator_set_hash
        })
    }

    /// The lowest stored height of `round` at or below `height`: step back while the block before
    /// is in the same round.
    fn first_height_of(&self, height: u32, round: u32) -> Result<u32, DatabaseError> {
        let mut first = height;
        while let Some(before) = first.checked_sub(1).filter(|&h| h >= 1) {
            let Some(block) = self.read.block_at(before)? else {
                break;
            };
            if self.round_of(&block) != Some(round) {
                break;
            }
            first = before;
        }
        Ok(first)
    }
}

impl SetAtHeight for StoredSets<'_> {
    fn set_at(&self, height: u32) -> Option<SeatedSet> {
        self.read_set(height).ok().flatten()
    }
}
