//! The signed headers a node remembers by producer, to find two headers of one producer in
//! different slots that contradict (docs/finality.md section 8): what two forgers running one
//! validator's key sign when the second signs from its own record.
//!
//! Two blocks of one slot are the pair book's ([`crate::demotion::PairBook`]); this book compares
//! a new header only with the remembered headers of its producer in other slots, with the whole
//! predicate ([`contradicting`]). It is memory only and bounded by count: per producer the
//! [`PER_PRODUCER_KEPT`] highest headers, [`CROSS_KEPT`] headers in all, the lowest heights
//! dropped first. The finalized height does not bound it: a validator's next block is often
//! signed after its earlier one is below that height, and the evidence rules name no such bound.
//! Nothing here is read by the fork choice, the demotion or a validity rule.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::blocks::BlockId;

use crate::evidence::SignedHeader;
use crate::evidence_predicate::contradicting;

/// The headers remembered of one producer, at most; the lowest heights are dropped first.
pub const PER_PRODUCER_KEPT: usize = 16;

/// The headers remembered of all producers, at most; the lowest heights are dropped first.
pub const CROSS_KEPT: usize = 2_048;

/// The headers of one producer by height and block id: each with its slot.
type Held = BTreeMap<(u32, [u8; 32]), (u32, SignedHeader)>;

/// The signed headers a node validated, by producer.
#[derive(Debug, Clone, Default)]
pub struct CrossSlotBook {
    /// The headers of each producer.
    producers: BTreeMap<[u8; 32], Held>,
    /// Every header by height and block id.
    heights: BTreeSet<(u32, [u8; 32])>,
    /// The height and the producer of every header by block id.
    ids: BTreeMap<[u8; 32], (u32, [u8; 32])>,
}

impl CrossSlotBook {
    /// Remember the header `signed` of the slot `slot`. The answer is the highest remembered
    /// header of the same producer in another slot that `signed` contradicts, when there is one;
    /// a header noted before answers `None`.
    pub fn note(&mut self, slot: u32, signed: SignedHeader) -> Option<BlockId> {
        let votes = signed.votes();
        let id = *votes.block_id.as_bytes();
        if self.ids.contains_key(&id) {
            return None;
        }
        let producer = *votes.producer.as_bytes();
        let held = self.producers.entry(producer).or_default();
        let found = (held.values().rev())
            .find(|(other, header)| {
                *other != slot && contradicting(&header.votes(), &votes).is_some()
            })
            .map(|(_, header)| header.id());
        held.insert((votes.height, id), (slot, signed));
        let lowest = (held.len() > PER_PRODUCER_KEPT)
            .then(|| held.first_key_value().map(|(&(_, low), _)| low))
            .flatten();
        self.ids.insert(id, (votes.height, producer));
        self.heights.insert((votes.height, id));
        if let Some(low) = lowest {
            self.drop_entry(&low);
        }
        while self.ids.len() > CROSS_KEPT {
            let Some((_, low)) = self.heights.first().copied() else {
                break;
            };
            self.drop_entry(&low);
        }
        found
    }

    /// The remembered header of the block `id`.
    pub fn signed(&self, id: &BlockId) -> Option<&SignedHeader> {
        let (height, producer) = self.ids.get(id.as_bytes())?;
        let held = self.producers.get(producer)?;
        held.get(&(*height, *id.as_bytes()))
            .map(|(_, header)| header)
    }

    /// How many headers are remembered.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether no header is remembered.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    fn drop_entry(&mut self, id: &[u8; 32]) {
        let Some((height, producer)) = self.ids.remove(id) else {
            return;
        };
        self.heights.remove(&(height, *id));
        if let Some(held) = self.producers.get_mut(&producer) {
            held.remove(&(height, *id));
            if held.is_empty() {
                self.producers.remove(&producer);
            }
        }
    }
}
