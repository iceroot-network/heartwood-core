//! The relay's evidence observer (docs/finality.md 9.2: anyone can build and submit an `EVIDENCE`):
//! on a network that enforces finality, each pair the node comes to hold is turned into an
//! `EVIDENCE` and offered to the node's own pool, once. A pair is two blocks of one producer, both
//! validated by the node ([`crate::demotion`]): two blocks for one slot, or two blocks for
//! different slots whose headers contradict (docs/finality.md section 8), which is what two
//! forgers running one validator's key sign when the second signs from its own record.
//!
//! - The two signed headers are those the node remembers by producer
//!   ([`heartwood_finality::cross_slot`]: the [`PER_PRODUCER_KEPT`] highest of each producer,
//!   [`CROSS_KEPT`] in all, whatever the finalized height), else those of the blocks the node
//!   holds whole: the pair members kept off its chain, the newest blocks of its chain, the
//!   candidate branch being replayed, the store. They are read back with the block decoder;
//!   nothing is built but the object ([`Evidence::new`]) and the transaction
//!   ([`evidence_transaction`]). A pair whose headers the node no longer holds is passed over.
//! - A pair of two slots is found when the node validates the later-arriving block while the
//!   other's header is remembered: a new header is compared with the remembered headers of its
//!   producer in other slots, and the highest it contradicts makes the pair. A header that left
//!   the memory by its bounds, or that the node validated before its last start and is not among
//!   the newest blocks of its chain, makes no pair here; another node that holds both offers it.
//! - Before it is offered: the pair contradicts and both heights are at or above the first height
//!   the rules are enforced at ([`Evidence::check_structure`]), and the pair is not recorded on
//!   the node's chain. The pool then judges it as it judges any `EVIDENCE` (stage 3, one per
//!   accused, the signatures under the keys in force for the next block); its refusal is logged
//!   and the pair is not offered again, but for one reason: an evidence the pool refuses only
//!   because its accused is jailed or withheld (`evidence_accused_jailed`,
//!   `evidence_accused_withheld`) is kept, at most [`PARKED_KEPT`] of them and one per accused,
//!   and offered once more at the first look after the clock's round reaches both bounds of the
//!   accused's record (the rules accept such evidence after the release, docs/finality.md 9.3).
//!   What is kept is memory only: a restart, or the bound, loses it.
//! - The observer looks at the pairs found after each demotion step, and at once when the replay
//!   of a candidate page finds one, before a prefix that wins takes the node's own block of the
//!   pair back.
//! - Each pair is looked at once while the node runs: the pairs looked at are remembered, at most
//!   [`LOOKED_KEPT`] of them, the lowest heights dropped first. After a restart the books hold
//!   the newest blocks of the chain alone: a pair of two of them is found again at the start,
//!   any other only when the node takes in one of its blocks again. A pair recorded on the chain
//!   is not offered; one whose evidence or accused the pool already holds is offered and refused
//!   by the pool (which keeps what it holds across a restart), and nothing is announced.
//! - What the pool takes is offered to the peers as a submission through the API is: the
//!   committed view lists it ([`crate::committed::Committed::evidence_news`]) for the relay's
//!   announcements, and the peers that poll the pool see it there.
//!
//! On a network that does not enforce finality, or on a node without a pool, the observer does
//! nothing. Nothing here is state, stored or published as a rule: it is the node's own submission.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use heartwood_crypto::blocks::{BlockId, decode_block_head, encode_header};
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_database::{BlockRow, ChainRead, StoredBlock};
#[cfg(doc)]
use heartwood_finality::cross_slot::{CROSS_KEPT, PER_PRODUCER_KEPT};
use heartwood_finality::evidence::{Evidence, SignedHeader, StructureError};
use heartwood_finality::penalty::{PenaltyRecord, barred};
use heartwood_pool::{Entry, Source};
use heartwood_transactions::handlers::system::evidence::FIRST_ENFORCED_HEIGHT;
use heartwood_transactions::pool_query::tx_rules;

use crate::branch::stored_header;
use crate::chain_state::round_after_tip;
use crate::committed::EvidenceNews;
use crate::demotion::short;
use crate::errors::{NodeFatal, StoreError};
use crate::processor::BlockProcess;
use crate::rules::ChainRules;
use crate::runtime::{Runtime, next_params, now_secs};

/// The pairs looked at that the observer remembers, at most; the lowest heights are dropped first.
pub const LOOKED_KEPT: usize = 1_024;

/// The evidence the pool refused only because its accused was jailed or withheld that the
/// observer keeps to offer again, at most: one per accused, the lowest heights dropped first.
pub const PARKED_KEPT: usize = 64;

/// The pool's reasons that end with the accused's release: rules EVR-5 and EVR-6.
const BARRED_REASONS: [&str; 2] = ["evidence_accused_jailed", "evidence_accused_withheld"];

/// The `EVIDENCE` the pool took that the committed view keeps for the announcements, at most.
pub const EVIDENCE_NEWS_KEPT: usize = 8;

/// An ordered pair of block ids: the identity of a recorded pair (A then B).
type PairIds = ([u8; 32], [u8; 32]);

/// What the observer makes of a pair it holds, on plain values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Look {
    /// Offer it to the pool.
    Offer,
    /// Looked at before.
    Seen,
    /// The structure is not evidence.
    Unfit(StructureError),
    /// The pair is recorded on the node's chain.
    Recorded,
}

/// The observer's memory: the pairs looked at, the evidence kept for an accused's release, and
/// the `EVIDENCE` the pool took.
#[derive(Debug, Default)]
pub(crate) struct Observer {
    looked: BTreeSet<PairIds>,
    by_height: BTreeSet<(u32, [u8; 32], [u8; 32])>,
    pub(crate) parked: Parked<Evidence>,
    news: VecDeque<EvidenceNews>,
    sent: u64,
}

/// What the pool refused only because its accused is jailed or withheld, kept to be offered
/// again: one object per accused, at most [`PARKED_KEPT`], the lowest heights dropped first.
#[derive(Debug)]
pub(crate) struct Parked<T> {
    /// By accused: the higher height of the pair, and the object.
    kept: BTreeMap<[u8; 32], (u32, T)>,
}

impl<T> Default for Parked<T> {
    fn default() -> Parked<T> {
        Parked {
            kept: BTreeMap::new(),
        }
    }
}

impl<T> Parked<T> {
    /// Whether nothing is kept.
    pub(crate) fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// Keep `object` against `accused`, the higher header of its pair being at `height`: of two
    /// objects against one accused the one with the higher header stays.
    pub(crate) fn park(&mut self, accused: [u8; 32], height: u32, object: T) {
        if (self.kept.get(&accused)).is_some_and(|(kept, _)| *kept > height) {
            return;
        }
        self.kept.insert(accused, (height, object));
        while self.kept.len() > PARKED_KEPT {
            let lowest = (self.kept.iter())
                .min_by_key(|(_, (height, _))| *height)
                .map(|(accused, _)| *accused);
            let Some(lowest) = lowest else {
                break;
            };
            self.kept.remove(&lowest);
        }
    }

    /// Take out the objects whose accused `barred` says is no longer jailed or withheld.
    pub(crate) fn released(&mut self, barred: impl Fn(&T) -> bool) -> Vec<T> {
        let free: Vec<[u8; 32]> = (self.kept.iter())
            .filter(|(_, (_, object))| !barred(object))
            .map(|(accused, _)| *accused)
            .collect();
        (free.iter())
            .filter_map(|accused| self.kept.remove(accused))
            .map(|(_, object)| object)
            .collect()
    }
}

impl Observer {
    /// What to do with the pair `pair`, whose higher header is at `height`, whose structure
    /// check answered `structure` and which `recorded` says the chain holds. A pair is looked at
    /// once, whatever the answer.
    pub(crate) fn look(
        &mut self,
        pair: PairIds,
        height: u32,
        structure: Result<(), StructureError>,
        recorded: bool,
    ) -> Look {
        if !self.looked.insert(pair) {
            return Look::Seen;
        }
        self.by_height.insert((height, pair.0, pair.1));
        while self.looked.len() > LOOKED_KEPT {
            let Some((_, a, b)) = self.by_height.pop_first() else {
                break;
            };
            self.looked.remove(&(a, b));
        }
        match (structure, recorded) {
            (Err(why), _) => Look::Unfit(why),
            (Ok(()), true) => Look::Recorded,
            (Ok(()), false) => Look::Offer,
        }
    }

    /// Note an `EVIDENCE` the pool took, for the announcements.
    fn taken(&mut self, id: [u8; 32], bytes: Vec<u8>) {
        self.sent = self.sent.wrapping_add(1);
        self.news.push_back((self.sent, id, Arc::new(bytes)));
        while self.news.len() > EVIDENCE_NEWS_KEPT {
            self.news.pop_front();
        }
    }

    /// The `EVIDENCE` the pool took, each with its number, oldest first.
    pub(crate) fn news(&self) -> Vec<EvidenceNews> {
        self.news.iter().cloned().collect()
    }
}

/// Whether evidence kept against an accused whose last record is `record` stays kept in `round`:
/// while the round is below either bound of the record (rules EVR-5 and EVR-6). An accused with
/// no record is not barred.
fn still_barred(round: u32, record: Option<&PenaltyRecord>) -> bool {
    record.is_some_and(|record| barred(round, record).is_some())
}

/// The signed header of a block's head bytes (the header and the witness), when it is the block
/// `id`.
fn signed_of_head(bytes: &[u8], id: &BlockId) -> Option<SignedHeader> {
    let head = decode_block_head(bytes, |_, _| true, true).ok()?;
    let signed = SignedHeader::new(&head.header, &head.witness).ok()?;
    (signed.id() == *id).then_some(signed)
}

/// The signed header of a stored block's row.
pub(crate) fn signed_of_row(row: &BlockRow) -> Option<SignedHeader> {
    let mut bytes = encode_header(&stored_header(row)).ok()?;
    bytes.extend_from_slice(&row.witness);
    signed_of_head(&bytes, &BlockId::from_bytes(row.id))
}

/// The signed header of a stored block.
pub(crate) fn signed_of_stored(block: &StoredBlock) -> Option<SignedHeader> {
    signed_of_row(&block.block)
}

impl<R: ChainRules, P: BlockProcess> Runtime<R, P> {
    /// The signed header of the block `id`: the one remembered by producer, else from the blocks
    /// the node holds whole.
    fn signed_header(&self, id: &BlockId) -> Result<Option<SignedHeader>, NodeFatal> {
        if let Some(signed) = self.pairs.remembered(id) {
            return Ok(Some(signed.clone()));
        }
        if let Some(block) = self.pairs.side_block(id) {
            return Ok(signed_of_row(&block.block));
        }
        let newest = self.committed.last_blocks.iter();
        if let Some(block) = newest.rev().find(|block| block.block.id == *id.as_bytes()) {
            return Ok(signed_of_row(&block.block));
        }
        if let Some(queued) = (self.session.as_ref()).and_then(|session| session.queued(id)) {
            return Ok(signed_of_head(&queued.block.bytes, id));
        }
        let stored = (self.store.database().block_by_id(id.as_bytes()))
            .map_err(|error| NodeFatal::Store(StoreError::from(error)))?;
        Ok(stored.and_then(|block| signed_of_row(&block.block)))
    }

    /// Whether the pair of `evidence` is recorded on the node's chain.
    fn recorded(&self, evidence: &Evidence) -> bool {
        let (first, second) = (evidence.first().votes(), evidence.second().votes());
        let pair = (*first.block_id.as_bytes(), *second.block_id.as_bytes());
        (self.state.rules()).is_some_and(|rules| {
            rules
                .penalties()
                .pairs_of(&first.producer)
                .any(|p| p == pair)
        })
    }

    /// Offer the pool an `EVIDENCE` for each pair found since the last call, and for each kept
    /// evidence whose accused is released, on a network that enforces finality and a node with a
    /// pool (see the module's documentation).
    pub(crate) fn offer_evidence(&mut self) -> Result<(), NodeFatal> {
        let found = self.pairs.take_found();
        if (found.is_empty() && self.evidence.parked.is_empty())
            || self.pool.is_none()
            || self.state.rules().is_none()
        {
            return Ok(());
        }
        // The evidence kept for a release: offered again when the round the pool judges in, the
        // clock's, has reached both bounds of the accused's record.
        let now = now_secs(self.clock.as_ref(), self.epoch_seconds);
        let round = round_after_tip(self.rules.milestones(), &self.state, now);
        let rules = self.state.rules();
        let again = self.evidence.parked.released(|evidence: &Evidence| {
            let accused = evidence.first().votes().producer;
            still_barred(round, rules.and_then(|rules| rules.penalty(&accused)))
        });
        let mut taken = false;
        for evidence in again {
            if !self.recorded(&evidence) {
                taken |= self.offer_one(evidence)?;
            }
        }
        for (x, y) in found {
            let (Some(a), Some(b)) = (self.signed_header(&x)?, self.signed_header(&y)?) else {
                heartwood_kernel::debug!(
                    "No evidence is built of the blocks {} and {}: the node no longer holds both",
                    short(&x),
                    short(&y)
                );
                continue;
            };
            let Ok(evidence) = Evidence::new(a, b) else {
                continue;
            };
            let (first, second) = (evidence.first().votes(), evidence.second().votes());
            let pair = (*first.block_id.as_bytes(), *second.block_id.as_bytes());
            let recorded = self.recorded(&evidence);
            let structure = evidence.check_structure(FIRST_ENFORCED_HEIGHT).map(drop);
            let height = first.height.max(second.height);
            match self.evidence.look(pair, height, structure, recorded) {
                Look::Offer => {}
                Look::Seen => continue,
                Look::Unfit(why) => {
                    heartwood_kernel::debug!(
                        "The blocks {} and {} are no evidence: {why}",
                        short(&first.block_id),
                        short(&second.block_id)
                    );
                    continue;
                }
                Look::Recorded => {
                    heartwood_kernel::debug!(
                        "The pair {} and {} is recorded on the chain: no evidence is offered",
                        short(&first.block_id),
                        short(&second.block_id)
                    );
                    continue;
                }
            }
            taken |= self.offer_one(evidence)?;
        }
        if taken {
            // What the pool took goes to the peers with the committed view.
            self.publish(Vec::new(), false, Vec::new())?;
        }
        Ok(())
    }

    /// Build the `EVIDENCE` of `evidence` and offer it to the pool; the answer is whether the
    /// pool took it. One the pool refuses only because the accused is jailed or withheld is kept
    /// for the release ([`Parked`]).
    fn offer_one(&mut self, evidence: Evidence) -> Result<bool, NodeFatal> {
        let (first, second) = (evidence.first().votes(), evidence.second().votes());
        let height = first.height.max(second.height);
        let now = now_secs(self.clock.as_ref(), self.epoch_seconds);
        let params = next_params(self.rules.milestones(), &self.state, now);
        let transaction = match evidence_transaction(&evidence.encode(), &tx_rules(params)) {
            Ok(transaction) => transaction,
            Err(error) => {
                heartwood_kernel::warning!("An evidence could not be built: {error}");
                return Ok(false);
            }
        };
        let bytes = transaction.bytes().to_vec();
        let producer = short(&BlockId::from_bytes(*first.producer.as_bytes()));
        let batch = match self.post(
            Source::Local,
            &[Entry {
                bytes: bytes.clone(),
            }],
        )? {
            Ok(batch) => batch,
            Err(error) => {
                heartwood_kernel::warning!(
                    "The evidence against {producer} was not offered: {error}"
                );
                return Ok(false);
            }
        };
        if let [accepted] = batch.accepted.as_slice() {
            heartwood_kernel::info!(
                "Evidence offered to the pool: transaction {} against {producer}, who signed the blocks {} and {} at height {height} :warning:",
                short(&BlockId::from_bytes(accepted.0)),
                short(&first.block_id),
                short(&second.block_id)
            );
            self.evidence.taken(accepted.0, bytes);
            return Ok(true);
        }
        let refusal = (batch.refused.first()).map_or("", |refused| refused.refusal.reason);
        if BARRED_REASONS.contains(&refusal) {
            heartwood_kernel::info!(
                "The pool did not take the evidence against {producer}: {refusal}; it is kept and offered again after the release"
            );
            (self.evidence.parked).park(*first.producer.as_bytes(), height, evidence);
        } else {
            heartwood_kernel::info!(
                "The pool did not take the evidence against {producer}: {refusal}"
            );
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(n: u8) -> PairIds {
        ([n; 32], [n.wrapping_add(1); 32])
    }

    #[test]
    fn a_pair_is_offered_once_and_looked_at_once_whatever_the_answer() {
        let mut observer = Observer::default();
        assert_eq!(observer.look(pair(1), 5, Ok(()), false), Look::Offer);
        assert_eq!(observer.look(pair(1), 5, Ok(()), false), Look::Seen);
        let unfit = Err(StructureError::NotContradicting);
        assert_eq!(
            observer.look(pair(3), 5, unfit, false),
            Look::Unfit(StructureError::NotContradicting)
        );
        assert_eq!(observer.look(pair(3), 5, Ok(()), false), Look::Seen);
        assert_eq!(observer.look(pair(5), 5, Ok(()), true), Look::Recorded);
        assert_eq!(observer.look(pair(5), 5, Ok(()), false), Look::Seen);
    }

    #[test]
    fn what_is_kept_for_a_release_is_one_per_accused_and_leaves_when_the_bar_ends() {
        let mut parked = Parked::default();
        assert!(parked.is_empty());
        parked.park([1; 32], 10, 'a');
        // Of two against one accused the higher header stays, whatever the order.
        parked.park([1; 32], 12, 'b');
        parked.park([1; 32], 11, 'c');
        parked.park([2; 32], 5, 'd');
        // While both are barred nothing leaves.
        assert_eq!(parked.released(|_| true), Vec::<char>::new());
        // The release of one accused gives its object alone, once.
        assert_eq!(parked.released(|object| *object != 'b'), vec!['b']);
        assert_eq!(parked.released(|object| *object != 'b'), vec![]);
        assert!(!parked.is_empty());
        assert_eq!(parked.released(|_| false), vec!['d']);
        assert!(parked.is_empty());
    }

    /// The release waits for both bounds of the record. With the jail bound below the withheld
    /// bound the accused is withheld in the rounds between them (rule EVR-6), and what is kept
    /// stays kept there; it leaves in the withheld bound's round. Equal bounds release in that
    /// round, and an accused with no record is not barred.
    #[test]
    fn what_is_kept_stays_kept_until_the_round_reaches_both_bounds() {
        let record = PenaltyRecord {
            jail_end: 5,
            withheld_until: 8,
            evidence_height: 20,
            last_round: 3,
        };
        for round in [0, 3, 4] {
            assert!(
                still_barred(round, Some(&record)),
                "jailed in round {round}"
            );
        }
        for round in [5, 6, 7] {
            assert!(
                still_barred(round, Some(&record)),
                "withheld in round {round}"
            );
        }
        for round in [8, 9, u32::MAX] {
            assert!(
                !still_barred(round, Some(&record)),
                "released in round {round}"
            );
        }
        let equal = PenaltyRecord {
            withheld_until: 5,
            ..record
        };
        assert!(still_barred(4, Some(&equal)));
        assert!(!still_barred(5, Some(&equal)));
        assert!(!still_barred(0, None));
    }

    #[test]
    fn what_is_kept_for_a_release_is_bounded_and_the_lowest_heights_go_first() {
        let mut parked = Parked::default();
        let count = u32::try_from(PARKED_KEPT).expect("a count");
        let accused = |n: u32| {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&n.to_le_bytes());
            id
        };
        // The lowest height is the second one kept.
        for n in 0..=count {
            let height = if n == 1 { 1 } else { n + 10 };
            parked.park(accused(n), height, n);
        }
        let mut left = parked.released(|_| false);
        left.sort_unstable();
        let expected: Vec<u32> = (0..=count).filter(|n| *n != 1).collect();
        assert_eq!(left, expected);
    }

    #[test]
    fn a_structure_that_is_no_evidence_wins_over_a_recorded_pair() {
        let mut observer = Observer::default();
        let below = Err(StructureError::BelowFirstHeight);
        assert_eq!(
            observer.look(pair(1), 1, below, true),
            Look::Unfit(StructureError::BelowFirstHeight)
        );
    }

    #[test]
    fn the_pairs_looked_at_are_bounded_and_the_lowest_heights_go_first() {
        let mut observer = Observer::default();
        let count = u32::try_from(LOOKED_KEPT).expect("a count");
        for height in 0..=count {
            let id = height.to_le_bytes();
            let mut a = [0; 32];
            a[..4].copy_from_slice(&id);
            assert_eq!(
                observer.look((a, [1; 32]), height + 10, Ok(()), false),
                Look::Offer
            );
        }
        assert_eq!(observer.looked.len(), LOOKED_KEPT);
        assert_eq!(observer.by_height.len(), LOOKED_KEPT);
        // The lowest height was dropped: it is offered again; the highest is still remembered.
        let mut lowest = [0; 32];
        lowest[..4].copy_from_slice(&0_u32.to_le_bytes());
        let mut highest = [0; 32];
        highest[..4].copy_from_slice(&count.to_le_bytes());
        assert_eq!(
            observer.look((highest, [1; 32]), count + 10, Ok(()), false),
            Look::Seen
        );
        assert_eq!(
            observer.look((lowest, [1; 32]), 10, Ok(()), false),
            Look::Offer
        );
    }

    #[test]
    fn the_news_keep_the_newest_with_their_numbers() {
        let mut observer = Observer::default();
        let total = u8::try_from(EVIDENCE_NEWS_KEPT + 2).expect("a count");
        for n in 1..=total {
            observer.taken([n; 32], vec![n]);
        }
        let news = observer.news();
        assert_eq!(news.len(), EVIDENCE_NEWS_KEPT);
        assert_eq!(
            news.first().map(|(number, id, _)| (*number, *id)),
            Some((3, [3; 32]))
        );
        assert_eq!(
            news.last().map(|(number, id, _)| (*number, *id)),
            Some((u64::from(total), [total; 32]))
        );
    }
}
