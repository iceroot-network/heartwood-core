//! The implied-vote tally of one chain (docs/finality.md section 6).
//!
//! A header at height `h` by validator `V` is an implied prevote by `V` for a range of heights
//! ending at `h`, and an implied precommit for earlier heights that already have `T` prevotes on
//! this chain. A height with `T` precommits is final. [`Tally::apply`] takes the headers of one
//! chain in height order and returns the undo record that [`Tally::revert`] takes back.
//!
//! The state is a function of the chain since the anchor: the counts of the heights in the window
//! `(finalized, tip]` that are no older than `tip - W`, and per seated validator the highest height
//! it prevoted and precommitted on this chain, the first height it votes from, the height of its
//! latest block on this chain and its own blocks inside the window. All of it is consensus state.

use std::collections::BTreeMap;

use heartwood_primitives::Address;
use heartwood_primitives::hash::sha256;

use crate::undo::{Applied, Change};
use crate::{HeaderVotes, Params, TallyError};

/// The prevotes and precommits of one height: counts of distinct validators.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Votes {
    /// The validators that prevoted the height.
    pub prevotes: u32,
    /// The validators that precommitted the height.
    pub precommits: u32,
}

/// One of a validator's own blocks on this chain: its height and the previous forged height its
/// header carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnBlock {
    /// The block's height.
    pub height: u32,
    /// Its header's `MHPF`.
    pub previously_forged: u32,
}

/// What the tally holds for one seated validator (finality.md section 6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorVotes {
    /// The first height the validator votes from: the anchor plus 1, or the first height of the
    /// round in which it entered the seated set.
    pub seat_start: u32,
    /// The highest height it prevoted on this chain (0: none).
    pub max_prevoted: u32,
    /// The highest height it precommitted on this chain (0: none).
    pub max_precommitted: u32,
    /// The height of its latest block on this chain (0: none since it was seated).
    pub last_own: u32,
    /// Its blocks on this chain inside the window, in height order. At most `W + 1` entries.
    pub own_blocks: Vec<OwnBlock>,
}

impl ValidatorVotes {
    fn seated_from(seat_start: u32) -> ValidatorVotes {
        ValidatorVotes {
            seat_start,
            max_prevoted: 0,
            max_precommitted: 0,
            last_own: 0,
            own_blocks: Vec::new(),
        }
    }
}

/// The own-prevote floor (finality.md section 6.2, step 1): the first height a header with
/// previous forged height `mhpf` may precommit for its producer. The walk follows the producer's
/// own blocks on this chain, each naming the previous one in its `MHPF`, while it stays above
/// `finalized` and at or above `lo_reach`; the floor is one above the point where it stops.
///
/// When `own_blocks` names a height twice the later entry counts. A block whose previous forged
/// height is not below its own height stops the walk (no block the tally applied is such a block:
/// [`Tally::apply`] refuses it).
pub fn precommit_floor(own_blocks: &[OwnBlock], mhpf: u32, finalized: u32, lo_reach: u32) -> u32 {
    let mut n = mhpf;
    while n > finalized && n >= lo_reach {
        match own_blocks.iter().rev().find(|b| b.height == n) {
            Some(b) if b.previously_forged < n => n = b.previously_forged,
            _ => break,
        }
    }
    n.saturating_add(1)
}

/// The tally of one chain from an anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    pub(crate) params: Params,
    pub(crate) anchor: u32,
    pub(crate) finalized: u32,
    pub(crate) expected: u32,
    pub(crate) tip: u32,
    /// The counts of the window; a height absent has none.
    pub(crate) counts: BTreeMap<u32, Votes>,
    /// The seated validators.
    pub(crate) validators: BTreeMap<Address, ValidatorVotes>,
}

impl Tally {
    /// The tally of a chain whose block at `anchor` is final by rule (the genesis block, or an
    /// anchor of finality.md section 10), with `members` seated from `anchor + 1`. The finalized
    /// height, the expected prevoted height and the tip all start at the anchor.
    ///
    /// Refused: parameters whose threshold is not the one of their seats, an account named twice,
    /// and an anchor at the u32 maximum (no height above it).
    pub fn anchored(
        params: &Params,
        anchor: u32,
        members: &[Address],
    ) -> Result<Tally, TallyError> {
        params.check()?;
        let seat_start = anchor.checked_add(1).ok_or(TallyError::Overflow)?;
        let mut validators = BTreeMap::new();
        for m in members {
            if validators
                .insert(*m, ValidatorVotes::seated_from(seat_start))
                .is_some()
            {
                return Err(TallyError::DuplicateMember);
            }
        }
        Ok(Tally {
            params: *params,
            anchor,
            finalized: anchor,
            expected: anchor,
            tip: anchor,
            counts: BTreeMap::new(),
            validators,
        })
    }

    /// The re-anchor of a recovery record (finality.md section 14.2): the tally anchored at
    /// `anchor` with `members` seated from `anchor + 1` (every count cleared, every member's
    /// fields reset, the old set sealed), the finalized and the expected prevoted heights at the
    /// anchor, and the tip where it was: the heights between the anchor and the tip hold no votes
    /// until later headers imply them.
    ///
    /// Refused: an anchor below the finalized height (the finalized height is never lowered) or
    /// above the tip (the anchor is an ancestor of the block's parent), and what
    /// [`Tally::anchored`] refuses.
    pub fn reanchored(&self, anchor: u32, members: &[Address]) -> Result<Tally, TallyError> {
        if anchor < self.finalized {
            return Err(TallyError::AnchorOutOfRange);
        }
        Tally::anchored_below_tip(&self.params, anchor, members, self.tip)
    }

    /// [`Tally::anchored`] on a chain whose tip is at `tip`, at or above the anchor: the heights
    /// between the anchor and the tip hold no votes yet and receive them from later headers as
    /// usual. Refused: a tip below the anchor ([`TallyError::AnchorOutOfRange`]) and what
    /// [`Tally::anchored`] refuses.
    pub fn anchored_below_tip(
        params: &Params,
        anchor: u32,
        members: &[Address],
        tip: u32,
    ) -> Result<Tally, TallyError> {
        if tip < anchor {
            return Err(TallyError::AnchorOutOfRange);
        }
        let mut out = Tally::anchored(params, anchor, members)?;
        out.tip = tip;
        Ok(out)
    }

    /// The parameters.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The anchor height.
    pub fn anchor(&self) -> u32 {
        self.anchor
    }

    /// The height of the chain's last block applied (the anchor before the first).
    pub fn tip(&self) -> u32 {
        self.tip
    }

    /// The finalized height: every height at or below it is final. It never decreases along a
    /// chain.
    pub fn finalized_height(&self) -> u32 {
        self.finalized
    }

    /// The expected prevoted height for the next header (finality.md section 6.3): the highest
    /// height that reached `T` prevotes on this chain, never lower than the anchor and never
    /// decreasing along a chain. A forger fills `MHP` from it.
    pub fn expected_max_height_prevoted(&self) -> u32 {
        self.expected
    }

    /// Validity rule 2 (finality.md section 5) read against this tally: whether a header that
    /// extends the tip carries the expected prevoted height. Between the lift and enforcement the
    /// rule is computed and counted, not enforced; the tally itself never reads a header's `MHP`.
    pub fn mhp_is_expected(&self, max_height_prevoted: u32) -> bool {
        max_height_prevoted == self.expected
    }

    /// The window's heights with a count, in ascending order: (height, prevotes, precommits).
    pub fn window(&self) -> impl Iterator<Item = (u32, u32, u32)> + '_ {
        self.counts
            .iter()
            .filter(|(_, v)| v.prevotes != 0 || v.precommits != 0)
            .map(|(j, v)| (*j, v.prevotes, v.precommits))
    }

    /// The seated validators and what the tally holds for each, in account order.
    pub fn validators(&self) -> impl Iterator<Item = (&Address, &ValidatorVotes)> + '_ {
        self.validators.iter()
    }

    /// What the tally holds for `validator`, when it is seated.
    pub fn validator(&self, validator: &Address) -> Option<&ValidatorVotes> {
        self.validators.get(validator)
    }

    /// The height `header` must have: the tip's plus 1, with a previous forged height below it.
    fn next_height(&self, header: &HeaderVotes) -> Result<u32, TallyError> {
        let h = self.tip.checked_add(1).ok_or(TallyError::Overflow)?;
        if header.height != h {
            return Err(TallyError::NotContiguous {
                expected: h,
                got: header.height,
            });
        }
        if header.max_height_previously_forged >= h {
            return Err(TallyError::PreviousForgedNotBelowHeight);
        }
        Ok(h)
    }

    fn prevotes(&self, j: u32) -> u32 {
        self.counts.get(&j).map_or(0, |v| v.prevotes)
    }

    fn precommits(&self, j: u32) -> u32 {
        self.counts.get(&j).map_or(0, |v| v.precommits)
    }

    /// Apply the header at the next height (finality.md section 6.2). Refused, with the tally
    /// unchanged: a height that is not the tip's plus 1 (or would leave the u32 range), a previous
    /// forged height not below the height, and a producer that holds no seat. The header's own
    /// `MHP` is not read (see [`Tally::mhp_is_expected`]).
    pub fn apply(&mut self, header: &HeaderVotes) -> Result<Applied, TallyError> {
        let h = self.next_height(header)?;
        let m = header.max_height_previously_forged;
        let producer = header.producer;
        let before = self
            .validators
            .get(&producer)
            .ok_or(TallyError::NotSeated)?
            .clone();
        let t = u32::from(self.params.threshold);
        let lo_reach = h.saturating_sub(self.params.reach);
        let above_final = self.finalized.saturating_add(1);
        // The value of each height's counts before this header first changed it.
        let mut touched: BTreeMap<u32, Option<Votes>> = BTreeMap::new();

        // Step 1, the own-prevote floor.
        let floor = precommit_floor(&before.own_blocks, m, self.finalized, lo_reach);

        // Step 2, precommits first: the heights with T prevotes counted before this header.
        let lo = before
            .max_precommitted
            .saturating_add(1)
            .max(floor)
            .max(lo_reach)
            .max(before.seat_start)
            .max(above_final);
        let mut last_precommit = None;
        for j in lo..h {
            if self.prevotes(j) >= t {
                let old = self.counts.get(&j).copied();
                touched.entry(j).or_insert(old);
                let e = self.counts.entry(j).or_default();
                e.precommits = e.precommits.saturating_add(1);
                last_precommit = Some(j);
            }
        }

        // Step 3, prevotes second.
        let lo = m
            .saturating_add(1)
            .max(before.last_own.saturating_add(1))
            .max(before.max_prevoted.saturating_add(1))
            .max(lo_reach)
            .max(before.seat_start)
            .max(above_final);
        let mut highest_prevoted = None;
        for j in lo..=h {
            let old = self.counts.get(&j).copied();
            touched.entry(j).or_insert(old);
            let e = self.counts.entry(j).or_default();
            e.prevotes = e.prevotes.saturating_add(1);
            if e.prevotes >= t {
                highest_prevoted = Some(j);
            }
        }
        if let Some(v) = self.validators.get_mut(&producer) {
            if let Some(j) = last_precommit {
                v.max_precommitted = j;
            }
            v.max_prevoted = h;
            v.last_own = h;
            v.own_blocks.push(OwnBlock {
                height: h,
                previously_forged: m,
            });
        }
        let undo_tip = self.tip;
        let undo_finalized = self.finalized;
        let undo_expected = self.expected;
        self.tip = h;

        // Step 4, finality: only a height that gained a precommit can newly reach T.
        let newly_final = touched
            .keys()
            .copied()
            .filter(|j| *j > self.finalized && self.precommits(*j) >= t)
            .max();
        if let Some(j) = newly_final {
            self.finalized = self.finalized.max(j);
        }

        // Step 5, the expected prevoted height, sticky.
        if let Some(j) = highest_prevoted {
            self.expected = self.expected.max(j);
        }

        // Pruning, with the new finalized height: counts at or below it or below the reach, and
        // the own blocks of every seated validator likewise, after all walks of this header.
        let pruned = self.prune(lo_reach, &producer, &mut touched);

        Ok(Applied {
            tip_before: undo_tip,
            tip_after: h,
            finalized: undo_finalized,
            expected: undo_expected,
            counts: touched.into_iter().collect(),
            change: Change::Header {
                validator: producer,
                before,
                pruned,
            },
        })
    }

    /// Pass over the header at the next height without counting its votes (a finality proof's
    /// header whose producer signs under a key update the verifier does not yet hold as the
    /// chain's, finality.md section 15): the tip moves on and nothing else changes. Refused, with
    /// the tally unchanged, as [`Tally::apply`] refuses: a height that is not the tip's plus 1, a
    /// previous forged height not below the height, and a producer that holds no seat. Never used
    /// by a node.
    pub fn pass_over(&mut self, header: &HeaderVotes) -> Result<(), TallyError> {
        let h = self.next_height(header)?;
        if !self.validators.contains_key(&header.producer) {
            return Err(TallyError::NotSeated);
        }
        self.tip = h;
        Ok(())
    }

    /// Remove the counts and own blocks at or below the finalized height or below `lo_reach`;
    /// return the own-block lists of the validators other than `producer` that lost entries, as
    /// they were (the producer's whole state is in the undo record already).
    fn prune(
        &mut self,
        lo_reach: u32,
        producer: &Address,
        touched: &mut BTreeMap<u32, Option<Votes>>,
    ) -> Vec<(Address, Vec<OwnBlock>)> {
        // A height is kept when it is above the finalized height and at or above the reach.
        let keep_from = self.finalized.checked_add(1).map(|k| k.max(lo_reach));
        let kept = match keep_from {
            Some(k) => self.counts.split_off(&k),
            None => BTreeMap::new(),
        };
        let gone = std::mem::replace(&mut self.counts, kept);
        for (j, v) in gone {
            touched.entry(j).or_insert(Some(v));
        }
        let keep = |b: &OwnBlock| keep_from.is_some_and(|k| b.height >= k);
        let mut pruned = Vec::new();
        for (account, v) in self.validators.iter_mut() {
            if v.own_blocks.iter().all(keep) {
                continue;
            }
            let old = v.own_blocks.clone();
            v.own_blocks.retain(keep);
            if account != producer {
                pruned.push((*account, old));
            }
        }
        pruned
    }

    /// Replace one seated validator at a round start (finality.md section 6.1): `leaving` leaves
    /// with everything the tally held for it, and `entering` votes from `first_height`. Refused,
    /// with the tally unchanged: a leaving validator that is not seated, an entering one that is,
    /// and a first height of 0.
    pub fn seat_change(
        &mut self,
        leaving: Address,
        entering: Address,
        first_height: u32,
    ) -> Result<Applied, TallyError> {
        if first_height == 0 || self.validators.contains_key(&entering) {
            return Err(TallyError::BadSeatChange);
        }
        let before = self
            .validators
            .remove(&leaving)
            .ok_or(TallyError::BadSeatChange)?;
        self.validators
            .insert(entering, ValidatorVotes::seated_from(first_height));
        Ok(Applied {
            tip_before: self.tip,
            tip_after: self.tip,
            finalized: self.finalized,
            expected: self.expected,
            counts: Vec::new(),
            change: Change::Seat {
                leaving,
                before,
                entering,
            },
        })
    }

    /// The state digest of the test material (finality.md section 6.1), a convention of the
    /// vectors and not a consensus value: the SHA-256 of `"FRTALLY1"` followed by little-endian
    /// u32 values (the anchor, the finalized height, the expected prevoted height and the tip; the
    /// number of heights with a count, then each height in ascending order with its prevotes and
    /// precommits; the number of validators, then each in ascending id order with its id, highest
    /// prevote, highest precommit, first voting height, latest own block, number of own blocks and
    /// each own block's height and previous forged height). `id_of` names the small integer that
    /// stands for each account; `None` when an account has none or two accounts share one.
    pub fn vector_digest(&self, id_of: impl Fn(&Address) -> Option<u32>) -> Option<[u8; 32]> {
        let mut b: Vec<u8> = b"FRTALLY1".to_vec();
        let put = |b: &mut Vec<u8>, x: u32| b.extend_from_slice(&x.to_le_bytes());
        for x in [self.anchor, self.finalized, self.expected, self.tip] {
            put(&mut b, x);
        }
        let window: Vec<(u32, u32, u32)> = self.window().collect();
        put(&mut b, u32::try_from(window.len()).ok()?);
        for (j, pv, pc) in window {
            for x in [j, pv, pc] {
                put(&mut b, x);
            }
        }
        let mut ids = Vec::with_capacity(self.validators.len());
        for (account, v) in &self.validators {
            ids.push((id_of(account)?, v));
        }
        ids.sort_by_key(|(id, _)| *id);
        if ids.windows(2).any(|w| matches!(w, [a, c] if a.0 == c.0)) {
            return None;
        }
        put(&mut b, u32::try_from(ids.len()).ok()?);
        for (id, v) in ids {
            let n = u32::try_from(v.own_blocks.len()).ok()?;
            for x in [
                id,
                v.max_prevoted,
                v.max_precommitted,
                v.seat_start,
                v.last_own,
                n,
            ] {
                put(&mut b, x);
            }
            for o in &v.own_blocks {
                put(&mut b, o.height);
                put(&mut b, o.previously_forged);
            }
        }
        Some(sha256(&b))
    }
}

#[cfg(test)]
mod tests;
