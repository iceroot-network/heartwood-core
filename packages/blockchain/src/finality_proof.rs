//! The builder of finality proofs over the store (`docs/finality.md` section 15): for a target
//! block and the block a verifier trusts, the proof `heartwood_finality::proof::verify` reads.
//!
//! - Segments: one from each block between the two that carries a change (one header earlier for
//!   an election) and one from the target, each running until a tally that starts cold at its
//!   first header holds its blocks final (the verifier's own count); segments that touch are one.
//!   A segment the verifier closes before the next also runs on until the effect header of an
//!   election it shows is final, where that header comes at or before the one that makes the
//!   election's block final in its count: the verifier reads the effect first, so it never holds
//!   the block final while the election is pending, and refuses a segment that ends there. It runs
//!   on likewise where the election pending at its finalized height has an entrant whose key update
//!   is in force only after the effect, which a later round would take for one the election names.
//!   A plan whose count silent seats cut is made once more with the effect header of each election
//!   as a segment start of its own: an entrant is silent only until that header is final.
//! - Changes: a consensus-key update of an account seated at its block or of the entrant of the
//!   election pending there, and an account-record change of a seated account, from the stored
//!   transactions; an election from the node-local table of the changes that took effect and from
//!   the rules state's pending one. Every shown header carries all of its block's.
//! - Keys: the producer's consensus key of every shown header and the keys of the record of every
//!   account that authorizes a change, each from the account's own stored transactions.
//! - Counting: as the verifier counts. A validator seated by an election is unbound for a verifier
//!   whose points come from the genesis point (it holds no record of it the chain binds): while a key
//!   update of it is in force and its block is not yet final in the segment, its headers add no
//!   votes, and nor do an entrant's until the header that seats it is final, each time it is seated
//!   (the verifier takes the effect from the first header it is shown that names the table after
//!   it, unless the state it holds from the segment before has the effect already), so a segment
//!   runs on to the verifier's finalizing header, which can lie after the node's.
//! - A proof the limits do not hold stops at the finalizing block of the last change it holds
//!   (`complete` false); asked with `successor`, it stops at such a block whose extension the
//!   limits hold, else at one without it. A successor proof runs on until the opener of round
//!   `max(round(F) + 1, round(target) + 2)` is final, or is answered without the extension (where
//!   that header is not stored yet, where the extended proof passes a limit the proof without it
//!   holds, and where the state at the target holds a pending entrant's key update or an election
//!   whose effect header comes before its block is final in the count, neither of which gives a
//!   point); a recovery applied above the trusted block and at or below the finalizing header
//!   refuses it.
//!
//! The caller holds one read of the store at one tip; the builder reads nothing else, so two nodes
//! with the same blocks build the same bytes. The changes are read through the sender index from the
//! accounts seated in the span (the seats of its first round and the entrants of the elections that
//! take effect after it), so the transactions of other accounts cost a build nothing; a build that
//! passes its work budget gives up.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::blocks::merkle::inclusion_proof;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::{Operation, RotateTarget};
use heartwood_database::{BlockRow, ChainRead, DatabaseError, TransactionRow};
use heartwood_finality::proof::codec::{Entry, Event, Proof, TxRef};
use heartwood_finality::proof::verify::ProofParams;
pub use heartwood_finality::proof::verify::{proof_params, proof_params_at};
use heartwood_finality::proof::{MAX_HEADERS, MAX_SEGMENTS};
use heartwood_finality::set_change::Pending;
use heartwood_finality::{HeaderVotes, Seat, Tally};
use heartwood_state::finality::RulesState;
use heartwood_state::validators::ValidatorSet;

use crate::evidence_observer::signed_of_row;

const fn kind(kind: OperationKind) -> (u32, u16) {
    (kind.group(), kind.type_id())
}

/// The types of the transactions a proof shows; the first two carry a key besides an account's
/// first transaction.
const KEYED: [(u32, u16); 5] = [
    kind(OperationKind::ValidatorRegister),
    kind(OperationKind::ValidatorUpdate),
    kind(OperationKind::KeyRotate),
    kind(OperationKind::SecondKeyRegister),
    kind(OperationKind::MultisigRegister),
];

/// The role byte of a consensus key (`operations.md` 7.9): the only update a proof shows.
const CONSENSUS_ROLE: u8 = 2;

/// A block, by its height and id.
pub type At = (u32, [u8; 32]);

/// What the builder answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Built {
    /// The target is above the finalized height, or no stored header makes it final yet.
    NotFinal,
    /// The proof of `target`, final at the header `finalizing`; `complete` when it is the target
    /// asked for, `successor` when it runs on for the successor point; `bytes` the proof.
    #[allow(missing_docs, reason = "named in the variant's text")]
    Proof {
        target: At,
        finalizing: u32,
        complete: bool,
        successor: bool,
        bytes: Vec<u8>,
    },
    /// A recovery record applied in this round lies above the trusted block, at or below the
    /// finalizing header.
    CrossesRecovery(u32),
    /// Refresh the trusted point at or above this activation opener.
    CrossesMilestone(u32),
    /// The change at this height becomes final only past the headers a proof holds, or one block's
    /// changes pass a limit of a proof (the target's height).
    SegmentOverLimit(u32),
    /// More than `margin` (`N - T`) seats are silent in the verifier's count at the tip, so that
    /// fewer than `T` seats can vote, no silent seat is released and the target can never become
    /// final in that count (`docs/finality.md` section 15, limit 3).
    TooManySilentSeats {
        /// The seats silent at the tip.
        silent: u32,
        /// The most seats that may be silent: the seats minus the threshold.
        margin: u32,
    },
}

/// The store at one tip and what the builder reads beside it.
pub struct ProofBuilder<'a> {
    /// The store, read at the tip.
    pub read: &'a dyn ChainRead,
    /// Schedule whose activation is resolved on this read's branch.
    pub milestones: &'a Milestones,
    /// The chain id and the genesis block's id.
    pub chain: (u64, [u8; 32]),
    /// The parameters the verifier judges under ([`proof_params`]).
    pub params: ProofParams,
    /// The node's finalized height at the tip.
    pub finalized: u32,
    /// The election pending at the tip, with the entrant's consensus key id ([`pending_of`]).
    pub pending: Option<(Pending, [u8; 32])>,
    /// The work a build may do, a unit for each stored row read and each header counted; past it
    /// the build gives up with [`DatabaseError::Busy`].
    pub work: usize,
}

/// The election `rules` hold pending, with the entrant's consensus key in force in `validators`.
pub fn pending_of(rules: &RulesState, validators: &ValidatorSet) -> Option<(Pending, [u8; 32])> {
    let pending = rules.set_change().pending?;
    let record = validators.get(&pending.entering)?;
    Some((pending, record.keys.consensus.key.key_id().0))
}

enum Halt {
    Db(DatabaseError),
    /// No header the builder may read makes the block final.
    Tip,
    /// The build passed its work budget.
    Spent,
    /// The count cannot become final: more than `N - T` seats are silent (the seats silent, the
    /// margin).
    Cut(u32, u32),
}

impl From<DatabaseError> for Halt {
    fn from(error: DatabaseError) -> Halt {
        Halt::Db(error)
    }
}

/// A stored transaction, read with the rules of the store (every kind a block can hold): its block
/// judged it when it was applied, whatever kinds the default rules leave off.
fn decoded(row: &TransactionRow) -> Result<Held, Halt> {
    let rules = crate::sealing::storage_rules();
    let tx = Tx::decode(&row.bytes, &rules).map_err(|_| corrupt("a transaction"))?;
    Ok((row.block_height, row.sequence, tx))
}

fn corrupt(detail: &str) -> Halt {
    let detail = format!("a finality proof reads {detail} that does not hold");
    Halt::Db(DatabaseError::CorruptRow {
        table: "blocks",
        detail,
    })
}

/// A segment being counted: its headers from `first` to `end` and the finalized height after each.
#[derive(Clone)]
struct Seg {
    first: u32,
    end: u32,
    tally: Tally,
    fins: Vec<u32>,
    /// The entrants whose headers add no votes, each until the block at its height is final in the
    /// segment: the height of the header that seats it, as the verifier first sees it.
    mute: BTreeMap<[u8; 32], u32>,
}

/// A proof the limits hold: its finalizing height, whether it was extended, its bytes.
type Made = (u32, bool, Vec<u8>);

/// A transaction.
type Tx = Transaction<Operation>;

/// A stored transaction with its height and place.
type Held = (u32, u32, Tx);

/// An attempt's proof, the plan's stops and the change that passed a limit.
type Attempt = (Option<Made>, Vec<u32>, Option<u32>);

struct Run<'a> {
    b: &'a ProofBuilder<'a>,
    trusted: u32,
    /// The highest header read: the tip, or the one below the first recovery above `trusted`.
    limit: u32,
    boundary: Option<Built>,
    params: ProofParams,
    rows: BTreeMap<u32, BlockRow>,
    seats: BTreeMap<u32, Vec<Seat>>,
    history: BTreeMap<[u8; 32], Vec<Held>>,
    /// Each election, its entrant with its key, and the round of its effect.
    elections: Vec<(Pending, Seat, u32)>,
    /// The work left.
    work: usize,
}

impl ProofBuilder<'_> {
    /// The proof that `target` is final for a verifier that trusts `trusted` (below it), with the
    /// successor extension when `successor`. The ids of the two blocks are not read: the answer
    /// names the stored blocks at their heights, which is safe where the caller has found both on
    /// the chain of the store's tip (the relay's route looks both up at its stamped tip before it
    /// asks), so a block of another branch is never proven.
    pub fn build(&self, trusted: At, target: At, successor: bool) -> Result<Built, DatabaseError> {
        if target.0 > self.finalized || trusted.0 >= target.0 {
            return Ok(Built::NotFinal);
        }
        let mut run = Run::new(self, trusted.0)?;
        let stopped = |run: &Run<'_>, halt| match halt {
            Halt::Db(error) => Err(error),
            Halt::Spent => Err(DatabaseError::Busy),
            Halt::Cut(silent, margin) => Ok(Built::TooManySilentSeats { silent, margin }),
            Halt::Tip => Ok(run.boundary.clone().unwrap_or(Built::NotFinal)),
        };
        if run.limit < target.0 {
            return stopped(&run, Halt::Tip);
        }
        let (mut best, stops, over) = match run.attempt(target.0, successor) {
            Ok((made, stops, over)) => (made.map(|made| (target.0, made)), stops, over),
            Err(halt) => return stopped(&run, halt),
        };
        // Else the highest finalizing block of a change whose proof the limits hold: first only
        // those extended for the point a client continues from, when `successor` is asked.
        let passes = usize::from(successor).saturating_add(1);
        for extended in [successor, false].into_iter().take(passes) {
            let (mut lo, mut hi) = (0, if best.is_some() { 0 } else { stops.len() });
            while lo < hi {
                let mid = lo.midpoint(hi);
                let at = stops.get(mid).copied().unwrap_or_default();
                match run.attempt(at, successor) {
                    Ok((Some(made), ..)) if made.1 || !extended => {
                        (best, lo) = (Some((at, made)), mid.saturating_add(1));
                    }
                    Ok(_) => hi = mid,
                    Err(halt) => return stopped(&run, halt),
                }
            }
        }
        let Some((at, (finalizing, successor, bytes))) = best else {
            return Ok(Built::SegmentOverLimit(over.unwrap_or(target.0)));
        };
        let complete = at == target.0;
        let target = (at, run.row(at).map_or(target.1, |row| row.id));
        Ok(Built::Proof {
            target,
            finalizing,
            complete,
            successor,
            bytes,
        })
    }
}

impl<'a> Run<'a> {
    fn new(b: &'a ProofBuilder<'a>, trusted: u32) -> Result<Run<'a>, DatabaseError> {
        let recovery = (b.read.recovery_decisions()?.into_iter())
            .filter(|r| r.applied && r.height > trusted)
            .min_by_key(|r| r.height);
        let mut limit = recovery
            .as_ref()
            .map_or(u32::MAX, |r| r.height.saturating_sub(1));
        let mut boundary = recovery.map(|r| Built::CrossesRecovery(r.round));
        let mut params = b.params;
        if let Some(opener) = crate::milestones::election_opener(b.milestones, b.read)? {
            params = proof_params_at(b.milestones, trusted, Some(opener)).ok_or_else(|| {
                DatabaseError::CorruptRow {
                    table: "blocks",
                    detail: "invalid election milestone opening height".into(),
                }
            })?;
            if opener > trusted && opener <= limit {
                limit = opener.saturating_sub(1);
                boundary = Some(Built::CrossesMilestone(opener));
            }
        }
        let mut elections = Vec::new();
        for c in b.read.finality_changes()? {
            let entrant = Seat::from_bytes(c.entering, c.entrant_key_id);
            let leaving = Seat::from_bytes(c.leaving, [0; 32]).validator;
            let (election_height, entering) = (c.election_height, entrant.validator);
            let pending = Pending {
                election_height,
                leaving,
                entering,
            };
            elections.push((pending, entrant, c.effect_round));
        }
        if let Some((p, key)) = b.pending {
            let entrant = Seat {
                validator: p.entering,
                consensus_key: Seat::from_bytes(key, key).consensus_key,
            };
            elections.push((p, entrant, u32::MAX));
        }
        Ok(Run {
            b,
            trusted,
            limit,
            boundary,
            params,
            rows: BTreeMap::new(),
            seats: BTreeMap::new(),
            history: BTreeMap::new(),
            elections,
            work: b.work,
        })
    }

    fn spend(&mut self, units: usize) -> Result<(), Halt> {
        self.work = self.work.checked_sub(units).ok_or(Halt::Spent)?;
        Ok(())
    }

    fn row(&mut self, h: u32) -> Result<BlockRow, Halt> {
        if h > self.limit {
            return Err(Halt::Tip);
        }
        if !self.rows.contains_key(&h) {
            self.rows.retain(|kept, _| kept.saturating_add(2_200) > h);
            let rows = self.b.read.block_rows(h, h.saturating_add(399), 400)?;
            self.spend(rows.len())?;
            self.rows
                .extend(rows.into_iter().map(|row| (row.height, row)));
        }
        self.rows.get(&h).cloned().ok_or(Halt::Tip)
    }

    fn round(&mut self, h: u32) -> Result<u32, Halt> {
        let timestamp = self.row(h)?.timestamp;
        Ok(self.params.round_of(timestamp))
    }

    /// The seats of the round of the block at `h`, in forging order, with their consensus keys.
    fn seats(&mut self, h: u32) -> Result<Vec<Seat>, Halt> {
        let round = self.round(h)?;
        if !self.seats.contains_key(&round) {
            self.spend(1)?;
            let seated = self.b.read.round(round)?.map(|r| r.validators);
            let keys = self.b.read.round_keys(round)?.unwrap_or_default();
            let pairs = seated.unwrap_or_default().into_iter().zip(keys);
            let seats = pairs.map(|(a, k)| Seat::from_bytes(a, k.key_id)).collect();
            self.seats.insert(round, seats);
        }
        Ok(self.seats.get(&round).cloned().unwrap_or_default())
    }

    fn open(&mut self, first: u32, held: u32) -> Result<Seg, Halt> {
        let members: Vec<_> = self.seats(first)?.iter().map(|s| s.validator).collect();
        let end = first.saturating_sub(1);
        let tally = Tally::anchored(&self.params.finality, end, &members);
        let tally = tally.map_err(|_| corrupt("a seated set"))?;
        // An entrant whose effect lies above the round of the last state the verifier holds (`held`:
        // the trusted block, or the finalized height of the segment before) is seated by this
        // segment's first header, however often it entered before.
        let before = if held == 0 { 0 } else { self.round(held)? };
        let here = self.round(first)?;
        let late = (self.elections.iter()).filter(|e| before < e.2 && e.2 <= here);
        let late = late.map(|e| *e.1.validator.as_bytes());
        Ok(Seg {
            first,
            end,
            tally,
            fins: Vec::new(),
            mute: late.map(|a| (a, first)).collect(),
        })
    }

    /// Count the header after the segment's last, with the seat change at an effect.
    fn step(&mut self, seg: &mut Seg) -> Result<(), Halt> {
        let h = seg.end.saturating_add(1);
        self.spend(1)?;
        let header = signed_of_row(&self.row(h)?).ok_or_else(|| corrupt("a header"))?;
        if h > seg.first && self.round(seg.end)? != self.round(h)? {
            let (a, b) = (self.seats(seg.end)?, self.seats(h)?);
            let gone = |x: &Seat, from: &[Seat]| !from.iter().any(|y| y.validator == x.validator);
            let leaving = a.iter().find(|x| gone(x, &b));
            let entering = b.iter().find(|x| gone(x, &a));
            if let Some((l, e)) = leaving.zip(entering) {
                let changed = seg.tally.seat_change(l.validator, e.validator, h);
                changed.map_err(|_| corrupt("a set change"))?;
                let until = seg.mute.entry(*e.validator.as_bytes()).or_insert(h);
                *until = (*until).max(h);
            }
        }
        let votes = HeaderVotes {
            max_height_prevoted: 0,
            ..header.votes()
        };
        let silent = self.silent(seg, *votes.producer.as_bytes(), h)?;
        let counted = silent.then(|| seg.tally.pass_over(&votes));
        let counted = counted.unwrap_or_else(|| seg.tally.apply(&votes).map(drop));
        counted.map_err(|_| corrupt("a header"))?;
        seg.fins.push(seg.tally.finalized_height());
        seg.end = h;
        Ok(())
    }

    /// Whether the header of `producer` at `h` adds no votes for the verifier: the producer is an
    /// entrant whose seating header is not yet final in the segment, or a consensus-key update it
    /// carried as an entrant (pending or seated) is in force at `h` (not one its election names) and
    /// its block is not yet final in the segment.
    fn silent(&mut self, seg: &Seg, producer: [u8; 32], h: u32) -> Result<bool, Halt> {
        let fin = seg.tally.finalized_height();
        if seg.mute.get(&producer).is_some_and(|until| *until > fin) {
            return Ok(true);
        }
        let lo = self.elected(producer).max(fin.saturating_add(1));
        for (u, _, tx) in self.held(producer, lo, h.saturating_sub(1))? {
            let (r, next) = (self.round(u)?, self.round(u.saturating_add(1))?);
            let effect = r.saturating_add(if next > r { 2 } else { 1 });
            let pending = (self.elections.iter()).find(|e| e.0.election_height <= u && r < e.2);
            let named =
                pending.is_some_and(|e| *e.1.validator.as_bytes() == producer && effect <= e.2);
            if effect <= self.round(h)? && !named && self.change(producer, u, &tx)? == Some(true) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The height of the first election that seats `account` (`u32::MAX`: none): from there on the
    /// verifier holds no record of it the chain binds.
    fn elected(&self, account: [u8; 32]) -> u32 {
        let mine = (self.elections.iter()).filter(|e| *e.1.validator.as_bytes() == account);
        mine.map(|e| e.0.election_height).min().unwrap_or(u32::MAX)
    }

    /// Count headers until the block at `need` is final; `false` when that passes the header cap.
    fn advance(&mut self, seg: &mut Seg, need: u32) -> Result<bool, Halt> {
        while seg.end < need || seg.tally.finalized_height() < need {
            if seg.fins.len() >= MAX_HEADERS {
                return Ok(false);
            }
            match self.step(seg) {
                Err(Halt::Tip) => {
                    return Err(match self.cut(seg)? {
                        Some((silent, margin)) => Halt::Cut(silent, margin),
                        None => Halt::Tip,
                    });
                }
                counted => counted?,
            }
        }
        Ok(true)
    }

    /// Count on until the verifier can close the segment at its finalized height: an election that
    /// is pending there and whose effect header lies at or below the header that makes its block
    /// final is read before that, so the verifier never holds the block final and wants the effect
    /// header final too; and one pending there whose entrant holds a key update in force only after
    /// the effect (`late_update`). The election's height when that passes the header cap.
    fn settle(&mut self, seg: &mut Seg) -> Result<Option<u32>, Halt> {
        loop {
            let fin = seg.tally.finalized_height();
            let lost = self
                .lost(seg)?
                .into_iter()
                .find(|(e, at)| *e <= fin && fin < *at);
            let lost = match lost {
                Some(lost) => Some(lost),
                None => self.late_update(fin)?,
            };
            let Some((election, effect)) = lost else {
                return Ok(None);
            };
            if !self.advance(seg, effect)? {
                return Ok(Some(election));
            }
        }
    }

    /// An election pending at `fin` that has taken effect at the tip, whose entrant holds a
    /// consensus-key update from its election on that is in force only after the effect: a segment
    /// that the verifier opens with the state at `fin` in a later round would take the update, due
    /// there, for one the election names, and keep the entrant's old key. The election's height and
    /// its effect header, which the segment is to make final.
    fn late_update(&mut self, fin: u32) -> Result<Option<(u32, u32)>, Halt> {
        let round = self.round(fin)?;
        let open: Vec<_> = (self.elections.iter())
            .filter(|e| e.0.election_height <= fin && round < e.2 && e.2 < u32::MAX)
            .map(|e| (e.0.election_height, *e.1.validator.as_bytes(), e.2))
            .collect();
        for (election, entrant, effect) in open {
            for (u, _, tx) in self.held(entrant, election, fin)? {
                let (r, next) = (self.round(u)?, self.round(u.saturating_add(1))?);
                let due = r.saturating_add(if next > r { 2 } else { 1 });
                if due > effect && self.change(entrant, u, &tx)? == Some(true) {
                    let mut at = fin.saturating_add(1);
                    while self.round(at)? < effect {
                        at = at.saturating_add(1);
                    }
                    return Ok(Some((election, at)));
                }
            }
        }
        Ok(None)
    }

    /// The effect header of each election that took effect above the trusted block and at or below
    /// `target`: the first header of its effect round.
    fn effect_headers(&mut self, target: u32) -> Result<Vec<u32>, Halt> {
        let taken = (self.elections.iter()).filter(|e| e.2 < u32::MAX);
        let taken: Vec<_> = taken.map(|e| (e.0.election_height, e.2)).collect();
        let mut found = Vec::new();
        for (election, round) in taken {
            // the round below the effect at `lo`, at or above it at `hi`
            let (mut lo, mut hi) = (election.max(self.trusted), target);
            if lo >= hi || self.round(lo)? >= round || self.round(hi)? < round {
                continue;
            }
            while hi.saturating_sub(lo) > 1 {
                let mid = lo.midpoint(hi);
                if self.round(mid)? < round {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            found.push(hi);
        }
        Ok(found)
    }

    /// The elections `seg` shows whose effect header it shows at or below the header that makes
    /// the election's block final in its count: each election's height and its effect header.
    fn lost(&mut self, seg: &Seg) -> Result<Vec<(u32, u32)>, Halt> {
        let shown = (self.elections.iter()).map(|e| (e.0.election_height, e.2));
        let shown: Vec<_> = shown
            .filter(|(e, _)| seg.first <= *e && *e < seg.end)
            .collect();
        let mut lost = Vec::new();
        for (election, round) in shown {
            let mut at = election.saturating_add(1);
            while at <= seg.end && self.round(at)? < round {
                at = at.saturating_add(1);
            }
            // the finalized height before the effect header is counted
            let i = usize::try_from(at.saturating_sub(seg.first)).unwrap_or(usize::MAX);
            let before = i.checked_sub(1).and_then(|i| seg.fins.get(i));
            if at <= seg.end && before.is_some_and(|f| *f < election) {
                lost.push((election, at));
            }
        }
        Ok(lost)
    }

    /// The seats silent in the segment's count after its last header and the margin `N - T`, when
    /// they are more than the margin and no height can still gain `T` precommits from the seats
    /// that are not silent: a silent seat is released only when the count makes its height final,
    /// so the count never becomes final again. `None` where a recovery record ends the walk before
    /// the tip, or the count can still move.
    fn cut(&mut self, seg: &Seg) -> Result<Option<(u32, u32)>, Halt> {
        if self.boundary.is_some() {
            return Ok(None);
        }
        let seats = self.seats(seg.end)?;
        let n = u32::try_from(seats.len()).unwrap_or(u32::MAX);
        let t = u32::from(self.params.finality.threshold);
        let mut silent = 0_u32;
        for seat in &seats {
            if self.silent(seg, *seat.validator.as_bytes(), seg.end)? {
                silent = silent.saturating_add(1);
            }
        }
        let margin = n.saturating_sub(t);
        if silent <= margin {
            return Ok(None);
        }
        let voters = n.saturating_sub(silent);
        let finalized = seg.tally.finalized_height();
        let open =
            (seg.tally.window()).any(|(j, _, c)| j > finalized && c.saturating_add(voters) >= t);
        Ok((!open).then_some((silent, margin)))
    }

    /// A transaction of `sender` at `h` as a change a proof shows (`true` for a consensus-key
    /// update): of an account seated at its block, or an update of the entrant of the election
    /// pending there.
    fn change(&mut self, sender: [u8; 32], h: u32, tx: &Tx) -> Result<Option<bool>, Halt> {
        let (rotation, consensus) = match &tx.unsigned().operation {
            Operation::ValidatorUpdate(u) => (true, u.role.wire_value() == CONSENSUS_ROLE),
            Operation::KeyRotate(_) | Operation::SecondKeyRegister(_) => (false, true),
            Operation::MultisigRegister(_) => (false, true),
            _ => return Ok(None),
        };
        let seated = (self.seats(h)?.iter()).any(|s| *s.validator.as_bytes() == sender);
        let round = self.round(h)?;
        let pending = (self.elections.iter()).find(|e| e.0.election_height <= h && round < e.2);
        let entrant = rotation && pending.is_some_and(|e| *e.1.validator.as_bytes() == sender);
        Ok((consensus && (seated || entrant)).then_some(rotation))
    }

    /// The heights of the changes from the trusted block to `to`, of the accounts seated in the
    /// span: the seats of its first round and the entrants of the elections that take effect after
    /// it.
    fn changes(&mut self, to: u32) -> Result<Vec<u32>, Halt> {
        let lo = self.trusted.saturating_add(1);
        let first = self.round(lo)?;
        let seats = self.seats(lo)?.into_iter().map(|s| s.validator);
        let entrants = (self.elections.iter()).filter(|e| e.2 > first);
        let senders: BTreeSet<_> = seats.chain(entrants.map(|e| e.1.validator)).collect();
        let mut found = Vec::new();
        for sender in senders.into_iter().map(|a| *a.as_bytes()) {
            for (h, _, tx) in self.held(sender, lo, to)? {
                found.extend(self.change(sender, h, &tx)?.map(|_| h));
            }
        }
        Ok(found)
    }

    /// The segments of a proof of `target`, the finalizing blocks of the changes before it (where a
    /// shorter proof may stop), and the change whose segment or count passed a limit; with
    /// `effects`, each election's effect header starts a segment too.
    #[allow(clippy::type_complexity, reason = "one private step of the builder")]
    fn plan(
        &mut self,
        target: u32,
        effects: bool,
    ) -> Result<(Vec<Seg>, Vec<u32>, Option<u32>), Halt> {
        let lo = self.trusted.saturating_add(1);
        let shown = (self.elections.iter()).map(|e| e.0.election_height);
        let shown = shown.filter(|e| lo <= *e && *e <= target);
        let mut starts: Vec<(u32, u32)> = shown.map(|e| (e.saturating_sub(1).max(lo), e)).collect();
        let changes = self.changes(target.saturating_sub(1))?;
        starts.extend(changes.into_iter().map(|h| (h, h)));
        if effects {
            let headers = self.effect_headers(target)?;
            starts.extend(headers.into_iter().map(|h| (h, h)));
        }
        starts.sort_unstable();
        starts.push((target, target));
        let (mut segs, mut stops): (Vec<Seg>, Vec<u32>) = (Vec::new(), Vec::new());
        for (start, need) in starts {
            if let Some(seg) = segs.last_mut().filter(|s| s.end.saturating_add(1) < start)
                && let Some(over) = self.settle(seg)?
            {
                return Ok((segs, stops, Some(over)));
            }
            if segs.last().is_none_or(|s| s.end.saturating_add(1) < start) {
                let held = segs
                    .last()
                    .map_or(self.trusted, |s| s.tally.finalized_height());
                segs.push(self.open(start, held)?);
            }
            let Some(mut seg) = segs.pop() else { break };
            let fits = self.advance(&mut seg, need)?;
            segs.push(seg);
            let headers: usize = segs.iter().map(|s| s.fins.len()).sum();
            if !fits || headers > MAX_HEADERS || segs.len() > MAX_SEGMENTS {
                return Ok((segs, stops, Some(need)));
            }
            stops.extend(segs.last().map(|s| s.end).filter(|end| *end < target));
        }
        Ok((segs, stops, None))
    }

    /// The proof of `target` when the limits hold it, with the plan's stops and the change that
    /// passed a limit.
    fn attempt(&mut self, target: u32, successor: bool) -> Result<Attempt, Halt> {
        // A count cut by silent seats may still be closed by a proof that makes each election's
        // effect header final in a segment of its own: an entrant is silent only until then.
        let planned = match self.plan(target, false) {
            Err(Halt::Cut(silent, margin)) => match self.plan(target, true) {
                Err(Halt::Cut(..)) => Err(Halt::Cut(silent, margin)),
                again => again,
            },
            planned => planned,
        };
        let (segs, stops, over) = planned?;
        let Some(last) = segs.last().filter(|_| over.is_none()) else {
            return Ok((None, stops, over));
        };
        let at = (last.fins.iter()).position(|f| *f >= target);
        let at = u32::try_from(at.unwrap_or_default()).unwrap_or(u32::MAX);
        let finalizing = last.first.saturating_add(at);
        let mut made = None;
        if successor && !self.entrant_update_held(target)? {
            let (f, t) = (self.round(finalizing)?, self.round(target)?);
            let mut ext = segs.clone();
            let last = ext.last_mut().ok_or_else(|| corrupt("a segment"))?;
            match self.extend(last, f.saturating_add(1).max(t.saturating_add(2))) {
                // an election pending at the target whose block the verifier never holds final
                // gives no point
                Ok(true)
                    if (self.lost(last)?.iter()).any(|(e, at)| *e <= target && target < *at) => {}
                Ok(true) => made = (self.assemble(target, &ext)?).map(|b| (finalizing, true, b)),
                Err(Halt::Tip) if matches!(self.boundary, Some(Built::CrossesMilestone(_))) => {
                    return Err(Halt::Tip);
                }
                Ok(false) | Err(Halt::Tip) => {}
                Err(halt) => return Err(halt),
            }
        }
        // Without the extension where the extended proof passes a limit.
        if made.is_none() {
            made = (self.assemble(target, &segs)?).map(|b| (finalizing, false, b));
        }
        Ok((made, stops, over))
    }

    /// Whether the state at `target` holds a key update of the entrant of an election that has not
    /// taken effect there: the verifier gives no successor point at such a target.
    fn entrant_update_held(&mut self, target: u32) -> Result<bool, Halt> {
        let round = self.round(target)?;
        let open = (self.elections.iter())
            .filter(|e| e.0.election_height <= target && round < e.2)
            .map(|e| (e.0.election_height, *e.1.validator.as_bytes()));
        for (from, entrant) in open.collect::<Vec<_>>() {
            for (h, _, tx) in self.held(entrant, from, target)? {
                if self.change(entrant, h, &tx)? == Some(true) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Count headers until the opener of round `need` is final in the segment.
    fn extend(&mut self, seg: &mut Seg, need: u32) -> Result<bool, Halt> {
        let mut opener = None;
        loop {
            if opener.is_none() && self.round(seg.end)? >= need {
                opener = Some(seg.end);
            }
            if opener.is_some_and(|r| seg.tally.finalized_height() >= r) {
                return Ok(true);
            }
            if seg.fins.len() >= MAX_HEADERS {
                return Ok(false);
            }
            self.step(seg)?;
        }
    }

    /// The bytes of the proof of `target` over `segs`; `None` when they pass a limit.
    fn assemble(&mut self, target: u32, segs: &[Seg]) -> Result<Option<Vec<u8>>, Halt> {
        if segs.iter().map(|s| s.fins.len()).sum::<usize>() > MAX_HEADERS {
            return Ok(None);
        }
        let mut proof = Proof {
            chain_id: self.b.chain.0,
            genesis_hash: self.b.chain.1,
            trusted_height: self.trusted,
            trusted_id: BlockId::from_bytes(self.row(self.trusted)?.id),
            target_height: target,
            target_id: BlockId::from_bytes(self.row(target)?.id),
            keys: Vec::new(),
            segments: Vec::with_capacity(segs.len()),
        };
        for seg in segs {
            let mut entries = Vec::with_capacity(seg.fins.len());
            for h in seg.first..=seg.end {
                entries.push(self.entry(h, &mut proof)?);
            }
            proof.segments.push(entries);
        }
        Ok(proof.encode().ok())
    }

    /// The header at `h` with the changes its block carries; the keys the verifier reads for it go
    /// into the dictionary of `proof`.
    fn entry(&mut self, h: u32, proof: &mut Proof) -> Result<Entry, Halt> {
        let row = self.row(h)?;
        let header = signed_of_row(&row).ok_or_else(|| corrupt("a header"))?;
        let seats = self.seats(h)?;
        let producer = (seats.iter()).find(|s| *s.validator.as_bytes() == row.producer);
        let producer = producer.ok_or_else(|| corrupt("a producer"))?;
        self.key(row.producer, producer.consensus_key.0, proof)?;
        let elected = self.elections.iter().filter(|e| e.0.election_height == h);
        let mut events: Vec<Event> = elected
            .map(|(p, e, _)| Event::Election {
                leaving: p.leaving,
                entering: p.entering,
                entrant_key: e.consensus_key,
            })
            .collect();
        let block = match row.number_of_transactions {
            0 => None,
            _ => self.b.read.history_at(h)?.map(|b| b.stored),
        };
        let rows = block.map(|b| b.transactions).unwrap_or_default();
        self.spend(rows.len())?;
        let ids: Vec<[u8; 32]> = rows.iter().map(|t| t.id).collect();
        for (i, tx) in rows.iter().enumerate() {
            if !KEYED[1..].contains(&(tx.type_group, tx.type_id)) {
                continue;
            }
            let (.., transaction) = decoded(tx)?;
            let Some(rotation) = self.change(tx.sender, h, &transaction)? else {
                continue;
            };
            for id in self.record(tx.sender, (h, tx.sequence))? {
                self.key(tx.sender, id, proof)?;
            }
            let path = inclusion_proof(&ids, i).ok_or_else(|| corrupt("an inclusion path"))?;
            let shown = TxRef { path, transaction };
            events.push(if rotation {
                Event::Rotation(shown)
            } else {
                Event::Record(shown)
            });
        }
        Ok(Entry { header, events })
    }

    /// The stored transactions of `account` that carry a key, with its first, in chain order.
    fn history(&mut self, account: [u8; 32]) -> Result<&[Held], Halt> {
        if !self.history.contains_key(&account) {
            // One row past what the work budget has left is enough to find it spent.
            let most = u32::try_from(self.work.saturating_add(1)).unwrap_or(u32::MAX);
            let rows = self.b.read.sender_transactions(&account, &KEYED, most)?;
            self.spend(rows.len())?;
            let cursor = self.b.read.seal_cursor()?.unwrap_or(0);
            let held = rows
                .iter()
                .map(|row| {
                    if row.block_height > 1 && row.block_height <= cursor {
                        let (tx, _) = crate::sealing::decode_row(
                            &row.bytes,
                            &crate::sealing::storage_rules(),
                        )
                        .map_err(|_| corrupt("a historical key"))?;
                        Ok((row.block_height, row.sequence, tx))
                    } else {
                        decoded(row)
                    }
                })
                .collect::<Result<_, Halt>>()?;
            self.history.insert(account, held);
        }
        Ok(self.history.get(&account).map_or(&[], Vec::as_slice))
    }

    /// The stored transactions of `account` that carry a key, from `from` to `to`.
    fn held(&mut self, account: [u8; 32], from: u32, to: u32) -> Result<Vec<Held>, Halt> {
        let all = self.history(account)?.iter();
        Ok(all.filter(|t| from <= t.0 && t.0 <= to).cloned().collect())
    }

    /// The key ids of the record of `account` before its transaction at `(height, place)`; none
    /// once an election seated it (the verifier holds no record of it then and reads no key).
    fn record(&mut self, account: [u8; 32], at: (u32, u32)) -> Result<Vec<[u8; 32]>, Halt> {
        // The keys are hashed once, at the end: a change's record costs one walk of the history.
        let (mut keys, bound) = (Vec::new(), self.elected(account) > at.0);
        for (_, _, tx) in self
            .history(account)?
            .iter()
            .filter(|t| bound && (t.0, t.1) < at)
        {
            if let Some(key) = tx.carried_key() {
                keys = vec![key];
            }
            match &tx.unsigned().operation {
                Operation::KeyRotate(r) => {
                    let place = usize::from(r.target == RotateTarget::Second);
                    if let Some(slot) = keys.get_mut(place) {
                        *slot = &r.key.key;
                    }
                }
                Operation::SecondKeyRegister(k) => {
                    keys.truncate(1);
                    keys.push(&k.key.key);
                }
                Operation::MultisigRegister(m) => keys = m.members.iter().collect(),
                _ => {}
            }
        }
        Ok(keys.iter().map(|k| k.key_id().0).collect())
    }

    /// Put the key `id` of `account` into the dictionary of `proof`, read from a stored transaction
    /// of the account.
    fn key(&mut self, account: [u8; 32], id: [u8; 32], proof: &mut Proof) -> Result<(), Halt> {
        if proof.keys.iter().any(|k| k.key_id().0 == id) {
            return Ok(());
        }
        let found = self.history(account)?.iter().find_map(|(_, _, tx)| {
            let body = match &tx.unsigned().operation {
                Operation::ValidatorRegister(r) => vec![&r.consensus.key],
                Operation::ValidatorUpdate(u) => vec![&u.key.key],
                Operation::KeyRotate(r) => vec![&r.key.key],
                Operation::SecondKeyRegister(k) => vec![&k.key.key],
                Operation::MultisigRegister(m) => m.members.iter().collect(),
                _ => Vec::new(),
            };
            (tx.carried_key().into_iter().chain(body)).find(|key| key.key_id().0 == id)
        });
        let found = found.ok_or_else(|| corrupt("a key"))?;
        proof.keys.push(found.clone());
        Ok(())
    }
}
