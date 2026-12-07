//! The rules of a finality proof on plain values (docs/finality.md section 15; a port of the
//! reference's `finality_ref.proofchain`).
//!
//! The verifier starts from a trusted state and replays each segment with a tally that starts cold
//! at the segment's first header. It derives the seated table from the state and the shown changes,
//! requires every header's set hash to be the hash of that table (or of the table after a pending
//! election, once the gate allows), acts on a change only when its block is final in its segment,
//! and keeps between segments only the state after the segment's finalized height.
//!
//! Two things are judged outside, by [`Oracles`]: whether a header is signed under the table's key
//! of its producer, and whether an event is authorized (its inclusion, its proof of possession and
//! the account's record). On a real proof they are signature checks; on the reference's abstract
//! records they are the records' own verdicts. The rules are the same code in both.
//!
//! An election's finalizing height is found after the header that records it, and it belongs to the
//! election wherever the election is held: a state kept from before that header sees it too.
//!
//! The silent seat. An account whose record no trusted source gave the verifier (a validator seated
//! by an election, record [`Record::Unbound`], and the entrant of the pending election) has its
//! updates judged by inclusion and possession only. Its record changes have no effect, and a key
//! update of it enters the table at its round as any other, but while that update is in force and
//! its block is not yet final in the segment, the seat's headers add no votes to the tally: a key a
//! prover chose is never counted, since a block that carries a forged update never becomes final.

use std::collections::BTreeMap;

use heartwood_crypto::blocks::{BlockId, validator_set_hash};
use heartwood_primitives::{Address, KeyId};

use super::{Cause, MAX_EVENTS, PendingKey, Record, Refusal, RefusalCode};
use crate::set_change::is_check_round;
use crate::{HeaderVotes, Params, Tally};

/// The chain a proof is for: what the set hash binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chain {
    /// The chain id.
    pub chain_id: u64,
    /// The genesis block's id.
    pub genesis_hash: [u8; 32],
}

/// An election waiting for its effect; `fin` is the height and round of the header at which its
/// block became final, once known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Election {
    /// The height of the round-opening block that recorded it.
    pub height: u32,
    /// The account that leaves.
    pub leaving: Address,
    /// The account that enters.
    pub entering: Address,
    /// The entrant's key in the key table of the effect round.
    pub key: KeyId,
    /// The height and round of the header at which the election's block became final.
    pub fin: Option<(u32, u32)>,
}

/// The verifier's state at a block: a trusted point, or the state a proof binds at its target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// The seated table: each account with its consensus key.
    pub table: BTreeMap<Address, KeyId>,
    /// The set sequence.
    pub sequence: u32,
    /// The block's height.
    pub height: u32,
    /// The block's round.
    pub round: u32,
    /// The block's id.
    pub id: BlockId,
    /// The key changes waiting for their round (ascending by account in a successor).
    pub pending: Vec<PendingKey>,
    /// The election waiting for its effect.
    pub election: Option<Election>,
    /// Each seat's account record, when the state carries records.
    pub records: Option<BTreeMap<Address, Record>>,
    /// The height from which the records were last taken from a trusted source.
    pub records_from: u32,
}

/// A change a header's block carries, as plain values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlainEvent {
    /// A consensus-key update of `account` to `key` (`None`: a key of no form the rules read).
    Rotation {
        /// The validator account.
        account: Address,
        /// The new key.
        key: Option<KeyId>,
    },
    /// An account-record change of `account` to `record` (`None`: a record of no valid form).
    Record {
        /// The account.
        account: Address,
        /// The new record.
        record: Option<Record>,
    },
    /// An election recorded by this round-opening block.
    Election {
        /// The account that leaves.
        leaving: Address,
        /// The account that enters.
        entering: Address,
        /// The entrant's key in the key table of the effect round.
        key: KeyId,
    },
    /// An account-record change of `account` read from a transaction: the record after it is
    /// [`Oracles::record_after`] of the record before it.
    RecordChange {
        /// The account.
        account: Address,
    },
    /// An event of no form the rules accept.
    Malformed,
}

/// A header as the rules read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainHeader {
    /// The height.
    pub height: u32,
    /// The round.
    pub round: u32,
    /// The producer's account.
    pub producer: Address,
    /// `MHPF`.
    pub mhpf: u32,
    /// The set hash the header names.
    pub set_hash: [u8; 32],
    /// The id of the block before it.
    pub prev: BlockId,
    /// The block's id.
    pub id: BlockId,
    /// Whether the id is the hash of the header (always so for an id computed from bytes).
    pub id_ok: bool,
    /// The changes the block carries, the election first, then by block position.
    pub events: Vec<PlainEvent>,
}

/// The signature verifier cannot judge: no verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

/// The two judgements the rules take from outside.
pub trait Oracles {
    /// Whether header `h` of segment `s` is signed under `key`, the table's key of its producer.
    fn signed_by(&mut self, s: usize, h: usize, key: &KeyId) -> Result<bool, Unavailable>;

    /// The authorization of event `e` of header `h` of segment `s`: `Ok(())`, or the refusal's
    /// cause. `record` is the record of `account` when the verifier holds one the chain binds for
    /// it (a seated account whose record is not [`Record::Unbound`]), else `None`, and then only the
    /// inclusion and the possession are judged.
    fn authorized(
        &mut self,
        s: usize,
        h: usize,
        e: usize,
        record: Option<&Record>,
        account: Option<&Address>,
    ) -> Result<Result<(), Option<Cause>>, Unavailable>;

    /// The record after event `e` of header `h` of segment `s`, a [`PlainEvent::RecordChange`] of an
    /// account whose record before it is `before`; `None` when the change does not apply to it.
    fn record_after(&mut self, s: usize, h: usize, e: usize, before: &Record) -> Option<Record> {
        let _ = (s, h, e, before);
        None
    }
}

/// What a proof that the rules accept gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replayed {
    /// The height of the header at which the target became final.
    pub finalizing_height: u32,
    /// The state at the target when it was asked for and the proof binds it.
    pub successor: Option<State>,
}

/// The state while replaying; `election` names an entry of the run's list of elections.
#[derive(Debug, Clone)]
struct Ctx {
    table: BTreeMap<Address, KeyId>,
    sequence: u32,
    height: u32,
    round: u32,
    id: BlockId,
    pending: Vec<PendingKey>,
    election: Option<usize>,
    records: Option<BTreeMap<Address, Record>>,
    records_from: u32,
    /// The shown key updates of unbound accounts not yet in force: the account and the height of
    /// the block that carries its latest one.
    held: BTreeMap<Address, u32>,
    /// The unbound accounts whose latest key update in force was shown in this replay, with the
    /// height of its block: their headers add no votes until that block is final.
    silent: BTreeMap<Address, u32>,
}

struct Run<'a, O> {
    params: &'a Params,
    chain: &'a Chain,
    oracles: &'a mut O,
    elections: Vec<Election>,
}

/// What the segment that holds the target leaves.
struct TargetSegment {
    found: Option<u32>,
    snap: Option<Ctx>,
    finalized: u32,
    rounds: Vec<(u32, u32)>,
    /// The election each header of the segment leaves pending, by height.
    elections: BTreeMap<u32, Option<usize>>,
}

const UNRECORDED: Record = Record::Unrecorded;
const UNBOUND: Record = Record::Unbound;

impl<O: Oracles> Run<'_, O> {
    fn hash(&self, sequence: u32, table: &BTreeMap<Address, KeyId>) -> [u8; 32] {
        let seats: Vec<(Address, KeyId)> = table.iter().map(|(a, k)| (*a, *k)).collect();
        validator_set_hash(
            self.chain.chain_id,
            &self.chain.genesis_hash,
            sequence,
            &seats,
        )
    }

    fn election_of(&self, ctx: &Ctx) -> Option<&Election> {
        ctx.election.and_then(|i| self.elections.get(i))
    }

    fn entrant(&self, ctx: &Ctx) -> Option<Address> {
        self.election_of(ctx).map(|e| e.entering)
    }

    /// The record the verifier holds for `account` and the chain binds: a seat's, unless it is
    /// unbound. The pending entrant has none.
    fn record_of<'c>(&self, ctx: &'c Ctx, account: &Address) -> Option<&'c Record> {
        let records = ctx.records.as_ref()?;
        if !ctx.table.contains_key(account) {
            return None;
        }
        Some(records.get(account).unwrap_or(&UNRECORDED)).filter(|r| **r != UNBOUND)
    }

    /// Whether `account` is unbound in a state that carries records: a seat whose record is
    /// [`Record::Unbound`], or the entrant of the pending election.
    fn unbound(&self, ctx: &Ctx, account: &Address) -> bool {
        let Some(records) = ctx.records.as_ref() else {
            return false;
        };
        if ctx.table.contains_key(account) {
            return records.get(account) == Some(&UNBOUND);
        }
        self.entrant(ctx) == Some(*account)
    }

    fn fin(&self, ctx: &Ctx) -> Option<Option<(u32, u32)>> {
        self.election_of(ctx).map(|e| e.fin)
    }

    /// Replay one segment. With a target, what the target's segment leaves; without one, the
    /// state after the segment's finalized height.
    #[allow(
        clippy::too_many_lines,
        reason = "the reference's one procedure, step by step"
    )]
    fn segment(
        &mut self,
        si: usize,
        ctx: &Ctx,
        hs: &[PlainHeader],
        target: Option<(u32, BlockId)>,
    ) -> Result<Result<Ctx, TargetSegment>, Refusal> {
        let mut live = ctx.clone();
        let first = hs.first().map_or(0, |h| h.height);
        let mut tally: Option<Tally> = None;
        let mut snaps: BTreeMap<u32, Ctx> = BTreeMap::new();
        let mut found = None;
        for (i, h) in hs.iter().enumerate() {
            let no = |code: RefusalCode| Refusal::of(code).at(si, i);
            let (height, rnd) = (h.height, h.round);
            if u32::try_from(i).ok().and_then(|i| first.checked_add(i)) != Some(height) {
                return Err(no(RefusalCode::NotContiguous));
            }
            if !h.id_ok {
                return Err(no(RefusalCode::HeaderId));
            }
            let follows = height.checked_sub(1) == Some(live.height);
            let before = i.checked_sub(1).and_then(|j| hs.get(j));
            match before {
                Some(b) if h.prev != b.id => return Err(no(RefusalCode::Link)),
                None if follows && h.prev != live.id => return Err(no(RefusalCode::Link)),
                _ => {}
            }
            if target.is_some_and(|(t, id)| t == height && h.id != id) {
                return Err(no(RefusalCode::TargetId));
            }
            let prev_round = match before {
                Some(b) => Some(b.round),
                None => follows.then_some(live.round),
            };
            if prev_round.unwrap_or(live.round) > rnd {
                return Err(no(RefusalCode::RoundOrder));
            }
            let opens = prev_round.is_some_and(|p| rnd > p);
            let gap_start = i == 0 && prev_round.is_none() && rnd > live.round;
            // 1. the key updates that are due take effect; one held for the pending entrant waits for
            // the election's effect
            let entrant = self.entrant(&live);
            let (mut due, keep): (Vec<PendingKey>, Vec<PendingKey>) = live
                .pending
                .iter()
                .partition(|x| x.effect_round <= rnd && Some(x.account) != entrant);
            live.pending = keep;
            due.sort_by_key(|x| (x.effect_round, x.account, x.key));
            for x in due {
                if let Some(k) = live.table.get_mut(&x.account) {
                    *k = x.key;
                }
                // an unbound account's update in force: its seat is silent until the block is final
                if let Some(u) = live.held.remove(&x.account) {
                    let at = live.silent.entry(x.account).or_insert(u);
                    *at = (*at).max(u);
                }
            }
            // 2. the table the header names: the current one, or the one after the pending election. A
            // state that carries records reads the effect at any round start, before the election block
            // is final in this count too; one that carries none (the reference's old abstract form) keeps
            // the gate: the first round start after the round of the header that made the block final.
            let mut after = None;
            if let Some(e) = self.election_of(&live).copied()
                && (opens || gap_start)
                && (live.records.is_some()
                    || e.fin.is_some_and(|(fin_height, fin_round)| {
                        height.checked_sub(1).is_some_and(|p| p >= fin_height) && rnd > fin_round
                    }))
            {
                let mut table = live.table.clone();
                table.remove(&e.leaving);
                table.insert(e.entering, e.key);
                after = Some((e, table));
            }
            if self.hash(live.sequence, &live.table) == h.set_hash {
            } else if let Some((e, table)) = after
                && let Some(next) = live.sequence.checked_add(1)
                && self.hash(next, &table) == h.set_hash
            {
                live.table = table;
                live.sequence = next;
                live.election = None;
                // the entrant's updates in force by the effect round are in its key already; the
                // leaving seat's never reach a table
                live.pending.retain(|x| {
                    !(x.account == e.entering && x.effect_round <= rnd) && x.account != e.leaving
                });
                // the entrant's held update named by the election is in its key: not silent
                if !live.pending.iter().any(|x| x.account == e.entering) {
                    live.held.remove(&e.entering);
                }
                live.held.remove(&e.leaving);
                live.silent.remove(&e.leaving);
                if let Some(records) = live.records.as_mut() {
                    records.remove(&e.leaving);
                    records.insert(e.entering, Record::Unbound);
                    // every entrant adds no votes until the header that seats it is final
                    live.silent.insert(e.entering, height);
                }
                if let Some(t) = tally.as_mut() {
                    t.seat_change(e.leaving, e.entering, height)
                        .map_err(|_| no(RefusalCode::Tally))?;
                }
            } else {
                return Err(no(RefusalCode::SetHashMismatch));
            }
            if tally.is_none() {
                let anchor = first.checked_sub(1).ok_or(no(RefusalCode::Tally))?;
                let members: Vec<Address> = live.table.keys().copied().collect();
                tally = Some(
                    Tally::anchored(self.params, anchor, &members)
                        .map_err(|_| no(RefusalCode::Tally))?,
                );
            }
            let Some(tally) = tally.as_mut() else {
                return Err(no(RefusalCode::Tally));
            };
            // 3. the key that signed
            let key = *live
                .table
                .get(&h.producer)
                .ok_or(no(RefusalCode::UnknownProducer))?;
            match self.oracles.signed_by(si, i, &key) {
                Ok(true) => {}
                Ok(false) => return Err(no(RefusalCode::KeyMismatch)),
                Err(Unavailable) => return Err(no(RefusalCode::VerifierUnavailable)),
            }
            // 4. the tally; a silent seat's header adds no votes
            let votes = HeaderVotes {
                height,
                producer: h.producer,
                max_height_previously_forged: h.mhpf,
                max_height_prevoted: 0,
                block_id: h.id,
            };
            let silent =
                (live.silent.get(&h.producer)).is_some_and(|u| *u > tally.finalized_height());
            let counted = if silent {
                tally.pass_over(&votes)
            } else {
                tally.apply(&votes).map(|_| ())
            };
            counted.map_err(|_| no(RefusalCode::Tally))?;
            let finalized = tally.finalized_height();
            if let Some(e) = live.election.and_then(|i| self.elections.get_mut(i))
                && e.fin.is_none()
                && finalized >= e.height
            {
                e.fin = Some((height, rnd));
            }
            if let Some((t, _)) = target
                && found.is_none()
                && first <= t
                && t <= height
                && finalized >= t
            {
                found = Some(height);
            }
            // 5. the changes this block carries
            if h.events.len() > MAX_EVENTS {
                return Err(no(RefusalCode::ProofLimit));
            }
            for (ei, ev) in h.events.iter().enumerate() {
                let account = match ev {
                    PlainEvent::Rotation { account, .. }
                    | PlainEvent::Record { account, .. }
                    | PlainEvent::RecordChange { account } => Some(account),
                    _ => None,
                };
                let record = account.and_then(|a| self.record_of(&live, a)).cloned();
                match self.oracles.authorized(si, i, ei, record.as_ref(), account) {
                    Ok(Ok(())) => {}
                    Ok(Err(cause)) => {
                        return Err(Refusal {
                            cause,
                            ..no(RefusalCode::EventUnauthorized)
                        });
                    }
                    Err(Unavailable) => return Err(no(RefusalCode::VerifierUnavailable)),
                }
                match ev {
                    PlainEvent::Rotation { account, key } => {
                        let key = key.ok_or(no(RefusalCode::EventShape))?;
                        if !live.table.contains_key(account)
                            && self.entrant(&live) != Some(*account)
                        {
                            return Err(no(RefusalCode::RotationNotSeated));
                        }
                        // one consensus-key change at a time; an update whose round has started is
                        // no longer waiting
                        if live
                            .pending
                            .iter()
                            .any(|x| x.account == *account && x.effect_round > rnd)
                        {
                            return Err(no(RefusalCode::RotationPending));
                        }
                        // in force from the next round, or the one after from a round's last block
                        let last_of_round =
                            hs.get(i.saturating_add(1)).is_some_and(|n| n.round > rnd);
                        live.pending.push(PendingKey {
                            effect_round: rnd.saturating_add(if last_of_round { 2 } else { 1 }),
                            account: *account,
                            key,
                        });
                        if self.unbound(&live, account) {
                            live.held.insert(*account, height);
                        }
                    }
                    PlainEvent::Record { account, record } => {
                        let seated = live.table.contains_key(account);
                        let unbound = self.unbound(&live, account);
                        match (live.records.as_mut(), record) {
                            // no change makes a record unbound
                            (_, Some(Record::Unbound)) => return Err(no(RefusalCode::EventShape)),
                            // an unbound seat's change is shown and has no effect
                            (Some(_), Some(_)) if seated && unbound => {}
                            (Some(records), Some(record)) if seated => {
                                // in force at once: the next event of the block is judged under it
                                records.insert(*account, record.clone());
                            }
                            _ => return Err(no(RefusalCode::EventShape)),
                        }
                    }
                    PlainEvent::RecordChange { account } => {
                        let seated = live.table.contains_key(account);
                        let unbound = seated && self.unbound(&live, account);
                        let after = match record.as_ref() {
                            Some(before) if seated => self.oracles.record_after(si, i, ei, before),
                            _ => None,
                        };
                        match (live.records.as_mut(), after) {
                            (Some(records), Some(after)) => {
                                records.insert(*account, after);
                            }
                            // an unbound seat's change is accepted on its inclusion and possession
                            (Some(_), None) if unbound => {}
                            _ => return Err(no(RefusalCode::EventShape)),
                        }
                    }
                    PlainEvent::Election {
                        leaving,
                        entering,
                        key,
                    } => {
                        if !opens {
                            return Err(no(RefusalCode::ElectionNotRoundStart));
                        }
                        if !is_check_round(rnd, self.params.election_check_rounds) {
                            return Err(no(RefusalCode::ElectionNotCheckRound));
                        }
                        if live.election.is_some() {
                            return Err(no(RefusalCode::ElectionPending));
                        }
                        if !live.table.contains_key(leaving) || live.table.contains_key(entering) {
                            return Err(no(RefusalCode::ElectionMembership));
                        }
                        live.election = Some(self.elections.len());
                        self.elections.push(Election {
                            height,
                            leaving: *leaving,
                            entering: *entering,
                            key: *key,
                            fin: None,
                        });
                    }
                    PlainEvent::Malformed => return Err(no(RefusalCode::EventShape)),
                }
            }
            live.height = height;
            live.round = rnd;
            live.id = h.id;
            snaps.insert(height, live.clone());
        }
        let finalized = tally.as_ref().map_or(0, Tally::finalized_height);
        if let Some((t, _)) = target {
            let elections = snaps.iter().map(|(h, c)| (*h, c.election)).collect();
            return Ok(Err(TargetSegment {
                found,
                snap: snaps.remove(&t),
                finalized,
                rounds: hs.iter().map(|h| (h.height, h.round)).collect(),
                elections,
            }));
        }
        let not_final = Refusal::of(RefusalCode::SegmentNotFinal).at(si, hs.len());
        if finalized < first {
            return Err(not_final);
        }
        let done = snaps.remove(&finalized).ok_or(not_final)?;
        if self.fin(&done) == Some(None) {
            return Err(not_final);
        }
        Ok(Ok(done))
    }

    /// The state at the target, when the proof binds it: final up to the opener of round
    /// `max(round(F) + 1, round(target) + 2)`, `F` the target's finalizing header, with no
    /// election waiting for its finality, none still pending at `R*` or, when the segment shows
    /// that header, at its due round start, and no update held for a pending entrant. Every
    /// election recorded at or below the target is in force at `R*`, so one still pending there, or
    /// at its due start, is not one the chain recorded (a late effect is not refused).
    fn successor(&self, seg: &TargetSegment, target: u32, found: u32) -> Option<State> {
        let snap = seg.snap.as_ref()?;
        let round_of = |height: u32| seg.rounds.iter().find(|(h, _)| *h == height).map(|x| x.1);
        let (target_round, found_round) = (round_of(target)?, round_of(found)?);
        let need = found_round
            .saturating_add(1)
            .max(target_round.saturating_add(2));
        let opener = seg.rounds.iter().find(|(_, r)| *r >= need)?.0;
        if opener > seg.finalized {
            return None;
        }
        let election = self.election_of(snap).copied();
        if let Some(e) = election
            && (e.fin.is_none() || snap.pending.iter().any(|x| x.account == e.entering))
        {
            return None;
        }
        // still pending at `R*`: the chain never recorded it
        if snap.election.is_some() && seg.elections.get(&opener) == Some(&snap.election) {
            return None;
        }
        // it must also take effect at its due round start when the segment shows that header: the
        // first shown header above the target that opens a round, whose parent is at or above the
        // header at which its block became final (in this count, or as the trusted point carries
        // it) and whose round is above that header's. An effect before it is not refused (the count
        // can lie behind the chain's); one pending there is not one the chain recorded. A due start
        // that is not shown is no ground to refuse: the check at `R*` stands.
        if let Some(e) = election {
            let (fin_height, fin_round) = e.fin?;
            let due = seg
                .rounds
                .iter()
                .zip(seg.rounds.iter().skip(1))
                .find(|((_, prev_round), (h, r))| {
                    *h > target && r > prev_round && *h > fin_height && *r > fin_round
                })
                .map(|(_, (h, _))| *h);
            if due.is_some_and(|d| seg.elections.get(&d) == Some(&snap.election)) {
                return None;
            }
        }
        let mut pending = snap.pending.clone();
        pending.sort_by_key(|x| (x.account, x.effect_round, x.key));
        Some(State {
            table: snap.table.clone(),
            sequence: snap.sequence,
            height: target,
            round: target_round,
            id: snap.id,
            pending,
            election,
            records: snap.records.clone(),
            records_from: snap.records_from,
        })
    }
}

/// Replay a proof's segments from the trusted state `trust` to the target at height `target` with
/// id `target_id`. The binding and the shape of the trusted state are the caller's to check before.
/// With `successor`, the state at the target is returned when the proof binds it.
#[allow(
    clippy::too_many_arguments,
    reason = "the inputs of section 15's verifier"
)]
pub fn replay<O: Oracles>(
    trust: &State,
    segments: &[Vec<PlainHeader>],
    target: u32,
    target_id: BlockId,
    params: &Params,
    chain: &Chain,
    successor: bool,
    oracles: &mut O,
) -> Result<Replayed, Refusal> {
    let mut run = Run {
        params,
        chain,
        oracles,
        elections: trust.election.into_iter().collect(),
    };
    let mut ctx = Ctx {
        table: trust.table.clone(),
        sequence: trust.sequence,
        height: trust.height,
        round: trust.round,
        id: trust.id,
        pending: trust.pending.clone(),
        election: trust.election.map(|_| 0),
        records: trust.records.clone(),
        records_from: trust.records_from,
        held: BTreeMap::new(),
        silent: BTreeMap::new(),
    };
    if segments.is_empty() {
        return Err(RefusalCode::TargetMissing.into());
    }
    let mut floor = trust.height;
    for (si, hs) in segments.iter().enumerate() {
        match (hs.first(), hs.last()) {
            (Some(a), Some(b)) if a.height > floor => floor = b.height,
            _ => return Err(Refusal::of(RefusalCode::SegmentOrder).at(si, 0)),
        }
    }
    let last = segments.len().saturating_sub(1);
    for (si, hs) in segments.iter().enumerate() {
        let (lo, hi) = (
            hs.first().map_or(0, |h| h.height),
            hs.last().map_or(0, |h| h.height),
        );
        let holds = lo <= target && target <= hi;
        if si == last && !holds {
            return Err(Refusal::of(RefusalCode::TargetMissing).at(si, 0));
        }
        if !holds {
            ctx = match run.segment(si, &ctx, hs, None)? {
                Ok(next) => next,
                Err(_) => return Err(RefusalCode::Tally.into()),
            };
            continue;
        }
        let seg = match run.segment(si, &ctx, hs, Some((target, target_id)))? {
            Err(seg) => seg,
            Ok(_) => return Err(RefusalCode::Tally.into()),
        };
        let found = seg
            .found
            .ok_or(Refusal::of(RefusalCode::TargetNotFinal).at(si, hs.len()))?;
        if si != last {
            return Err(Refusal::of(RefusalCode::SegmentOrder).at(si.saturating_add(1), 0));
        }
        return Ok(Replayed {
            finalizing_height: found,
            successor: successor
                .then(|| run.successor(&seg, target, found))
                .flatten(),
        });
    }
    Err(RefusalCode::TargetMissing.into())
}
