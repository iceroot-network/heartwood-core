//! The worlds of round starts with a recovery record of the finality reference
//! (`tools/finality-ref/finality_ref/recoveryworld.py`; the V-F7 `recovery_world` and
//! `recovery_chain` records) driven by the node's rules on plain values: the records due at a block
//! and their decisions (`heartwood_finality::recovery`), the re-anchor, the seat change and the
//! header's votes (`Tally`), the tally part of a block's undo record in both forms
//! (`BlockTallyUndo`), the rules record and the rules part (`rules_record`), the election check and
//! the effect of a pending change (`set_change`), the stall level (`stall`), the forger's decision
//! (`heartwood_forger::restart`), the validator-set hash and the record's hash (`heartwood-crypto`).
//!
//! A world is a fresh chain that enforces finality: the genesis block at height 1 is the anchor and
//! opens round 1, world round `r` is round `1 + r`. Its blocks are plain values (a height, a round,
//! a producer, the two heights of the header); no block is built, signed or encoded. The order of a
//! round start is the specification's (`docs/finality.md` sections 11 and 14.2): step 0 (the due
//! records, each decided on the state the earlier ones left; an applied record drops the pending
//! change, sets the sequence to its set id, seats its accounts and re-anchors the tally), then the
//! effect of a pending change, the due consensus keys, the election check. A round's evidence
//! changes the jail table after the round, and only when a block opened the round, as the reference
//! has it.
//!
//! The rules state is held as the plain `RulesRecord` (accounts and key ids; the worlds have no
//! keys). The rules part of a block is written here from the block's before-images in the layout of
//! `docs/spec/state.md` and read back by the node's reader; the tally part is the node's own.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::blocks::{BlockId, validator_set_hash};
use heartwood_crypto::managers::Recovery;
use heartwood_finality::penalty::{PenaltyBook, PenaltyUndo, withheld_until_round};
use heartwood_finality::recovery::{
    Decision, DueRecord, NotApplicable, RecordId, decide_in_order, due_at,
};
use heartwood_finality::rules_record::{
    IdHistory, RevertedBlock, RulesRecord, RulesUndoPart, SetChangePart,
};
use heartwood_finality::set_change::{
    Pending, election_check, jail_end_round, must_leave, next_sequence, takes_effect,
};
use heartwood_finality::stall::{LastAdvance, level, stall_rounds};
use heartwood_finality::{Applied, BlockTallyUndo, HeaderVotes, Params, Tally, threshold};
use heartwood_forger::restart::forge_decision;
use heartwood_forger::seams::Signed;
use heartwood_forger::signing_record_by_validator::SigningRecordByValidator;
use heartwood_primitives::{Address, KeyId};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::finality_cmd::account;
use crate::n1::Res;

/// The chain id of every world (the reference's).
pub const CHAIN_ID: u64 = 0x1CE0_0001;
/// The round of the genesis block.
const ORIGIN_ROUND: u32 = 1;

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The first 16 hexadecimal digits of the SHA-256 of `bytes`.
fn short_sha(bytes: &[u8]) -> String {
    short(&sha(&[bytes]))
}

fn short(hash: &[u8; 32]) -> String {
    heartwood_primitives::hex::encode(hash.get(..8).unwrap_or(&[]))
}

/// The genesis hash of every world.
pub fn genesis_hash() -> [u8; 32] {
    sha(&[b"recovery-world/genesis"])
}

/// The id of the world's block at `height` (branch 0) or of another block there (branch 1).
fn block_id(seed: u32, height: u32, branch: u32) -> BlockId {
    BlockId::from_bytes(sha(&[
        b"recovery-world/block",
        &seed.to_le_bytes(),
        &branch.to_le_bytes(),
        &height.to_le_bytes(),
    ]))
}

/// The id of validator `v`'s consensus key of generation `generation`.
fn key_id(v: u32, generation: u32) -> KeyId {
    KeyId(sha(&[
        b"recovery-world/key",
        &v.to_le_bytes(),
        &generation.to_le_bytes(),
    ]))
}

fn id_of(a: &Address) -> Option<u32> {
    let bytes = a.as_bytes();
    if bytes.get(..28)?.iter().any(|b| *b != 0) {
        return None;
    }
    Some(u32::from_be_bytes(bytes.get(28..)?.try_into().ok()?))
}

fn accounts<'a>(ids: impl IntoIterator<Item = &'a u32>) -> Vec<Address> {
    ids.into_iter().map(|v| account(*v)).collect()
}

fn u32_of(v: &Value, what: &str) -> Res<u32> {
    v.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("{what} is not a u32"))
}

fn ids(v: &Value) -> Res<Vec<u32>> {
    match v {
        Value::Null => Ok(Vec::new()),
        v => (v.as_array().ok_or("a list of ids")?.iter())
            .map(|x| u32_of(x, "an id"))
            .collect(),
    }
}

/// A recovery record of a world.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The record's round.
    pub round: u32,
    /// The record's set id.
    pub set_id: u32,
    /// The anchor height.
    pub anchor_height: u32,
    /// The anchor id: the world's block at the anchor height, or another block there.
    pub anchor_id: BlockId,
    /// The accounts the record seats, ascending.
    pub validators: Vec<Address>,
}

/// The events of one world round.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Round {
    /// A new full ranking of every registered validator, highest first.
    pub ranking: Option<Vec<u32>>,
    /// Validators against whom evidence is recorded in the round.
    pub jail: Vec<u32>,
    /// Validators that resign in the round.
    pub resign: Vec<u32>,
    /// Validators whose resignation is revoked in the round.
    pub revoke: Vec<u32>,
    /// Validators that produce nothing in the round.
    pub offline: Vec<u32>,
    /// Validators whose key update is due at the next round start at or after this round.
    pub rotate: Vec<u32>,
}

/// A world: the parameters, the full ranking at the genesis block, the rounds, the records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct World {
    /// The finality parameters.
    pub params: Params,
    /// Every registered validator by weight at the genesis block; its first `seats` are seated.
    pub ranking: Vec<u32>,
    /// The rounds.
    pub rounds: Vec<Round>,
    /// The recovery records of the release.
    pub records: Vec<Record>,
    /// The seed of the world's block ids.
    pub seed: u32,
}

/// The world of a `recovery_world` or `recovery_chain` record's input.
pub fn world_of(input: &Value) -> Res<World> {
    let p = &input["params"];
    let seats = u8::try_from(u32_of(&p["seats"], "seats")?).map_err(|_| "seats fit a u8")?;
    let params = Params {
        seats,
        threshold: threshold(seats),
        reach: u32_of(&p["reach"], "reach")?,
        round_slots: u32_of(&p["round_slots"], "round_slots")?,
        election_check_rounds: u32_of(&p["election_check_rounds"], "cadence")?,
        seats_per_change: 1,
        stall_alert_rounds: u32_of(&p["stall_alert_rounds"], "stall_alert_rounds")?,
        stall_pause_rounds: u32_of(&p["stall_pause_rounds"], "stall_pause_rounds")?,
        jail_election_checks: u32_of(&p["jail_election_checks"], "J")?,
        withheld_rounds: u32_of(&p["withheld_rounds"], "R")?,
    };
    let seed = u32_of(&input["seed"], "seed")?;
    let rounds = (input["rounds"].as_array().ok_or("rounds")?.iter())
        .map(|r| {
            Ok(Round {
                ranking: match &r["ranking"] {
                    Value::Null => None,
                    v => Some(ids(v)?),
                },
                jail: ids(&r["jail"])?,
                resign: ids(&r["resign"])?,
                revoke: ids(&r["revoke"])?,
                offline: ids(&r["offline"])?,
                rotate: ids(&r["rotate"])?,
            })
        })
        .collect::<Res<Vec<_>>>()?;
    let records = (input["records"].as_array().ok_or("records")?.iter())
        .map(|s| {
            let anchor_height = u32_of(&s["anchor_height"], "anchor_height")?;
            let branch = match s["anchor"].as_str() {
                Some("chain") => 0,
                Some("other") => 1,
                _ => return Err("an anchor that is neither chain nor other".to_owned()),
            };
            let mut validators = accounts(&ids(&s["validators"])?);
            validators.sort();
            Ok(Record {
                round: u32_of(&s["round"], "round")?,
                set_id: u32_of(&s["set_id"], "set_id")?,
                anchor_height,
                anchor_id: block_id(seed, anchor_height, branch),
                validators,
            })
        })
        .collect::<Res<Vec<_>>>()?;
    Ok(World {
        params,
        ranking: ids(&input["ranking"])?,
        rounds,
        records,
        seed,
    })
}

/// What one block does to the rules state (the reference's `Effect`, without evidence and
/// registrations: the worlds have neither).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    round: u32,
    opens: bool,
    /// The set sequence and the pending change after the block's round start.
    set_change: Option<SetChangePart>,
    /// Whether the block advanced the finalized height or applied a record.
    advance: bool,
    /// The consensus keys the block's round start replaced.
    enacted: Vec<(Address, KeyId)>,
}

/// A block of a world's chain with the two parts of its undo record and the records after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// The block's height.
    pub height: u32,
    /// The block's round.
    pub round: u32,
    /// Whether the block opened its round.
    pub opens: bool,
    producer: u32,
    mhpf: u32,
    mhp: u32,
    /// The re-anchors of the records the block's round start applied.
    reanchors: Vec<(u32, Vec<Address>)>,
    /// The seat changes of the block's round start: leaving, entering.
    seat_ops: Vec<(Address, Address)>,
    effect: Effect,
    /// The tally part of the block's undo record, as the node encodes it.
    pub tally_part: Vec<u8>,
    /// The rules part of the block's undo record.
    pub rules_part: Vec<u8>,
    /// The tally record and the rules record after the block.
    pub after: (Vec<u8>, Vec<u8>),
}

/// A world that ran: the members of a `recovery_world` record's output and the chain.
#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    /// The per-round rows.
    pub rows: Value,
    /// The log.
    pub log: Value,
    /// The refusal, or null.
    pub refused: Value,
    /// The seated set at the end, ascending.
    pub final_seated: Value,
    /// The first 16 hexadecimal digits of each record's hash, by the node's constructor.
    pub record_hashes: Vec<String>,
    /// The blocks, ascending by height.
    pub blocks: Vec<Block>,
    /// The tally record and the rules record after the genesis block.
    pub genesis: (Vec<u8>, Vec<u8>),
    /// The heights of the blocks whose round start applied a record.
    pub crossings: Vec<u32>,
}

/// Apply one block's effect to the rules and answer the rules part of its undo record: the node's
/// encoding of the set-change and stall before-images, then the key histories the block changed
/// (state.md, "The undo record of a block: the rules part").
fn apply_rules(rules: &mut RulesRecord, e: &Effect, height: u32) -> Res<Vec<u8>> {
    let mut part = RulesUndoPart::default();
    if let Some(next) = e.set_change
        && next != rules.set_change
    {
        if !e.opens {
            return Err("only a block that opens a round changes the set change".into());
        }
        part.set_change = Some(std::mem::replace(&mut rules.set_change, next));
    }
    let mut histories: BTreeMap<Address, (u32, u32)> = BTreeMap::new();
    for (account, key) in &e.enacted {
        let history = (rules.history.get_mut(account)).ok_or("a key of an unregistered account")?;
        let count = u32::try_from(history.entries.len()).map_err(|_| "a history too long")?;
        if !e.opens
            || histories
                .insert(*account, (history.since_round, count))
                .is_some()
        {
            return Err("a key is enacted once per account, at a round start".into());
        }
        let last = e.round.checked_sub(1).ok_or("a round below 1")?;
        history.entries.push((*key, history.since_round, last));
        history.since_round = e.round;
    }
    let own = LastAdvance {
        round: e.round,
        height,
    };
    if e.advance && rules.stall != own {
        part.stall = Some(std::mem::replace(&mut rules.stall, own));
    }
    let mut bytes = Vec::new();
    part.encode(&mut bytes);
    // The part ends with the number of key histories, 0 so far: the block's histories follow it.
    let cut = bytes.len().checked_sub(4).ok_or("a part without counts")?;
    if bytes.get(cut..) != Some(&[0u8; 4][..]) {
        return Err("a part whose last count is not the histories'".into());
    }
    bytes.truncate(cut);
    let count = u32::try_from(histories.len()).map_err(|_| "too many histories")?;
    bytes.extend_from_slice(&count.to_le_bytes());
    for (account, (since, replaced)) in &histories {
        bytes.extend_from_slice(account.as_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&since.to_le_bytes());
        bytes.extend_from_slice(&replaced.to_le_bytes());
    }
    Ok(bytes)
}

/// Take a block back from the rules through the bytes of its rules part: read by the node's
/// reader (which must write the same bytes again), the set-change and stall checks by the node's
/// `check_revert`, then the histories, the stall record and the set change.
fn revert_rules(
    rules: &mut RulesRecord,
    bytes: &[u8],
    block: &RevertedBlock,
    params: &Params,
) -> Res<()> {
    let part = RulesUndoPart::decode(bytes, block.height, params)
        .map_err(|e| format!("the rules part at {}: {e}", block.height))?;
    let mut again = Vec::new();
    part.encode(&mut again);
    if again != bytes {
        return Err(format!(
            "the rules part at {} reads to other bytes",
            block.height
        ));
    }
    if part.penalties.records().next().is_some() || !part.penalties.pairs().is_empty() {
        return Err("a world's block records no evidence".into());
    }
    let scalars = RulesUndoPart {
        set_change: part.set_change,
        stall: part.stall,
        penalties: PenaltyUndo::default(),
    };
    scalars
        .check_revert(
            (
                rules.set_change.sequence,
                rules.stall,
                &PenaltyBook::default(),
            ),
            block,
        )
        .map_err(|e| format!("the revert of the rules part at {}: {e}", block.height))?;
    for (account, before) in part.penalties.histories() {
        let (since, replaced) = before.ok_or("a world's block registers no validator")?;
        let history = (rules.history.get_mut(account)).ok_or("a history that is not held")?;
        let keep = usize::try_from(replaced).map_err(|_| "a count")?;
        if history.entries.len() < keep {
            return Err("a history shorter than its undo".into());
        }
        history.since_round = since;
        history.entries.truncate(keep);
    }
    if let Some(stall) = part.stall {
        rules.stall = stall;
    }
    if let Some(set_change) = part.set_change {
        rules.set_change = set_change;
    }
    Ok(())
}

/// The last block a validator signed, as its signing record holds it.
#[derive(Debug, Clone, Copy)]
struct Last {
    height: u32,
    mhpf: u32,
    mhp: u32,
    id: BlockId,
}

/// The forger's decision for validator `v` at `height` with the view `view`: the two heights of
/// the header, or the reason of the skip.
fn forge(last: Option<&Last>, v: u32, height: u32, view: u32) -> Result<(u32, u32), &'static str> {
    let held = last.map(|l| SigningRecordByValidator {
        chain_id: CHAIN_ID,
        genesis_hash: genesis_hash(),
        validator: account(v),
        key_id: KeyId([0; 32]),
        last: Signed {
            height: l.height,
            slot: 0,
            id: l.id,
            bytes: vec![1],
        },
        max_height_previously_forged: l.mhpf,
        max_height_prevoted: l.mhp,
        confirmed_at: None,
    });
    forge_decision(held.as_ref(), last.map_or(0, |l| l.height), height, view)
        .map(|d| (d.prev, d.prevoted))
        .map_err(|skip| skip.detail())
}

/// A pending change of a world: the election height, the leaving and the entering validator.
type WorldPending = (u32, u32, u32);

fn pending_of(pending: Option<WorldPending>) -> Option<Pending> {
    pending.map(|(election_height, leaving, entering)| Pending {
        election_height,
        leaving: account(leaving),
        entering: account(entering),
    })
}

/// The decision of one due record: its index in the world's records, the name and the reason.
type Decided = (usize, &'static str, Option<&'static str>);

/// The records due at a block of round `block_round` whose parent is of round `parent_round`,
/// decided in order on the tally and the sequence after the parent.
fn decide_due(
    world: &World,
    (parent_round, block_round): (u32, u32),
    tally: &Tally,
    sequence: u32,
    registered: &BTreeSet<Address>,
) -> Res<Vec<Decided>> {
    let all: Vec<RecordId> = (world.records.iter())
        .map(|r| RecordId {
            round: r.round,
            set_id: r.set_id,
        })
        .collect();
    let mut taken = BTreeSet::new();
    let mut due = Vec::new();
    for id in due_at(&all, parent_round, block_round) {
        let index = (all.iter().enumerate())
            .find(|(i, other)| **other == id && !taken.contains(i))
            .map(|(i, _)| i)
            .ok_or("a due record that is not the release's")?;
        taken.insert(index);
        due.push(index);
    }
    let mut facts = Vec::with_capacity(due.len());
    for index in &due {
        let record = world.records.get(*index).ok_or("a record")?;
        facts.push(DueRecord {
            set_id: record.set_id,
            anchor_height: record.anchor_height,
            anchor_is_ancestor: record.anchor_height <= tally.tip()
                && block_id(world.seed, record.anchor_height, 0) == record.anchor_id,
            listed_registered: record.validators.iter().all(|a| registered.contains(a)),
        });
    }
    let name = |decision: &Decision| match decision {
        Decision::Apply => "apply",
        Decision::Void => "void",
        Decision::Reject(_) => "reject",
    };
    let finalized = tally.finalized_height();
    match decide_in_order(&facts, finalized, sequence) {
        Ok(all) => Ok((due.iter().zip(&all))
            .map(|(index, decision)| (*index, name(decision), None))
            .collect()),
        Err((at, why)) => {
            // The records before the one that is not applicable were decided on the same states.
            let before = decide_in_order(facts.get(..at).ok_or("an index")?, finalized, sequence)
                .map_err(|_| "the records before a refused one are decided")?;
            let mut out: Vec<Decided> = (due.iter().zip(&before))
                .map(|(index, decision)| (*index, name(decision), None))
                .collect();
            let reason = match why {
                NotApplicable::SequenceNotAbove => "sequence_not_above",
                NotApplicable::AnchorNotAncestor => "anchor_not_ancestor",
                NotApplicable::ListedNotRegistered => "listed_not_registered",
            };
            out.push((*due.get(at).ok_or("an index")?, "reject", Some(reason)));
            Ok(out)
        }
    }
}

fn header(height: u32, producer: u32, mhpf: u32, mhp: u32, id: BlockId) -> HeaderVotes {
    HeaderVotes {
        height,
        producer: account(producer),
        max_height_previously_forged: mhpf,
        max_height_prevoted: mhp,
        block_id: id,
    }
}

/// Run `world`: the rows, the log and the refusal of a `recovery_world` record's output, and the
/// chain's blocks with their undo parts.
#[allow(clippy::too_many_lines)]
pub fn run_world(world: &World) -> Res<Run> {
    let p = &world.params;
    let seed = world.seed;
    let mut ranking = world.ranking.clone();
    let mut seated: BTreeSet<u32> = (ranking.iter().take(usize::from(p.seats)).copied()).collect();
    let mut tally =
        Tally::anchored(p, 1, &accounts(&seated)).map_err(|e| format!("anchored: {e}"))?;
    let mut rules = RulesRecord {
        set_change: SetChangePart::default(),
        stall: LastAdvance::at_anchor(1, 1),
        penalties: BTreeMap::new(),
        pairs: BTreeSet::new(),
        history: (ranking.iter())
            .map(|v| {
                let history = IdHistory {
                    since_round: 1,
                    entries: Vec::new(),
                };
                (account(*v), history)
            })
            .collect(),
    };
    let mut keys: BTreeMap<u32, u32> = ranking.iter().map(|v| (*v, 0)).collect();
    let mut due_keys: BTreeSet<u32> = BTreeSet::new();
    let mut pending: Option<WorldPending> = None;
    let mut jail_end: BTreeMap<u32, u32> = BTreeMap::new();
    let mut withheld: BTreeMap<u32, u32> = BTreeMap::new();
    let mut evidence_height: BTreeMap<u32, u32> = BTreeMap::new();
    let mut resigned: BTreeSet<u32> = BTreeSet::new();
    let mut last: BTreeMap<u32, Last> = BTreeMap::new();
    let mut parent_round = ORIGIN_ROUND;
    let mut empty: Vec<usize> = Vec::new();
    let mut rows: Vec<Value> = Vec::new();
    let mut log: Vec<Value> = Vec::new();
    let mut blocks: Vec<Block> = Vec::new();
    let mut crossings: Vec<u32> = Vec::new();
    let mut refused = Value::Null;
    let genesis = (tally.record(), rules.encode());
    let round_of = |r: usize| -> Res<u32> {
        u32::try_from(r)
            .ok()
            .and_then(|r| ORIGIN_ROUND.checked_add(r))
            .ok_or_else(|| "a round number overflows".to_owned())
    };

    for (r, ev) in world.rounds.iter().enumerate() {
        let r32 = u32::try_from(r).map_err(|_| "too many rounds")?;
        let rnd = round_of(r)?;
        if let Some(new) = &ev.ranking {
            ranking.clone_from(new);
        }
        let (mut jail_next, mut withheld_next) = (jail_end.clone(), withheld.clone());
        let mut recorded: Vec<u32> = Vec::new();
        for v in &ev.jail {
            if jail_next.get(v).is_some_and(|end| r32 < *end)
                || withheld_next.get(v).is_some_and(|until| r32 < *until)
            {
                log.push(json!(["evidence_refused", r, v]));
                continue;
            }
            let end = (jail_end_round(rnd, p).map_err(|e| format!("jail end: {e}"))?)
                .checked_sub(ORIGIN_ROUND)
                .ok_or("a jail end below the origin")?;
            let until = (withheld_until_round(rnd, p).map_err(|e| format!("withheld: {e}"))?)
                .checked_sub(ORIGIN_ROUND)
                .ok_or("a withheld bound below the origin")?;
            jail_next.insert(*v, end);
            withheld_next.insert(*v, until);
            recorded.push(*v);
            log.push(json!(["jailed", r, v, end, until]));
        }
        resigned.extend(ev.resign.iter().copied());
        for v in &ev.revoke {
            resigned.remove(v);
        }
        due_keys.extend(ev.rotate.iter().copied());
        let offline: BTreeSet<u32> = ev.offline.iter().copied().collect();
        let registered: BTreeSet<Address> = ranking.iter().map(|v| account(*v)).collect();

        // The plan of the round start (read only until a block opens the round).
        let mut plan_tally = tally.clone();
        let mut decisions: Vec<Decided> = Vec::new();
        let mut applied: Vec<&Record> = Vec::new();
        let (mut seq, mut pend) = (rules.set_change.sequence, pending);
        let mut new_seated = seated.clone();
        let mut effect: Option<WorldPending> = None;
        if r > 0 {
            decisions = decide_due(
                world,
                (parent_round, rnd),
                &tally,
                rules.set_change.sequence,
                &registered,
            )?;
            for (index, decision, _) in &decisions {
                if *decision == "apply" {
                    applied.push(world.records.get(*index).ok_or("a record")?);
                }
            }
            for x in &applied {
                plan_tally = plan_tally
                    .reanchored(x.anchor_height, &x.validators)
                    .map_err(|e| format!("re-anchor: {e}"))?;
            }
            if let Some(x) = applied.last() {
                (seq, pend) = (x.set_id, None);
                new_seated = (x.validators.iter())
                    .map(|a| id_of(a).ok_or("an account without an id"))
                    .collect::<Result<_, _>>()?;
            } else if let Some(change) = pending
                && takes_effect(
                    &pending_of(Some(change)).ok_or("a pending change")?,
                    tally.finalized_height(),
                    true,
                )
            {
                effect = Some(change);
                new_seated.remove(&change.1);
                new_seated.insert(change.2);
                seq = next_sequence(rules.set_change.sequence)
                    .map_err(|e| format!("sequence: {e}"))?;
                pend = None;
            }
        }
        let ranked: Vec<u32> = (ranking.iter().copied())
            .filter(|v| new_seated.contains(v))
            .collect();
        if ranked.is_empty() {
            return Err("a round without a ranked seat".into());
        }
        let k = r % ranked.len();
        let order: Vec<u32> = (ranked.iter().skip(k))
            .chain(ranked.iter().take(k))
            .copied()
            .collect();
        let h0 = tally.tip().checked_add(1).ok_or("a height overflows")?;
        let view = plan_tally.expected_max_height_prevoted();
        let mut signer = false;
        for v in &order {
            if offline.contains(v) {
                continue;
            }
            match forge(last.get(v), *v, h0, view) {
                Ok(_) => {
                    signer = true;
                    break;
                }
                Err(why) => log.push(json!(["forger_skips", r, v, why])),
            }
        }
        if let Some((index, "reject", why)) = decisions.last()
            && order.iter().any(|v| !offline.contains(v))
        {
            let x = world.records.get(*index).ok_or("a record")?;
            refused = json!({
                "r": r, "round": rnd, "height": h0, "code": "recovery_not_applicable",
                "record": [x.round, x.set_id], "reason": why,
            });
            log.push(json!([
                "refused",
                r,
                h0,
                "recovery_not_applicable",
                x.round,
                x.set_id,
                why
            ]));
            break;
        }
        if !signer {
            empty.push(r);
            continue;
        }

        // A block opens the round: the round start takes effect.
        let between: Vec<u32> = (ranking.iter().copied())
            .filter(|v| seated.contains(v))
            .collect();
        let mut between_sorted = between.clone();
        between_sorted.sort_unstable();
        for e in empty.drain(..) {
            rows.push(json!({
                "r": e, "round": round_of(e)?, "opened": false,
                "seated": between, "missed": between_sorted,
            }));
        }
        let before = tally.clone();
        let mut seat_ops: Vec<Applied> = Vec::new();
        for (index, decision, _) in &decisions {
            let x = world.records.get(*index).ok_or("a record")?;
            log.push(json!(["recovery", r, x.round, x.set_id, decision]));
        }
        if !applied.is_empty() {
            tally = plan_tally;
            crossings.push(h0);
        }
        if let Some((_, leaving, entering)) = effect {
            let op = tally
                .seat_change(account(leaving), account(entering), h0)
                .map_err(|e| format!("seat change: {e}"))?;
            seat_ops.push(op);
            log.push(json!(["effect", r, leaving, entering, seq]));
        }
        let mut enacted = Vec::new();
        for v in std::mem::take(&mut due_keys) {
            let generation = keys
                .get_mut(&v)
                .ok_or("a key of an unregistered validator")?;
            enacted.push((account(v), key_id(v, *generation)));
            *generation = generation.checked_add(1).ok_or("a generation overflows")?;
        }
        seated = new_seated;
        pending = pend;
        if r > 0 {
            let jailed_now: BTreeSet<u32> = (jail_end.iter())
                .filter(|(_, end)| r32 < **end)
                .map(|(v, _)| *v)
                .collect();
            let eligible: BTreeSet<Address> = (ranking.iter())
                .filter(|v| !jailed_now.contains(v) && !resigned.contains(v))
                .map(|v| account(*v))
                .collect();
            // Section 9.3: the seated validators that must leave, by the seat starts of the tally
            // after the parent block (before step 0 and the effect).
            let leave = seated.iter().copied().filter(|v| {
                let start = before.validator(&account(*v)).map(|votes| votes.seat_start);
                must_leave(start, evidence_height.get(v).copied())
            });
            let jailed_seated: BTreeSet<Address> = (jailed_now.iter())
                .copied()
                .filter(|v| seated.contains(v))
                .chain(leave)
                .map(account)
                .collect();
            let outcome = election_check(
                rnd,
                p,
                &accounts(&ranking),
                &accounts(&seated),
                &jailed_seated,
                &eligible,
                pending_of(pending).as_ref(),
            );
            if let Some((leaving, entering)) = outcome.change() {
                let pair = (
                    id_of(&leaving).ok_or("an id")?,
                    id_of(&entering).ok_or("an id")?,
                );
                pending = Some((h0, pair.0, pair.1));
                log.push(json!(["election", r, h0, pair.0, pair.1]));
            }
        }
        let last_advance = if applied.is_empty() {
            rules.stall.round
        } else {
            rnd
        };
        let opener_level = level(stall_rounds(rnd, last_advance), p);
        let seats: Vec<(Address, KeyId)> = (seated.iter())
            .map(|v| {
                Ok((
                    account(*v),
                    key_id(*v, *keys.get(v).ok_or("a seat without a key")?),
                ))
            })
            .collect::<Res<_>>()?;
        let key_rows: Vec<Value> = (ranked.iter()).map(|v| json!([v, keys.get(v)])).collect();
        let decision_rows: Vec<Value> = (decisions.iter())
            .map(|(index, decision, why)| {
                let x = world.records.get(*index).ok_or("a record")?;
                Ok(json!([x.round, x.set_id, decision, why]))
            })
            .collect::<Res<_>>()?;
        let mut row = json!({
            "r": r, "round": rnd, "opened": true, "height": h0, "seated": ranked, "sequence": seq,
            "set_hash": short(&validator_set_hash(CHAIN_ID, &genesis_hash(), seq, &seats)),
            "keys": key_rows, "mhp": tally.expected_max_height_prevoted(),
            "level": opener_level.name(), "decisions": decision_rows,
        });

        // The blocks of the round: the opener first, then each seated validator in order once.
        let mut missed: Vec<u32> = Vec::new();
        let mut first = r > 0; // the genesis block opened world round 0
        let made_before = blocks.len();
        for v in &order {
            if offline.contains(v) {
                missed.push(*v);
                continue;
            }
            let h = tally.tip().checked_add(1).ok_or("a height overflows")?;
            let (mhpf, mhp) = match forge(last.get(v), *v, h, tally.expected_max_height_prevoted())
            {
                Ok(heights) => heights,
                Err(why) => {
                    if !first {
                        log.push(json!(["forger_skips", r, v, why]));
                    }
                    missed.push(*v);
                    continue;
                }
            };
            let finalized_before = tally.finalized_height();
            let id = block_id(seed, h, 0);
            let op = tally
                .apply(&header(h, *v, mhpf, mhp, id))
                .map_err(|e| format!("apply at {h}: {e}"))?;
            let reanchored = first && !applied.is_empty();
            let ops: Vec<Applied> = if first {
                seat_ops.iter().cloned().chain([op]).collect()
            } else {
                vec![op]
            };
            let mut undo =
                BlockTallyUndo::from_ops(&ops).map_err(|e| format!("undo at {h}: {e}"))?;
            if reanchored {
                undo = undo
                    .with_reanchor(before.clone(), h)
                    .map_err(|e| format!("form 2 at {h}: {e}"))?;
            }
            let mut tally_part = Vec::new();
            undo.encode(&mut tally_part);
            let e = Effect {
                round: rnd,
                opens: first,
                set_change: first.then(|| SetChangePart {
                    sequence: seq,
                    pending: pending_of(pending),
                }),
                advance: reanchored || tally.finalized_height() > finalized_before,
                enacted: if first { enacted.clone() } else { Vec::new() },
            };
            let rules_part = apply_rules(&mut rules, &e, h)?;
            last.insert(
                *v,
                Last {
                    height: h,
                    mhpf,
                    mhp,
                    id,
                },
            );
            blocks.push(Block {
                height: h,
                round: rnd,
                opens: first,
                producer: *v,
                mhpf,
                mhp,
                reanchors: if first {
                    (applied.iter())
                        .map(|x| (x.anchor_height, x.validators.clone()))
                        .collect()
                } else {
                    Vec::new()
                },
                seat_ops: match effect {
                    Some((_, leaving, entering)) if first => {
                        vec![(account(leaving), account(entering))]
                    }
                    _ => Vec::new(),
                },
                effect: e,
                tally_part,
                rules_part,
                after: (tally.record(), rules.encode()),
            });
            first = false;
        }
        if r > 0 && blocks.len() == made_before {
            return Err("an opened round without its opening block".into());
        }
        parent_round = rnd;
        missed.sort_unstable();
        let digest = tally
            .vector_digest(id_of)
            .ok_or("a validator without an id")?;
        if let Some(map) = row.as_object_mut() {
            map.insert("missed".into(), json!(missed));
            map.insert("tip".into(), json!(tally.tip()));
            map.insert("finalized".into(), json!(tally.finalized_height()));
            map.insert(
                "expected".into(),
                json!(tally.expected_max_height_prevoted()),
            );
            map.insert(
                "stall".into(),
                json!([rules.stall.round, rules.stall.height]),
            );
            map.insert("digest".into(), json!(short(&digest)));
        }
        rows.push(row);
        (jail_end, withheld) = (jail_next, withheld_next);
        for v in recorded {
            evidence_height.insert(v, h0);
        }
    }
    for e in empty {
        rows.push(json!({
            "r": e, "round": round_of(e)?, "opened": false, "seated": null, "missed": null,
        }));
    }
    let record_hashes = (world.records.iter())
        .map(|x| {
            Recovery::new(
                x.round,
                x.set_id,
                x.anchor_height,
                x.anchor_id,
                x.validators.clone(),
                u32::from(p.seats),
            )
            .map(|record| short(&record.hash(CHAIN_ID, &genesis_hash())))
            .map_err(|_| "a record the node's constructor refuses".to_owned())
        })
        .collect::<Res<Vec<_>>>()?;
    Ok(Run {
        rows: Value::Array(rows),
        log: Value::Array(log),
        refused,
        final_seated: json!(seated),
        record_hashes,
        blocks,
        genesis,
        crossings,
    })
}

/// The output of a `recovery_chain` record for a world that ran: the SHA-256 prefixes of the tally
/// record and the rules record after every block, the heights of the crossing blocks, the forms and
/// the sizes of the tally parts of form 2, and the chain taken back from its tip to `down_to`
/// through the stored parts of each block (read by the node's readers with the block's own
/// facts), the two records after each revert compared with those the forward run had at that
/// height, then the same blocks applied again and compared once more.
pub fn chain_output(run: &Run, params: &Params, down_to: u32) -> Res<Value> {
    let blocks = &run.blocks;
    let tip = blocks.last().ok_or("a chain without a block")?;
    let by_height: BTreeMap<u32, &Block> = blocks.iter().map(|b| (b.height, b)).collect();
    let chain_part = [&[1u8][..], &tip.after.0].concat();
    let mut tally = Tally::from_chain_part(params, &chain_part, tip.height)
        .map_err(|e| format!("the tally record at the tip: {e}"))?;
    let mut rules = RulesRecord::decode(&tip.after.1, params)
        .map_err(|e| format!("the rules record at the tip: {e}"))?;
    let mut revert_ok = true;
    for height in (down_to.saturating_add(1)..=tip.height).rev() {
        let block = by_height.get(&height).ok_or("a height without a block")?;
        let (part, rest) =
            BlockTallyUndo::decode_prefix_in(&block.tally_part, height, params, true, block.opens)
                .map_err(|e| format!("the tally part at {height}: {e}"))?;
        if !rest.is_empty() {
            return Err(format!("bytes after the tally part at {height}"));
        }
        part.revert(&mut tally, height)
            .map_err(|e| format!("the revert of the tally part at {height}: {e}"))?;
        let reverted = RevertedBlock {
            height,
            round: block.round,
            opened_round: block.opens,
            recovery: part.is_reanchor(),
        };
        revert_rules(&mut rules, &block.rules_part, &reverted, params)?;
        let want = match height
            .checked_sub(1)
            .and_then(|below| by_height.get(&below))
        {
            Some(parent) => &parent.after,
            None => &run.genesis,
        };
        revert_ok = revert_ok && (tally.record(), rules.encode()) == *want;
    }
    let mut replay_ok = true;
    for height in down_to.saturating_add(1)..=tip.height {
        let block = by_height.get(&height).ok_or("a height without a block")?;
        for (anchor, members) in &block.reanchors {
            tally = tally
                .reanchored(*anchor, members)
                .map_err(|e| format!("the re-anchor at {height}: {e}"))?;
        }
        for (leaving, entering) in &block.seat_ops {
            tally
                .seat_change(*leaving, *entering, height)
                .map_err(|e| format!("the seat change at {height}: {e}"))?;
        }
        let id = BlockId::from_bytes([0; 32]);
        tally
            .apply(&header(height, block.producer, block.mhpf, block.mhp, id))
            .map_err(|e| format!("the header at {height}: {e}"))?;
        apply_rules(&mut rules, &block.effect, height)?;
        replay_ok = replay_ok && (tally.record(), rules.encode()) == block.after;
    }
    let after: Vec<Value> = (blocks.iter())
        .map(|b| json!([b.height, short_sha(&b.after.0), short_sha(&b.after.1)]))
        .collect();
    let forms: Vec<Value> = (blocks.iter())
        .filter(|b| b.tally_part.first() != Some(&1))
        .map(|b| json!([b.height, b.tally_part.first()]))
        .collect();
    let form2_bytes: Vec<Value> = (blocks.iter())
        .filter(|b| b.tally_part.first() == Some(&2))
        .map(|b| json!([b.height, b.tally_part.len(), short_sha(&b.tally_part)]))
        .collect();
    Ok(json!({
        "after": after, "crossings": run.crossings, "forms": forms, "form2_bytes": form2_bytes,
        "reverted_to": down_to, "revert_ok": revert_ok, "replay_ok": replay_ok,
    }))
}
