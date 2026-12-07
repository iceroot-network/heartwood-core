//! The set-change worlds of the finality reference (`tools/finality-ref/finality_ref/worlds.py`,
//! the V-F5 `set_world` records) driven by `heartwood-finality`: its tally and its set-change
//! functions, in the order of `docs/finality.md` section 11.
//!
//! A world is a fresh chain of rounds of a seated set: world round `r` is the round numbered
//! `origin_round + r`, the genesis block opens world round 0 and no election check runs there.
//! World heights are the tally's heights from an anchor at 0; they are not a chain's heights. In
//! round `r` the seated validators produce in ascending order of id rotated left by `r mod seats`
//! (the vector convention), except the offline ones; a round in which no one produces has no
//! opening block, hence no effect and no check. Each round may carry a new full ranking, evidence
//! (`jail`), resignations, revokes and offline validators.
//!
//! A round's evidence changes the jail table after that round's effect and check: the check of a
//! round reads the state before the round's opening block, so evidence recorded in a round is first
//! seen by the next check strictly after it (section 9.3: `J` checks in all). This driver applies a
//! round's `jail` events after its effect and its check, as the reference does. The log keeps the reference's order: the penalty entries of a round come before its effect and
//! election entries. Resignations and revokes of a round are seen by its check, as in the reference.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::set_change::{
    Pending, election_check, jail_end_round, must_leave, next_sequence, one_seat_ok, takes_effect,
};
use heartwood_finality::{HeaderVotes, Params, Tally, threshold};
use heartwood_primitives::Address;
use serde_json::{Value, json};

use super::finality_cmd::account;
use crate::n1::Res;

/// The events of one world round.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorldRound {
    /// A new full ranking, every registered validator by weight, highest first.
    pub ranking: Option<Vec<u32>>,
    /// Validators against whom evidence is recorded in the round.
    pub jail: Vec<u32>,
    /// Validators that resign in the round.
    pub resign: Vec<u32>,
    /// Validators whose resignation is revoked in the round.
    pub revoke: Vec<u32>,
    /// Seated validators that produce nothing in the round.
    pub offline: Vec<u32>,
}

/// A world: the parameters, the initial full ranking and the rounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct World {
    /// The finality parameters (seats, reach, cadence, `J`, `R`).
    pub params: Params,
    /// The number of world round 0 (1 on a fresh network).
    pub origin_round: u32,
    /// The full ranking at the genesis block; its first `seats` are the genesis set.
    pub initial_ranking: Vec<u32>,
    /// The rounds.
    pub rounds: Vec<WorldRound>,
}

/// The effect rule a world runs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// The rule of section 11: at a round start whose parent has the election block final.
    Final,
    /// A weaker rule for the negative control: at the next round start, final or not.
    Weakened,
}

fn ids(v: &Value) -> Res<Vec<u32>> {
    v.as_array()
        .ok_or("a list of ids")?
        .iter()
        .map(|x| {
            x.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| "an id".to_owned())
        })
        .collect()
}

fn u32_of(v: &Value, what: &str) -> Res<u32> {
    v.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("{what} is not a u32"))
}

/// The world of a V-F5 `set_world` record's input.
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
    let origin_round = match &p["origin_round"] {
        Value::Null => 1,
        v => u32_of(v, "origin_round")?,
    };
    let list = |r: &Value, key: &str| -> Res<Vec<u32>> {
        match &r[key] {
            Value::Null => Ok(Vec::new()),
            v => ids(v),
        }
    };
    let rounds = input["rounds"]
        .as_array()
        .ok_or("rounds")?
        .iter()
        .map(|r| {
            Ok(WorldRound {
                ranking: match &r["ranking"] {
                    Value::Null => None,
                    v => Some(ids(v)?),
                },
                jail: list(r, "jail")?,
                resign: list(r, "resign")?,
                revoke: list(r, "revoke")?,
                offline: list(r, "offline")?,
            })
        })
        .collect::<Res<Vec<_>>>()?;
    Ok(World {
        params,
        origin_round,
        initial_ranking: ids(&input["initial_ranking"])?,
        rounds,
    })
}

/// The input of `world` as a `set_world` record holds it (what the reference's worlds read).
pub fn input_of(world: &World) -> Value {
    let p = &world.params;
    let rounds: Vec<Value> = (world.rounds.iter())
        .map(|r| {
            let mut out = serde_json::Map::new();
            if let Some(ranking) = &r.ranking {
                out.insert("ranking".into(), json!(ranking));
            }
            for (key, list) in [
                ("jail", &r.jail),
                ("resign", &r.resign),
                ("revoke", &r.revoke),
                ("offline", &r.offline),
            ] {
                if !list.is_empty() {
                    out.insert(key.into(), json!(list));
                }
            }
            Value::Object(out)
        })
        .collect();
    json!({
        "params": {
            "seats": p.seats, "reach": p.reach, "round_slots": p.round_slots,
            "election_check_rounds": p.election_check_rounds,
            "stall_alert_rounds": p.stall_alert_rounds, "stall_pause_rounds": p.stall_pause_rounds,
            "jail_election_checks": p.jail_election_checks, "withheld_rounds": p.withheld_rounds,
            "origin_round": world.origin_round,
        },
        "initial_ranking": world.initial_ranking,
        "rounds": rounds,
    })
}

fn to_ids(list: &[Address]) -> Res<Vec<u32>> {
    list.iter()
        .map(|a| {
            let b = a.as_bytes();
            let tail: [u8; 4] = b
                .get(28..)
                .and_then(|t| t.try_into().ok())
                .ok_or("an account")?;
            Ok(u32::from_be_bytes(tail))
        })
        .collect()
}

fn set_ids(set: &BTreeSet<u32>) -> Vec<Address> {
    set.iter().map(|id| account(*id)).collect()
}

/// Run `world` with the effect rule `gate`: the log of penalties, effects and checks, each round's
/// tip, finalized height and set sequence, whether the one-seat bound held between consecutive
/// finalized heights, the final seated set and the first 8 bytes of the tally's vector digest, in
/// the shape of a `set_world` record's output.
#[allow(clippy::too_many_lines)]
pub fn run_world(world: &World, gate: Gate) -> Res<Value> {
    let p = &world.params;
    let seats = usize::from(p.seats);
    let mut ranking = world.initial_ranking.clone();
    let mut seated: BTreeSet<u32> = ranking.iter().take(seats).copied().collect();
    let members = set_ids(&seated);
    let mut tally = Tally::anchored(p, 0, &members).map_err(|e| format!("anchored: {e}"))?;
    let mut sequence = 0u32;
    let mut pending: Option<Pending> = None;
    let mut jail_end: BTreeMap<u32, u32> = BTreeMap::new();
    let mut withheld: BTreeMap<u32, u32> = BTreeMap::new();
    let mut evidence_height: BTreeMap<u32, u32> = BTreeMap::new();
    let mut resigned: BTreeSet<u32> = BTreeSet::new();
    let mut last_own: BTreeMap<u32, u32> = BTreeMap::new();
    let mut log: Vec<Value> = Vec::new();
    let mut per_round: Vec<Value> = Vec::new();
    let mut snapshots: Vec<(u32, BTreeSet<u32>)> = vec![(0, seated.clone())];
    let mut effects = 0u32;
    for (r, events) in world.rounds.iter().enumerate() {
        let r32 = u32::try_from(r).map_err(|_| "too many rounds")?;
        let number = world
            .origin_round
            .checked_add(r32)
            .ok_or("a round number overflows")?;
        if let Some(new) = &events.ranking {
            ranking.clone_from(new);
        }
        // The penalties of the round, judged on the table before them and written first in the log;
        // they change the table only after the round's effect and check.
        let mut jailed_here: Vec<(u32, u32, u32)> = Vec::new();
        {
            let mut table = jail_end.clone();
            let mut held = withheld.clone();
            for v in &events.jail {
                let jailed = table.get(v).is_some_and(|end| r32 < *end);
                let withholding = held.get(v).is_some_and(|until| r32 < *until);
                if jailed || withholding {
                    log.push(json!(["evidence_refused", r, v]));
                    continue;
                }
                let end = jail_end_round(number, p)
                    .map_err(|e| format!("jail end: {e}"))?
                    .checked_sub(world.origin_round)
                    .ok_or("a jail end below the origin")?;
                let until = number
                    .checked_add(p.withheld_rounds)
                    .and_then(|u| u.checked_sub(world.origin_round))
                    .ok_or("a withheld bound overflows")?;
                table.insert(*v, end);
                held.insert(*v, until);
                jailed_here.push((*v, end, until));
                log.push(json!(["jailed", r, v, end, until]));
            }
        }
        resigned.extend(events.resign.iter().copied());
        for v in &events.revoke {
            resigned.remove(v);
        }
        let offline: BTreeSet<u32> = events.offline.iter().copied().collect();
        let first_height = tally.tip().checked_add(1).ok_or("a height overflows")?;
        // The seat starts of the tally after the parent of the opening block (section 9.3: the
        // seated validators that must leave).
        let seat_start: BTreeMap<u32, u32> = (seated.iter())
            .filter_map(|v| Some((*v, tally.validator(&account(*v))?.seat_start)))
            .collect();
        let due = pending.filter(|change| match gate {
            Gate::Final => takes_effect(change, tally.finalized_height(), true),
            Gate::Weakened => true,
        });
        let after: BTreeSet<u32> = match &due {
            Some(change) => {
                let ids = to_ids(&[change.leaving, change.entering])?;
                let mut next = seated.clone();
                next.remove(ids.first().ok_or("an id")?);
                next.insert(*ids.get(1).ok_or("an id")?);
                next
            }
            None => seated.clone(),
        };
        let ordered: Vec<u32> = after.iter().copied().collect();
        let k = r % seats.max(1);
        let order: Vec<u32> = ordered
            .iter()
            .skip(k)
            .chain(ordered.iter().take(k))
            .copied()
            .collect();
        let producers: Vec<u32> = order.into_iter().filter(|v| !offline.contains(v)).collect();
        let producers_seen = !producers.is_empty();
        if producers_seen {
            if let Some(change) = due {
                seated = after;
                sequence = next_sequence(sequence).map_err(|e| format!("sequence: {e}"))?;
                effects = effects.checked_add(1).ok_or("effects overflow")?;
                tally
                    .seat_change(change.leaving, change.entering, first_height)
                    .map_err(|e| format!("seat change: {e}"))?;
                let pair = to_ids(&[change.leaving, change.entering])?;
                log.push(json!(["effect", r, pair[0], pair[1], sequence]));
                pending = None;
            }
            if r > 0 {
                let jailed_now: BTreeSet<Address> = (jail_end.iter())
                    .filter(|(v, end)| r32 < **end && seated.contains(v))
                    .map(|(v, _)| *v)
                    .chain(seated.iter().copied().filter(|v| {
                        must_leave(seat_start.get(v).copied(), evidence_height.get(v).copied())
                    }))
                    .map(account)
                    .collect();
                let jailed_ids: BTreeSet<u32> = (jail_end.iter())
                    .filter(|(_, end)| r32 < **end)
                    .map(|(v, _)| *v)
                    .collect();
                let eligible: BTreeSet<Address> = (ranking.iter())
                    .filter(|v| !jailed_ids.contains(v) && !resigned.contains(v))
                    .map(|v| account(*v))
                    .collect();
                let ranked: Vec<Address> = ranking.iter().map(|v| account(*v)).collect();
                let outcome = election_check(
                    number,
                    p,
                    &ranked,
                    &set_ids(&seated),
                    &jailed_now,
                    &eligible,
                    pending.as_ref(),
                );
                if let Some((leaving, entering)) = outcome.change() {
                    pending = Some(Pending {
                        election_height: first_height,
                        leaving,
                        entering,
                    });
                    let pair = to_ids(&[leaving, entering])?;
                    log.push(json!(["election", r, first_height, pair[0], pair[1]]));
                }
            }
            for v in producers {
                let h = tally.tip().checked_add(1).ok_or("a height overflows")?;
                let mhpf = last_own.get(&v).copied().unwrap_or(0);
                tally
                    .apply(&HeaderVotes {
                        height: h,
                        producer: account(v),
                        max_height_previously_forged: mhpf,
                        max_height_prevoted: 0,
                        block_id: BlockId::from_bytes([0; 32]),
                    })
                    .map_err(|e| format!("apply: {e}"))?;
                last_own.insert(v, h);
            }
        }
        let recorded_at = if producers_seen {
            first_height
        } else {
            tally.tip()
        };
        for (v, end, until) in jailed_here {
            jail_end.insert(v, end);
            withheld.insert(v, until);
            evidence_height.insert(v, recorded_at);
        }
        if snapshots.last().map(|s| s.0) != Some(tally.finalized_height()) {
            snapshots.push((tally.finalized_height(), seated.clone()));
        }
        per_round.push(json!([r, tally.tip(), tally.finalized_height(), sequence]));
    }
    let one_seat = snapshots.windows(2).all(|pair| match pair {
        [a, b] => one_seat_ok(&set_ids(&a.1), &set_ids(&b.1), p.seats_per_change),
        _ => true,
    });
    let id_of = |a: &Address| to_ids(std::slice::from_ref(a)).ok()?.first().copied();
    let digest = tally
        .vector_digest(id_of)
        .ok_or("a validator without an id")?;
    let short = heartwood_primitives::hex::encode(digest.get(..8).ok_or("a digest")?);
    if effects != sequence {
        return Err(format!("{effects} effects and sequence {sequence}"));
    }
    Ok(json!({
        "digest": short,
        "final_seated": seated.iter().collect::<Vec<_>>(),
        "log": log,
        "one_seat": one_seat,
        "rounds": per_round,
    }))
}

/// How a drawn world places evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// In any round.
    Anywhere,
    /// Only in rounds that are not check rounds (and in world round 0).
    OutsideCheckRounds,
}

/// A world drawn from `rng` with an election check every `cadence` rounds: 4, 7 or 53 seats (53
/// only with a cadence below 24, the rounds being long), a pool of validators beyond the seats, and
/// rounds with changed rankings, resignations and revokes, evidence, offline validators, whole
/// rounds without a block and stalls longer than the reach. Plain values only.
pub fn draw_world(rng: &mut crate::n1::rng::Rng, cadence: u32, evidence: Evidence) -> World {
    let seats: u8 = match (cadence >= 24, rng.below(4)) {
        (false, 0) => 53,
        (_, 1) => 7,
        _ => 4,
    };
    let n = u32::from(seats);
    let extra = u32::try_from(rng.between(1, u64::from(n / 2 + 3))).unwrap_or(1);
    let pool = n + extra;
    let mut params = Params::scaled(seats);
    params.election_check_rounds = cadence;
    params.jail_election_checks = u32::try_from(rng.between(1, 3)).unwrap_or(1);
    params.withheld_rounds = u32::try_from(rng.between(1, 12)).unwrap_or(1);
    let length = if cadence >= 24 {
        rng.between(30, 54)
    } else if seats == 53 {
        rng.between(4, 9)
    } else {
        rng.between(8, 30)
    };
    let shuffled = |rng: &mut crate::n1::rng::Rng| -> Vec<u32> {
        let mut list: Vec<u32> = (0..pool).collect();
        for i in (1..list.len()).rev() {
            let j = usize::try_from(rng.below(i as u64 + 1)).unwrap_or(0);
            list.swap(i, j);
        }
        list
    };
    let initial_ranking = shuffled(rng);
    let stalled = u32::from(seats) - u32::from(threshold(seats)) + 1;
    let mut rounds = Vec::new();
    let mut stall_left = 0u64;
    for r in 0..length {
        let mut round = WorldRound::default();
        let number = r + 1;
        if r > 0 && rng.below(4) == 0 {
            round.ranking = Some(shuffled(rng));
        }
        let check_round = number.is_multiple_of(u64::from(cadence));
        let jail_allowed = evidence == Evidence::Anywhere || !check_round || r == 0;
        if jail_allowed && rng.below(6) == 0 {
            round
                .jail
                .push(u32::try_from(rng.below(u64::from(pool))).unwrap_or(0));
        }
        if rng.below(8) == 0 {
            round
                .resign
                .push(u32::try_from(rng.below(u64::from(pool))).unwrap_or(0));
        }
        if rng.below(8) == 0 {
            round
                .revoke
                .push(u32::try_from(rng.below(u64::from(pool))).unwrap_or(0));
        }
        if stall_left == 0 && rng.below(10) == 0 {
            stall_left = rng.between(1, 5);
        }
        let offline_count = if stall_left > 0 {
            stall_left -= 1;
            if rng.below(5) == 0 { n } else { stalled }
        } else {
            u32::try_from(rng.below(u64::from(stalled))).unwrap_or(0)
        };
        let count = usize::try_from(offline_count).unwrap_or(0);
        round.offline = rng
            .distinct(
                u64::from(pool),
                count.min(usize::try_from(pool).unwrap_or(0)),
            )
            .into_iter()
            .map(|v| u32::try_from(v).unwrap_or(0))
            .collect();
        rounds.push(round);
    }
    World {
        params,
        origin_round: 1,
        initial_ranking,
        rounds,
    }
}

fn script() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lockstep/gate_compare.py")
}

/// The reference's output of each world (`finality_ref.worlds.run_world` through `gate_compare.py`).
pub fn run_reference(worlds: &[World]) -> Res<Vec<Value>> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let python = std::env::var("N1_PYTHON")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "python3".to_owned());
    let request = json!({ "worlds": worlds.iter().map(input_of).collect::<Vec<_>>() });
    let mut child = Command::new(&python)
        .args(["-I", "-B"])
        .arg(script())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot start {python}: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("the reference has no stdin")?
        .write_all(request.to_string().as_bytes())
        .map_err(|e| format!("cannot write to the reference: {e}"))?;
    let output = child
        .wait_with_output()
        .map_err(|e| format!("the reference did not finish: {e}"))?;
    let answer: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("the reference's answer is not JSON: {e}"))?;
    if answer["ok"] != json!(true) {
        return Err(format!("the reference failed: {}", answer["errors"]));
    }
    answer["outputs"]
        .as_array()
        .cloned()
        .ok_or_else(|| "no outputs".to_owned())
}

/// `difftest finality compare gate --count N --seed S --cadence C`: `N` worlds drawn from the seed
/// with evidence in any round, run by this driver and by the reference, compared output by
/// output. Answers a note for the report.
pub fn compare(count: usize, seed: &str, cadence: u32) -> Res<String> {
    if cadence == 0 {
        return Err("the cadence is at least 1".into());
    }
    let mut rng = crate::n1::rng::Rng::new(seed);
    let worlds: Vec<World> = (0..count)
        .map(|_| draw_world(&mut rng, cadence, Evidence::Anywhere))
        .collect();
    let reference = run_reference(&worlds)?;
    if reference.len() != worlds.len() {
        return Err("the reference answered another number of worlds".into());
    }
    let mut effects = 0usize;
    for (i, (world, want)) in worlds.iter().zip(&reference).enumerate() {
        let got = run_world(world, Gate::Final)?;
        if &got != want {
            return Err(format!("world {i} differs: rust {got} reference {want}"));
        }
        effects = effects.saturating_add(
            (got["log"].as_array().into_iter().flatten())
                .filter(|e| e[0] == "effect")
                .count(),
        );
    }
    Ok(format!(
        "{count} worlds at cadence {cadence}, {effects} effects, every output equal"
    ))
}
