//! The comparison of plan 6.5: the previous release's chain and this release's chain of one
//! scenario, mapped and compared, every difference either explained by a SANCTIONED (ID) entry or
//! reported as unexplained.
//!
//! Compared per intent: the verdict and its effects on the named accounts' ROOT balances, the vote
//! weights (each side against its own independent split of the voters' balances) and the statuses of
//! the validators, and the burned total. Compared per round (formats-only prefix, ID rounds 2 and 3
//! against the previous rounds 4 and 5, when the snapshot has no tie): the rank order and members,
//! the rewards, donations and blocks per validator. Not compared: heights, nonces, ids, producer
//! order within a round, fees paid where an entry explains the difference, and anything of the
//! prefix.

use std::collections::{BTreeMap, BTreeSet};

use super::Res;
use super::mapping::{self, K, SEATS, pq_height};
use super::pq::Plan as PqPlan;
use super::precision::{self, Voter, Weights};
use super::projection::{Chain, Status};
use super::sanctioned::{Observation, Sanctioned};
use super::scenario::{Intent, Kind, Scenario, Tier, Verdict, validator_position};
use crate::lockstep::id::Run;

/// The ROOT supply in the previous release's unit, for the vote-weight cap.
pub const SUPPLY_PQ: u128 = 10_000_000_000_000_000;

/// Whether the rank orders of one round differ by the rounding residual alone, and by which
/// entries. It holds when both rank the same positions, each by its own weights (so neither order
/// is a mistake of its own release), and every pair of positions placed differently is closer on
/// the previous release's weights than the number of voters behind the pair. The caller has shown
/// that this release's balances are exactly the previous release's scaled by K, so this release's
/// weights are exact. `None` leaves the difference unexplained.
fn rank_swaps_by_rounding(
    previous: Option<&[u32]>,
    this: Option<&[u32]>,
    previous_weights: &BTreeMap<u32, u128>,
    this_weights: &BTreeMap<u32, u128>,
    voters: &BTreeMap<u32, u32>,
) -> Option<Vec<Sanctioned>> {
    let (previous, this) = (previous?, this?);
    if previous.iter().collect::<BTreeSet<_>>() != this.iter().collect::<BTreeSet<_>>() {
        return None;
    }
    if precision::untied_order(previous_weights).as_deref() != Some(previous)
        || precision::untied_order(this_weights).as_deref() != Some(this)
    {
        return None;
    }
    let mut by = BTreeSet::new();
    let pairs = precision::inversions(previous, this);
    for (a, b) in &pairs {
        let gap = previous_weights
            .get(a)?
            .checked_sub(*previous_weights.get(b)?)?;
        let count = voters
            .get(a)
            .copied()
            .unwrap_or(0)
            .saturating_add(voters.get(b).copied().unwrap_or(0));
        let explained = Sanctioned::classify(&Observation::RankInversion { gap, voters: count });
        if explained.is_empty() {
            return None;
        }
        by.extend(explained);
    }
    (!pairs.is_empty()).then(|| by.into_iter().collect())
}

/// A difference found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Which row.
    pub row: String,
    /// What differs.
    pub detail: String,
    /// The entries that explain it; empty for an unexplained difference.
    pub explained: Vec<Sanctioned>,
}

/// What a comparison found.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// The scenario.
    pub scenario: String,
    /// Rows compared.
    pub rows: usize,
    /// Differences, explained or not.
    pub findings: Vec<Finding>,
    /// How often each entry explained something.
    pub hits: BTreeMap<Sanctioned, usize>,
    /// Rows left out and why.
    pub notes: Vec<String>,
}

impl Report {
    /// The differences no entry explains.
    pub fn unexplained(&self) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.explained.is_empty())
            .collect()
    }

    fn row(&mut self) {
        self.rows += 1;
    }

    fn explain(&mut self, row: &str, detail: String, by: Vec<Sanctioned>) {
        for s in &by {
            *self.hits.entry(*s).or_insert(0) += 1;
        }
        self.findings.push(Finding {
            row: row.to_owned(),
            detail,
            explained: by,
        });
    }

    fn unexplained_difference(&mut self, row: &str, detail: String) {
        self.findings.push(Finding {
            row: row.to_owned(),
            detail,
            explained: Vec::new(),
        });
    }
}

/// Everything a comparison reads.
pub struct Pair<'a> {
    /// The scenario.
    pub scenario: &'a Scenario,
    /// The previous release's chain.
    pub pq: &'a Chain,
    /// The request that made it.
    pub plan: &'a PqPlan,
    /// This release's chain.
    pub id: &'a Run,
}

fn id_outcome(run: &Run, intent: &Intent) -> Verdict {
    run.outcomes
        .iter()
        .find(|o| o.intent == intent.index)
        .map_or(Verdict::Absent, |o| o.verdict.clone())
}

/// Signed balance adjustments (this release's unit) and the burned adjustment that the sanctioned
/// differences of one intent explain, given the two verdicts.
fn adjustments(intent: &Intent, pq: &Verdict, id: &Verdict) -> (BTreeMap<String, i128>, i128) {
    let mut by_role: BTreeMap<String, i128> = BTreeMap::new();
    let k = K as i128;
    let (pq_fee, id_fee) = (intent.pq_fee() as i128, intent.id_fee() as i128);
    let moves: Vec<(String, i128)> = match &intent.kind {
        Kind::Transfer { to } => to.iter().map(|(r, a)| (r.clone(), *a as i128)).collect(),
        _ => Vec::new(),
    };
    let moved: i128 = moves.iter().map(|(_, a)| a).sum::<i128>()
        + match &intent.kind {
            Kind::Burn { amount } => *amount as i128,
            _ => 0,
        };
    let burn_part = |fee: i128| fee * k * 9 / 10;
    let both = *pq == Verdict::Accepted && *id == Verdict::Accepted;
    let mut burned = 0i128;
    if both {
        *by_role.entry(intent.sender.clone()).or_insert(0) -= (id_fee - pq_fee) * k;
        burned += burn_part(id_fee) - burn_part(pq_fee);
    } else if *pq == Verdict::Accepted {
        // accepted before, not now: this side did not charge the fee or move the amounts
        *by_role.entry(intent.sender.clone()).or_insert(0) += (pq_fee + moved) * k;
        for (r, a) in &moves {
            *by_role.entry(r.clone()).or_insert(0) -= a * k;
        }
        burned -= burn_part(pq_fee)
            + if matches!(intent.kind, Kind::Burn { .. }) {
                moved * k
            } else {
                0
            };
    } else if *id == Verdict::Accepted {
        // accepted here only (the previous release refused it or has no such operation)
        *by_role.entry(intent.sender.clone()).or_insert(0) -= (id_fee + moved) * k;
        for (r, a) in &moves {
            *by_role.entry(r.clone()).or_insert(0) += a * k;
        }
        burned += burn_part(id_fee)
            + if matches!(intent.kind, Kind::Burn { .. }) {
                moved * k
            } else {
                0
            };
    }
    (by_role, burned)
}

/// Compare the pair.
pub fn compare(pair: &Pair<'_>) -> Res<Report> {
    let scenario = pair.scenario;
    let ladder = scenario.tier == Tier::Ladder;
    let mut report = Report {
        scenario: scenario.name.clone(),
        ..Report::default()
    };
    let txs: Vec<&Intent> = scenario
        .intents
        .iter()
        .filter(|i| i.is_transaction())
        .collect();

    // 1. Verdicts, per intent.
    let mut voted: BTreeSet<String> = BTreeSet::new();
    let mut observed: Vec<(usize, Verdict, Verdict)> = Vec::new();
    for intent in &txs {
        report.row();
        let id = id_outcome(pair.id, intent);
        if id != intent.id {
            report.unexplained_difference(
                "verdict",
                format!(
                    "intent {} ({:?}): this release answered {id:?}, the scenario expects {:?}",
                    intent.index, intent.kind, intent.id
                ),
            );
        }
        let pq = intent.pq.clone();
        let voted_before = voted.contains(&intent.sender);
        // Both sides refusing is agreement: each side's own code is pinned by the scenario file and
        // checked (the oracle checks the previous release's, the line above this one this release's),
        // and the two releases name their refusals differently.
        let both_refused = matches!((&pq, &id), (Verdict::Refused(_), Verdict::Refused(_)));
        if pq != id && !both_refused {
            let by = Sanctioned::classify(&Observation::Verdict {
                intent,
                pq: &pq,
                id: &id,
                voted_before,
            });
            if by.is_empty() {
                report.unexplained_difference(
                    "verdict",
                    format!(
                        "intent {} ({:?}): previous {pq:?}, this {id:?}",
                        intent.index, intent.kind
                    ),
                );
            } else {
                report.explain(
                    "verdict",
                    format!("intent {}: previous {pq:?}, this {id:?}", intent.index),
                    by,
                );
            }
        } else if pq == Verdict::Accepted && intent.pq_fee() != intent.id_fee() {
            let by = Sanctioned::classify(&Observation::Fee {
                intent,
                pq: intent.pq_fee(),
                id: intent.id_fee(),
            });
            if by.is_empty() {
                report.unexplained_difference(
                    "fee",
                    format!(
                        "intent {}: fees {} and {} differ with no entry",
                        intent.index,
                        intent.pq_fee(),
                        intent.id_fee()
                    ),
                );
            } else {
                report.explain(
                    "fee",
                    format!(
                        "intent {}: fee {} against {}",
                        intent.index,
                        intent.pq_fee(),
                        intent.id_fee()
                    ),
                    by,
                );
            }
        }
        if let Some(named) = intent.sanctioned.as_deref().and_then(Sanctioned::from_id) {
            let hit = report.hits.contains_key(&named);
            if !hit && (pq != id || intent.pq_fee() != intent.id_fee()) {
                report.unexplained_difference(
                    "named-entry",
                    format!(
                        "intent {} names {} and it explains nothing here",
                        intent.index,
                        named.id()
                    ),
                );
            }
        }
        if matches!(intent.kind, Kind::Vote { .. }) && pq == Verdict::Accepted {
            voted.insert(intent.sender.clone());
        }
        observed.push((intent.index, pq, id));
    }

    // The headers this release makes: 249 bytes, the producer named by a 32-byte address, no total
    // amount.
    if !pair.id.header_lengths.is_empty() {
        report.row();
        let odd = pair.id.header_lengths.iter().find(|l| **l != 249);
        match odd {
            Some(length) => report.unexplained_difference(
                "header",
                format!("a header of {length} bytes where 249 is the length"),
            ),
            None => {
                let by = Sanctioned::classify(&Observation::Header {
                    length: 249,
                    producer: 32,
                });
                report.explain(
                    "header",
                    format!(
                        "all {} headers are 249 bytes with a 32-byte producer",
                        pair.id.header_lengths.len()
                    ),
                    by,
                );
            }
        }
    }

    // 2. Balances of the scenario's accounts and the burned total, at each intent height.
    let heights: BTreeSet<u32> = txs.iter().map(|i| i.at).collect();
    let baseline_pq = pair.pq.heights.get(&pair.plan.baseline);
    let baseline_id = pair.id.chain.heights.get(&2);
    for &h in &heights {
        let (Some(pq_h), Some(id_h)) = (
            pair.pq.heights.get(&pq_height(h, ladder)),
            pair.id.chain.heights.get(&h),
        ) else {
            report
                .notes
                .push(format!("height {h}: not read on both chains"));
            continue;
        };
        let mut adjust: BTreeMap<String, i128> = BTreeMap::new();
        let mut burned_adjust = 0i128;
        for (index, pq, id) in &observed {
            let intent = &scenario.intents[*index];
            if intent.at > h {
                continue;
            }
            let (roles, burn) = adjustments(intent, pq, id);
            for (r, d) in roles {
                *adjust.entry(r).or_insert(0) += d;
            }
            burned_adjust += burn;
        }
        for role in &scenario.accounts {
            report.row();
            let (Some(pq_a), Some(id_a)) = (pq_h.accounts.get(role), id_h.accounts.get(role))
            else {
                continue;
            };
            let expected = i128::try_from(pq_a.balance.saturating_mul(K)).unwrap_or(i128::MAX)
                + adjust.get(role).copied().unwrap_or(0);
            if i128::try_from(id_a.balance).ok() != Some(expected) {
                report.unexplained_difference(
                    "balance",
                    format!("height {h}, {role}: this release holds {}, the mapped previous balance plus explained effects is {expected}", id_a.balance),
                );
            }
        }
        if let (Some(b_pq), Some(b_id), Some(pq_burn), Some(id_burn)) = (
            baseline_pq.and_then(|b| b.burned),
            baseline_id.and_then(|b| b.burned),
            pq_h.burned,
            id_h.burned,
        ) {
            report.row();
            let expected = i128::try_from((pq_burn - b_pq).saturating_mul(K)).unwrap_or(i128::MAX)
                + burned_adjust;
            let got = i128::try_from(id_burn - b_id).unwrap_or(i128::MAX);
            if got != expected {
                report.unexplained_difference(
                    "burned",
                    format!("height {h}: burned since the baseline {got}, expected {expected}"),
                );
            }
        }
    }

    // 3. Vote weights, each side against its own split of the voters' balances.
    let mut vote_heights: BTreeSet<u32> = heights.clone();
    vote_heights.extend((1..=scenario.rounds).map(mapping::round_last));
    // Heights at which a voter held more than the cap, and the order of the validators this release
    // would rank by had there been no cap (both read from the independent splits, never from the
    // weights a chain reports).
    let mut capped_at: BTreeSet<u32> = BTreeSet::new();
    let mut uncapped_order: BTreeMap<u32, Option<Vec<u32>>> = BTreeMap::new();
    // Heights at which every voter's balance here is exactly K times its balance there and both
    // chains hold the same votes, with the number of voters behind each position on the previous
    // chain: there the weights differ by the rounding residual alone.
    let mut scaled_at: BTreeMap<u32, BTreeMap<u32, u32>> = BTreeMap::new();
    for &h in &vote_heights {
        let (Some(pq_h), Some(id_h)) = (
            pair.pq.heights.get(&pq_height(h, ladder)),
            pair.id.chain.heights.get(&h),
        ) else {
            continue;
        };
        let (mut pq_voters, mut id_voters) = (
            BTreeMap::<String, Vec<(u32, u16)>>::new(),
            BTreeMap::<String, Vec<(u32, u16)>>::new(),
        );
        for (index, pq, id) in &observed {
            let intent = &scenario.intents[*index];
            if intent.at > h {
                continue;
            }
            if let Kind::Vote { votes } = &intent.kind {
                let entries: Vec<(u32, u16)> = votes
                    .iter()
                    .filter_map(|(r, p)| {
                        Some((validator_position(r)?, u16::try_from(p * 100).ok()?))
                    })
                    .collect();
                // The leftover units of the split go to the first entries in each release's vote
                // order: the previous release orders them by the text of their labels (genesis_1,
                // genesis_10, genesis_11, ...), this release by name, which is position order.
                if *pq == Verdict::Accepted {
                    let mut ordered = entries.clone();
                    ordered.sort_by_key(|(p, _)| mapping::pq_validator_label(*p));
                    pq_voters.insert(intent.sender.clone(), ordered);
                }
                if *id == Verdict::Accepted {
                    let mut ordered = entries;
                    ordered.sort_by_key(|(p, _)| *p);
                    id_voters.insert(intent.sender.clone(), ordered);
                }
            }
        }
        // A scenario account's balance, or a genesis validator's (a validator that votes is not in
        // the list of accounts).
        let balance = |h: &super::projection::Height, role: &str| {
            h.accounts.get(role).map(|a| a.balance).or_else(|| {
                validator_position(role).and_then(|p| h.validators.get(&p).map(|v| v.balance))
            })
        };
        let pq_list: Vec<Voter> = pq_voters
            .iter()
            .filter_map(|(r, e)| {
                Some(Voter {
                    balance: balance(pq_h, r)?,
                    entries: e.clone(),
                })
            })
            .collect();
        let id_list: Vec<Voter> = id_voters
            .iter()
            .filter_map(|(r, e)| {
                Some(Voter {
                    balance: balance(id_h, r)?,
                    entries: e.clone(),
                })
            })
            .collect();
        if pq_list.len() != pq_voters.len() || id_list.len() != id_voters.len() {
            // a voter is a validator or the big wallet, which the previous chain's projection does not name
            report.notes.push(format!(
                "height {h}: a voter's balance is not read on both chains; weights not recomputed"
            ));
            continue;
        }
        let cap = SUPPLY_PQ * K * 500 / 10_000;
        let (Some(pq_w), Some(id_w)) = (
            precision::weights(&pq_list, None),
            precision::weights(&id_list, Some(cap)),
        ) else {
            report
                .notes
                .push(format!("height {h}: weight arithmetic overflowed"));
            continue;
        };
        for voter in &pq_list {
            let by = Sanctioned::classify(&Observation::Holding {
                balance: voter.balance,
                supply: SUPPLY_PQ,
            });
            if !by.is_empty() {
                capped_at.insert(h);
                report.explain(
                    "weight",
                    format!(
                        "height {h}: a voter holding {} is above the cap on this release",
                        voter.balance
                    ),
                    by,
                );
            }
        }
        uncapped_order.insert(
            h,
            precision::weights(&id_list, None).and_then(|w| precision::untied_order(&w.weight)),
        );
        for p in 1..=SEATS {
            report.row();
            let observed_pq = pq_h.validators.get(&p).map(|v| v.weight);
            let observed_id = id_h.validators.get(&p).map(|v| v.weight);
            let want_pq = pq_w.weight.get(&p).copied().unwrap_or(0);
            let want_id = id_w.weight.get(&p).copied().unwrap_or(0);
            if observed_pq != Some(want_pq) {
                report.unexplained_difference("weight", format!("height {h}, position {p}: the previous chain reports {observed_pq:?}, its own split gives {want_pq}"));
            }
            if observed_id != Some(want_id) {
                report.unexplained_difference("weight", format!("height {h}, position {p}: this chain reports {observed_id:?}, its own split gives {want_id}"));
            }
        }
        let same_votes = |a: &BTreeMap<String, Vec<(u32, u16)>>,
                          b: &BTreeMap<String, Vec<(u32, u16)>>| {
            a.len() == b.len()
                && a.iter().all(|(k, v)| {
                    b.get(k).is_some_and(|w| {
                        let (mut x, mut y) = (v.clone(), w.clone());
                        x.sort_unstable();
                        y.sort_unstable();
                        x == y
                    })
                })
        };
        if same_votes(&pq_voters, &id_voters) && pq_list.iter().all(|v| v.balance <= SUPPLY_PQ / 20)
        {
            // The precision effect alone: this release's split of the mapped previous balances.
            let id_scaled: Vec<Voter> = id_voters
                .iter()
                .filter_map(|(r, e)| {
                    Some(Voter {
                        balance: balance(pq_h, r)?.checked_mul(K)?,
                        entries: e.clone(),
                    })
                })
                .collect();
            if id_scaled == id_list {
                scaled_at.insert(h, pq_w.voters.clone());
            }
            if let Some(scaled) = precision::weights(&id_scaled, Some(cap)) {
                let residual = precision::residual(&pq_w, &scaled);
                report.row();
                if !precision::within_bound(&residual, &pq_w.voters) {
                    report.unexplained_difference(
                        "residual",
                        format!("height {h}: a rounding residual above one unit per voter"),
                    );
                }
                for (p, r) in &residual {
                    let by = Sanctioned::classify(&Observation::Residual {
                        residual: *r,
                        voters: pq_w.voters.get(p).copied().unwrap_or(0),
                    });
                    if *r != 0 && !by.is_empty() {
                        for s in &by {
                            *report.hits.entry(*s).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
    }

    // 4. Statuses of the validators that resigned.
    for intent in scenario
        .intents
        .iter()
        .filter(|i| matches!(i.kind, Kind::Resign { .. }))
    {
        let Some(position) = validator_position(&intent.sender) else {
            continue;
        };
        let h = scenario.tip();
        let (Some(pq_h), Some(id_h)) = (
            pair.pq.heights.get(&pq_height(h, ladder)),
            pair.id.chain.heights.get(&h),
        ) else {
            continue;
        };
        report.row();
        let (pq_s, id_s) = (
            pq_h.validators.get(&position).map(|v| v.status.clone()),
            id_h.validators.get(&position).map(|v| v.status.clone()),
        );
        if pq_s != id_s {
            let note = matches!(pq_s, Some(Status::Unknown(_)));
            report.unexplained_difference(
                "status",
                format!(
                    "position {position}: previous {pq_s:?}, this {id_s:?}{}",
                    if note {
                        " (the previous status is not mapped)"
                    } else {
                        ""
                    }
                ),
            );
        }
    }

    // 5. Rounds.
    if ladder {
        report
            .notes
            .push("ladder tier: per-intent rows only".into());
    } else {
        let missed_rounds: BTreeSet<u32> = scenario
            .intents
            .iter()
            .filter_map(|i| match &i.kind {
                Kind::Missed { from, to, .. } => {
                    Some((mapping::round_of(*from)..=mapping::round_of(*to)).collect::<Vec<_>>())
                }
                _ => None,
            })
            .flatten()
            .collect();
        for r in 2..=scenario.rounds {
            let (Some(id_r), Some(pq_r)) = (pair.id.chain.round(r), pair.pq.round(r + 2)) else {
                report
                    .notes
                    .push(format!("round {r}: not read on both chains"));
                continue;
            };
            let Some(order) = precision::untied_order(&pq_r.weights) else {
                report.notes.push(format!("round {r}: tied snapshot weights on the previous chain; compared within each release's own model only"));
                continue;
            };
            let pq_w = Weights {
                weight: pq_r.weights.clone(),
                voters: BTreeMap::new(),
            };
            report.row();
            let mut rank_moved = false;
            if pq_r.members.as_ref() != id_r.members.as_ref() {
                // A voter above the cap carries no weight here: the ranks move. That is the entry's
                // difference when each release ranks by its own independent weights and, without
                // the cap, this release would rank as the previous one does.
                let snapshot = mapping::round_last(r - 1);
                let own_order = precision::untied_order(&id_r.weights);
                let cap_only = capped_at.contains(&snapshot)
                    && pq_r.members.as_ref() == Some(&order)
                    && own_order.is_some()
                    && id_r.members == own_order
                    && uncapped_order.get(&snapshot) == Some(&Some(order.clone()));
                if cap_only {
                    rank_moved = true;
                    report.explain(
                        "members",
                        format!("round {r}: ranks move with the weight of a voter above the cap"),
                        vec![Sanctioned::VoteWeightCapAtSnapshot],
                    );
                } else if let Some(by) = scaled_at.get(&snapshot).and_then(|voters| {
                    rank_swaps_by_rounding(
                        pq_r.members.as_deref(),
                        id_r.members.as_deref(),
                        &pq_r.weights,
                        &id_r.weights,
                        voters,
                    )
                }) {
                    rank_moved = true;
                    report.explain(
                        "members",
                        format!("round {r}: close ranks trade places by the rounding of the smaller precision"),
                        by,
                    );
                } else {
                    let same_set = pq_r
                        .members
                        .as_ref()
                        .map(|m| m.iter().collect::<BTreeSet<_>>())
                        == id_r
                            .members
                            .as_ref()
                            .map(|m| m.iter().collect::<BTreeSet<_>>());
                    // The positions that sit differently, with the weights each release gave them.
                    let moved: Vec<String> = match (&pq_r.members, &id_r.members) {
                        (Some(a), Some(b)) => a
                            .iter()
                            .zip(b.iter())
                            .filter(|(x, y)| x != y)
                            .flat_map(|(x, y)| [*x, *y])
                            .collect::<BTreeSet<u32>>()
                            .into_iter()
                            .map(|p| {
                                format!(
                                    "{p}: previous {:?} this {:?}",
                                    pq_r.weights.get(&p),
                                    id_r.weights.get(&p)
                                )
                            })
                            .collect(),
                        _ => Vec::new(),
                    };
                    report.unexplained_difference("members", format!("round {r}: rank order previous {:?}, this {:?} (same members: {same_set}, expected order {order:?}; weights of the positions that moved [{}])", pq_r.members, id_r.members, moved.join("; ")));
                }
            }
            let _ = pq_w;
            if rank_moved {
                // Rewards and donations follow the rank: compare them rank by rank, each release
                // against its own predicted order.
                let own_order = id_r.members.clone().unwrap_or_default();
                let by_rank = |order: &[u32], m: &BTreeMap<u32, u128>, scale: u128| -> Vec<u128> {
                    order
                        .iter()
                        .map(|p| m.get(p).copied().unwrap_or(0).saturating_mul(scale))
                        .collect()
                };
                for (what, pq_map, id_map) in [
                    ("rewards", &pq_r.rewards, &id_r.rewards),
                    ("donations", &pq_r.donations, &id_r.donations),
                ] {
                    report.row();
                    let a = by_rank(&order, pq_map, K);
                    let b = by_rank(&own_order, id_map, 1);
                    if a != b {
                        report.unexplained_difference(
                            what,
                            format!("round {r}: by rank previous {a:?}, this {b:?}"),
                        );
                    }
                }
                for p in 1..=SEATS {
                    report.row();
                    if pq_r.produced.get(&p).copied().unwrap_or(0)
                        != id_r.produced.get(&p).copied().unwrap_or(0)
                    {
                        report.unexplained_difference(
                            "produced",
                            format!("round {r}, position {p}: blocks produced differ"),
                        );
                    }
                }
                continue;
            }
            if missed_rounds.contains(&r) {
                report.row();
                let a: BTreeSet<u32> = pq_r.missed.keys().copied().collect();
                let b: BTreeSet<u32> = id_r.missed.keys().copied().collect();
                report.notes.push(format!(
                    "round {r}: validators that missed a slot, both sides: {a:?}"
                ));
                if a != b {
                    report.unexplained_difference(
                        "missed",
                        format!(
                            "round {r}: validators that missed a slot previous {a:?}, this {b:?}"
                        ),
                    );
                }
                continue;
            }
            for p in 1..=SEATS {
                report.row();
                let scaled =
                    |m: &BTreeMap<u32, u128>| m.get(&p).copied().unwrap_or(0).saturating_mul(K);
                if scaled(&pq_r.rewards) != id_r.rewards.get(&p).copied().unwrap_or(0) {
                    report.unexplained_difference(
                        "rewards",
                        format!(
                            "round {r}, position {p}: previous {:?}, this {:?}",
                            pq_r.rewards.get(&p),
                            id_r.rewards.get(&p)
                        ),
                    );
                }
                if scaled(&pq_r.donations) != id_r.donations.get(&p).copied().unwrap_or(0) {
                    report.unexplained_difference(
                        "donations",
                        format!(
                            "round {r}, position {p}: previous {:?}, this {:?}",
                            pq_r.donations.get(&p),
                            id_r.donations.get(&p)
                        ),
                    );
                }
                if pq_r.produced.get(&p).copied().unwrap_or(0)
                    != id_r.produced.get(&p).copied().unwrap_or(0)
                {
                    report.unexplained_difference(
                        "produced",
                        format!(
                            "round {r}, position {p}: previous {:?}, this {:?}",
                            pq_r.produced.get(&p),
                            id_r.produced.get(&p)
                        ),
                    );
                }
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent(json: serde_json::Value) -> Intent {
        Scenario::from_value(&serde_json::json!({
            "format": "heartwood-n1-scenario/1", "name": "t", "seed": "s", "rounds": 3, "tier": "rounds",
            "accounts": ["a1", "a2"], "intents": [json],
        }))
        .unwrap()
        .intents
        .remove(0)
    }

    #[test]
    fn a_transfer_accepted_on_both_with_the_same_fee_explains_nothing() {
        let i = intent(
            serde_json::json!({"at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "100"]]}),
        );
        let (roles, burn) = adjustments(&i, &Verdict::Accepted, &Verdict::Accepted);
        assert!(roles.values().all(|v| *v == 0) && burn == 0);
    }

    #[test]
    fn a_higher_fee_here_costs_the_sender_the_difference_and_burns_nine_tenths_of_it() {
        let i = intent(
            serde_json::json!({"at": 3, "kind": "register", "sender": "a1", "name": "newvalidator"}),
        );
        let (roles, burn) = adjustments(&i, &Verdict::Accepted, &Verdict::Accepted);
        let diff = (25_100_000_000i128 - 8_000_000_000) * K as i128;
        assert_eq!(roles["a1"], -diff);
        assert_eq!(burn, diff * 9 / 10);
    }

    #[test]
    fn an_operation_only_this_release_has_costs_its_fee_and_burns_nine_tenths() {
        let i = intent(
            serde_json::json!({"at": 3, "kind": "name_register", "sender": "a1", "name": "alice"}),
        );
        let (roles, burn) = adjustments(&i, &Verdict::Absent, &Verdict::Accepted);
        assert_eq!(roles["a1"], -(13_000_000_000i128 * K as i128));
        assert_eq!(burn, 13_000_000_000i128 * K as i128 * 9 / 10);
    }

    #[test]
    fn a_vote_the_previous_release_took_and_this_one_refused_keeps_the_fee_on_this_side() {
        let i = intent(
            serde_json::json!({"at": 3, "kind": "vote", "sender": "a1", "votes": [["v1", 50], ["v2", 50]]}),
        );
        let (roles, burn) = adjustments(
            &i,
            &Verdict::Accepted,
            &Verdict::Refused("count_out_of_range".into()),
        );
        assert_eq!(roles["a1"], 9_000_000i128 * K as i128);
        assert_eq!(burn, -(9_000_000i128 * K as i128 * 9 / 10));
    }

    // The comparison must report a difference that no entry explains. The fixture is a pair of
    // chains that agree on one transfer; each test below changes one row and expects exactly the
    // unexplained finding of that row.

    use super::super::projection::{Account, Height, Round, Validator};
    use crate::lockstep::id::IntentOutcome;

    struct Fixture {
        scenario: Scenario,
        pq: Chain,
        plan: PqPlan,
        id: Run,
    }

    fn validators(weight_of_first: u128) -> BTreeMap<u32, Validator> {
        (1..=SEATS)
            .map(|p| {
                (
                    p,
                    Validator {
                        weight: if p == 1 { weight_of_first } else { 0 },
                        rank: None,
                        status: Status::Active,
                        produced: 0,
                        balance: 0,
                    },
                )
            })
            .collect()
    }

    fn height(number: u32, balance_a1: u128, burned: u128, first_weight: u128) -> Height {
        Height {
            height: number,
            validators: validators(first_weight),
            accounts: BTreeMap::from([
                (
                    "a1".to_owned(),
                    Account {
                        balance: balance_a1,
                        nonce: 1,
                    },
                ),
                (
                    "a2".to_owned(),
                    Account {
                        balance: 7,
                        nonce: 0,
                    },
                ),
            ]),
            burned: Some(burned),
            ..Height::default()
        }
    }

    fn round(number: u32, members: Vec<u32>) -> Round {
        Round {
            round: number,
            weights: BTreeMap::from([(1, 30), (2, 20)]),
            members: Some(members),
            ..Round::default()
        }
    }

    /// One transfer at height 3 with equal fees on both sides, two rounds read on both chains.
    fn fixture() -> Fixture {
        let scenario = Scenario::from_value(&serde_json::json!({
            "format": "heartwood-n1-scenario/1", "name": "t", "seed": "s", "rounds": 3,
            "tier": "rounds", "accounts": ["a1", "a2"],
            "intents": [{"at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "100"]],
                         "fee": "5000000"}],
        }))
        .unwrap();
        let baseline = pq_height(2, false);
        let mut pq = Chain::default();
        pq.heights.insert(baseline, height(baseline, 1_000, 0, 0));
        pq.heights.insert(
            pq_height(3, false),
            height(pq_height(3, false), 1_000, 4_500_000, 0),
        );
        pq.rounds.push(round(4, vec![1, 2]));
        let mut chain = Chain::default();
        chain.heights.insert(2, height(2, 1_000 * K, 0, 0));
        chain
            .heights
            .insert(3, height(3, 1_000 * K, 4_500_000 * K, 0));
        chain.rounds.push(round(2, vec![1, 2]));
        for h in chain.heights.values_mut() {
            // The other account holds 7 in the previous unit, 7 × K in this one.
            h.accounts.get_mut("a2").unwrap().balance = 7 * K;
        }
        Fixture {
            scenario,
            pq,
            plan: PqPlan {
                args: serde_json::json!({}),
                baseline,
                dumps: Vec::new(),
                skipped: Vec::new(),
            },
            id: Run {
                chain,
                outcomes: vec![IntentOutcome {
                    intent: 0,
                    height: 3,
                    verdict: Verdict::Accepted,
                }],
                blocks: Vec::new(),
                engines: Vec::new(),
                funded: BTreeMap::new(),
                header_lengths: vec![249, 249],
            },
        }
    }

    /// The rows of the unexplained differences of `fixture`.
    fn unexplained_rows(f: &Fixture) -> Vec<String> {
        let report = compare(&Pair {
            scenario: &f.scenario,
            pq: &f.pq,
            plan: &f.plan,
            id: &f.id,
        })
        .unwrap();
        report.unexplained().iter().map(|x| x.row.clone()).collect()
    }

    #[test]
    fn two_chains_that_agree_have_no_unexplained_difference() {
        assert_eq!(unexplained_rows(&fixture()), Vec::<String>::new());
    }

    #[test]
    fn a_verdict_that_differs_from_the_scenario_is_unexplained() {
        let mut f = fixture();
        f.id.outcomes[0].verdict = Verdict::Refused("bad_nonce".into());
        assert!(unexplained_rows(&f).contains(&"verdict".to_owned()));
    }

    #[test]
    fn a_fee_that_differs_with_no_entry_is_unexplained() {
        let mut f = fixture();
        f.scenario.intents[0].fee_id = Some(5_000_010);
        assert!(unexplained_rows(&f).contains(&"fee".to_owned()));
    }

    #[test]
    fn a_balance_that_is_off_by_one_unit_is_unexplained() {
        let mut f = fixture();
        f.id.chain
            .heights
            .get_mut(&3)
            .unwrap()
            .accounts
            .get_mut("a1")
            .unwrap()
            .balance += 1;
        assert_eq!(unexplained_rows(&f), ["balance"]);
    }

    #[test]
    fn a_burned_total_that_is_off_is_unexplained() {
        let mut f = fixture();
        f.id.chain.heights.get_mut(&3).unwrap().burned = Some(4_500_000 * K + 1);
        assert_eq!(unexplained_rows(&f), ["burned"]);
    }

    #[test]
    fn a_vote_weight_that_is_not_the_split_of_the_balances_is_unexplained() {
        let mut f = fixture();
        f.id.chain
            .heights
            .get_mut(&3)
            .unwrap()
            .validators
            .get_mut(&1)
            .unwrap()
            .weight = 5;
        assert_eq!(unexplained_rows(&f), ["weight"]);
    }

    #[test]
    fn a_rank_order_that_differs_with_no_entry_is_unexplained() {
        let mut f = fixture();
        f.id.chain.rounds[0].members = Some(vec![2, 1]);
        assert_eq!(unexplained_rows(&f), ["members"]);
    }

    #[test]
    fn a_header_of_another_length_is_unexplained() {
        let mut f = fixture();
        f.id.header_lengths = vec![249, 250];
        assert_eq!(unexplained_rows(&f), ["header"]);
    }

    /// The measured pair (positions 33 and 5, four voters each) among two others.
    struct SwapCase {
        previous: Vec<u32>,
        this: Vec<u32>,
        before: BTreeMap<u32, u128>,
        after: BTreeMap<u32, u128>,
        voters: BTreeMap<u32, u32>,
    }

    fn swap_case() -> SwapCase {
        SwapCase {
            previous: vec![38, 33, 5, 45],
            this: vec![38, 5, 33, 45],
            before: BTreeMap::from([
                (38, 450_746_600_000),
                (33, 450_746_583_910),
                (5, 450_746_583_908),
                (45, 450_746_500_000),
            ]),
            after: BTreeMap::from([
                (38, 4_507_466_000_000_000_000_000),
                (33, 4_507_465_839_095_500_000_000),
                (5, 4_507_465_839_102_000_000_000),
                (45, 4_507_465_000_000_000_000_000),
            ]),
            voters: BTreeMap::from([(38, 4), (33, 4), (5, 4), (45, 4)]),
        }
    }

    #[test]
    fn two_close_ranks_that_trade_places_by_rounding_are_explained_by_the_residual_entry() {
        let SwapCase {
            previous,
            this,
            before,
            after,
            voters,
        } = swap_case();
        assert_eq!(
            rank_swaps_by_rounding(Some(&previous), Some(&this), &before, &after, &voters),
            Some(vec![Sanctioned::VoteRoundingResidual])
        );
    }

    #[test]
    fn a_swap_of_ranks_further_apart_than_the_voters_is_not_explained() {
        let SwapCase {
            previous,
            this,
            mut before,
            after,
            voters,
        } = swap_case();
        // Eight voters behind the pair: a gap of 8 units cannot be rounding.
        before.insert(33, 450_746_583_916);
        assert_eq!(
            rank_swaps_by_rounding(Some(&previous), Some(&this), &before, &after, &voters),
            None
        );
    }

    #[test]
    fn a_swap_is_not_explained_when_either_order_is_not_the_order_of_its_own_weights() {
        let SwapCase {
            previous,
            this,
            before,
            after,
            voters,
        } = swap_case();
        // This release's order is not the order of its weights: a mistake of its own.
        let mut wrong = after.clone();
        wrong.insert(33, 4_507_465_839_102_500_000_000);
        assert_eq!(
            rank_swaps_by_rounding(Some(&previous), Some(&this), &before, &wrong, &voters),
            None
        );
        // The previous order is not the order of its weights.
        let mut wrong = before.clone();
        wrong.insert(5, 450_746_583_912);
        assert_eq!(
            rank_swaps_by_rounding(Some(&previous), Some(&this), &wrong, &after, &voters),
            None
        );
    }

    #[test]
    fn a_swap_with_another_member_set_or_a_tie_or_no_voters_is_not_explained() {
        let SwapCase {
            previous,
            this,
            before,
            after,
            voters,
        } = swap_case();
        assert_eq!(
            rank_swaps_by_rounding(
                Some(&previous),
                Some(&[38, 5, 33, 46]),
                &before,
                &after,
                &voters
            ),
            None
        );
        let mut tied = after.clone();
        tied.insert(33, 4_507_465_839_102_000_000_000);
        assert_eq!(
            rank_swaps_by_rounding(Some(&previous), Some(&this), &before, &tied, &voters),
            None
        );
        assert_eq!(
            rank_swaps_by_rounding(
                Some(&previous),
                Some(&this),
                &before,
                &after,
                &BTreeMap::new()
            ),
            None
        );
        assert_eq!(
            rank_swaps_by_rounding(None, Some(&this), &before, &after, &voters),
            None
        );
        // The same order on both sides is no swap to explain.
        assert_eq!(
            rank_swaps_by_rounding(Some(&previous), Some(&previous), &before, &before, &voters),
            None
        );
    }
}
