//! The vote split of both releases and the rounding residual of the larger precision
//! (plan 6.5, "Precision-aware vote projection").
//!
//! Both releases split a voter's balance over the entries of the vote by the same inherited rule:
//! each entry takes the floor of `balance * basis_points / 10_000`, and the leftover units go one
//! each to the first entries in the release's vote order. The previous release applies it to
//! balances of 8 decimals, this one to balances of 18. Since `K = 10^10` is a multiple of 10,000, a
//! balance `K * B` splits with no leftover on this side, while `B` may leave up to one unit per
//! entry on the other. The sums are computed here from balances and votes alone, never from the
//! weights a chain reports.

use std::collections::BTreeMap;

use super::mapping::K;

/// One voter: a balance in the chain's own unit and the vote as (validator position, basis points)
/// in the order of the release's vote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Voter {
    /// The voter's ROOT balance.
    pub balance: u128,
    /// The entries.
    pub entries: Vec<(u32, u16)>,
}

/// The shares of `balance` over `basis_points`: floors, then the leftover one unit each to the
/// first entries. `None` when the arithmetic would overflow (no balance here comes near).
pub fn split(balance: u128, basis_points: &[u16]) -> Option<Vec<u128>> {
    let mut shares: Vec<u128> = basis_points
        .iter()
        .map(|bp| balance.checked_mul(u128::from(*bp)).map(|p| p / 10_000))
        .collect::<Option<_>>()?;
    let given: u128 = shares.iter().sum();
    let leftover = balance.checked_sub(given)?;
    if basis_points.iter().map(|b| u128::from(*b)).sum::<u128>() == 10_000 {
        // With the entries adding to 10,000 the leftover is below the number of entries.
        for share in shares.iter_mut().take(usize::try_from(leftover).ok()?) {
            *share += 1;
        }
    }
    Some(shares)
}

/// The weight of each validator position and the number of voters that give it a share.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Weights {
    /// The weight per position.
    pub weight: BTreeMap<u32, u128>,
    /// The voters that contribute to each position.
    pub voters: BTreeMap<u32, u32>,
}

/// The weights `voters` give, in the voters' own unit. A voter above `cap` carries no weight
/// (`None` for the previous release, which has no cap).
pub fn weights(voters: &[Voter], cap: Option<u128>) -> Option<Weights> {
    let mut out = Weights::default();
    for voter in voters {
        if cap.is_some_and(|c| voter.balance > c) {
            continue;
        }
        let bps: Vec<u16> = voter.entries.iter().map(|(_, bp)| *bp).collect();
        let shares = split(voter.balance, &bps)?;
        for ((position, _), share) in voter.entries.iter().zip(shares) {
            *out.weight.entry(*position).or_insert(0) += share;
            *out.voters.entry(*position).or_insert(0) += 1;
        }
    }
    Some(out)
}

/// The exact residual per position: this release's weights (from its balances `id`) less `K` times
/// the previous release's (from its balances `pq`). The two voter lists must describe the same
/// votes; they differ in the balances only.
pub fn residual(pq: &Weights, id: &Weights) -> BTreeMap<u32, i128> {
    let mut out = BTreeMap::new();
    let positions: std::collections::BTreeSet<u32> =
        pq.weight.keys().chain(id.weight.keys()).copied().collect();
    for p in positions {
        let a = i128::try_from(id.weight.get(&p).copied().unwrap_or(0)).unwrap_or(i128::MAX);
        let b = i128::try_from(pq.weight.get(&p).copied().unwrap_or(0).saturating_mul(K))
            .unwrap_or(i128::MAX);
        out.insert(p, a - b);
    }
    out
}

/// Whether every residual is within the bound of its position: each voter's share differs by less
/// than `K`, so a position with `n` voters differs by less than `n * K`.
pub fn within_bound(residual: &BTreeMap<u32, i128>, voters: &BTreeMap<u32, u32>) -> bool {
    residual.iter().all(|(p, r)| {
        let n = i128::from(voters.get(p).copied().unwrap_or(0));
        r.abs() < n.max(1) * i128::try_from(K).unwrap_or(i128::MAX)
    })
}

/// The positions ordered by weight, heaviest first; `None` when two weights are equal (a tie that
/// the releases break by addresses, which differ).
pub fn untied_order(weight: &BTreeMap<u32, u128>) -> Option<Vec<u32>> {
    let mut ordered: Vec<(u32, u128)> = weight.iter().map(|(p, w)| (*p, *w)).collect();
    ordered.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    if ordered.windows(2).any(|w| w[0].1 == w[1].1) {
        return None;
    }
    Some(ordered.into_iter().map(|(p, _)| p).collect())
}

/// The pairs `(a, b)` that `previous` ranks `a` before `b` and `this` ranks `b` before `a`
/// (positions listed in both orders only).
pub fn inversions(previous: &[u32], this: &[u32]) -> Vec<(u32, u32)> {
    let place = |order: &[u32], p: u32| order.iter().position(|q| *q == p);
    let mut out = Vec::new();
    for (i, a) in previous.iter().enumerate() {
        for b in &previous[i + 1..] {
            if let (Some(x), Some(y)) = (place(this, *a), place(this, *b))
                && x > y
            {
                out.push((*a, *b));
            }
        }
    }
    out
}

/// Whether two positions can swap places by rounding alone: the previous release's weights differ
/// by no more than the number of voters of both (one unit each, in its unit).
pub fn swap_possible(pq: &Weights, a: u32, b: u32) -> bool {
    let wa = pq.weight.get(&a).copied().unwrap_or(0);
    let wb = pq.weight.get(&b).copied().unwrap_or(0);
    let n = u128::from(pq.voters.get(&a).copied().unwrap_or(0))
        + u128::from(pq.voters.get(&b).copied().unwrap_or(0));
    wa.abs_diff(wb) <= n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_split_gives_floors_then_the_leftover_to_the_first_entries() {
        // 100,000,001 over 20 entries of 500 basis points: 5,000,000 each and 1 left for the first.
        let bps = [500u16; 20];
        let shares = split(100_000_001, &bps).unwrap();
        assert_eq!(shares.iter().sum::<u128>(), 100_000_001);
        assert_eq!(shares[0], 5_000_001);
        assert!(shares[1..].iter().all(|s| *s == 5_000_000));
        // Three entries of 3,333, 3,333 and 3,334: 10,000 units split 3,333 3,333 3,334, no leftover.
        assert_eq!(
            split(10_000, &[3_333, 3_333, 3_334]).unwrap(),
            [3_333, 3_333, 3_334]
        );
        // 7 units over 6,000 and 4,000: floors 4 and 2, one left for the first entry.
        assert_eq!(split(7, &[6_000, 4_000]).unwrap(), [5, 2]);
    }

    #[test]
    fn a_balance_scaled_by_k_leaves_nothing_over_so_the_residual_is_the_previous_releases_leftover()
    {
        let entries: Vec<(u32, u16)> = (1..=20).map(|p| (p, 500)).collect();
        let pq_voter = Voter {
            balance: 100_000_001,
            entries: entries.clone(),
        };
        let id_voter = Voter {
            balance: 100_000_001 * K,
            entries,
        };
        let pq = weights(&[pq_voter], None).unwrap();
        let id = weights(&[id_voter], None).unwrap();
        let r = residual(&pq, &id);
        // The previous release gave the leftover unit to position 1: ID is 0.95 K below K times it,
        // and every other position is 0.05 K above K times its share.
        let k = K as i128;
        assert_eq!(r[&1], -(k * 19 / 20));
        assert!((2..=20).all(|p| r[&p] == k / 20));
        assert_eq!(
            r.values().sum::<i128>(),
            0,
            "the shares of both add to the balance"
        );
        assert!(within_bound(&r, &pq.voters));
    }

    #[test]
    fn the_cap_removes_a_voter_and_a_tie_has_no_order() {
        let voters = [
            Voter {
                balance: 1_000,
                entries: vec![(1, 10_000)],
            },
            Voter {
                balance: 9_000_000,
                entries: vec![(2, 10_000)],
            },
        ];
        let capped = weights(&voters, Some(5_000_000)).unwrap();
        assert_eq!(capped.weight.get(&2), None);
        assert_eq!(capped.weight[&1], 1_000);
        assert_eq!(
            untied_order(&BTreeMap::from([(1, 5), (2, 9), (3, 1)])),
            Some(vec![2, 1, 3])
        );
        assert_eq!(untied_order(&BTreeMap::from([(1, 5), (2, 5)])), None);
    }

    #[test]
    fn inversions_name_the_pairs_the_two_orders_place_differently() {
        assert!(inversions(&[1, 2, 3], &[1, 2, 3]).is_empty());
        assert_eq!(inversions(&[1, 2, 3], &[1, 3, 2]), [(2, 3)]);
        assert_eq!(inversions(&[1, 2, 3], &[3, 2, 1]), [(1, 2), (1, 3), (2, 3)]);
        // A position missing from one order has no place to compare.
        assert!(inversions(&[1, 2, 3], &[1, 3]).is_empty());
    }

    #[test]
    fn two_positions_can_swap_by_rounding_only_when_their_weights_are_within_the_voter_count() {
        let mut w = Weights::default();
        w.weight.extend([(1, 100), (2, 102), (3, 200)]);
        w.voters.extend([(1, 2), (2, 3), (3, 1)]);
        assert!(swap_possible(&w, 1, 2));
        assert!(!swap_possible(&w, 1, 3));
    }
}
