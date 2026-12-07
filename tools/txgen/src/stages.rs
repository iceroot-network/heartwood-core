//! The last three stages the live runs call: `wide`, `weight` and `offline-vote`. Like the edge
//! stages they are made from the seed alone, as phases of an [`Edge`], and every refused
//! transaction is a valid, correctly signed transaction that the node's policy turns away.
//!
//! - `wide` (S-ID-L02): a transfer to one recipient and a transfer to the most recipients a
//!   transfer holds, each with a memo, from the first payer. Confirmed.
//! - `weight` (S-ID-L05): `--phase above` pays the first payer more than the supply threshold of
//!   the vote weight rule from the first genesis account and has the payer vote for the first
//!   genesis validators; `--phase below` sends the same amount away again. Both are confirmed.
//! - `offline-vote` (S-ID-L13): the stage funds its own voter and candidate (the scenario has no
//!   `fund` step), registers the candidate as a validator that no node attests, then votes for
//!   the candidate (the pool refuses it, `validator_offline`) and for the first genesis
//!   validators (admitted).

use heartwood_crypto::transactions::UnsignedTransaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::{Address, Amount};

use crate::devnet::Devnet;
use crate::edge::{Edge, confirmed, refused, registration};
use crate::keys::Wallet;
use crate::make::{Maker, built};
use crate::plan::{Cast, FUND_ROOT, Plan, alone, root, vote_entries};
use crate::rng::Rng;
use crate::{Error, Result};

/// The recipients of the widest transfer: the most a `TRANSFER` holds (`operations.md`, 7.4).
pub const WIDE_RECIPIENTS: usize = 256;

/// The longest memo (`operations.md`, section 2).
pub const MEMO_BYTES: usize = 255;

/// What `weight --phase above` pays over the threshold of the vote weight rule, in ROOT: a
/// margin far above what the supply counters move in a run (rewards issue and burns retire a few
/// hundred ROOT a round), so the payer is over the threshold at every snapshot of the run.
pub const WEIGHT_MARGIN_ROOT: u64 = 10_000;

/// Which half of the `weight` stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeightPhase {
    /// Pay the voter over the threshold and have it vote.
    Above,
    /// Send the payment away: the voter is under the threshold again.
    Below,
}

fn payer(cast: &Cast) -> Result<&Wallet> {
    cast.payers
        .first()
        .ok_or_else(|| Error("the cast has four payers".to_owned()))
}

pub(crate) fn source(dev: &Devnet) -> Result<&Wallet> {
    dev.accounts
        .first()
        .ok_or_else(|| Error("the devnet has no genesis account".to_owned()))
}

/// A recipient nobody holds, drawn from the seed.
fn recipient(rng: &mut Rng) -> Address {
    let mut bytes = [0_u8; 32];
    for chunk in bytes.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_be_bytes());
    }
    Address::from_bytes(bytes)
}

/// `wide`: from the first payer, a transfer to one recipient with a short memo, then a transfer
/// to [`WIDE_RECIPIENTS`] distinct recipients with a memo of [`MEMO_BYTES`] bytes. One confirmed
/// phase.
pub fn wide(dev: &Devnet, cast: &Cast, seed: &str, tip: u32) -> Result<Edge> {
    let height = tip.saturating_add(1);
    let maker = Maker::new(&dev.scope, dev.params(height), height);
    let mut plan = Plan::new(&maker);
    let from = payer(cast)?;
    let mut rng = Rng::new(seed, "wide");
    let short = format!("wide one {}", rng.letters(8));
    let long = rng.letters(MEMO_BYTES);
    let one = [(recipient(&mut rng), root(rng.between(1, 5)))];
    let many: Vec<(Address, Amount)> = (0..WIDE_RECIPIENTS)
        .map(|_| (recipient(&mut rng), root(rng.between(1, 3))))
        .collect();
    let items = vec![
        plan.transfer(from, &alone(from), &one, Some(&short))?,
        plan.transfer(from, &alone(from), &many, Some(&long))?,
    ];
    Ok(Edge {
        name: "wide",
        assumes: Vec::new(),
        phases: vec![confirmed("wide", items)],
    })
}

/// The supply threshold of the vote weight rule at the genesis supply, in base units
/// (`votes.md`, section 3).
pub fn genesis_threshold(dev: &Devnet, height: u32) -> Result<u128> {
    let basis_points = dev
        .params(height)
        .supply_threshold_basis_points
        .ok_or_else(|| Error("the milestone sets no supply threshold".to_owned()))?;
    // The product of a supply of 10^26 and 10,000 fits a u128; a larger one is refused.
    dev.genesis_supply
        .checked_mul(u128::from(basis_points))
        .map(|product| product / 10_000)
        .ok_or_else(|| Error("the genesis supply times the threshold overflows".to_owned()))
}

/// A vote of exactly the names of `pool`, as (name, basis points): every entry between 1 and the
/// cap, summing to 10,000.
fn vote_over(rng: &mut Rng, pool: &[String], cap: u16) -> Result<Vec<(String, u16)>> {
    let entries = vote_entries(rng, pool, pool.len(), cap);
    let sum: u32 = entries.iter().map(|(_, points)| u32::from(*points)).sum();
    if entries.len() != pool.len() || sum != 10_000 {
        return Err(Error(format!(
            "no vote of {} entries of at most {cap} basis points sums to 10,000",
            pool.len()
        )));
    }
    Ok(entries)
}

fn pairs(entries: &[(String, u16)]) -> Vec<(&str, u16)> {
    entries.iter().map(|(n, bp)| (n.as_str(), *bp)).collect()
}

/// The names of the first `count` genesis validators.
pub(crate) fn first_validators(dev: &Devnet, count: usize) -> Result<Vec<String>> {
    if dev.validators.len() < count {
        return Err(Error(format!(
            "the devnet has {} genesis validators, a vote of {count} entries needs that many",
            dev.validators.len()
        )));
    }
    Ok(dev.validators.iter().take(count).cloned().collect())
}

/// `weight`: the first payer, funded by `fund` with the same seed, is paid over the threshold and
/// votes for the first genesis validators (`Above`), and later sends the payment away (`Below`).
/// `source_nonce` is the pool nonce of the first genesis account, which pays; `Below` needs the
/// payer at nonce 1, the nonce of its vote.
pub fn weight(
    dev: &Devnet,
    cast: &Cast,
    seed: &str,
    tip: u32,
    source_nonce: u64,
    phase: WeightPhase,
) -> Result<Edge> {
    let height = tip.saturating_add(1);
    let params = dev.params(height);
    let maker = Maker::new(&dev.scope, params, height);
    let mut plan = Plan::new(&maker);
    let voter = payer(cast)?;
    let paid = Amount::new(
        genesis_threshold(dev, height)?
            .checked_add(u128::from(WEIGHT_MARGIN_ROOT) * crate::plan::ONE_ROOT)
            .ok_or_else(|| Error("the payment overflows".to_owned()))?,
    );
    match phase {
        WeightPhase::Above => {
            let limits = params
                .vote
                .ok_or_else(|| Error("the milestone sets no vote limits".to_owned()))?;
            let names = first_validators(dev, usize::from(limits.min_entries))?;
            let mut rng = Rng::new(seed, "weight");
            let entries = vote_over(&mut rng, &names, limits.max_basis_points_per_validator)?;
            let refs = pairs(&entries);
            let from = source(dev)?;
            plan.nonces.0.push((from.address, source_nonce));
            let items = vec![
                plan.transfer(from, &alone(from), &[(voter.address, paid)], None)?,
                plan.item(voter, &alone(voter), &|b| built(b.builder.vote(&refs)))?,
            ];
            Ok(Edge {
                name: "weight",
                assumes: Vec::new(),
                phases: vec![confirmed("weight-above", items)],
            })
        }
        WeightPhase::Below => {
            plan.nonces.0.push((voter.address, 1));
            let items = vec![plan.transfer(voter, &alone(voter), &[(cast.fresh, paid)], None)?];
            Ok(Edge {
                name: "weight",
                assumes: vec![(voter.address, 1)],
                phases: vec![confirmed("weight-below", items)],
            })
        }
    }
}

/// The refusal the node answers a vote for a validator no attestation shows online: the pool's
/// reason for `ERR_OFFLINE`.
pub const OFFLINE_REFUSAL: &str = "validator_offline";

/// `offline-vote`: the first genesis account funds the first payer (the voter) and the first
/// candidate; the candidate registers; the voter votes for the candidate and the first genesis
/// validators after it (refused, `validator_offline`); the voter votes for the first genesis
/// validators (admitted). `source_nonce` is the pool nonce of the first genesis account.
pub fn offline_vote(
    dev: &Devnet,
    cast: &Cast,
    seed: &str,
    tip: u32,
    source_nonce: u64,
) -> Result<Edge> {
    let height = tip.saturating_add(1);
    let params = dev.params(height);
    let maker = Maker::new(&dev.scope, params, height);
    let mut plan = Plan::new(&maker);
    let limits = params
        .vote
        .ok_or_else(|| Error("the milestone sets no vote limits".to_owned()))?;
    let count = usize::from(limits.min_entries);
    let cap = limits.max_basis_points_per_validator;
    let voter = payer(cast)?;
    let candidate = cast
        .candidates
        .first()
        .ok_or_else(|| Error("the cast has three validator candidates".to_owned()))?;
    let from = source(dev)?;
    let genesis = first_validators(dev, count)?;
    // The refused vote names the candidate and the first genesis validators but the last; the
    // admitted vote names the first genesis validators only.
    let mut with_candidate: Vec<String> = genesis.iter().take(count - 1).cloned().collect();
    with_candidate.push(candidate.name.clone());
    let mut rng = Rng::new(seed, "offline-vote");
    let unattested = vote_over(&mut rng, &with_candidate, cap)?;
    let attested = vote_over(&mut rng, &genesis, cap)?;
    let (unattested_refs, attested_refs) = (pairs(&unattested), pairs(&attested));

    plan.nonces.0.push((from.address, source_nonce));
    let pay = [
        (voter.address, Amount::new(FUND_ROOT)),
        (candidate.account.address, Amount::new(FUND_ROOT)),
    ];
    let funding = vec![plan.transfer(from, &alone(from), &pay, None)?];
    let registered = vec![
        plan.item(&candidate.account, &alone(&candidate.account), &|b| {
            registration(b, &candidate.name, &candidate.consensus, &candidate.node)
        })?,
    ];
    let refusals = vec![plan.refused(voter, &alone(voter), OFFLINE_REFUSAL, &|b| {
        vote(b, &unattested_refs)
    })?];
    let admitted = vec![plan.item(voter, &alone(voter), &|b| vote(b, &attested_refs))?];
    Ok(Edge {
        name: "offline-vote",
        assumes: Vec::new(),
        phases: vec![
            confirmed("offline-vote-fund", funding),
            confirmed("offline-vote-register", registered),
            refused("offline-vote-refused", refusals),
            confirmed("offline-vote", admitted),
        ],
    })
}

fn vote(
    b: &crate::make::Body<'_>,
    entries: &[(&str, u16)],
) -> Result<UnsignedTransaction<Operation>> {
    built(b.builder.vote(entries))
}
