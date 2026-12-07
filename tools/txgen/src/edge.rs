//! The edge stages the live runs call: `burn-edge`, `names-edge`, `registration-edge` and
//! `votes-edge`. Each is a short sequence of phases made from the seed alone. A confirmed phase
//! is posted whole and confirmed before the next starts; a refused phase is posted one
//! transaction at a time and the node's refusal is compared with the one the transaction expects.
//!
//! Every refused transaction is a well-formed, correctly signed transaction that breaks one rule
//! of the state (a burn below the minimum, an identical vote, a name that is reserved); none holds
//! an altered byte. A refused transaction takes the nonce its sender's next transaction would
//! take and is never applied, so it moves no account. Each stage acts as the cast of its seed
//! after a `fund` with the same seed, and is run once per seed.
//!
//! Of these four stages only `registration-edge` registers a validator (`offline-vote`, in
//! `stages`, registers one too, for the scenario that checks it). The other stages that need a
//! validator use the account of a genesis validator, whose keys the devnet's wallets file holds:
//! a scenario reads the validators the generator posted by their number, and a registration
//! posted by an earlier stage would move that number.

use heartwood_crypto::transactions::UnsignedTransaction;
use heartwood_crypto::transactions::types::{Operation, ResignKind};
use heartwood_crypto::validation::names::{NameError, NameRules, check_name};
use heartwood_primitives::{Address, Amount, KeyRole};

use crate::devnet::{Devnet, GENESIS_VALIDATOR_NONCE};
use crate::keys::Wallet;
use crate::make::{Body, Maker, built};
use crate::plan::{CLAIM_BLOCKS, Cast, Plan, Stage, alone, vote_entries};
use crate::rng::Rng;
use crate::{Error, Result, fail};

/// A reserved name (`names.md`, section 3): refused by `NAME_REGISTER` as `name_reserved`.
pub const RESERVED_NAME: &str = "admin";

/// A name that holds a root of the banned list of version 1 (`names.md`, section 8): refused by
/// `NAME_REGISTER` as `name_banned`.
pub const BANNED_NAME: &str = "xscammerx";

/// One phase of an edge stage.
pub enum Phase {
    /// Transactions the node admits: posted whole, then confirmed.
    Confirmed(Stage),
    /// Transactions the node refuses, each with the code it expects: posted one at a time,
    /// after every earlier phase is confirmed.
    Refused(Stage),
    /// Transactions the node admits to its pool, posted whole and not awaited: the pool cases of
    /// the swaps, where what is pending is the thing shown. A refusal is an error.
    Pending(Stage),
    /// Transactions already posted by an earlier [`Phase::Pending`]: wait, at most this many
    /// polls, until every sender has reached the nonce of its transaction in the stage.
    Await(Stage, u32),
}

impl Phase {
    /// The phase's transactions.
    pub fn stage(&self) -> &Stage {
        match self {
            Phase::Confirmed(stage)
            | Phase::Refused(stage)
            | Phase::Pending(stage)
            | Phase::Await(stage, _) => stage,
        }
    }

    /// Whether the phase posts its transactions (an awaited phase posted them before).
    pub fn posts(&self) -> bool {
        !matches!(self, Phase::Await(..))
    }
}

/// The phases of one edge stage, in the order they run.
pub struct Edge {
    /// The stage's name, as the scenarios call it.
    pub name: &'static str,
    /// The accounts the plan assumes, with the confirmed nonce each must have when the stage
    /// starts (the genesis validators' accounts, which the cast does not make).
    pub assumes: Vec<(Address, u64)>,
    /// The phases.
    pub phases: Vec<Phase>,
}

pub(crate) fn confirmed(name: &'static str, items: Vec<crate::plan::Planned>) -> Phase {
    Phase::Confirmed(Stage { name, items })
}

pub(crate) fn refused(name: &'static str, items: Vec<crate::plan::Planned>) -> Phase {
    Phase::Refused(Stage { name, items })
}

pub(crate) fn pending(name: &'static str, items: Vec<crate::plan::Planned>) -> Phase {
    Phase::Pending(Stage { name, items })
}

pub(crate) fn awaited(name: &'static str, items: Vec<crate::plan::Planned>, polls: u32) -> Phase {
    Phase::Await(Stage { name, items }, polls)
}

/// `VALIDATOR_REGISTER` of `name` with the keys of `consensus` and `node`, each proving itself.
pub(crate) fn registration(
    b: &Body<'_>,
    name: &str,
    consensus: &Wallet,
    node: &Wallet,
) -> Result<UnsignedTransaction<Operation>> {
    let consensus = b.prove(KeyRole::Consensus, &consensus.secret)?;
    let node = b.prove(KeyRole::Node, &node.secret)?;
    built(b.builder.validator_register(Some(name), consensus, node))
}

/// The account of the first genesis validator, and the plan told that it is at its genesis nonce.
/// The genesis block registers each validator from its own account, so the account holds the
/// validator's name and is a validator that has not resigned.
fn genesis_validator<'a>(dev: &'a Devnet, plan: &mut Plan<'_>) -> Result<&'a Wallet> {
    let account = dev
        .validator_accounts
        .first()
        .ok_or_else(|| Error("the devnet has no genesis validator account".to_owned()))?;
    plan.nonces
        .0
        .push((account.address, GENESIS_VALIDATOR_NONCE));
    Ok(account)
}

/// A vote of `count` entries over the genesis validators, as (name, basis points).
fn votes_of(dev: &Devnet, rng: &mut Rng, cap: u16, count: usize) -> Result<Vec<(String, u16)>> {
    if dev.validators.len() < count {
        return Err(Error(format!(
            "the devnet has {} genesis validators, a vote of {count} entries needs that many",
            dev.validators.len()
        )));
    }
    let entries = vote_entries(rng, &dev.validators, count, cap);
    let sum: u32 = entries.iter().map(|(_, points)| u32::from(*points)).sum();
    if entries.len() != count || sum != 10_000 {
        return Err(Error(format!(
            "no vote of {count} entries of at most {cap} basis points sums to 10,000"
        )));
    }
    Ok(entries)
}

fn pairs(entries: &[(String, u16)]) -> Vec<(&str, u16)> {
    entries.iter().map(|(n, bp)| (n.as_str(), *bp)).collect()
}

/// `burn-edge`: a ROOT burn of exactly the minimum, at the fee floor (0), confirmed; then a burn
/// of one base unit less, refused as `burn_below_minimum`.
pub fn burn_edge(dev: &Devnet, cast: &Cast, tip: u32) -> Result<Edge> {
    let height = tip.saturating_add(1);
    let params = dev.params(height);
    let maker = Maker::new(&dev.scope, params, height);
    let mut plan = Plan::new(&maker);
    let minimum = params
        .burn_minimum_amount
        .ok_or_else(|| Error("the milestone sets no burn minimum".to_owned()))?;
    let [p0, p1, ..] = cast.payers.as_slice() else {
        return Err(Error("the cast has four payers".to_owned()));
    };
    let at_minimum = Amount::new(minimum);
    let below = Amount::new(minimum.saturating_sub(1));
    let accepted = vec![plan.item(p0, &alone(p0), &|b| built(b.builder.burn(at_minimum)))?];
    let refusals = vec![plan.refused(p1, &alone(p1), "burn_below_minimum", &|b| {
        built(b.builder.burn(below))
    })?];
    Ok(Edge {
        name: "burn-edge",
        assumes: Vec::new(),
        phases: vec![
            confirmed("burn-edge", accepted),
            refused("burn-edge-refused", refusals),
        ],
    })
}

/// `votes-edge`: votes of the fewest and of the most entries the milestone allows and a
/// withdrawal, confirmed; then an identical vote (`vote_unchanged`) and a vote from the account
/// of a genesis validator (`validator_cannot_vote`), refused.
pub fn votes_edge(dev: &Devnet, cast: &Cast, seed: &str, tip: u32) -> Result<Edge> {
    let height = tip.saturating_add(1);
    let params = dev.params(height);
    let maker = Maker::new(&dev.scope, params, height);
    let mut plan = Plan::new(&maker);
    let limits = params
        .vote
        .ok_or_else(|| Error("the milestone sets no vote limits".to_owned()))?;
    let cap = limits.max_basis_points_per_validator;
    let (fewest, most) = (
        usize::from(limits.min_entries),
        usize::from(limits.max_entries),
    );
    let [p0, p1, p2, ..] = cast.payers.as_slice() else {
        return Err(Error("the cast has four payers".to_owned()));
    };
    let validator = genesis_validator(dev, &mut plan)?;
    let mut rng = Rng::new(seed, "votes-edge");
    let few = votes_of(dev, &mut rng, cap, fewest)?;
    let many = votes_of(dev, &mut rng, cap, most)?;
    let few_again = votes_of(dev, &mut rng, cap, fewest)?;
    let (few_refs, many_refs, again_refs) = (pairs(&few), pairs(&many), pairs(&few_again));

    let first = vec![
        plan.item(p0, &alone(p0), &|b| built(b.builder.vote(&few_refs)))?,
        plan.item(p1, &alone(p1), &|b| built(b.builder.vote(&many_refs)))?,
        plan.item(p2, &alone(p2), &|b| built(b.builder.vote(&again_refs)))?,
    ];
    let withdrawal = vec![plan.item(p2, &alone(p2), &|b| built(b.builder.vote(&[])))?];
    let refusals = vec![
        plan.refused(p1, &alone(p1), "vote_unchanged", &|b| {
            built(b.builder.vote(&many_refs))
        })?,
        plan.refused(
            validator,
            &alone(validator),
            "validator_cannot_vote",
            &|b| built(b.builder.vote(&few_refs)),
        )?,
    ];
    Ok(Edge {
        name: "votes-edge",
        assumes: vec![(validator.address, GENESIS_VALIDATOR_NONCE)],
        phases: vec![
            confirmed("votes-edge", first),
            confirmed("votes-edge-withdrawal", withdrawal),
            refused("votes-edge-refused", refusals),
        ],
    })
}

/// `registration-edge`: a vote and a validator registration, then a temporary resignation,
/// confirmed; then a registration by the voting account (`has_active_vote`) and a revoke by the
/// validator that has just resigned (`revoke_too_early`: the revoke delay is far longer than the
/// run), refused.
pub fn registration_edge(dev: &Devnet, cast: &Cast, seed: &str, tip: u32) -> Result<Edge> {
    let height = tip.saturating_add(1);
    let params = dev.params(height);
    let maker = Maker::new(&dev.scope, params, height);
    let mut plan = Plan::new(&maker);
    let limits = params
        .vote
        .ok_or_else(|| Error("the milestone sets no vote limits".to_owned()))?;
    let [voter, ..] = cast.payers.as_slice() else {
        return Err(Error("the cast has four payers".to_owned()));
    };
    let [validator, _, spare] = cast.candidates.as_slice() else {
        return Err(Error("the cast has three validator candidates".to_owned()));
    };
    let mut rng = Rng::new(seed, "registration-edge");
    let entries = votes_of(
        dev,
        &mut rng,
        limits.max_basis_points_per_validator,
        usize::from(limits.min_entries),
    )?;
    let refs = pairs(&entries);

    let first = vec![
        plan.item(voter, &alone(voter), &|b| built(b.builder.vote(&refs)))?,
        plan.item(&validator.account, &alone(&validator.account), &|b| {
            registration(b, &validator.name, &validator.consensus, &validator.node)
        })?,
    ];
    let resignation = vec![
        plan.item(&validator.account, &alone(&validator.account), &|b| {
            built(b.builder.validator_resign(ResignKind::Temporary))
        })?,
    ];
    // The voter registers under the spare candidate's name and keys: its vote is the only rule
    // it breaks.
    let refusals = vec![
        plan.refused(voter, &alone(voter), "has_active_vote", &|b| {
            registration(b, &spare.name, &spare.consensus, &spare.node)
        })?,
        plan.refused(
            &validator.account,
            &alone(&validator.account),
            "revoke_too_early",
            &|b| built(b.builder.validator_resign(ResignKind::Revoke)),
        )?,
    ];
    Ok(Edge {
        name: "registration-edge",
        assumes: Vec::new(),
        phases: vec![
            confirmed("registration-edge", first),
            confirmed("registration-edge-resignation", resignation),
            refused("registration-edge-refused", refusals),
        ],
    })
}

/// A name the rules of list version 1 refuse with `want`.
fn refused_name(name: &'static str, want: NameError) -> Result<&'static str> {
    let rules = NameRules::for_version(1).map_err(fail("the name rules"))?;
    match check_name(name, &rules, false) {
        Err(got) if got == want => Ok(name),
        other => Err(Error(format!(
            "{name} is not refused as {want}: {other:?} under the name rules"
        ))),
    }
}

/// `names-edge`: a name registered, confirmed; a claim of a genesis validator's name into a
/// fresh account (`holder_was_validator`), a registration of a reserved name (`name_reserved`) and
/// of a banned name (`name_banned`), refused; the holder's authorized claim into the fresh
/// account, confirmed; then a claim from an account that has a history (`claim_not_first`),
/// refused.
pub fn names_edge(dev: &Devnet, cast: &Cast, tip: u32) -> Result<Edge> {
    let height = tip.saturating_add(1);
    let params = dev.params(height);
    let maker = Maker::new(&dev.scope, params, height);
    let mut plan = Plan::new(&maker);
    let expiry = tip.saturating_add(CLAIM_BLOCKS);
    let reserved = refused_name(RESERVED_NAME, NameError::Reserved)?;
    let banned = refused_name(BANNED_NAME, NameError::Banned)?;
    let (holder, claimant, probe) = (&cast.holder, &cast.claimant, &cast.probe);
    let validator = genesis_validator(dev, &mut plan)?;
    let validator_name = dev
        .validators
        .first()
        .ok_or_else(|| Error("the devnet has no genesis validator".to_owned()))?;

    let first = vec![plan.item(holder, &alone(holder), &|b| {
        built(b.builder.name_register(&cast.name))
    })?];
    // The validator's authorization is signed by its own key at its genesis nonce, so the rule
    // the claim breaks is the claim of a validator's name.
    let claim_validator_name =
        plan.refused(claimant, &alone(claimant), "holder_was_validator", &|b| {
            let authorization = b.authorize(
                validator_name,
                validator.address,
                GENESIS_VALIDATOR_NONCE,
                expiry,
                &alone(validator),
            )?;
            built(b.builder.name_claim(
                validator_name,
                validator.address,
                GENESIS_VALIDATOR_NONCE,
                expiry,
                authorization,
            ))
        })?;
    let register_reserved = plan.refused(probe, &alone(probe), "name_reserved", &|b| {
        built(b.builder.name_register(reserved))
    })?;
    let register_banned = plan.refused(probe, &alone(probe), "name_banned", &|b| {
        built(b.builder.name_register(banned))
    })?;
    let claim = vec![plan.item(claimant, &alone(claimant), &|b| {
        let authorization = b.authorize(&cast.name, holder.address, 1, expiry, &alone(holder))?;
        built(
            b.builder
                .name_claim(&cast.name, holder.address, 1, expiry, authorization),
        )
    })?];
    // The claim advanced the holder's nonce: it has a history now, and its next transaction
    // takes nonce 3. It claims the name back from the claimant, whose authorization is valid.
    plan.nonces.take(holder.address);
    let claim_back = plan.refused(holder, &alone(holder), "claim_not_first", &|b| {
        let authorization =
            b.authorize(&cast.name, claimant.address, 1, expiry, &alone(claimant))?;
        built(
            b.builder
                .name_claim(&cast.name, claimant.address, 1, expiry, authorization),
        )
    })?;
    Ok(Edge {
        name: "names-edge",
        assumes: vec![(validator.address, GENESIS_VALIDATOR_NONCE)],
        phases: vec![
            confirmed("names-edge", first),
            refused(
                "names-edge-refused",
                vec![claim_validator_name, register_reserved, register_banned],
            ),
            confirmed("names-edge-claim", claim),
            refused("names-edge-refused-claim", vec![claim_back]),
        ],
    })
}
