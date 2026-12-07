//! The stages that post the kinds of the pause list while the chain is paused (`finality.md`,
//! section 13): a validator key update, a validator registration, a resignation and a revoke. The
//! pause refuses every other kind of transaction (`paused`), so each of these is a
//! transaction the pause filter admits; the stages show that it does.
//!
//! - `pause-prepare` (in round 1, before the pause): the first genesis account pays the two
//!   accounts that will register, the second of them registers (the devnet's genesis seats exactly
//!   `activeValidators` validators, and a resignation that would leave fewer is refused as
//!   `too_few_validators`, so one more validator is registered before anyone resigns), and the
//!   first genesis validator resigns temporarily, so that the revoke later has a resignation to
//!   follow. A transfer is refused while paused, so whatever must be paid is paid here.
//! - `pause-validator-update`: the validator `pause-prepare` registered gives itself a new node key
//!   (the genesis validators' accounts hold no ROOT, and the update pays the fee of its witnesses).
//! - `pause-validator-register`: the first funded account registers as a validator (the chain is
//!   back at `activeValidators` plus one active validators, so the resignation after it is admitted).
//! - `pause-validator-resign`: the second genesis validator resigns temporarily.
//! - `pause-validator-revoke`: the validator that resigned in `pause-prepare` revokes. The revoke
//!   delay is far longer than a run, so the transaction is refused by its own rule
//!   (`revoke_too_early`), and a refusal by that code, not by `paused`, is what shows the pause
//!   filter admitted the kind.
//!
//! The genesis validators are the first two accounts of the devnet's `wallets.json` (the first
//! eleven validators are node 1's share). Each transaction is a valid, correctly signed
//! transaction by its production builder; every stage is refused off a development network.

use heartwood_crypto::transactions::types::ResignKind;
use heartwood_primitives::{Amount, KeyRole};

use crate::devnet::{Devnet, GENESIS_VALIDATOR_NONCE};
use crate::edge::{Edge, confirmed, refused, registration};
use crate::keys::Wallet;
use crate::make::{Maker, built};
use crate::plan::{Cast, FUND_ROOT, Plan, alone};
use crate::stages::source;
use crate::{Error, Result};

/// The refusal of a revoke inside the revoke delay.
pub const REVOKE_REFUSAL: &str = "revoke_too_early";

/// The nonce of the account that registers in `pause-prepare` after its registration.
pub const REGISTERED_NONCE: u64 = 1;

/// The nonce of the first genesis validator's account after `pause-prepare`: its genesis
/// registration and its resignation.
pub const RESIGNED_NONCE: u64 = GENESIS_VALIDATOR_NONCE + 1;

/// The genesis validators the stages act as: the one that resigns in `pause-prepare` and revokes,
/// and the one that resigns during the pause.
struct Validators<'a> {
    resigns: &'a Wallet,
    resigns_late: &'a Wallet,
}

fn validators(dev: &Devnet) -> Result<Validators<'_>> {
    let [resigns, resigns_late, ..] = dev.validator_accounts.as_slice() else {
        return Err(Error(
            "the pause stages act as two genesis validators and the devnet has fewer".to_owned(),
        ));
    };
    Ok(Validators {
        resigns,
        resigns_late,
    })
}

/// `pause-prepare`: the first genesis account pays the first two validator candidates of the cast,
/// the second registers, then the first genesis validator resigns temporarily; each step is
/// confirmed before the next (the pool judges a resignation on the state, not on what waits to be
/// included). `source_nonce` is the pool nonce of the first genesis account.
pub fn prepare(dev: &Devnet, cast: &Cast, tip: u32, source_nonce: u64) -> Result<Edge> {
    dev.require_devnet()?;
    let height = tip.saturating_add(1);
    let maker = Maker::new(&dev.scope, dev.params(height), height);
    let mut plan = Plan::new(&maker);
    let who = validators(dev)?;
    let [first, spare, ..] = cast.candidates.as_slice() else {
        return Err(Error("the cast has three validator candidates".to_owned()));
    };
    let from = source(dev)?;
    plan.nonces.0.push((from.address, source_nonce));
    plan.nonces
        .0
        .push((who.resigns.address, GENESIS_VALIDATOR_NONCE));
    let pay = [
        (first.account.address, Amount::new(FUND_ROOT)),
        (spare.account.address, Amount::new(FUND_ROOT)),
    ];
    let funding = vec![plan.transfer(from, &alone(from), &pay, None)?];
    let registered = vec![plan.item(&spare.account, &alone(&spare.account), &|b| {
        registration(b, &spare.name, &spare.consensus, &spare.node)
    })?];
    let resigned = vec![plan.item(who.resigns, &alone(who.resigns), &|b| {
        built(b.builder.validator_resign(ResignKind::Temporary))
    })?];
    Ok(Edge {
        name: "pause-prepare",
        assumes: vec![(who.resigns.address, GENESIS_VALIDATOR_NONCE)],
        phases: vec![
            confirmed("pause-prepare-fund", funding),
            confirmed("pause-prepare-register", registered),
            confirmed("pause-prepare-resign", resigned),
        ],
    })
}

fn registrant(cast: &Cast) -> Result<&crate::plan::Candidate> {
    cast.candidates
        .first()
        .ok_or_else(|| Error("the cast has three validator candidates".to_owned()))
}

fn spare(cast: &Cast) -> Result<&crate::plan::Candidate> {
    cast.candidates
        .get(1)
        .ok_or_else(|| Error("the cast has three validator candidates".to_owned()))
}

/// `pause-validator-update`: the validator `pause-prepare` registered (the cast's second validator
/// candidate) updates its node key (`VALIDATOR_UPDATE`, role 3) to a key derived from the seed.
pub fn validator_update(dev: &Devnet, cast: &Cast, seed: &str, tip: u32) -> Result<Edge> {
    dev.require_devnet()?;
    let height = tip.saturating_add(1);
    let maker = Maker::new(&dev.scope, dev.params(height), height);
    let mut plan = Plan::new(&maker);
    let spare = spare(cast)?;
    let next = Wallet::derived(seed, "pause-node", 0);
    plan.nonces
        .0
        .push((spare.account.address, REGISTERED_NONCE));
    let items = vec![plan.item(&spare.account, &alone(&spare.account), &|b| {
        let proven = b.prove(KeyRole::Node, &next.secret)?;
        built(b.builder.validator_update(KeyRole::Node, proven))
    })?];
    Ok(Edge {
        name: "pause-validator-update",
        assumes: vec![(spare.account.address, REGISTERED_NONCE)],
        phases: vec![confirmed("pause-validator-update", items)],
    })
}

/// `pause-validator-register`: the account `pause-prepare` paid registers as a validator, with the
/// name and keys of the first validator candidate of the cast.
pub fn validator_register(dev: &Devnet, cast: &Cast, tip: u32) -> Result<Edge> {
    dev.require_devnet()?;
    let height = tip.saturating_add(1);
    let maker = Maker::new(&dev.scope, dev.params(height), height);
    let mut plan = Plan::new(&maker);
    let candidate = registrant(cast)?;
    let items = vec![
        plan.item(&candidate.account, &alone(&candidate.account), &|b| {
            registration(b, &candidate.name, &candidate.consensus, &candidate.node)
        })?,
    ];
    Ok(Edge {
        name: "pause-validator-register",
        assumes: vec![(candidate.account.address, 0)],
        phases: vec![confirmed("pause-validator-register", items)],
    })
}

/// `pause-validator-resign`: the second genesis validator resigns temporarily.
pub fn validator_resign(dev: &Devnet, tip: u32) -> Result<Edge> {
    dev.require_devnet()?;
    let height = tip.saturating_add(1);
    let maker = Maker::new(&dev.scope, dev.params(height), height);
    let mut plan = Plan::new(&maker);
    let who = validators(dev)?;
    plan.nonces
        .0
        .push((who.resigns_late.address, GENESIS_VALIDATOR_NONCE));
    let items = vec![plan.item(who.resigns_late, &alone(who.resigns_late), &|b| {
        built(b.builder.validator_resign(ResignKind::Temporary))
    })?];
    Ok(Edge {
        name: "pause-validator-resign",
        assumes: vec![(who.resigns_late.address, GENESIS_VALIDATOR_NONCE)],
        phases: vec![confirmed("pause-validator-resign", items)],
    })
}

/// `pause-validator-revoke`: the validator that resigned in `pause-prepare` revokes; the revoke
/// delay has not passed, so the rules of the state refuse it as [`REVOKE_REFUSAL`].
pub fn validator_revoke(dev: &Devnet, tip: u32) -> Result<Edge> {
    dev.require_devnet()?;
    let height = tip.saturating_add(1);
    let maker = Maker::new(&dev.scope, dev.params(height), height);
    let mut plan = Plan::new(&maker);
    let who = validators(dev)?;
    plan.nonces.0.push((who.resigns.address, RESIGNED_NONCE));
    let items = vec![
        plan.refused(who.resigns, &alone(who.resigns), REVOKE_REFUSAL, &|b| {
            built(b.builder.validator_resign(ResignKind::Revoke))
        })?,
    ];
    Ok(Edge {
        name: "pause-validator-revoke",
        assumes: vec![(who.resigns.address, RESIGNED_NONCE)],
        phases: vec![refused("pause-validator-revoke", items)],
    })
}
