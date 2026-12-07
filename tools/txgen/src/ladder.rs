//! The stages of the ladder (`txgen-ladder-mix`): one created token taken through every operation
//! of the asset release in one run, which the four milestones' own stages never do, because each of
//! them acts on its own cast and no stage of theirs moves a created token between casts.
//!
//! The asset cast of a seed (`crate::assets`) creates the first asset. The lock cast (`crate::locks`)
//! holds the ROOT that pays the fees. The ladder gives the token from the first to the second and
//! then acts as the second:
//!
//! - `ladder-give`: the creator of the first asset gives [`GIVEN`] base units of it to the lock cast's
//!   poster (the sender of its locks), by an ordinary transfer of the asset.
//! - `ladder-timelock`: the poster makes a time-locked transfer of the token to the lock cast's third
//!   party, one entry that unlocks [`UNLOCK_AHEAD`] slots after the slot the caller gives. The entry is
//!   claimed by `lock-claim --asset <the token>` of the lock stages, at its slot.
//! - `ladder-swap`: the poster offers [`SWAP_GIVE`] base units of the token for [`WANT_ROOT`] ROOT and
//!   the third party takes the offer.
//! - `ladder-exit`: the poster exits [`EXIT_UNITS`] base units of the token with a memo; an exit that
//!   names ROOT is refused (`root_cannot_exit`).
//!
//! Three further stages make and act on a token in a run that has no swap and no hash lock (the time-lock
//! milestone's, which runs inside the ladder too); they are named apart from the four above, and a
//! `--tag` gives the facts they and `ladder-give` and `ladder-timelock` print a name of their own, so that
//! a run which holds several tokens does not read one's id as another's:
//!
//! - `ladder-create`: the asset cast's creator makes the first asset (the creation of `asset-create`
//!   without the second asset and its list), at the nonce the node shows, which must be the first after
//!   `asset-setup`.
//! - `ladder-revoke`: the cases of an open entry of the token. The poster claims it before its slot,
//!   refunds it (where the hash-lock release is in force: a refund is its operation), and transfers, burns
//!   and exits [`GIVEN`] units of which it holds less; the third party
//!   updates the token's metadata and proposes its authority without holding it: each refused. The
//!   token's authority then updates the metadata and proposes the third party as its successor, and
//!   the poster burns [`BURN_UNITS`]: confirmed. The entry is the caller's `--lock`.
//! - `ladder-claimed-exit`: after the entry is claimed, the third party exits the claimed units with a
//!   memo.
//!
//! The hash lock of the token needs no stage of its own: `htlc-lock --asset <the token>` and
//! `htlc-claim` of the lock stages take any asset, and the amount they lock is [`crate::locks::HTLC_AMOUNT`].
//! The amounts add up to what [`GIVEN`] holds: `HTLC_AMOUNT + timelock entry + SWAP_GIVE + EXIT_UNITS`.
//!
//! Like the single actions of the lock stages, each ladder stage reads the nonce of the accounts that
//! act from the node (the caller passes what it read, 0 when nothing is posted), so the stages need no
//! replay of the stages before them and may run in any round. Everything is honestly signed with the
//! cast's own keys; nothing is altered after signing.

use heartwood_crypto::assets::{Decimals, EscrowId, SwapOffer};
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Amount, AssetId};

use crate::assets::{Ctx, Fact, Staged, asset_ids};
use crate::edge::{Edge, confirmed, refused};
use crate::keys::Wallet;
use crate::locks::LockCast;
use crate::make::built;
use crate::plan::{ONE_ROOT, Plan, alone};
use crate::rng::Rng;
use crate::{Error, Result};

/// The stages of the ladder, in the order a run calls them.
pub const STAGES: [&str; 4] = [
    "ladder-give",
    "ladder-timelock",
    "ladder-swap",
    "ladder-exit",
];

/// The stages that act on an open entry of the token and on its claimed units, named apart from
/// [`STAGES`] (a run with a swap and a hash lock does not call them).
pub const LOCKED_STAGES: [&str; 3] = ["ladder-create", "ladder-revoke", "ladder-claimed-exit"];

/// What the creator gives the poster, in base units of the token.
pub const GIVEN: u128 = 1_000;

/// What the poster offers in the swap, in base units of the token.
pub const SWAP_GIVE: u128 = 200;

/// What the poster wants for it, in whole ROOT.
pub const WANT_ROOT: u64 = 2;

/// What the poster burns after its refusals, in base units of the token.
pub const BURN_UNITS: u128 = 500;

/// What the poster exits, in base units of the token.
pub const EXIT_UNITS: u128 = 100;

/// The bytes of the exit's memo.
pub const MEMO_BYTES: usize = 64;

/// How many slots after the caller's slot the time-locked entry unlocks.
pub const UNLOCK_AHEAD: u32 = 6;

/// The decimals of the first created asset (`crate::assets`).
pub const TOKEN_DECIMALS: u8 = 2;

/// What a ladder stage is told besides the chain and the seed.
#[derive(Debug, Clone, Default)]
pub struct Params {
    /// The seed of the lock cast; the stage's own seed when none.
    pub lock_seed: Option<String>,
    /// The token; the first asset of the seed's asset cast when none.
    pub asset: Option<AssetId>,
    /// The slot of the block after the tip, as the caller read it (the tip's height when none).
    pub slot: Option<u32>,
    /// The expiry of the offer of `ladder-swap` (far above the tip when none).
    pub expiry: Option<u32>,
    /// The nonce of each account that acts, as the node shows it (the accounts [`actors`] names).
    pub nonces: Vec<(Address, u64)>,
    /// The entry `ladder-revoke` acts on.
    pub lock: Option<EscrowId>,
    /// A name added to the labels of the facts the stages print (`ladder-token-<tag>`), none for the
    /// ladder's own run.
    pub tag: Option<String>,
}

impl Params {
    /// The label of a fact: `label`, or `label-<tag>` when the call is tagged.
    fn labelled(&self, label: &str) -> String {
        match &self.tag {
            Some(tag) => format!("{label}-{tag}"),
            None => label.to_owned(),
        }
    }

    fn nonce_of(&self, wallet: &Wallet) -> Result<u64> {
        self.nonces
            .iter()
            .find(|(address, _)| *address == wallet.address)
            .map(|(_, nonce)| *nonce)
            .ok_or_else(|| Error(format!("no nonce was read for {}", wallet.label)))
    }
}

/// The lock cast the ladder acts as.
pub fn lock_cast(ctx: &Ctx<'_>, params: &Params) -> LockCast {
    LockCast::new(params.lock_seed.as_deref().unwrap_or(ctx.seed))
}

/// The token of the ladder.
pub fn token(ctx: &Ctx<'_>, params: &Params) -> Result<AssetId> {
    match params.asset {
        Some(asset) => Ok(asset),
        None => Ok(asset_ids(ctx.dev, ctx.cast)?.0),
    }
}

/// The accounts whose nonce the stage `name` needs, as addresses: the caller reads each from the
/// node and passes it back in [`Params::nonces`].
pub fn actors(name: &str, ctx: &Ctx<'_>, params: &Params) -> Result<Vec<Address>> {
    let locks = lock_cast(ctx, params);
    let creator = ctx
        .cast
        .payers
        .first()
        .ok_or_else(|| Error("the cast has four payers".to_owned()))?;
    Ok(match name {
        "ladder-give" => vec![creator.address],
        "ladder-timelock" | "ladder-exit" => vec![locks.sender.address],
        "ladder-swap" => vec![locks.sender.address, locks.third.address],
        "ladder-revoke" => vec![creator.address, locks.sender.address, locks.third.address],
        "ladder-claimed-exit" => vec![locks.third.address],
        "ladder-create" => vec![creator.address],
        other => return Err(Error(format!("{other} is not a ladder stage"))),
    })
}

/// The least entry of a time lock of the token, under the parameters in force, in base units.
fn minimum_entry(ctx: &Ctx<'_>) -> Result<u128> {
    let params = ctx.dev.params_in_force(ctx.height(), ctx.activation);
    let time_locks = params
        .time_lock_params()
        .ok_or_else(|| Error("the milestone sets no time-lock parameters".to_owned()))?;
    let decimals =
        Decimals::new(TOKEN_DECIMALS).map_err(|_| Error("the decimals of the token".to_owned()))?;
    Ok(time_locks.min_entry_base_units(decimals))
}

/// The amount of the time-locked entry: twice the least entry.
pub fn timelock_entry(ctx: &Ctx<'_>) -> Result<u128> {
    minimum_entry(ctx)?
        .checked_mul(2)
        .ok_or_else(|| Error("the entry overflows".to_owned()))
}

/// The stage `name`, built for `ctx` and the nonces in `params`.
pub fn stage(name: &str, ctx: &Ctx<'_>, params: &Params) -> Result<Staged> {
    let maker = ctx.maker();
    let locks = lock_cast(ctx, params);
    let asset = token(ctx, params)?;
    let creator = ctx
        .cast
        .payers
        .first()
        .ok_or_else(|| Error("the cast has four payers".to_owned()))?;
    let poster = &locks.sender;
    let third = &locks.third;
    let mut plan = Plan::new(&maker);
    let mut facts = Vec::new();
    let acting: Vec<&Wallet> = match name {
        "ladder-give" => vec![creator],
        "ladder-timelock" | "ladder-exit" => vec![poster],
        "ladder-swap" => vec![poster, third],
        "ladder-revoke" => vec![creator, poster, third],
        "ladder-claimed-exit" => vec![third],
        "ladder-create" => vec![creator],
        other => return Err(Error(format!("{other} is not a ladder stage"))),
    };
    let mut assumes = Vec::new();
    for wallet in &acting {
        let nonce = params.nonce_of(wallet)?;
        plan.nonces.0.push((wallet.address, nonce));
        assumes.push((wallet.address, nonce));
    }
    let phases = match name {
        "ladder-give" => {
            let items = vec![plan.item(creator, &alone(creator), &|b| {
                built(
                    b.builder
                        .transfer_asset(asset, &[(poster.address, Amount::new(GIVEN))]),
                )
            })?];
            facts.push(Fact::new(
                "asset",
                params.labelled("ladder-token"),
                hex::encode(asset.as_bytes()),
            ));
            facts.push(Fact::new(
                "account",
                params.labelled("ladder-poster"),
                poster.address.to_text(ctx.dev.hrp()),
            ));
            vec![confirmed("ladder-give", items)]
        }
        "ladder-timelock" => {
            let entry = timelock_entry(ctx)?;
            let slot = params
                .slot
                .unwrap_or(ctx.tip)
                .checked_add(UNLOCK_AHEAD)
                .ok_or_else(|| Error("the unlock slot overflows".to_owned()))?;
            let to = third.address;
            let item = plan.item(poster, &alone(poster), &|b| {
                built(b.builder.time_lock_transfer(asset, &[(to, entry, slot)]))
            })?;
            let id = EscrowId::time_lock(&item.tx.id(), 0);
            facts.push(Fact::new(
                "lock",
                params.labelled("ladder-timelock"),
                id.to_hex(),
            ));
            facts.push(Fact::new(
                "slot",
                params.labelled("ladder-timelock"),
                slot.to_string(),
            ));
            vec![confirmed("ladder-timelock", vec![item])]
        }
        "ladder-swap" => {
            let expiry = params
                .expiry
                .unwrap_or_else(|| ctx.height().saturating_add(10_000));
            let maker_nonce = params.nonce_of(poster)?;
            let offer = SwapOffer::new(
                poster.address,
                asset,
                SWAP_GIVE,
                AssetId::ROOT,
                u128::from(WANT_ROOT) * ONE_ROOT,
                expiry,
                maker_nonce,
            )
            .map_err(|e| Error(format!("the offer: {e}")))?;
            let item = plan.item(third, &alone(third), &|b| {
                let witness = b.offer_witness(&offer, &alone(poster), false, None)?;
                built(b.builder.swap(offer, witness))
            })?;
            facts.push(Fact::new(
                "offer",
                "ladder-swap",
                hex::encode(offer.id().as_bytes()),
            ));
            vec![confirmed("ladder-swap", vec![item])]
        }
        "ladder-exit" => {
            let mut rng = Rng::new(ctx.seed, "ladder-exit-memo");
            let memo = rng.letters(MEMO_BYTES);
            let exit = |b: &crate::make::Body<'_>| {
                let with = built(b.builder.clone().with_memo(&memo))?;
                built(with.asset_exit(asset, EXIT_UNITS))
            };
            let done = vec![plan.item(poster, &alone(poster), &exit)?];
            let root = vec![
                plan.refused(poster, &alone(poster), "root_cannot_exit", &|b| {
                    let with = built(b.builder.clone().with_memo("destination"))?;
                    built(with.asset_exit(AssetId::ROOT, 1))
                })?,
            ];
            facts.push(Fact::new("memo", "ladder-exit", memo.clone()));
            vec![
                confirmed("ladder-exit", done),
                refused("ladder-exit-refused", root),
            ]
        }
        "ladder-create" => {
            // The nonce read is the one of the creator's last transaction: the next is the first
            // creation's.
            let nonce = params.nonce_of(creator)?;
            if nonce.saturating_add(1) != crate::assets::FIRST_CREATE_NONCE {
                return Err(Error(format!(
                    "ladder-create: the creator is at nonce {nonce}, and the first asset is made at nonce {}",
                    crate::assets::FIRST_CREATE_NONCE
                )));
            }
            let items = vec![plan.item(creator, &alone(creator), &|b| {
                built(b.builder.asset_create(
                    "Gold",
                    "GLD",
                    TOKEN_DECIMALS,
                    crate::assets::FIRST_SUPPLY,
                    None,
                    &[],
                ))
            })?];
            facts.push(Fact::new(
                "asset",
                params.labelled("ladder-token"),
                hex::encode(asset.as_bytes()),
            ));
            vec![confirmed("ladder-create", items)]
        }
        "ladder-revoke" => {
            let lock = params.lock.ok_or_else(|| {
                Error("ladder-revoke needs the --lock of the token's open entry".to_owned())
            })?;
            let target = crate::assets::pointer(ctx.seed)?;
            let too_much = |b: &crate::make::Body<'_>| {
                let with = built(b.builder.clone().with_memo("too much"))?;
                built(with.asset_exit(asset, GIVEN))
            };
            // A refund is an operation of the hash-lock release: a run that has not turned it on has
            // no refund to refuse.
            let htlc = ctx
                .dev
                .params_in_force(ctx.height(), ctx.activation)
                .seedbed_features()
                .htlc;
            let mut by_poster =
                vec![
                    plan.refused(poster, &alone(poster), "time_lock_not_unlocked", &|b| {
                        built(b.builder.time_lock_claim(asset, &[lock]))
                    })?,
                ];
            if htlc {
                by_poster.push(plan.refused(
                    poster,
                    &alone(poster),
                    "escrow_kind_mismatch",
                    &|b| built(b.builder.htlc_refund(asset, lock)),
                )?);
            }
            by_poster.extend([
                plan.refused(poster, &alone(poster), "insufficient_balance", &|b| {
                    built(
                        b.builder
                            .transfer_asset(asset, &[(third.address, Amount::new(GIVEN))]),
                    )
                })?,
                plan.refused(poster, &alone(poster), "insufficient_balance", &|b| {
                    built(b.builder.burn_asset(asset, Amount::new(GIVEN)))
                })?,
                plan.refused(poster, &alone(poster), "insufficient_balance", &too_much)?,
            ]);
            let by_third = vec![
                plan.refused(third, &alone(third), "not_authority_holder", &|b| {
                    built(b.builder.asset_metadata_update(asset, Some(target.clone())))
                })?,
                plan.refused(third, &alone(third), "not_authority_holder", &|b| {
                    built(b.builder.authority_propose(asset, poster.address))
                })?,
            ];
            let allowed = vec![
                plan.item(creator, &alone(creator), &|b| {
                    built(b.builder.asset_metadata_update(asset, Some(target.clone())))
                })?,
                plan.item(creator, &alone(creator), &|b| {
                    built(b.builder.authority_propose(asset, third.address))
                })?,
                plan.item(poster, &alone(poster), &|b| {
                    built(b.builder.burn_asset(asset, Amount::new(BURN_UNITS)))
                })?,
            ];
            facts.push(Fact::new("lock", "revoke-entry", lock.to_hex()));
            vec![
                refused("ladder-revoke-poster", by_poster),
                refused("ladder-revoke-third", by_third),
                confirmed("ladder-revoke", allowed),
            ]
        }
        "ladder-claimed-exit" => {
            let units = timelock_entry(ctx)?;
            let mut rng = Rng::new(ctx.seed, "ladder-claimed-exit-memo");
            let memo = rng.letters(MEMO_BYTES);
            let exit = |b: &crate::make::Body<'_>| {
                let with = built(b.builder.clone().with_memo(&memo))?;
                built(with.asset_exit(asset, units))
            };
            let done = vec![plan.item(third, &alone(third), &exit)?];
            facts.push(Fact::new("memo", "ladder-claimed-exit", memo.clone()));
            vec![confirmed("ladder-claimed-exit", done)]
        }
        other => return Err(Error(format!("{other} is not a ladder stage"))),
    };
    let name = STAGES
        .iter()
        .chain(LOCKED_STAGES.iter())
        .find(|known| **known == name)
        .copied()
        .ok_or_else(|| Error(format!("{name} is not a ladder stage")))?;
    Ok(Staged {
        edge: Edge {
            name,
            assumes,
            phases,
        },
        facts,
    })
}
