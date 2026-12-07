//! The stages of the swap milestone (`docs/spec/assets.md` sections 4.9, 6 and 11): offers signed
//! by makers and taken by takers with the production builders, honestly signed with the cast's own
//! keys, and the refusals each expects. Every stage is a function of the seed and of the stages
//! before it, which [`stage`] builds again to count the nonces, as [`crate::assets`] does; the
//! wallets are the cast's own (`sw-*` labels), paid and given the asset by `swap-setup`.
//!
//! - `swap-setup`: the cast is paid, its multisig account registered, an asset made and given to
//!   the three makers, and the maker's first transaction put on chain (it has a key on record).
//! - `swap-take`: the maker's offer, taken. The maker's nonce advances.
//! - `swap-repeat`: the same offer submitted again: refused (`offer_nonce_mismatch`).
//! - `swap-cancelled`: an offer, then any transaction of the maker: the offer is refused
//!   (`offer_nonce_mismatch`).
//! - `swap-expired`: an offer past its expiry: refused (`offer_expired`).
//! - `swap-carried-key`: a maker with no key on chain, whose offer carries its key: taken.
//! - `swap-multisig-maker`: a 2-of-3 multisig maker: taken.
//! - `swap-other-chain`: an offer signed for another chain id: refused
//!   (`offer_invalid_signature`).
//! - `swap-maker-next`: an offer taken, then the maker's own next transaction with the nonce
//!   `N + 2`: confirmed.
//!
//! An offer signed for another chain is an honest offer of another network: no byte is changed
//! after signing.

use heartwood_crypto::assets::{SwapOffer, native_asset_id};
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Amount, AssetId, ChainIdentity, SigningScope};

use crate::assets::{Ctx, Fact, Staged};
use crate::edge::{Edge, Phase, confirmed, refused};
use crate::keys::Wallet;
use crate::make::built;
use crate::plan::{FUND_ROOT, Nonces, Plan, alone, key, root};
use crate::{Error, Result};

/// The stages of the sequence, in the order a scenario runs them.
pub const STAGES: [&str; 9] = [
    "swap-setup",
    "swap-take",
    "swap-repeat",
    "swap-cancelled",
    "swap-expired",
    "swap-carried-key",
    "swap-multisig-maker",
    "swap-other-chain",
    "swap-maker-next",
];

/// What the maker gives in each offer: base units of the cast's asset.
pub const GIVE: u128 = 500;

/// What the maker wants in each offer: ROOT, in whole units.
pub const WANT_ROOT: u64 = 2;

/// The supply of the cast's asset.
pub const SUPPLY: u128 = 1_000_000_000;

/// How much of the asset each maker holds.
pub const MAKER_HOLDS: u128 = 100_000;

/// The wallets of the swap stages.
pub struct SwapCast {
    /// Makes the asset and gives it to the makers.
    pub issuer: Wallet,
    /// A maker that has a key on chain.
    pub maker: Wallet,
    /// The taker of most offers.
    pub taker: Wallet,
    /// The taker of the offers that are refused.
    pub taker2: Wallet,
    /// A maker that never sent a transaction: its offer carries its key.
    pub newcomer: Wallet,
    /// The multisig maker, and its members.
    pub multisig: Wallet,
    /// The members of the multisig maker.
    pub members: Vec<Wallet>,
}

impl SwapCast {
    /// The cast of `seed`.
    pub fn new(seed: &str) -> SwapCast {
        let wallet = |label: &str, index: u32| Wallet::derived(seed, label, index);
        SwapCast {
            issuer: wallet("sw-issuer", 0),
            maker: wallet("sw-maker", 0),
            taker: wallet("sw-taker", 0),
            taker2: wallet("sw-taker2", 0),
            newcomer: wallet("sw-newcomer", 0),
            multisig: wallet("sw-multisig", 0),
            members: (0..3).map(|i| wallet("sw-member", i)).collect(),
        }
    }

    /// The asset the issuer makes.
    pub fn asset(&self, ctx: &Ctx<'_>) -> AssetId {
        let chain = &ctx.dev.scope.chain;
        native_asset_id(chain.chain_id, &chain.genesis_hash, &self.issuer.address, 1)
    }

    /// The accounts a stage may leave a nonce on.
    fn all(&self) -> Vec<&Wallet> {
        vec![
            &self.issuer,
            &self.maker,
            &self.taker,
            &self.taker2,
            &self.newcomer,
            &self.multisig,
        ]
    }
}

/// The scope of another chain: the chain id one above this one's, everything else the same.
fn other_chain(scope: &SigningScope) -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: scope.chain.chain_id.wrapping_add(1),
            genesis_hash: scope.chain.genesis_hash,
            hrp: scope.chain.hrp,
        },
        context: scope.context,
    }
}

/// How an offer is signed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Signer {
    /// The maker's account key.
    Key,
    /// The account key, carried in the witness (the maker has none on chain).
    Carried,
    /// Members 0 and 1 of the multisig account.
    Multisig,
}

/// The stage `name`, with the expiry height `expiry` of the offers that are not expired (the
/// caller's, or a height far above the tip).
pub fn stage(name: &str, ctx: &Ctx<'_>, expiry: Option<u32>) -> Result<Staged> {
    let at = STAGES
        .iter()
        .position(|known| *known == name)
        .ok_or_else(|| Error(format!("{name} is not a swap stage")))?;
    let mut nonces = Nonces(Vec::new());
    for (position, earlier) in STAGES.iter().enumerate().take(at + 1) {
        let made = one(
            earlier,
            ctx,
            std::mem::replace(&mut nonces, Nonces(Vec::new())),
            expiry,
        )?;
        nonces = made.1;
        if position == at {
            return Ok(made.0);
        }
    }
    Err(Error(format!("{name}: no stage")))
}

fn one(
    name: &'static str,
    ctx: &Ctx<'_>,
    before: Nonces,
    expiry: Option<u32>,
) -> Result<(Staged, Nonces)> {
    let maker = ctx.maker();
    let cast = SwapCast::new(ctx.seed);
    let asset = cast.asset(ctx);
    let mut plan = Plan::new(&maker);
    plan.nonces = before;
    let start: Vec<(Address, u64)> = cast
        .all()
        .iter()
        .filter_map(|w| {
            let last = plan.nonces.peek(w.address) - 1;
            (last > 0).then_some((w.address, last))
        })
        .collect();
    let live = expiry.unwrap_or_else(|| ctx.height().saturating_add(10_000));
    let mut facts = Vec::new();
    let [m0, m1, m2] = cast.members.as_slice() else {
        return Err(Error("the cast has three members".to_owned()));
    };
    let other = other_chain(&ctx.dev.scope);
    // An offer of `from` for the cast's asset against ROOT, with `maker_nonce` (the maker's nonce
    // when it signs), signed as `signer` says in `scope`.
    let offer_of = |from: &Wallet, maker_nonce: u64, expiry: u32| -> Result<SwapOffer> {
        SwapOffer::new(
            from.address,
            asset,
            GIVE,
            AssetId::ROOT,
            u128::from(WANT_ROOT) * crate::plan::ONE_ROOT,
            expiry,
            maker_nonce,
        )
        .map_err(|e| Error(format!("the offer: {e}")))
    };
    let members = [key(0, m0), key(1, m1)];
    let _ = m2;
    // The taker's swap of `offer`, witnessed as `signer` says; `scope` is the chain the maker
    // signed for.
    let swap = |plan: &mut Plan<'_>,
                taker: &Wallet,
                offer: &SwapOffer,
                from: &Wallet,
                signer: Signer,
                scope: Option<&SigningScope>,
                refusal: Option<&'static str>|
     -> Result<crate::plan::Planned> {
        let body = |b: &crate::make::Body<'_>| {
            let witness = match signer {
                Signer::Key => b.offer_witness(offer, &alone(from), false, scope)?,
                Signer::Carried => b.offer_witness(offer, &alone(from), true, scope)?,
                Signer::Multisig => b.offer_witness(offer, &members, false, scope)?,
            };
            built(b.builder.swap(*offer, witness))
        };
        match refusal {
            Some(code) => plan.refused(taker, &alone(taker), code, &body),
            None => plan.item(taker, &alone(taker), &body),
        }
    };
    let offer_id = |offer: &SwapOffer| hex::encode(offer.id().as_bytes());
    let phases: Vec<Phase> = match name {
        "swap-setup" => {
            let source = crate::stages::source(ctx.dev)?;
            plan.nonces.0.push((source.address, ctx.source_nonce));
            let outputs = [
                (cast.issuer.address, Amount::new(FUND_ROOT)),
                (cast.maker.address, Amount::new(FUND_ROOT)),
                (cast.taker.address, Amount::new(FUND_ROOT)),
                (cast.taker2.address, Amount::new(FUND_ROOT)),
                (cast.multisig.address, Amount::new(FUND_ROOT)),
            ];
            let pay = vec![plan.transfer(source, &alone(source), &outputs, None)?];
            let publics = [
                m0.public.clone(),
                m1.public.clone(),
                cast.members[2].public.clone(),
            ];
            let convert = vec![plan.item(&cast.multisig, &alone(&cast.multisig), &|b| {
                built(b.builder.multisig_register(2, &publics))
            })?];
            let made = vec![plan.item(&cast.issuer, &alone(&cast.issuer), &|b| {
                built(
                    b.builder
                        .asset_create("Swap Token", "SWP", 2, SUPPLY, None, &[]),
                )
            })?];
            let give = [
                (cast.maker.address, Amount::new(MAKER_HOLDS)),
                (cast.newcomer.address, Amount::new(MAKER_HOLDS)),
                (cast.multisig.address, Amount::new(MAKER_HOLDS)),
            ];
            let distribute = vec![plan.item(&cast.issuer, &alone(&cast.issuer), &|b| {
                built(b.builder.transfer_asset(asset, &give))
            })?];
            // The maker's first transaction: its key is on record from here on.
            let first = vec![plan.transfer(
                &cast.maker,
                &alone(&cast.maker),
                &[(cast.taker.address, root(1))],
                None,
            )?];
            facts.push(Fact::new("asset", "swap", hex::encode(asset.as_bytes())));
            for (label, wallet) in [
                ("issuer", &cast.issuer),
                ("maker", &cast.maker),
                ("taker", &cast.taker),
                ("taker2", &cast.taker2),
                ("newcomer", &cast.newcomer),
                ("multisig", &cast.multisig),
            ] {
                facts.push(Fact::new(
                    "account",
                    label,
                    wallet.address.to_text(ctx.dev.hrp()),
                ));
            }
            vec![
                confirmed("swap-setup-fund", pay),
                confirmed("swap-setup-multisig", convert),
                confirmed("swap-setup-asset", made),
                confirmed("swap-setup-distribute", distribute),
                confirmed("swap-setup-maker", first),
            ]
        }
        "swap-take" => {
            // The maker's nonce is 1 (its first transaction); the swap advances it.
            let offer = offer_of(&cast.maker, plan.nonces.peek(cast.maker.address) - 1, live)?;
            let item = swap(
                &mut plan,
                &cast.taker,
                &offer,
                &cast.maker,
                Signer::Key,
                None,
                None,
            )?;
            plan.nonces.take(cast.maker.address);
            facts.push(Fact::new("offer", "take", offer_id(&offer)));
            vec![confirmed("swap-take", vec![item])]
        }
        "swap-repeat" => {
            // The offer of `swap-take`, built again: the maker's nonce is now above its own.
            let stale = offer_of(&cast.maker, plan.nonces.peek(cast.maker.address) - 2, live)?;
            let item = swap(
                &mut plan,
                &cast.taker,
                &stale,
                &cast.maker,
                Signer::Key,
                None,
                Some("offer_nonce_mismatch"),
            )?;
            vec![refused("swap-repeat", vec![item])]
        }
        "swap-cancelled" => {
            let nonce = plan.nonces.peek(cast.maker.address) - 1;
            let offer = offer_of(&cast.maker, nonce, live)?;
            // Any transaction of the maker cancels it.
            let own = vec![plan.transfer(
                &cast.maker,
                &alone(&cast.maker),
                &[(cast.taker.address, root(1))],
                None,
            )?];
            let item = swap(
                &mut plan,
                &cast.taker2,
                &offer,
                &cast.maker,
                Signer::Key,
                None,
                Some("offer_nonce_mismatch"),
            )?;
            facts.push(Fact::new("offer", "cancelled", offer_id(&offer)));
            vec![
                confirmed("swap-cancelled-own", own),
                refused("swap-cancelled", vec![item]),
            ]
        }
        "swap-expired" => {
            let nonce = plan.nonces.peek(cast.maker.address) - 1;
            // The block the swap is for is the one after the tip: the offer expired at the tip.
            let offer = offer_of(&cast.maker, nonce, ctx.tip)?;
            let item = swap(
                &mut plan,
                &cast.taker2,
                &offer,
                &cast.maker,
                Signer::Key,
                None,
                Some("offer_expired"),
            )?;
            vec![refused("swap-expired", vec![item])]
        }
        "swap-carried-key" => {
            let offer = offer_of(&cast.newcomer, 0, live)?;
            let item = swap(
                &mut plan,
                &cast.taker2,
                &offer,
                &cast.newcomer,
                Signer::Carried,
                None,
                None,
            )?;
            plan.nonces.take(cast.newcomer.address);
            facts.push(Fact::new("offer", "carried-key", offer_id(&offer)));
            vec![confirmed("swap-carried-key", vec![item])]
        }
        "swap-multisig-maker" => {
            let nonce = plan.nonces.peek(cast.multisig.address) - 1;
            let offer = offer_of(&cast.multisig, nonce, live)?;
            let item = swap(
                &mut plan,
                &cast.taker,
                &offer,
                &cast.multisig,
                Signer::Multisig,
                None,
                None,
            )?;
            plan.nonces.take(cast.multisig.address);
            facts.push(Fact::new("offer", "multisig", offer_id(&offer)));
            vec![confirmed("swap-multisig-maker", vec![item])]
        }
        "swap-other-chain" => {
            let nonce = plan.nonces.peek(cast.maker.address) - 1;
            let offer = offer_of(&cast.maker, nonce, live)?;
            let item = swap(
                &mut plan,
                &cast.taker2,
                &offer,
                &cast.maker,
                Signer::Key,
                Some(&other),
                Some("offer_invalid_signature"),
            )?;
            vec![refused("swap-other-chain", vec![item])]
        }
        "swap-maker-next" => {
            let nonce = plan.nonces.peek(cast.maker.address) - 1;
            let offer = offer_of(&cast.maker, nonce, live)?;
            let item = swap(
                &mut plan,
                &cast.taker2,
                &offer,
                &cast.maker,
                Signer::Key,
                None,
                None,
            )?;
            // The swap advanced the maker's nonce to N + 1: its own next transaction is N + 2.
            plan.nonces.take(cast.maker.address);
            let own = vec![plan.transfer(
                &cast.maker,
                &alone(&cast.maker),
                &[(cast.taker.address, root(1))],
                None,
            )?];
            facts.push(Fact::new("offer", "maker-next", offer_id(&offer)));
            vec![
                confirmed("swap-maker-next", vec![item]),
                confirmed("swap-maker-next-own", own),
            ]
        }
        other => return Err(Error(format!("{other} is not a swap stage"))),
    };
    let edge = Edge {
        name,
        assumes: start,
        phases,
    };
    Ok((Staged { edge, facts }, plan.nonces))
}
