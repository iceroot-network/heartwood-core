//! The stages of the pool cases of the swap milestone (`docs/spec/assets.md` section 11, the pool
//! rules): what a node's pool does with swaps that are pending, which are the cases of the gate
//! row AC4-POOL.
//!
//! A swap advances its maker's nonce, so a pending swap reserves the maker's next nonce: another
//! swap of the maker is refused (`nonce_reserved`), the maker's own transaction takes the nonce
//! and evicts the swap, and a swap of the same offer that pays more replaces the reserved one.
//! Every transaction here is made by the production builders and signed honestly, and the
//! offers are honest offers; what is shown is the order in which the pool sees them. The cases:
//!
//! - `swap-pool-setup`: the cast is paid, an asset made and given to the five makers, and each
//!   maker's first transaction put on chain.
//! - `swap-pool-evict`: a swap is pending; the maker's own transaction arrives next and is
//!   admitted and confirmed, and the swap is gone from every pool (`tx-absent`).
//! - `swap-pool-race`: two takers race for one offer; the first is admitted and confirmed, the
//!   second refused (`nonce_reserved`).
//! - `swap-pool-replace`: a swap is pending; a swap of the same offer that pays twice the floor
//!   replaces it and is confirmed.
//! - `swap-pool-flood`: `--count` swaps (1,000 by default) of different offers of one maker, each
//!   by a taker of its own: one admitted and confirmed, the rest refused (`nonce_reserved`, or
//!   `offer_nonce_mismatch` for those the pool sees after the first swap is in a block, which is
//!   right once the maker's nonce has moved).
//! - `swap-pool-griefing`: a reserving taker holds the maker's nonce with a pending swap, and the
//!   pool displaces it the one way it can (`docs/spec/assets.md` section 13: a swap for the same
//!   offer at a higher fee replaces the reserved one; the pool has no replacement at a nonce the
//!   sender already holds). Ten times in a row a fresh taker's swap of the same offer, paying
//!   one floor more than the one before, takes the reservation, while the second taker's swap of
//!   the same offer at the floor is refused in between (`nonce_reserved`); the second taker then
//!   outbids the last of them and its swap is admitted and confirmed within 15 polls (30 s,
//!   about three blocks). The blocks until it is forged are printed as a measure. The stage
//!   first waits for a new block (at most 24 s; none, and it says so and posts nothing), so the
//!   31 posts start at the beginning of a block interval.
//!
//! The stages print `fact<TAB>tx<TAB>label<TAB>id` for the transactions a scenario's checks name
//! (`tx-absent`, `tx-view`), and each is run once per seed, after the stages before it.

use heartwood_crypto::assets::{SwapOffer, native_asset_id};
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Amount, AssetId};

use crate::assets::{Ctx, Fact, Staged};
use crate::edge::{Edge, Phase, awaited, confirmed, pending, refused};
use crate::keys::Wallet;
use crate::make::{Body, Fee, built};
use crate::plan::{FUND_ROOT, Moved, Nonces, Plan, Planned, alone, root};
use crate::{Error, Result};

/// The stages of the sequence, in the order a scenario runs them.
pub const STAGES: [&str; 6] = [
    "swap-pool-setup",
    "swap-pool-evict",
    "swap-pool-race",
    "swap-pool-replace",
    "swap-pool-flood",
    "swap-pool-griefing",
];

/// The swaps of the flood when the command line names no count.
pub const FLOOD_COUNT: u32 = 1_000;

/// What the maker gives in each offer.
pub const GIVE: u128 = 500;

/// What the maker wants in each offer: ROOT, in whole units.
pub const WANT_ROOT: u64 = 2;

/// The supply of the cast's asset.
pub const SUPPLY: u128 = 1_000_000_000;

/// How much of the asset each maker holds.
pub const MAKER_HOLDS: u128 = 1_000_000;

/// What each taker of the flood is paid, in whole ROOT: the offer's price and the fee.
pub const FLOODER_ROOT: u64 = 10;

/// The times a reserving taker's swap is displaced by a swap of the same offer at a higher fee.
pub const GRIEFS: u32 = 10;

/// The polls the griefing case waits for a new block before its first post: about three block
/// intervals (a poll is 2 s, a block 8 s). The 31 posts that follow then start at the beginning
/// of an interval and end before the next block, which would take the reserving swap.
pub const GRIEF_START_POLLS: u32 = 12;

/// The polls the second taker's swap has to be confirmed in after the last invalidation.
pub const GRIEF_POLLS: u32 = 15;

/// The wallets of the pool stages.
pub struct PoolCast {
    /// Makes the asset and gives it to the makers.
    pub issuer: Wallet,
    /// The makers of the five cases: evict, race, replace, flood, griefing.
    pub makers: Vec<Wallet>,
    /// The takers of the race and the replacement.
    pub takers: Vec<Wallet>,
    /// The reserving takers of the griefing case, one for each of its rounds.
    pub griefers: Vec<Wallet>,
    /// The second taker of the griefing case.
    pub second: Wallet,
    /// The takers of the flood, one per swap.
    pub flooders: Vec<Wallet>,
}

impl PoolCast {
    /// The cast of `seed`, with `flood` takers for the flood.
    pub fn new(seed: &str, flood: u32) -> PoolCast {
        let wallet = |label: &str, index: u32| Wallet::derived(seed, label, index);
        PoolCast {
            issuer: wallet("pl-issuer", 0),
            makers: (0..5).map(|i| wallet("pl-maker", i)).collect(),
            takers: (0..2).map(|i| wallet("pl-taker", i)).collect(),
            griefers: (0..GRIEFS).map(|i| wallet("pl-griefer", i)).collect(),
            second: wallet("pl-second", 0),
            flooders: (0..flood).map(|i| wallet("pl-flooder", i)).collect(),
        }
    }

    /// The asset the issuer makes.
    pub fn asset(&self, ctx: &Ctx<'_>) -> AssetId {
        let chain = &ctx.dev.scope.chain;
        native_asset_id(chain.chain_id, &chain.genesis_hash, &self.issuer.address, 1)
    }

    /// The accounts a stage may leave a nonce on.
    fn all(&self) -> Vec<&Wallet> {
        let mut all = vec![&self.issuer, &self.second];
        all.extend(self.griefers.iter());
        all.extend(self.makers.iter());
        all.extend(self.takers.iter());
        all.extend(self.flooders.iter());
        all
    }
}

/// The stage `name`, with `flood` swaps in the flood and the expiry height `expiry` of the offers
/// (the caller's, or a height far above the tip).
pub fn stage(name: &str, ctx: &Ctx<'_>, expiry: Option<u32>, flood: u32) -> Result<Staged> {
    let at = STAGES
        .iter()
        .position(|known| *known == name)
        .ok_or_else(|| Error(format!("{name} is not a pool stage")))?;
    let mut nonces = Nonces(Vec::new());
    for (position, earlier) in STAGES.iter().enumerate().take(at + 1) {
        let made = one(
            earlier,
            ctx,
            std::mem::replace(&mut nonces, Nonces(Vec::new())),
            expiry,
            flood,
        )?;
        nonces = made.1;
        if position == at {
            return Ok(made.0);
        }
    }
    Err(Error(format!("{name}: no stage")))
}

fn tx_fact(label: &str, item: &Planned) -> Fact {
    Fact::new("tx", label, hex::encode(&item.tx.id().0))
}

#[allow(clippy::too_many_lines)]
fn one(
    name: &'static str,
    ctx: &Ctx<'_>,
    before: Nonces,
    expiry: Option<u32>,
    flood: u32,
) -> Result<(Staged, Nonces)> {
    let maker = ctx.maker();
    let cast = PoolCast::new(ctx.seed, flood);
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
    let offer_of = |from: &Wallet, give: u128, maker_nonce: u64| -> Result<SwapOffer> {
        SwapOffer::new(
            from.address,
            asset,
            give,
            AssetId::ROOT,
            u128::from(WANT_ROOT) * crate::plan::ONE_ROOT,
            live,
            maker_nonce,
        )
        .map_err(|e| Error(format!("the offer: {e}")))
    };
    // The taker's swap of `offer` of `from`; `refusal` is the code a refused swap expects.
    let swap = |plan: &mut Plan<'_>,
                taker: &Wallet,
                offer: &SwapOffer,
                from: &Wallet,
                fee: Fee,
                refusal: Option<&'static str>|
     -> Result<Planned> {
        let body = |b: &Body<'_>| {
            let witness = b.offer_witness(offer, &alone(from), false, None)?;
            built(b.builder.swap(*offer, witness))
        };
        match refusal {
            Some(code) => plan.refused(taker, &alone(taker), code, &body),
            None => plan.item_fee(taker, &alone(taker), fee, &body),
        }
    };
    // The maker's own transaction: a payment of 1 ROOT to the issuer.
    let own = |plan: &mut Plan<'_>, from: &Wallet| -> Result<Planned> {
        plan.transfer(from, &alone(from), &[(cast.issuer.address, root(1))], None)
    };
    let maker_nonce = |plan: &Plan<'_>, from: &Wallet| plan.nonces.peek(from.address) - 1;
    let phases: Vec<Phase> = match name {
        "swap-pool-setup" => {
            let source = crate::stages::source(ctx.dev)?;
            plan.nonces.0.push((source.address, ctx.source_nonce));
            let mut paid: Vec<(Address, Amount)> =
                vec![(cast.issuer.address, Amount::new(FUND_ROOT))];
            for w in cast
                .makers
                .iter()
                .chain(cast.takers.iter())
                .chain(cast.griefers.iter())
                .chain([&cast.second])
            {
                paid.push((w.address, Amount::new(FUND_ROOT)));
            }
            let mut pay = vec![plan.transfer(source, &alone(source), &paid, None)?];
            for chunk in cast.flooders.chunks(250) {
                let outputs: Vec<(Address, Amount)> = chunk
                    .iter()
                    .map(|w| (w.address, root(FLOODER_ROOT)))
                    .collect();
                pay.push(plan.transfer(source, &alone(source), &outputs, None)?);
            }
            let made = vec![plan.item(&cast.issuer, &alone(&cast.issuer), &|b| {
                built(
                    b.builder
                        .asset_create("Pool Token", "POOL", 2, SUPPLY, None, &[]),
                )
            })?];
            let give: Vec<(Address, Amount)> = cast
                .makers
                .iter()
                .map(|w| (w.address, Amount::new(MAKER_HOLDS)))
                .collect();
            let distribute = vec![plan.item(&cast.issuer, &alone(&cast.issuer), &|b| {
                built(b.builder.transfer_asset(asset, &give))
            })?];
            let mut first = Vec::new();
            for w in &cast.makers {
                first.push(own(&mut plan, w)?);
            }
            facts.push(Fact::new("asset", "pool", hex::encode(asset.as_bytes())));
            for (label, w) in [
                ("issuer", &cast.issuer),
                ("griefer", &cast.griefers[0]),
                ("second", &cast.second),
            ] {
                facts.push(Fact::new(
                    "account",
                    format!("pool-{label}"),
                    w.address.to_text(ctx.dev.hrp()),
                ));
            }
            for (i, w) in cast.makers.iter().enumerate() {
                facts.push(Fact::new(
                    "account",
                    format!("pool-maker-{i}"),
                    w.address.to_text(ctx.dev.hrp()),
                ));
            }
            vec![
                confirmed("swap-pool-setup-fund", pay),
                confirmed("swap-pool-setup-asset", made),
                confirmed("swap-pool-setup-distribute", distribute),
                confirmed("swap-pool-setup-makers", first),
            ]
        }
        "swap-pool-evict" => {
            let from = &cast.makers[0];
            let offer = offer_of(from, GIVE, maker_nonce(&plan, from))?;
            let item = swap(&mut plan, &cast.takers[0], &offer, from, Fee::Floor, None)?;
            // The maker's own transaction takes the nonce the swap would advance the maker to.
            let next = own(&mut plan, from)?;
            // The swap is evicted: its taker's nonce is not used.
            plan.nonces.release(cast.takers[0].address);
            facts.push(tx_fact("pool-evict-swap", &item));
            facts.push(tx_fact("pool-evict-own", &next));
            vec![
                pending("swap-pool-evict-swap", vec![item]),
                confirmed("swap-pool-evict-own", vec![next]),
            ]
        }
        "swap-pool-race" => {
            let from = &cast.makers[1];
            let offer = offer_of(from, GIVE, maker_nonce(&plan, from))?;
            let first = swap(&mut plan, &cast.takers[0], &offer, from, Fee::Floor, None)?;
            let second = swap(
                &mut plan,
                &cast.takers[1],
                &offer,
                from,
                Fee::Floor,
                Some("nonce_reserved"),
            )?;
            plan.nonces.take(from.address);
            facts.push(tx_fact("pool-race-first", &first));
            facts.push(tx_fact("pool-race-second", &second));
            vec![
                pending("swap-pool-race-first", vec![first.clone()]),
                refused("swap-pool-race-second", vec![second]),
                awaited("swap-pool-race-first", vec![first], 150),
            ]
        }
        "swap-pool-replace" => {
            let from = &cast.makers[2];
            let offer = offer_of(from, GIVE, maker_nonce(&plan, from))?;
            let first = swap(&mut plan, &cast.takers[0], &offer, from, Fee::Floor, None)?;
            let second = swap(&mut plan, &cast.takers[1], &offer, from, Fee::Double, None)?;
            plan.nonces.take(from.address);
            // The first swap is replaced: its taker's nonce is not used.
            plan.nonces.release(cast.takers[0].address);
            facts.push(tx_fact("pool-replace-first", &first));
            facts.push(tx_fact("pool-replace-second", &second));
            vec![
                pending("swap-pool-replace-first", vec![first]),
                pending("swap-pool-replace-second", vec![second.clone()]),
                awaited("swap-pool-replace-second", vec![second], 150),
            ]
        }
        "swap-pool-flood" => {
            let from = &cast.makers[3];
            let n = maker_nonce(&plan, from);
            let mut items = Vec::new();
            for (i, taker) in cast.flooders.iter().enumerate() {
                let give = GIVE + u128::try_from(i).map_err(|e| Error(e.to_string()))?;
                let offer = offer_of(from, give, n)?;
                let refusal = (i > 0).then_some("nonce_reserved");
                let mut item = swap(&mut plan, taker, &offer, from, Fee::Floor, refusal)?;
                // The swaps posted after the first one is in a block meet a maker whose nonce has
                // moved, and the pool then refuses them for the offer's nonce.
                if i > 0 {
                    item.moved = Some(Moved {
                        account: from.address,
                        past: n,
                        code: "offer_nonce_mismatch",
                    });
                }
                items.push(item);
            }
            let Some((admitted, rest)) = items.split_first() else {
                return Err(Error(
                    "the flood has no swap: --count is 1 or more".to_owned(),
                ));
            };
            plan.nonces.take(from.address);
            facts.push(tx_fact("pool-flood-first", admitted));
            facts.push(Fact::new("count", "pool-flood", items.len().to_string()));
            let mut out = vec![pending("swap-pool-flood-first", vec![admitted.clone()])];
            if !rest.is_empty() {
                out.push(refused("swap-pool-flood-rest", rest.to_vec()));
            }
            out.push(awaited(
                "swap-pool-flood-first",
                vec![admitted.clone()],
                150,
            ));
            out
        }
        "swap-pool-griefing" => {
            let from = &cast.makers[4];
            let offer = offer_of(from, GIVE, maker_nonce(&plan, from))?;
            // First wait for a new block: nothing is posted until one has come.
            let mut out = vec![awaited(
                "swap-pool-griefing-start",
                Vec::new(),
                GRIEF_START_POLLS,
            )];
            for (round, griefer) in cast.griefers.iter().enumerate() {
                // Each round's swap pays one floor more than the round before, so it takes the
                // reservation from it (the pool replaces a swap of the same offer that pays more).
                let paid =
                    Fee::Multiple(u32::try_from(round).unwrap_or(u32::MAX).saturating_add(1));
                let reserving = swap(&mut plan, griefer, &offer, from, paid, None)?;
                // The second taker pays the floor: not above the reserving swap's fee.
                let blocked = swap(
                    &mut plan,
                    &cast.second,
                    &offer,
                    from,
                    Fee::Floor,
                    Some("nonce_reserved"),
                )?;
                if round == 0 {
                    facts.push(tx_fact("pool-grief-first", &reserving));
                }
                out.push(pending("swap-pool-griefing-reserve", vec![reserving]));
                out.push(refused("swap-pool-griefing-blocked", vec![blocked]));
            }
            // The second taker outbids the last of the reserving swaps and is forged.
            let above = Fee::Multiple(GRIEFS.saturating_add(1));
            let last = swap(&mut plan, &cast.second, &offer, from, above, None)?;
            plan.nonces.take(from.address);
            facts.push(tx_fact("pool-grief-second", &last));
            out.push(pending("swap-pool-griefing-second", vec![last.clone()]));
            out.push(awaited(
                "swap-pool-griefing-second",
                vec![last],
                GRIEF_POLLS,
            ));
            out
        }
        other => return Err(Error(format!("{other} is not a pool stage"))),
    };
    let edge = Edge {
        name,
        assumes: start,
        phases,
    };
    Ok((Staged { edge, facts }, plan.nonces))
}
