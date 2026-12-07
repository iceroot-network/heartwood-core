//! The soak mix (`txgen-soak-mix`): the full mix of the asset release posted at 20 or more
//! transactions a block for the length of a run. The mix is ROOT transfers and burns, votes, transfers
//! and burns of a created asset, metadata updates, time-locked transfers and their claims, hash locks
//! and their claims, and swaps.
//!
//! [`setup`] is the stage `soak-setup` (an ordinary edge stage: pay the cast, create the asset, give it
//! to the cast, put every key on chain). [`Soak`] is the generator of the run: once a block it is told
//! the tip, the slot and what the node shows of the accounts, and gives that block's batch. A batch is
//! the next [`PER_BLOCK`] places of a fixed cycle of operations; the places of the cycle that claim
//! take a claim that is due (a time lock whose unlock slot passed, a hash lock a few blocks old) and
//! are a ROOT transfer when none is. Every choice follows from the seed and from what the node showed,
//! so the same run of the same chain gives the same bytes. Each transaction is honestly signed with
//! the cast's own key.
//!
//! A run that offers the mix to a node at a rising rate (`txgen ramp`) turns on [`Soak::depend_on_blocks`]:
//! a time lock unlocks after the last slot of the round (the forger leaves out a time-locked transfer
//! that unlocks inside it, and the pool then evicts it), a claim is offered only once the block that
//! holds its lock has been seen, and the claims of a batch are built after everything else in it, so
//! that a claim the node refuses leaves no later transaction of its sender with a gap. Without it the
//! batches are what they always were.
//!
//! The nonces of the cast are read from the node every block (the pool's own count for the senders,
//! the confirmed one for the makers of the swaps, whose nonce a taken swap moves), so a transaction
//! the pool turned away, which the run prints with its code, does not leave a gap behind it.

use heartwood_crypto::assets::{Decimals, EscrowId, SwapOffer, hash_lock, native_asset_id};
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Amount, AssetId};

use crate::assets::{Fact, Staged, pointer};
use crate::devnet::Devnet;
use crate::edge::{Edge, confirmed};
use crate::keys::Wallet;
use crate::locks::{HTLC_AMOUNT, least_expiry};
use crate::make::{Maker, built};
use crate::plan::{FUND_ROOT, ONE_ROOT, Plan, Planned, alone, root, vote_entries};
use crate::rng::Rng;
use crate::{Error, Result};

/// The transactions of a block's batch.
pub const PER_BLOCK: usize = 24;

/// The fewest transactions a block, on average, that the run's judge asks for.
pub const MIN_PER_BLOCK: usize = 20;

/// The accounts that send most of the mix.
pub const SENDERS: usize = 12;

/// The accounts that only make offers of swaps.
pub const MAKERS: usize = 2;

/// The voters among the senders.
pub const VOTERS: usize = 4;

/// What each sender and maker is paid, in ROOT, by `soak-setup`.
pub const PAY_ROOT: u128 = 10 * (FUND_ROOT / ONE_ROOT);

/// The fixed supply of the created asset, in base units (two decimals).
pub const SUPPLY: u128 = 1_000_000_000_000;

/// What the cast is given of it each, in base units.
pub const HOLD: u128 = 10_000_000_000;

/// What a swap's maker gives, in base units of the asset, and wants, in whole ROOT.
pub const SWAP_GIVE: u128 = 200;
pub const SWAP_WANT_ROOT: u64 = 2;

/// The slots after the block's slot at which a time-locked entry unlocks, and the slots after the
/// unlock before it is claimed.
pub const TL_AHEAD: u32 = 4;
pub const CLAIM_LAG: u32 = 2;

/// The blocks a hash lock waits before it is claimed, and the blocks past the least expiry it lasts.
pub const HTLC_LAG: u32 = 3;
pub const HTLC_EXTRA: u32 = 60;

/// What a place of the cycle does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A transfer of 1 ROOT.
    Transfer,
    /// A burn of ROOT of the minimum.
    Burn,
    /// A vote that differs from the voter's last.
    Vote,
    /// A transfer of 1 unit of the asset.
    AssetTransfer,
    /// A burn of 1 unit of the asset.
    AssetBurn,
    /// A metadata update of the asset by its creator, to a pointer that is new.
    Metadata,
    /// A time-locked transfer of ROOT.
    TimeLock,
    /// The claim of a time lock that unlocked, or a transfer when none has.
    ClaimTimeLock,
    /// A hash lock of ROOT.
    HtlcLock,
    /// The claim of a hash lock, or a transfer when none is due.
    ClaimHtlc,
    /// A swap of the asset for ROOT, taken by a sender.
    Swap,
}

impl Kind {
    /// The name the run's lines give it.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Transfer => "transfer",
            Kind::Burn => "burn",
            Kind::Vote => "vote",
            Kind::AssetTransfer => "asset-transfer",
            Kind::AssetBurn => "asset-burn",
            Kind::Metadata => "metadata",
            Kind::TimeLock => "time-lock",
            Kind::ClaimTimeLock => "time-lock-claim",
            Kind::HtlcLock => "htlc-lock",
            Kind::ClaimHtlc => "htlc-claim",
            Kind::Swap => "swap",
        }
    }
}

/// The cycle: 24 places, 19 that make something and 5 that claim.
pub const CYCLE: [Kind; 24] = [
    Kind::Transfer,
    Kind::TimeLock,
    Kind::AssetTransfer,
    Kind::Burn,
    Kind::HtlcLock,
    Kind::ClaimTimeLock,
    Kind::Transfer,
    Kind::Swap,
    Kind::AssetTransfer,
    Kind::Vote,
    Kind::ClaimHtlc,
    Kind::Transfer,
    Kind::TimeLock,
    Kind::AssetBurn,
    Kind::Burn,
    Kind::ClaimTimeLock,
    Kind::Transfer,
    Kind::HtlcLock,
    Kind::AssetTransfer,
    Kind::Metadata,
    Kind::Swap,
    Kind::ClaimHtlc,
    Kind::Transfer,
    Kind::ClaimTimeLock,
];

/// The wallets of the soak.
pub struct SoakCast {
    /// Send the mix.
    pub senders: Vec<Wallet>,
    /// Only make offers of swaps.
    pub makers: Vec<Wallet>,
    /// Makes the asset and gives it.
    pub issuer: Wallet,
}

/// The first `count` sender wallets of `seed`: the soak's 12 are the first 12 of any count.
pub fn sender_wallets(seed: &str, count: usize) -> Vec<Wallet> {
    (0..count)
        .map(|i| Wallet::derived(seed, "sk-sender", u32::try_from(i).unwrap_or(0)))
        .collect()
}

impl SoakCast {
    /// The cast of `seed`.
    pub fn new(seed: &str) -> SoakCast {
        let wallet = |label: &str, index: u32| Wallet::derived(seed, label, index);
        SoakCast {
            senders: sender_wallets(seed, SENDERS),
            makers: (0..MAKERS)
                .map(|i| wallet("sk-maker", u32::try_from(i).unwrap_or(0)))
                .collect(),
            issuer: wallet("sk-issuer", 0),
        }
    }

    /// Every account that acts, in a fixed order: the issuer, the senders, the makers.
    pub fn all(&self) -> Vec<&Wallet> {
        let mut all = vec![&self.issuer];
        all.extend(self.senders.iter());
        all.extend(self.makers.iter());
        all
    }

    /// The asset the issuer makes: its first transaction.
    pub fn asset(&self, dev: &Devnet) -> AssetId {
        let chain = &dev.scope.chain;
        native_asset_id(chain.chain_id, &chain.genesis_hash, &self.issuer.address, 1)
    }
}

/// `soak-setup`: the first genesis account pays the cast, the issuer makes the asset and gives it to
/// the senders and makers, and every sender and maker sends one transaction (its key is on chain, so
/// that an offer of a maker needs no carried key). Four confirmed phases.
pub fn setup(
    dev: &Devnet,
    seed: &str,
    tip: u32,
    activation: Option<u32>,
    source_nonce: u64,
) -> Result<Staged> {
    let cast = SoakCast::new(seed);
    let height = tip.saturating_add(1);
    let maker = Maker::new(&dev.scope, dev.params_in_force(height, activation), height);
    let mut plan = Plan::new(&maker);
    let source = crate::stages::source(dev)?;
    plan.nonces.0.push((source.address, source_nonce));
    let outputs: Vec<(Address, Amount)> = cast
        .all()
        .iter()
        .map(|w| (w.address, root_units(PAY_ROOT)))
        .collect();
    let pay = vec![plan.transfer(source, &alone(source), &outputs, None)?];
    let asset = cast.asset(dev);
    let made = vec![plan.item(&cast.issuer, &alone(&cast.issuer), &|b| {
        built(
            b.builder
                .asset_create("Soak Token", "SOK", 2, SUPPLY, None, &[]),
        )
    })?];
    let give: Vec<(Address, Amount)> = cast
        .senders
        .iter()
        .chain(cast.makers.iter())
        .map(|w| (w.address, Amount::new(HOLD)))
        .collect();
    let given = vec![plan.item(&cast.issuer, &alone(&cast.issuer), &|b| {
        built(b.builder.transfer_asset(asset, &give))
    })?];
    let keyed: Vec<Planned> = cast
        .senders
        .iter()
        .chain(cast.makers.iter())
        .enumerate()
        .map(|(i, w)| {
            let to = cast.senders[(i + 1) % cast.senders.len()].address;
            plan.transfer(w, &alone(w), &[(to, root(1))], None)
        })
        .collect::<Result<_>>()?;
    let facts = vec![
        Fact::new("asset", "soak", hex::encode(asset.as_bytes())),
        Fact::new("count", "soak-senders", SENDERS.to_string()),
    ];
    Ok(Staged {
        edge: Edge {
            name: "soak-setup",
            assumes: Vec::new(),
            phases: vec![
                confirmed("soak-setup-pay", pay),
                confirmed("soak-setup-asset", made),
                confirmed("soak-setup-give", given),
                confirmed("soak-setup-keys", keyed),
            ],
        },
        facts,
    })
}

fn root_units(whole: u128) -> Amount {
    Amount::new(whole * ONE_ROOT)
}

/// What the node shows of one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Read {
    /// The account.
    pub address: Address,
    /// The confirmed nonce.
    pub nonce: u64,
    /// The highest nonce among its pooled transactions (the confirmed one when it has none).
    pub mempool_nonce: u64,
}

/// The moment a batch is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tick {
    /// The tip: the batch is for the block after it.
    pub tip: u32,
    /// The slot of the block after the tip.
    pub slot: u32,
}

struct OpenLock {
    id: EscrowId,
    claimant: usize,
    unlock: u32,
    /// The id of the transaction that opens it, as 64 hexadecimal digits.
    tx: String,
    /// Whether a block that holds that transaction has been seen.
    confirmed: bool,
}

struct OpenHash {
    id: EscrowId,
    secret: [u8; 32],
    claimant: usize,
    born: u32,
    tx: String,
    confirmed: bool,
}

/// The blocks past the time a lock is due after which a lock no block ever held is forgotten (a
/// transaction the pool evicted), when the run waits for its block.
pub const STALE_BLOCKS: u32 = 30;

/// What a run that waits for the blocks keeps (see [`Soak::depend_on_blocks`]).
#[derive(Clone, Copy)]
struct Depends {
    /// The slots of a round: a time lock unlocks past them.
    round_slots: u32,
}

/// A claim chosen for a batch and built after the rest of it.
enum Claim {
    Time {
        id: EscrowId,
        claimant: usize,
    },
    Hash {
        id: EscrowId,
        secret: [u8; 32],
        claimant: usize,
    },
}

/// What a voter's votes remember: how many it has drawn, and the entries of the last.
type VoteMemory = (u64, Option<Vec<(String, u16)>>);

struct State {
    seed: String,
    names: Vec<String>,
    votes_on: bool,
    cursor: usize,
    counter: usize,
    meta: u64,
    secrets: u64,
    vote_state: Vec<VoteMemory>,
    locks: Vec<OpenLock>,
    hashes: Vec<OpenHash>,
}

/// The generator of a soak run.
pub struct Soak {
    cast: SoakCast,
    asset: AssetId,
    activation: Option<u32>,
    depends: Option<Depends>,
    st: State,
}

impl Soak {
    /// A generator for `seed` on `dev`, voting for validators among `names`.
    pub fn new(dev: &Devnet, seed: &str, names: Vec<String>, activation: Option<u32>) -> Soak {
        let cast = SoakCast::new(seed);
        let asset = cast.asset(dev);
        Soak {
            cast,
            asset,
            activation,
            depends: None,
            st: State {
                seed: seed.to_owned(),
                names,
                votes_on: false,
                cursor: 0,
                counter: 0,
                meta: 0,
                secrets: 0,
                vote_state: vec![(0, None); VOTERS],
                locks: Vec::new(),
                hashes: Vec::new(),
            },
        }
    }

    /// Wait for the blocks (a run that offers the mix at a rate, where a batch is built before the
    /// last one is in a block): a time lock unlocks `round_slots` slots after the batch's slot and
    /// [`TL_AHEAD`] more, which is past the last slot of any round of that many slots; a claim is
    /// offered only for a lock that [`Soak::confirm`] has seen in a block, and is built after the
    /// other transactions of its batch. Locks no block holds [`STALE_BLOCKS`] after they are due are
    /// forgotten.
    pub fn depend_on_blocks(&mut self, round_slots: u32) {
        self.depends = Some(Depends { round_slots });
    }

    /// Tell the generator which transactions a block holds (the ids as 64 lowercase hexadecimal
    /// digits): the locks they open can be claimed.
    pub fn confirm(&mut self, included: &std::collections::HashSet<String>) {
        for lock in &mut self.st.locks {
            lock.confirmed |= included.contains(&lock.tx);
        }
        for hash in &mut self.st.hashes {
            hash.confirmed |= included.contains(&hash.tx);
        }
    }

    /// The cast.
    pub fn cast(&self) -> &SoakCast {
        &self.cast
    }

    /// The asset.
    pub fn asset(&self) -> AssetId {
        self.asset
    }

    /// Let the votes of the cycle vote (they are ROOT transfers until the node shows the validators
    /// they name online, which the pool asks for).
    pub fn set_votes(&mut self, on: bool) {
        self.st.votes_on = on;
    }

    /// The validators a vote may name: the pool the votes pick from.
    pub fn voted_names(&self) -> &[String] {
        &self.st.names
    }

    /// The addresses whose state a batch is built from.
    pub fn actors(&self) -> Vec<Address> {
        self.cast.all().iter().map(|w| w.address).collect()
    }

    /// The time locks and hash locks that wait to be claimed.
    pub fn open(&self) -> (usize, usize) {
        (self.st.locks.len(), self.st.hashes.len())
    }

    /// The batch for the block after `tick.tip`: `count` transactions, each with its kind.
    pub fn batch(
        &mut self,
        dev: &Devnet,
        tick: Tick,
        reads: &[Read],
        count: usize,
    ) -> Result<Vec<(Kind, Planned)>> {
        let height = tick.tip.saturating_add(1);
        let Soak {
            cast,
            asset,
            activation,
            depends,
            st,
        } = self;
        let asset = *asset;
        let params = dev.params_in_force(height, *activation);
        let maker = Maker::new(&dev.scope, params, height);
        let mut plan = Plan::new(&maker);
        let read = |address: &Address| -> Result<&Read> {
            reads
                .iter()
                .find(|r| r.address == *address)
                .ok_or_else(|| Error("an account of the soak was not read".to_owned()))
        };
        for wallet in cast.all() {
            plan.nonces
                .0
                .push((wallet.address, read(&wallet.address)?.mempool_nonce));
        }
        let senders: Vec<&Wallet> = cast.senders.iter().collect();
        let burn_minimum = params
            .burn_minimum_amount
            .ok_or_else(|| Error("the milestone sets no burn minimum".to_owned()))?;
        let time_locks = params
            .time_lock_params()
            .ok_or_else(|| Error("the milestone sets no time-lock parameters".to_owned()))?;
        let decimals = Decimals::new(18).map_err(|_| Error("the decimals of ROOT".to_owned()))?;
        let entry = time_locks
            .min_entry_base_units(decimals)
            .checked_mul(2)
            .ok_or_else(|| Error("the entry overflows".to_owned()))?;
        let vote_cfg = params
            .vote
            .map(|l| (usize::from(l.min_entries), l.max_basis_points_per_validator));
        let htlc_expiry = least_expiry(dev, height, *activation)?.saturating_add(HTLC_EXTRA);
        let depends = *depends;
        if depends.is_some() {
            st.locks
                .retain(|l| l.confirmed || tick.slot < l.unlock.saturating_add(STALE_BLOCKS));
            st.hashes.retain(|h| {
                h.confirmed
                    || tick.tip < h.born.saturating_add(HTLC_LAG).saturating_add(STALE_BLOCKS)
            });
        }
        let mut deferred: Vec<Claim> = Vec::new();
        let mut out: Vec<(Kind, Planned)> = Vec::with_capacity(count);
        let mut swapped = [false; MAKERS];
        for place in 0..count {
            let wanted = CYCLE[(st.cursor + place) % CYCLE.len()];
            let (from, to) = {
                let from = st.sender();
                (from, (from + 1) % SENDERS)
            };
            let (a, b) = (senders[from], senders[to]);
            let transfer =
                |plan: &mut Plan<'_>| plan.transfer(a, &alone(a), &[(b.address, root(1))], None);
            let (kind, item) = match wanted {
                Kind::Transfer => (Kind::Transfer, transfer(&mut plan)?),
                Kind::Burn => (
                    Kind::Burn,
                    plan.item(a, &alone(a), &|body| {
                        built(body.builder.burn(Amount::new(burn_minimum)))
                    })?,
                ),
                Kind::Vote => match st.vote(cast, &mut plan, vote_cfg)? {
                    Some(item) => (Kind::Vote, item),
                    None => (Kind::Transfer, transfer(&mut plan)?),
                },
                Kind::AssetTransfer => (
                    Kind::AssetTransfer,
                    plan.item(a, &alone(a), &|body| {
                        built(
                            body.builder
                                .transfer_asset(asset, &[(b.address, Amount::new(1))]),
                        )
                    })?,
                ),
                Kind::AssetBurn => (
                    Kind::AssetBurn,
                    plan.item(a, &alone(a), &|body| {
                        built(body.builder.burn_asset(asset, Amount::new(1)))
                    })?,
                ),
                Kind::Metadata => {
                    st.meta += 1;
                    let target = pointer(&format!("{}-soak-{}", st.seed, st.meta))?;
                    let issuer = &cast.issuer;
                    (
                        Kind::Metadata,
                        plan.item(issuer, &alone(issuer), &|body| {
                            built(
                                body.builder
                                    .asset_metadata_update(asset, Some(target.clone())),
                            )
                        })?,
                    )
                }
                Kind::TimeLock => {
                    let ahead = TL_AHEAD.saturating_add(depends.map_or(0, |d| d.round_slots));
                    let unlock = tick.slot.saturating_add(ahead);
                    let item = plan.item(a, &alone(a), &|body| {
                        built(
                            body.builder
                                .time_lock_transfer(AssetId::ROOT, &[(b.address, entry, unlock)]),
                        )
                    })?;
                    st.locks.push(OpenLock {
                        id: EscrowId::time_lock(&item.tx.id(), 0),
                        claimant: to,
                        unlock,
                        tx: item.tx.id().to_hex(),
                        confirmed: false,
                    });
                    (Kind::TimeLock, item)
                }
                Kind::ClaimTimeLock => {
                    let due = st.locks.iter().position(|l| {
                        tick.slot >= l.unlock.saturating_add(CLAIM_LAG)
                            && (depends.is_none() || l.confirmed)
                    });
                    match due {
                        Some(at) if depends.is_some() => {
                            let open = st.locks.remove(at);
                            deferred.push(Claim::Time {
                                id: open.id,
                                claimant: open.claimant,
                            });
                            continue;
                        }
                        Some(at) => {
                            let open = st.locks.remove(at);
                            let c = senders[open.claimant];
                            (
                                Kind::ClaimTimeLock,
                                plan.item(c, &alone(c), &|body| {
                                    built(body.builder.time_lock_claim(AssetId::ROOT, &[open.id]))
                                })?,
                            )
                        }
                        None => (Kind::Transfer, transfer(&mut plan)?),
                    }
                }
                Kind::HtlcLock => {
                    st.secrets += 1;
                    let mut rng = Rng::new(&st.seed, &format!("soak-secret-{}", st.secrets));
                    let mut secret = [0_u8; 32];
                    for chunk in secret.chunks_mut(8) {
                        chunk.copy_from_slice(&rng.next_u64().to_be_bytes());
                    }
                    let lock = hash_lock(&secret);
                    let item = plan.item(a, &alone(a), &|body| {
                        built(body.builder.htlc_lock(
                            AssetId::ROOT,
                            b.address,
                            HTLC_AMOUNT,
                            lock,
                            htlc_expiry,
                        ))
                    })?;
                    st.hashes.push(OpenHash {
                        id: EscrowId::htlc(&item.tx.id()),
                        secret,
                        claimant: to,
                        born: tick.tip,
                        tx: item.tx.id().to_hex(),
                        confirmed: false,
                    });
                    (Kind::HtlcLock, item)
                }
                Kind::ClaimHtlc => {
                    let due = st.hashes.iter().position(|h| {
                        tick.tip >= h.born.saturating_add(HTLC_LAG)
                            && (depends.is_none() || h.confirmed)
                    });
                    match due {
                        Some(at) if depends.is_some() => {
                            let open = st.hashes.remove(at);
                            deferred.push(Claim::Hash {
                                id: open.id,
                                secret: open.secret,
                                claimant: open.claimant,
                            });
                            continue;
                        }
                        Some(at) => {
                            let open = st.hashes.remove(at);
                            let c = senders[open.claimant];
                            (
                                Kind::ClaimHtlc,
                                plan.item(c, &alone(c), &|body| {
                                    built(body.builder.htlc_claim(
                                        AssetId::ROOT,
                                        open.id,
                                        open.secret,
                                    ))
                                })?,
                            )
                        }
                        None => (Kind::Transfer, transfer(&mut plan)?),
                    }
                }
                Kind::Swap => {
                    let index = place % MAKERS;
                    let index = if swapped[index] {
                        (index + 1) % MAKERS
                    } else {
                        index
                    };
                    if swapped[index] {
                        (Kind::Transfer, transfer(&mut plan)?)
                    } else {
                        swapped[index] = true;
                        let from_maker = &cast.makers[index];
                        let offer = SwapOffer::new(
                            from_maker.address,
                            asset,
                            SWAP_GIVE,
                            AssetId::ROOT,
                            u128::from(SWAP_WANT_ROOT) * ONE_ROOT,
                            height.saturating_add(10_000),
                            read(&from_maker.address)?.nonce,
                        )
                        .map_err(|e| Error(format!("the offer: {e}")))?;
                        (
                            Kind::Swap,
                            plan.item(a, &alone(a), &|body| {
                                let witness =
                                    body.offer_witness(&offer, &alone(from_maker), false, None)?;
                                built(body.builder.swap(offer, witness))
                            })?,
                        )
                    }
                }
            };
            out.push((kind, item));
        }
        for claim in deferred {
            out.push(match claim {
                Claim::Time { id, claimant } => {
                    let c = senders[claimant];
                    (
                        Kind::ClaimTimeLock,
                        plan.item(c, &alone(c), &|body| {
                            built(body.builder.time_lock_claim(AssetId::ROOT, &[id]))
                        })?,
                    )
                }
                Claim::Hash {
                    id,
                    secret,
                    claimant,
                } => {
                    let c = senders[claimant];
                    (
                        Kind::ClaimHtlc,
                        plan.item(c, &alone(c), &|body| {
                            built(body.builder.htlc_claim(AssetId::ROOT, id, secret))
                        })?,
                    )
                }
            });
        }
        st.cursor = (st.cursor + count) % CYCLE.len();
        Ok(out)
    }
}

impl State {
    fn sender(&mut self) -> usize {
        let at = self.counter % SENDERS;
        self.counter += 1;
        at
    }

    /// The next vote of a voter, or `None` when the votes are off or no vote that differs was found.
    fn vote(
        &mut self,
        cast: &SoakCast,
        plan: &mut Plan<'_>,
        limits: Option<(usize, u16)>,
    ) -> Result<Option<Planned>> {
        let Some((count, cap)) = limits.filter(|_| self.votes_on) else {
            return Ok(None);
        };
        if self.names.len() < count {
            return Ok(None);
        }
        let voter = self.counter % VOTERS;
        for _ in 0..8 {
            let state = &mut self.vote_state[voter];
            state.0 += 1;
            let mut rng = Rng::new(&self.seed, &format!("soak-vote-{voter}-{}", state.0));
            let entries = vote_entries(&mut rng, &self.names, count, cap);
            let sum: u32 = entries.iter().map(|(_, bp)| u32::from(*bp)).sum();
            if entries.len() != count || sum != 10_000 || state.1.as_ref() == Some(&entries) {
                continue;
            }
            let refs: Vec<(&str, u16)> = entries.iter().map(|(n, bp)| (n.as_str(), *bp)).collect();
            let wallet = &cast.senders[voter];
            let item = plan.item(wallet, &alone(wallet), &|body| {
                built(body.builder.vote(&refs))
            })?;
            state.1 = Some(entries);
            return Ok(Some(item));
        }
        Ok(None)
    }
}
