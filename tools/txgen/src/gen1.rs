//! The stage of the first-generation rehearsal (`txgen-gen1`): a flagship-shaped asset made under a
//! neutral name on a chain built from the distribution profile. The account that pays it is a 2-of-3
//! pool account of the distribution genesis; its seeds are the key files of the ceremony
//! (`<ceremony>/keys/pool_reserve_account.seed`, `pool_reserve_member_0.seed` and so on), which a
//! development run writes locally and which hold no production key.
//!
//! `gen1-flagship` rehearses the shape a launch asset takes: a plain account converted to 2-of-3
//! creates an asset with a fixed supply, a hosted metadata pointer and a distribution list, proposes
//! the authority to a second 2-of-3 account which accepts, vests part of the supply to three accounts
//! in time-locked entries, distributes some by transfers, locks some in a hash lock and exits some
//! with a memo; an exit that names ROOT is refused.
//!
//! Like the single actions of the lock stages, the stage reads the nonce of the accounts that act from
//! the node (the caller passes what it read, 0 when nothing is posted). Every transaction is honestly
//! signed with the keys of the accounts; nothing is altered after signing.

use std::fs;
use std::path::{Path, PathBuf};

use heartwood_crypto::assets::{EscrowId, hash_lock, native_asset_id};
use heartwood_crypto::{Hrp, Milestones};
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Amount, AssetId, ChainIdentity, SigningContext, SigningScope};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::assets::{Fact, Staged, addresses, pointer};
use crate::devnet::Devnet;
use crate::edge::{Edge, confirmed, refused};
use crate::keys::Wallet;
use crate::locks::HTLC_AMOUNT;
use crate::make::{Maker, built};
use crate::plan::{Plan, alone, key, root};
use crate::rng::Rng;
use crate::{Error, Result, fail};

/// The stages of this module.
pub const STAGES: [&str; 1] = ["gen1-flagship"];

/// The validators of the distribution genesis.
pub const VALIDATORS: usize = 53;

/// The pool that pays the flagship rehearsal's accounts when the caller names none.
pub const DEFAULT_FUNDING_POOL: &str = "reserve";

/// What the flagship rehearsal pays each of its two accounts, in whole ROOT.
pub const FLAGSHIP_ROOT: u64 = 1_000;

/// The decimals of the rehearsal asset.
pub const DECIMALS: u8 = 6;

/// The fixed supply of the rehearsal asset, in base units.
pub const SUPPLY: u128 = 1_000_000_000_000;

/// The entries of its distribution list and what each is credited.
pub const LIST_ENTRIES: usize = 16;
pub const LIST_AMOUNT: u128 = 1_000_000;

/// The three vesting entries: each amount, and the slots after the caller's slot at which they unlock.
pub const VEST_AMOUNT: u128 = 10_000_000;
pub const VEST_AHEAD: [u32; 3] = [60, 120, 180];

/// The transfers that distribute some of the supply: recipients and the amount each.
pub const SPREAD_RECIPIENTS: usize = 12;
pub const SPREAD_AMOUNT: u128 = 1_000;

/// What the exit takes, and its memo's length.
pub const EXIT_UNITS: u128 = 5_000;
pub const MEMO_BYTES: usize = 64;

/// How many blocks beyond the least the hash lock of the rehearsal runs.
pub const HTLC_EXTRA: u32 = 200;

/// A 2-of-3 account: its address (the wallet of the account's own seed) and its three members.
pub struct Account {
    /// The account.
    pub account: Wallet,
    /// The three members, by index.
    pub members: Vec<Wallet>,
}

impl Account {
    /// An account of derived wallets, for the tests and for a chain made only of them.
    pub fn derived(seed: &str, label: &str) -> Account {
        Account {
            account: Wallet::derived(seed, label, 0),
            members: (0..3)
                .map(|i| Wallet::derived(seed, &format!("{label}-member"), i))
                .collect(),
        }
    }

    /// The keys of members 0 and 1, which sign.
    pub fn signers(&self) -> Result<[heartwood_crypto::transactions::MemberKey<'_>; 2]> {
        let [m0, m1, _] = self.members.as_slice() else {
            return Err(Error("an account has three members".to_owned()));
        };
        Ok([key(0, m0), key(1, m1)])
    }

    /// The members' public keys, as `multisig_register` takes them.
    pub fn publics(&self) -> Result<[heartwood_primitives::AnyPublicKey; 3]> {
        let [m0, m1, m2] = self.members.as_slice() else {
            return Err(Error("an account has three members".to_owned()));
        };
        Ok([m0.public.clone(), m1.public.clone(), m2.public.clone()])
    }
}

/// The name of validator `index` of the distribution genesis: `validator` and two letters, `aa` for
/// 0 to `ca` for 52.
pub fn validator_name(index: usize) -> String {
    let letter = |n: usize| char::from(b'a' + u8::try_from(n % 26).unwrap_or(0));
    format!("validator{}{}", letter(index / 26), letter(index))
}

/// The names of the distribution genesis's validators.
pub fn validator_names() -> Vec<String> {
    (0..VALIDATORS).map(validator_name).collect()
}

/// The file a ceremony keeps the seed of `label` (such as `pool/reserve/account`) in: the label with `/`
/// as `_`, and `.seed`.
pub fn seed_file(keys: &Path, label: &str) -> PathBuf {
    keys.join(format!("{}.seed", label.replace('/', "_")))
}

fn read_seed(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let text = Zeroizing::new(
        fs::read_to_string(path).map_err(fail(&format!("reading {}", path.display())))?,
    );
    let seed = hex::decode_array::<32>(text.trim())
        .map_err(|_| Error(format!("{} is not 64 hexadecimal digits", path.display())))?;
    Ok(Zeroizing::new(seed))
}

/// The 2-of-3 account of pool `pool` (`developer`, `reserve`, ...) from the key files in `keys`.
pub fn pool_account(keys: &Path, pool: &str) -> Result<Account> {
    let label = format!("pool/{pool}");
    let account = Wallet::from_seed(
        label.clone(),
        *read_seed(&seed_file(keys, &format!("{label}/account")))?,
    );
    let members = (0..3)
        .map(|m| {
            let name = format!("{label}/member/{m}");
            Ok(Wallet::from_seed(
                name.clone(),
                *read_seed(&seed_file(keys, &name))?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Account { account, members })
}

/// A chain of the distribution profile: `genesis/crypto/network.json` and `milestones.json` of a
/// devnet directory, with no `wallets.json` (the distribution genesis takes it away: its keys are the
/// ceremony's), so that the chain has no genesis account that the generator holds and the validators
/// are the 53 of [`validator_names`]. The genesis supply is not read: no stage here uses it.
pub fn load_chain(dir: &Path) -> Result<Devnet> {
    let genesis = dir.join("genesis").join("crypto");
    let read = |name: &str| {
        let path = genesis.join(name);
        fs::read_to_string(&path).map_err(fail(&format!("reading {}", path.display())))
    };
    let network: Value =
        serde_json::from_str(&read("network.json")?).map_err(fail("network.json"))?;
    let text = |key: &str| {
        network
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| Error(format!("network.json has no {key}")))
    };
    let hrp = Hrp::from_text(text("hrp")?)
        .ok_or_else(|| Error("network.json: the hrp is not ice or tice".to_owned()))?;
    let chain_id = network
        .get("chainId")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error("network.json has no chainId".to_owned()))?;
    let genesis_hash = hex::decode_array::<32>(text("genesisHash")?)
        .map_err(fail("network.json: the genesis hash"))?;
    let milestones = Milestones::load_seedbed(&read("milestones.json")?, hrp, chain_id)
        .map_err(fail("milestones.json"))?;
    Ok(Devnet {
        name: text("name")?.to_owned(),
        scope: SigningScope {
            chain: ChainIdentity {
                chain_id,
                genesis_hash,
                hrp,
            },
            context: SigningContext::Chain,
        },
        milestones,
        accounts: Vec::new(),
        validators: validator_names(),
        validator_accounts: Vec::new(),
        genesis_supply: 0,
    })
}

/// The accounts and wallets of the flagship rehearsal.
pub struct Flagship {
    /// The plain account that is converted, creates the asset and holds it.
    pub issuer: Account,
    /// The second 2-of-3 account that accepts the authority.
    pub heir: Account,
    /// The three accounts the vesting entries are for.
    pub vested: Vec<Wallet>,
    /// The third party the hash lock is for.
    pub third: Wallet,
}

impl Flagship {
    /// The rehearsal's cast of `seed`.
    pub fn new(seed: &str) -> Flagship {
        Flagship {
            issuer: Account::derived(seed, "fl-issuer"),
            heir: Account::derived(seed, "fl-heir"),
            vested: (0..3)
                .map(|i| Wallet::derived(seed, "fl-vested", i))
                .collect(),
            third: Wallet::derived(seed, "fl-third", 0),
        }
    }
}

/// What a stage of this module is built from.
pub struct Ctx<'a> {
    /// The chain.
    pub dev: &'a Devnet,
    /// The seed of everything the stage chooses.
    pub seed: &'a str,
    /// The tip the stage is built for.
    pub tip: u32,
    /// The block at which the release takes effect, when the chain's own reading is not right.
    pub activation: Option<u32>,
    /// The pool account that pays the flagship rehearsal's accounts.
    pub funder: &'a Account,
    /// The nonce of each account that acts, as the node shows it.
    pub nonces: &'a [(Address, u64)],
    /// The slot of the block after the tip, as the caller read it (the tip when none).
    pub slot: Option<u32>,
    /// The expiry of the rehearsal's hash lock (the least, plus [`HTLC_EXTRA`], when none).
    pub expiry: Option<u32>,
}

impl Ctx<'_> {
    fn height(&self) -> u32 {
        self.tip.saturating_add(1)
    }

    fn maker(&self) -> Maker<'_> {
        let height = self.height();
        Maker::new(
            &self.dev.scope,
            self.dev.params_in_force(height, self.activation),
            height,
        )
    }
}

/// The accounts whose nonce the stage `name` needs.
pub fn actors(name: &str, funder: &Account, seed: &str) -> Result<Vec<Address>> {
    Ok(match name {
        "gen1-flagship" => {
            let cast = Flagship::new(seed);
            vec![
                funder.account.address,
                cast.issuer.account.address,
                cast.heir.account.address,
            ]
        }
        other => return Err(Error(format!("{other} is not a gen1 stage"))),
    })
}

/// The stage `name`.
pub fn stage(name: &str, ctx: &Ctx<'_>) -> Result<Staged> {
    let known = STAGES
        .iter()
        .find(|known| **known == name)
        .copied()
        .ok_or_else(|| Error(format!("{name} is not a gen1 stage")))?;
    let maker = ctx.maker();
    let mut plan = Plan::new(&maker);
    let mut facts = Vec::new();
    let acting = actors(name, ctx.funder, ctx.seed)?;
    let mut assumes = Vec::new();
    for address in &acting {
        let nonce = ctx
            .nonces
            .iter()
            .find(|(known, _)| known == address)
            .map(|(_, nonce)| *nonce)
            .ok_or_else(|| Error(format!("no nonce was read for an account of {name}")))?;
        plan.nonces.0.push((*address, nonce));
        assumes.push((*address, nonce));
    }
    let phases = flagship(ctx, &mut plan, &mut facts)?;
    Ok(Staged {
        edge: Edge {
            name: known,
            assumes,
            phases,
        },
        facts,
    })
}

fn flagship(
    ctx: &Ctx<'_>,
    plan: &mut Plan<'_>,
    facts: &mut Vec<Fact>,
) -> Result<Vec<crate::edge::Phase>> {
    let cast = Flagship::new(ctx.seed);
    let (issuer, heir) = (&cast.issuer, &cast.heir);
    let funder = ctx.funder;
    let (fund_signers, issuer_signers, heir_signers) =
        (funder.signers()?, issuer.signers()?, heir.signers()?);
    let base = ctx.slot.unwrap_or(ctx.tip);
    let hrp = ctx.dev.hrp();
    let pay = [
        (issuer.account.address, root(FLAGSHIP_ROOT)),
        (heir.account.address, root(FLAGSHIP_ROOT)),
    ];
    let fund = vec![plan.item(&funder.account, &fund_signers, &|b| {
        built(b.builder.transfer(&pay))
    })?];
    let (issuer_publics, heir_publics) = (issuer.publics()?, heir.publics()?);
    let convert = vec![
        plan.item(&issuer.account, &alone(&issuer.account), &|b| {
            built(b.builder.multisig_register(2, &issuer_publics))
        })?,
        plan.item(&heir.account, &alone(&heir.account), &|b| {
            built(b.builder.multisig_register(2, &heir_publics))
        })?,
    ];
    let listed = addresses(ctx.seed, "gen1-list", LIST_ENTRIES);
    let list: Vec<(Address, u128)> = listed.iter().map(|a| (*a, LIST_AMOUNT)).collect();
    let metadata = pointer(&format!("{}-gen1", ctx.seed))?;
    let create = plan.item(&issuer.account, &issuer_signers, &|b| {
        built(b.builder.asset_create(
            "Rehearsal",
            "RHS",
            DECIMALS,
            SUPPLY,
            Some(metadata.clone()),
            &list,
        ))
    })?;
    let chain = &ctx.dev.scope.chain;
    let asset = native_asset_id(
        chain.chain_id,
        &chain.genesis_hash,
        &issuer.account.address,
        create.nonce,
    );
    let propose = vec![plan.item(&issuer.account, &issuer_signers, &|b| {
        built(b.builder.authority_propose(asset, heir.account.address))
    })?];
    let accept = vec![plan.item(&heir.account, &heir_signers, &|b| {
        built(b.builder.authority_accept(asset))
    })?];
    let entries: Vec<(Address, u128, u32)> = cast
        .vested
        .iter()
        .zip(VEST_AHEAD)
        .map(|(wallet, ahead)| (wallet.address, VEST_AMOUNT, base.saturating_add(ahead)))
        .collect();
    let vest = vec![plan.item(&issuer.account, &issuer_signers, &|b| {
        built(b.builder.time_lock_transfer(asset, &entries))
    })?];
    let spread: Vec<(Address, Amount)> = addresses(ctx.seed, "gen1-spread", SPREAD_RECIPIENTS)
        .into_iter()
        .map(|a| (a, Amount::new(SPREAD_AMOUNT)))
        .collect();
    let distribute = vec![plan.item(&issuer.account, &issuer_signers, &|b| {
        built(b.builder.transfer_asset(asset, &spread))
    })?];
    let mut rng = Rng::new(ctx.seed, "gen1-secret");
    let mut secret = [0_u8; 32];
    for chunk in secret.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_be_bytes());
    }
    let expiry = match ctx.expiry {
        Some(expiry) => expiry,
        None => crate::locks::least_expiry(ctx.dev, ctx.height(), ctx.activation)?
            .saturating_add(HTLC_EXTRA),
    };
    let lock = hash_lock(&secret);
    let htlc = plan.item(&issuer.account, &issuer_signers, &|b| {
        built(
            b.builder
                .htlc_lock(asset, cast.third.address, HTLC_AMOUNT, lock, expiry),
        )
    })?;
    let htlc_id = EscrowId::htlc(&htlc.tx.id());
    let memo = Rng::new(ctx.seed, "gen1-exit-memo").letters(MEMO_BYTES);
    let exit = vec![plan.item(&issuer.account, &issuer_signers, &|b| {
        let with = built(b.builder.clone().with_memo(&memo))?;
        built(with.asset_exit(asset, EXIT_UNITS))
    })?];
    let root_exit =
        vec![
            plan.refused(&issuer.account, &issuer_signers, "root_cannot_exit", &|b| {
                let with = built(b.builder.clone().with_memo("destination"))?;
                built(with.asset_exit(AssetId::ROOT, 1))
            })?,
        ];
    facts.push(Fact::new(
        "asset",
        "gen1-flagship",
        hex::encode(asset.as_bytes()),
    ));
    facts.push(Fact::new("lock", "gen1-htlc", htlc_id.to_hex()));
    facts.push(Fact::new("secret", "gen1-htlc", hex::encode(&secret)));
    facts.push(Fact::new("expiry", "gen1-htlc", expiry.to_string()));
    facts.push(Fact::new("memo", "gen1-exit", memo.clone()));
    facts.push(Fact::new(
        "account",
        "gen1-issuer",
        issuer.account.address.to_text(hrp),
    ));
    facts.push(Fact::new(
        "account",
        "gen1-heir",
        heir.account.address.to_text(hrp),
    ));
    for (i, wallet) in cast.vested.iter().enumerate() {
        facts.push(Fact::new(
            "account",
            format!("gen1-vested-{i}"),
            wallet.address.to_text(hrp),
        ));
    }
    Ok(vec![
        confirmed("gen1-flagship-fund", fund),
        confirmed("gen1-flagship-convert", convert),
        confirmed("gen1-flagship-create", vec![create]),
        confirmed("gen1-flagship-propose", propose),
        confirmed("gen1-flagship-accept", accept),
        confirmed("gen1-flagship-vest", vest),
        confirmed("gen1-flagship-distribute", distribute),
        confirmed("gen1-flagship-htlc", vec![htlc]),
        confirmed("gen1-flagship-exit", exit),
        refused("gen1-flagship-exit-refused", root_exit),
    ])
}
