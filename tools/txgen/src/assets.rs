//! The stages of the asset release's first milestone (`seedbed.assets`): the transactions of
//! `docs/spec/assets.md` sections 4.1 to 4.5 and 4.10 made with the production builders, signed by
//! the cast's own keys, and the refusals each of them expects. Every stage is a function of the
//! seed and of the chain's identity, like the stages of the identity release; a later stage never
//! reads an answer of an earlier one: the asset ids follow from the creator and the nonce, and the
//! nonces follow from the stages before it, which [`stage`] builds again to count them.
//!
//! - `asset-setup`: the cast is paid and its multisig account is registered (round 1, before the
//!   release takes effect).
//! - `asset-early`: built under the parameters of the activation block and posted while the next
//!   block is still before it: a creation and a transfer of an asset id, each refused.
//! - `asset-create`: a creation with an empty list and a creation with a 256-entry list.
//! - `asset-distribute`: two transfers of 256 recipients and one of 12.
//! - `asset-burn`: a burn of part of the supply.
//! - `asset-metadata`: an update of the pointer, then the identical update, refused.
//! - `asset-authority`: a proposal, the proposal replaced by one to the multisig account, its
//!   acceptance by two local keys, the renounce, and an update after it, refused.
//! - `asset-exit`: an exit with a 64-byte memo; an exit of ROOT, a transfer of an id nobody
//!   registered and an exit above the balance, each refused.
//! - `asset-cancel` (named only, never part of [`STAGES`]): after `asset-exit`, the lister proposes
//!   the authority of the second asset to the first proposed account and cancels its own proposal;
//!   the proposed account's acceptance after the cancel is refused.
//! - `asset-builder-refusals`: asks the production body readers for the seven bodies that are
//!   refused at decode, and records the code of each; posts nothing.
//!
//! Nothing here alters a byte after signing, and no transaction that the builders refuse to make
//! is posted: a case that cannot be built is a case of `asset-builder-refusals`, which a node's
//! decoder judges on the stored `body.decode` records and not on a posted transaction.

use heartwood_crypto::assets::{
    AssetBodyError, AssetCreate, AssetName, AssetSymbol, Decimals, DistributionEntry, MetadataRef,
    MetadataUri, native_asset_id,
};
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Amount, AssetId};

use crate::devnet::Devnet;
use crate::edge::{Edge, Phase, confirmed, refused};
use crate::keys::Wallet;
use crate::make::{Maker, built};
use crate::plan::{Cast, Nonces, Plan, alone, key};
use crate::rng::Rng;
use crate::{Error, Result, fail};

/// The stages of this module, in the order a scenario runs them.
pub const STAGES: [&str; 8] = [
    "asset-setup",
    "asset-early",
    "asset-create",
    "asset-distribute",
    "asset-burn",
    "asset-metadata",
    "asset-authority",
    "asset-exit",
];

/// The stages that follow [`STAGES`] and run only when named: the default runs and the recipes
/// that list [`STAGES`] stay as they were.
pub const OPTIONAL: [&str; 1] = ["asset-cancel"];

/// Every stage, in the order the nonces are counted: [`STAGES`], then [`OPTIONAL`].
fn every() -> Vec<&'static str> {
    STAGES.iter().chain(OPTIONAL.iter()).copied().collect()
}

/// The supply of the first asset: 10^9 base units of two decimals.
pub const FIRST_SUPPLY: u128 = 1_000_000_000;

/// The supply of the second asset, the one with the full list: 10^12 base units of six decimals.
pub const SECOND_SUPPLY: u128 = 1_000_000_000_000;

/// What each entry of the second asset's list is credited.
pub const LIST_AMOUNT: u128 = 1_000;

/// The entries of the longest distribution list and of the widest transfer.
pub const WIDE: usize = 256;

/// The bytes of the memo of the exit.
pub const EXIT_MEMO_BYTES: usize = 64;

/// What a stage gives a later reader besides its transactions: a line `fact<TAB>kind<TAB>label<TAB>value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    /// What the value is (`asset`, `lock`, `secret`, `offer`, `account`).
    pub kind: &'static str,
    /// The name a scenario's checks and later steps call it by.
    pub label: String,
    /// The value, hexadecimal for an id.
    pub value: String,
}

impl Fact {
    /// A fact.
    pub fn new(kind: &'static str, label: impl Into<String>, value: impl Into<String>) -> Fact {
        Fact {
            kind,
            label: label.into(),
            value: value.into(),
        }
    }

    /// The line the command prints.
    pub fn line(&self) -> String {
        format!("fact\t{}\t{}\t{}", self.kind, self.label, self.value)
    }
}

/// A stage: its phases and what it makes known.
pub struct Staged {
    /// The phases.
    pub edge: Edge,
    /// The facts.
    pub facts: Vec<Fact>,
}

/// What a stage is built from.
pub struct Ctx<'a> {
    /// The chain.
    pub dev: &'a Devnet,
    /// The cast of the seed.
    pub cast: &'a Cast,
    /// The seed text.
    pub seed: &'a str,
    /// The tip the stage is built for: its transactions are priced for the block after it.
    pub tip: u32,
    /// The block at which the release takes effect, read from the chain by the caller.
    pub activation: Option<u32>,
    /// The nonce of the first genesis account (which pays).
    pub source_nonce: u64,
}

impl Ctx<'_> {
    /// The height of the block the stage's transactions are for.
    pub fn height(&self) -> u32 {
        self.tip.saturating_add(1)
    }

    /// A maker for the block after the tip, under the parameters in force there.
    pub fn maker(&self) -> Maker<'_> {
        let height = self.height();
        let params = self.dev.params_in_force(height, self.activation);
        Maker::new(&self.dev.scope, params, height)
    }

    /// The asset that `creator` makes with its transaction number `nonce`.
    pub fn asset(&self, creator: &Address, nonce: u64) -> AssetId {
        let chain = &self.dev.scope.chain;
        native_asset_id(chain.chain_id, &chain.genesis_hash, creator, nonce)
    }
}

/// `count` distinct addresses nobody holds, drawn from the seed under `label`.
pub fn addresses(seed: &str, label: &str, count: usize) -> Vec<Address> {
    let mut rng = Rng::new(seed, label);
    let mut out: Vec<Address> = Vec::with_capacity(count);
    while out.len() < count {
        let mut bytes = [0_u8; 32];
        for chunk in bytes.chunks_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_be_bytes());
        }
        let address = Address::from_bytes(bytes);
        if !out.contains(&address) {
            out.push(address);
        }
    }
    out
}

/// The wallets and values of the asset stages that follow from the cast.
struct Roles<'a> {
    /// Makes the first asset, distributes, burns, updates and proposes.
    creator: &'a Wallet,
    /// Holds some of the first asset, exits, and is the account of the refusals.
    holder: &'a Wallet,
    /// Makes the second asset, the one with the full list.
    lister: &'a Wallet,
    /// The account the first proposal names, and that the second proposal replaces.
    first_proposed: &'a Wallet,
}

fn roles(cast: &Cast) -> Result<Roles<'_>> {
    let [creator, holder, lister, first_proposed] = cast.payers.as_slice() else {
        return Err(Error("the cast has four payers".to_owned()));
    };
    Ok(Roles {
        creator,
        holder,
        lister,
        first_proposed,
    })
}

/// The metadata pointer the update sets.
pub fn pointer(seed: &str) -> Result<MetadataRef> {
    let mut rng = Rng::new(seed, "asset-pointer");
    let uri =
        MetadataUri::parse(format!("https://example.org/{}.json", rng.letters(10)).as_bytes())
            .map_err(fail("the metadata uri"))?;
    let mut content_hash = [0_u8; 32];
    for chunk in content_hash.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_be_bytes());
    }
    Ok(MetadataRef { uri, content_hash })
}

/// The first asset's creation: the creator's first transaction after `asset-setup`.
pub const FIRST_CREATE_NONCE: u64 = 1;

/// The asset ids of the two creations: (first, second).
pub fn asset_ids(dev: &Devnet, cast: &Cast) -> Result<(AssetId, AssetId)> {
    let r = roles(cast)?;
    let chain = &dev.scope.chain;
    let make = |wallet: &Wallet| {
        native_asset_id(
            chain.chain_id,
            &chain.genesis_hash,
            &wallet.address,
            FIRST_CREATE_NONCE,
        )
    };
    Ok((make(r.creator), make(r.lister)))
}

/// The nonces the stages leave behind, as the runner checks them before a stage starts: every
/// account that an earlier stage used, with the nonce of its last transaction.
fn assumed(nonces: &Nonces, senders: &[&Wallet], skip: &[Address]) -> Vec<(Address, u64)> {
    senders
        .iter()
        .filter(|wallet| !skip.contains(&wallet.address))
        .filter_map(|wallet| {
            let last = nonces.peek(wallet.address) - 1;
            (last > 0).then_some((wallet.address, last))
        })
        .collect()
}

/// The stage `name`, built for `ctx`.
pub fn stage(name: &str, ctx: &Ctx<'_>) -> Result<Staged> {
    let order = every();
    let at = order
        .iter()
        .position(|known| *known == name)
        .ok_or_else(|| Error(format!("{name} is not an asset stage")))?;
    let mut nonces = Nonces(Vec::new());
    for (position, earlier) in order.iter().enumerate().take(at + 1) {
        let last = position == at;
        let made = one(
            earlier,
            ctx,
            std::mem::replace(&mut nonces, Nonces(Vec::new())),
        )?;
        nonces = made.1;
        if last {
            return Ok(made.0);
        }
    }
    Err(Error(format!("{name}: no stage")))
}

fn first_listed(seed: &str) -> Vec<Address> {
    addresses(seed, "asset-first-list", 3 * WIDE + 12)
}

/// Build the stage `name` with the nonces `before`, and give back the nonces after it.
fn one(name: &str, ctx: &Ctx<'_>, before: Nonces) -> Result<(Staged, Nonces)> {
    let maker = ctx.maker();
    let r = roles(ctx.cast)?;
    let cast = ctx.cast;
    let mut plan = Plan::new(&maker);
    plan.nonces = before;
    let senders = [
        r.creator,
        r.holder,
        r.lister,
        r.first_proposed,
        &cast.multisig,
    ];
    let start = assumed(&plan.nonces, &senders, &[]);
    let mut facts = Vec::new();
    let (first, second) = asset_ids(ctx.dev, cast)?;
    let phases: Vec<Phase> = match name {
        "asset-setup" => {
            let source = crate::stages::source(ctx.dev)?;
            plan.nonces.0.push((source.address, ctx.source_nonce));
            let outputs: Vec<(Address, Amount)> = cast
                .funded()
                .iter()
                .map(|wallet| (wallet.address, Amount::new(crate::plan::FUND_ROOT)))
                .collect();
            let pay = vec![plan.transfer(source, &alone(source), &outputs, None)?];
            let [m0, m1, m2] = cast.members.as_slice() else {
                return Err(Error("the cast has three multisig members".to_owned()));
            };
            let publics = [m0.public.clone(), m1.public.clone(), m2.public.clone()];
            let convert = vec![plan.item(&cast.multisig, &alone(&cast.multisig), &|b| {
                built(b.builder.multisig_register(2, &publics))
            })?];
            facts.push(Fact::new(
                "account",
                "multisig",
                cast.multisig.address.to_text(ctx.dev.hrp()),
            ));
            vec![
                confirmed("asset-setup-fund", pay),
                confirmed("asset-setup-multisig", convert),
            ]
        }
        "asset-early" => {
            // Built under the values of the block at which the release takes effect, so that the
            // bodies decode; the node judges them by the values of the block after its tip.
            let height = ctx.activation.unwrap_or_else(|| ctx.height());
            let early = Maker::new(
                &ctx.dev.scope,
                ctx.dev.params_in_force(height, Some(height)),
                height,
            );
            let mut early_plan = Plan::new(&early);
            early_plan.nonces = std::mem::replace(&mut plan.nonces, Nonces(Vec::new()));
            let items = vec![
                early_plan.refused(r.holder, &alone(r.holder), "reserved_type", &|b| {
                    built(
                        b.builder
                            .asset_create("Early", "EARLY", 2, 1_000, None, &[]),
                    )
                })?,
                early_plan.refused(r.holder, &alone(r.holder), "asset_not_accepted", &|b| {
                    built(
                        b.builder
                            .transfer_asset(first, &[(cast.fresh, Amount::new(1))]),
                    )
                })?,
            ];
            plan.nonces = std::mem::replace(&mut early_plan.nonces, Nonces(Vec::new()));
            vec![refused("asset-early-refused", items)]
        }
        "asset-create" => {
            let listed = addresses(ctx.seed, "asset-second-list", WIDE);
            let list: Vec<(Address, u128)> = listed.iter().map(|a| (*a, LIST_AMOUNT)).collect();
            let items = vec![
                plan.item(r.creator, &alone(r.creator), &|b| {
                    built(
                        b.builder
                            .asset_create("Gold", "GLD", 2, FIRST_SUPPLY, None, &[]),
                    )
                })?,
                plan.item(r.lister, &alone(r.lister), &|b| {
                    built(
                        b.builder
                            .asset_create("Spread", "SPR", 6, SECOND_SUPPLY, None, &list),
                    )
                })?,
            ];
            facts.push(Fact::new("asset", "first", hex::encode(first.as_bytes())));
            facts.push(Fact::new("asset", "second", hex::encode(second.as_bytes())));
            for (index, address) in listed.iter().enumerate().take(3) {
                facts.push(Fact::new(
                    "account",
                    format!("second-listed-{index}"),
                    address.to_text(ctx.dev.hrp()),
                ));
            }
            vec![confirmed("asset-create", items)]
        }
        "asset-distribute" => {
            let all = first_listed(ctx.seed);
            let mut one_list = all[..WIDE].to_vec();
            // The holder gets its share in the first transfer: it exits later.
            one_list[0] = r.holder.address;
            let lines = |slice: &[Address], amount: u128| -> Vec<(Address, Amount)> {
                slice
                    .iter()
                    .map(|a| (*a, Amount::new(amount)))
                    .collect::<Vec<_>>()
            };
            let (a, b2, c) = (
                lines(&one_list, 100),
                lines(&all[WIDE..2 * WIDE], 50),
                lines(&all[2 * WIDE..2 * WIDE + 12], 25),
            );
            let items = vec![
                plan.item(r.creator, &alone(r.creator), &|b| {
                    built(b.builder.transfer_asset(first, &a))
                })?,
                plan.item(r.creator, &alone(r.creator), &|b| {
                    built(b.builder.transfer_asset(first, &b2))
                })?,
                plan.item(r.creator, &alone(r.creator), &|b| {
                    built(b.builder.transfer_asset(first, &c))
                })?,
            ];
            facts.push(Fact::new(
                "account",
                "holder",
                r.holder.address.to_text(ctx.dev.hrp()),
            ));
            vec![confirmed("asset-distribute", items)]
        }
        "asset-burn" => {
            let items = vec![plan.item(r.creator, &alone(r.creator), &|b| {
                built(b.builder.burn_asset(first, Amount::new(1_000)))
            })?];
            vec![confirmed("asset-burn", items)]
        }
        "asset-metadata" => {
            let target = pointer(ctx.seed)?;
            let update = |b: &crate::make::Body<'_>| {
                built(b.builder.asset_metadata_update(first, Some(target.clone())))
            };
            let items = vec![plan.item(r.creator, &alone(r.creator), &update)?];
            let same =
                vec![plan.refused(r.creator, &alone(r.creator), "metadata_unchanged", &update)?];
            vec![
                confirmed("asset-metadata", items),
                refused("asset-metadata-refused", same),
            ]
        }
        "asset-authority" => {
            let [m0, m1, _] = cast.members.as_slice() else {
                return Err(Error("the cast has three multisig members".to_owned()));
            };
            let multisig = &cast.multisig;
            let signers = [key(0, m0), key(1, m1)];
            let proposals = vec![
                plan.item(r.creator, &alone(r.creator), &|b| {
                    built(b.builder.authority_propose(first, r.first_proposed.address))
                })?,
                plan.item(r.creator, &alone(r.creator), &|b| {
                    built(b.builder.authority_propose(first, multisig.address))
                })?,
            ];
            let accept = vec![plan.item(multisig, &signers, &|b| {
                built(b.builder.authority_accept(first))
            })?];
            let renounce = vec![plan.item(multisig, &signers, &|b| {
                built(b.builder.authority_renounce(first))
            })?];
            let after = vec![
                plan.refused(multisig, &signers, "authority_renounced", &|b| {
                    built(b.builder.asset_metadata_update(first, None))
                })?,
            ];
            vec![
                confirmed("asset-authority-propose", proposals),
                confirmed("asset-authority-accept", accept),
                confirmed("asset-authority-renounce", renounce),
                refused("asset-authority-refused", after),
            ]
        }
        "asset-exit" => {
            let mut rng = Rng::new(ctx.seed, "asset-exit-memo");
            let memo = rng.letters(EXIT_MEMO_BYTES);
            let exit = |b: &crate::make::Body<'_>| {
                let with = built(b.builder.clone().with_memo(&memo))?;
                built(with.asset_exit(first, 7))
            };
            let items = vec![plan.item(r.holder, &alone(r.holder), &exit)?];
            let unregistered = AssetId::from_bytes([0xAB; 32]);
            let refusals = vec![
                plan.refused(r.holder, &alone(r.holder), "root_cannot_exit", &|b| {
                    let with = built(b.builder.clone().with_memo("destination"))?;
                    built(with.asset_exit(AssetId::ROOT, 1))
                })?,
                plan.refused(r.holder, &alone(r.holder), "asset_not_found", &|b| {
                    built(
                        b.builder
                            .transfer_asset(unregistered, &[(cast.fresh, Amount::new(1))]),
                    )
                })?,
                plan.refused(r.holder, &alone(r.holder), "insufficient_balance", &|b| {
                    let with = built(b.builder.clone().with_memo("too much"))?;
                    built(with.asset_exit(first, FIRST_SUPPLY))
                })?,
            ];
            facts.push(Fact::new("memo", "exit", memo.clone()));
            // Named by its id, so that a check finds this exit whatever other exits the run posted.
            facts.push(Fact::new("tx", "exit", hex::encode(&items[0].tx.id().0)));
            vec![
                confirmed("asset-exit", items),
                refused("asset-exit-refused", refusals),
            ]
        }
        "asset-cancel" => {
            // The lister still holds the authority of the second asset: nothing before this stage
            // proposes, accepts or renounces it.
            let propose = vec![plan.item(r.lister, &alone(r.lister), &|b| {
                built(
                    b.builder
                        .authority_propose(second, r.first_proposed.address),
                )
            })?];
            let cancel = vec![plan.item(r.lister, &alone(r.lister), &|b| {
                built(b.builder.authority_cancel(second))
            })?];
            let after = vec![plan.refused(
                r.first_proposed,
                &alone(r.first_proposed),
                "not_pending_holder",
                &|b| built(b.builder.authority_accept(second)),
            )?];
            vec![
                confirmed("asset-cancel-propose", propose),
                confirmed("asset-cancel", cancel),
                refused("asset-cancel-refused", after),
            ]
        }
        other => return Err(Error(format!("{other} is not an asset stage"))),
    };
    let edge = Edge {
        name: every()
            .into_iter()
            .find(|known| *known == name)
            .ok_or_else(|| Error(format!("{name} is not an asset stage")))?,
        assumes: start,
        phases,
    };
    Ok((Staged { edge, facts }, plan.nonces))
}

/// One case of `asset-builder-refusals`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuilderCase {
    /// What the case is.
    pub name: &'static str,
    /// The code the specification gives it.
    pub expected: &'static str,
    /// The code the production body reader answered, `accepted` when it built the body.
    pub got: String,
}

impl BuilderCase {
    /// Whether the reader answered as the specification says.
    pub fn agrees(&self) -> bool {
        self.expected == self.got
    }
}

fn create_code(
    name: &str,
    symbol: &str,
    supply: u128,
    entries: Vec<DistributionEntry>,
) -> std::result::Result<AssetCreate, AssetBodyError> {
    AssetCreate::new(
        AssetName::parse(name.as_bytes())?,
        AssetSymbol::parse(symbol.as_bytes())?,
        Decimals::new(2)?,
        supply,
        None,
        entries,
    )
}

/// What the production memo encoder ([`heartwood_crypto::transactions::Memo`], the one every
/// builder's `with_memo` uses) answers for a memo of `len` bytes: `accepted`, or the specification's
/// code (`memo_too_long`, `docs/spec/transactions.md` section on the refusals; the encoder's error
/// carries no code string of its own, its documentation names it).
fn memo_verdict(len: usize) -> String {
    match heartwood_crypto::transactions::Memo::new(&"a".repeat(len)) {
        Ok(_) => "accepted".to_owned(),
        Err(heartwood_crypto::transactions::MemoError::TooLong { .. }) => {
            "memo_too_long".to_owned()
        }
        Err(heartwood_crypto::transactions::MemoError::BadUtf8) => "bad_utf8".to_owned(),
    }
}

/// `asset-builder-refusals`: the seven bodies the scenarios of the first milestone name as refused
/// at decode, each asked of the production body reader, and the two memos at the encoder's limit. The case of a name with the right-to-left
/// override and the case of a symbol with a Cyrillic letter are the field readers' own; the other
/// five are the list's rules. Nothing is posted: a node's decoder judges these on stored records.
pub fn builder_refusals(seed: &str) -> Vec<BuilderCase> {
    let entry = |recipient: Address, amount: u128| DistributionEntry { recipient, amount };
    let listed = addresses(seed, "builder-refusals", WIDE + 2);
    let mut sorted = listed.clone();
    sorted.sort_by_key(|a| *a.as_bytes());
    let ordinary = |count: usize, amount: u128| -> Vec<DistributionEntry> {
        sorted
            .iter()
            .take(count)
            .map(|a| entry(*a, amount))
            .collect()
    };
    let verdict = |result: std::result::Result<AssetCreate, AssetBodyError>| match result {
        Ok(_) => "accepted".to_owned(),
        Err(error) => error.code().to_owned(),
    };
    let duplicate = {
        let mut entries = ordinary(2, 5);
        entries[1] = entry(entries[0].recipient, 5);
        entries
    };
    let unsorted = {
        let mut entries = ordinary(2, 5);
        entries.swap(0, 1);
        entries
    };
    let zero = {
        let mut entries = ordinary(2, 5);
        entries[1].amount = 0;
        entries
    };
    vec![
        BuilderCase {
            name: "list-of-257-entries",
            expected: "count_out_of_range",
            got: verdict(create_code("Wide", "WIDE", 10_000, ordinary(WIDE + 1, 1))),
        },
        BuilderCase {
            name: "duplicate-recipient",
            expected: "invalid_distribution",
            got: verdict(create_code("Dup", "DUP", 10_000, duplicate)),
        },
        BuilderCase {
            name: "unsorted-pair",
            expected: "invalid_distribution",
            got: verdict(create_code("Order", "ORDER", 10_000, unsorted)),
        },
        BuilderCase {
            name: "zero-amount",
            expected: "invalid_distribution",
            got: verdict(create_code("Zero", "ZERO", 10_000, zero)),
        },
        BuilderCase {
            name: "sum-over-the-supply",
            expected: "distribution_exceeds_supply",
            got: verdict(create_code("Over", "OVER", 9, ordinary(2, 5))),
        },
        BuilderCase {
            name: "name-with-right-to-left-override",
            expected: "invalid_asset_name",
            got: verdict(create_code("Gold\u{202E}", "GLD", 10_000, Vec::new())),
        },
        BuilderCase {
            name: "symbol-with-a-cyrillic-letter",
            expected: "invalid_asset_symbol",
            got: verdict(create_code("Gold", "G\u{041B}D", 10_000, Vec::new())),
        },
        BuilderCase {
            name: "memo-of-255-bytes",
            expected: "accepted",
            got: memo_verdict(255),
        },
        BuilderCase {
            name: "memo-of-256-bytes",
            expected: "memo_too_long",
            got: memo_verdict(256),
        },
    ]
}
