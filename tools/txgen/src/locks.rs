//! The stages of the time-locked and hash time-locked milestones (`docs/spec/assets.md`, sections
//! 4.5 to 4.8 and 11): the transactions of `TIME_LOCK_TRANSFER`, `TIME_LOCK_CLAIM`, `HTLC_LOCK`,
//! `HTLC_CLAIM` and `HTLC_REFUND` made with the production builders and signed by the cast's own
//! keys, and the refusals each expects.
//!
//! The wallets of these stages are their own (a cast of the seed with its own labels, paid by
//! `lock-setup`), so the nonces of the sequence of stages follow from the stages themselves, as in
//! [`crate::assets`]. The stages that act on a lock named by an earlier stage take its id as an
//! argument: the stage that made the lock printed it as a fact, and the nonce of the account that
//! acts is the one the node shows (read by the command, 0 when nothing is posted).
//!
//! - `lock-setup`: the cast is paid and its multisig account registered.
//! - `lock-vote`: the voter, paid under the vote threshold in round 1, votes.
//! - `lock-create`: a 16-entry time-locked transfer from the multisig account to itself, unlocking
//!   over rounds 2 and 3, and a 256-entry transfer to 256 recipients.
//! - `lock-refusals`: an entry below the minimum and an unlock slot in the past, each refused.
//! - `lock-vote`, `lock-weight`: a voter over the vote threshold votes, and then locks the part of
//!   its ROOT that takes it under the threshold.
//! - `lock-claim`, `htlc-lock`, `htlc-claim`, `htlc-refund`, `lock-pause-probe`: one action of the
//!   cast on locks named by the caller, confirmed or refused as the caller says.
//! - `lock-equal`, `lock-fee`, `lock-spam`: the cases of the adversarial table that are made of valid
//!   transfers of the sender alone, whose nonce the command reads: equal entries and equal bodies
//!   (ids that differ), a 256-entry transfer that pays less than its floor, and entry spam at the
//!   floor with its price and size told.

use heartwood_crypto::assets::{Decimals, EscrowId, hash_lock};
use heartwood_crypto::transactions::codec::TransactionId;
use heartwood_primitives::hex;
use heartwood_primitives::{Address, Amount, AssetId};

use crate::assets::{Ctx, Fact, Staged, addresses};
use crate::devnet::Devnet;
use crate::edge::{Edge, Phase, confirmed, refused};
use crate::keys::Wallet;
use crate::make::{Fee, built};
use crate::plan::{FUND_ROOT, Nonces, Plan, alone, key, vote_entries};
use crate::rng::Rng;
use crate::{Error, Result};

/// The stages of the sequence, in the order a scenario runs them.
pub const STAGES: [&str; 5] = [
    "lock-setup",
    "lock-vote",
    "lock-create",
    "lock-refusals",
    "lock-weight",
];

/// The entries of the multisig account's transfer.
pub const MULTISIG_ENTRIES: usize = 16;

/// The entries of the wide transfer.
pub const WIDE_ENTRIES: usize = 256;

/// The entries of the wide transfer whose ids are told (the batch claim of 50).
pub const WIDE_FACTS: usize = 50;

/// The units of an hash-locked entry.
pub const HTLC_AMOUNT: u128 = 500;

/// The wallets of the lock stages.
pub struct LockCast {
    /// Makes the wide transfer and the hash locks, and refunds.
    pub sender: Wallet,
    /// The 2-of-3 multisig account whose transfer pays itself.
    pub multisig: Wallet,
    /// The members of the multisig account.
    pub members: Vec<Wallet>,
    /// Claims, as a third party, and receives the hash locks.
    pub third: Wallet,
    /// Votes, and locks the ROOT that lowers its vote weight.
    pub voter: Wallet,
}

impl LockCast {
    /// The cast of `seed`.
    pub fn new(seed: &str) -> LockCast {
        let wallet = |label: &str, index: u32| Wallet::derived(seed, label, index);
        LockCast {
            sender: wallet("lock-sender", 0),
            multisig: wallet("lock-multisig", 0),
            members: (0..3).map(|i| wallet("lock-member", i)).collect(),
            third: wallet("lock-third", 0),
            voter: wallet("lock-voter", 0),
        }
    }

    /// The wallet that posts the stage `name`: the one whose nonce the command reads.
    pub fn poster(&self, name: &str) -> &Wallet {
        match name {
            "lock-claim" | "htlc-claim" | "lock-pause-probe" => &self.third,
            _ => &self.sender,
        }
    }
}

/// The refusal codes the claim and hash-lock stages may be told to expect.
const CODES: [&str; 14] = [
    "time_lock_not_unlocked",
    "escrow_entry_not_found",
    "escrow_kind_mismatch",
    "escrow_asset_mismatch",
    "htlc_expiry_too_soon",
    "htlc_secret_mismatch",
    "htlc_expired",
    "htlc_not_expired",
    "not_lock_sender",
    "entry_below_minimum",
    "unlock_not_in_future",
    "paused",
    "insufficient_balance",
    "asset_not_found",
];

/// The refusal code `text` names, as one of the known ones.
pub fn code_of(text: &str) -> Result<&'static str> {
    CODES
        .iter()
        .find(|known| **known == text)
        .copied()
        .ok_or_else(|| Error(format!("{text:?} is not a refusal code of the lock stages")))
}

/// The ids of a stage's arguments: 64 hexadecimal digits each.
pub fn escrow_ids(texts: &[String]) -> Result<Vec<EscrowId>> {
    texts
        .iter()
        .map(|text| {
            hex::decode_array::<32>(text)
                .map(EscrowId::from_bytes)
                .map_err(|_| {
                    Error(format!(
                        "{text:?} is not an escrow id (64 hexadecimal digits)"
                    ))
                })
        })
        .collect()
}

/// The asset an argument names: `root`, or 64 hexadecimal digits.
pub fn asset_of(text: &str) -> Result<AssetId> {
    if text.eq_ignore_ascii_case("root") {
        return Ok(AssetId::ROOT);
    }
    hex::decode_array::<32>(text)
        .map(AssetId::from_bytes)
        .map_err(|_| {
            Error(format!(
                "{text:?} is not an asset (root, or 64 hexadecimal digits)"
            ))
        })
}

/// The slot the entries are spread from: the caller's, or the tip's.
fn base_slot(ctx: &Ctx<'_>, slot: Option<u32>) -> u32 {
    slot.unwrap_or(ctx.tip)
}

/// The least amount of an entry of ROOT, in base units, under the parameters in force.
fn minimum_entry(ctx: &Ctx<'_>) -> Result<u128> {
    let params = ctx.dev.params_in_force(ctx.height(), ctx.activation);
    let time_locks = params
        .time_lock_params()
        .ok_or_else(|| Error("the milestone sets no time-lock parameters".to_owned()))?;
    let decimals = Decimals::new(18).map_err(|_| Error("the decimals of ROOT".to_owned()))?;
    Ok(time_locks.min_entry_base_units(decimals))
}

fn start_of(nonces: &Nonces, wallets: &[&Wallet]) -> Vec<(Address, u64)> {
    wallets
        .iter()
        .filter_map(|wallet| {
            let last = nonces.peek(wallet.address) - 1;
            (last > 0).then_some((wallet.address, last))
        })
        .collect()
}

/// The stage `name` of the sequence, with the base slot `slot` of the entries' unlock slots.
pub fn stage(name: &str, ctx: &Ctx<'_>, slot: Option<u32>) -> Result<Staged> {
    let at = STAGES
        .iter()
        .position(|known| *known == name)
        .ok_or_else(|| Error(format!("{name} is not a lock stage of the sequence")))?;
    let mut nonces = Nonces(Vec::new());
    for (position, earlier) in STAGES.iter().enumerate().take(at + 1) {
        let made = one(
            earlier,
            ctx,
            std::mem::replace(&mut nonces, Nonces(Vec::new())),
            slot,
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
    slot: Option<u32>,
) -> Result<(Staged, Nonces)> {
    let maker = ctx.maker();
    let cast = LockCast::new(ctx.seed);
    let mut plan = Plan::new(&maker);
    plan.nonces = before;
    let wallets = [&cast.sender, &cast.multisig, &cast.third, &cast.voter];
    let start = start_of(&plan.nonces, &wallets);
    let mut facts = Vec::new();
    let base = base_slot(ctx, slot);
    let phases: Vec<Phase> = match name {
        "lock-setup" => {
            let source = crate::stages::source(ctx.dev)?;
            plan.nonces.0.push((source.address, ctx.source_nonce));
            let threshold = crate::stages::genesis_threshold(ctx.dev, ctx.height())?;
            // Under the threshold of the vote weight rule, so that its balance counts.
            let voter = Amount::new(threshold / 2);
            let outputs = [
                (cast.sender.address, Amount::new(5 * FUND_ROOT)),
                (cast.multisig.address, Amount::new(FUND_ROOT)),
                (cast.third.address, Amount::new(FUND_ROOT / 4)),
                (cast.voter.address, voter),
            ];
            let pay = vec![plan.transfer(source, &alone(source), &outputs, None)?];
            let [m0, m1, m2] = cast.members.as_slice() else {
                return Err(Error("the cast has three members".to_owned()));
            };
            let publics = [m0.public.clone(), m1.public.clone(), m2.public.clone()];
            let convert = vec![plan.item(&cast.multisig, &alone(&cast.multisig), &|b| {
                built(b.builder.multisig_register(2, &publics))
            })?];
            vec![
                confirmed("lock-setup-fund", pay),
                confirmed("lock-setup-multisig", convert),
            ]
        }
        "lock-create" => {
            let minimum = minimum_entry(ctx)?
                .checked_mul(2)
                .ok_or_else(|| Error("the entry overflows".to_owned()))?;
            let [m0, m1, _] = cast.members.as_slice() else {
                return Err(Error("the cast has three members".to_owned()));
            };
            let signers = [key(0, m0), key(1, m1)];
            let to_self: Vec<(Address, u128, u32)> = (0..MULTISIG_ENTRIES)
                .map(|i| {
                    (
                        cast.multisig.address,
                        minimum,
                        base + 6 + 5 * u32::try_from(i).unwrap_or(0),
                    )
                })
                .collect();
            let recipients = addresses(ctx.seed, "lock-wide", WIDE_ENTRIES);
            let wide: Vec<(Address, u128, u32)> = recipients
                .iter()
                .enumerate()
                .map(|(i, a)| (*a, minimum, base + 20 + u32::try_from(i / 4).unwrap_or(0)))
                .collect();
            let first = plan.item(&cast.multisig, &signers, &|b| {
                built(b.builder.time_lock_transfer(AssetId::ROOT, &to_self))
            })?;
            let second = plan.item(&cast.sender, &alone(&cast.sender), &|b| {
                built(b.builder.time_lock_transfer(AssetId::ROOT, &wide))
            })?;
            let (id_a, id_b) = (first.tx.id(), second.tx.id());
            for (i, entry) in to_self.iter().enumerate() {
                let id = EscrowId::time_lock(&id_a, u16::try_from(i).unwrap_or(0));
                facts.push(Fact::new("lock", format!("multisig-{i}"), id.to_hex()));
                facts.push(Fact::new(
                    "slot",
                    format!("multisig-{i}"),
                    entry.2.to_string(),
                ));
            }
            for (i, entry) in wide.iter().enumerate().take(WIDE_FACTS) {
                let id = EscrowId::time_lock(&id_b, u16::try_from(i).unwrap_or(0));
                facts.push(Fact::new("lock", format!("wide-{i}"), id.to_hex()));
                facts.push(Fact::new("slot", format!("wide-{i}"), entry.2.to_string()));
            }
            facts.push(Fact::new(
                "account",
                "multisig",
                cast.multisig.address.to_text(ctx.dev.hrp()),
            ));
            vec![confirmed("lock-create", vec![first, second])]
        }
        "lock-refusals" => {
            let minimum = minimum_entry(ctx)?;
            let to = cast.third.address;
            let items = vec![
                plan.refused(
                    &cast.sender,
                    &alone(&cast.sender),
                    "entry_below_minimum",
                    &|b| {
                        built(
                            b.builder
                                .time_lock_transfer(AssetId::ROOT, &[(to, minimum - 1, base + 50)]),
                        )
                    },
                )?,
                plan.refused(
                    &cast.sender,
                    &alone(&cast.sender),
                    "unlock_not_in_future",
                    &|b| {
                        built(b.builder.time_lock_transfer(
                            AssetId::ROOT,
                            &[(to, minimum, base.saturating_sub(1))],
                        ))
                    },
                )?,
            ];
            vec![refused("lock-refusals", items)]
        }
        "lock-vote" => {
            let params = ctx.dev.params_in_force(ctx.height(), ctx.activation);
            let limits = params
                .vote
                .ok_or_else(|| Error("the milestone sets no vote limits".to_owned()))?;
            let names = crate::stages::first_validators(ctx.dev, usize::from(limits.min_entries))?;
            let mut rng = Rng::new(ctx.seed, "lock-vote");
            let entries = vote_entries(
                &mut rng,
                &names,
                names.len(),
                limits.max_basis_points_per_validator,
            );
            let refs: Vec<(&str, u16)> = entries.iter().map(|(n, bp)| (n.as_str(), *bp)).collect();
            let items = vec![plan.item(&cast.voter, &alone(&cast.voter), &|b| {
                built(b.builder.vote(&refs))
            })?];
            vec![confirmed("lock-vote", items)]
        }
        "lock-weight" => {
            let threshold = crate::stages::genesis_threshold(ctx.dev, ctx.height())?;
            // A half of what the voter holds goes into one entry that does not unlock in the run:
            // its balance, and so its vote weight, is lower at the next snapshot.
            let locked = threshold / 4;
            let items = vec![plan.item(&cast.voter, &alone(&cast.voter), &|b| {
                built(b.builder.time_lock_transfer(
                    AssetId::ROOT,
                    &[(cast.voter.address, locked, base + 53 * 10)],
                ))
            })?];
            vec![confirmed("lock-weight", items)]
        }
        other => {
            return Err(Error(format!(
                "{other} is not a lock stage of the sequence"
            )));
        }
    };
    let edge = Edge {
        name,
        assumes: start,
        phases,
    };
    Ok((Staged { edge, facts }, plan.nonces))
}

/// What a single action of the cast is told: the nonce of the account that acts is the node's.
pub struct Act<'a> {
    /// The generator's context.
    pub ctx: &'a Ctx<'a>,
    /// The confirmed or pooled nonce of the account that posts.
    pub nonce: u64,
    /// The refusal the node is expected to answer, none for a transaction it admits.
    pub refused: Option<&'static str>,
}

type Body<'a> = &'a dyn Fn(
    &crate::make::Body<'_>,
) -> Result<
    heartwood_crypto::transactions::UnsignedTransaction<
        heartwood_crypto::transactions::types::Operation,
    >,
>;

/// One transaction of `who`, as a phase of its own: confirmed, or refused with the code `act`
/// names. Gives the stage and the transaction's id.
fn single(
    name: &'static str,
    act: &Act<'_>,
    who: &Wallet,
    body: Body<'_>,
) -> Result<(Staged, TransactionId)> {
    let maker = act.ctx.maker();
    let mut plan = Plan::new(&maker);
    plan.nonces.0.push((who.address, act.nonce));
    let item = match act.refused {
        Some(code) => plan.refused(who, &alone(who), code, body)?,
        None => plan.item(who, &alone(who), body)?,
    };
    let id = item.tx.id();
    let phase = match act.refused {
        Some(_) => refused(name, vec![item]),
        None => confirmed(name, vec![item]),
    };
    let edge = Edge {
        name,
        assumes: vec![(who.address, act.nonce)],
        phases: vec![phase],
    };
    Ok((
        Staged {
            edge,
            facts: Vec::new(),
        },
        id,
    ))
}

/// `lock-claim`: the cast's third party claims the entries `ids` of `asset`.
pub fn claim(act: &Act<'_>, asset: AssetId, ids: &[EscrowId]) -> Result<Staged> {
    let cast = LockCast::new(act.ctx.seed);
    let (staged, _) = single("lock-claim", act, &cast.third, &|b| {
        built(b.builder.time_lock_claim(asset, ids))
    })?;
    Ok(staged)
}

/// `lock-near`: the cast's sender locks one entry of ROOT to its third party that unlocks two slots
/// after the block `slot` (the slot of the block after the tip): the entry the pool admits and a
/// block two slots later leaves out. The stage posts the transaction and returns: it is not
/// awaited, as it is meant to stay out of every block. It tells its id as the fact `tx lock-near`.
pub fn near(act: &Act<'_>, slot: u32) -> Result<Staged> {
    let cast = LockCast::new(act.ctx.seed);
    let minimum = minimum_entry(act.ctx)?;
    let to = cast.third.address;
    let (mut staged, txid) = single("lock-near", act, &cast.sender, &|b| {
        built(
            b.builder
                .time_lock_transfer(AssetId::ROOT, &[(to, minimum, slot.saturating_add(2))]),
        )
    })?;
    // Named by its id, so a check finds this transaction whatever the run posted before it.
    staged
        .facts
        .push(Fact::new("tx", "lock-near", hex::encode(&txid.0)));
    staged.edge.phases = std::mem::take(&mut staged.edge.phases)
        .into_iter()
        .map(|phase| match phase {
            Phase::Confirmed(stage) => Phase::Pending(stage),
            other => other,
        })
        .collect();
    Ok(staged)
}

/// The slots after the caller's slot at which the entries of the three cases unlock: after the last
/// slot of the round the caller names, as the entries of `lock-create` do.
const CASE_AHEAD: u32 = 6;

/// The equal entries of one transfer of `lock-equal`.
pub const EQUAL_ENTRIES: usize = 3;

/// The one-entry transfers of `lock-spam`.
pub const SPAM_COUNT: usize = 32;

/// `lock-equal`: the cast's sender makes two time-locked transfers of [`EQUAL_ENTRIES`] equal entries
/// each (the same recipient, amount and unlock slot), the second with the body of the first at the
/// next nonce. Every entry is named by the transaction id and its index, so the six entries have
/// six ids; the stage tells each as the fact `lock equal-a-N` and `lock equal-b-N`.
pub fn equal(act: &Act<'_>, slot: u32) -> Result<Staged> {
    let cast = LockCast::new(act.ctx.seed);
    let minimum = minimum_entry(act.ctx)?;
    let entries =
        vec![(cast.third.address, minimum, slot.saturating_add(CASE_AHEAD)); EQUAL_ENTRIES];
    let maker = act.ctx.maker();
    let mut plan = Plan::new(&maker);
    plan.nonces.0.push((cast.sender.address, act.nonce));
    let mut items = Vec::new();
    for _ in 0..2 {
        items.push(plan.item(&cast.sender, &alone(&cast.sender), &|b| {
            built(b.builder.time_lock_transfer(AssetId::ROOT, &entries))
        })?);
    }
    let mut facts = Vec::new();
    for (name, item) in ["a", "b"].iter().zip(&items) {
        let id = item.tx.id();
        for index in 0..EQUAL_ENTRIES {
            let entry = EscrowId::time_lock(&id, u16::try_from(index).unwrap_or(0));
            facts.push(Fact::new(
                "lock",
                format!("equal-{name}-{index}"),
                entry.to_hex(),
            ));
        }
    }
    Ok(Staged {
        edge: Edge {
            name: "lock-equal",
            assumes: vec![(cast.sender.address, act.nonce)],
            phases: vec![confirmed("lock-equal", items)],
        },
        facts,
    })
}

/// `lock-fee`: the cast's sender sends the same 256-entry time-locked transfer four times: paying
/// the floor of a one-entry transfer, the floor of a 255-entry transfer and one base unit under its
/// own floor, each refused as `fee_too_low`; then paying its own floor, confirmed. The floors it
/// priced are told as the facts `fee floor-1`, `floor-255` and `floor-256`.
pub fn wide_fee(act: &Act<'_>, slot: u32) -> Result<Staged> {
    let cast = LockCast::new(act.ctx.seed);
    let minimum = minimum_entry(act.ctx)?;
    let unlock = slot.saturating_add(CASE_AHEAD);
    let entries: Vec<(Address, u128, u32)> = addresses(act.ctx.seed, "lock-fee", WIDE_ENTRIES)
        .into_iter()
        .map(|to| (to, minimum, unlock))
        .collect();
    let first = |count: usize| {
        let part = &entries[..count];
        move |b: &crate::make::Body<'_>| built(b.builder.time_lock_transfer(AssetId::ROOT, part))
    };
    let maker = act.ctx.maker();
    let signers = alone(&cast.sender);
    let floor_of =
        |count: usize| maker.floor(cast.sender.address, act.nonce, &signers, &first(count));
    let (one, many, full) = (
        floor_of(1)?,
        floor_of(WIDE_ENTRIES - 1)?,
        floor_of(WIDE_ENTRIES)?,
    );
    if !(one < many && many < full) {
        return Err(Error(format!(
            "the floors of 1, {} and {WIDE_ENTRIES} entries do not rise ({one}, {many}, {full})",
            WIDE_ENTRIES - 1
        )));
    }
    let mut plan = Plan::new(&maker);
    plan.nonces.0.push((cast.sender.address, act.nonce));
    let wide = first(WIDE_ENTRIES);
    let mut under = Vec::new();
    for fee in [Fee::Exactly(one), Fee::Exactly(many), Fee::UnderFloor] {
        under.push(plan.refused_fee(&cast.sender, &signers, fee, "fee_too_low", &wide)?);
    }
    let paid = vec![plan.item(&cast.sender, &signers, &wide)?];
    let facts = vec![
        Fact::new("fee", "floor-1", one.to_string()),
        Fact::new(
            "fee",
            format!("floor-{}", WIDE_ENTRIES - 1),
            many.to_string(),
        ),
        Fact::new("fee", format!("floor-{WIDE_ENTRIES}"), full.to_string()),
    ];
    Ok(Staged {
        edge: Edge {
            name: "lock-fee",
            assumes: vec![(cast.sender.address, act.nonce)],
            phases: vec![
                refused("lock-fee-refused", under),
                confirmed("lock-fee", paid),
            ],
        },
        facts,
    })
}

/// `lock-spam`: the cast's sender makes [`SPAM_COUNT`] one-entry time-locked transfers, each at the
/// floor, one after the other nonce. Tells the bytes of a transaction per entry and the fee floor
/// of one entry, as the facts `measured lock-spam-bytes-per-entry` and `measured
/// lock-spam-fee-per-entry`.
pub fn spam(act: &Act<'_>, slot: u32) -> Result<Staged> {
    let cast = LockCast::new(act.ctx.seed);
    let minimum = minimum_entry(act.ctx)?;
    let entry = [(cast.third.address, minimum, slot.saturating_add(CASE_AHEAD))];
    let maker = act.ctx.maker();
    let signers = alone(&cast.sender);
    let body =
        |b: &crate::make::Body<'_>| built(b.builder.time_lock_transfer(AssetId::ROOT, &entry));
    let fee = maker.floor(cast.sender.address, act.nonce, &signers, &body)?;
    let mut plan = Plan::new(&maker);
    plan.nonces.0.push((cast.sender.address, act.nonce));
    let mut items = Vec::new();
    for _ in 0..SPAM_COUNT {
        items.push(plan.item(&cast.sender, &signers, &body)?);
    }
    let bytes: usize = items.iter().map(|i| i.tx.bytes().len()).sum();
    let facts = vec![
        Fact::new(
            "measured",
            "lock-spam-bytes-per-entry",
            bytes.div_ceil(SPAM_COUNT).to_string(),
        ),
        Fact::new("measured", "lock-spam-fee-per-entry", fee.to_string()),
    ];
    Ok(Staged {
        edge: Edge {
            name: "lock-spam",
            assumes: vec![(cast.sender.address, act.nonce)],
            phases: vec![confirmed("lock-spam", items)],
        },
        facts,
    })
}

/// `htlc-lock`: the cast's sender locks [`HTLC_AMOUNT`] of `asset` to its third party under the
/// hash of a secret drawn from the seed and `label`, until `expiry`. Tells the lock's id, the
/// secret and the hash lock.
pub fn htlc_lock(act: &Act<'_>, label: &str, asset: AssetId, expiry: u32) -> Result<Staged> {
    let cast = LockCast::new(act.ctx.seed);
    let mut rng = Rng::new(act.ctx.seed, &format!("htlc-secret-{label}"));
    let mut secret = [0_u8; 32];
    for chunk in secret.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_be_bytes());
    }
    let lock = hash_lock(&secret);
    let (mut staged, txid) = single("htlc-lock", act, &cast.sender, &|b| {
        built(
            b.builder
                .htlc_lock(asset, cast.third.address, HTLC_AMOUNT, lock, expiry),
        )
    })?;
    if act.refused.is_none() {
        staged.facts.push(Fact::new(
            "lock",
            format!("htlc-{label}"),
            EscrowId::htlc(&txid).to_hex(),
        ));
        staged.facts.push(Fact::new(
            "secret",
            format!("htlc-{label}"),
            hex::encode(&secret),
        ));
        staged.facts.push(Fact::new(
            "expiry",
            format!("htlc-{label}"),
            expiry.to_string(),
        ));
    }
    Ok(staged)
}

/// `htlc-claim`: the cast's third party claims `lock` of `asset` with `secret`.
pub fn htlc_claim(
    act: &Act<'_>,
    asset: AssetId,
    lock: EscrowId,
    secret: [u8; 32],
) -> Result<Staged> {
    let cast = LockCast::new(act.ctx.seed);
    let (staged, _) = single("htlc-claim", act, &cast.third, &|b| {
        built(b.builder.htlc_claim(asset, lock, secret))
    })?;
    Ok(staged)
}

/// `htlc-refund`: the cast's sender refunds `lock` of `asset`.
pub fn htlc_refund(act: &Act<'_>, asset: AssetId, lock: EscrowId) -> Result<Staged> {
    let cast = LockCast::new(act.ctx.seed);
    let (staged, _) = single("htlc-refund", act, &cast.sender, &|b| {
        built(b.builder.htlc_refund(asset, lock))
    })?;
    Ok(staged)
}

/// `lock-pause-probe`: in a paused round the cast's third party sends a transfer and claims the
/// entry `lock`; the pool refuses both as `paused`. Posts nothing that the pool takes.
pub fn pause_probe(ctx: &Ctx<'_>, nonce: u64, lock: EscrowId) -> Result<Staged> {
    let cast = LockCast::new(ctx.seed);
    let maker = ctx.maker();
    let mut plan = Plan::new(&maker);
    plan.nonces.0.push((cast.third.address, nonce));
    let to = cast.sender.address;
    let items = vec![
        plan.refused(&cast.third, &alone(&cast.third), "paused", &|b| {
            built(b.builder.transfer(&[(to, Amount::new(1))]))
        })?,
        plan.refused(&cast.third, &alone(&cast.third), "paused", &|b| {
            built(b.builder.time_lock_claim(AssetId::ROOT, &[lock]))
        })?,
    ];
    Ok(Staged {
        edge: Edge {
            name: "lock-pause-probe",
            assumes: vec![(cast.third.address, nonce)],
            phases: vec![refused("lock-pause-probe", items)],
        },
        facts: Vec::new(),
    })
}

/// The devnet's hash-lock floor, for the callers that choose an expiry: the least expiry height
/// of a lock made in the block `height` under the parameters in force there.
pub fn least_expiry(dev: &Devnet, height: u32, activation: Option<u32>) -> Result<u32> {
    let params = dev.params_in_force(height, activation);
    let blocks = params
        .htlc_params()
        .ok_or_else(|| Error("the milestone sets no hash time-lock parameters".to_owned()))?
        .min_lock_blocks;
    height
        .checked_add(blocks)
        .ok_or_else(|| Error("the expiry overflows".to_owned()))
}
