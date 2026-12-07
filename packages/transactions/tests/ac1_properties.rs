//! The rule properties of the asset operations (`docs/spec/assets.md` section 11):
//! each runs sequences of 1 to 16 operations (the nine kinds, 3 to 12 accounts, 1 to 6 assets)
//! through the production rules and prints one line `L1-P <id> cases=<n> seed=<s> failures=<f>`.
//!
//! `L1_CASES` and `L1_SEED` come from the environment; unset they are 2,000 and 0. Case `i` is built
//! from `L1_SEED + i` by the small generator below, so a failing case names its seed. The states are
//! built through the rules themselves (creations and transfers), never by hand. No signature is made:
//! the witness stage and the base checks belong to the staged judgement, which `ac1_rules.rs` runs;
//! here the operation's own checks, the common effect of the nonce and the operation's effects run.
//! The one exception is `rules_pool_equals_block`, which signs honestly with real keys and compares the
//! pool's judgement with the staged one.

mod ac_world;

use ac_world::{milestones, scope};
use heartwood_crypto::assets::{
    AssetCreate, AssetExit, AssetMetadataUpdate, AssetName, AssetSymbol, AuthorityPropose,
    AuthorityRole, AuthorityTarget, Decimals, DistributionEntry, MetadataRef, MetadataUri,
    native_asset_id,
};
use heartwood_crypto::transactions::types::{Burn, Operation, Transfer, TransferLine};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling};
use heartwood_primitives::{Address, Amount, AssetId};
use heartwood_state::assets::record::AuthoritySlot;
use heartwood_state::supply::check_supply;
use heartwood_state::undo::UndoLog;
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::assets::authority::{
    AuthorityAcceptRule, AuthorityCancelRule, AuthorityProposeRule, AuthorityRenounceRule,
};
use heartwood_transactions::handlers::assets::create::AssetCreateRule;
use heartwood_transactions::handlers::assets::exit::AssetExitRule;
use heartwood_transactions::handlers::assets::metadata::AssetMetadataUpdateRule;
use heartwood_transactions::handlers::core::transfer::TransferRule;
use heartwood_transactions::handlers::group2::burn::BurnRule;
use heartwood_transactions::handlers::{OperationRule, TxEnv};

const HEIGHT: u32 = 2;
const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

fn env_var(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(default)
}

/// A small deterministic generator (SplitMix64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }

    /// An amount: small values and the edges of `u64` and `u128`.
    fn amount(&mut self) -> u128 {
        match self.below(8) {
            0 => 1,
            1 => u128::MAX,
            2 => u128::from(u64::MAX),
            3 => u128::MAX - 1,
            _ => u128::from(self.next() % 1_000) + 1,
        }
    }
}

/// The carrier of an environment: the rules read the sender and the nonce only.
struct Sim {
    ledger: Ledger,
    accounts: Vec<Address>,
    nonces: Vec<u64>,
    assets: Vec<AssetId>,
}

/// An operation the generator made, to run through its rule.
enum Step {
    Create(AssetCreate),
    Metadata(AssetMetadataUpdate),
    Propose(AuthorityPropose),
    Accept(AuthorityTarget),
    Cancel(AuthorityTarget),
    Renounce(AuthorityTarget),
    Exit(AssetExit),
    Transfer(Transfer),
    Burn(Burn),
}

impl Sim {
    fn new(rng: &mut Rng) -> Sim {
        let mut ledger = Ledger::new();
        ledger.activate_assets(1).expect("the layer");
        let count = 3 + rng.below(10);
        let accounts: Vec<Address> = (0..count)
            .map(|index| Address::from_bytes([u8::try_from(index + 1).unwrap(); 32]))
            .collect();
        for who in &accounts {
            let funds = Amount::new(10 * ac_world::ONE_ROOT);
            ledger.credit(*who, AssetId::ROOT, funds).expect("credit");
            ledger.record_issued(AssetId::ROOT, funds).expect("issued");
        }
        Sim {
            ledger,
            nonces: vec![0; accounts.len()],
            accounts,
            assets: Vec::new(),
        }
    }

    fn asset(&self, rng: &mut Rng) -> AssetId {
        match rng.below(8) {
            0 => AssetId::ROOT,
            1 => AssetId::from_bytes([0xee; 32]),
            _ if self.assets.is_empty() => AssetId::ROOT,
            _ => self.assets[rng.below(self.assets.len())],
        }
    }

    fn pointer(rng: &mut Rng) -> Option<MetadataRef> {
        (rng.below(3) != 0).then(|| MetadataRef {
            uri: MetadataUri::parse(b"https://example.org/meta.json").expect("a URI"),
            content_hash: [u8::try_from(rng.below(3)).unwrap(); 32],
        })
    }

    fn balance(&self, who: &Address, asset: AssetId) -> u128 {
        self.ledger
            .account(who)
            .map_or(0, |account| account.balance(asset).units())
    }

    fn step(&self, who: usize, rng: &mut Rng) -> Step {
        let sender = self.accounts[who];
        let asset = self.asset(rng);
        let other = self.accounts[rng.below(self.accounts.len())];
        match rng.below(10) {
            0 | 1 => {
                let supply = rng.amount();
                let mut recipients: Vec<Address> = (0..rng.below(4))
                    .map(|_| self.accounts[rng.below(self.accounts.len())])
                    .collect();
                recipients.sort_by_key(|address| *address.as_bytes());
                recipients.dedup();
                let mut room = supply;
                let mut list = Vec::new();
                for recipient in recipients {
                    let amount = (u128::from(rng.next()) % room.max(1)).max(1).min(room);
                    if amount == 0 || amount > room {
                        break;
                    }
                    room -= amount;
                    list.push(DistributionEntry { recipient, amount });
                }
                let decimals = u8::try_from(rng.below(19)).unwrap();
                Step::Create(
                    AssetCreate::new(
                        AssetName::parse(b"Asset").unwrap(),
                        AssetSymbol::parse(b"AST").unwrap(),
                        Decimals::new(decimals).unwrap(),
                        supply,
                        Sim::pointer(rng),
                        list,
                    )
                    .expect("a legal creation"),
                )
            }
            2 => Step::Metadata(AssetMetadataUpdate {
                asset,
                metadata: Sim::pointer(rng),
            }),
            3 => Step::Propose(AuthorityPropose {
                asset,
                role: AuthorityRole::Asset,
                holder: other,
            }),
            4 => Step::Accept(AuthorityTarget {
                asset,
                role: AuthorityRole::Asset,
            }),
            5 => Step::Cancel(AuthorityTarget {
                asset,
                role: AuthorityRole::Asset,
            }),
            6 => Step::Renounce(AuthorityTarget {
                asset,
                role: AuthorityRole::Asset,
            }),
            7 => {
                let held = self.balance(&sender, asset);
                let amount = if rng.below(3) == 0 {
                    held.saturating_add(1)
                } else {
                    held.max(1).min(1 + u128::from(rng.next()) % held.max(1))
                };
                Step::Exit(AssetExit::new(asset, amount).expect("a legal exit"))
            }
            8 => {
                let held = self.balance(&sender, asset);
                // A ROOT amount stays within the balance: the base checks are the driver's.
                let amount = if asset.is_root() {
                    held.max(1).min(1 + u128::from(rng.next()) % held.max(1))
                } else {
                    rng.amount()
                };
                let mut lines = vec![TransferLine {
                    amount: amount.max(1),
                    recipient: *other.as_bytes(),
                }];
                if !asset.is_root() && rng.below(4) == 0 {
                    lines.push(TransferLine {
                        amount: rng.amount(),
                        recipient: *sender.as_bytes(),
                    });
                }
                Step::Transfer(Transfer {
                    asset_id: *asset.as_bytes(),
                    lines,
                })
            }
            _ => {
                let held = self.balance(&sender, asset);
                let amount = if asset.is_root() {
                    // At the minimum or above it, within the balance: the cover is the driver's.
                    ac_world::BURN_MINIMUM
                        + u128::from(rng.next())
                            % (held.max(ac_world::BURN_MINIMUM) - ac_world::BURN_MINIMUM + 1)
                } else {
                    rng.amount()
                };
                Step::Burn(Burn {
                    asset_id: *asset.as_bytes(),
                    amount: amount.max(1),
                })
            }
        }
    }

    /// Run `step` as `who` through its rule: the own checks, the nonce, the effects. A refusal
    /// changes nothing. Returns the verdict's code (`Ok` for an acceptance).
    fn run(
        &mut self,
        who: usize,
        step: &Step,
    ) -> (Result<(), TxError>, heartwood_state::undo::UndoLog) {
        let sender = self.accounts[who];
        let nonce = self.nonces[who] + 1;
        let params = milestones().at(HEIGHT);
        let scope = scope();
        let ctx = ApplyContext {
            height: HEIGHT,
            params,
            scope: &scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        };
        // The environment reads the sender and the nonce; the carrier is a transaction of the
        // fixture, whose other fields no asset rule reads.
        let carrier = ac_world::carrier();
        let env = TxEnv {
            ctx,
            transaction: &carrier,
            sender,
            nonce,
            carried_key: None,
        };
        self.ledger.begin_scope();
        let verdict = match step {
            Step::Create(body) => apply::<AssetCreateRule>(&env, &mut self.ledger, body),
            Step::Metadata(body) => apply::<AssetMetadataUpdateRule>(&env, &mut self.ledger, body),
            Step::Propose(body) => apply::<AuthorityProposeRule>(&env, &mut self.ledger, body),
            Step::Accept(body) => apply::<AuthorityAcceptRule>(&env, &mut self.ledger, body),
            Step::Cancel(body) => apply::<AuthorityCancelRule>(&env, &mut self.ledger, body),
            Step::Renounce(body) => apply::<AuthorityRenounceRule>(&env, &mut self.ledger, body),
            Step::Exit(body) => apply::<AssetExitRule>(&env, &mut self.ledger, body),
            Step::Transfer(body) => apply::<TransferRule>(&env, &mut self.ledger, body),
            Step::Burn(body) => apply::<BurnRule>(&env, &mut self.ledger, body),
        };
        let log = self.ledger.end_scope();
        match &verdict {
            Ok(()) => {
                self.nonces[who] = nonce;
                if let Step::Create(_) = step {
                    let chain = scope.chain;
                    self.assets.push(native_asset_id(
                        chain.chain_id,
                        &chain.genesis_hash,
                        &sender,
                        nonce,
                    ));
                }
            }
            Err(_) => self.ledger.restore(&log).expect("a refusal is put back"),
        }
        (verdict, log)
    }
}

/// The operation's own checks, then its effects (the common effect of the nonce is the caller's).
fn apply<R: OperationRule>(
    env: &TxEnv<'_>,
    ledger: &mut Ledger,
    body: &R::Body,
) -> Result<(), TxError> {
    R::check(env, ledger, body)?;
    R::effects(env, ledger, body)
}

/// The counters of `asset`: issued, burned, migrated out, hosted.
fn counters(ledger: &Ledger, asset: &AssetId) -> (u128, u128, u128, u128) {
    let c = ledger.supply().get(asset).expect("counters");
    (
        c.issued.units(),
        c.burned.units(),
        c.migrated_out.units(),
        c.hosted.units(),
    )
}

/// Run `cases` sequences and count the cases `judge` fails; print the property's line.
type Judge<'a> =
    dyn Fn(&Sim, usize, &Step, &Ledger, &Result<(), TxError>, &UndoLog) -> Option<String> + 'a;

fn property(id: &str, judge: &Judge<'_>) {
    let (cases, seed) = (env_var("L1_CASES", 2_000), env_var("L1_SEED", 0));
    let mut failures = 0;
    let mut first = None;
    for case in 0..cases {
        let mut rng = Rng(seed + case);
        let mut sim = Sim::new(&mut rng);
        for _ in 0..=rng.below(16) {
            let who = rng.below(sim.accounts.len());
            let step = sim.step(who, &mut rng);
            let before = sim.ledger.clone();
            let (verdict, log) = sim.run(who, &step);
            let failed = check_supply(&sim.ledger, HEIGHT)
                .err()
                .map(|error| format!("the supply invariant: {error:?}"))
                .or_else(|| judge(&sim, who, &step, &before, &verdict, &log));
            if let Some(why) = failed {
                failures += 1;
                first.get_or_insert((seed + case, why));
                break;
            }
        }
    }
    println!("L1-P {id} cases={cases} seed={seed} failures={failures}");
    assert_eq!(failures, 0, "first failing case: {first:?}");
}

#[test]
fn rules_invariant() {
    // The supply invariant holds after every operation, accepted or refused (checked for every
    // property by `property`; this one judges nothing more).
    property("rules_invariant", &|_, _, _, _, _, _| None);
}

#[test]
fn rules_issued_fixed() {
    property("rules_issued_fixed", &|sim, _, step, before, verdict, _| {
        for asset in &sim.assets {
            let Some(was) = before.supply().get(asset) else {
                continue;
            };
            let now = counters(&sim.ledger, asset).0;
            if now != was.issued.units() {
                return Some(format!(
                    "issued of {asset:?} changed by {step_name}",
                    step_name = name(step)
                ));
            }
        }
        let _ = verdict;
        None
    });
}

#[test]
fn rules_exit_counters() {
    property(
        "rules_exit_counters",
        &|sim, _, _step_unused, before, verdict, _| {
            let step = _step_unused;
            if let (Step::Exit(exit), Ok(())) = (step, verdict) {
                let (was, now) = (
                    counters(before, &exit.asset),
                    counters(&sim.ledger, &exit.asset),
                );
                let amount = exit.amount();
                if now.3 != was.3 - amount
                    || now.2 != was.2 + amount
                    || now.0 != was.0
                    || now.1 != was.1
                {
                    return Some(format!("an exit of {amount} moved {was:?} to {now:?}"));
                }
            }
            if counters(&sim.ledger, &AssetId::ROOT).2 != 0 {
                return Some("ROOT migrated_out is not 0".to_owned());
            }
            None
        },
    );
}

#[test]
fn rules_create_conserves() {
    property(
        "rules_create_conserves",
        &|sim, who, step, before, verdict, log| {
            let (Step::Create(body), Ok(())) = (step, verdict) else {
                return None;
            };
            let nonce = sim.nonces[who];
            let chain = scope().chain;
            let id = native_asset_id(
                chain.chain_id,
                &chain.genesis_hash,
                &sim.accounts[who],
                nonce,
            );
            let credited: u128 = sim.accounts.iter().map(|a| sim.balance(a, id)).sum();
            if credited != body.supply()
                || counters(&sim.ledger, &id) != (body.supply(), 0, 0, body.supply())
            {
                return Some("a creation did not conserve its supply".to_owned());
            }
            // Its revert restores the state exactly.
            let mut undone = sim.ledger.clone();
            undone.restore(log).expect("a revert");
            (undone != *before)
                .then(|| "the revert of a creation did not restore the state".to_owned())
        },
    );
}

#[test]
fn rules_apply_revert() {
    property(
        "rules_apply_revert",
        &|sim, _, step, before, verdict, log| {
            // A refused operation changes nothing; an accepted one, put back by its log, gives the
            // state before it, for every kind (the ledger's equality covers every record, the asset
            // registry and the counters included).
            if verdict.is_err() {
                return (sim.ledger != *before)
                    .then(|| format!("a refused {} changed the state", name(step)));
            }
            let mut undone = sim.ledger.clone();
            undone.restore(log).expect("a revert");
            (undone != *before)
                .then(|| format!("the revert of {} did not restore the state", name(step)))
        },
    );
}

#[test]
fn rules_edges() {
    property("rules_edges", &|_, _, step, _, verdict, _| {
        // At the u128 and u64 edges the answer is a code of the rules, never a panic; an error
        // without a code can only be an internal one.
        if let Err(error) = verdict
            && error.code().is_none()
        {
            return Some(format!(
                "{} ended in an error without a code: {error}",
                name(step)
            ));
        }
        None
    });
}

#[test]
#[allow(clippy::needless_range_loop)] // the operation number also picks the account proposed to
fn authority_search_rules() {
    // Exhaustive: three accounts over the reachable slots of one asset, every one of the five
    // operations by every account tried from each state, against the table of section 11.
    use std::collections::BTreeSet;
    let params = milestones().at(HEIGHT);
    let scope = scope();
    let carrier = ac_world::carrier();
    let accounts = [1_u8, 2, 3].map(|byte| Address::from_bytes([byte; 32]));
    let id = AssetId::from_bytes([0x42; 32]);
    let state = |slot: AuthoritySlot| -> Ledger {
        let mut ledger = Ledger::new();
        ledger.activate_assets(1).expect("the layer");
        ledger
            .register_native(heartwood_state::assets::record::AssetRecord::native(
                id,
                AssetName::parse(b"A").unwrap(),
                AssetSymbol::parse(b"A").unwrap(),
                Decimals::new(0).unwrap(),
                accounts[0],
            ))
            .expect("registered");
        ledger
            .change_authority(&id, AuthorityRole::Asset, |s| {
                *s = slot;
                Ok(())
            })
            .expect("a slot");
        ledger
    };
    let key = |slot: &AuthoritySlot| -> (u8, u8, u8) {
        match slot {
            AuthoritySlot::Protocol => (0, 0, 0),
            AuthoritySlot::Renounced => (2, 0, 0),
            AuthoritySlot::Held { holder, pending } => (
                1,
                holder.as_bytes()[0],
                pending.map_or(0, |p| p.as_bytes()[0]),
            ),
        }
    };
    let held = |holder: usize, pending: Option<usize>| AuthoritySlot::Held {
        holder: accounts[holder],
        pending: pending.map(|p| accounts[p]),
    };
    let mut seen = BTreeSet::new();
    let mut frontier = vec![held(0, None)];
    seen.insert(key(&frontier[0]));
    let mut transitions = 0;
    while let Some(slot) = frontier.pop() {
        for who in 0..3 {
            let sender = accounts[who];
            let ctx = ApplyContext {
                height: HEIGHT,
                params,
                scope: &scope,
                policy: &POLICY,
                slot: 0,
                finalized_height: None,
            };
            let env = TxEnv {
                ctx,
                transaction: &carrier,
                sender,
                nonce: 1,
                carried_key: None,
            };
            for op in 0..5 + 3 {
                // Operations 0..3: propose to each account; 3, 4, 5: accept, cancel, renounce; 6, 7: metadata.
                let mut ledger = state(slot);
                let verdict = match op {
                    0..=2 => apply::<AuthorityProposeRule>(
                        &env,
                        &mut ledger,
                        &AuthorityPropose {
                            asset: id,
                            role: AuthorityRole::Asset,
                            holder: accounts[op],
                        },
                    ),
                    3 => apply::<AuthorityAcceptRule>(
                        &env,
                        &mut ledger,
                        &AuthorityTarget {
                            asset: id,
                            role: AuthorityRole::Asset,
                        },
                    ),
                    4 => apply::<AuthorityCancelRule>(
                        &env,
                        &mut ledger,
                        &AuthorityTarget {
                            asset: id,
                            role: AuthorityRole::Asset,
                        },
                    ),
                    5 => apply::<AuthorityRenounceRule>(
                        &env,
                        &mut ledger,
                        &AuthorityTarget {
                            asset: id,
                            role: AuthorityRole::Asset,
                        },
                    ),
                    _ => apply::<AssetMetadataUpdateRule>(
                        &env,
                        &mut ledger,
                        &AssetMetadataUpdate {
                            asset: id,
                            metadata: Some(MetadataRef {
                                uri: MetadataUri::parse(b"https://example.org/meta.json").unwrap(),
                                content_hash: [u8::try_from(op).unwrap(); 32],
                            }),
                        },
                    ),
                };
                transitions += 1;
                // The table of section 11, written independently of the rule's code.
                let (holder, pending) = match slot {
                    AuthoritySlot::Held { holder, pending } => (Some(holder), pending),
                    _ => (None, None),
                };
                let expected: Option<&str> = match (slot, op) {
                    (AuthoritySlot::Renounced, _) => Some("authority_renounced"),
                    (AuthoritySlot::Protocol, _) => Some("asset_has_no_authority"),
                    (_, 3) => (pending != Some(sender)).then_some("not_pending_holder"),
                    _ if holder != Some(sender) => Some("not_authority_holder"),
                    (_, 0..=2) => (accounts[op] == sender).then_some("proposal_to_holder"),
                    (_, 4) => pending.is_none().then_some("no_pending_proposal"),
                    _ => None,
                };
                assert_eq!(
                    verdict.as_ref().err().and_then(|e| e.code()),
                    expected,
                    "op {op} by {who} from {slot:?}"
                );
                let next = *ledger.assets().unwrap().slot_of(&id).as_ref().unwrap();
                if verdict.is_err() {
                    assert_eq!(next, slot, "a refusal changes nothing");
                } else if op < 6 && seen.insert(key(&next)) {
                    frontier.push(next);
                }
            }
        }
    }
    assert_eq!(seen.len(), 10, "ten reachable slot states");
    println!(
        "L1-P authority_search_rules states={} exhaustive transitions={transitions}",
        seen.len()
    );
}

fn name(step: &Step) -> &'static str {
    match step {
        Step::Create(_) => "a creation",
        Step::Metadata(_) => "a metadata update",
        Step::Propose(_) => "a proposal",
        Step::Accept(_) => "an acceptance",
        Step::Cancel(_) => "a cancel",
        Step::Renounce(_) => "a renounce",
        Step::Exit(_) => "an exit",
        Step::Transfer(_) => "a transfer",
        Step::Burn(_) => "a burn",
    }
}

/// Six accounts with real keys, made once per process: the signed form of the property below.
fn signers() -> &'static [ac_world::Actor] {
    static SIGNERS: std::sync::OnceLock<Vec<ac_world::Actor>> = std::sync::OnceLock::new();
    SIGNERS.get_or_init(|| (0..6).map(|_| ac_world::Actor::new()).collect())
}

/// One honestly signed transaction of one of the nine kinds, drawn from `rng`, for `who` at `nonce`:
/// the asset is one a creation of the case made (or ROOT, or an unknown id), the fee is the floor
/// or, now and then, nothing; the nonce is wrong now and then.
fn drawn_transaction(
    world: &ac_world::World,
    rng: &mut Rng,
    who: usize,
    nonces: &[u64],
    assets: &[AssetId],
) -> heartwood_crypto::transactions::Transaction<Operation> {
    let actors = signers();
    let actor = &actors[who];
    let pick = |rng: &mut Rng| -> AssetId {
        match rng.below(6) {
            0 => AssetId::ROOT,
            1 => AssetId::from_bytes([0xee; 32]),
            _ if assets.is_empty() => AssetId::ROOT,
            _ => assets[rng.below(assets.len())],
        }
    };
    let other = actors[rng.below(actors.len())].address;
    let asset = pick(rng);
    let amount = rng.amount();
    // A moved amount stays within what the accounts hold, now and then past it.
    let moved = amount % (200 * ac_world::ONE_ROOT) + 1;
    let nonce = match rng.below(10) {
        // The witness stage (the pool's `verify_signatures`) judges the first transaction's nonce,
        // so a wrong nonce is drawn only for an account whose key the ledger holds.
        0 if nonces[who] > 0 => nonces[who],
        1 if nonces[who] > 0 => nonces[who] + 2,
        _ => nonces[who] + 1,
    };
    let fee = (rng.below(12) == 0).then_some(0);
    let pointer = Sim::pointer(rng);
    let kind = rng.below(11);
    let list: Vec<(Address, u128)> = if kind < 2 && rng.below(2) == 0 {
        vec![(
            other,
            amount.min(1 + u128::from(rng.next() % 50)).min(amount),
        )]
    } else {
        Vec::new()
    };
    world.make(HEIGHT, actor, nonce, fee, &|b| match kind {
        0 | 1 => b
            .asset_create(
                "Asset",
                "AST",
                6,
                amount.max(list.iter().map(|e| e.1).sum()),
                pointer.clone(),
                &list,
            )
            .expect("a creation"),
        2 => b
            .asset_metadata_update(asset, pointer.clone())
            .expect("a metadata update"),
        3 => b.authority_propose(asset, other).expect("a proposal"),
        4 => b.authority_accept(asset).expect("an acceptance"),
        5 => b.authority_cancel(asset).expect("a cancel"),
        6 => b.authority_renounce(asset).expect("a renounce"),
        7 => b.asset_exit(asset, moved).expect("an exit"),
        8 | 9 => b
            .transfer_asset(asset, &[(other, Amount::new(moved))])
            .expect("a transfer"),
        _ => b
            .burn_asset(asset, Amount::new(moved.max(ac_world::BURN_MINIMUM)))
            .expect("a burn"),
    })
}

/// The pool's judgement and the block path give the same verdict on one state: `judge_unsigned`
/// (the operation's own checks and the base checks, no signature) against the driver's staged
/// judgement of the same honestly signed transaction, which also verifies the witness and applies
/// the effects. Sequences of 1 to 6 transactions of the nine kinds, built by the production builders
/// and signed with real keys, each judged by the pool on the state the block path then applies it to.
#[test]
fn rules_pool_equals_block() {
    // Every transaction is signed twice and verified once, so the fast default is 40 cases; the
    // gate's `L1_CASES` sets the real size.
    let (cases, seed) = (env_var("L1_CASES", 40), env_var("L1_SEED", 0));
    let actors = signers();
    let (mut failures, mut first, mut accepted, mut refused) = (0_u64, None, 0_u64, 0_u64);
    for case in 0..cases {
        let mut rng = Rng(seed + case);
        let mut world = ac_world::World::new();
        for actor in actors {
            world.fund(actor.address, 500 * ac_world::ONE_ROOT);
        }
        let mut nonces = vec![0_u64; actors.len()];
        let mut assets: Vec<AssetId> = Vec::new();
        for _ in 0..=rng.below(6) {
            let who = rng.below(actors.len());
            let tx = drawn_transaction(&world, &mut rng, who, &nonces, &assets);
            let pool = heartwood_transactions::pool_query::judge_unsigned(
                &world.ctx(HEIGHT),
                &world.ledger,
                &tx,
            );
            let block = world.apply(HEIGHT, &tx);
            let why = if pool != block {
                Some(format!("pool {pool:?}, block {block:?}"))
            } else {
                check_supply(&world.ledger, HEIGHT)
                    .err()
                    .map(|error| format!("the supply invariant: {error:?}"))
            };
            if let Some(why) = why {
                failures += 1;
                first.get_or_insert((seed + case, why));
                break;
            }
            if block.is_ok() {
                accepted += 1;
                nonces[who] = tx.unsigned().nonce;
                if let Operation::AssetCreate(_) = tx.unsigned().operation {
                    assets.push(ac_world::asset_of(&actors[who].address, nonces[who]));
                }
            } else {
                refused += 1;
            }
        }
    }
    println!("L1-P rules_pool_equals_block cases={cases} seed={seed} failures={failures}");
    println!("rules_pool_equals_block: {accepted} accepted, {refused} refused by both");
    assert_eq!(failures, 0, "first failing case: {first:?}");
    assert!(accepted > 0 && refused > 0, "both verdicts must be drawn");
}
