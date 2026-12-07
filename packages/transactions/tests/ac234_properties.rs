//! The rule properties of the time-locked, hash time-locked and swap operations:
//! sequences of 1 to 16 operations through the production rules, each printing one line
//! `L1-P <id> cases=<n> seed=<s> failures=<f>`. `L1_CASES` and `L1_SEED` come from the environment
//! (2,000 and 0 when unset); case `i` is built from `L1_SEED + i`. States are built through the rules
//! (creations, locks, transfers); no signature is checked except the offer's own, which a swap's
//! stage 5 judges and which these properties do not reach (the rules are run at stage 3 and in the
//! effects, as in `ac1_properties.rs`).

mod ac_world;

use ac_world::{World, carriers, scope};
use heartwood_crypto::assets::{
    AssetCreate, AssetName, AssetSymbol, Decimals, EscrowId, HtlcClaim, HtlcLock, HtlcRefund,
    TimeLockBounds, TimeLockClaim, TimeLockEntry, TimeLockTransfer, hash_lock, native_asset_id,
};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling};
use heartwood_primitives::{Address, Amount, AssetId};
use heartwood_state::supply::check_supply;
use heartwood_state::undo::UndoLog;
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::assets::create::AssetCreateRule;
use heartwood_transactions::handlers::escrow::htlc::{HtlcClaimRule, HtlcLockRule, HtlcRefundRule};
use heartwood_transactions::handlers::escrow::time_lock::{
    TimeLockClaimRule, TimeLockTransferRule,
};
use heartwood_transactions::handlers::{OperationRule, TxEnv};

const HEIGHT: u32 = 2;
const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};
const BOUNDS: TimeLockBounds = TimeLockBounds {
    max_entries: 256,
    last_slot: 536_870_911,
};

fn env_var(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(default)
}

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
}

/// An operation of the generator.
enum Step {
    Create(AssetCreate),
    Lock(TimeLockTransfer),
    Claim(TimeLockClaim),
    HtlcLock(HtlcLock),
    HtlcClaim(HtlcClaim),
    HtlcRefund(HtlcRefund),
}

struct Sim {
    ledger: Ledger,
    accounts: Vec<Address>,
    nonces: Vec<u64>,
    assets: Vec<AssetId>,
    /// The open entries the generator knows: (id, asset).
    open: Vec<(EscrowId, AssetId)>,
    slot: u32,
    finalized: u32,
}

const SECRET: [u8; 32] = [7; 32];

impl Sim {
    fn new(rng: &mut Rng) -> Sim {
        let mut ledger = Ledger::new();
        ledger.activate_assets(1).expect("the layer");
        ledger.activate_escrow(1).expect("the escrow");
        let accounts: Vec<Address> = (0..3 + rng.below(4))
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
            open: Vec::new(),
            slot: 0,
            finalized: 0,
        }
    }

    fn asset(&self, rng: &mut Rng) -> AssetId {
        match rng.below(6) {
            0 => AssetId::ROOT,
            1 => AssetId::from_bytes([0xee; 32]),
            _ if self.assets.is_empty() => AssetId::ROOT,
            _ => self.assets[rng.below(self.assets.len())],
        }
    }

    fn step(&mut self, rng: &mut Rng) -> Step {
        // Time and finality move forward between operations.
        self.slot += u32::try_from(rng.below(40)).unwrap();
        self.finalized += u32::try_from(rng.below(40)).unwrap();
        let asset = self.asset(rng);
        let to = self.accounts[rng.below(self.accounts.len())];
        match rng.below(8) {
            0 => {
                let supply = u128::from(rng.next() % 1_000_000 + 1_000_000);
                Step::Create(
                    AssetCreate::new(
                        AssetName::parse(b"Asset").unwrap(),
                        AssetSymbol::parse(b"AST").unwrap(),
                        Decimals::new(0).unwrap(),
                        supply,
                        None,
                        Vec::new(),
                    )
                    .expect("a legal creation"),
                )
            }
            1 | 2 => {
                let count = 1 + rng.below(3);
                let entries = (0..count)
                    .map(|_| {
                        let amount = match (rng.below(10), asset.is_root()) {
                            (0, _) => u128::MAX,
                            // ROOT's entry minimum is one whole unit.
                            (_, true) => {
                                ac_world::ONE_ROOT + u128::from(rng.next() % (2 * 10_u64.pow(18)))
                            }
                            _ => u128::from(rng.next() % 1_000) + 1,
                        };
                        let slot = self.slot + u32::try_from(rng.below(60)).unwrap();
                        TimeLockEntry::new(
                            amount,
                            self.accounts[rng.below(self.accounts.len())],
                            slot,
                            BOUNDS,
                        )
                        .unwrap()
                    })
                    .collect();
                Step::Lock(TimeLockTransfer::new(asset, entries, BOUNDS).unwrap())
            }
            3 => {
                let ids: Vec<EscrowId> = if self.open.is_empty() || rng.below(5) == 0 {
                    vec![EscrowId::from_bytes([0x11; 32])]
                } else {
                    let (id, _) = self.open[rng.below(self.open.len())];
                    vec![id]
                };
                let asset = self
                    .open
                    .iter()
                    .find(|(id, _)| *id == ids[0])
                    .map_or(asset, |(_, a)| *a);
                Step::Claim(TimeLockClaim::new(asset, ids).unwrap())
            }
            4 => Step::HtlcLock(
                HtlcLock::new(
                    asset,
                    to,
                    u128::from(rng.next() % 500) + 1,
                    hash_lock(&SECRET),
                    HEIGHT + 10 + u32::try_from(rng.below(60)).unwrap(),
                )
                .unwrap(),
            ),
            5 | 6 => {
                let (id, asset) = if self.open.is_empty() {
                    (EscrowId::from_bytes([0x22; 32]), asset)
                } else {
                    self.open[rng.below(self.open.len())]
                };
                if rng.below(2) == 0 {
                    Step::HtlcClaim(HtlcClaim {
                        asset,
                        escrow: id,
                        secret: if rng.below(4) == 0 { [8; 32] } else { SECRET },
                    })
                } else {
                    Step::HtlcRefund(HtlcRefund { asset, escrow: id })
                }
            }
            _ => Step::Create(
                AssetCreate::new(
                    AssetName::parse(b"Other").unwrap(),
                    AssetSymbol::parse(b"OTH").unwrap(),
                    Decimals::new(2).unwrap(),
                    5_000_000,
                    None,
                    Vec::new(),
                )
                .unwrap(),
            ),
        }
    }

    fn run(&mut self, who: usize, index: usize, step: &Step) -> (Result<(), TxError>, UndoLog) {
        let sender = self.accounts[who];
        let nonce = self.nonces[who] + 1;
        let params = ac_world::milestones_full().at(HEIGHT);
        let scope = scope();
        let ctx = ApplyContext {
            height: HEIGHT,
            params,
            scope: &scope,
            policy: &POLICY,
            slot: self.slot,
            finalized_height: Some(self.finalized),
        };
        let carrier = &carriers(64)[index % 64];
        let env = TxEnv {
            ctx,
            transaction: carrier,
            sender,
            nonce,
            carried_key: None,
        };
        self.ledger.begin_scope();
        let verdict = match step {
            Step::Create(body) => apply::<AssetCreateRule>(&env, &mut self.ledger, body),
            Step::Lock(body) => apply::<TimeLockTransferRule>(&env, &mut self.ledger, body),
            Step::Claim(body) => apply::<TimeLockClaimRule>(&env, &mut self.ledger, body),
            Step::HtlcLock(body) => apply::<HtlcLockRule>(&env, &mut self.ledger, body),
            Step::HtlcClaim(body) => apply::<HtlcClaimRule>(&env, &mut self.ledger, body),
            Step::HtlcRefund(body) => apply::<HtlcRefundRule>(&env, &mut self.ledger, body),
        };
        let log = self.ledger.end_scope();
        match &verdict {
            Ok(()) => {
                self.nonces[who] = nonce;
                self.learn(sender, nonce, index, step);
            }
            Err(_) => self.ledger.restore(&log).expect("a refusal is put back"),
        }
        (verdict, log)
    }

    /// Remember what an accepted operation made or closed.
    fn learn(&mut self, sender: Address, nonce: u64, index: usize, step: &Step) {
        let carrier = &carriers(64)[index % 64];
        let chain = scope().chain;
        match step {
            Step::Create(_) => self.assets.push(native_asset_id(
                chain.chain_id,
                &chain.genesis_hash,
                &sender,
                nonce,
            )),
            Step::Lock(body) => {
                for (position, _) in body.entries().iter().enumerate() {
                    let id = EscrowId::time_lock(&carrier.id(), u16::try_from(position).unwrap());
                    self.open.push((id, body.asset));
                }
            }
            Step::HtlcLock(body) => self.open.push((EscrowId::htlc(&carrier.id()), body.asset)),
            Step::Claim(body) => self.open.retain(|(id, _)| !body.ids().contains(id)),
            Step::HtlcClaim(body) => self.open.retain(|(id, _)| *id != body.escrow),
            Step::HtlcRefund(body) => self.open.retain(|(id, _)| *id != body.escrow),
        }
    }
}

fn apply<R: OperationRule>(
    env: &TxEnv<'_>,
    ledger: &mut Ledger,
    body: &R::Body,
) -> Result<(), TxError> {
    R::check(env, ledger, body)?;
    R::effects(env, ledger, body)
}

type Judge<'a> =
    dyn Fn(&Sim, &Step, &Ledger, &Result<(), TxError>, &UndoLog) -> Option<String> + 'a;

fn property(id: &str, judge: &Judge<'_>) {
    let (cases, seed) = (env_var("L1_CASES", 2_000), env_var("L1_SEED", 0));
    let (mut failures, mut first) = (0, None);
    for case in 0..cases {
        let mut rng = Rng(seed + case);
        let mut sim = Sim::new(&mut rng);
        for index in 0..=rng.below(16) {
            let who = rng.below(sim.accounts.len());
            let step = sim.step(&mut rng);
            let before = sim.ledger.clone();
            let (verdict, log) = sim.run(who, index, &step);
            let failed = check_supply(&sim.ledger, HEIGHT)
                .err()
                .map(|error| format!("the supply invariant: {error:?}"))
                .or_else(|| match &verdict {
                    Err(error) if error.code().is_none() => {
                        Some(format!("an error without a code: {error}"))
                    }
                    _ => None,
                })
                .or_else(|| judge(&sim, &step, &before, &verdict, &log));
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
fn escrow_invariant() {
    // The supply invariant (balances plus the escrow total equal hosted, per asset) after every
    // operation, accepted or refused, and no refusal without a code.
    property("escrow_invariant", &|_, _, _, _, _| None);
}

#[test]
fn escrow_apply_revert() {
    property("escrow_apply_revert", &|sim, _, before, verdict, log| {
        if verdict.is_err() {
            return (sim.ledger != *before)
                .then(|| "a refused operation changed the state".to_owned());
        }
        let mut undone = sim.ledger.clone();
        undone.restore(log).expect("a revert");
        (undone != *before).then(|| "a revert did not restore the state".to_owned())
    });
}

#[test]
fn escrow_total_equals_the_open_entries() {
    property(
        "escrow_total_equals_the_open_entries",
        &|sim, _, _, _, _| {
            let escrow = sim.ledger.escrow().expect("the escrow");
            escrow
                .check_totals()
                .err()
                .map(|error| format!("{error:?}"))
        },
    );
}

#[test]
fn escrow_conserves_the_asset() {
    // A lock moves units from a balance to the escrow and a claim or a refund moves them back to a
    // balance: the units held by accounts plus the escrow stay `hosted` for every asset.
    property(
        "escrow_conserves_the_asset",
        &|sim, step, before, verdict, _| {
            if verdict.is_err() {
                return None;
            }
            let asset = match step {
                Step::Lock(body) => body.asset,
                Step::HtlcLock(body) => body.asset,
                _ => return None,
            };
            let held = |ledger: &Ledger| -> u128 {
                ledger
                    .accounts()
                    .iter()
                    .map(|(_, account)| account.balance(asset).units())
                    .sum::<u128>()
                    + ledger.escrow_total(&asset).unwrap().units()
            };
            (held(&sim.ledger) != held(before)).then(|| "a lock changed the units held".to_owned())
        },
    );
    let _ = World::new;
}
