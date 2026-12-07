//! The pool's verdicts of the N-1 comparison (`make nminus1`): one thousand transactions of the base
//! operations, each posted to a pool by the release that runs this file, and one line per transaction, `<index> ok`
//! or `<index> <reason>`, the pool's own words.
//!
//! This file is the whole of the previous release's side too. `tools/difftest/ac-n1-prev.sh` copies it into a
//! scratch checkout of the previous release as `tools/difftest/src/bin/ac_n1_pool.rs`, takes out the lines that
//! end in the marker `current release only` (the fields its apply and pool contexts do not have), adds its `[[bin]]`
//! entry and builds it; it uses only what that release's pool, state and crypto crates have, so the same source
//! runs on both releases (this release's harness includes the file as a module and calls [`verdicts`]).
//!
//! The chain is a small one made here: one validator-less ledger at height 10 with twelve funded accounts, each
//! of which has made its first transaction, so that its key is on record. The transactions are built with the
//! production builders and signed honestly by the key of the account that sends them: valid transfers and burns,
//! and legal ones that the rules refuse (a fee under the floor, a nonce already used or past the next, more than
//! the account holds, a burn under the minimum, an account that was never funded, a transaction posted twice).
//! Nothing is altered after signing. The keys are the same in every run; the signatures are hedged, so the bytes
//! differ and the verdicts do not.
//!
//! The same binary answers a second question, `ac-n1-pool answers DIR FILE`: the pool's verdict on each transaction of
//! FILE (one in hex per line), posted alone to a pool in DIR. The comparison asks it about one transaction of every type
//! the asset release adds, which the previous release refuses at its decoder (`reserved_type`; [`answers`]).
//!
//! Exit status 0 when every case was posted, 1 for a fault of the run (`ERROR <message>` on the standard output),
//! 2 for a wrong command line.

use std::path::Path;
use std::process::ExitCode;

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{
    MemberKey, Transaction, TxRules, UnsignedTransaction, VoteLimits, public_key_of,
};
use heartwood_crypto::{Milestones, Params};
use heartwood_pool::{Entry, Options, Pool, PoolContext, ValidatorVersions};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, AssetId, ChainIdentity, Hrp, SigningContext, SigningScope,
};
use heartwood_state::finality::stall::Pause;
use heartwood_state::{ApplyContext, BlockScope, Ledger, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::handlers::transaction::fee_floor;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// How many transactions are posted.
pub const CASES: usize = 1_000;

const ONE_ROOT: u128 = 1_000_000_000_000_000_000;
const ACCOUNTS: usize = 12;
const TIP: u32 = 10;
const BURN_MINIMUM: u128 = 20_000_000_000_000_000;

const MILESTONES: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "validator.revokeDelay": 5, "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
     "vote": {"minEntries": 1, "maxEntries": 53, "maxBasisPointsPerValidator": 10000,
              "maxContentBytes": 1280},
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85, "secondKeyRegister": 99, "keyRotate": 99,
       "multiSignature": 16, "vote": 98, "validatorUpdate": 0, "validatorRegistration": 8000000,
       "nameRegister": 4000000, "nameClaim": 4000000, "shareDeclare": 800000}}
]}"#;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

fn secret(label: &str) -> AnySecretKey {
    let mut hasher = Sha256::new();
    hasher.update(b"heartwood ac n1 pool/");
    hasher.update(label.as_bytes());
    let bytes: [u8; 32] = hasher.finalize().into();
    AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(bytes)))
}

struct Actor {
    secret: AnySecretKey,
    address: Address,
}

fn actor(label: &str) -> Actor {
    let secret = secret(label);
    Actor {
        address: Address::from_public_key(&public_key_of(&secret)),
        secret,
    }
}

struct World {
    milestones: Milestones,
    ledger: Ledger,
    scope: SigningScope,
    rules: TxRules,
    online: ValidatorVersions,
}

impl World {
    fn params(&self) -> &Params {
        self.milestones.at(TIP + 1)
    }

    fn apply_ctx(&self) -> ApplyContext<'_> {
        ApplyContext {
            height: TIP + 1,
            params: self.params(),
            scope: &self.scope,
            policy: &POLICY,
            slot: 0,                // current release only
            finalized_height: None, // current release only
        }
    }

    fn pool_ctx(&mut self) -> PoolContext<'_> {
        let params: &Params = self.milestones.at(TIP + 1);
        PoolContext {
            apply: ApplyContext {
                height: TIP + 1,
                params,
                scope: &self.scope,
                policy: &POLICY,
                slot: 0,                // current release only
                finalized_height: None, // current release only
            },
            slots: heartwood_transactions::pool_query::SlotBounds::for_admission(0, 0), // current release only
            ledger: &mut self.ledger,
            online: &self.online,
            pause: Pause::Free,
            finality: None,
        }
    }

    fn make(
        &self,
        who: &Actor,
        nonce: u64,
        fee: Fee,
        body: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> Result<Transaction<Operation>, String> {
        let keys = [MemberKey {
            member: 0,
            secret: &who.secret,
        }];
        let sign = |fee: u128| {
            let builder = Builder::new(
                who.address,
                nonce,
                Amount::new(fee),
                &self.scope,
                &self.rules,
            );
            builder
                .sign(&body(&builder), &keys)
                .map_err(|e| format!("signing: {e}"))
        };
        let floor =
            fee_floor(&self.apply_ctx(), &sign(0)?).map_err(|e| format!("the floor: {e}"))?;
        sign(match fee {
            Fee::Floor => floor,
            Fee::Under => floor.saturating_sub(1),
            Fee::Zero => 0,
        })
    }

    fn transfer(
        &self,
        who: &Actor,
        nonce: u64,
        to: Address,
        amount: u128,
        fee: Fee,
    ) -> Result<Transaction<Operation>, String> {
        self.make(who, nonce, fee, &|b| {
            b.transfer(&[(to, Amount::new(amount))])
                .expect("a transfer")
        })
    }

    fn burn(
        &self,
        who: &Actor,
        nonce: u64,
        amount: u128,
    ) -> Result<Transaction<Operation>, String> {
        self.make(who, nonce, Fee::Zero, &|b| {
            b.burn(Amount::new(amount)).expect("a burn")
        })
    }

    fn confirm(&mut self, transaction: &Transaction<Operation>) -> Result<(), String> {
        let params: &Params = self.milestones.at(TIP + 1);
        let ctx = ApplyContext {
            height: TIP + 1,
            params,
            scope: &self.scope,
            policy: &POLICY,
            slot: 0,                // current release only
            finalized_height: None, // current release only
        };
        Handlers
            .apply(
                &ctx,
                &mut self.ledger,
                transaction,
                &mut BlockScope::plain(Pause::Free),
            )
            .map_err(|e| format!("a first transaction: {e}"))
    }
}

#[derive(Clone, Copy)]
enum Fee {
    Floor,
    Under,
    Zero,
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The world of the probe: the milestones, a validator-less ledger, the signing scope and the decoder's rules.
fn world() -> Result<World, String> {
    selftest::run().map_err(|e| format!("the verifier's self-test: {e:?}"))?;
    Ok(World {
        milestones: Milestones::load(MILESTONES, Hrp::Tice)
            .map_err(|e| format!("the milestones: {e:?}"))?,
        ledger: Ledger::new(),
        scope: SigningScope {
            chain: ChainIdentity {
                chain_id: 27_668,
                genesis_hash: [0x5c; 32],
                hrp: Hrp::Tice,
            },
            context: SigningContext::Chain,
        },
        rules: TxRules {
            votes: VoteLimits {
                min_entries: 1,
                max_entries: 53,
                max_basis_points: 10_000,
                max_content_bytes: 1_280,
            },
            ..TxRules::default()
        },
        online: ValidatorVersions::new(),
    })
}

/// The pool's verdict on the transactions `txs` (the wire bytes of each, as made by whoever built them), each posted
/// alone to a pool in `dir` (a directory of its own that holds no pool yet): `ok`, or the reason of the refusal.
/// The pool's world is the probe's own (height 11, the milestone of the first entry, an empty ledger), the same on
/// both releases; what it answers to a type the release does not have is the decoder's refusal of the pair.
pub fn answers(dir: &Path, txs: &[Vec<u8>]) -> Result<Vec<String>, String> {
    let mut world = world()?;
    let mut pool =
        Pool::open(Options::defaults(dir, 2), None).map_err(|e| format!("the pool: {e:?}"))?;
    let mut out = Vec::with_capacity(txs.len());
    for (index, bytes) in txs.iter().enumerate() {
        let result = pool
            .add_batch(
                &[Entry {
                    bytes: bytes.clone(),
                }],
                &mut world.pool_ctx(),
            )
            .map_err(|e| format!("transaction {index}: a batch: {e:?}"))?;
        out.push(match result.accepted.first() {
            Some(_) => "ok".to_owned(),
            None => result
                .refused
                .into_iter()
                .next()
                .map(|refused| refused.refusal.reason.to_owned())
                .ok_or_else(|| format!("transaction {index}: neither accepted nor refused"))?,
        });
    }
    Ok(out)
}

/// Post `cases` transactions to a pool in `dir` (a directory of its own that holds no pool yet) and give the
/// verdict of each: `ok`, or the reason of the pool's refusal.
pub fn verdicts(dir: &Path, cases: usize) -> Result<Vec<String>, String> {
    let mut world = world()?;
    let actors: Vec<Actor> = (0..ACCOUNTS).map(|i| actor(&format!("a{i}"))).collect();
    let sink = Address::from_bytes([0xee; 32]);
    for who in &actors {
        world
            .ledger
            .credit(who.address, AssetId::ROOT, Amount::new(400 * ONE_ROOT))
            .map_err(|e| format!("funding: {e}"))?;
        world
            .ledger
            .record_issued(AssetId::ROOT, Amount::new(400 * ONE_ROOT))
            .map_err(|e| format!("funding: {e}"))?;
        let first = world.transfer(who, 1, sink, 1, Fee::Floor)?;
        world.confirm(&first)?;
    }
    let stranger = actor("never funded");
    let mut pool =
        Pool::open(Options::defaults(dir, 2), None).map_err(|e| format!("the pool: {e:?}"))?;
    // The next nonce of each account the pool would take.
    let mut next = [2_u64; ACCOUNTS];
    let mut last: Option<Transaction<Operation>> = None;
    let mut state = 0x6163_6e31_u64;
    let mut out = Vec::with_capacity(cases);
    for index in 0..cases {
        let at = usize::try_from(splitmix(&mut state) % ACCOUNTS as u64).unwrap_or(0);
        let who = &actors[at];
        let to = actors[(at + 1) % ACCOUNTS].address;
        let amount = u128::from(splitmix(&mut state) % 1_000_000_000) + 1;
        let (transaction, counts) = match index % 10 {
            0 | 7 => (
                world.transfer(who, next[at], to, amount, Fee::Floor)?,
                Some(at),
            ),
            1 => (world.transfer(who, next[at], to, amount, Fee::Under)?, None),
            2 => (
                world.transfer(who, next[at] + 5, to, amount, Fee::Floor)?,
                None,
            ),
            3 => (world.transfer(who, 1, to, amount, Fee::Floor)?, None),
            4 => (
                world.transfer(who, next[at], to, 10_000 * ONE_ROOT, Fee::Floor)?,
                None,
            ),
            5 => (world.burn(who, next[at], BURN_MINIMUM)?, Some(at)),
            6 => (world.burn(who, next[at], 1)?, None),
            8 => match last.clone() {
                Some(again) => (again, None),
                None => (
                    world.transfer(who, next[at], to, amount, Fee::Floor)?,
                    Some(at),
                ),
            },
            _ => (world.transfer(&stranger, 1, to, amount, Fee::Floor)?, None),
        };
        let result = pool
            .add_batch(
                &[Entry {
                    bytes: transaction.bytes().to_vec(),
                }],
                &mut world.pool_ctx(),
            )
            .map_err(|e| format!("case {index}: a batch: {e:?}"))?;
        let verdict = match result.accepted.first() {
            Some(_) => {
                if let Some(at) = counts {
                    next[at] += 1;
                }
                last = Some(transaction);
                "ok".to_owned()
            }
            None => result
                .refused
                .into_iter()
                .next()
                .map(|refused| refused.refusal.reason.to_owned())
                .ok_or_else(|| format!("case {index}: neither accepted nor refused"))?,
        };
        out.push(format!("{index} {verdict}"));
    }
    Ok(out)
}

/// The bytes of a line of lower-case or upper-case hex.
fn unhex(line: &str) -> Result<Vec<u8>, String> {
    let line = line.trim();
    if line.len() & 1 == 1 {
        return Err(format!("a line of odd length ({})", line.len()));
    }
    (0..line.len())
        .step_by(2)
        .map(|at| {
            u8::from_str_radix(&line[at..at + 2], 16).map_err(|_| "a line is not hex".to_owned())
        })
        .collect()
}

#[allow(dead_code)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [dir] => verdicts(Path::new(dir), CASES),
        ["answers", dir, file] => std::fs::read_to_string(file)
            .map_err(|e| format!("{file}: {e}"))
            .and_then(|text| {
                let txs = text
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .map(unhex)
                    .collect::<Result<Vec<_>, _>>()?;
                answers(Path::new(dir), &txs)
            }),
        _ => {
            eprintln!(
                "usage: ac-n1-pool DIR | ac-n1-pool answers DIR FILE   (DIR holds no pool yet; FILE has one transaction in hex per line)"
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            println!("ERROR {message}");
            ExitCode::FAILURE
        }
    }
}
