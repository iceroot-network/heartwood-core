//! The measure of the supply bookkeeping at scale: the synthetic-state run that the stage gate's
//! scale row judges (`tools/campaign/ac/scale.py`).
//!
//! It builds one valid state through the ledger's own calls and measures it. The state has 10^5
//! accounts, 10^4 registered assets and 10^6 non-zero balance rows, a skewed profile in which
//! sixteen popular assets are held by every account (six of them each) and the other four rows of
//! an account are spread over the rest of the assets, plus 10^5 open escrow entries, one for each
//! account. Every number is generated from a fixed seed; nothing is crafted and no transaction is
//! built, so the state always satisfies the supply invariant (the run stops before it measures if
//! it did not).
//!
//! Run it with `cargo bench -p heartwood-state --bench supply_scale` (the bench profile is a
//! release build). It prints one line `SCALE <metric> <value>` a figure:
//!
//! - `accounts`, `assets`, `rows`, `entries`: the size of the state that was built (the accounts that hold
//!   rows, the registered assets, the balance rows, the escrow entries);
//! - `block_check_ms`: the per-block supply check as the state's full recount does it
//!   (`check_supply`: the balances, the escrow totals and the counters), the median of five runs;
//! - `check_ns_per_row`: that time per balance row;
//! - `incremental_check_us`: the check of the counters alone (`check_conservation`, the form that
//!   reads the per-asset counters and no row), the median of five runs;
//! - `store_bytes_per_row`, `store_bytes_per_entry`: the bytes the store keeps (a 32-byte key and
//!   the record of `persist::encode_account` and `persist::encode_escrow_record`), over the
//!   balance rows and the escrow entries.
//!
//! `$SUPPLY_SCALE_ACCOUNTS` and `$SUPPLY_SCALE_ASSETS` shrink the state for a try of the bench; the
//! figures of a smaller state do not pass the scale row's size check (it judges `accounts`, `assets`,
//! `rows` and `entries`).

// A bench measures wall time; it is not consensus code and nothing it computes enters a state.
#![allow(clippy::disallowed_types)]

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use heartwood_crypto::assets::{AssetName, AssetSymbol, Decimals, EscrowId};
use heartwood_primitives::{Address, Amount, AssetId};
use heartwood_state::Ledger;
use heartwood_state::assets::record::AssetRecord;
use heartwood_state::escrow::{EscrowEntry, EscrowKind};
use heartwood_state::persist::{encode_account, encode_escrow_record};
use heartwood_state::supply::{check_conservation, check_supply};

const ACCOUNTS: usize = 100_000;
const ASSETS: usize = 10_000;
/// The assets that most accounts hold.
const POPULAR: usize = 16;
/// The popular assets and the other assets an account holds: ten rows in all.
const POPULAR_HELD: usize = 6;
const TAIL_HELD: usize = 4;
/// What each balance row holds: more than the one unit an escrow entry takes, so no row is emptied.
const UNITS: u128 = 10;
const RUNS: usize = 5;

/// The generator of the fixed profile (xorshift64*).
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let word = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 11;
        usize::try_from(word).expect("a 53-bit word") % bound
    }
}

fn number_of(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(default)
}

fn id_bytes(index: usize, salt: u8) -> [u8; 32] {
    let mut bytes = [salt; 32];
    bytes[..8].copy_from_slice(&u64::try_from(index).expect("an index").to_be_bytes());
    bytes
}

fn asset_id(index: usize) -> AssetId {
    AssetId::from_bytes(id_bytes(index, 0xa5))
}

fn account_address(index: usize) -> Address {
    Address::from_bytes(id_bytes(index, 0x5a))
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times.get(times.len() / 2).copied().unwrap_or_default()
}

fn main() {
    let accounts = number_of("SUPPLY_SCALE_ACCOUNTS", ACCOUNTS);
    let assets = number_of("SUPPLY_SCALE_ASSETS", ASSETS);
    assert!(
        assets >= POPULAR + TAIL_HELD,
        "the profile needs at least {} assets",
        POPULAR + TAIL_HELD
    );

    let mut ledger = Ledger::new();
    ledger.activate_assets(1).expect("the asset layer");
    ledger.activate_escrow(1).expect("the escrow");
    let creator = account_address(accounts);
    for index in 0..assets {
        let record = AssetRecord::native(
            asset_id(index),
            AssetName::parse(format!("Asset {index}").as_bytes()).expect("a name"),
            AssetSymbol::parse(format!("A{index}").as_bytes()).expect("a symbol"),
            Decimals::new(u8::try_from(index % 19).expect("decimals")).expect("decimals"),
            creator,
        );
        ledger.register_native(record).expect("a native asset");
    }

    // The balance rows: every account holds six of the popular assets and four others, ten
    // distinct rows of ten units. `held[a]` is the first asset of account `a`, for its escrow entry.
    let started = Instant::now();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut issued = vec![0_u128; assets];
    let mut first_held = Vec::with_capacity(accounts);
    for account in 0..accounts {
        let mut picks = BTreeSet::new();
        while picks.len() < POPULAR_HELD {
            picks.insert(rng.below(POPULAR));
        }
        while picks.len() < POPULAR_HELD + TAIL_HELD {
            picks.insert(POPULAR + rng.below(assets - POPULAR));
        }
        first_held.push(picks.first().copied().unwrap_or_default());
        for pick in picks {
            ledger
                .credit_asset(account_address(account), asset_id(pick), Amount::new(UNITS))
                .expect("a credit");
            if let Some(total) = issued.get_mut(pick) {
                *total += UNITS;
            }
        }
    }
    for (index, total) in issued.iter().enumerate() {
        ledger
            .record_issued(asset_id(index), Amount::new(*total))
            .expect("the issuance");
    }
    // The escrow entries: one for each account, of one unit of its first asset.
    for (account, asset) in first_held.iter().enumerate() {
        let entry = EscrowEntry {
            kind: EscrowKind::TimeLock {
                unlock_slot: u32::try_from(account % 1_000).expect("a slot") + 900,
            },
            asset: asset_id(*asset),
            amount: 1,
            sender: account_address(account),
            recipient: account_address((account + 1) % accounts),
        };
        ledger
            .open_escrow_entry(EscrowId::from_bytes(id_bytes(account, 0xe5)), entry)
            .expect("an escrow entry");
    }
    eprintln!("supply_scale: state built in {:.1?}", started.elapsed());

    let rows: usize = ledger
        .accounts()
        .iter()
        .map(|(_, account)| account.balances().count())
        .sum();
    let entries = ledger.escrow().map_or(0, |escrow| escrow.len());
    check_supply(&ledger, 2).expect("the generated state satisfies the supply invariant");

    let full = median(
        (0..RUNS)
            .map(|_| {
                let started = Instant::now();
                let result = check_supply(&ledger, 2);
                let elapsed = started.elapsed();
                assert!(result.is_ok());
                elapsed
            })
            .collect(),
    );
    let incremental = median(
        (0..RUNS)
            .map(|_| {
                let started = Instant::now();
                let result = check_conservation(ledger.supply(), 2);
                let elapsed = started.elapsed();
                assert!(result.is_ok());
                elapsed
            })
            .collect(),
    );

    let mut account_bytes = 0_usize;
    for (_, account) in ledger.accounts().iter() {
        account_bytes += 32 + encode_account(account).expect("an account record").len();
    }
    let mut entry_bytes = 0_usize;
    if let Some(escrow) = ledger.escrow() {
        for (_, entry) in escrow.iter() {
            entry_bytes += 32 + encode_escrow_record(entry).len();
        }
    }

    let per = |total: usize, count: usize| total as f64 / count.max(1) as f64;
    println!("SCALE accounts {accounts}");
    println!("SCALE assets {assets}");
    println!("SCALE rows {rows}");
    println!("SCALE entries {entries}");
    println!("SCALE block_check_ms {:.3}", full.as_secs_f64() * 1e3);
    println!(
        "SCALE check_ns_per_row {:.1}",
        full.as_secs_f64() * 1e9 / rows.max(1) as f64
    );
    println!(
        "SCALE incremental_check_us {:.3}",
        incremental.as_secs_f64() * 1e6
    );
    println!("SCALE store_bytes_per_row {:.2}", per(account_bytes, rows));
    println!(
        "SCALE store_bytes_per_entry {:.2}",
        per(entry_bytes, entries)
    );
}
