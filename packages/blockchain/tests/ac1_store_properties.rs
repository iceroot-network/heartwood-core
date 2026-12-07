//! The two L1-P properties of the store of the asset layer (`tools/difftest/ac-l1p.list`, rows
//! `store_restart` and `store_revert`): drawn chains over a real store, each judged at every height.
//!
//! The chains are those of `ac1_store.rs` (by height, three seats, a second entry that sets
//! `seedbed.assets` and `seedbed.timeLocks`), but the operations after the creation are drawn from
//! the seed: transfers of the new asset, time-locked transfers of one or two entries, claims once
//! the unlock slot has come, exits with a memo, plain transfers and empty blocks. Every transaction
//! is built by the production builders and signed with a test key, every block is forged by the
//! producer the rules schedule and processed by the real processor, and nothing is altered after it
//! is built.
//!
//! - `store_restart`: after every block the store is closed and opened again, and the state read
//!   back equals the state in memory (records, layers' records, the layer exists from the
//!   activation block), with an integrity check of the file. A case is one height checked.
//! - `store_revert`: the chain is taken back block by block to the block before the activation
//!   block, each revert written to the store; after each the store is closed and opened again and
//!   the state read back equals the state of that height. A case is one revert checked.
//!
//! `L1_CASES` and `L1_SEED` come from the environment; a chain `i` is drawn from `L1_SEED + i`. Each
//! property prints `L1-P <id> cases=<n> seed=<s> failures=<f>`; a failed check panics, so a line is
//! printed only for a run that found none.

#[path = "ac1_store.rs"]
#[allow(dead_code)]
mod store;

use heartwood_blockchain::RestorePath;
use heartwood_crypto::assets::EscrowId;
use heartwood_crypto::transactions::TransactionId;
use heartwood_database::ChainRead;
use heartwood_primitives::{Address, Amount};
use heartwood_state::persist::{export_layers, export_records};
use store::{ONE_UNIT, SUPPLY_OF_ASSET, World, activation, net, signed};

/// A small deterministic generator (SplitMix64), seeded per chain.
struct Draw(u64);

impl Draw {
    fn new(seed: u64) -> Draw {
        Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `low..=high`.
    fn between(&mut self, low: u64, high: u64) -> u64 {
        low + self.next() % (high - low + 1)
    }
}

fn from_env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(default)
}

/// One time-locked transfer that is still open: its transaction, the entries not yet claimed, the
/// slot from which they can be claimed and the account (an index of `net.others`) that receives.
struct Lock {
    id: TransactionId,
    open: Vec<u16>,
    unlock: u32,
    to: usize,
}

/// The drawn chain: the operations of the asset layer after the creation, from one seed.
struct Plan {
    draw: Draw,
    /// The units of the new asset each of the three first accounts holds.
    held: [u128; 3],
    locks: Vec<Lock>,
    exits: u32,
}

impl Plan {
    fn new(seed: u64) -> Plan {
        Plan {
            draw: Draw::new(seed),
            held: [0; 3],
            locks: Vec::new(),
            exits: 0,
        }
    }

    /// The next block of the chain, relative to `act`, the activation block.
    fn block(&mut self, world: &mut World<'_>, act: u32) {
        let height = world.state.height() + 1;
        let net = world.net;
        let who = |index: usize| net.others[index].address;
        if height <= act {
            let tx = net.transfer(&world.state, 3, who(0), 1_000 + u128::from(height));
            world.block(&[tx]);
            return;
        }
        if height == act + 1 {
            let to_one = u128::from(self.draw.between(2, 6)) * ONE_UNIT;
            let to_two = u128::from(self.draw.between(0, 3)) * ONE_UNIT;
            let mut distribution = vec![(who(1), to_one)];
            if to_two > 0 {
                distribution.push((who(2), to_two));
            }
            let tx = signed(net, &world.state, 0, None, &|b| {
                b.asset_create("Test asset", "TST", 6, SUPPLY_OF_ASSET, None, &distribution)
                    .expect("a creation")
            });
            self.held = [SUPPLY_OF_ASSET - to_one - to_two, to_one, to_two];
            world.block(&[tx]);
            let registry = world
                .state
                .ledger()
                .assets()
                .expect("the asset layer exists");
            world.asset = Some(*registry.iter().next().expect("one asset").0);
            return;
        }
        let asset = world.created();
        let slot = world.next_slot();
        let sender = self.draw.between(0, 2) as usize;
        let mut receiver = self.draw.between(0, 2) as usize;
        if receiver == sender {
            receiver = (receiver + 1) % 3;
        }
        let claimable = self
            .locks
            .iter()
            .position(|lock| !lock.open.is_empty() && slot >= lock.unlock);
        let txs = match self.draw.between(0, 9) {
            0..=2 if self.held[sender] > ONE_UNIT => {
                let amount = self
                    .draw
                    .between(1, u64::try_from(ONE_UNIT / 2).expect("small"));
                let amount = u128::from(amount).min(self.held[sender]);
                self.held[sender] -= amount;
                self.held[receiver] += amount;
                vec![signed(net, &world.state, sender, None, &|b| {
                    b.transfer_asset(asset, &[(who(receiver), Amount::new(amount))])
                        .expect("a transfer of the asset")
                })]
            }
            3 | 4 if self.held[sender] >= 2 * ONE_UNIT => {
                let entries = self.draw.between(1, 2) as usize;
                let unlock = slot + u32::try_from(self.draw.between(2, 4)).expect("small");
                let lines: Vec<(Address, u128, u32)> = (0..entries)
                    .map(|_| (who(receiver), ONE_UNIT, unlock))
                    .collect();
                self.held[sender] -= u128::try_from(entries).expect("small") * ONE_UNIT;
                let tx = signed(net, &world.state, sender, None, &|b| {
                    b.time_lock_transfer(asset, &lines)
                        .expect("a time-locked transfer")
                });
                self.locks.push(Lock {
                    id: tx.id(),
                    open: (0..u16::try_from(entries).expect("small")).collect(),
                    unlock,
                    to: receiver,
                });
                vec![tx]
            }
            5 | 6 if claimable.is_some() => {
                let lock = &mut self.locks[claimable.expect("a lock")];
                let entry = lock.open.remove(0);
                let (id, to) = (lock.id, lock.to);
                self.held[to] += ONE_UNIT;
                vec![signed(net, &world.state, to, None, &|b| {
                    b.time_lock_claim(asset, &[EscrowId::time_lock(&id, entry)])
                        .expect("a claim")
                })]
            }
            7 if self.held[sender] > ONE_UNIT && self.exits < 4 => {
                let amount = self
                    .draw
                    .between(1, u64::try_from(ONE_UNIT / 2).expect("small"));
                let amount = u128::from(amount);
                self.held[sender] -= amount;
                self.exits += 1;
                let memo = format!("exit{}", self.exits);
                vec![signed(net, &world.state, sender, Some(&memo), &|b| {
                    b.asset_exit(asset, amount).expect("an exit")
                })]
            }
            8 => Vec::new(),
            _ => vec![net.transfer(&world.state, 3, who(0), 1_000 + u128::from(height))],
        };
        world.block(&txs);
    }
}

/// The chain of seed `seed` taken to a drawn length past the activation block.
fn chain<'n>(net: &'n store::common::Net, act: u32, seed: u64, name: &str) -> (World<'n>, Plan) {
    let mut world = World::new(net, name);
    let mut plan = Plan::new(seed);
    let tail = u32::try_from(plan.draw.between(5, 9)).expect("small");
    while world.state.height() < act + tail {
        plan.block(&mut world, act);
    }
    (world, plan)
}

#[test]
fn l1p_store_restart() {
    let cases = from_env("L1_CASES", 200);
    let seed = from_env("L1_SEED", 1);
    let net = net();
    let act = activation(&net);
    let (mut done, mut index) = (0u64, 0u64);
    while done < cases {
        let name = format!("ac1-l1p-restart-{index}");
        let mut world = World::new(&net, &name);
        let mut plan = Plan::new(seed + index);
        let tail = u32::try_from(plan.draw.between(5, 9)).expect("small");
        while world.state.height() < act + tail && done < cases {
            plan.block(&mut world, act);
            let height = world.state.height();
            let state = world.state.clone();
            let restored = world.restart();
            assert_eq!(
                restored.path,
                RestorePath::FromRecords,
                "chain {index} height {height}"
            );
            assert_eq!(restored.state, state, "chain {index} height {height}");
            assert_eq!(
                export_records(&restored.state).expect("records"),
                export_records(&state).expect("records"),
                "chain {index} height {height}"
            );
            assert_eq!(
                export_layers(&restored.state),
                export_layers(&state),
                "the layers' records, chain {index} height {height}"
            );
            assert_eq!(
                restored.state.ledger().assets().is_some(),
                height >= act,
                "the layer exists from the activation block, chain {index} height {height}"
            );
            assert!(world.store.database().integrity().expect("a check").is_ok());
            done += 1;
        }
        index += 1;
    }
    println!("L1-P store_restart cases={done} seed={seed} failures=0 ({index} chains)");
}

#[test]
fn l1p_store_revert() {
    let cases = from_env("L1_CASES", 200);
    let seed = from_env("L1_SEED", 1);
    let net = net();
    let act = activation(&net);
    let (mut done, mut index) = (0u64, 0u64);
    while done < cases {
        let name = format!("ac1-l1p-revert-{index}");
        let (mut world, _) = chain(&net, act, seed + index, &name);
        let states = world.states.clone();
        let tip = world.state.height();
        for height in (act - 1..=tip).rev() {
            if done >= cases {
                break;
            }
            let undo = world.state.newest_undo().expect("an undo record").1.clone();
            world.state.revert_last_block().expect("a revert");
            let mut writer = world.store.begin().expect("a chunk");
            writer
                .write_reverted(&world.state, &undo)
                .expect("the revert");
            writer.commit().expect("the chunk");
            assert_eq!(
                world.state,
                states[usize::try_from(height).expect("index") - 2],
                "chain {index} reverted from {height}"
            );
            let expected = world.state.clone();
            let restored = world.restart();
            assert_eq!(
                restored.path,
                RestorePath::FromRecords,
                "chain {index} reverted from {height}"
            );
            assert_eq!(
                restored.state, expected,
                "chain {index} reverted from {height}"
            );
            assert_eq!(
                restored.state.ledger().assets().is_some(),
                height > act,
                "the layer is gone with its activation block, chain {index} reverted from {height}"
            );
            assert!(world.store.database().integrity().expect("a check").is_ok());
            done += 1;
        }
        index += 1;
    }
    println!("L1-P store_revert cases={done} seed={seed} failures=0 ({index} chains)");
}
