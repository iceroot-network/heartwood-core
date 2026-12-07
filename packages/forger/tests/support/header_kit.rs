//! What the header tests are built from: the rules of the lifted network's milestone, a pool of
//! transactions the production builders signed, a small deterministic generator, and the header
//! of the forger's production builder (`assemble_chosen`) for values drawn within the rules.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used
)]

use heartwood_crypto::blocks::{BlockHeader, validator_set_hash};
use heartwood_crypto::{Milestones, Params};
use heartwood_forger::block::{BlockRules, SlotFacts, assemble_chosen, choose};
use heartwood_primitives::{Address, Hrp, KeyId};

use super::lifted_chain::{self, BLOCK_TIME, World};

/// A small deterministic generator (splitmix64), so that a failing case is reproducible.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `bound` (which is not zero).
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        out
    }
}

/// What the cases are built from: the rules of the network's milestone and a pool of signed
/// transactions of the production builders.
/// The set hash binds the chain id and a genesis hash; the cases use a fixed pair, so that the
/// headers are the same on every run (the genesis block of a test network is not).
pub struct Kit {
    pub rules: BlockRules,
    pub pool: Vec<Vec<u8>>,
    pub chain_id: u64,
    pub genesis: [u8; 32],
}

impl Kit {
    pub fn new() -> Kit {
        let world = World::new(true);
        let milestones = Milestones::load(&lifted_chain::file(true), Hrp::Tice).unwrap();
        let params: &Params = milestones.at(2);
        let rules = BlockRules::from_params(params).unwrap();
        let mut pool = Vec::new();
        for sender in 0..3 {
            for amount in [1_000_u128, 2_000, 3_000] {
                pool.push(world.transfer(sender, amount).bytes().to_vec());
            }
        }
        Kit {
            rules,
            pool,
            chain_id: super::common::CHAIN_ID,
            genesis: [0x5A; 32],
        }
    }
}

/// Whether a case is on a chain by slot with the fields lifted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scheme {
    BySlot,
    ByHeight,
}

/// One header of the production builder from values drawn within the rules.
pub fn header_of_case(kit: &Kit, rng: &mut Rng, scheme: Scheme, edge: bool) -> BlockHeader {
    let height = if edge {
        [2_u32, 3, u32::MAX - 1, u32::MAX][rng.below(4) as usize]
    } else {
        2 + u32::try_from(rng.below(u64::from(u32::MAX) - 1)).unwrap()
    };
    let timestamp = match scheme {
        // On the slot grid of the block time.
        Scheme::BySlot => {
            u32::try_from(rng.below(u64::from(u32::MAX / BLOCK_TIME)) * u64::from(BLOCK_TIME))
                .unwrap()
        }
        Scheme::ByHeight => u32::try_from(rng.next() >> 32).unwrap(),
    };
    let reward = kit.rules.rewards[rng.below(kit.rules.rewards.len() as u64) as usize];
    let facts = SlotFacts {
        height,
        timestamp,
        previous_block: rng.bytes32(),
        producer: rng.bytes32(),
        reward,
        withheld: false,
    };
    let taken = rng.below(kit.pool.len() as u64 + 1) as usize;
    let chosen = choose(&kit.rules, &kit.pool[..taken]);
    assert_eq!(chosen.kept, taken, "the pool is a legal block");
    let mut header = assemble_chosen(&facts, &kit.rules, &chosen).unwrap().header;
    if scheme == Scheme::BySlot {
        // As the forger writes them: below the block's height, both above zero.
        header.max_height_previously_forged =
            1 + u32::try_from(rng.below(u64::from(height) - 1)).unwrap();
        header.max_height_prevoted = 1 + u32::try_from(rng.below(u64::from(height) - 1)).unwrap();
        let seats: Vec<(Address, KeyId)> = (0..=rng.below(53))
            .map(|_| (Address::from_bytes(rng.bytes32()), KeyId(rng.bytes32())))
            .collect();
        let sequence = u32::try_from(rng.below(4)).unwrap();
        header.validator_set_hash =
            validator_set_hash(kit.chain_id, &kit.genesis, sequence, &seats);
    }
    header
}
