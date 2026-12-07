//! The universe of the explorer: the keys, the accounts, the test milestone and the genesis ledger.
//!
//! Everything is small on purpose (`docs/heartwood/ID-PLAN.md`, section 6.4): four accounts of which
//! the fourth is poor and never acts, two validator candidates, two names, and a milestone whose
//! rounds are 4 blocks long and whose vote keys allow one or two entries. Keys are made from fixed
//! seeds, so two runs build the same universe.

use std::collections::BTreeMap;

use heartwood_crypto::blocks::{BlockHeader, BlockId};
use heartwood_crypto::transactions::builders::{Builder, assemble_genesis, genesis_issue};
use heartwood_crypto::transactions::codec::VoteLimits;
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::asset::ROOT_GENESIS_SUPPLY;
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnyPublicKey, AnySecretKey, ChainIdentity, Hrp, KeyId, KeyRole,
    SigningContext, SigningScope,
};
use heartwood_state::machine::BlockInput;
use heartwood_state::{ApplyContext, Ledger, State};
use heartwood_transactions::Handlers;
use zeroize::Zeroizing;

/// Which test milestone a pass runs under. A round is as many blocks as the milestone has seats,
/// and the genesis block must register exactly that many validators, so the network of a pass
/// starts with `seats` validators that never act (the genesis validators) and the explorer's two
/// accounts may register as further ones. A resignation is refused while the active validators
/// would drop below the seats (`too_few_validators`): with four seats a candidate's resignation
/// is accepted only once both candidates are registered or one of them is the fifth validator;
/// with one seat it is accepted at once. The two profiles differ in what they reach: `Rounds4` has
/// pending keys that cross round starts of four blocks, `Seats1` has a round start at every
/// block, so the ranking and the seating run after each block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Four seats, rounds of 4 blocks (the plan's universe, with four genesis validators).
    Rounds4,
    /// One seat, rounds of 1 block: a round starts at every block.
    Seats1,
}

impl Profile {
    /// The seats, which is also the blocks of a round.
    pub const fn seats(self) -> u8 {
        match self {
            Profile::Rounds4 => 4,
            Profile::Seats1 => 1,
        }
    }
}
/// The height of the genesis block; the first explored block is the next one.
pub const GENESIS_HEIGHT: u32 = 1;
/// The fee of every transaction: above the floor of every operation in the test milestone.
pub const FEE: u128 = 1_000_000_000_000_000_000;
/// The balance of an account that can pay: 1,000 ROOT.
pub const ENOUGH: u128 = 1_000_000_000_000_000_000_000;
/// The balance of the poor account: less than one fee.
pub const TOO_LITTLE: u128 = 100_000_000_000_000_000;
/// The genesis block's id, which is also the chain's genesis hash in the signing scope.
pub const GENESIS_ID: [u8; 32] = [0x5c; 32];
/// Seconds per slot of the test milestone.
pub const BLOCK_TIME: u32 = 8;

/// The index of a key in the pool.
pub type KeyIx = u8;
/// Account keys 0 to 3.
pub const A0: KeyIx = 0;
/// The second account's key.
pub const A1: KeyIx = 1;
/// The third account's key.
pub const A2: KeyIx = 2;
/// The fourth (poor, never used) account's key.
pub const A3: KeyIx = 3;
/// Consensus keys of the two validator candidates.
pub const C0: KeyIx = 4;
/// Consensus key of the second candidate.
pub const C1: KeyIx = 5;
/// Node keys of the two candidates.
pub const N0: KeyIx = 6;
/// Node key of the second candidate.
pub const N1: KeyIx = 7;
/// A node key that both candidates may share.
pub const NS: KeyIx = 8;
/// Fresh consensus keys for updates.
pub const U0: KeyIx = 9;
/// A second fresh consensus key.
pub const U1: KeyIx = 10;
/// A fresh node key for updates.
pub const W: KeyIx = 11;
/// Multisig members.
pub const M0: KeyIx = 12;
/// A second multisig member.
pub const M1: KeyIx = 13;
/// A third multisig member.
pub const M2: KeyIx = 14;
/// A fresh account key for rotations.
pub const F: KeyIx = 15;
/// The number of keys in the pool.
pub const POOL: usize = 16;

/// The names of the two names of the universe.
pub const NAMES: [&str; 2] = ["alpha", "bravo"];

const MILESTONES: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": SEATS, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "validator.revokeDelay": 3, "names.listVersion": 1,
     "vote": {"minEntries": 1, "maxEntries": 2, "maxBasisPointsPerValidator": 10000,
              "maxContentBytes": 1280},
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85, "vote": 20, "validatorRegistration": 100,
        "validatorUpdate": 100, "nameRegister": 20, "nameClaim": 40, "shareDeclare": 20,
        "keyRotate": 40, "multiSignature": 40, "secondKeyRegister": 40},
     "burn.minimumAmount": "20000000000000000",
     "reward.tiers": ["1800000000000000000", "1900000000000000000", "2000000000000000000",
        "2100000000000000000", "2200000000000000000"],
     "reward.secondary": "1700000000000000000",
     "voteWeight.supplyThresholdBasisPoints": 500}
]}"#;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// One key of the pool.
pub struct PoolKey {
    /// The secret.
    pub secret: AnySecretKey,
    /// The public key.
    pub public: AnyPublicKey,
    /// The key id.
    pub id: KeyId,
}

fn why<E: std::fmt::Debug>(what: &str, error: E) -> String {
    format!("{what}: {error:?}")
}

/// A validator of the genesis block: the network needs as many as it has seats before any account
/// of the explorer registers, and these never act afterwards.
pub struct GenesisValidator {
    /// The account's secret key.
    pub secret: AnySecretKey,
    /// The account.
    pub address: Address,
    /// The consensus key.
    pub consensus: AnySecretKey,
    /// The node key.
    pub node: AnySecretKey,
}

/// The chain, the keys and the accounts the explorer works in.
pub struct Universe {
    /// The milestones (one entry, from height 1).
    pub milestones: Milestones,
    /// The signing scope of the chain.
    pub scope: SigningScope,
    /// The decoder rules of the test milestone.
    pub rules: TxRules,
    /// The verifier's policy.
    pub policy: CrossCheckPolicy,
    /// The key pool.
    pub pool: Vec<PoolKey>,
    /// The profile.
    pub profile: Profile,
    /// The four accounts, by the index of their first key.
    pub accounts: [Address; 4],
    /// The validators of the genesis block, as many as the profile has seats.
    pub genesis_validators: Vec<GenesisValidator>,
    by_id: BTreeMap<KeyId, usize>,
}

impl Universe {
    /// Build the universe. Runs the verifier's self-test first.
    pub fn new(profile: Profile) -> Result<Universe, String> {
        selftest::run().map_err(|e| format!("the verifier's self-test failed: {e:?}"))?;
        let text = MILESTONES.replace("SEATS", &profile.seats().to_string());
        let milestones = Milestones::load(&text, Hrp::Tice)
            .map_err(|e| format!("the test milestone is refused: {e:?}"))?;
        let mut pool = Vec::with_capacity(POOL);
        for index in 0..POOL {
            let mut bytes = [0u8; 32];
            bytes[0] = 0xe5;
            bytes[1] = u8::try_from(index).map_err(|_| "pool index".to_string())?;
            let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(bytes)));
            let public = public_key_of(&secret);
            let id = public.key_id();
            pool.push(PoolKey { secret, public, id });
        }
        let by_id = pool.iter().enumerate().map(|(i, k)| (k.id, i)).collect();
        let account = |i: usize| pool.get(i).map(|k| Address::from_public_key(&k.public));
        let accounts = [
            account(0).ok_or("pool")?,
            account(1).ok_or("pool")?,
            account(2).ok_or("pool")?,
            account(3).ok_or("pool")?,
        ];
        let seed = |a: u8, b: u8, c: u8| {
            let mut bytes = [0u8; 32];
            bytes[0] = 0xe6;
            bytes[1] = a;
            bytes[2] = b;
            bytes[3] = c;
            AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(bytes)))
        };
        let mut genesis_validators: Vec<GenesisValidator> = (0..profile.seats())
            .map(|i| {
                let secret = seed(i, 0, 0);
                GenesisValidator {
                    address: Address::from_public_key(&public_key_of(&secret)),
                    secret,
                    consensus: seed(i, 1, 0),
                    node: seed(i, 2, 0),
                }
            })
            .collect();
        genesis_validators.sort_by_key(|v| v.address);
        let rules = TxRules {
            votes: VoteLimits {
                min_entries: 1,
                max_entries: 2,
                max_basis_points: 10_000,
                max_content_bytes: 1_280,
            },
            ..TxRules::default()
        };
        Ok(Universe {
            milestones,
            scope: SigningScope {
                chain: ChainIdentity {
                    chain_id: 27_668,
                    genesis_hash: GENESIS_ID,
                    hrp: Hrp::Tice,
                },
                context: SigningContext::Chain,
            },
            rules,
            policy: POLICY,
            pool,
            profile,
            accounts,
            genesis_validators,
            by_id,
        })
    }

    /// The milestone at `height`.
    pub fn params(&self, height: u32) -> &Params {
        self.milestones.at(height)
    }

    /// The pool entry of `index`.
    pub fn key(&self, index: KeyIx) -> Result<&PoolKey, String> {
        self.pool
            .get(usize::from(index))
            .ok_or_else(|| format!("no pool key {index}"))
    }

    /// The pool index of the key with `id`, if it is one of the pool's.
    pub fn index_of(&self, id: &KeyId) -> Option<usize> {
        self.by_id.get(id).copied()
    }

    /// The signing scope of the genesis block (the ceremony's).
    fn ceremony_scope() -> SigningScope {
        SigningScope {
            chain: ChainIdentity {
                chain_id: 27_668,
                genesis_hash: [0; 32],
                hrp: Hrp::Tice,
            },
            context: SigningContext::Ceremony([0x33; 32]),
        }
    }

    /// The state after the genesis block, built by the ordinary path (`State::from_genesis`): the
    /// supply issued to the four accounts and to the genesis validators (which get what the four
    /// accounts do not), and one validator registration for each seat. The four accounts hold
    /// [`ENOUGH`] (three of them) and [`TOO_LITTLE`].
    pub fn genesis_state(&self) -> Result<State, String> {
        let scope = Self::ceremony_scope();
        let rules = TxRules::default().for_genesis();
        let funds = [ENOUGH, ENOUGH, ENOUGH, TOO_LITTLE];
        let own: u128 = funds.iter().sum();
        let rest = ROOT_GENESIS_SUPPLY
            .units()
            .checked_sub(own)
            .ok_or("the supply is below the accounts' funds")?;
        let seats = self.genesis_validators.len() as u128;
        let each = rest.checked_div(seats).ok_or("no genesis validators")?;
        let mut lines: Vec<(Address, Amount)> = self
            .accounts
            .iter()
            .zip(funds)
            .map(|(a, f)| (*a, Amount::new(f)))
            .collect();
        for (index, validator) in self.genesis_validators.iter().enumerate() {
            let extra = if index == 0 {
                rest.saturating_sub(each.saturating_mul(seats))
            } else {
                0
            };
            lines.push((validator.address, Amount::new(each.saturating_add(extra))));
        }
        let issue = genesis_issue(&lines, &rules).map_err(|e| why("issue", e))?;
        let mut transactions: Vec<Transaction<_>> =
            vec![assemble_genesis(&issue, &rules).map_err(|e| why("assemble", e))?];
        for (index, validator) in self.genesis_validators.iter().enumerate() {
            let builder = Builder::new(validator.address, 1, Amount::ZERO, &scope, &rules);
            let consensus = builder
                .prove(KeyRole::Consensus, &validator.consensus)
                .map_err(|e| why("prove", e))?;
            let node = builder
                .prove(KeyRole::Node, &validator.node)
                .map_err(|e| why("prove", e))?;
            let letter = u8::try_from(index)
                .ok()
                .and_then(|i| b'a'.checked_add(i))
                .map(char::from)
                .ok_or("too many genesis validators")?;
            let unsigned = builder
                .validator_register(Some(&format!("validator{letter}")), consensus, node)
                .map_err(|e| why("register", e))?;
            transactions.push(
                builder
                    .sign(
                        &unsigned,
                        &[MemberKey {
                            member: 0,
                            secret: &validator.secret,
                        }],
                    )
                    .map_err(|e| why("sign", e))?,
            );
        }
        let header = BlockHeader {
            version: 1,
            timestamp: 0,
            height: GENESIS_HEIGHT,
            previous_block: [0; 32],
            number_of_transactions: u32::try_from(transactions.len()).map_err(|e| e.to_string())?,
            total_fee: 0,
            reward: 0,
            payload_length: 0,
            payload_root: [0; 32],
            witness_root: [0; 32],
            economics_hash: [0; 32],
            producer: [0; 32],
            max_height_previously_forged: 0,
            max_height_prevoted: 0,
            validator_set_hash: [0; 32],
        };
        let block = BlockInput {
            header: &header,
            id: BlockId::from_bytes(GENESIS_ID),
            transactions: &transactions,
        };
        let ctx = ApplyContext {
            height: GENESIS_HEIGHT,
            params: self.milestones.at(GENESIS_HEIGHT),
            scope: &scope,
            policy: &self.policy,
            slot: 0,
            finalized_height: None,
        };
        State::from_genesis(&Handlers, &ctx, &block).map_err(|e| format!("genesis block: {e:?}"))
    }

    /// The ledger after the genesis block.
    pub fn genesis_ledger(&self) -> Result<Ledger, String> {
        Ok(self.genesis_state()?.ledger().clone())
    }
}
