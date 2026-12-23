//! The distribution profile: the seven pools, the policy the signed inputs of a distribution
//! genesis must meet, and the build and the verification that apply it (`docs/spec/genesis.md`,
//! Profiles).
//!
//! DRAFT: not approved for a public network. The pool names and amounts below are the profile's
//! DATA: they are the figures of the plan, kept in this one place (the table of [`Pool`]), and no
//! address, key or name of a real network is in this crate. A distribution file, the signed
//! conversions, the names and the validators' requests are inputs.
//!
//! What the profile fixes:
//!
//! - seven pools; six of them are accounts, the participation pool is issued as lines bound to
//!   participants and what is not bound goes to the long-term reserve;
//! - earned bounty and contribution lines are charged to their pool, so the pool account holds the
//!   pool less its lines;
//! - the six pool accounts and the two donation accounts are converted to 2-of-3 multisig accounts
//!   in the block; the donation accounts hold no allocation;
//! - 53 validators from signed requests, no votes, the sum of the issuance 10^26 base units.
//!
//! [`check_policy`] judges what the generic builder does not: the conversions (present, exactly
//! the eight accounts, 2-of-3, distinct from one another and from the allocations), the validator
//! count, and the keys of the public development seed fixture. [`build_distribution`] and
//! [`verify_distribution`] run it before and around the builder of [`super::build`].

use std::collections::{HashMap, HashSet};

use heartwood_primitives::asset::ONE_ROOT;
use heartwood_primitives::signing::{self, ChainIdentity, SigningContext, SigningScope};
use heartwood_primitives::{Address, AnyPublicKey, KeyId};

use super::devnet::{DevnetSeeds, address_of_seed};
use super::{
    Context, DistributionLine, DistributionSpec, GenesisError, GenesisInputs, GenesisOutput,
    GenesisProfile, PoolSpec, build, verify,
};
use crate::transactions::types::Operation;
use crate::transactions::{Transaction, TxRules};
use crate::{Milestones, Network};

type Tx = Transaction<Operation>;

/// The marking of the profile until it is approved. `genesis assemble` prints it and writes it into
/// `genesisBlock.json`; the request files, `ceremony.json` and the manifest are inputs or generic
/// formats and do not carry it.
pub const DRAFT: &str = "DRAFT: not approved for a public network";

/// The number of validators of a distribution genesis.
pub const VALIDATORS: u8 = 53;

/// The number of donation accounts a distribution genesis converts.
pub const DONATION_ACCOUNTS: usize = 2;

/// The threshold of every conversion.
pub const CONVERSION_THRESHOLD: u8 = 2;

/// The number of member keys of every conversion.
pub const CONVERSION_MEMBERS: usize = 3;

/// One of the seven pools. The order is the order of the specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Pool {
    /// Security and bug bounty.
    Security,
    /// Team.
    Team,
    /// Developer ecosystem.
    Developer,
    /// Testnet and launch participation: issued as lines, not held by an account.
    Participation,
    /// Ecosystem campaigns.
    Campaigns,
    /// Long-term reserve: its allocation plus what the participation pool does not issue.
    Reserve,
    /// Community and ambassadors.
    Community,
}

impl Pool {
    /// The seven pools.
    pub const ALL: [Pool; 7] = [
        Pool::Security,
        Pool::Team,
        Pool::Developer,
        Pool::Participation,
        Pool::Campaigns,
        Pool::Reserve,
        Pool::Community,
    ];

    /// The pool's key in a distribution file.
    pub const fn key(self) -> &'static str {
        match self {
            Pool::Security => "security",
            Pool::Team => "team",
            Pool::Developer => "developer",
            Pool::Participation => "participation",
            Pool::Campaigns => "campaigns",
            Pool::Reserve => "reserve",
            Pool::Community => "community",
        }
    }

    /// The pool's name.
    pub const fn label(self) -> &'static str {
        match self {
            Pool::Security => "Security and bug bounty",
            Pool::Team => "Team",
            Pool::Developer => "Developer ecosystem",
            Pool::Participation => "Testnet and launch participation",
            Pool::Campaigns => "Ecosystem campaigns",
            Pool::Reserve => "Long-term reserve",
            Pool::Community => "Community and ambassadors",
        }
    }

    /// The pool's allocation in whole ROOT.
    pub const fn whole_root(self) -> u128 {
        match self {
            Pool::Security => 30_000_000,
            Pool::Team => 20_000_000,
            Pool::Developer => 15_000_000,
            Pool::Participation => 10_000_000,
            Pool::Campaigns => 10_000_000,
            Pool::Reserve => 10_000_000,
            Pool::Community => 5_000_000,
        }
    }

    /// Whether an account holds the pool (all but the participation pool).
    pub const fn holds_account(self) -> bool {
        !matches!(self, Pool::Participation)
    }

    /// Whether lines are charged to the pool: the participation lines, the earned security
    /// reports and the accepted contributions.
    pub const fn takes_lines(self) -> bool {
        matches!(self, Pool::Participation | Pool::Security | Pool::Developer)
    }

    /// The pool with the file key `key`.
    pub fn from_key(key: &str) -> Option<Pool> {
        Pool::ALL.into_iter().find(|pool| pool.key() == key)
    }

    fn base_units(self) -> Option<u128> {
        self.whole_root().checked_mul(ONE_ROOT.units())
    }
}

/// A line of the issuance bound to a participant or hunter and charged to a pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolLine {
    /// The pool the line is charged to.
    pub pool: Pool,
    /// The recipient's address.
    pub recipient: [u8; 32],
    /// The amount in base units.
    pub amount: u128,
}

/// The distribution file's content: the six pool accounts and the lines charged to pools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributionPlan {
    /// The address of each pool account, one per pool that holds an account.
    pub accounts: Vec<(Pool, [u8; 32])>,
    /// The lines.
    pub lines: Vec<PoolLine>,
}

fn refuse(code: &'static str, detail: impl Into<String>) -> GenesisError {
    GenesisError::refused(code, detail)
}

impl DistributionPlan {
    /// The address of the account of `pool`.
    pub fn account(&self, pool: Pool) -> Option<[u8; 32]> {
        self.accounts
            .iter()
            .find(|(found, _)| *found == pool)
            .map(|(_, address)| *address)
    }

    /// The issuance this plan stands for: one line per pool account for the pool less what is
    /// charged to it (the reserve also takes what the participation pool does not issue), then the
    /// credits by recipient. Preserve first occurrence order for the manifest. The block
    /// builder sorts all credits together and still rejects duplicate issuance addresses.
    pub fn spec(&self) -> Result<DistributionSpec, GenesisError> {
        // The accounts are judged in three passes, so that the first refusal does not depend on
        // the order of the entries: an account for a pool that holds none, then a pool or an
        // address twice, then a missing account.
        if let Some((pool, _)) = self.accounts.iter().find(|(pool, _)| !pool.holds_account()) {
            return Err(refuse(
                "pool_account_unexpected",
                format!("{} is issued as lines and has no account", pool.key()),
            ));
        }
        let mut seen: HashSet<Pool> = HashSet::new();
        let mut addresses: HashSet<[u8; 32]> = HashSet::new();
        for (pool, address) in &self.accounts {
            if !seen.insert(*pool) || !addresses.insert(*address) {
                return Err(refuse("pool_account_duplicate", pool.key()));
            }
        }
        if let Some(pool) = Pool::ALL
            .into_iter()
            .find(|pool| pool.holds_account() && !seen.contains(pool))
        {
            return Err(refuse("pool_account_missing", pool.key()));
        }
        let mut charged: HashMap<Pool, u128> = HashMap::new();
        for line in &self.lines {
            if !line.pool.takes_lines() {
                return Err(refuse("pool_not_chargeable", line.pool.key()));
            }
            if line.amount == 0 {
                return Err(refuse("amount_zero", "a line of 0"));
            }
            let total = charged.entry(line.pool).or_insert(0);
            *total = total
                .checked_add(line.amount)
                .ok_or_else(|| refuse("amount_overflow", "the lines of a pool"))?;
        }
        let nominal = |pool: Pool| {
            pool.base_units()
                .ok_or_else(|| refuse("amount_overflow", pool.key()))
        };
        let charged_to = |pool: Pool| charged.get(&pool).copied().unwrap_or(0);
        let participation = nominal(Pool::Participation)?;
        let unissued = participation
            .checked_sub(charged_to(Pool::Participation))
            .ok_or_else(|| refuse("pool_overdrawn", Pool::Participation.key()))?;
        let mut pools = Vec::new();
        for (pool, account) in &self.accounts {
            let mut holds = nominal(*pool)?;
            if *pool == Pool::Reserve {
                holds = holds
                    .checked_add(unissued)
                    .ok_or_else(|| refuse("amount_overflow", "the reserve"))?;
            }
            holds = holds
                .checked_sub(charged_to(*pool))
                .ok_or_else(|| refuse("pool_overdrawn", pool.key()))?;
            if holds > 0 {
                pools.push(PoolSpec {
                    name: pool.label().to_owned(),
                    account: *account,
                    amount: holds,
                });
            }
        }
        let mut sources = HashSet::new();
        let mut credits = HashMap::<[u8; 32], u128>::new();
        for line in &self.lines {
            if addresses.contains(&line.recipient) || !sources.insert((line.pool, line.recipient)) {
                return Err(refuse(
                    "not_increasing",
                    "duplicate pool or recipient account",
                ));
            }
            let credit = credits.entry(line.recipient).or_default();
            *credit = credit
                .checked_add(line.amount)
                .ok_or_else(|| refuse("amount_overflow", "the recipient's credit"))?;
        }
        let lines = self
            .lines
            .iter()
            .filter_map(|line| {
                let recipient = line.recipient;
                credits
                    .remove(&recipient)
                    .map(|amount| DistributionLine { recipient, amount })
            })
            .collect();
        Ok(DistributionSpec { pools, lines })
    }
}

/// What the signing of a request needs: the scope of the ceremony, the rules the transactions are
/// read by and the ceremony id.
pub struct RequestContext {
    /// The signing scope: the chain and the ceremony id.
    pub scope: SigningScope,
    /// The transaction rules of height 1.
    pub rules: TxRules,
    /// The ceremony id.
    pub ceremony: [u8; 32],
}

/// The signing scope and the rules of a ceremony, from the network, the milestones and the
/// published nonce. The same function sets the scope the builder judges the signatures by.
pub fn request_context(
    network: &Network,
    milestones: &Milestones,
    ceremony_nonce: [u8; 32],
) -> Result<RequestContext, GenesisError> {
    let inputs = GenesisInputs {
        network: network.clone(),
        milestones: milestones.clone(),
        profile: GenesisProfile::Distribution(DistributionSpec {
            pools: Vec::new(),
            lines: Vec::new(),
        }),
        ceremony_nonce,
        validator_requests: Vec::new(),
        pool_conversions: Vec::new(),
        names: Vec::new(),
        excluded_keys: None,
    };
    let context = Context::new(&inputs)?;
    Ok(RequestContext {
        scope: context.scope,
        rules: context.rules,
        ceremony: context.ceremony,
    })
}

/// The scope a ceremony id stands for on the chain `chain_id` with address prefix `hrp`.
pub fn ceremony_scope(
    chain_id: u64,
    hrp: heartwood_primitives::Hrp,
    ceremony: [u8; 32],
) -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id,
            genesis_hash: [0; 32],
            hrp,
        },
        context: SigningContext::Ceremony(ceremony),
    }
}

/// The ceremony id of `network` and `nonce`.
pub fn ceremony_id_of(network: &Network, nonce: &[u8; 32]) -> Result<[u8; 32], GenesisError> {
    signing::ceremony_id(
        network.chain_id,
        &network.name,
        network.epoch_seconds,
        nonce,
    )
    .map_err(|error| refuse("bad_network_name", error.to_string()))
}

/// The keys and addresses of the public development seed fixture.
struct FixtureKeys {
    key_ids: HashSet<KeyId>,
    addresses: HashSet<[u8; 32]>,
}

fn fixture_keys(seeds: &DevnetSeeds) -> FixtureKeys {
    use heartwood_primitives::mldsa::MlDsaSeed;
    use zeroize::Zeroizing;
    let key_of = |seed: &[u8; 32]| MlDsaSeed::from_bytes(Zeroizing::new(*seed)).public_key();
    let mut keys = FixtureKeys {
        key_ids: HashSet::new(),
        addresses: HashSet::new(),
    };
    for account in &seeds.accounts {
        keys.key_ids.insert(key_of(&account.seed).key_id());
        keys.addresses
            .insert(*address_of_seed(&account.seed).as_bytes());
    }
    for validator in &seeds.validators {
        keys.key_ids.insert(key_of(&validator.account).key_id());
        keys.addresses
            .insert(*address_of_seed(&validator.account).as_bytes());
        // The address of every fixture key is banned, whatever its role: its key derives from the
        // public phrase, so anyone could spend a line paid to it.
        for seed in [&validator.consensus, &validator.node] {
            keys.key_ids.insert(key_of(seed).key_id());
            keys.addresses.insert(*address_of_seed(seed).as_bytes());
        }
    }
    keys
}

/// The transactions of one slot, read under the genesis rules.
fn read_slot(context: &Context, slot: &str, list: &[Vec<u8>]) -> Result<Vec<Tx>, GenesisError> {
    list.iter()
        .enumerate()
        .map(|(index, bytes)| {
            Tx::decode(bytes, &context.rules)
                .map_err(|error| refuse(error.code(), format!("{slot}[{index}]")))
        })
        .collect()
}

/// Every public key a transaction introduces: the carried account key, the members of a
/// conversion, the two keys of a registration.
pub(super) fn keys_of(tx: &Tx) -> Vec<&AnyPublicKey> {
    let mut keys: Vec<&AnyPublicKey> = tx.carried_key().into_iter().collect();
    match &tx.unsigned().operation {
        Operation::MultisigRegister(registration) => keys.extend(&registration.members),
        Operation::ValidatorRegister(registration) => {
            keys.push(&registration.consensus.key);
            keys.push(&registration.node.key);
        }
        _ => {}
    }
    keys
}

/// Judge the signed inputs of a distribution genesis against the profile.
///
/// The refusals, in this order: `distribution_validators` (the milestones' `activeValidators` is
/// not 53), `distribution_donations` (not exactly two configured donation accounts),
/// `donation_not_distinct` (a donation account equal to the other or to a pool account),
/// `donation_allocated` (an issuance line to a donation account), `conversion_extra`,
/// `conversion_duplicate`, `conversion_threshold` and `conversion_missing` (the conversions are not
/// exactly the eight accounts, each once, each 2-of-3), `protocol_account_registration` (a name or
/// a validator registration sent by one of the eight accounts), `devnet_fixture_key` (a key or an address
/// of the public development seed fixture anywhere in the inputs), `key_equals_account_key` (a
/// validator key that is the key of an allocation address or of a sender). The plan itself is
/// judged by [`DistributionPlan::spec`]. Everything else (types, order, sums, names, key
/// uniqueness, the exclusion list, every signature under the ceremony id) is the builder's.
pub fn check_policy(
    inputs: &GenesisInputs,
    plan: &DistributionPlan,
    fixture: &DevnetSeeds,
) -> Result<(), GenesisError> {
    let spec = plan.spec()?;
    let context = Context::new(inputs)?;
    if context.active_validators != VALIDATORS {
        return Err(refuse(
            "distribution_validators",
            format!(
                "activeValidators is {}, a distribution has {VALIDATORS}",
                context.active_validators
            ),
        ));
    }
    let donations: Vec<[u8; 32]> = inputs
        .milestones
        .at(1)
        .donations
        .as_ref()
        .map(|list| list.iter().map(|donation| donation.address).collect())
        .unwrap_or_default();
    if donations.len() != DONATION_ACCOUNTS {
        return Err(refuse(
            "distribution_donations",
            format!(
                "{} donation accounts configured, a distribution has {DONATION_ACCOUNTS}",
                donations.len()
            ),
        ));
    }
    let pool_accounts: HashSet<[u8; 32]> = plan.accounts.iter().map(|(_, a)| *a).collect();
    let donation_set: HashSet<[u8; 32]> = donations.iter().copied().collect();
    if donation_set.len() != donations.len()
        || donation_set.iter().any(|d| pool_accounts.contains(d))
    {
        return Err(refuse(
            "donation_not_distinct",
            "a donation account is the other donation account or a pool account",
        ));
    }
    if spec
        .lines
        .iter()
        .any(|line| donation_set.contains(&line.recipient))
    {
        return Err(refuse(
            "donation_allocated",
            "a donation account receives no allocation",
        ));
    }
    let conversions = read_slot(
        &context,
        "pool_conversions",
        &inputs
            .pool_conversions
            .iter()
            .map(|c| c.0.clone())
            .collect::<Vec<_>>(),
    )?;
    let mut converted: HashSet<[u8; 32]> = HashSet::new();
    for tx in &conversions {
        let sender = tx.unsigned().sender;
        let Operation::MultisigRegister(registration) = &tx.unsigned().operation else {
            return Err(refuse(
                "genesis_order",
                "a conversion slot holds another type",
            ));
        };
        if !pool_accounts.contains(&sender) && !donation_set.contains(&sender) {
            return Err(refuse(
                "conversion_extra",
                "a conversion of an account that is neither a pool nor a donation account",
            ));
        }
        if !converted.insert(sender) {
            return Err(refuse("conversion_duplicate", "an account converted twice"));
        }
        if registration.threshold != CONVERSION_THRESHOLD
            || registration.members.len() != CONVERSION_MEMBERS
        {
            return Err(refuse(
                "conversion_threshold",
                format!(
                    "{} of {}, 2 of 3 is required",
                    registration.threshold,
                    registration.members.len()
                ),
            ));
        }
    }
    if pool_accounts
        .iter()
        .chain(&donation_set)
        .any(|account| !converted.contains(account))
    {
        return Err(refuse(
            "conversion_missing",
            "every pool and donation account is converted to 2-of-3",
        ));
    }
    let names = read_slot(
        &context,
        "names",
        &inputs.names.iter().map(|n| n.0.clone()).collect::<Vec<_>>(),
    )?;
    let validators = read_slot(
        &context,
        "validator_requests",
        &inputs
            .validator_requests
            .iter()
            .map(|r| r.0.0.clone())
            .collect::<Vec<_>>(),
    )?;
    // PROVISIONAL (pool-account-registrations): the pool and donation accounts are protocol
    // accounts; none registers a name or a validator.
    if names.iter().chain(&validators).any(|tx| {
        let sender = tx.unsigned().sender;
        pool_accounts.contains(&sender) || donation_set.contains(&sender)
    }) {
        return Err(refuse(
            "protocol_account_registration",
            "a pool or donation account registers a name or a validator",
        ));
    }
    let banned = fixture_keys(fixture);
    let in_fixture = |address: &[u8; 32]| banned.addresses.contains(address);
    let allocation_addresses: Vec<[u8; 32]> = spec
        .pools
        .iter()
        .map(|pool| pool.account)
        .chain(spec.lines.iter().map(|line| line.recipient))
        .chain(donations.iter().copied())
        .collect();
    if allocation_addresses.iter().any(in_fixture) {
        return Err(refuse(
            "devnet_fixture_key",
            "an allocation address of the public development seed fixture",
        ));
    }
    let all: Vec<&Tx> = conversions
        .iter()
        .chain(&names)
        .chain(&validators)
        .collect();
    let senders: HashSet<[u8; 32]> = all.iter().map(|tx| tx.unsigned().sender).collect();
    if senders.iter().any(in_fixture) {
        return Err(refuse(
            "devnet_fixture_key",
            "a sender of the public development seed fixture",
        ));
    }
    let account_side: HashSet<[u8; 32]> = senders
        .iter()
        .copied()
        .chain(allocation_addresses.iter().copied())
        .collect();
    for tx in &all {
        for key in keys_of(tx) {
            if banned.key_ids.contains(&key.key_id())
                || banned
                    .addresses
                    .contains(Address::from_public_key(key).as_bytes())
            {
                return Err(refuse(
                    "devnet_fixture_key",
                    "a key of the public development seed fixture",
                ));
            }
        }
    }
    for tx in &validators {
        if let Operation::ValidatorRegister(registration) = &tx.unsigned().operation {
            for key in [&registration.consensus.key, &registration.node.key] {
                if account_side.contains(Address::from_public_key(key).as_bytes()) {
                    return Err(refuse(
                        "key_equals_account_key",
                        "a validator key is the key of an account in the inputs",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// `inputs` with the profile of `plan`.
fn with_plan(
    inputs: &GenesisInputs,
    plan: &DistributionPlan,
) -> Result<GenesisInputs, GenesisError> {
    let mut inputs = inputs.clone();
    inputs.profile = GenesisProfile::Distribution(plan.spec()?);
    Ok(inputs)
}

/// Build the distribution genesis of `plan` from the signed inputs of `inputs` (its own profile is
/// replaced by the plan's): the policy first, then the builder.
pub fn build_distribution(
    inputs: &GenesisInputs,
    plan: &DistributionPlan,
    fixture: &DevnetSeeds,
) -> Result<GenesisOutput, GenesisError> {
    let inputs = with_plan(inputs, plan)?;
    check_policy(&inputs, plan, fixture)?;
    build(&inputs)
}

/// Rebuild from the same inputs and compare with `output`, and judge the same policy again, so
/// that a genesis whose bytes match but whose inputs break the profile does not verify.
pub fn verify_distribution(
    output: &GenesisOutput,
    inputs: &GenesisInputs,
    plan: &DistributionPlan,
    fixture: &DevnetSeeds,
) -> Result<(), GenesisError> {
    let inputs = with_plan(inputs, plan)?;
    check_policy(&inputs, plan, fixture)?;
    verify(output, &inputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(lines: Vec<PoolLine>) -> DistributionPlan {
        let accounts = Pool::ALL
            .into_iter()
            .filter(|pool| pool.holds_account())
            .enumerate()
            .map(|(at, pool)| (pool, [u8::try_from(at + 1).unwrap_or(0); 32]))
            .collect();
        DistributionPlan { accounts, lines }
    }

    fn issued(spec: &DistributionSpec) -> u128 {
        let pools: u128 = spec.pools.iter().map(|p| p.amount).sum();
        let lines: u128 = spec.lines.iter().map(|l| l.amount).sum();
        pools + lines
    }

    #[test]
    fn the_seven_pools_add_up_to_the_supply() {
        let total: u128 = Pool::ALL.iter().map(|pool| pool.whole_root()).sum();
        assert_eq!(total, 100_000_000);
        assert_eq!(Pool::ALL.len(), 7);
        let spec = plan(Vec::new()).spec().expect("a plan with no lines");
        assert_eq!(issued(&spec), 10u128.pow(26));
        // Participation holds no account: its 10,000,000 go to the reserve when nothing is bound.
        let reserve = spec.pools.iter().find(|p| p.name == Pool::Reserve.label());
        assert_eq!(reserve.map(|p| p.amount), Some(20_000_000 * 10u128.pow(18)));
    }

    #[test]
    fn lines_are_charged_to_their_pool_and_the_remainder_goes_to_the_reserve() {
        let one = 10u128.pow(18);
        let lines = vec![
            PoolLine {
                pool: Pool::Participation,
                recipient: [0x71; 32],
                amount: 4_000_000 * one,
            },
            PoolLine {
                pool: Pool::Security,
                recipient: [0x72; 32],
                amount: 1_000 * one,
            },
        ];
        let spec = plan(lines).spec().expect("spec");
        assert_eq!(issued(&spec), 10u128.pow(26));
        let held = |pool: Pool| {
            spec.pools
                .iter()
                .find(|p| p.name == pool.label())
                .map(|p| p.amount)
        };
        assert_eq!(held(Pool::Security), Some((30_000_000 - 1_000) * one));
        assert_eq!(held(Pool::Reserve), Some((10_000_000 + 6_000_000) * one));
        assert_eq!(held(Pool::Team), Some(20_000_000 * one));
    }

    #[test]
    fn a_pool_cannot_be_overdrawn_or_charged_when_it_takes_no_lines() {
        let one = 10u128.pow(18);
        let over = vec![PoolLine {
            pool: Pool::Participation,
            recipient: [0x71; 32],
            amount: 10_000_001 * one,
        }];
        assert_eq!(plan(over).spec().unwrap_err().code(), "pool_overdrawn");
        let wrong = vec![PoolLine {
            pool: Pool::Team,
            recipient: [0x71; 32],
            amount: one,
        }];
        assert_eq!(
            plan(wrong).spec().unwrap_err().code(),
            "pool_not_chargeable"
        );
    }

    #[test]
    fn the_pool_accounts_are_six_and_distinct() {
        let mut missing = plan(Vec::new());
        missing.accounts.pop();
        assert_eq!(missing.spec().unwrap_err().code(), "pool_account_missing");
        let mut twice = plan(Vec::new());
        twice.accounts.push((Pool::Team, [9; 32]));
        assert_eq!(twice.spec().unwrap_err().code(), "pool_account_duplicate");
        let mut same = plan(Vec::new());
        same.accounts[1].1 = same.accounts[0].1;
        assert_eq!(same.spec().unwrap_err().code(), "pool_account_duplicate");
        let mut held = plan(Vec::new());
        held.accounts.push((Pool::Participation, [9; 32]));
        assert_eq!(held.spec().unwrap_err().code(), "pool_account_unexpected");
    }
}
