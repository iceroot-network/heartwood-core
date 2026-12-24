//! The distribution profile: its pools, the policy the signed inputs of a distribution genesis must
//! meet, and the build and the verification that apply it (`docs/spec/genesis.md`, Profiles).
//!
//! DRAFT: not approved for a public network. The pool names and amounts below are the profile's
//! DATA: they are the figures of the plan, kept in this one place (the tables of [`Profile`]), and
//! no address, key or name of a real network is in this crate. A distribution file, the signed
//! conversions, the names and the validators' requests are inputs.
//!
//! What the profile fixes, in version 2 ([`Profile::V2`]):
//!
//! - six pools, each held by an account; the participation pool is credited to participants as
//!   lines and its account holds what is not credited; the reserve holds exactly its allocation;
//!   there is no pool for founders or a team;
//! - earned bounty and contribution lines are charged to their pool, so the pool account holds the
//!   pool less its lines;
//! - the six pool accounts and the two donation accounts are converted to 2-of-3 multisig accounts
//!   in the block; the donation accounts hold no allocation;
//! - 53 validators from signed requests, no votes, the sum of the issuance 10^26 base units.
//!
//! Version 1 ([`Profile::V1`]) is historical. Its seven pools, their names, their amounts and the
//! rule that the reserve takes what the participation pool does not issue are fixed: the genesis
//! of the public test network was built with them, and the manifest's `distribution` digest covers
//! the names. It is kept to verify such a genesis. No new genesis is built with it.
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
use crate::managers::seedbed::PUBLIC_CHAIN_IDS;
use crate::transactions::types::Operation;
use crate::transactions::{Transaction, TxRules};
use crate::{Hrp, Milestones, Network};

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

/// The chain id of mainnet, the first of [`PUBLIC_CHAIN_IDS`].
const MAINNET_CHAIN_ID: u64 = PUBLIC_CHAIN_IDS[0];

/// A pool. The order is the order of the specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Pool {
    /// Security and bug bounties.
    Security,
    /// Team: a pool of version 1 only.
    Team,
    /// Developer ecosystem.
    Developer,
    /// Testnet and launch participation, credited to participants as lines. In version 1 no
    /// account holds it.
    Participation,
    /// Ecosystem campaigns.
    Campaigns,
    /// Long-term reserve. In version 1 it also takes what the participation pool does not issue.
    Reserve,
    /// Community and ambassadors.
    Community,
}

impl Pool {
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

    /// Whether lines are charged to the pool: the participation lines, the earned security
    /// reports and the accepted contributions.
    pub const fn takes_lines(self) -> bool {
        matches!(self, Pool::Participation | Pool::Security | Pool::Developer)
    }
}

/// The name of the participation pool, the same in both versions.
const PARTICIPATION: &str = "Testnet and launch participation";

/// A version of the profile, named by the `format` of the distribution file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// The `format` member of a distribution file of the version.
    pub format: &'static str,
    /// The pools in the order of the specification, each with its name and its allocation in whole
    /// ROOT. The manifest's `distribution` digest covers the names.
    pub pools: &'static [(Pool, &'static str, u128)],
    /// The pool that no account holds. The reserve takes what this pool does not issue: the
    /// remainder of the participation pool in version 1, and nothing in version 2, which has no
    /// team pool.
    pub no_account: Pool,
}

impl Profile {
    /// The format `heartwood-genesis-distribution/1`, historical: seven pools. It verifies a genesis
    /// that was built with it, so none of its values changes.
    pub const V1: Profile = Profile {
        format: "heartwood-genesis-distribution/1",
        pools: &[
            (Pool::Security, "Security and bug bounty", 30_000_000),
            (Pool::Team, "Team", 20_000_000),
            (Pool::Developer, "Developer ecosystem", 15_000_000),
            (Pool::Participation, PARTICIPATION, 10_000_000),
            (Pool::Campaigns, "Ecosystem campaigns", 10_000_000),
            (Pool::Reserve, "Long-term reserve", 10_000_000),
            (Pool::Community, "Community and ambassadors", 5_000_000),
        ],
        no_account: Pool::Participation,
    };

    /// The format `heartwood-genesis-distribution/2`: six pools, for a new genesis.
    pub const V2: Profile = Profile {
        format: "heartwood-genesis-distribution/2",
        pools: &[
            (Pool::Security, "Security and bug bounties", 30_000_000),
            (Pool::Developer, "Developer ecosystem", 20_000_000),
            (Pool::Participation, PARTICIPATION, 20_000_000),
            (Pool::Campaigns, "Ecosystem campaigns", 10_000_000),
            (Pool::Reserve, "Long-term reserve", 10_000_000),
            (Pool::Community, "Community and ambassadors", 10_000_000),
        ],
        no_account: Pool::Team,
    };

    /// The version whose `format` member is `format`.
    pub fn from_format(format: &str) -> Option<Profile> {
        let mut versions = [Profile::V1, Profile::V2].into_iter();
        versions.find(|profile| profile.format == format)
    }

    /// The pool of the version with the file key `key`.
    pub fn pool(self, key: &str) -> Option<Pool> {
        self.pools.iter().map(|row| row.0).find(|p| p.key() == key)
    }

    /// The name of `pool` and its allocation in whole ROOT; no name and 0 for a pool the version does
    /// not have.
    fn row(self, pool: Pool) -> (&'static str, u128) {
        let row = self.pools.iter().find(|row| row.0 == pool);
        row.map_or(("", 0), |row| (row.1, row.2))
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

/// The distribution file's content: its version, the six pool accounts and the lines charged to
/// pools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributionPlan {
    /// The version of the profile.
    pub profile: Profile,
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
        let mut accounts = self.accounts.iter();
        accounts.find(|row| row.0 == pool).map(|row| row.1)
    }

    /// The issuance this plan stands for: one line per pool account for the pool less what is
    /// charged to it (in version 1 the reserve also takes what the participation pool does not
    /// issue), then the credits by recipient. Preserve first occurrence order for the manifest. The
    /// block builder sorts all credits together and still rejects duplicate issuance addresses.
    pub fn spec(&self) -> Result<DistributionSpec, GenesisError> {
        let (profile, no_account) = (self.profile, self.profile.no_account);
        // The accounts are judged in three passes, so that the first refusal does not depend on
        // the order of the entries: an account for the pool that has none, then a pool or an
        // address twice, then a missing account.
        if self.account(no_account).is_some() {
            return Err(refuse("pool_account_unexpected", no_account.key()));
        }
        let mut seen: HashSet<Pool> = HashSet::new();
        let mut addresses: HashSet<[u8; 32]> = HashSet::new();
        for (pool, address) in &self.accounts {
            if !seen.insert(*pool) || !addresses.insert(*address) {
                return Err(refuse("pool_account_duplicate", pool.key()));
            }
        }
        let mut held = profile.pools.iter().map(|row| row.0);
        if let Some(pool) = held.find(|pool| *pool != no_account && !seen.contains(pool)) {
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
        // What is left of a pool after the lines charged to it. No line is charged to the reserve.
        let left = |pool: Pool| {
            let units = profile.row(pool).1.checked_mul(ONE_ROOT.units());
            let units = units.ok_or_else(|| refuse("amount_overflow", pool.key()))?;
            let left = units.checked_sub(charged.get(&pool).copied().unwrap_or(0));
            left.ok_or_else(|| refuse("pool_overdrawn", pool.key()))
        };
        let unissued = left(no_account)?;
        let mut pools = Vec::new();
        for (pool, account) in &self.accounts {
            let mut amount = left(*pool)?;
            if *pool == Pool::Reserve {
                amount = amount
                    .checked_add(unissued)
                    .ok_or_else(|| refuse("amount_overflow", "the reserve"))?;
            }
            if amount > 0 {
                pools.push(PoolSpec {
                    name: profile.row(*pool).0.to_owned(),
                    account: *account,
                    amount,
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
/// The refusals, in this order: `distribution_profile` (version 1 for a network with the chain id or
/// the address prefix of mainnet), `distribution_validators` (the milestones' `activeValidators` is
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
    let mainnet = inputs.network.chain_id == MAINNET_CHAIN_ID || inputs.network.hrp == Hrp::Ice;
    if plan.profile == Profile::V1 && mainnet {
        return Err(refuse("distribution_profile", "version 1 on mainnet"));
    }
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
/// replaced by the plan's): the policy first, then the builder. A plan of version 1 is refused
/// (`distribution_profile`): it stands for a genesis that exists.
pub fn build_distribution(
    inputs: &GenesisInputs,
    plan: &DistributionPlan,
    fixture: &DevnetSeeds,
) -> Result<GenesisOutput, GenesisError> {
    let inputs = with_plan(inputs, plan)?;
    if plan.profile == Profile::V1 {
        return Err(refuse("distribution_profile", "version 1 is historical"));
    }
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

    const ONE: u128 = 10u128.pow(18);
    const VERSIONS: [Profile; 2] = [Profile::V1, Profile::V2];

    fn plan(profile: Profile, lines: Vec<PoolLine>) -> DistributionPlan {
        let accounts = profile
            .pools
            .iter()
            .map(|row| row.0)
            .filter(|pool| *pool != profile.no_account)
            .enumerate()
            .map(|(at, pool)| (pool, [u8::try_from(at + 1).unwrap_or(0); 32]))
            .collect();
        DistributionPlan {
            profile,
            accounts,
            lines,
        }
    }

    fn line(pool: Pool, recipient: u8, whole_root: u128) -> PoolLine {
        PoolLine {
            pool,
            recipient: [recipient; 32],
            amount: whole_root * ONE,
        }
    }

    /// The table of a version with the file keys of the pools.
    fn table(profile: Profile) -> Vec<(&'static str, &'static str, u128)> {
        let rows = profile.pools.iter();
        rows.map(|(pool, name, root)| (pool.key(), *name, *root))
            .collect()
    }

    /// What each pool account holds in base units, by the pool's name, in the order of the issuance.
    /// The whole issuance is 10^26 base units.
    fn held(plan: &DistributionPlan) -> Vec<(String, u128)> {
        let spec = plan.spec().expect("a plan");
        let pools: u128 = spec.pools.iter().map(|p| p.amount).sum();
        let lines: u128 = spec.lines.iter().map(|l| l.amount).sum();
        assert_eq!(pools + lines, 100_000_000_000_000_000_000_000_000);
        spec.pools.into_iter().map(|p| (p.name, p.amount)).collect()
    }

    fn named<const N: usize>(rows: [(&str, u128); N]) -> Vec<(String, u128)> {
        rows.map(|(name, amount)| (name.to_owned(), amount)).into()
    }

    fn code(plan: &DistributionPlan) -> &'static str {
        plan.spec().unwrap_err().code()
    }

    #[test]
    fn the_format_names_the_version() {
        for (format, profile) in [
            ("heartwood-genesis-distribution/1", Some(Profile::V1)),
            ("heartwood-genesis-distribution/2", Some(Profile::V2)),
            ("heartwood-genesis-distribution/3", None),
            ("heartwood-genesis-distribution", None),
            ("", None),
        ] {
            assert_eq!(Profile::from_format(format), profile, "{format:?}");
        }
    }

    #[test]
    fn version_1_keeps_the_order_the_names_and_the_amounts_of_a_published_genesis() {
        // Not to be edited: the manifest of a genesis built with version 1 covers these values.
        assert_eq!(
            table(Profile::V1),
            [
                ("security", "Security and bug bounty", 30_000_000),
                ("team", "Team", 20_000_000),
                ("developer", "Developer ecosystem", 15_000_000),
                (
                    "participation",
                    "Testnet and launch participation",
                    10_000_000
                ),
                ("campaigns", "Ecosystem campaigns", 10_000_000),
                ("reserve", "Long-term reserve", 10_000_000),
                ("community", "Community and ambassadors", 5_000_000),
            ]
        );
        assert_eq!(Profile::V1.no_account, Pool::Participation);
    }

    #[test]
    fn version_1_sends_what_the_participation_pool_does_not_issue_to_the_reserve() {
        let rows = |security: u128, reserve: u128| {
            named([
                ("Security and bug bounty", security * ONE),
                ("Team", 20_000_000 * ONE),
                ("Developer ecosystem", 15_000_000 * ONE),
                ("Ecosystem campaigns", 10_000_000 * ONE),
                ("Long-term reserve", reserve * ONE),
                ("Community and ambassadors", 5_000_000 * ONE),
            ])
        };
        let nothing_bound = plan(Profile::V1, Vec::new());
        assert_eq!(held(&nothing_bound), rows(30_000_000, 20_000_000));
        let lines = vec![
            line(Pool::Participation, 0x71, 4_000_000),
            line(Pool::Security, 0x72, 1_000),
        ];
        assert_eq!(
            held(&plan(Profile::V1, lines)),
            rows(30_000_000 - 1_000, 10_000_000 + 6_000_000)
        );
    }

    #[test]
    fn version_2_has_six_pools_that_make_the_supply_and_none_for_a_team() {
        assert_eq!(
            table(Profile::V2),
            [
                ("security", "Security and bug bounties", 30_000_000),
                ("developer", "Developer ecosystem", 20_000_000),
                (
                    "participation",
                    "Testnet and launch participation",
                    20_000_000
                ),
                ("campaigns", "Ecosystem campaigns", 10_000_000),
                ("reserve", "Long-term reserve", 10_000_000),
                ("community", "Community and ambassadors", 10_000_000),
            ]
        );
        assert_eq!(Profile::V2.pool("team"), None);
        assert_eq!(Profile::V2.no_account, Pool::Team);
        assert_eq!(Profile::V2.row(Pool::Team), ("", 0));
        // In base units, as literals: the shares are 30, 20, 20, 10, 10 and 10 percent.
        let held = held(&plan(Profile::V2, Vec::new()));
        assert_eq!(
            held,
            named([
                (
                    "Security and bug bounties",
                    30_000_000_000_000_000_000_000_000
                ),
                ("Developer ecosystem", 20_000_000_000_000_000_000_000_000),
                (
                    "Testnet and launch participation",
                    20_000_000_000_000_000_000_000_000
                ),
                ("Ecosystem campaigns", 10_000_000_000_000_000_000_000_000),
                ("Long-term reserve", 10_000_000_000_000_000_000_000_000),
                (
                    "Community and ambassadors",
                    10_000_000_000_000_000_000_000_000
                ),
            ])
        );
        let percent = 10u128.pow(24);
        assert!(held.iter().all(|(_, amount)| amount % percent == 0));
        let shares: u128 = held.iter().map(|(_, amount)| amount / percent).sum();
        assert_eq!(shares, 100);
    }

    #[test]
    fn version_2_leaves_what_is_not_credited_in_the_participation_account() {
        let lines = vec![
            line(Pool::Participation, 0x71, 4_000_000),
            line(Pool::Participation, 0x72, 500_000),
            line(Pool::Security, 0x73, 1_000),
            line(Pool::Developer, 0x74, 2_000),
        ];
        assert_eq!(
            held(&plan(Profile::V2, lines)),
            named([
                ("Security and bug bounties", (30_000_000 - 1_000) * ONE),
                ("Developer ecosystem", (20_000_000 - 2_000) * ONE),
                ("Testnet and launch participation", 15_500_000 * ONE),
                ("Ecosystem campaigns", 10_000_000 * ONE),
                ("Long-term reserve", 10_000_000 * ONE),
                ("Community and ambassadors", 10_000_000 * ONE),
            ])
        );
        // Credited in full, the participation pool has no issuance line for its account, and the
        // reserve is the same.
        let all = vec![line(Pool::Participation, 0x71, 20_000_000)];
        assert_eq!(
            held(&plan(Profile::V2, all)),
            named([
                ("Security and bug bounties", 30_000_000 * ONE),
                ("Developer ecosystem", 20_000_000 * ONE),
                ("Ecosystem campaigns", 10_000_000 * ONE),
                ("Long-term reserve", 10_000_000 * ONE),
                ("Community and ambassadors", 10_000_000 * ONE),
            ])
        );
    }

    #[test]
    fn a_pool_cannot_be_overdrawn_or_charged_when_it_takes_no_lines() {
        for profile in VERSIONS {
            let one_line = |pool, root| plan(profile, vec![line(pool, 0x71, root)]);
            let format = profile.format;
            let takers = [Pool::Security, Pool::Developer, Pool::Participation];
            for (pool, _, root) in profile.pools {
                if takers.contains(pool) {
                    one_line(*pool, *root).spec().expect("the whole pool");
                    let over = one_line(*pool, *root + 1);
                    assert_eq!(code(&over), "pool_overdrawn", "{format} {pool:?}");
                } else {
                    let wrong = one_line(*pool, 1);
                    assert_eq!(code(&wrong), "pool_not_chargeable", "{format} {pool:?}");
                }
            }
            let team = one_line(Pool::Team, 1);
            assert_eq!(code(&team), "pool_not_chargeable", "{format}");
        }
    }

    #[test]
    fn the_pool_accounts_are_six_and_distinct() {
        for profile in VERSIONS {
            let format = profile.format;
            let whole = plan(profile, Vec::new());
            assert_eq!(whole.accounts.len(), 6);
            let mut missing = whole.clone();
            missing.accounts.pop();
            assert_eq!(code(&missing), "pool_account_missing", "{format}");
            let mut twice = whole.clone();
            twice.accounts.push((Pool::Developer, [9; 32]));
            assert_eq!(code(&twice), "pool_account_duplicate", "{format}");
            let mut same = whole.clone();
            same.accounts[1].1 = same.accounts[0].1;
            assert_eq!(code(&same), "pool_account_duplicate", "{format}");
            let mut held = whole.clone();
            held.accounts.push((profile.no_account, [9; 32]));
            assert_eq!(code(&held), "pool_account_unexpected", "{format}");
        }
    }
}
