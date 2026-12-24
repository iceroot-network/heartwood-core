//! The rehearsal chain of the distribution profile, in process: the distribution genesis (53
//! validators, the six pools, the two donation accounts, the team's names) is applied by the
//! production block processor, and the blocks are made by the production block builder of the
//! forger crate (`BlockRules`, `assemble`, `seal`) and signed with the validators' consensus keys.
//! The rehearsal checks the chain-bound items 1, 2, 3, 4 and 6 of the battery on the distribution
//! genesis:
//!
//! 1. a one-signature spend of each of the eight 2-of-3 accounts is refused and a two-signature
//!    spend is accepted (the donation accounts after block rewards credit them);
//! 2. the vote of a pool account above the supply threshold counts nothing at the next round's
//!    snapshot, and the vote of a pool account that has spent its way below it counts;
//! 3. the team's names with `iceroot` or `heartwood` are in the genesis and the same kind of name
//!    from a fresh account is refused after height 1;
//! 4. the genesis block replayed into a state gives the 2-of-3 authentication of the eight
//!    accounts and the key book the specification lists;
//! 6. a membership shared by two multisig accounts is replaced in one of them and the block is
//!    reverted, without losing the other's.
//!
//! A transaction is judged as the node judges one that is submitted (the operation's rules, the
//! fee and balance, then the signatures against the sender's record) and a block is made only of
//! transactions that pass; a block that holds a transaction made to be refused is not written
//! here (it is on the list of tests to run by hand).
//!
//! Every transaction and block is made by the production builders from legal inputs with valid
//! signatures. A transaction with fewer signatures than the account requires carries the valid
//! signature of one member (an ordinary negative case); no byte of any signature, proof, witness,
//! header or body is altered. The genesis is the shared rehearsal genesis of the crypto crate's
//! tests (`distribution_world`).

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../crypto/tests/common/distribution_world.rs"]
mod distribution_world;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use distribution_world::{
    ONE_ROOT, POOL_ACCOUNTS, address, donation_labels, secret, validator_name, world,
};
use heartwood_blockchain::{
    BlockProcess, BlockProcessor, ChainRules, IncomingBlock, PinnedGenesis, ProcessContext,
    state_from_genesis,
};
use heartwood_crypto::genesis::distribution::Pool;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, UnsignedTransaction, public_key_of};
use heartwood_crypto::{Milestones, Params};
use heartwood_forger::block::{BlockRules, SlotFacts, assemble, seal};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling};
use heartwood_primitives::signing::sign;
use heartwood_primitives::{
    Address, Amount, AnySecretKey, AssetId, ChainIdentity, Hrp, Name, SigningContext, SigningScope,
    SigningTag,
};
use heartwood_state::accounts::AuthRecord;
use heartwood_state::dpos::{rank_table, take_snapshot};
use heartwood_state::key_index::{Membership, MembershipRole};
use heartwood_state::round_state::{RewardRules, reward_for};
use heartwood_state::{ApplyContext, State};
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::{judge_unsigned, tx_rules, verify_signatures};

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};
const ROOT: AssetId = AssetId::ROOT;

// ---- the chain --------------------------------------------------------------------------------

/// The rehearsal network: its milestones, its scopes, its validators' keys.
struct Chain {
    milestones: Milestones,
    genesis_scope: SigningScope,
    chain_scope: SigningScope,
    pinned: PinnedGenesis,
    genesis: Vec<u8>,
    /// The validators' account addresses, by index.
    validators: Vec<Address>,
}

impl ChainRules for Chain {
    fn milestones(&self) -> &Milestones {
        &self.milestones
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        ApplyContext {
            height: 1,
            params: self.milestones.at(1),
            scope: &self.genesis_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        ApplyContext {
            height,
            params: self.milestones.at(height),
            scope: &self.chain_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }
}

/// The network, made once; and the state after its genesis block, which each test starts from.
fn start() -> (&'static Chain, State) {
    static START: OnceLock<(Chain, State)> = OnceLock::new();
    let (chain, state) = START.get_or_init(|| {
        let world = world();
        let milestones = distribution_world::milestones(53);
        let scope = |context, genesis_hash| SigningScope {
            chain: ChainIdentity {
                chain_id: 27_668,
                genesis_hash,
                hrp: Hrp::Tice,
            },
            context,
        };
        let chain = Chain {
            genesis_scope: scope(SigningContext::Ceremony(world.output.ceremony_id), [0; 32]),
            chain_scope: scope(SigningContext::Chain, world.output.genesis_hash),
            pinned: PinnedGenesis {
                genesis_hash: world.output.genesis_hash,
                ceremony_id: world.output.ceremony_id,
            },
            genesis: world.output.block.bytes.clone(),
            validators: (0..53)
                .map(|i| Address::from_bytes(address(&format!("validator/{i}/account"))))
                .collect(),
            milestones,
        };
        let state = state_from_genesis(&chain, &chain.pinned, &chain.genesis)
            .expect("the genesis path")
            .state;
        (chain, state)
    });
    (chain, state.clone())
}

/// What blocks issued (their rewards) and burned (the burned part of their fees).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Minted {
    reward: u128,
    burned: u128,
}

impl Minted {
    fn plus(self, other: Minted) -> Minted {
        Minted {
            reward: self.reward + other.reward,
            burned: self.burned + other.burned,
        }
    }
}

/// An account that signs: its address and the keys that can sign for it, by member number.
struct Signer {
    address: Address,
    keys: Vec<(u8, AnySecretKey)>,
}

impl Signer {
    /// A single-key account whose key is the secret of `label`.
    fn single(label: &str) -> Signer {
        Signer {
            address: Address::from_bytes(address(label)),
            keys: vec![(0, secret(label))],
        }
    }

    /// The converted account of `label` (`pool/<pool>` or `donation/<n>`), signing with the
    /// members `members` (their numbers in the 2-of-3).
    fn converted(label: &str, members: &[u8]) -> Signer {
        Signer {
            address: Address::from_bytes(address(&format!("{label}/account"))),
            keys: members
                .iter()
                .map(|m| (*m, secret(&format!("{label}/member/{m}"))))
                .collect(),
        }
    }
}

fn pool_label(pool: Pool) -> String {
    format!("pool/{}", pool.key())
}

/// The refusal code of a verdict.
fn code_of(error: &heartwood_transactions::errors::TxError) -> String {
    error.code().unwrap_or("unjudged").to_owned()
}

impl Chain {
    fn params(&self, height: u32) -> &Params {
        self.milestones.at(height)
    }

    /// A transaction by `signer` at `nonce`, built for the block after `state`'s tip with the fee
    /// at the floor of its size and signature count.
    fn tx(
        &self,
        state: &State,
        signer: &Signer,
        nonce: u64,
        build: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> Transaction<Operation> {
        let rules = tx_rules(self.params(state.height() + 1));
        let ctx = self.block_context(state.height() + 1);
        let mut fee = 0u128;
        for _ in 0..4 {
            let builder = Builder::new(
                signer.address,
                nonce,
                Amount::new(fee),
                &self.chain_scope,
                &rules,
            );
            let unsigned = build(&builder);
            let keys: Vec<MemberKey<'_>> = signer
                .keys
                .iter()
                .map(|(member, secret)| MemberKey {
                    member: *member,
                    secret,
                })
                .collect();
            let transaction = builder.sign(&unsigned, &keys).expect("signed");
            let floor = fee_floor(&ctx, &transaction).expect("a fee floor");
            if fee >= floor {
                return transaction;
            }
            fee = floor;
        }
        panic!("the fee did not settle");
    }

    fn transfer(
        &self,
        state: &State,
        signer: &Signer,
        nonce: u64,
        to: Address,
        amount: u128,
    ) -> Transaction<Operation> {
        let outputs = [(to, Amount::new(amount))];
        self.tx(state, signer, nonce, &|b| {
            b.transfer(&outputs).expect("a transfer")
        })
    }

    /// What the node says of a transaction submitted now: the operation's rules, the fee and the
    /// balance, then the signatures against the sender's record. `Ok` or the refusal code.
    fn verdict(&self, state: &State, transaction: &Transaction<Operation>) -> Result<(), String> {
        let ctx = self.block_context(state.height() + 1);
        judge_unsigned(&ctx, state.ledger(), transaction).map_err(|e| code_of(&e))?;
        verify_signatures(&ctx, state.ledger(), transaction).map_err(|f| code_of(&f.error))
    }

    /// The block of the next slot, made by the forger crate's block builder over `txs` and signed
    /// by the validator the schedule names. Answers the block, its timestamp and
    /// its reward.
    fn forge(&self, state: &State, txs: &[Transaction<Operation>]) -> (Vec<u8>, u32, u128) {
        let tip = *state.tip();
        let height = tip.height + 1;
        let block_time = u64::from(self.milestones.at(1).block_time.expect("blockTime"));
        let slot = u64::from(tip.timestamp) / block_time + 1;
        let scheduled = *state.round().scheduled(slot).expect("a forging order");
        let params = self.params(height);
        let reward = reward_for(
            state.round(),
            &scheduled,
            &RewardRules::from_params(params).expect("reward rules"),
        )
        .expect("a reward")
        .units();
        let timestamp = u32::try_from(slot * block_time).expect("a timestamp");
        let facts = SlotFacts {
            height,
            timestamp,
            previous_block: *tip.id.as_bytes(),
            producer: *scheduled.as_bytes(),
            reward,
            withheld: false,
        };
        let rules = BlockRules::from_params(params).expect("block rules");
        let offered: Vec<Vec<u8>> = txs.iter().map(|t| t.bytes().to_vec()).collect();
        let unsigned = assemble(&facts, &rules, &offered).expect("a block");
        let index = self
            .validators
            .iter()
            .position(|v| *v == scheduled)
            .expect("a validator of the rehearsal");
        let signature = sign(
            &secret(&format!("validator/{index}/consensus")),
            &self
                .chain_scope
                .message(SigningTag::Block, unsigned.id().expect("an id").as_bytes()),
        )
        .expect("a signature");
        let forged = seal(&unsigned, signature.as_bytes()).expect("sealed");
        (forged.bytes, timestamp, reward)
    }

    /// Make the next block over `txs` and apply it through the production processor, the clock at
    /// the block's own timestamp. Answers what the block issued and burned, from the block's
    /// reward and the fees of its transactions by the milestone's rule (the burned part of each fee
    /// is `floor(fee x feeBasisPoints / 10,000)`).
    fn extend(&self, state: &mut State, txs: &[Transaction<Operation>]) -> Minted {
        let (bytes, now, reward) = self.forge(state, txs);
        let height = state.height() + 1;
        let ctx = ProcessContext::new(self, height, now);
        BlockProcessor
            .process(state, &ctx, &IncomingBlock { bytes })
            .expect("the block is accepted");
        let basis_points = u128::from(
            self.params(height)
                .fee_basis_points
                .expect("feeBasisPoints"),
        );
        Minted {
            reward,
            burned: txs
                .iter()
                .map(|t| t.unsigned().fee * basis_points / 10_000)
                .sum(),
        }
    }

    /// Extend with empty blocks until the tip is at `height`.
    fn extend_to(&self, state: &mut State, height: u32) -> Minted {
        let mut total = Minted::default();
        while state.height() < height {
            total = total.plus(self.extend(state, &[]));
        }
        total
    }
}

/// The specification's split of `balance` over `count` entries of `basis_points` each: every
/// entry takes `floor(balance x basis_points / 10,000)` and the units left over go one each to the
/// first entries (written here from the reference's rule, not taken from the state crate).
fn split_equal(balance: u128, count: usize, basis_points: u128) -> Vec<u128> {
    let mut shares = vec![balance * basis_points / 10_000; count];
    let left = balance - shares.iter().sum::<u128>();
    for share in shares
        .iter_mut()
        .take(usize::try_from(left).expect("a few units"))
    {
        *share += 1;
    }
    shares
}

fn balance(state: &State, account: Address) -> u128 {
    state
        .ledger()
        .accounts()
        .get(&account)
        .map_or(0, |a| a.balance(ROOT).units())
}

fn nonce(state: &State, account: Address) -> u64 {
    state
        .ledger()
        .accounts()
        .get(&account)
        .map_or(0, |a| a.nonce())
}

/// A recipient with no key behind it.
fn bare(label: &str) -> Address {
    Address::from_bytes(distribution_world::raw_address(label))
}

/// The 2-of-3 account labels: the six pools and the two donation accounts.
fn eight_labels() -> Vec<String> {
    POOL_ACCOUNTS
        .iter()
        .map(|pool| pool_label(*pool))
        .chain(donation_labels())
        .collect()
}

/// Block 2 of the rehearsal: every pool account makes a two-signature transfer (the Community
/// pool two more, funding the fresh accounts `fresh/names` with 1,000 ROOT and `fresh/shared`
/// with 10 ROOT). Answers what the block issued and burned.
fn pools_spend(chain: &Chain, state: &mut State) -> Minted {
    let mut txs = Vec::new();
    for pool in POOL_ACCOUNTS {
        let label = pool_label(pool);
        let signer = Signer::converted(&label, &[0, 2]);
        txs.push(chain.transfer(state, &signer, 2, bare(&format!("to/{label}")), ONE_ROOT));
        if pool == Pool::Community {
            let names = Address::from_bytes(address("fresh/names"));
            let shared = Address::from_bytes(address("fresh/shared"));
            txs.push(chain.transfer(state, &signer, 3, names, 1_000 * ONE_ROOT));
            txs.push(chain.transfer(state, &signer, 4, shared, 10 * ONE_ROOT));
        }
    }
    chain.extend(state, &txs)
}

// ---- item 4: the genesis replayed into a state ------------------------------------------------

#[test]
fn the_genesis_replayed_gives_two_of_three_for_the_eight_accounts_and_the_key_book() {
    let (_, state) = start();
    let ledger = state.ledger();
    assert_eq!(state.height(), 1);
    assert_eq!(
        ledger.supply().root_supply().expect("a supply").units(),
        10u128.pow(26)
    );
    // The eight accounts: threshold 2 of 3, the three members in body order.
    let labels = eight_labels();
    assert_eq!(labels.len(), 8);
    for label in &labels {
        let account = ledger
            .accounts()
            .get(&Address::from_bytes(address(&format!("{label}/account"))))
            .unwrap_or_else(|| panic!("{label}: no account"));
        let expected: Vec<_> = (0..3)
            .map(|m| public_key_of(&secret(&format!("{label}/member/{m}"))))
            .collect();
        assert_eq!(
            *account.auth(),
            AuthRecord::Multisig {
                threshold: 2,
                members: expected
            },
            "{label}"
        );
        // Nonce 1 was the conversion.
        assert_eq!(account.nonce(), 1, "{label}");
    }
    // The 53 validators' accounts and the two team-name accounts hold their one key.
    for n in 0..2 {
        let label = format!("team-name/{n}");
        let auth = ledger
            .accounts()
            .get(&Address::from_bytes(address(&label)))
            .expect("a team-name account")
            .auth()
            .clone();
        assert_eq!(
            auth,
            AuthRecord::Key(public_key_of(&secret(&label))),
            "{label}"
        );
    }
    for i in 0..53 {
        let auth = ledger
            .accounts()
            .get(&Address::from_bytes(address(&format!(
                "validator/{i}/account"
            ))))
            .expect("a validator account")
            .auth()
            .clone();
        assert_eq!(
            auth,
            AuthRecord::Key(public_key_of(&secret(&format!("validator/{i}/account"))))
        );
    }
    // The key book: exactly the memberships the specification lists for these transactions.
    // Account keys of the converted accounts leave the index at the conversion.
    let mut expected: BTreeMap<_, BTreeSet<Membership>> = BTreeMap::new();
    let mut add = |label: &str, role: MembershipRole, holder: Address| {
        expected
            .entry(public_key_of(&secret(label)).key_id())
            .or_default()
            .insert(Membership::new(role, holder));
    };
    for label in &labels {
        let holder = Address::from_bytes(address(&format!("{label}/account")));
        for m in 0..3 {
            add(
                &format!("{label}/member/{m}"),
                MembershipRole::Member,
                holder,
            );
        }
    }
    for i in 0..53 {
        let holder = Address::from_bytes(address(&format!("validator/{i}/account")));
        add(
            &format!("validator/{i}/account"),
            MembershipRole::Account,
            holder,
        );
        add(
            &format!("validator/{i}/consensus"),
            MembershipRole::Consensus,
            holder,
        );
        add(&format!("validator/{i}/node"), MembershipRole::Node, holder);
    }
    for n in 0..2 {
        let label = format!("team-name/{n}");
        add(
            &label,
            MembershipRole::Account,
            Address::from_bytes(address(&label)),
        );
    }
    let actual: BTreeMap<_, BTreeSet<Membership>> = ledger
        .key_index()
        .iter()
        .map(|(id, set)| (*id, set.clone()))
        .collect();
    assert_eq!(
        actual.len(),
        expected.len(),
        "the number of keys in the book"
    );
    assert_eq!(actual, expected);
    assert_eq!(ledger.key_index().len(), 24 + 53 * 3 + 2);
    ledger
        .key_index()
        .check_validators(ledger.validators())
        .expect("the book agrees with the validator set");
    state.check().expect("the state's invariants");
    // The converted accounts' own keys are not in the book.
    for label in &labels {
        let id = public_key_of(&secret(&format!("{label}/account"))).key_id();
        assert!(ledger.key_index().memberships(&id).is_none(), "{label}");
    }
}

// ---- item 1: spends of the eight accounts -----------------------------------------------------

#[test]
fn a_one_signature_spend_of_each_of_the_eight_accounts_is_refused_and_two_signatures_are_accepted()
{
    let (chain, mut state) = start();
    // The six pool accounts at height 1: one valid signature below the threshold is refused with
    // the witness code; a two-signature spend of the same account is accepted by the same judgement.
    for pool in POOL_ACCOUNTS {
        let label = pool_label(pool);
        for member in 0..3u8 {
            let one = Signer::converted(&label, &[member]);
            let tx = chain.transfer(&state, &one, 2, bare("to/one"), ONE_ROOT);
            assert_eq!(
                chain.verdict(&state, &tx),
                Err("witness_members".to_owned()),
                "{label}, member {member} alone"
            );
        }
        let two = Signer::converted(&label, &[1, 2]);
        let tx = chain.transfer(&state, &two, 2, bare("to/two"), ONE_ROOT);
        assert_eq!(
            chain.verdict(&state, &tx),
            Ok(()),
            "{label}, members 1 and 2"
        );
    }
    // The donation accounts hold nothing at height 1: the first block credits them.
    let donations: Vec<Address> = donation_labels()
        .iter()
        .map(|l| Address::from_bytes(address(&format!("{l}/account"))))
        .collect();
    for donation in &donations {
        assert_eq!(balance(&state, *donation), 0);
    }
    let reward = pools_spend(chain, &mut state).reward;
    assert_eq!(state.height(), 2);
    for pool in POOL_ACCOUNTS {
        let account = Address::from_bytes(address(&format!("{}/account", pool_label(pool))));
        let expected = if pool == Pool::Community { 4 } else { 2 };
        assert_eq!(nonce(&state, account), expected, "{}", pool.key());
        assert_eq!(
            balance(&state, bare(&format!("to/{}", pool_label(pool)))),
            ONE_ROOT
        );
    }
    // Each donation account's share of the reward (500 basis points) is credited.
    for donation in &donations {
        assert_eq!(balance(&state, *donation), reward * 500 / 10_000);
        assert!(balance(&state, *donation) > 0);
    }
    // The donation accounts: one signature refused, two accepted and applied.
    let mut spends = Vec::new();
    for n in 0..donations.len() {
        let label = format!("donation/{n}");
        for member in 0..3u8 {
            let one = Signer::converted(&label, &[member]);
            let tx = chain.transfer(&state, &one, 2, bare("to/donation"), 1_000);
            assert_eq!(
                chain.verdict(&state, &tx),
                Err("witness_members".to_owned()),
                "{label}, member {member} alone"
            );
        }
        let two = Signer::converted(&label, &[0, 2]);
        let tx = chain.transfer(&state, &two, 2, bare(&format!("to/{label}")), 1_000);
        assert_eq!(chain.verdict(&state, &tx), Ok(()), "{label}");
        spends.push(tx);
    }
    chain.extend(&mut state, &spends);
    for (n, donation) in donations.iter().enumerate() {
        assert_eq!(nonce(&state, *donation), 2);
        assert_eq!(balance(&state, bare(&format!("to/donation/{n}"))), 1_000);
    }
}

// ---- item 2: vote weight of the pools ---------------------------------------------------------

/// A vote of 20 entries of 500 basis points for the validators `first..first + 20`.
fn vote_for(builder: &Builder<'_>, first: usize) -> UnsignedTransaction<Operation> {
    let names: Vec<String> = (first..first + 20).map(validator_name).collect();
    let entries: Vec<(&str, u16)> = names.iter().map(|n| (n.as_str(), 500)).collect();
    builder.vote(&entries).expect("a vote")
}

/// What each pool account holds in the rehearsal genesis, in whole ROOT (the plan of the shared
/// module: the Security, Developer and Participation pools less the lines charged to them).
fn genesis_root(pool: Pool) -> u128 {
    match pool {
        Pool::Security => 30_000_000 - 25_000,
        Pool::Developer => 20_000_000 - 10_000,
        Pool::Participation => 20_000_000 - 3_500_000,
        Pool::Campaigns | Pool::Reserve | Pool::Community => 10_000_000,
        other => panic!("{} is no pool of the distribution", other.key()),
    }
}

/// What the Community pool sends away before its vote, in whole ROOT: it then holds less than 5%
/// of the supply.
const COMMUNITY_SPENDS: u128 = 6_000_000;

#[test]
fn a_pool_vote_counts_nothing_above_the_threshold_and_counts_once_the_pool_holds_less() {
    let (chain, mut state) = start();
    // Every pool account of the genesis is above the threshold of 5%.
    for pool in POOL_ACCOUNTS {
        assert!(genesis_root(pool) > 5_000_000, "{}", pool.key());
    }
    // Block 2: the Community pool sends 6,000,000 ROOT to a fresh account and votes for validators 0
    // to 19. The five other pools vote for validators 20 to 39 and spend nothing else, so each holds
    // its genesis amount less the fee of its vote.
    let big = [
        Pool::Security,
        Pool::Developer,
        Pool::Participation,
        Pool::Campaigns,
        Pool::Reserve,
    ];
    let mut votes = Vec::new();
    let mut fees: BTreeMap<&str, u128> = BTreeMap::new();
    let community = Signer::converted(&pool_label(Pool::Community), &[0, 1]);
    let fresh = bare("to/community-spend");
    let spend = chain.transfer(&state, &community, 2, fresh, COMMUNITY_SPENDS * ONE_ROOT);
    let tx = chain.tx(&state, &community, 3, &|b| vote_for(b, 0));
    fees.insert(
        Pool::Community.key(),
        spend.unsigned().fee + tx.unsigned().fee,
    );
    votes.push(spend);
    votes.push(tx);
    for pool in big {
        let signer = Signer::converted(&pool_label(pool), &[1, 2]);
        let tx = chain.tx(&state, &signer, 2, &|b| vote_for(b, 20));
        fees.insert(pool.key(), tx.unsigned().fee);
        votes.push(tx);
    }
    let mut minted = chain.extend(&mut state, &votes);
    // The votes are recorded for all six.
    for pool in big.iter().chain(std::iter::once(&Pool::Community)) {
        let account = Address::from_bytes(address(&format!("{}/account", pool_label(*pool))));
        let vote = state
            .ledger()
            .accounts()
            .get(&account)
            .and_then(|a| a.vote().map(<[_]>::len));
        assert_eq!(vote, Some(20), "{}", pool.key());
    }
    // Round 1 is ranked from the genesis state, where nobody had voted: by account address.
    let mut by_address = chain.validators.clone();
    by_address.sort();
    assert_eq!(state.round().number(), 1);
    assert_eq!(
        state.round().seated(),
        by_address,
        "round 1 is ranked by address"
    );
    // The snapshot of round 2 is taken after the block of height 53.
    minted = minted.plus(chain.extend_to(&mut state, 52));
    assert_eq!(state.round().number(), 1);
    minted = minted.plus(chain.extend_to(&mut state, 53));
    assert_eq!(state.round().number(), 2);

    let params = chain.params(state.height());
    let ledger = state.ledger();
    // The numbers of the specification, computed here: the supply is what the genesis issued and
    // the blocks' rewards issued, less what the fees burned; the threshold is 5% of it.
    let supply = ledger.supply().root_supply().expect("a supply").units();
    assert_eq!(supply, 10u128.pow(26) + minted.reward - minted.burned);
    let threshold = supply * 500 / 10_000;
    let held = |pool: Pool| {
        balance(
            &state,
            Address::from_bytes(address(&format!("{}/account", pool_label(pool)))),
        )
    };
    for pool in POOL_ACCOUNTS {
        let spent = if pool == Pool::Community {
            COMMUNITY_SPENDS
        } else {
            0
        };
        assert_eq!(
            held(pool),
            (genesis_root(pool) - spent) * ONE_ROOT - fees[pool.key()],
            "{}",
            pool.key()
        );
    }
    // The Community pool holds 4,000,000 ROOT less two fees and is not above the threshold; each of
    // the others is above it. The fresh account is above it too, and casts no vote.
    assert!(
        held(Pool::Community) <= threshold,
        "the Community pool is not above"
    );
    for pool in big {
        assert!(held(pool) > threshold, "{} is above", pool.key());
    }
    assert_eq!(balance(&state, fresh), COMMUNITY_SPENDS * ONE_ROOT);
    let snapshot = take_snapshot(
        ledger,
        &heartwood_state::accounts::VoteWeightRules::from_params(params).expect("rules"),
    )
    .expect("a snapshot");
    assert_eq!(snapshot.threshold.units(), threshold);
    // The weights as the node's validator view reads them.
    let table = rank_table(ledger, state.round().number(), params).expect("a table");
    let shares = split_equal(held(Pool::Community), 20, 500);
    assert_eq!(shares.iter().sum::<u128>(), held(Pool::Community));
    let weights: Vec<u128> = (0..53)
        .map(|i| shares.get(i).copied().unwrap_or(0))
        .collect();
    for (index, weight) in weights.iter().enumerate() {
        let name = Name::from_bytes(validator_name(index).as_bytes()).expect("a name");
        let row = table
            .rows
            .iter()
            .find(|row| row.name == name)
            .expect("a row");
        let voters = u32::from(index < 20);
        assert_eq!(
            (row.weight, row.voters),
            (*weight, voters),
            "validator {index}"
        );
    }
    // The five pools above the threshold are listed as not counted.
    let mut over: Vec<Address> = big
        .iter()
        .map(|p| Address::from_bytes(address(&format!("{}/account", pool_label(*p)))))
        .collect();
    over.sort();
    assert_eq!(table.over_threshold, over);
    // The ranks of round 2 are the order by weight, highest first, equal weights by account
    // address: validators 0 to 19 take ranks 1 to 20 and the others follow by address.
    let mut order: Vec<usize> = (0..53).collect();
    order.sort_by_key(|i| (std::cmp::Reverse(weights[*i]), chain.validators[*i]));
    for (position, index) in order.iter().enumerate() {
        let rank = u32::try_from(position + 1).expect("a rank");
        assert_eq!(
            state.round().rank_of(&chain.validators[*index]),
            Some(rank),
            "validator {index}"
        );
    }
    assert!(order[..20].iter().all(|i| *i < 20));
}

// ---- item 3: the team's names -----------------------------------------------------------------

#[test]
fn the_team_names_are_in_the_genesis_and_a_new_name_of_that_kind_is_refused() {
    let (chain, mut state) = start();
    // In the genesis block (height 1) the substring rule is lifted: the team's names are held.
    for (n, name) in ["iceroottesta", "heartwoodtestb"].iter().enumerate() {
        let held = state
            .ledger()
            .accounts()
            .holder_of_name(&Name::from_bytes(name.as_bytes()).expect("a name"));
        assert_eq!(
            held.copied(),
            Some(Address::from_bytes(address(&format!("team-name/{n}"))))
        );
    }
    pools_spend(chain, &mut state);
    // A fresh account with the funds for the fee asks for the same kind of name after height 1.
    let fresh = Signer::single("fresh/names");
    assert_eq!(nonce(&state, fresh.address), 0);
    assert!(balance(&state, fresh.address) >= 1_000 * ONE_ROOT);
    for name in ["iceroottestc", "myiceroot", "heartwoodtestd", "xheartwoodx"] {
        let tx = chain.tx(&state, &fresh, 1, &|b| {
            b.name_register(name).expect("a name")
        });
        assert_eq!(
            chain.verdict(&state, &tx),
            Err("name_forbidden_substring".to_owned()),
            "{name}"
        );
    }
    // The same account's name without the substring is accepted and held.
    let plain = chain.tx(&state, &fresh, 1, &|b| {
        b.name_register("plainnamea").expect("a name")
    });
    assert_eq!(chain.verdict(&state, &plain), Ok(()));
    chain.extend(&mut state, &[plain]);
    assert_eq!(
        state
            .ledger()
            .accounts()
            .holder_of_name(&Name::from_bytes(b"plainnamea").expect("a name"))
            .copied(),
        Some(fresh.address)
    );
    // The team's names are still theirs after the chain has moved.
    assert_eq!(
        state
            .ledger()
            .accounts()
            .holder_of_name(&Name::from_bytes(b"iceroottesta").expect("a name"))
            .copied(),
        Some(Address::from_bytes(address("team-name/0")))
    );
}

// ---- item 6: replace a shared membership and revert -------------------------------------------

fn memberships(state: &State, label: &str) -> BTreeSet<Membership> {
    state
        .ledger()
        .key_index()
        .memberships(&public_key_of(&secret(label)).key_id())
        .cloned()
        .unwrap_or_default()
}

#[test]
fn a_shared_membership_is_replaced_and_reverted_without_losing_the_other() {
    let (chain, mut state) = start();
    pools_spend(chain, &mut state);
    let community = Signer::converted(&pool_label(Pool::Community), &[1, 2]);
    let shared_key = "pool/community/member/0";
    // The fresh account `fresh/shared` becomes a 2-of-3 whose member 0 is the Community pool's
    // member 0: two multisig accounts share one key.
    let fresh = Signer::single("fresh/shared");
    let members: Vec<_> = [shared_key, "fresh/shared/member/1", "fresh/shared/member/2"]
        .iter()
        .map(|l| public_key_of(&secret(l)))
        .collect();
    let convert = chain.tx(&state, &fresh, 1, &|b| {
        b.multisig_register(2, &members).expect("a conversion")
    });
    assert_eq!(chain.verdict(&state, &convert), Ok(()));
    chain.extend(&mut state, &[convert]);
    let holders = |state: &State, label: &str| -> BTreeSet<Address> {
        memberships(state, label)
            .into_iter()
            .inspect(|m| assert_eq!(m.role, MembershipRole::Member))
            .map(|m| m.holder)
            .collect()
    };
    let both: BTreeSet<Address> = [community.address, fresh.address].into_iter().collect();
    assert_eq!(holders(&state, shared_key), both);

    // The Community pool replaces member 0 by a new key (members 1 and 2 sign; they stay).
    let replacement = [
        "pool/community/member/new",
        "pool/community/member/1",
        "pool/community/member/2",
    ];
    let new_members: Vec<_> = replacement
        .iter()
        .map(|l| public_key_of(&secret(l)))
        .collect();
    let before = state.clone();
    let next = nonce(&state, community.address) + 1;
    let replace = chain.tx(&state, &community, next, &|b| {
        b.multisig_register(2, &new_members).expect("a replacement")
    });
    assert_eq!(chain.verdict(&state, &replace), Ok(()));
    chain.extend(&mut state, &[replace]);
    assert_eq!(
        holders(&state, shared_key),
        [fresh.address].into_iter().collect(),
        "the other account keeps the shared key"
    );
    assert_eq!(
        holders(&state, "pool/community/member/new"),
        [community.address].into_iter().collect()
    );
    // The account whose membership stayed still signs with it.
    let fresh_two = Signer {
        address: fresh.address,
        keys: vec![
            (0, secret(shared_key)),
            (1, secret("fresh/shared/member/1")),
        ],
    };
    let spend = chain.transfer(&state, &fresh_two, 2, bare("to/shared"), ONE_ROOT);
    assert_eq!(chain.verdict(&state, &spend), Ok(()));
    // The old member 0 no longer signs for the Community pool.
    let old = Signer::converted(&pool_label(Pool::Community), &[0, 1]);
    let stale = chain.transfer(&state, &old, next + 1, bare("to/stale"), ONE_ROOT);
    assert_eq!(
        chain.verdict(&state, &stale),
        Err("bad_signature".to_owned())
    );
    // The surviving account's spend is applied in a block; then both blocks are reverted: both
    // memberships are back, the new key is gone, the state is equal to the one before.
    chain.extend(&mut state, &[spend]);
    assert_eq!(balance(&state, bare("to/shared")), ONE_ROOT);
    state.revert_last_block().expect("a revert of the spend");
    assert_eq!(balance(&state, bare("to/shared")), 0);
    state
        .revert_last_block()
        .expect("a revert of the replacement");
    assert_eq!(state, before);
    assert_eq!(holders(&state, shared_key), both);
    assert!(memberships(&state, "pool/community/member/new").is_empty());
    state.check().expect("the state's invariants");

    // The other direction: the fresh account replaces the shared key and the block is reverted;
    // the Community pool keeps its membership throughout.
    let fresh_new: Vec<_> = [
        "fresh/shared/member/new",
        "fresh/shared/member/1",
        "fresh/shared/member/2",
    ]
    .iter()
    .map(|l| public_key_of(&secret(l)))
    .collect();
    let signer = Signer {
        address: fresh.address,
        keys: vec![
            (1, secret("fresh/shared/member/1")),
            (2, secret("fresh/shared/member/2")),
        ],
    };
    let replace = chain.tx(&state, &signer, 2, &|b| {
        b.multisig_register(2, &fresh_new).expect("a replacement")
    });
    assert_eq!(chain.verdict(&state, &replace), Ok(()));
    let before = state.clone();
    chain.extend(&mut state, &[replace]);
    assert_eq!(
        holders(&state, shared_key),
        [community.address].into_iter().collect(),
        "the Community pool keeps the shared key"
    );
    state.revert_last_block().expect("a revert");
    assert_eq!(state, before);
    assert_eq!(holders(&state, shared_key), both);
}
