//! What the tests of the key and money rules share: a milestone, a signing scope, transactions
//! built and signed with the builders (every signature is valid), and the emulation of the common
//! effects (section 4) around an operation's own rule, because the staged driver is another group's.

#![allow(dead_code)] // each test file uses some of it

use std::sync::OnceLock;

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{Operation, ProvenKey};
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnyPublicKey, AnySecretKey, ChainIdentity, Hrp, KeyRole, SigningContext,
    SigningScope,
};
use heartwood_state::accounts::AuthRecord;
use heartwood_state::key_index::{Introduction, Membership, MembershipRole};
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::{OperationRule, TxEnv};

/// The least burn of the milestone: 0.02 ROOT.
pub const BURN_MINIMUM: u128 = 20_000_000_000_000_000;

const MILESTONES: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85},
     "burn.minimumAmount": "20000000000000000"}
]}"#;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// A chain to build transactions for and judge them in.
pub struct Chain {
    pub milestones: Milestones,
    pub scope: SigningScope,
    pub rules: TxRules,
}

/// An account with a secret key.
pub struct Actor {
    pub secret: AnySecretKey,
    pub key: AnyPublicKey,
    pub address: Address,
}

impl Actor {
    pub fn new() -> Actor {
        let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        let key = public_key_of(&secret);
        Actor {
            address: Address::from_public_key(&key),
            secret,
            key,
        }
    }

    pub fn member(&self, member: u8) -> MemberKey<'_> {
        MemberKey {
            member,
            secret: &self.secret,
        }
    }
}

impl Actor {
    /// `count` actors, the same ones in every call of the process.
    pub fn universe(count: usize) -> &'static [Actor] {
        static UNIVERSE: OnceLock<Vec<Actor>> = OnceLock::new();
        let all = UNIVERSE.get_or_init(|| (0..32).map(|_| Actor::new()).collect());
        &all[..count]
    }

    /// A signed burn of the minimum, nonce 2: a carrier for the environment.
    pub fn burn_transaction(&self, chain: &Chain) -> Transaction<Operation> {
        let builder = chain.builder(self.address, 2);
        let unsigned = builder.burn(Amount::new(BURN_MINIMUM)).expect("a burn");
        builder.sign(&unsigned, &[self.member(0)]).expect("signed")
    }
}

/// A chain and a signed burn (nonce 2), made once per process: the property tests run thousands of
/// cases and need the transaction only as the carrier of the environment.
pub struct Fixture {
    pub chain: Chain,
    pub transaction: Transaction<Operation>,
    pub proven: ProvenKey,
}

pub fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let chain = Chain::new();
        let actor = Actor::new();
        let transaction = actor.burn_transaction(&chain);
        let proven = chain
            .builder(actor.address, 1)
            .prove(KeyRole::Second, &actor.secret)
            .expect("a proven key");
        Fixture {
            chain,
            transaction,
            proven,
        }
    })
}

impl Chain {
    pub fn new() -> Chain {
        selftest::run().expect("the verifier's self-test");
        Chain {
            milestones: Milestones::load(MILESTONES, Hrp::Tice).expect("milestones"),
            scope: SigningScope {
                chain: ChainIdentity {
                    chain_id: 27_668,
                    genesis_hash: [0x5c; 32],
                    hrp: Hrp::Tice,
                },
                context: SigningContext::Chain,
            },
            rules: TxRules::default(),
        }
    }

    pub fn builder(&self, sender: Address, nonce: u64) -> Builder<'_> {
        Builder::new(sender, nonce, Amount::new(0), &self.scope, &self.rules)
    }

    pub fn params(&self, height: u32) -> &Params {
        self.milestones.at(height)
    }

    /// What the rules read of `transaction` judged in a block of `height`.
    pub fn env<'a>(&'a self, height: u32, transaction: &'a Transaction<Operation>) -> TxEnv<'a> {
        TxEnv {
            ctx: ApplyContext {
                height,
                params: self.params(height),
                scope: &self.scope,
                policy: &POLICY,
                slot: 0,
                finalized_height: None,
            },
            transaction,
            sender: Address::from_bytes(transaction.unsigned().sender),
            nonce: transaction.unsigned().nonce,
            carried_key: transaction.carried_key(),
        }
    }
}

/// Stages 3 and 5 of `Rule`, the common effects (the carried key bound, the nonce set) and the
/// operation's effects, in the order of `operations.md` sections 3 and 4. The fee is 0 and the
/// balance and nonce rules of stage 4 are the test's own business; the roles of a carried key are
/// judged here.
pub fn run<R: OperationRule>(
    env: &TxEnv<'_>,
    ledger: &mut Ledger,
    body: &R::Body,
) -> Result<(), TxError> {
    R::check(env, ledger, body)?;
    R::verify_embedded(env, ledger, body)?;
    commit::<R>(env, ledger, body)
}

/// [`run`] without stage 5, for tests that make many transactions and prove nothing about proofs.
pub fn run_unproven<R: OperationRule>(
    env: &TxEnv<'_>,
    ledger: &mut Ledger,
    body: &R::Body,
) -> Result<(), TxError> {
    R::check(env, ledger, body)?;
    commit::<R>(env, ledger, body)
}

fn commit<R: OperationRule>(
    env: &TxEnv<'_>,
    ledger: &mut Ledger,
    body: &R::Body,
) -> Result<(), TxError> {
    if let Some(key) = env.carried_key {
        // Stage 4 for a carried key: the roles of section 6.
        ledger
            .key_index()
            .check_introduction(&key.key_id(), &Introduction::FirstTransactionKey)?;
        ledger.modify_account(env.sender, |account| {
            account.set_auth(AuthRecord::Key(key.clone()));
            Ok(())
        })?;
        ledger.add_membership(
            key.key_id(),
            Membership {
                role: MembershipRole::Account,
                holder: env.sender,
            },
        )?;
    }
    ledger.modify_account(env.sender, |account| {
        account.set_nonce(env.nonce);
        Ok(())
    })?;
    R::effects(env, ledger, body)
}
