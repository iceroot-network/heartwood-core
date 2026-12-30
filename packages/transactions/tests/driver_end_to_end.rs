//! The staged judgement run end to end on one ledger: twelve of the fourteen base operations
//! (the genesis issuance and the finality evidence have their own tests) go through
//! `apply_transaction` with their own witness, fee and embedded proofs, and the state after each
//! is compared with `operations.md` sections 4 to 7.
//!
//! Every transaction is made with the builders and signed honestly by the key that the account's
//! record asks for. The negative cases are ordinary ones: a witness with fewer signers than the
//! record requires, a nonce out of order, a fee below the floor, a balance short of the fee, a
//! sum past 128 bits. No signature is altered and no proof is made for another role, account or
//! nonce.

use std::sync::OnceLock;

use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{Operation, ResignKind, RotateTarget};
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, VoteLimits, public_key_of};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, AssetId, ChainIdentity, Hrp, KeyRole, Name, SigningContext,
    SigningScope,
};
use heartwood_state::accounts::AuthRecord;
use heartwood_state::finality::stall::Pause;
use heartwood_state::key_index::{Membership, MembershipRole};
use heartwood_state::supply::check_hosted_matches_balances;
use heartwood_state::validators::ValidatorStatus;
use heartwood_state::{ApplyContext, Ledger};
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::transaction::{apply_transaction, fee_floor};

const ROOT: AssetId = AssetId::ROOT;
const ONE_ROOT: u128 = 1_000_000_000_000_000_000;
const BURN_MINIMUM: u128 = 20_000_000_000_000_000;
const MIN_FEE: u128 = 31_250_000_000_000;

const MILESTONES: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "validator.revokeDelay": 5, "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85, "secondKeyRegister": 99, "keyRotate": 99,
       "multiSignature": 16, "vote": 98, "validatorUpdate": 0, "validatorRegistration": 8000000,
       "nameRegister": 4000000, "nameClaim": 4000000, "shareDeclare": 800000}}
]}"#;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

fn milestones() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| Milestones::load(MILESTONES, Hrp::Tice).expect("milestones"))
}

fn scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

/// Wide vote limits so that a vote of one validator can be made (the state rules do not read them).
fn rules() -> TxRules {
    TxRules {
        votes: VoteLimits {
            min_entries: 1,
            max_entries: 53,
            max_basis_points: 10_000,
            max_content_bytes: 1_280,
        },
        ..TxRules::default()
    }
}

fn secret() -> AnySecretKey {
    selftest::run().expect("the verifier's self-test");
    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"))
}

fn address_of(secret: &AnySecretKey) -> Address {
    Address::from_public_key(&public_key_of(secret))
}

fn code<T>(result: Result<T, TxError>) -> Option<&'static str> {
    result.err().and_then(|error| error.code())
}

/// One ledger, judged at the heights the test names.
struct World {
    ledger: Ledger,
    scope: SigningScope,
    rules: TxRules,
    /// The fees taken from senders so far: they leave the balances and are paid out by the block.
    fees_paid: u128,
}

impl World {
    fn new() -> World {
        World {
            ledger: Ledger::new(),
            scope: scope(),
            rules: rules(),
            fees_paid: 0,
        }
    }

    fn fund(&mut self, address: Address, amount: u128) {
        self.ledger
            .credit(address, ROOT, Amount::new(amount))
            .expect("credit");
        self.ledger
            .record_issued(ROOT, Amount::new(amount))
            .expect("issued");
    }

    fn balance(&self, address: Address) -> u128 {
        self.ledger
            .account(&address)
            .map_or(0, |account| account.balance(ROOT).units())
    }

    fn ctx<'a>(&'a self, height: u32) -> ApplyContext<'a> {
        let params: &'a Params = milestones().at(height);
        ApplyContext {
            height,
            params,
            scope: &self.scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }

    /// Make the transaction of `sender` with `nonce`, signed by `signers` (member, secret), paying
    /// `extra` above its floor (or exactly 0 when `zero_fee`). The body comes from `body`, which
    /// is run once per fee so that the proofs bind the same sender and nonce.
    fn make(
        &self,
        height: u32,
        sender: Address,
        nonce: u64,
        signers: &[(u8, &AnySecretKey)],
        fee: Option<u128>,
        body: &dyn Fn(
            &Builder<'_>,
        ) -> heartwood_crypto::transactions::UnsignedTransaction<Operation>,
    ) -> Transaction<Operation> {
        let keys: Vec<MemberKey<'_>> = signers
            .iter()
            .map(|(member, secret)| MemberKey {
                member: *member,
                secret,
            })
            .collect();
        let sign = |fee: u128| {
            let builder = Builder::new(sender, nonce, Amount::new(fee), &self.scope, &self.rules);
            builder.sign(&body(&builder), &keys).expect("signed")
        };
        let fee = match fee {
            Some(fee) => fee,
            None => fee_floor(&self.ctx(height), &sign(0)).expect("a floor"),
        };
        sign(fee)
    }

    /// Apply a transaction that pays exactly its floor.
    fn send(
        &mut self,
        height: u32,
        sender: Address,
        nonce: u64,
        signers: &[(u8, &AnySecretKey)],
        body: &dyn Fn(
            &Builder<'_>,
        ) -> heartwood_crypto::transactions::UnsignedTransaction<Operation>,
    ) -> Result<(), TxError> {
        let transaction = self.make(height, sender, nonce, signers, None, body);
        self.apply(height, &transaction)
    }

    fn apply(&mut self, height: u32, transaction: &Transaction<Operation>) -> Result<(), TxError> {
        let params: &Params = milestones().at(height);
        let context = ApplyContext {
            height,
            params,
            scope: &self.scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        };
        let verdict = apply_transaction(&context, &mut self.ledger, transaction, Pause::Free);
        if verdict.is_ok() {
            self.fees_paid += transaction.unsigned().fee;
        }
        verdict
    }

    /// The counters balance: the hosted ROOT is the sum of the balances, and what was issued less
    /// what was burned is what is hosted plus the fees that left the balances.
    fn check_counters(&self) {
        check_hosted_matches_balances(self.ledger.accounts(), self.ledger.supply())
            .expect("hosted equals the balances");
        let counters = self.ledger.supply().get(&ROOT).expect("ROOT counters");
        assert_eq!(
            counters.issued.units(),
            counters.burned.units() + counters.hosted.units() + self.fees_paid,
            "issued = burned + hosted + the fees the block has not paid out yet"
        );
    }
}

fn has(world: &World, secret: &AnySecretKey, role: MembershipRole, holder: Address) -> bool {
    world
        .ledger
        .key_index()
        .memberships(&public_key_of(secret).key_id())
        .is_some_and(|set| set.contains(&Membership::new(role, holder)))
}

fn no_membership(world: &World, secret: &AnySecretKey) -> bool {
    world
        .ledger
        .key_index()
        .memberships(&public_key_of(secret).key_id())
        .is_none()
}

#[test]
fn twelve_operations_through_the_driver_leave_the_state_the_text_says() {
    let mut world = World::new();
    let (a, s1, s2) = (secret(), secret(), secret());
    let b = secret();
    let (v1, c1, n1, n1b, c1b) = (secret(), secret(), secret(), secret(), secret());
    let (v2, c2, n2) = (secret(), secret(), secret());
    let (a_addr, b_addr, v1_addr, v2_addr) = (
        address_of(&a),
        address_of(&b),
        address_of(&v1),
        address_of(&v2),
    );
    for who in [a_addr, b_addr, v1_addr, v2_addr] {
        world.fund(who, 2_000 * ONE_ROOT);
    }
    world.check_counters();

    // 1. TRANSFER, the first transaction of A: the carried key is bound, the fee debited, the
    //    nonce set, the sum moved.
    let start = world.balance(a_addr);
    world
        .send(2, a_addr, 1, &[(0, &a)], &|b2| {
            b2.transfer(&[(b_addr, Amount::new(ONE_ROOT)), (b_addr, Amount::new(7))])
                .expect("a transfer")
        })
        .expect("transfer");
    let fee = start - world.balance(a_addr) - ONE_ROOT - 7;
    assert!(fee > 0, "the first transaction pays for its key");
    assert_eq!(world.balance(b_addr), 2_000 * ONE_ROOT + ONE_ROOT + 7);
    let account = world.ledger.account(&a_addr).expect("account");
    assert_eq!(account.nonce(), 1);
    assert_eq!(account.auth(), &AuthRecord::Key(public_key_of(&a)));
    assert!(has(&world, &a, MembershipRole::Account, a_addr));
    world.check_counters();

    // 2. NAME_REGISTER: the name and its record.
    world
        .send(3, a_addr, 2, &[(0, &a)], &|b2| {
            b2.name_register("alice").expect("a name")
        })
        .expect("name register");
    let alice = Name::new("alice").expect("a name");
    assert_eq!(world.ledger.account(&a_addr).unwrap().name(), Some(&alice));
    let record = world.ledger.names().get(&alice).expect("record");
    assert_eq!((record.holder, record.registered_at), (a_addr, 3));
    world.check_counters();

    // 3. SECOND_KEY_REGISTER: signed by member 0 (the record is one key); both memberships.
    world
        .send(4, a_addr, 3, &[(0, &a)], &|b2| {
            b2.second_key_register(b2.prove(KeyRole::Second, &s1).expect("proof"))
                .expect("second key")
        })
        .expect("second key");
    assert_eq!(
        world.ledger.account(&a_addr).unwrap().auth(),
        &AuthRecord::KeyAndSecond {
            account: public_key_of(&a),
            second: public_key_of(&s1)
        }
    );
    assert!(has(&world, &s1, MembershipRole::Second, a_addr));
    assert!(has(&world, &s1, MembershipRole::Proven, a_addr));

    // 4. KEY_ROTATE of the second key: the account's next transaction needs both signatures. The
    //    replaced key leaves `second` and keeps `proven`.
    world
        .send(5, a_addr, 4, &[(0, &a), (1, &s1)], &|b2| {
            b2.key_rotate(
                RotateTarget::Second,
                b2.prove(KeyRole::Second, &s2).expect("proof"),
            )
            .expect("rotation")
        })
        .expect("rotate second");
    assert!(!has(&world, &s1, MembershipRole::Second, a_addr));
    assert!(has(&world, &s1, MembershipRole::Proven, a_addr));
    assert!(has(&world, &s2, MembershipRole::Second, a_addr));
    assert!(has(&world, &s2, MembershipRole::Proven, a_addr));
    world.check_counters();

    // 5. BURN at the minimum with a fee of 0: the floor of a ROOT burn is 0.
    let before = world.balance(a_addr);
    let tx = world.make(6, a_addr, 5, &[(0, &a), (1, &s2)], Some(0), &|b2| {
        b2.burn(Amount::new(BURN_MINIMUM)).expect("a burn")
    });
    world.apply(6, &tx).expect("burn");
    assert_eq!(world.balance(a_addr), before - BURN_MINIMUM);
    assert_eq!(
        world.ledger.supply().get(&ROOT).unwrap().burned.units(),
        BURN_MINIMUM
    );
    world.check_counters();

    // 6. VALIDATOR_REGISTER with a new name: both keys, both memberships, the flag, no vote.
    world
        .send(7, v1_addr, 1, &[(0, &v1)], &|b2| {
            b2.validator_register(
                Some("zebra"),
                b2.prove(KeyRole::Consensus, &c1).expect("proof"),
                b2.prove(KeyRole::Node, &n1).expect("proof"),
            )
            .expect("registration")
        })
        .expect("register v1");
    let zebra = Name::new("zebra").expect("a name");
    let record = world.ledger.validators().get(&v1_addr).expect("validator");
    assert_eq!(record.name, zebra);
    assert_eq!(record.status, ValidatorStatus::Active);
    assert_eq!((record.registered, record.resigned), (7, 0));
    assert!(record.terms.is_none() && record.keys.pending_consensus.is_none());
    assert!(world.ledger.account(&v1_addr).unwrap().ever_validator());
    assert!(has(&world, &c1, MembershipRole::Consensus, v1_addr));
    assert!(has(&world, &n1, MembershipRole::Node, v1_addr));
    assert_eq!(world.ledger.names().get(&zebra).unwrap().holder, v1_addr);
    world.check_counters();

    // 7. A node key is replaced at once; the old one stays reserved. A consensus key waits.
    world
        .send(8, v1_addr, 2, &[(0, &v1)], &|b2| {
            b2.validator_update(KeyRole::Node, b2.prove(KeyRole::Node, &n1b).expect("proof"))
                .expect("update")
        })
        .expect("node update");
    world
        .send(9, v1_addr, 3, &[(0, &v1)], &|b2| {
            b2.validator_update(
                KeyRole::Consensus,
                b2.prove(KeyRole::Consensus, &c1b).expect("proof"),
            )
            .expect("update")
        })
        .expect("consensus update");
    let record = world.ledger.validators().get(&v1_addr).unwrap();
    assert_eq!(record.keys.node.key, public_key_of(&n1b));
    assert_eq!(record.keys.consensus.key, public_key_of(&c1));
    let (pending, round) = record.keys.pending_consensus.as_ref().expect("pending");
    assert_eq!(pending.key, public_key_of(&c1b));
    // One seat: every block is the last of its round, so an update at height 9 (round 9) is
    // enacted at round 11.
    assert_eq!(*round, 11);
    assert!(has(&world, &n1, MembershipRole::Node, v1_addr));
    assert!(has(&world, &c1b, MembershipRole::Consensus, v1_addr));
    // A second consensus update while one is pending is refused.
    let again = secret();
    assert_eq!(
        code(world.send(10, v1_addr, 4, &[(0, &v1)], &|b2| {
            b2.validator_update(
                KeyRole::Consensus,
                b2.prove(KeyRole::Consensus, &again).expect("proof"),
            )
            .expect("update")
        })),
        Some("update_pending")
    );
    world.check_counters();

    // 8. SHARE_DECLARE: the terms and the height.
    world
        .send(10, v1_addr, 4, &[(0, &v1)], &|b2| {
            b2.share_declare(2_500, 7, Address::from_bytes([0xc3; 32]))
                .expect("terms")
        })
        .expect("share");
    let terms = world
        .ledger
        .validators()
        .get(&v1_addr)
        .unwrap()
        .terms
        .clone()
        .expect("terms");
    assert_eq!(
        (terms.share_bp, terms.interval_days, terms.changed_at),
        (2_500, 7, 10)
    );

    // 9. A second validator, so that the first may resign (one seat: active - 1 >= 1).
    world
        .send(11, v2_addr, 1, &[(0, &v2)], &|b2| {
            b2.validator_register(
                Some("yak"),
                b2.prove(KeyRole::Consensus, &c2).expect("proof"),
                b2.prove(KeyRole::Node, &n2).expect("proof"),
            )
            .expect("registration")
        })
        .expect("register v2");

    // 10. VALIDATOR_RESIGN with a fee of 0: temporary at 12, a revoke too early at 16, accepted
    //     at 18 ((h - 1) - 12 = 5 = the delay).
    let tx = world.make(12, v1_addr, 5, &[(0, &v1)], Some(0), &|b2| {
        b2.validator_resign(ResignKind::Temporary).expect("resign")
    });
    world.apply(12, &tx).expect("resign");
    let record = world.ledger.validators().get(&v1_addr).unwrap();
    assert_eq!(
        (record.status, record.resigned),
        (ValidatorStatus::ResignedTemporarily, 12)
    );
    let too_early = world.make(17, v1_addr, 6, &[(0, &v1)], Some(0), &|b2| {
        b2.validator_resign(ResignKind::Revoke).expect("revoke")
    });
    let in_time = world.make(18, v1_addr, 6, &[(0, &v1)], Some(0), &|b2| {
        b2.validator_resign(ResignKind::Revoke).expect("revoke")
    });
    assert_eq!(code(world.apply(17, &too_early)), Some("revoke_too_early"));
    world.apply(18, &in_time).expect("revoke");
    let record = world.ledger.validators().get(&v1_addr).unwrap();
    assert_eq!(
        (record.status, record.resigned),
        (ValidatorStatus::Active, 18)
    );
    world.check_counters();

    // 11. VOTE by B for the two validators' names; the weights follow B's balance.
    world
        .send(19, b_addr, 1, &[(0, &b)], &|b2| {
            b2.vote(&[("yak", 10_000)]).expect("a vote")
        })
        .expect("vote");
    let vote = world.ledger.account(&b_addr).unwrap().vote().expect("vote");
    assert_eq!(vote.len(), 1);
    assert_eq!(vote[0].validator.as_str(), "yak");
    let yak = Name::new("yak").expect("a name");
    assert_eq!(
        world.ledger.vote_weights().weight(&yak).units(),
        world.balance(b_addr)
    );
    // The same vote again is refused (the nonce is the next one).
    assert_eq!(
        code(world.send(20, b_addr, 2, &[(0, &b)], &|b2| {
            b2.vote(&[("yak", 10_000)]).expect("a vote")
        })),
        Some("vote_unchanged")
    );
    // A validator cannot vote.
    assert_eq!(
        code(world.send(20, v2_addr, 2, &[(0, &v2)], &|b2| {
            b2.vote(&[("yak", 10_000)]).expect("a vote")
        })),
        Some("validator_cannot_vote")
    );
    world.check_counters();

    // 12. MULTISIG_REGISTER by A (key and second key): both leave the index as account and second
    //     keys, the members arrive, the proven memberships stay.
    let (m0, m1, m2) = (secret(), secret(), secret());
    world
        .send(21, a_addr, 6, &[(0, &a), (1, &s2)], &|b2| {
            b2.multisig_register(
                2,
                &[public_key_of(&m0), public_key_of(&m1), public_key_of(&m2)],
            )
            .expect("members")
        })
        .expect("multisig");
    assert!(no_membership(&world, &a));
    assert!(!has(&world, &s2, MembershipRole::Second, a_addr));
    assert!(has(&world, &s2, MembershipRole::Proven, a_addr));
    for member in [&m0, &m1, &m2] {
        assert!(has(&world, member, MembershipRole::Member, a_addr));
    }
    // With a multisig record one signer is not enough; two are (members 0 and 2).
    let one = world.make(22, a_addr, 7, &[(1, &m1)], None, &|b2| {
        b2.name_register("zzz").expect("a name")
    });
    // A already holds a name, but the witness is judged first.
    assert_eq!(code(world.apply(22, &one)), Some("witness_members"));
    world
        .send(22, a_addr, 7, &[(0, &m0), (2, &m2)], &|b2| {
            b2.transfer(&[(b_addr, Amount::new(1))]).expect("transfer")
        })
        .expect("a payment by two of three");
    world.check_counters();

    // 13. NAME_CLAIM by a fresh claimant of A's name "alice": A is a multisig holder of nonce 7
    //     now, the claim carries two members' signatures; the name, the nonces and the record move.
    let claimant = secret();
    let claimant_addr = address_of(&claimant);
    world.fund(claimant_addr, 2_000 * ONE_ROOT);
    let holder_nonce = world.ledger.account(&a_addr).unwrap().nonce();
    assert_eq!(holder_nonce, 7);
    world
        .send(23, claimant_addr, 1, &[(0, &claimant)], &|b2| {
            let authorization = b2
                .authorize_name_claim(
                    "alice",
                    a_addr,
                    holder_nonce,
                    100,
                    &[
                        MemberKey {
                            member: 0,
                            secret: &m0,
                        },
                        MemberKey {
                            member: 1,
                            secret: &m1,
                        },
                    ],
                )
                .expect("authorization");
            b2.name_claim("alice", a_addr, holder_nonce, 100, authorization)
                .expect("a claim")
        })
        .expect("claim");
    let record = world.ledger.names().get(&alice).unwrap();
    assert_eq!(record.holder, claimant_addr);
    assert_eq!((record.transfer_count, record.last_claim_at), (1, 23));
    assert_eq!(world.ledger.account(&a_addr).unwrap().name(), None);
    assert_eq!(
        world.ledger.account(&a_addr).unwrap().nonce(),
        holder_nonce + 1
    );
    assert_eq!(
        world.ledger.account(&claimant_addr).unwrap().name(),
        Some(&alice)
    );
    assert_eq!(world.ledger.account(&claimant_addr).unwrap().nonce(), 1);
    world.check_counters();
}

/// The witness is judged before the operation: the signers a record asks for are exactly those
/// present, whatever the operation says, and only then does the operation's own rule speak.
#[test]
fn the_witness_is_judged_before_the_operation_and_the_operation_before_the_base() {
    let mut world = World::new();
    let (a, s) = (secret(), secret());
    let a_addr = address_of(&a);
    world.fund(a_addr, 2_000 * ONE_ROOT);
    world
        .send(2, a_addr, 1, &[(0, &a)], &|b| {
            b.transfer(&[(Address::from_bytes([9; 32]), Amount::new(1))])
                .expect("transfer")
        })
        .expect("first");
    world
        .send(3, a_addr, 2, &[(0, &a)], &|b| {
            b.second_key_register(b.prove(KeyRole::Second, &s).expect("proof"))
                .expect("second key")
        })
        .expect("second key");
    let snapshot = world.ledger.clone();

    // Only member 0 signs a record of two: witness_members, although the burn is below the
    // minimum (stage 3), the fee is 0 for a burn and the nonce is right.
    let short = world.make(4, a_addr, 3, &[(0, &a)], Some(0), &|b| {
        b.burn(Amount::new(1)).expect("a burn")
    });
    assert_eq!(code(world.apply(4, &short)), Some("witness_members"));
    // Member 1 alone is not the record either.
    let wrong = world.make(4, a_addr, 3, &[(1, &s)], Some(0), &|b| {
        b.burn(Amount::new(1)).expect("a burn")
    });
    assert_eq!(code(world.apply(4, &wrong)), Some("witness_members"));
    // Both sign: the operation's rule speaks (stage 3) before the nonce (stage 4).
    let both_low_nonce = world.make(4, a_addr, 9, &[(0, &a), (1, &s)], Some(0), &|b| {
        b.burn(Amount::new(1)).expect("a burn")
    });
    assert_eq!(
        code(world.apply(4, &both_low_nonce)),
        Some("burn_below_minimum")
    );
    // The right operation and a wrong nonce: bad_nonce (stage 4).
    let wrong_nonce = world.make(4, a_addr, 9, &[(0, &a), (1, &s)], Some(0), &|b| {
        b.burn(Amount::new(BURN_MINIMUM)).expect("a burn")
    });
    assert_eq!(code(world.apply(4, &wrong_nonce)), Some("bad_nonce"));
    // A refusal changes nothing.
    assert_eq!(world.ledger, snapshot);
}

/// The base rules in their order through the driver: the fee against the floor before the nonce,
/// the nonce before the balance, and a fee near 2^128 is refused for the balance with no overflow
/// in the burn product (the product is not computed for a transaction that is not applied).
#[test]
fn the_base_rules_through_the_driver_and_fees_near_two_to_the_128() {
    let mut world = World::new();
    let a = secret();
    let a_addr = address_of(&a);
    world.fund(a_addr, 10 * ONE_ROOT);
    world
        .send(2, a_addr, 1, &[(0, &a)], &|b| {
            b.transfer(&[(Address::from_bytes([9; 32]), Amount::new(1))])
                .expect("transfer")
        })
        .expect("first");
    let snapshot = world.ledger.clone();
    let transfer = |b: &Builder<'_>| {
        b.transfer(&[(Address::from_bytes([9; 32]), Amount::new(1))])
            .expect("transfer")
    };
    let floor = fee_floor(
        &world.ctx(3),
        &world.make(3, a_addr, 2, &[(0, &a)], Some(0), &transfer),
    )
    .expect("a floor");
    assert!(floor > 0 && floor.is_multiple_of(MIN_FEE));

    // One below the floor with a wrong nonce: fee_too_low first.
    let tx = world.make(3, a_addr, 5, &[(0, &a)], Some(floor - 1), &transfer);
    assert_eq!(code(world.apply(3, &tx)), Some("fee_too_low"));
    // The floor with a wrong nonce and too little money: bad_nonce first.
    let tx = world.make(3, a_addr, 5, &[(0, &a)], Some(u128::MAX - 1), &transfer);
    assert_eq!(code(world.apply(3, &tx)), Some("bad_nonce"));
    // The right nonce and a fee of 2^128 - 2: the transfer's sum plus the fee still fits (the
    // decoder checked it), the balance does not cover it.
    let tx = world.make(3, a_addr, 2, &[(0, &a)], Some(u128::MAX - 1), &transfer);
    assert_eq!(code(world.apply(3, &tx)), Some("insufficient_balance"));
    // A burn with the largest fee: the sum with the amount does not fit u128.
    let tx = world.make(3, a_addr, 2, &[(0, &a)], Some(u128::MAX), &|b| {
        b.burn(Amount::new(BURN_MINIMUM)).expect("a burn")
    });
    assert_eq!(code(world.apply(3, &tx)), Some("amount_overflow"));
    assert_eq!(world.ledger, snapshot);
    world.check_counters();
}

/// Heights: the genesis block takes fee 0 only, and an operation of the genesis group that needs
/// no balance is judged with a fee of 0.
#[test]
fn at_height_one_the_fee_is_zero_and_the_first_transaction_needs_no_credit() {
    let mut world = World::new();
    let a = secret();
    let a_addr = address_of(&a);
    // No credit at all: a name registration with fee 0 at height 1 creates the account.
    let tx = world.make(1, a_addr, 1, &[(0, &a)], Some(1), &|b| {
        b.name_register("alice").expect("a name")
    });
    assert_eq!(code(world.apply(1, &tx)), Some("genesis_fee"));
    assert!(world.ledger.account(&a_addr).is_none());
    let tx = world.make(1, a_addr, 1, &[(0, &a)], None, &|b| {
        b.name_register("alice").expect("a name")
    });
    assert_eq!(tx.unsigned().fee, 0);
    world.apply(1, &tx).expect("a genesis name");
    let account = world.ledger.account(&a_addr).expect("account");
    assert_eq!((account.nonce(), account.balance(ROOT).units()), (1, 0));
}

/// The first transaction of an account may be a key operation: the carried key is bound first and
/// the operation then reads it as the account key (`operations.md`, sections 7.2, 7.3, 7.8, 7.10).
#[test]
fn a_first_transaction_may_rotate_convert_or_register_and_reads_the_carried_key() {
    let mut world = World::new();
    let (k0, k1) = (secret(), secret());
    let (m0, m1) = (secret(), secret());
    let (c, n) = (secret(), secret());
    let who = [secret(), secret(), secret(), secret()];
    let addr: Vec<Address> = who.iter().map(address_of).collect();
    for a in &addr {
        world.fund(*a, 2_000 * ONE_ROOT);
    }
    let _ = (&k0, &k1);

    // A second key equal to the carried key is key_equals_account_key (SK-3), and nothing moves.
    let snapshot = world.ledger.clone();
    assert_eq!(
        code(world.send(2, addr[0], 1, &[(0, &who[0])], &|b| {
            b.second_key_register(b.prove(KeyRole::Second, &who[0]).expect("proof"))
                .expect("second key")
        })),
        Some("key_equals_account_key")
    );
    // A consensus key, then a node key, equal to the carried key: key_in_use (VR-6).
    for (role_c, role_n) in [(&who[0], &n), (&c, &who[0])] {
        assert_eq!(
            code(world.send(2, addr[0], 1, &[(0, &who[0])], &|b| {
                b.validator_register(
                    Some("zebra"),
                    b.prove(KeyRole::Consensus, role_c).expect("proof"),
                    b.prove(KeyRole::Node, role_n).expect("proof"),
                )
                .expect("registration")
            })),
            Some("key_in_use")
        );
    }
    // A member equal to the carried key: key_equals_account_key (MS-1).
    assert_eq!(
        code(world.send(2, addr[0], 1, &[(0, &who[0])], &|b| {
            b.multisig_register(1, &[public_key_of(&who[0]), public_key_of(&m1)])
                .expect("members")
        })),
        Some("key_equals_account_key")
    );
    assert_eq!(world.ledger, snapshot);

    // A rotation of the account key as the first transaction: the carried key leaves the index
    // (it had no proof), the new key arrives as the account key with a proven membership.
    world
        .send(3, addr[1], 1, &[(0, &who[1])], &|b| {
            b.key_rotate(
                RotateTarget::Account,
                b.prove(KeyRole::Account, &k1).expect("proof"),
            )
            .expect("rotation")
        })
        .expect("first-transaction rotation");
    assert_eq!(
        world.ledger.account(&addr[1]).unwrap().auth(),
        &AuthRecord::Key(public_key_of(&k1))
    );
    assert!(no_membership(&world, &who[1]));
    assert!(has(&world, &k1, MembershipRole::Account, addr[1]));
    assert!(has(&world, &k1, MembershipRole::Proven, addr[1]));
    // The next transaction is signed by the new key.
    world
        .send(4, addr[1], 2, &[(0, &k1)], &|b| {
            b.transfer(&[(addr[0], Amount::new(1))]).expect("transfer")
        })
        .expect("signed by the rotated-in key");

    // A multisig registration as the first transaction: the carried key is bound and then
    // converted away, the members arrive.
    world
        .send(5, addr[2], 1, &[(0, &who[2])], &|b| {
            b.multisig_register(2, &[public_key_of(&m0), public_key_of(&m1)])
                .expect("members")
        })
        .expect("first-transaction multisig");
    assert!(no_membership(&world, &who[2]));
    assert!(has(&world, &m0, MembershipRole::Member, addr[2]));
    assert!(has(&world, &m1, MembershipRole::Member, addr[2]));
    assert!(matches!(
        world.ledger.account(&addr[2]).unwrap().auth(),
        AuthRecord::Multisig { threshold: 2, .. }
    ));
    // A second account may name the same member keys.
    world
        .send(6, addr[3], 1, &[(0, &who[3])], &|b| {
            b.multisig_register(2, &[public_key_of(&m0), public_key_of(&m1)])
                .expect("members")
        })
        .expect("the same members for another account");
    assert!(has(&world, &m0, MembershipRole::Member, addr[3]));
    assert!(has(&world, &m0, MembershipRole::Member, addr[2]));
    world.check_counters();
}

/// A claim whose claimant is the holder: the holder's key is on record, so the carried key of the
/// claim's nonce 1 is `key_in_use` (stage 4), and nothing moves.
#[test]
fn a_claimant_that_is_the_holder_is_refused() {
    let mut world = World::new();
    let a = secret();
    let a_addr = address_of(&a);
    world.fund(a_addr, 2_000 * ONE_ROOT);
    world
        .send(2, a_addr, 1, &[(0, &a)], &|b| {
            b.name_register("alice").expect("a name")
        })
        .expect("name");
    let snapshot = world.ledger.clone();
    let tx = world.make(3, a_addr, 1, &[(0, &a)], None, &|b| {
        let authorization = b
            .authorize_name_claim(
                "alice",
                a_addr,
                1,
                100,
                &[MemberKey {
                    member: 0,
                    secret: &a,
                }],
            )
            .expect("authorization");
        b.name_claim("alice", a_addr, 1, 100, authorization)
            .expect("a claim")
    });
    assert_eq!(code(world.apply(3, &tx)), Some("key_in_use"));
    assert_eq!(world.ledger, snapshot);
}
