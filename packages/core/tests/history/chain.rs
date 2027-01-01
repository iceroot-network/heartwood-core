//! Disposable 53-seat chain. Each call advances the slot clock by eight seconds.
//! The live processor checks every block before its bytes leave the fixture.

use std::collections::BTreeMap;

use crate::common::{Actor, BURN_MINIMUM, LATE, Net, SECONDARY, TIERS, entry};
use heartwood_blockchain::chain_state::{params_for_next, round_rules};
use heartwood_blockchain::processor::header_fields::expected_set_hash;
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, economics_hash, encode_block, header_id, summarise_body,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{Operation, ResignKind, RotateTarget};
use heartwood_crypto::transactions::{MemberKey, Transaction, UnsignedTransaction, public_key_of};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, Amount, AnySecretKey, Hrp, KeyRole, SigningTag};
use heartwood_state::State;
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::finality::recovery::Crossing;
use heartwood_state::round_state::RewardRules;

const SEATS: u8 = 53;
const ENTRANT: &str = "extraseat";
pub const BATCH_HEIGHT: u32 = 211;
pub const HANDOVER: u32 = 213;
const LIVE_ROTATION: u32 = 223;
const KEY_ACTIVE: u32 = 266;
type Tx = Transaction<Operation>;

/// Wide vote limits let a single vote change the whole set. All keys are local
/// test keys, including those used for the genesis ceremony.
pub fn milestones() -> Milestones {
    Milestones::load(&settings(), Hrp::Tice).unwrap()
}

fn settings() -> String {
    format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": 8,
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 106,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 0,
            "validatorRegistration": 8000000, "secondKeyRegister": 99, "keyRotate": 99,
            "multiSignature": 16, "vote": 98, "nameRegister": 4000000,
            "nameClaim": 4000000, "shareDeclare": 800000}},
        "names.listVersion": 1, "multisig.maxKeys": 5, "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "vote": {{"minEntries": 1, "maxEntries": 53, "maxBasisPointsPerValidator": 10000,
        "maxContentBytes": 1280}},
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true,
        "finality.electionCheckRounds": 3, "finality.jailElectionChecks": 68,
        "finality.inactivityRounds": 24,
        "donations": [{{"address": "{}", "basisPoints": 500}}]}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
    )
}

/// Use the reward and election transitions with a disposable ceremony.
/// All other values stay local to the signed 53-seat fixture.
#[cfg(feature = "history-soak")]
pub fn historical() -> Milestones {
    use heartwood_crypto::managers::config::{ELECTION_MILESTONE_HEIGHT, election_milestone};
    use serde_json::{Value, json};

    let mut config: Value = serde_json::from_str(&settings()).unwrap();
    let entries = config["milestones"].as_array_mut().unwrap();
    let first = entries[0].as_object_mut().unwrap();
    first.insert("reward.tiers".into(), json!(["0", "0", "0", "0", "0"]));
    first.insert("reward.secondary".into(), json!("0"));
    first.insert("finality.electionCheckRounds".into(), json!(24));
    first.insert("finality.jailElectionChecks".into(), json!(8));
    first.remove("finality.inactivityRounds").unwrap();
    entries.push(json!({"height": 32437,
        "reward.tiers": TIERS.map(|n| n.to_string()),
        "reward.secondary": "1800000000000000000"}));
    let height = ELECTION_MILESTONE_HEIGHT.unwrap();
    assert_eq!(height, 36_000);
    entries.push(election_milestone(height));
    Milestones::load(&config.to_string(), Hrp::Tice).unwrap()
}

pub fn network() -> Net {
    Net::with_milestones(SEATS, 7, milestones())
}

fn key() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().unwrap())
}

pub struct Chain<'a> {
    pub state: State,
    net: &'a Net,
    last_own: BTreeMap<Address, u32>,
    rotated: Actor,
    consensus: AnySecretKey,
    replacement: AnySecretKey,
    second: AnySecretKey,
    new_second: AnySecretKey,
    members: [AnySecretKey; 5],
    batch: BTreeMap<Address, AnySecretKey>,
}

impl<'a> Chain<'a> {
    pub fn new(net: &'a Net) -> Self {
        let state = net.genesis_state();
        assert_eq!(state.round().seated().len(), usize::from(SEATS));
        Self {
            state,
            net,
            last_own: BTreeMap::new(),
            rotated: Actor {
                address: net.others[0].address,
                secret: key(),
            },
            consensus: key(),
            replacement: key(),
            second: key(),
            new_second: key(),
            members: std::array::from_fn(|_| key()),
            batch: BTreeMap::new(),
        }
    }

    /// Rotate continuing validators at the same opener that seats the entrant.
    /// The leaving validator (index zero) stays resigned in these runs.
    pub fn with_batch(mut self, count: usize) -> Self {
        assert!(count > 0 && count < self.net.validators.len());
        self.batch = self.net.validators[1..=count]
            .iter()
            .map(|v| (v.account.address, key()))
            .collect();
        self
    }

    /// Live, root-consistent block signed by its scheduled producer. The
    /// entrant tries to use the account key it retired in block 4.
    pub fn invalid_block(&self, authority: bool) -> Vec<u8> {
        assert_eq!(self.state.height(), 4);
        let retired = &self.net.others[0];
        let bad = if authority {
            self.update(retired, KeyRole::Consensus, &self.consensus)
        } else {
            self.net.signed(&self.state, retired, &|b| {
                b.transfer(&[(self.net.others[3].address, Amount::new(1))])
                    .unwrap()
            })
        };
        self.forge(&[bad])
    }

    /// Try the old consensus key at the entrant's first assignment after replacement.
    pub fn retired_signature(
        &self,
        block: &heartwood_crypto::blocks::Block<'_>,
    ) -> Option<Vec<u8>> {
        if !(KEY_ACTIVE..KEY_ACTIVE + u32::from(SEATS)).contains(&block.header.height)
            || block.header.producer != *self.rotated.address.as_bytes()
        {
            return None;
        }
        let signature = sign(
            &self.consensus,
            &self
                .net
                .chain_scope
                .message(SigningTag::Block, block.id.as_bytes()),
        )
        .unwrap();
        Some(
            encode_block(
                &block.header,
                &BlockWitness::Signature(signature),
                &block.transactions,
            )
            .unwrap(),
        )
    }

    fn accept(&mut self, rows: &[Tx]) -> Vec<u8> {
        self.accepted(rows).0
    }

    fn accepted(&mut self, rows: &[Tx]) -> (Vec<u8>, heartwood_blockchain::Processed) {
        let height = self.state.height() + 1;
        let bytes = self.forge(rows);
        let result = self
            .net
            .process(&mut self.state, bytes.clone(), LATE)
            .unwrap_or_else(|e| panic!("full reference at height {height}: {e}"));
        let producer = Address::from_bytes(result.block.block.producer);
        self.last_own.insert(producer, height);
        (bytes, result)
    }

    /// A registration and vote just before the scheduled election step. Round
    /// 681 is a check under the new rules only. Include real payments on both
    /// sides of the rule changes and in the full tail.
    #[cfg(feature = "history-soak")]
    pub fn historical_record(&mut self) -> (Vec<u8>, heartwood_blockchain::Processed) {
        let height = self.state.height() + 1;
        let rows = match height {
            35_998 => self.transactions(2),
            35_999 => self.transactions(3),
            36_000 => self.transactions(4),
            36_001 => self.transactions(LIVE_ROTATION),
            36_002 => self.transactions(12),
            32_436..=32_439 | 36_040..=36_042 => self.transactions(20),
            _ if height.is_multiple_of(100) => self.transactions(20),
            _ => vec![],
        };
        self.accepted(&rows)
    }

    pub fn next(&mut self) -> Vec<u8> {
        let height = self.state.height().checked_add(1).unwrap();
        let bytes = self.accept(&self.transactions(height));
        let entrant = self.rotated.address;
        match height {
            107 => {
                let pending = self.state.rules().unwrap().set_change().pending.unwrap();
                assert_eq!(pending.entering, entrant);
                assert_eq!(pending.election_height, height);
            }
            LIVE_ROTATION | KEY_ACTIVE => {
                assert!(self.state.set_sequence() >= 1);
                assert!(self.state.round().seated().contains(&entrant));
                let record = self.state.ledger().validators().get(&entrant).unwrap();
                let (since, signer) = if height == LIVE_ROTATION {
                    (5, &self.consensus)
                } else {
                    (LIVE_ROTATION, &self.replacement)
                };
                assert_eq!(record.keys.consensus.since, since);
                assert_eq!(record.keys.consensus.key, public_key_of(signer));
            }
            265 => assert!((213..KEY_ACTIVE).contains(&self.last_own[&entrant])),
            318 => assert!(self.last_own[&entrant] >= KEY_ACTIVE),
            _ => {}
        }
        bytes
    }

    /// The first signed transfer binds an account key that has to survive
    /// sealing for the later second-key registration.
    fn transactions(&self, height: u32) -> Vec<Tx> {
        let net = self.net;
        let state = &self.state;
        let other = &net.others;
        match height {
            9 => return self.spends([3, 4]),
            37 => return Vec::new(),
            _ => {}
        }
        let mut txs = vec![net.transfer(state, 2, other[3].address, 1_000)];
        match height {
            2 => {
                let initial = key();
                let node = key();
                txs.push(net.signed(state, &other[0], &|b| {
                    b.validator_register(
                        Some(ENTRANT),
                        b.prove(KeyRole::Consensus, &initial).unwrap(),
                        b.prove(KeyRole::Node, &node).unwrap(),
                    )
                    .unwrap()
                }));
                txs.push(net.transfer(state, 4, other[3].address, 1));
            }
            3 => txs.push(net.signed(state, &other[1], &|b| b.vote(&[(ENTRANT, 10_000)]).unwrap())),
            4 => txs.push(net.signed(state, &other[0], &|b| {
                b.key_rotate(
                    RotateTarget::Account,
                    b.prove(KeyRole::Account, &self.rotated.secret).unwrap(),
                )
                .unwrap()
            })),
            5 => txs.push(self.update(&self.rotated, KeyRole::Consensus, &self.consensus)),
            6 => txs.push(net.signed(state, &other[4], &|b| {
                b.second_key_register(b.prove(KeyRole::Second, &self.second).unwrap())
                    .unwrap()
            })),
            7 => txs.push(self.joint(4, &[&other[4].secret, &self.second], |b| {
                b.key_rotate(
                    RotateTarget::Second,
                    b.prove(KeyRole::Second, &self.new_second).unwrap(),
                )
                .unwrap()
            })),
            8 => {
                let keys = self.members.each_ref().map(public_key_of);
                for owner in &other[5..=6] {
                    txs.push(net.signed(state, owner, &|b| b.multisig_register(3, &keys).unwrap()));
                }
            }
            11 => txs.push(self.update(&self.rotated, KeyRole::Node, &key())),
            12 | 119 if height == 12 || self.batch.is_empty() => {
                let kind = if height == 12 {
                    ResignKind::Temporary
                } else {
                    ResignKind::Revoke
                };
                txs.push(net.signed(state, &net.validators[0].account, &|b| {
                    b.validator_resign(kind).unwrap()
                }));
            }
            13 => txs.push(self.joint(4, &[&other[4].secret, &self.new_second], |b| {
                b.transfer(&[(other[3].address, Amount::new(7))]).unwrap()
            })),
            14 => {
                let keys = self.members.each_ref();
                txs.push(self.joint(5, &keys[..3], |b| {
                    b.multisig_register(4, &keys.map(public_key_of)).unwrap()
                }));
            }
            15 => txs.push(net.signed(state, &other[1], &|b| b.name_register("otterbay").unwrap())),
            16 => txs.push(self.claim(&other[1].secret)),
            17 => txs.push(net.signed(state, &other[1], &|b| {
                b.burn(Amount::new(BURN_MINIMUM)).unwrap()
            })),
            18 => txs.push(net.signed(state, &self.rotated, &|b| {
                b.share_declare(500, 1, other[3].address).unwrap()
            })),
            BATCH_HEIGHT => {
                for (account, key) in &self.batch {
                    let validator = net.validator_of(account);
                    txs.push(self.update(&validator.account, KeyRole::Consensus, key));
                }
            }
            LIVE_ROTATION => {
                txs.push(self.update(&self.rotated, KeyRole::Consensus, &self.replacement))
            }
            _ => {}
        }
        txs
    }

    fn claim(&self, signer: &AnySecretKey) -> Tx {
        let holder = self.net.others[1].address;
        let nonce = self.state.ledger().account(&holder).unwrap().nonce();
        self.net.signed(&self.state, &self.net.others[3], &|b| {
            let auth = b
                .authorize_name_claim(
                    "otterbay",
                    holder,
                    nonce,
                    32,
                    &[MemberKey {
                        member: 0,
                        secret: signer,
                    }],
                )
                .unwrap();
            b.name_claim("otterbay", holder, nonce, 32, auth).unwrap()
        })
    }

    pub fn wrong_holder(&self) -> Vec<u8> {
        assert_eq!(self.state.height(), 15);
        self.forge(&[self.claim(&self.net.others[3].secret)])
    }

    fn update(&self, sender: &Actor, role: KeyRole, fresh: &AnySecretKey) -> Tx {
        self.net.signed(&self.state, sender, &|b| {
            b.validator_update(role, b.prove(role, fresh).unwrap())
                .unwrap()
        })
    }

    fn spends(&self, counts: [usize; 2]) -> Vec<Tx> {
        let members = self.members.each_ref();
        [5, 6]
            .into_iter()
            .zip(counts)
            .map(|(owner, count)| {
                self.joint(owner, &members[..count], |b| {
                    b.transfer(&[(self.net.others[3].address, Amount::new(42))])
                        .unwrap()
                })
            })
            .collect()
    }

    fn joint(
        &self,
        owner: usize,
        keys: &[&AnySecretKey],
        body: impl FnOnce(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> Tx {
        let address = self.net.others[owner].address;
        let nonce = self
            .state
            .ledger()
            .account(&address)
            .unwrap()
            .nonce()
            .checked_add(1)
            .unwrap();
        // Overpay so that either signature count satisfies the same fee.
        let b = Builder::new(
            address,
            nonce,
            Amount::new(1_000_000_000_000_000_000),
            &self.net.chain_scope,
            &self.net.tx_rules,
        );
        let members: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, &secret)| MemberKey {
                member: u8::try_from(i).unwrap(),
                secret,
            })
            .collect();
        b.sign(&body(&b), &members).unwrap()
    }

    fn forge(&self, txs: &[Tx]) -> Vec<u8> {
        self.forge_on(&self.state, &self.last_own, txs)
    }

    fn forge_on(&self, state: &State, last: &BTreeMap<Address, u32>, txs: &[Tx]) -> Vec<u8> {
        let net = self.net;
        let slot = state.height();
        let height = slot.checked_add(1).unwrap();
        let timestamp = slot.checked_mul(u32::from(net.block_time())).unwrap();
        let rules = round_rules(&net.milestones, height).unwrap();
        let params = params_for_next(&net.milestones, &rules, state, timestamp).unwrap();
        let number = rules.round_of_block(height, slot).unwrap();
        let opening;
        let round = if number > state.round().number() {
            opening = state
                .plan_opening_at(&rules, &Crossing::none(), number, params)
                .unwrap()
                .0;
            &opening
        } else {
            state.round()
        };
        let producer = *round.scheduled_in(rules.scheme(), u64::from(slot)).unwrap();
        let reward = RewardRules::from_params_in(&rules, params)
            .unwrap()
            .tier_amount(round.rank_of(&producer).unwrap())
            .unwrap();
        let fees: Vec<_> = txs.iter().map(|t| Amount::new(t.unsigned().fee)).collect();
        let economics = block_economics(
            &EconomicsRules::from_params(params).unwrap(),
            producer,
            reward,
            &fees,
        )
        .unwrap();
        let summary = summarise_body(&txs.iter().map(entry).collect::<Vec<_>>()).unwrap();
        let mut header = BlockHeader {
            version: 1,
            timestamp,
            height,
            previous_block: *state.tip().id.as_bytes(),
            number_of_transactions: summary.count,
            total_fee: fees.iter().map(|f| f.units()).sum(),
            reward: reward.units(),
            payload_length: summary.payload_length,
            payload_root: summary.payload_root,
            witness_root: summary.witness_root,
            economics_hash: economics_hash(&economics.results()).unwrap(),
            producer: *producer.as_bytes(),
            max_height_previously_forged: last.get(&producer).copied().unwrap_or(0),
            max_height_prevoted: state
                .expected_prevoted_at(&rules, &Crossing::none(), number, params)
                .unwrap()
                .unwrap(),
            validator_set_hash: [0; 32],
        };
        let chain = &net.chain_scope.chain;
        header.validator_set_hash = expected_set_hash(
            state,
            &rules,
            params,
            (chain.chain_id, &chain.genesis_hash),
            &header,
        )
        .unwrap();
        let signer = if height >= HANDOVER
            && let Some(key) = self.batch.get(&producer)
        {
            key
        } else if producer != self.rotated.address {
            &net.validator_of(&producer).consensus
        } else if height >= KEY_ACTIVE {
            &self.replacement
        } else {
            &self.consensus
        };
        let id = header_id(&header).unwrap();
        let signature = sign(
            signer,
            &net.chain_scope.message(SigningTag::Block, id.as_bytes()),
        )
        .unwrap();
        let bodies: Vec<_> = txs.iter().map(Transaction::bytes).collect();
        encode_block(&header, &BlockWitness::Signature(signature), &bodies).unwrap()
    }
}

#[test]
fn historical_evidence_preserves_both_signed_headers() {
    use crate::{codec, decode};
    use heartwood_crypto::transactions::builders::evidence_transaction;
    use heartwood_state::finality::penalties::{Evidence, SignedHeader};

    let net = network();
    let mut chain = Chain::new(&net);
    let second = chain.forge(&[]);
    let first = chain.next();
    let build = || {
        let mut stage = crate::stage(&net);
        crate::push(
            &mut stage,
            &net,
            &[],
            &codec::simulate(&decode(&first), &net.tx_rules),
            true,
        )
        .unwrap();
        stage
    };
    let signed = |b: &[u8]| {
        let block = decode(b);
        SignedHeader::new(&block.header, &block.witness).unwrap()
    };
    let object = Evidence::new(signed(&first), signed(&second)).unwrap();
    let tx = evidence_transaction(&object.encode(), &net.tx_rules).unwrap();
    let bytes = chain.forge(&[tx]);
    net.process(&mut chain.state, bytes.clone(), LATE).unwrap();
    let mixed = codec::simulate(&decode(&bytes), &net.tx_rules);
    assert_eq!(mixed.len(), bytes.len() + 31);
    let mut bad = mixed.clone();
    *bad.last_mut().unwrap() ^= 1;
    let mut stage = build();
    let previous = vec![first.clone()];
    assert!(crate::push(&mut stage, &net, &previous, &bad, true).is_err());
    assert!(crate::push(&mut stage, &net, &previous, &mixed, true).is_err());
    let mut stage = build();
    crate::push(&mut stage, &net, &previous, &mixed, true).unwrap();
    assert_eq!(stage.state(), &chain.state);
}

#[test]
fn retired_keys_and_wrong_holder_are_refused() {
    use crate::{codec, decode};
    let net = network();
    let mut chain = Chain::new(&net);
    let mut prior: Vec<Vec<u8>> = Vec::new();
    let mut retired = false;
    for h in 2..=318 {
        let check = |bytes: &[u8]| {
            let mut stage = crate::stage(&net);
            for (i, b) in prior.iter().enumerate() {
                crate::push(&mut stage, &net, &prior[..i], b, true).unwrap();
            }
            let mixed = codec::simulate(&decode(bytes), &net.tx_rules);
            assert!(crate::push(&mut stage, &net, &prior, &mixed, true).is_err());
        };
        if h == 5 {
            // A removed payment signature is outside the historical verifier's scope.
            check(&chain.invalid_block(true));
        }
        if h == 16 {
            check(&chain.wrong_holder());
        }
        let bytes = chain.next();
        let block = decode(&bytes);
        if let Some(bad) = chain.retired_signature(&block) {
            check(&bad);
            retired = true;
        }
        prior.push(codec::simulate(&block, &net.tx_rules));
    }
    assert!(retired);
}

impl Chain<'_> {
    /// A block generated under the original limits, including a real 4 MiB
    /// payload made of 150 five-of-five spends. Use repeated recipients to
    /// keep the state small without skipping credits or transfer effects.
    pub fn stress_record(&mut self, burst: bool) -> (Vec<u8>, heartwood_blockchain::Processed) {
        if !burst {
            return self.accepted(&[]);
        }
        let height = self.state.height() + 1;
        let net = self.net;
        let account = &net.others[5];
        let rows = match height {
            2 => vec![net.signed(&self.state, account, &|b| {
                b.multisig_register(5, &self.members.each_ref().map(public_key_of))
                    .unwrap()
            })],
            h if h.is_multiple_of(8) => {
                let large = h.is_multiple_of(48);
                let owner = if large { account } else { &net.others[2] };
                let nonce = self.state.ledger().account(&owner.address).unwrap().nonce();
                let keys = if large {
                    self.members.as_slice()
                } else {
                    std::slice::from_ref(&owner.secret)
                };
                let keys: Vec<_> = keys
                    .iter()
                    .enumerate()
                    .map(|(index, secret)| MemberKey {
                        member: u8::try_from(index).unwrap(),
                        secret,
                    })
                    .collect();
                let mut left = 4_194_304usize;
                let mut batch = Vec::new();
                for i in 0..150usize {
                    let builder = Builder::new(
                        owner.address,
                        nonce + u64::try_from(i + 1).unwrap(),
                        Amount::new(2_000_000_000_000_000_000),
                        &net.chain_scope,
                        &net.tx_rules,
                    );
                    // Split each remaining budget evenly. 64 prefix, 34
                    // transfer, 1 count, 5 witness entries. Fill the last
                    // partial output with an ASCII memo before signing.
                    let (n, rem) = if large {
                        let body = left / (150 - i) - (64 + 34 + 1 + 5 * crate::codec::ENTRY);
                        (body / 48, body % 48)
                    } else {
                        (1, 0)
                    };
                    let builder = builder.with_memo(&"x".repeat(rem)).unwrap();
                    let outputs = vec![(net.others[3].address, Amount::new(1)); n];
                    let tx = builder
                        .sign(&builder.transfer(&outputs).unwrap(), &keys)
                        .unwrap();
                    left -= tx.len();
                    batch.push(tx);
                }
                assert_eq!(left == 0, large);
                batch
            }
            h if h.is_multiple_of(2) => {
                vec![net.transfer(&self.state, 2, net.others[3].address, 1)]
            }
            _ => vec![],
        };
        self.accepted(&rows)
    }
}
