//! The trusted point of a genesis block, derived from the block alone: the stored development
//! genesis of 53 validators, and a genesis made by the production genesis builder from requests
//! made by the production transaction builder and signed by the production signer, in which one
//! validator registers a name before its registration and one converts its account to a multisig
//! account before it. Every block here is a legal genesis block; a refused one is a legal genesis
//! block judged against another network's pinned hash, or with fewer seats than it registers.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use heartwood_crypto::blocks::validator_set_hash;
use heartwood_crypto::genesis::devnet::{self, DevnetSeeds};
use heartwood_crypto::genesis::distribution::{ceremony_id_of, ceremony_scope};
use heartwood_crypto::genesis::{
    DistributionLine, DistributionSpec, GenesisInputs, GenesisOutput, GenesisProfile,
    SignedRegistration, SignedTransaction, build,
};
use heartwood_crypto::transactions::TxRules;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::signer::MemberKey;
use heartwood_crypto::{Milestones, Network};
use heartwood_finality::Params;
use heartwood_finality::proof::verify::ProofParams;
use heartwood_finality::proof::{Record, RefusalCode, TrustedPoint, TrustedSeat};
use heartwood_primitives::mldsa::{MlDsaSeed, selftest};
use heartwood_primitives::{
    Address, Amount, AnyPublicKey, AnySecretKey, ChainIdentity, Hrp, KeyId, KeyRole, hex,
};
use zeroize::Zeroizing;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn read(path: &str) -> String {
    let path = format!("{ROOT}/{path}");
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn params(seats: u8) -> ProofParams {
    ProofParams {
        finality: if seats == 53 {
            Params::iceroot()
        } else {
            Params::scaled(seats)
        },
        block_time: 8,
    }
}

fn key_of(seed: &[u8; 32]) -> AnyPublicKey {
    MlDsaSeed::from_bytes(Zeroizing::new(*seed)).public_key()
}

fn address_of(key: &AnyPublicKey) -> Address {
    Address::from_public_key(key)
}

fn seeds() -> DevnetSeeds {
    DevnetSeeds::parse(&read("tools/devnet-fixtures/devnet-seeds.json")).expect("the fixture")
}

/// The stored development genesis of 53 validators: its block and its hash.
fn stored(name: &str) -> (Vec<u8>, [u8; 32]) {
    let vector: serde_json::Value =
        serde_json::from_str(&read(&format!("vectors/id/genesis/{name}.json"))).expect("JSON");
    let block = hex::decode(vector["block"].as_str().expect("the block")).expect("hex");
    let hash =
        hex::decode_array::<32>(vector["genesis_hash"].as_str().expect("the hash")).expect("hex");
    (block, hash)
}

fn chain(genesis_hash: [u8; 32]) -> ChainIdentity {
    ChainIdentity {
        chain_id: 27_668,
        genesis_hash,
        hrp: Hrp::Tice,
    }
}

/// What every genesis point holds, with the seats `seats` (each its account, consensus key and
/// record).
fn expected(chain: &ChainIdentity, mut seats: Vec<TrustedSeat>) -> TrustedPoint {
    seats.sort_by_key(|s| s.account);
    let table: Vec<(Address, KeyId)> = seats.iter().map(|s| (s.account, s.consensus_key)).collect();
    TrustedPoint {
        chain_id: chain.chain_id,
        genesis_hash: chain.genesis_hash,
        height: 1,
        round: 1,
        block_id: heartwood_crypto::blocks::BlockId::from_bytes(chain.genesis_hash),
        set_hash: validator_set_hash(chain.chain_id, &chain.genesis_hash, 0, &table),
        sequence: 0,
        records_from: 1,
        seats,
        pending: vec![],
        election: None,
    }
}

#[test]
fn the_genesis_point_is_derived_from_the_stored_genesis_block() {
    let (block, hash) = stored("devnet-53");
    let chain = chain(hash);
    let point = TrustedPoint::genesis(&block, &chain, &params(53)).expect("a genesis point");
    // the seats from the fixture's seeds, not from the block: each account key signs its
    // registration (nonce 1) and is its record
    let seats = seeds()
        .validators
        .iter()
        .take(53)
        .map(|v| {
            let account = key_of(&v.account);
            TrustedSeat {
                account: address_of(&account),
                consensus_key: key_of(&v.consensus).key_id(),
                record: Record::Key(account.key_id()),
            }
        })
        .collect();
    assert_eq!(point, expected(&chain, seats));
    let bytes = point.encode().expect("a valid point");
    assert_eq!(TrustedPoint::decode(&bytes, 53), Ok(point.clone()));
    assert_eq!(bytes.len(), 5_265, "53 single-key seats");
}

#[test]
fn a_genesis_block_of_another_network_is_refused() {
    let (block, _) = stored("devnet-53");
    let (_, tour) = stored("tour");
    let refused = TrustedPoint::genesis(&block, &chain(tour), &params(53)).map_err(|e| e.code);
    assert_eq!(refused, Err(RefusalCode::Binding));
}

#[test]
fn a_genesis_of_more_validators_than_the_seats_is_trust_shape() {
    let (block, hash) = stored("devnet-53");
    let refused = TrustedPoint::genesis(&block, &chain(hash), &params(52)).map_err(|e| e.code);
    assert_eq!(refused, Err(RefusalCode::TrustShape));
}

fn seed(n: u8) -> [u8; 32] {
    let mut bytes = [n; 32];
    bytes[0] = 0xa5;
    bytes
}

fn secret(n: u8) -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(seed(n))))
}

fn network() -> Network {
    let text = r#"{"name": "iceroot-devnet", "chainId": 27668, "hrp": "tice", "genesisHash": null,
        "epoch": "2026-01-01T00:00:00Z", "token": {"symbol": "ROOT", "decimals": 18},
        "slip44": 1, "ports": {"p2p": 27668, "api": 27669, "indexer": 27670}}"#;
    Network::load(text).expect("a network")
}

/// Three validators, by seed: 1 registers with its name; 2 registers a name in group 3 (nonce 1,
/// its account key carried there) and its validator in group 4 (nonce 2); 3 converts its account to
/// 2 of 3 members in group 2 (nonce 1) and registers in group 4 under the members (nonce 2).
fn three() -> &'static (GenesisOutput, BTreeMap<u8, Record>) {
    static BUILT: OnceLock<(GenesisOutput, BTreeMap<u8, Record>)> = OnceLock::new();
    BUILT.get_or_init(|| {
        selftest::run().expect("the self-test passes");
        let network = network();
        let nonce = [5; 32];
        let ceremony = ceremony_id_of(&network, &nonce).expect("a ceremony id");
        let scope = ceremony_scope(network.chain_id, Hrp::Tice, ceremony);
        let rules = TxRules::default().for_genesis();
        let account = |v: u8| address_of(&key_of(&seed(v)));
        let members = [key_of(&seed(31)), key_of(&seed(32)), key_of(&seed(33))];
        let register = |v: u8, nonce: u64, name: Option<&str>| {
            let builder = Builder::new(account(v), nonce, Amount::ZERO, &scope, &rules);
            let consensus = builder
                .prove(KeyRole::Consensus, &secret(v + 10))
                .expect("a proof");
            let node = builder
                .prove(KeyRole::Node, &secret(v + 20))
                .expect("a proof");
            let unsigned = builder
                .validator_register(name, consensus, node)
                .expect("a registration");
            let own = secret(v);
            let (m0, m1) = (secret(31), secret(32));
            let keys: Vec<MemberKey<'_>> = if v == 3 {
                vec![
                    MemberKey {
                        member: 0,
                        secret: &m0,
                    },
                    MemberKey {
                        member: 1,
                        secret: &m1,
                    },
                ]
            } else {
                vec![MemberKey {
                    member: 0,
                    secret: &own,
                }]
            };
            let tx = builder.sign(&unsigned, &keys).expect("signed");
            SignedRegistration(SignedTransaction(tx.bytes().to_vec()))
        };
        let first = |v: u8| {
            let builder = Builder::new(account(v), 1, Amount::ZERO, &scope, &rules);
            let unsigned = if v == 2 {
                builder.name_register("pinehill")
            } else {
                builder.multisig_register(2, &members)
            }
            .expect("a transaction");
            let own = secret(v);
            let tx = builder
                .sign(
                    &unsigned,
                    &[MemberKey {
                        member: 0,
                        secret: &own,
                    }],
                )
                .expect("signed");
            SignedTransaction(tx.bytes().to_vec())
        };
        let inputs = GenesisInputs {
            milestones: Milestones::load(
                &devnet::milestones_json(&seeds(), Hrp::Tice, 3).expect("milestones"),
                Hrp::Tice,
            )
            .expect("the milestones load"),
            network,
            profile: GenesisProfile::Distribution(DistributionSpec {
                pools: Vec::new(),
                lines: vec![DistributionLine {
                    recipient: *account(40).as_bytes(),
                    amount: 100_000_000 * 1_000_000_000_000_000_000,
                }],
            }),
            ceremony_nonce: nonce,
            validator_requests: vec![
                register(1, 1, Some("oakgrove")),
                register(2, 2, None),
                register(3, 2, Some("elmwood")),
            ],
            pool_conversions: vec![first(3)],
            names: vec![first(2)],
            excluded_keys: None,
        };
        let output = build(&inputs).expect("the genesis builds");
        let records = BTreeMap::from([
            (1, Record::Key(key_of(&seed(1)).key_id())),
            (2, Record::Key(key_of(&seed(2)).key_id())),
            (
                3,
                Record::Multisig {
                    threshold: 2,
                    members: members.iter().map(AnyPublicKey::key_id).collect(),
                },
            ),
        ]);
        (output, records)
    })
}

#[test]
fn each_seat_holds_its_accounts_record_after_the_genesis_block() {
    let (output, records) = three();
    let chain = chain(output.genesis_hash);
    let point =
        TrustedPoint::genesis(&output.block.bytes, &chain, &params(3)).expect("a genesis point");
    let seats = records
        .iter()
        .map(|(v, record)| TrustedSeat {
            account: address_of(&key_of(&seed(*v))),
            consensus_key: key_of(&seed(v + 10)).key_id(),
            record: record.clone(),
        })
        .collect();
    assert_eq!(point, expected(&chain, seats));
}
