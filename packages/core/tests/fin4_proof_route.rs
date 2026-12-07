//! `/finality/proof` over a real relay node (`docs/spec/api.md` 4.28, `docs/finality.md` section
//! 15): a node of a chain by slot of four seats that enforces finality, with two validators elected
//! and seated in turn and a seated validator's consensus-key update, answers a proof for every final
//! block from the genesis block, with and without the successor extension, and the production
//! verifier (`proof::verify`) accepts each one from the genesis point with the finalizing height and
//! the successor the answer names; the highest final block's successor is not yet final, so its
//! answer is the proof without the extension. A block above the finalized height is `final: false`
//! with no proof. A view of another tip, and a node whose readers are all taken, answer `Busy`, which
//! the route answers as `unavailable`.
//!
//! The finality reference (`tools/finality-ref`, its real-header mode through
//! `python3 -m finality_ref real-answer`) judges every proof answer as the route serves it, with the
//! Rust side's verdicts the mode takes as fields (the key under which each header's witness
//! verifies, and each update's inclusion, proof of possession and witness); its verdict, finalizing
//! height and successor point equal the production verifier's.
//!
//! The node is the blockchain crate's own (a real store and a real node thread taking blocks from
//! the processor); the route is the relay's, built the way the relay builds its context
//! (`context_of`). The chain is made by the production block builders and signed with the
//! producers' valid keys; no byte of a block or of an answer is changed.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../blockchain/tests/fin4_chain/mod.rs"]
mod fin4_chain;
#[path = "../../blockchain/tests/lifted/mod.rs"]
mod lifted;

use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier, OnceLock};
use std::time::Duration;

use common::{Net, POLICY, Scratch};
use fin4_chain::changes_chain;
use heartwood_api::seam::{Gateway, PlainRequest};
use heartwood_api::views::{BlockAt, ProofQuery, ViewError};
use heartwood_api::{ApiConfig, ApiContext};
use heartwood_blockchain::QueueLimits;
use heartwood_blockchain::finality_proof::proof_params;
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts,
};
use heartwood_core::app::announce::Announcements;
use heartwood_core::app::api_views::{ApiStart, NoPeers, ViewParts, context_of};
use heartwood_crypto::Network;
use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::blocks::merkle::verify_payload;
use heartwood_crypto::transactions::types::{Operation, proof_digest};
use heartwood_crypto::transactions::{Authentication, address_of_key};
use heartwood_database::ReaderPool;
use heartwood_finality::proof::codec::{Event, Proof};
use heartwood_finality::proof::verify::{Target, Verified, verify};
use heartwood_finality::proof::{Record, TrustedPoint};
use heartwood_kernel::ManualClock;
use heartwood_primitives::mldsa::{InputKind, VerifyOutcome};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{
    AnySignature, SchemeId, SigningContext, SigningMessage, SigningScope, SigningTag,
};
use lifted::Rules;
use serde_json::{Value, json};

const NETWORK: &str = "devnet";

/// How many readers the relay's views hold in this test.
const READERS: usize = 2;

/// A node on a store of its own, and the relay's API over it.
struct Served {
    node: Node,
    handle: NodeHandle,
    context: Arc<ApiContext>,
    gateway: Gateway,
    readers: Arc<ReaderPool>,
    _scratch: Scratch,
}

fn network() -> Network {
    Network::load(
        r#"{"name": "devnet", "chainId": 27668, "hrp": "tice", "genesisHash": null,
        "epoch": "2026-01-01T00:00:00Z", "token": {"symbol": "ROOT", "decimals": 18},
        "slip44": 1, "ports": {"p2p": 27668, "api": 27669, "indexer": 27670}}"#,
    )
    .expect("a network")
}

impl Served {
    fn start(net: &Arc<Net>, name: &str) -> Served {
        let scratch = Scratch::new(name);
        let config = NodeConfig {
            rules: Rules(Arc::clone(net)),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 1 << 20,
        };
        let clock = Arc::new(ManualClock::new(10_000_000));
        let node = Node::spawn(config, NodeParts::new(clock.clone()), BlockProcessor)
            .expect("the node starts");
        let handle = node.handle();
        let readers = Arc::new(ReaderPool::open(&scratch.settings(), READERS).expect("readers"));
        let context = context_of(ApiStart {
            config: ApiConfig::new(([127, 0, 0, 1], 0).into()),
            views: ViewParts {
                committed: handle.subscribe(),
                node: handle.clone(),
                readers: Arc::clone(&readers),
                online: Arc::default(),
                max_per_request: 40,
                peers: Arc::new(NoPeers),
                announce: Arc::new(Announcements::new(clock.clone(), 40)),
            },
            network: Arc::new(network()),
            milestones: Arc::new(net.milestones.clone()),
            clock,
            software_version: "0.0.0".to_owned(),
        });
        Served {
            gateway: Gateway::new(Arc::clone(&context)),
            context,
            node,
            handle,
            readers,
            _scratch: scratch,
        }
    }

    /// Give the node `bytes` and wait until it is the tip.
    async fn feed(&self, bytes: &[u8]) {
        let height = self.handle.status().expect("a status").height + 1;
        self.handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.to_vec(),
                },
                false,
            )
            .expect("queued");
        for _ in 0..6_000 {
            if self.handle.status().expect("a status").height >= height {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(self.handle.status().expect("a status").height, height);
    }

    fn stop(self) {
        drop((self.gateway, self.context));
        self.node.stop().expect("a clean stop");
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal"))
        .collect()
}

/// The status and the parsed answer of `/finality/proof` for `target` from `trusted`.
async fn ask(gateway: &Gateway, target: Value, trusted: Value, successor: bool) -> (u16, Value) {
    let body = json!({
        "network_identifier": { "blockchain": "iceroot", "network": NETWORK },
        "block_identifier": target,
        "trusted_block_identifier": trusted,
        "successor": successor,
    });
    let request = PlainRequest {
        method: "POST".into(),
        target: "/api/finality/proof".into(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
        client: SocketAddr::from(([203, 0, 113, 7], 4000)),
    };
    let response = gateway.respond(request).await;
    let parsed = serde_json::from_slice(&response.body).expect("a JSON answer");
    (response.status, parsed)
}

fn verifier_ready() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        heartwood_primitives::mldsa::selftest::run().expect("the self-test");
    });
}

/// The production verifier's judgement of `bytes` for the block `(height, id)` from `point`.
fn verified(
    net: &Net,
    point: &TrustedPoint,
    (height, id): (u32, [u8; 32]),
    bytes: &[u8],
    successor: bool,
) -> Verified {
    verifier_ready();
    let params = proof_params(&net.milestones).expect("an enforcing chain");
    let target = Target {
        height,
        id: BlockId::from_bytes(id),
    };
    verify(
        bytes,
        point,
        &net.chain_scope.chain,
        &params,
        target,
        &POLICY,
        successor,
    )
    .unwrap_or_else(|refusal| panic!("the proof of {height} is refused: {refusal:?}"))
}

/// The id of the block at `height` of the node's chain.
async fn id_at(served: &Served, height: u32) -> [u8; 32] {
    let chain = Arc::clone(&served.context.chain);
    (chain.block_at(height).await)
        .expect("a read")
        .expect("a block")
        .block
        .id
}

/// A record in the reference's form: null (not recorded), `"unbound"`, or one of the three forms
/// with the key identifiers as the names of the keys.
fn record_of(record: &Record) -> Value {
    match record {
        Record::Unrecorded => Value::Null,
        Record::Unbound => json!("unbound"),
        Record::Key(k) => json!({ "form": 1, "keys": [hex(&k.0)] }),
        Record::KeyAndSecond(k, second) => {
            json!({ "form": 2, "keys": [hex(&k.0), hex(&second.0)] })
        }
        Record::Multisig { threshold, members } => {
            let keys: Vec<String> = members.iter().map(|m| hex(&m.0)).collect();
            json!({ "form": 3, "threshold": threshold, "keys": keys })
        }
    }
}

/// A trusted point in the reference's form, with the account records of its seats (an entrant of
/// an election adds no votes until the header that seats it is final, as the verifier counts them).
fn trust_of(point: &TrustedPoint) -> Value {
    let table: Vec<Value> = (point.seats.iter())
        .map(|s| json!([hex(s.account.as_bytes()), hex(&s.consensus_key.0)]))
        .collect();
    let records: Vec<Value> = (point.seats.iter())
        .map(|s| json!([hex(s.account.as_bytes()), record_of(&s.record)]))
        .collect();
    let mut pending: Vec<Value> = (point.pending.iter())
        .map(|p| json!([p.effect_round, hex(p.account.as_bytes()), hex(&p.key.0)]))
        .collect();
    pending.sort_by_key(|p| (p[1].to_string(), p[0].as_u64(), p[2].to_string()));
    let election = point.election.map(|e| {
        json!({ "height": e.height, "leaving": hex(e.leaving.as_bytes()),
            "entering": hex(e.entering.as_bytes()), "key": hex(&e.entrant_key.0),
            "fin_height": e.fin_height, "fin_round": e.fin_round })
    });
    json!({ "id": hex(point.block_id.as_bytes()), "height": point.height, "round": point.round,
        "table": table, "seq": point.sequence, "pending_keys": pending, "election": election,
        "records": records, "records_from": point.records_from })
}

/// The Rust side's verdicts on the proof `bytes`, as the real-header mode takes them: for each
/// header the dictionary key under which its witness verifies; for each update its inclusion in the
/// header's payload root, the proof of possession of its key and its witness under the dictionary
/// key whose address is its sender (the record of every account this chain's proofs show).
fn verdicts(net: &Net, bytes: &[u8]) -> Value {
    let proof = Proof::decode(bytes).expect("the proof's bytes");
    let chain = net.chain_scope.chain;
    let scope = SigningScope {
        chain,
        context: SigningContext::Chain,
    };
    let (mut signed_by, mut auth) = (Vec::new(), Vec::new());
    for segment in &proof.segments {
        let (mut signers, mut verdicts) = (Vec::new(), Vec::new());
        for entry in segment {
            let witness = entry.header.witness();
            let signature =
                AnySignature::from_bytes(SchemeId::MlDsa65, &witness[3..]).expect("a signature");
            let message = SigningMessage::new(
                SigningTag::Block,
                &chain,
                SigningContext::Chain,
                entry.header.id().as_bytes(),
            );
            let signer = proof.keys.iter().find(|key| {
                verify_outcome(
                    &POLICY,
                    InputKind::ConsensusObject,
                    key,
                    &message,
                    &signature,
                ) == VerifyOutcome::Accepted
            });
            signers.push(signer.map_or_else(String::new, |key| hex(&key.key_id().0)));
            let mut updates = Vec::new();
            for event in &entry.events {
                let Event::Rotation(tx) = event else {
                    continue;
                };
                let unsigned = tx.transaction.unsigned();
                let root = entry.header.header().payload_root;
                let included = verify_payload(&tx.transaction.id().0, &tx.path, &root);
                let possessed = match &unsigned.operation {
                    Operation::ValidatorUpdate(u) => {
                        let digest =
                            proof_digest(u.role, &unsigned.sender, unsigned.nonce, &u.key.key);
                        let message = scope.message(SigningTag::Proof(u.role), &digest);
                        verify_outcome(
                            &POLICY,
                            InputKind::Transaction,
                            &u.key.key,
                            &message,
                            &u.key.proof,
                        ) == VerifyOutcome::Accepted
                    }
                    _ => false,
                };
                let authorized = (proof.keys.iter())
                    .filter(|key| address_of_key(key) == unsigned.sender)
                    .any(|key| {
                        let by = Authentication::Key(key.clone());
                        tx.transaction.verify_witness(&by, &scope, &POLICY).is_ok()
                    });
                updates.push(included && possessed && authorized);
            }
            verdicts.push(updates);
        }
        signed_by.push(signers);
        auth.push(verdicts);
    }
    json!({ "signed_by": signed_by, "auth": auth })
}

/// The reference's verdicts on `inputs`, one per input, from `python3 -m finality_ref real-answer`.
fn judged_by_the_reference(inputs: &[Value]) -> Vec<Value> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/finality-ref");
    let mut child = Command::new("python3")
        .args(["-B", "-m", "finality_ref", "real-answer"])
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3 runs the finality reference");
    let mut stdin = child.stdin.take().expect("its input");
    let lines: Vec<String> = inputs.iter().map(Value::to_string).collect();
    let writer = std::thread::spawn(move || {
        for line in lines {
            writeln!(stdin, "{line}").expect("an input line");
        }
    });
    let output = child.wait_with_output().expect("the reference's verdicts");
    writer.join().expect("every input written");
    assert!(output.status.success(), "the reference exits with 0");
    let text = String::from_utf8(output.stdout).expect("text");
    text.lines()
        .map(|line| serde_json::from_str(line).expect("a verdict"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_answers_a_proof_of_every_final_block_that_the_production_verifier_accepts() {
    let net = Arc::new(lifted::net_enforced(1));
    let blocks = changes_chain(&net, 60);
    let served = Served::start(&net, "fin4-route-every");
    for bytes in &blocks {
        served.feed(bytes).await;
    }
    let committed = served.handle.committed();
    let finalized = committed.finality.expect("a tally").finalized_height;
    let tip = committed.tip.height;
    assert!(finalized > 20 && finalized < tip, "{finalized} of {tip}");
    let params = proof_params(&net.milestones).expect("an enforcing chain");
    let point = TrustedPoint::genesis(&net.genesis.bytes, &net.chain_scope.chain, &params)
        .expect("the genesis point");
    let genesis = json!({ "index": 1, "hash": hex(&id_at(&served, 1).await) });
    let chain = net.chain_scope.chain;
    let reference = json!({
        "binding": { "chain_id": chain.chain_id, "genesis": hex(&chain.genesis_hash) },
        "params": { "seats": params.finality.seats, "threshold": params.finality.threshold,
            "reach": params.finality.reach, "round_slots": params.finality.round_slots,
            "election_check_rounds": params.finality.election_check_rounds,
            "block_time": params.block_time },
        "trust": trust_of(&point),
    });
    let (mut inputs, mut production) = (Vec::new(), Vec::new());
    let mut extended = 0;
    for height in 2..=finalized {
        let id = id_at(&served, height).await;
        for successor in [false, true] {
            let (status, answer) = ask(
                &served.gateway,
                json!({ "index": height }),
                genesis.clone(),
                successor,
            )
            .await;
            assert_eq!(status, 200, "{height}: {answer}");
            assert_eq!(answer["enforced"], true);
            assert_eq!(answer["final"], true, "{height}: {answer}");
            assert_eq!(answer["complete"], true, "{height}");
            assert_eq!(answer["finalized_height"], finalized);
            assert_eq!(
                answer["target"],
                json!({ "index": height, "hash": hex(&id) })
            );
            assert_eq!(answer["trusted"], genesis);
            let bytes = unhex(answer["proof"].as_str().expect("the proof"));
            let checked = verified(&net, &point, (height, id), &bytes, successor);
            assert_eq!(answer["finalizing_index"], checked.finalizing_height);
            assert_eq!(answer["successor"], checked.successor.is_some(), "{height}");
            extended += usize::from(checked.successor.is_some());
            let mut input = reference.clone();
            input["answer"] = answer.clone();
            input["successor"] = json!(successor);
            input["verdicts"] = verdicts(&net, &bytes);
            inputs.push(input);
            production.push((height, successor, checked));
            if height == finalized && successor {
                // Its successor is not yet final at the tip: the proof without the extension.
                assert_eq!(answer["successor"], false);
            }
        }
    }
    assert!(extended > 0, "some proofs are extended");

    // The finality reference judges every answer as the production verifier does.
    let judged = tokio::task::block_in_place(|| judged_by_the_reference(&inputs));
    assert_eq!(judged.len(), production.len());
    for (verdict, (height, successor, checked)) in judged.iter().zip(&production) {
        let at = format!("{height} successor {successor}: {verdict}");
        assert_eq!(verdict["ok"], true, "{at}");
        assert_eq!(
            verdict["finalizing_height"], checked.finalizing_height,
            "{at}"
        );
        if *successor {
            let point = checked.successor.as_ref().map_or(Value::Null, trust_of);
            assert_eq!(verdict["successor"], point, "{at}");
        }
    }

    // Above the finalized height: final false and no proof.
    for height in finalized + 1..=tip {
        let (status, answer) = ask(
            &served.gateway,
            json!({ "index": height }),
            genesis.clone(),
            false,
        )
        .await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["final"], false, "{height}");
        assert_eq!(answer["finalized_height"], finalized);
        assert!(answer.get("proof").is_none(), "{answer}");
    }

    // The builder answers only at the tip it is asked at: an earlier tip is a view caught between
    // two commits.
    let source = (served.context.chain.finality_proofs()).expect("the relay builds proofs");
    let block = |height: u32, id: [u8; 32]| BlockAt { height, id };
    let query = ProofQuery {
        tip: committed.tip,
        target: block(5, id_at(&served, 5).await),
        trusted: block(1, id_at(&served, 1).await),
        successor: false,
    };
    let read = source.finality_proof(query).await.expect("a read");
    assert_eq!(read.tip, committed.tip);
    let mut stale = query;
    stale.tip.height -= 1;
    stale.tip.id = BlockId::from_bytes(id_at(&served, tip - 1).await);
    assert_eq!(source.finality_proof(stale).await, Err(ViewError::Busy));

    // A node whose readers are all taken: the builder answers `Busy`, the route `unavailable`.
    let held = Arc::new(Barrier::new(READERS + 1));
    let release = Arc::new(Barrier::new(READERS + 1));
    let mut holders = Vec::new();
    for _ in 0..READERS {
        let (readers, held, release) = (
            Arc::clone(&served.readers),
            Arc::clone(&held),
            Arc::clone(&release),
        );
        holders.push(std::thread::spawn(move || {
            readers
                .with(Duration::from_secs(5), |_| {
                    held.wait();
                    release.wait();
                    Ok(())
                })
                .expect("a reader");
        }));
    }
    tokio::task::block_in_place(|| held.wait());
    assert_eq!(source.finality_proof(query).await, Err(ViewError::Busy));
    let (status, answer) = ask(&served.gateway, json!({ "index": 5 }), genesis, false).await;
    assert_eq!(
        (status, answer["message"].as_str()),
        (503, Some("unavailable")),
        "{answer}"
    );
    tokio::task::block_in_place(|| release.wait());
    for holder in holders {
        holder.join().expect("the holder ends");
    }
    assert!(source.finality_proof(query).await.is_ok());
    served.stop();
}
