//! The indexer's follower over a chain whose first milestone entry sets `finality.rulesFrom`
//! (`indexer.md` 1, 2.18 and 4): after every block it saves its own tally's finalized height, at
//! every block that opens a round the round as the round start left it (the set sequence, whether
//! the election check ran, the change it recorded, the seats with their place and weight in the
//! ranking of every registered validator at the round's start), and it sends `block.finalized`
//! once for each block that becomes final; its status, block and transaction answers carry the
//! finalized members of that tally. A lifted chain without the key derives none of it.
//!
//! The chains are made by the production builders and signed with valid keys (a validator is
//! registered and voted into the seats, so the election check records a change that later takes
//! effect); a second state takes the same blocks through the processor, as the node does, and the
//! indexer's observer reads that state and the same bytes. Nothing is altered.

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
#[path = "../../blockchain/tests/lifted/mod.rs"]
mod lifted;

use std::path::PathBuf;
use std::sync::Arc;

use common::{LATE, Net};
use heartwood_blockchain::CommitObserver;
use heartwood_crypto::Network;
use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_finality::set_change::CheckOutcome;
use heartwood_indexer::reader::Reader;
use heartwood_indexer::routes::{Context, Request, respond};
use heartwood_indexer::sse::{EventReader, Kind};
use heartwood_indexer::{ChainPin, Health, IndexerObserver, Ingest};
use heartwood_state::State;
use heartwood_state::accounts::VoteWeightRules;
use heartwood_state::dpos::rank_all_validators;
use heartwood_state::finality::penalties::{Evidence, SignedHeader};
use heartwood_transactions::pool_query::tx_rules;
use lifted::{Lifted, SEATS, SetHash};
use serde_json::{Value, json};

/// A scratch directory removed at the end of the test.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// An index of its own following `net`, and the indexer's routes over it.
struct Indexer {
    _scratch: Scratch,
    file: PathBuf,
    observer: IndexerObserver,
    health: Health,
    context: Context,
}

impl Indexer {
    fn new(net: &Net, name: &str) -> Indexer {
        let dir =
            std::env::temp_dir().join(format!("heartwood-fin39-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        let file = dir.join("index.sqlite");
        let chain = &net.chain_scope.chain;
        let pin = ChainPin {
            chain_id: chain.chain_id,
            genesis_hash: net.pinned.genesis_hash,
            ceremony_id: net.pinned.ceremony_id,
        };
        let index = heartwood_indexer::follower::open(&file, &pin).expect("an index");
        let health = Health::new();
        let milestones = Arc::new(net.milestones.clone());
        let mut observer = IndexerObserver::new(
            index,
            Ingest::new(Arc::clone(&milestones)),
            net.genesis.bytes.clone(),
            health.clone(),
        );
        observer.restarted(&net.genesis_state());
        let network = Network::load(
            &json!({
                "name": "iceroot-devnet", "chainId": chain.chain_id, "hrp": "tice",
                "genesisHash": hex(&net.pinned.genesis_hash), "epoch": "2026-01-01T00:00:00Z",
            })
            .to_string(),
        )
        .expect("the network");
        let context = Context {
            network: Arc::new(network),
            milestones,
            software_version: "0.1.0".into(),
            reader: Reader::open(&file, 2).expect("a reader"),
            wake: None,
        };
        let indexer = Indexer {
            _scratch: Scratch(dir),
            file,
            observer,
            health,
            context,
        };
        indexer.healthy();
        indexer
    }

    fn healthy(&self) {
        assert_eq!(self.health.failure(), None, "the indexer stopped");
    }

    fn ask(&self, path: &str, extra: &Value) -> Value {
        let mut body = json!({
            "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" }
        });
        body.as_object_mut()
            .expect("an object")
            .extend(extra.as_object().expect("an object").clone());
        let bytes = serde_json::to_vec(&body).expect("a body");
        let reply = respond(
            &self.context,
            Request {
                path,
                method: "POST",
                content_type: Some("application/json"),
                body: &bytes,
            },
        );
        assert_eq!(reply.status, 200, "{path} {body}: {}", reply.body);
        reply.body
    }

    fn finalized_events(&self) -> Vec<(u32, [u8; 32])> {
        EventReader::open(&self.file)
            .expect("a reader")
            .after(0, 10_000)
            .expect("the events")
            .into_iter()
            .filter(|event| event.kind == Kind::BlockFinalized)
            .map(|event| (event.height, event.block_id))
            .collect()
    }

    fn rows<T>(
        &self,
        sql: &str,
        map: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Vec<T> {
        let connection = rusqlite::Connection::open(&self.file).expect("the file");
        let mut statement = connection.prepare(sql).expect("a statement");
        statement
            .query_map([], map)
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("rows")
    }
}

/// What the builder's state says the index must hold of the round a block opened.
#[derive(Debug, PartialEq, Eq)]
struct Opened {
    height: u32,
    round: u32,
    sequence: u32,
    checked: bool,
    change: Option<(Vec<u8>, Vec<u8>)>,
    seats: Vec<(Vec<u8>, u32, u128)>,
}

/// The chain of `net` up to `last_slot`, every slot forged, with a validator registered in slot 1
/// and voted into the seats in slot 2; each block is given to `indexer` with the state of a second
/// processor. Answers the chain, the finalized height after each block (by height, from 1), the
/// rounds the blocks opened and the block ids by height.
fn follow<'a>(
    net: &'a Net,
    indexer: &mut Indexer,
    last_slot: u32,
) -> (Lifted<'a>, Vec<u32>, Vec<Opened>, Vec<[u8; 32]>) {
    let mut chain = Lifted::new(net);
    let mut node: State = net.genesis_state();
    let mut finalized = vec![node.finalized_height().expect("a tally")];
    let mut ids = vec![*node.tip().id.as_bytes()];
    let seated = |state: &State| -> Vec<Vec<u8>> {
        state
            .round()
            .seated()
            .iter()
            .map(|a| a.as_bytes().to_vec())
            .collect()
    };
    let rank_at = |state: &State| {
        let params = net.milestones.at(state.height() + 1);
        rank_all_validators(
            state.ledger(),
            &VoteWeightRules::from_params(params).expect("rules"),
        )
        .expect("a ranking")
    };
    let seats_of = |after: &State, before: &State| {
        let ranking = rank_at(before);
        after
            .round()
            .seated()
            .iter()
            .map(|validator| {
                let at = ranking
                    .iter()
                    .position(|entry| entry.account == *validator)
                    .expect("ranked");
                (
                    validator.as_bytes().to_vec(),
                    u32::try_from(at + 1).expect("a rank"),
                    ranking[at].weight.units(),
                )
            })
            .collect::<Vec<_>>()
    };
    let mut opened = vec![Opened {
        height: 1,
        round: 1,
        sequence: 0,
        checked: false,
        change: None,
        seats: seats_of(&node, &node),
    }];
    assert_eq!(opened[0].seats.len(), seated(&node).len());
    let register = chain.register(0, "extraseat");
    for slot in 1..=last_slot {
        let txs = match slot {
            1 => vec![register.clone()],
            2 => vec![chain.vote(1, "extraseat")],
            3 => vec![chain.transfer(2, 3, 1_000_000)],
            _ => Vec::new(),
        };
        let before = node.clone();
        let bytes = chain.accept(slot, &txs);
        let processed = net
            .process(&mut node, bytes.clone(), LATE)
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        indexer.observer.applied(&node, &bytes, &processed.applied);
        indexer.healthy();
        finalized.push(node.finalized_height().expect("a tally"));
        ids.push(*node.tip().id.as_bytes());
        if let Some(outcome) = &processed.applied.set_change {
            let change = outcome.check.change().map(|(leaving, entering)| {
                (leaving.as_bytes().to_vec(), entering.as_bytes().to_vec())
            });
            opened.push(Opened {
                height: node.height(),
                round: node.round().number(),
                sequence: node.set_sequence(),
                checked: outcome.check != CheckOutcome::NotChecked,
                change,
                seats: seats_of(&node, &before),
            });
        }
    }
    (chain, finalized, opened, ids)
}

/// A row of `finality_rounds` as read back: height, round, sequence, checked, leaving, entering and
/// the election height.
type RoundHead = (
    u32,
    u32,
    u32,
    bool,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<u32>,
);

fn index_rounds(indexer: &Indexer) -> Vec<Opened> {
    let heads: Vec<RoundHead> = indexer.rows(
        "SELECT height, round, sequence, checked, leaving, entering, election_height
             FROM finality_rounds ORDER BY round",
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get::<_, i64>(3)? == 1,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        },
    );
    heads
        .into_iter()
        .map(
            |(height, round, sequence, checked, leaving, entering, election)| {
                assert_eq!(election, leaving.as_ref().map(|_| height), "round {round}");
                let seats: Vec<(Vec<u8>, u32, u128)> = indexer.rows(
                    &format!(
                        "SELECT validator, ranking_rank, vote_weight FROM finality_seats
                     WHERE round = {round} ORDER BY seat"
                    ),
                    |row| {
                        let weight: Vec<u8> = row.get(2)?;
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            u128::from_be_bytes(weight.try_into().expect("16 bytes")),
                        ))
                    },
                );
                Opened {
                    height,
                    round,
                    sequence,
                    checked,
                    change: leaving.zip(entering),
                    seats,
                }
            },
        )
        .collect()
}

#[test]
fn the_follower_saves_the_finalized_heights_and_the_rounds_of_an_enforcing_chain() {
    let net = Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        lifted::OTHERS,
        lifted::milestones_enforced(1),
    ));
    let mut indexer = Indexer::new(&net, "rows");
    let (chain, finalized, opened, _) = follow(&net, &mut indexer, 28);
    let held: Vec<(u32, u32)> = indexer.rows(
        "SELECT height, finalized FROM finality_heights ORDER BY height",
        |row| Ok((row.get(0)?, row.get(1)?)),
    );
    let expected: Vec<(u32, u32)> = (1..).zip(finalized.iter().copied()).collect();
    assert_eq!(held, expected);
    let rounds = index_rounds(&indexer);
    assert_eq!(rounds, opened);
    // The chain went through a check that recorded a change and its effect, and checks that did not.
    assert!(opened.iter().any(|round| round.change.is_some()));
    assert!(
        opened
            .iter()
            .any(|round| round.checked && round.change.is_none())
    );
    assert!(opened.iter().any(|round| round.sequence == 1));
    assert_eq!(chain.state.set_sequence(), 1);
}

#[test]
fn the_finalized_events_and_members_follow_the_indexer_s_own_tally() {
    let net = Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        lifted::OTHERS,
        lifted::milestones_enforced(1),
    ));
    let mut indexer = Indexer::new(&net, "events");
    let (chain, finalized, _, ids) = follow(&net, &mut indexer, 12);
    let tip = chain.state.height();
    let last = *finalized.last().expect("a tip");
    assert!(1 < last && last < tip, "part of the chain is final");
    // One event per final block, in height order, each naming its own block.
    let expected: Vec<(u32, [u8; 32])> = (1..=last)
        .map(|h| (h, ids[usize::try_from(h - 1).expect("an index")]))
        .collect();
    assert_eq!(indexer.finalized_events(), expected);
    let status = indexer.ask("/network/status", &json!({}));
    assert_eq!(status["metadata"]["finalized_height"], last);
    for height in 1..=tip {
        let answer = indexer.ask(
            "/block",
            &json!({ "block_identifier": { "index": height } }),
        );
        let block = &answer["block"];
        assert_eq!(
            block["metadata"]["finalized"],
            height <= last,
            "at {height}"
        );
        for transaction in block["transactions"].as_array().expect("a list") {
            let metadata = &transaction["metadata"];
            if metadata["kind"] == "transaction" {
                assert_eq!(metadata["finalized"], height <= last, "at {height}");
            } else {
                assert!(metadata.get("finalized").is_none());
            }
        }
    }
    // A search pinned at an earlier block answers that block's figure: the registration of the
    // block at height 2, read with the search pinned at heights 3 and at the tip.
    let block = indexer.ask("/block", &json!({ "block_identifier": { "index": 2 } }));
    let id = block["block"]["transactions"][0]["transaction_identifier"].clone();
    for pinned in [3, tip] {
        let answer = indexer.ask(
            "/search/transactions",
            &json!({ "max_block": pinned, "transaction_identifier": id }),
        );
        let found = answer["transactions"].as_array().expect("a list");
        assert_eq!(found.len(), 1, "{answer}");
        assert_eq!(
            found[0]["transaction"]["metadata"]["finalized"],
            2 <= finalized[usize::try_from(pinned - 1).expect("an index")],
            "pinned at {pinned}"
        );
    }
}

#[test]
fn a_lifted_chain_without_the_key_has_no_finality_rows_and_no_event() {
    let net = Arc::new(lifted::net());
    let mut indexer = Indexer::new(&net, "keyless");
    let mut chain = Lifted::new(&net);
    let mut node = net.genesis_state();
    for slot in 1..=9 {
        let bytes = chain.accept(slot, &[]);
        let processed = net
            .process(&mut node, bytes.clone(), LATE)
            .expect("a block");
        indexer.observer.applied(&node, &bytes, &processed.applied);
        indexer.healthy();
    }
    for table in [
        "finality_heights",
        "finality_rounds",
        "finality_seats",
        "penalties",
    ] {
        let count: Vec<i64> =
            indexer.rows(&format!("SELECT COUNT(*) FROM {table}"), |row| row.get(0));
        assert_eq!(count, [0], "{table}");
    }
    assert!(indexer.finalized_events().is_empty());
    let status = indexer.ask("/network/status", &json!({}));
    assert!(
        status["metadata"].get("finalized_height").is_none(),
        "{status}"
    );
    let answer = indexer.ask("/block", &json!({ "block_identifier": { "index": 2 } }));
    assert!(answer["block"]["metadata"].get("finalized").is_none());
}

/// The header and witness of a block's bytes as one signed header of an evidence object.
fn signed_header(bytes: &[u8]) -> SignedHeader {
    let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    SignedHeader::new(&block.header, &block.witness).expect("a signed header")
}

/// A legal double sign in `slot`: two blocks of its scheduled producer for that slot from the
/// production builder, each signed once with the producer's key in force (the second carries a
/// transfer the first does not). Neither is applied here; the caller applies the first, never the
/// second. Answers the accused, the first block and the `EVIDENCE` of the two headers built by the
/// production builder.
fn double_sign(
    net: &Net,
    chain: &Lifted<'_>,
    slot: u32,
) -> (
    heartwood_primitives::Address,
    Vec<u8>,
    Transaction<Operation>,
) {
    let accused = chain.scheduled(slot);
    let first = chain.forge(slot, &[], SetHash::Round);
    let second = chain.forge(slot, &[chain.transfer(1, 2, 1)], SetHash::Round);
    assert_ne!(first, second);
    let object = Evidence::new(signed_header(&first), signed_header(&second)).expect("an object");
    let evidence = evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
        .expect("an evidence");
    (accused, first, evidence)
}

/// Apply `bytes` to `chain` and to the second processor's `node`, and give the block to `indexer`.
fn take(
    net: &Net,
    chain: &mut Lifted<'_>,
    node: &mut State,
    indexer: &mut Indexer,
    bytes: Vec<u8>,
) {
    chain.apply(bytes.clone()).expect("an accepted block");
    let processed = net.process(node, bytes.clone(), LATE).expect("the node");
    indexer.observer.applied(node, &bytes, &processed.applied);
    indexer.healthy();
}

/// A row of `penalties` as read back: height, position, validator, transaction id, kind and the
/// three rounds.
type PenaltyRead = (u32, u32, Vec<u8>, Vec<u8>, String, (u32, u32, u32));

#[test]
fn the_follower_saves_the_penalty_of_each_evidence_of_a_block() {
    let net = Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        lifted::OTHERS,
        lifted::milestones_enforced(1),
    ));
    let mut indexer = Indexer::new(&net, "penalties");
    let mut chain = Lifted::new(&net);
    let mut node = net.genesis_state();
    // Two legal double signs in slots 1 and 2, by two producers; the producer of slot 3 carries
    // both EVIDENCE in one block.
    let (first_accused, first, first_evidence) = double_sign(&net, &chain, 1);
    take(&net, &mut chain, &mut node, &mut indexer, first);
    let (second_accused, second, second_evidence) = double_sign(&net, &chain, 2);
    take(&net, &mut chain, &mut node, &mut indexer, second);
    assert_ne!(first_accused, second_accused);
    let carrier = chain.scheduled(3);
    assert!(carrier != first_accused && carrier != second_accused);
    let ids = [first_evidence.id().0, second_evidence.id().0];
    let bytes = chain.forge(3, &[first_evidence, second_evidence], SetHash::Round);
    take(&net, &mut chain, &mut node, &mut indexer, bytes);
    let height = node.height();
    let expected: Vec<PenaltyRead> = [first_accused, second_accused]
        .iter()
        .zip(ids)
        .zip(0..)
        .map(|((accused, id), position)| {
            let record = (node.rules())
                .and_then(|rules| rules.penalty(accused).copied())
                .expect("a record");
            assert_eq!(record.evidence_height, height);
            (
                height,
                position,
                accused.as_bytes().to_vec(),
                id.to_vec(),
                "DoubleForge".to_owned(),
                (record.last_round, record.jail_end, record.withheld_until),
            )
        })
        .collect();
    // A block after it records nothing more.
    let bytes = chain.forge(4, &[], SetHash::Round);
    take(&net, &mut chain, &mut node, &mut indexer, bytes);
    let held: Vec<PenaltyRead> = indexer.rows(
        "SELECT height, position, validator, tx_id, kind, jail_start_round, jail_end_round,
            withheld_until_round FROM penalties ORDER BY height, position",
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                (row.get(5)?, row.get(6)?, row.get(7)?),
            ))
        },
    );
    assert_eq!(held, expected);
    // The route answers the rows of one validator, oldest first, at the tip or at an earlier block.
    for (accused, row) in [first_accused, second_accused].iter().zip(&expected) {
        let who = json!({ "address": accused.to_text(heartwood_primitives::Hrp::Tice) });
        let answer = indexer.ask(
            "/validator/penalties",
            &json!({ "validator_identifier": who }),
        );
        assert_eq!(answer["total_count"], 1);
        let block = indexer.ask(
            "/block",
            &json!({ "block_identifier": { "index": height } }),
        );
        let entry = &answer["penalties"][0];
        assert_eq!(
            entry["block_identifier"],
            block["block"]["block_identifier"]
        );
        assert_eq!(entry["timestamp"], block["block"]["timestamp"]);
        assert_eq!(
            entry["transaction_identifier"],
            json!({ "hash": hex(&row.3) })
        );
        assert_eq!(entry["kind"], "DoubleForge");
        let (start, end, withheld) = row.5;
        assert_eq!(
            (
                &entry["jail_start_round"],
                &entry["jail_end_round"],
                &entry["withheld_until_round"]
            ),
            (&json!(start), &json!(end), &json!(withheld))
        );
        assert_eq!(entry.as_object().map(serde_json::Map::len), Some(7));
        // Read at the block before the evidence: nothing yet, stamped with that block.
        let before = indexer.ask(
            "/validator/penalties",
            &json!({ "validator_identifier": who, "block_identifier": { "index": height - 1 } }),
        );
        assert_eq!(
            (&before["penalties"], &before["total_count"]),
            (&json!([]), &json!(0))
        );
        assert_eq!(before["block_identifier"]["index"], height - 1);
    }
    // A page past the only entry.
    let who = json!({ "address": first_accused.to_text(heartwood_primitives::Hrp::Tice) });
    let page = indexer.ask(
        "/validator/penalties",
        &json!({ "validator_identifier": who, "offset": 1 }),
    );
    assert_eq!(
        (&page["penalties"], &page["total_count"]),
        (&json!([]), &json!(1))
    );
}

/// The transaction id and the recording height of one `/validator/penalties` entry.
fn penalty_entry(entry: &Value) -> (Value, Value) {
    (
        entry["transaction_identifier"].clone(),
        entry["block_identifier"]["index"].clone(),
    )
}

#[test]
fn the_penalties_of_one_validator_are_listed_oldest_first_and_paged() {
    // A jail of two election checks and a withheld period of four rounds at a check every round;
    // no validator can enter, so the jailed one keeps its seat and, once its withheld period has
    // ended, double-signs a second time (legally, as the first time).
    let net = Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        lifted::OTHERS,
        lifted::milestones_enforced_with(
            1,
            r#""finality.jailElectionChecks": 2, "finality.withheldRounds": 4,"#,
        ),
    ));
    let mut indexer = Indexer::new(&net, "two-penalties");
    let mut chain = Lifted::new(&net);
    let mut node = net.genesis_state();
    let (accused, first, evidence) = double_sign(&net, &chain, 1);
    take(&net, &mut chain, &mut node, &mut indexer, first);
    assert_ne!(chain.scheduled(2), accused, "another producer carries it");
    let first_id = evidence.id().0;
    let bytes = chain.forge(2, &[evidence], SetHash::Round);
    take(&net, &mut chain, &mut node, &mut indexer, bytes);
    let first_height = node.height();
    let record = (node.rules())
        .and_then(|rules| rules.penalty(&accused).copied())
        .expect("a record");
    let mut slot = chain.next_slot();
    while node.round().number() <= record.withheld_until
        || chain.scheduled(slot) != accused
        || chain.scheduled(slot + 1) == accused
    {
        assert!(
            slot < 300,
            "the accused forges again after its withheld period"
        );
        let bytes = chain.forge(slot, &[], SetHash::Round);
        take(&net, &mut chain, &mut node, &mut indexer, bytes);
        slot = chain.next_slot();
    }
    let (again, first, evidence) = double_sign(&net, &chain, slot);
    assert_eq!(again, accused);
    take(&net, &mut chain, &mut node, &mut indexer, first);
    let second_id = evidence.id().0;
    let bytes = chain.forge(slot + 1, &[evidence], SetHash::Round);
    take(&net, &mut chain, &mut node, &mut indexer, bytes);
    let second_height = node.height();
    assert!(first_height < second_height);
    let older = (json!({ "hash": hex(&first_id) }), json!(first_height));
    let newer = (json!({ "hash": hex(&second_id) }), json!(second_height));
    let who = json!({ "address": accused.to_text(heartwood_primitives::Hrp::Tice) });
    // Both at the tip, oldest first.
    let answer = indexer.ask(
        "/validator/penalties",
        &json!({ "validator_identifier": who }),
    );
    assert_eq!(answer["total_count"], 2, "{answer}");
    assert!(answer.get("next_offset").is_none(), "{answer}");
    let listed: Vec<(Value, Value)> = (answer["penalties"].as_array().expect("a list").iter())
        .map(penalty_entry)
        .collect();
    assert_eq!(listed, vec![older.clone(), newer.clone()]);
    // One page at a time.
    let page = indexer.ask(
        "/validator/penalties",
        &json!({ "validator_identifier": who, "limit": 1 }),
    );
    assert_eq!(
        (page["total_count"].clone(), page["next_offset"].clone()),
        (json!(2), json!(1))
    );
    assert_eq!(page["penalties"].as_array().map(Vec::len), Some(1));
    assert_eq!(penalty_entry(&page["penalties"][0]), older);
    let page = indexer.ask(
        "/validator/penalties",
        &json!({ "validator_identifier": who, "offset": 1, "limit": 1 }),
    );
    assert_eq!(page["total_count"], 2, "{page}");
    assert!(page.get("next_offset").is_none(), "{page}");
    assert_eq!(penalty_entry(&page["penalties"][0]), newer);
    // At the block before the second carrier: the first only.
    let between = indexer.ask(
        "/validator/penalties",
        &json!({ "validator_identifier": who, "block_identifier": { "index": second_height - 1 } }),
    );
    assert_eq!(between["total_count"], 1, "{between}");
    assert_eq!(penalty_entry(&between["penalties"][0]), older);
}

#[test]
fn the_rounds_route_lists_each_opened_round_newest_first_with_its_seats() {
    let net = Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        lifted::OTHERS,
        lifted::milestones_enforced(1),
    ));
    let mut indexer = Indexer::new(&net, "rounds-route");
    let (_, _, opened, _) = follow(&net, &mut indexer, 28);
    let text = |bytes: &[u8]| {
        heartwood_primitives::Address::from_bytes(bytes.try_into().expect("32 bytes"))
            .to_text(heartwood_primitives::Hrp::Tice)
    };
    let entry = |round: &Opened| {
        let change = match &round.change {
            Some((leaving, entering)) => json!({
                "election_height": round.height, "leaving": text(leaving), "entering": text(entering)
            }),
            None => Value::Null,
        };
        let seats: Vec<Value> = (round.seats.iter().zip(1..))
            .map(|((validator, rank, weight), seat)| {
                json!({
                    "address": text(validator), "seated_rank": seat, "ranking_rank": rank,
                    "vote_weight": weight.to_string(),
                })
            })
            .collect();
        json!({
            "round": round.round, "sequence": round.sequence, "checked": round.checked,
            "change": change, "seats": seats,
        })
    };
    let newest_first: Vec<Value> = opened.iter().rev().map(entry).collect();
    let answer = indexer.ask("/finality/rounds", &json!({}));
    assert_eq!(answer["rounds"], Value::from(newest_first.clone()));
    assert_eq!(answer["total_count"], opened.len());
    assert!(answer.get("next_offset").is_none());
    // A window of rounds, one page of it.
    let answer = indexer.ask(
        "/finality/rounds",
        &json!({ "min_round": 2, "max_round": 5, "offset": 1, "limit": 2 }),
    );
    let window: Vec<Value> = (newest_first.iter())
        .filter(|round| (2..=5).contains(&round["round"].as_u64().expect("a round")))
        .cloned()
        .collect();
    assert_eq!(answer["total_count"], window.len());
    assert_eq!(answer["rounds"], Value::from(window[1..3].to_vec()));
    assert_eq!(answer["next_offset"], 3);
}

#[test]
fn snapshot_and_reliability_count_actual_seats_through_a_delayed_change() {
    let net = lifted::net_enforced(1);
    let mut indexer = Indexer::new(&net, "seat-periods");
    let (_, _, opened, _) = follow(&net, &mut indexer, 28);
    let (leaving, entering) = opened
        .iter()
        .find_map(|r| r.change.as_ref())
        .expect("change");
    let effect = opened.iter().find(|r| r.sequence == 1).expect("effect");
    let seconds = |height| (height - 1) * lifted::BLOCK_TIME;
    let transition = seconds(effect.height);
    let check = |height: u32, who: &[u8], seated: bool, elapsed: u32| {
        let address = heartwood_primitives::Address::from_bytes(who.try_into().unwrap())
            .to_text(heartwood_primitives::Hrp::Tice);
        let block = json!({ "index": height });
        let snapshot = indexer.ask("/validator/snapshot", &json!({ "block_identifier": block }));
        let row = snapshot["validators"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["address"] == address)
            .expect("validator");
        assert_eq!(row["seated"], seated, "{row} at {height}");
        assert_eq!(row["seated_seconds"], elapsed, "{row} at {height}");
        let reliability = indexer.ask(
            "/validator/reliability",
            &json!({
                "validator_identifier": { "address": address }, "block_identifier": block,
            }),
        );
        let windows = reliability["windows"].as_array().unwrap();
        assert_eq!(windows.len(), 3);
        for window in windows {
            assert_eq!(window["seated_seconds"], elapsed, "{window} at {height}");
        }
        row["rank"].as_u64().expect("rank")
    };
    let waiting = effect.height - 1;
    assert!(check(waiting, entering, false, 0) <= u64::from(SEATS));
    assert!(check(waiting, leaving, true, seconds(waiting)) > u64::from(SEATS));
    for height in [effect.height, effect.height + 1] {
        check(height, entering, true, seconds(height) - transition);
        check(height, leaving, false, transition);
    }
}
