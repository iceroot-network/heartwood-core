//! The route corpus of the indexer against the real pipeline.
//!
//! Each stored chain of `vectors/id` is replayed through the block processor and the indexer's
//! observer (the code the indexer process runs on its node thread: it decodes each applied block,
//! derives its rows from the state's own results and saves them), into a real index file. Every
//! case of `tests/corpus/<chain>.jsonl` (a well-formed request or an ordinary refusal of one, with
//! the answer the Python reference gives) is then answered by `routes::respond` over a read-only
//! connection on that file and judged: equal status and an equal JSON body. No socket is opened.
//! The blocks come with the signatures their maker gave them; nothing here makes or changes a byte.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use heartwood_blockchain::{
    BlockProcess, BlockProcessor, ChainRules, CommitObserver, IncomingBlock, PinnedGenesis,
    ProcessContext, state_from_genesis,
};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::utils::fee_floor::addon_key;
use heartwood_crypto::{Milestones, Network};
use heartwood_indexer::reader::Reader;
use heartwood_indexer::routes::{Context, Request, respond};
use heartwood_indexer::{ChainPin, Health, Index, IndexerObserver, follower::Ingest};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling, selftest};
use heartwood_primitives::{Address, ChainIdentity, Hrp, SigningContext, SigningScope, hex};
use heartwood_state::ApplyContext;
use serde_json::{Value, json};

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};
const HRP: Hrp = Hrp::Tice;
/// A clock far past every slot of a stored chain.
const LATE: u32 = u32::MAX;

struct Rules {
    milestones: Milestones,
    genesis_scope: SigningScope,
    chain_scope: SigningScope,
}

impl ChainRules for Rules {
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

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id")
}

fn read_json(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).expect("a stored file");
    serde_json::from_str(&text).expect("JSON")
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().expect("a text")
}

fn whole(value: &Value, key: &str) -> u64 {
    value[key].as_u64().expect("a number")
}

fn bytes32(value: &str) -> [u8; 32] {
    hex::decode_array::<32>(value).expect("32 bytes of hex")
}

/// The milestone file (one entry, from height 1) of the model configuration `config`, in the form
/// the genesis files of the vectors are written for.
fn milestone_text(config: &Value) -> String {
    let mut addon = serde_json::Map::new();
    for (pair, bytes) in config["addon_bytes"].as_object().expect("addon_bytes") {
        let (group, kind) = pair.split_once(',').expect("a pair");
        let operation =
            OperationKind::from_pair(group.parse().expect("group"), kind.parse().expect("kind"))
                .expect("an operation");
        if let Some(name) = addon_key(operation) {
            addon.insert(name.to_string(), bytes.clone());
        }
    }
    let donations: Vec<Value> = config["donations"]
        .as_array()
        .expect("donations")
        .iter()
        .map(|entry| {
            let address = bytes32(entry[0].as_str().expect("an address"));
            json!({
                "address": Address::from_bytes(address).to_text(HRP),
                "basisPoints": entry[1].clone(),
            })
        })
        .collect();
    let entry = json!({
        "height": 1,
        "activeValidators": whole(config, "active_validators"),
        "blockTime": whole(config, "block_time"),
        "block.headerVersions": [1],
        "transaction.formats": [1],
        "feeBasisPoints": whole(config, "fee_basis_points"),
        "block.maxTransactions": whole(config, "max_transactions"),
        "block.maxPayload": whole(config, "max_payload"),
        "block.maxTransactionBytes": whole(config, "max_tx_bytes"),
        "validator.revokeDelay": whole(config, "revoke_delay"),
        "names.listVersion": 1,
        "vote": {
            "minEntries": whole(config, "vote_min_entries"),
            "maxEntries": whole(config, "vote_max_entries"),
            "maxBasisPointsPerValidator": whole(config, "vote_max_bp"),
            "maxContentBytes": whole(config, "vote_max_content"),
        },
        "dynamicFees.minFee": text(config, "min_fee"),
        "dynamicFees.witnessAllowance": {"ml-dsa-65": whole(config, "witness_allowance")},
        "dynamicFees.addonBytes": addon,
        "burn.minimumAmount": text(config, "burn_minimum"),
        "reward.tiers": config["reward_tiers"].clone(),
        "reward.secondary": text(config, "reward_secondary"),
        "voteWeight.supplyThresholdBasisPoints": whole(config, "supply_threshold_bp"),
        "multisig.maxKeys": whole(config, "multisig_max_keys"),
        "donations": donations,
    });
    json!({ "milestones": [entry] }).to_string()
}

/// `YYYY-MM-DDTHH:MM:SSZ` of seconds since 1970.
fn iso_text(seconds: u64) -> String {
    let days = i64::try_from(seconds / 86_400).expect("days");
    let rest = seconds % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

struct Replayed {
    _dir: PathBuf,
    context: Context,
    tip: u32,
    tip_id: String,
}

impl Drop for Replayed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self._dir);
    }
}

/// Replay the stored chain `name` into an index file and open a context over it.
fn replay(name: &str) -> Replayed {
    selftest::run().expect("the verifier's self-test");
    let genesis_file = read_json(&vectors().join("genesis").join(format!("{name}.json")));
    let chain_file = read_json(&vectors().join("chains").join(format!("{name}.json")));
    let chain_id = whole(&genesis_file, "chain_id");
    let ceremony_id = bytes32(text(&genesis_file, "ceremony_id"));
    let genesis_hash = bytes32(text(&genesis_file, "genesis_hash"));
    let genesis_bytes = hex::decode(text(&genesis_file, "block")).expect("hex");
    let milestones_text = milestone_text(&genesis_file["config"]);
    let scope = |hash, context| SigningScope {
        chain: ChainIdentity {
            chain_id,
            genesis_hash: hash,
            hrp: HRP,
        },
        context,
    };
    let rules = Rules {
        milestones: Milestones::load(&milestones_text, HRP).expect("milestones"),
        genesis_scope: scope([0; 32], SigningContext::Ceremony(ceremony_id)),
        chain_scope: scope(genesis_hash, SigningContext::Chain),
    };
    let pinned = PinnedGenesis {
        genesis_hash,
        ceremony_id,
    };
    let dir = std::env::temp_dir().join(format!(
        "heartwood-indexer-corpus-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("index.sqlite");
    let mut index = Index::open(&path).expect("an index");
    index
        .pin(&ChainPin {
            chain_id,
            genesis_hash,
            ceremony_id,
        })
        .expect("a pin");
    let index = Arc::new(Mutex::new(index));
    let health = Health::new();
    let mut observer = IndexerObserver::new(
        Arc::clone(&index),
        Ingest::new(Arc::new(
            Milestones::load(&milestones_text, HRP).expect("milestones"),
        )),
        genesis_bytes.clone(),
        health.clone(),
    );

    let genesis = state_from_genesis(&rules, &pinned, &genesis_bytes).expect("the genesis block");
    let mut state = genesis.state;
    // The start of a node saves the genesis block, and the observer's reconcile does it.
    observer.restarted(&state);
    let mut tip_id = genesis.id.as_bytes().to_vec();
    for (at, block) in chain_file["blocks"]
        .as_array()
        .expect("blocks")
        .iter()
        .enumerate()
    {
        let bytes = hex::decode(block.as_str().expect("a block")).expect("hex");
        let height = state.height() + 1;
        let processed = BlockProcessor
            .process(
                &mut state,
                &ProcessContext::new(&rules, height, LATE),
                &IncomingBlock {
                    bytes: bytes.clone(),
                },
            )
            .unwrap_or_else(|error| panic!("block {height} (entry {at}) is refused: {error}"));
        observer.applied(&state, &bytes, &processed.applied);
        tip_id = processed.id.as_bytes().to_vec();
    }
    assert_eq!(health.failure(), None, "the observer stopped following");

    let epoch = whole(&genesis_file, "epoch");
    let network = Network::load(
        &json!({
            "name": text(&genesis_file, "network_name"), "chainId": chain_id, "hrp": "tice",
            "genesisHash": hex::encode(&genesis_hash), "epoch": iso_text(epoch),
        })
        .to_string(),
    )
    .expect("the network");
    let context = Context {
        network: Arc::new(network),
        milestones: Arc::new(Milestones::load(&milestones_text, HRP).expect("milestones")),
        software_version: "0.1.0".into(),
        reader: Reader::open(&path, 2).expect("a reader"),
        wake: None,
    };
    Replayed {
        _dir: dir,
        context,
        tip: state.height(),
        tip_id: hex::encode(&tip_id),
    }
}

fn run_chain(name: &str) {
    let replayed = replay(name);
    let corpus = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/corpus")
            .join(format!("{name}.jsonl")),
    )
    .expect("the corpus file");
    let mut lines = corpus.lines();
    let meta: Value = serde_json::from_str(lines.next().expect("a meta line")).expect("JSON");
    let meta = &meta["meta"];
    assert_eq!(
        meta["tip"].as_u64(),
        Some(u64::from(replayed.tip)),
        "{name}: the tip"
    );
    assert_eq!(
        meta["tip_id"].as_str(),
        Some(replayed.tip_id.as_str()),
        "{name}: the tip id"
    );
    let mut differences = Vec::new();
    let mut checked = 0_usize;
    for line in lines {
        let case: Value = serde_json::from_str(line).expect("a case");
        let path = text(&case, "path");
        let body = serde_json::to_vec(&case["request"]).expect("a body");
        let reply = respond(
            &replayed.context,
            Request {
                path,
                method: "POST",
                content_type: Some("application/json"),
                body: &body,
            },
        );
        checked += 1;
        let want_status = u16::try_from(whole(&case, "status")).expect("a status");
        if reply.status != want_status || reply.body != case["response"] {
            differences.push(format!(
                "{}: status {} (want {want_status})\n  got:  {}\n  want: {}",
                text(&case, "id"),
                reply.status,
                shorten(&reply.body.to_string()),
                shorten(&case["response"].to_string()),
            ));
        }
    }
    assert_eq!(
        meta["cases"].as_u64(),
        Some(u64::try_from(checked).expect("count"))
    );
    assert!(
        differences.is_empty(),
        "{name}: {} of {checked} cases differ:\n{}",
        differences.len(),
        differences
            .iter()
            .take(8)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

fn shorten(text: &str) -> String {
    if text.len() > 700 {
        format!("{}...", &text[..700])
    } else {
        text.to_owned()
    }
}

#[test]
fn the_tour_chain_answers_the_corpus_as_the_reference_does() {
    run_chain("tour");
}

#[test]
fn the_devnet_chain_answers_the_corpus_as_the_reference_does() {
    run_chain("devnet-53");
}

#[test]
fn the_donations_chain_answers_the_corpus_as_the_reference_does() {
    run_chain("donations");
}
