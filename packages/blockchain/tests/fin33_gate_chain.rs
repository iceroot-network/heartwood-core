//! The finality-gated set change through the block processor, on chains by slot of four seats whose
//! first milestone entry sets `finality.rulesFrom`, with an election check every round and every
//! second round. Every block is made by the production builders, carries the finality fields an
//! honest forger writes and the set hash of its round with the round's set sequence, and is signed
//! by its producer's valid key; the processor judges each one (rule 4 included).
//!
//! A validator registered in round 1 and voted into the top four is elected at the first check
//! above the genesis round; the change takes effect at the first round start whose parent already
//! has the election block final, the entering validator forges with its own key, and every set hash
//! from then on carries sequence 1 (computed here from the seats the state holds and the count of
//! changes this file saw). A follower that applies the same blocks holds the same state, the rules
//! state included, after every block. A node that is stopped and started again starts from its
//! stored records, which hold the rules state (the chain record's rules part, the tails of the
//! validator and key-index records). Nothing here alters a byte or a signature.
//!
//! Each chain's summary of plain values is judged by the finality reference's judge of enforced
//! chains (`tools/difftest/src/lockstep/gate_check.py`); with `FIN_GATE_SUMMARY_DIR` set it is also
//! written there, which regenerates the stored summaries in `tools/difftest/chains`.

mod common;
mod lifted;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{LATE, Net, POLICY, Scratch};
use heartwood_blockchain::{
    BlockProcessor, ChainRules, CommitObserver, IncomingBlock, Node, NodeConfig, NodeHandle,
    NodeParts, QueueLimits, RestorePath, StartError,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::validator_set_hash;
use heartwood_finality::set_change::Pending;
use heartwood_kernel::ManualClock;
use heartwood_primitives::Address;
use heartwood_primitives::hex;
use heartwood_state::accounts::VoteWeightRules;
use heartwood_state::dpos::rank_all_validators;
use heartwood_state::machine::Applied;
use heartwood_state::validators::ValidatorStatus;
use heartwood_state::{ApplyContext, State};
use lifted::{Lifted, Rules, SEATS};

/// What a chain did at its round starts.
#[derive(Default)]
struct Seen {
    /// (round, election block height, leaving, entering) of each change recorded.
    records: Vec<(u32, u32, Address, Address)>,
    /// (round, the change) of each effect.
    effects: Vec<(u32, Pending)>,
    /// The producers of the blocks after the first effect.
    producers_after: BTreeSet<Address>,
    /// The plain-value summary of the chain that `tools/difftest/src/lockstep/gate_check.py` judges.
    summary: String,
}

fn pending_of(state: &State) -> Option<Pending> {
    state.rules().and_then(|rules| rules.set_change().pending)
}

fn quoted(bytes: &[u8]) -> String {
    format!("\"{}\"", hex::encode(bytes))
}

fn list(items: Vec<String>) -> String {
    format!("[{}]", items.join(","))
}

fn keys_of(state: &State) -> String {
    let table = state.round_keys().expect("a key table");
    let rows: Vec<String> = table
        .seats()
        .iter()
        .map(|seat| {
            format!(
                "{}:{}",
                quoted(seat.validator.as_bytes()),
                quoted(&seat.consensus_key.0)
            )
        })
        .collect();
    format!("{{{}}}", rows.join(","))
}

/// Build the chain of `cadence` up to `last_slot` (every slot forged), judging every block on a
/// follower as well. Answers the chain and what it did.
fn build<'a>(net: &'a Net, cadence: u32, last_slot: u32) -> (Lifted<'a>, Seen) {
    let mut chain = Lifted::new(net);
    let mut follower = net.genesis_state();
    let mut seen = Seen::default();
    let mut sequence = 0;
    let register = chain.register(0, "extraseat");
    let mut summary_rounds: Vec<String> = Vec::new();
    let mut summary_blocks: Vec<String> = Vec::new();
    let genesis_keys = keys_of(&chain.state);
    let genesis_seated = list(
        chain
            .state
            .round()
            .seated()
            .iter()
            .map(|a| quoted(a.as_bytes()))
            .collect(),
    );
    for slot in 1..=last_slot {
        let txs = match slot {
            1 => vec![register.clone()],
            2 => vec![chain.vote(1, "extraseat")],
            _ => Vec::new(),
        };
        let before = chain.state.clone();
        let round = 1 + slot / SEATS;
        let opens = round > before.round().number();
        let parent_finalized = before.finalized_height().expect("a tally");
        let pending = pending_of(&before);
        let bytes = chain.accept(slot, &txs);
        let processed = net
            .process(&mut follower, bytes, LATE)
            .unwrap_or_else(|error| panic!("the follower, slot {slot}: {error}"));
        assert_eq!(follower, chain.state, "slot {slot}");
        let after = &chain.state;
        if opens {
            let params = net.milestones.at(before.height() + 1);
            let ranking = rank_all_validators(
                before.ledger(),
                &VoteWeightRules::from_params(params).expect("the vote rules"),
            )
            .expect("a ranking");
            let resigned: Vec<String> = before
                .ledger()
                .validators()
                .iter()
                .filter(|record| record.status != ValidatorStatus::Active)
                .map(|record| quoted(record.account.as_bytes()))
                .collect();
            let mut seated: BTreeSet<Address> = before.round().seated().iter().copied().collect();
            if let Some(change) = pending.filter(|p| parent_finalized >= p.election_height) {
                assert!(seated.remove(&change.leaving));
                assert!(seated.insert(change.entering));
                sequence += 1;
                seen.effects.push((round, change));
            }
            let held: BTreeSet<Address> = after.round().seated().iter().copied().collect();
            assert_eq!(held, seated, "slot {slot}");
            let recorded = pending_of(after).filter(|p| p.election_height == after.height());
            let recorded_text = match recorded {
                None => "null".to_owned(),
                Some(change) => format!(
                    "{{\"leaving\":{},\"entering\":{},\"election_height\":{}}}",
                    quoted(change.leaving.as_bytes()),
                    quoted(change.entering.as_bytes()),
                    change.election_height
                ),
            };
            summary_rounds.push(format!(
                "{{\"round\":{round},\"opening_height\":{},\"ranking\":{},\"jailed\":[],\"resigned\":{},\"seated\":{},\"keys\":{},\"sequence\":{},\"recorded\":{recorded_text}}}",
                after.height(),
                list(ranking.iter().map(|r| quoted(r.account.as_bytes())).collect()),
                list(resigned),
                list(after.round().seated().iter().map(|a| quoted(a.as_bytes())).collect()),
                keys_of(after),
                after.set_sequence(),
            ));
            if let Some(change) = recorded {
                assert_eq!(round % cadence, 0, "a check runs only in a check round");
                seen.records.push((
                    round,
                    change.election_height,
                    change.leaving,
                    change.entering,
                ));
            }
        } else {
            assert_eq!(pending_of(after), pending, "slot {slot}");
        }
        assert_eq!(after.set_sequence(), sequence, "slot {slot}");
        // The set hash the block carried: the round's seats and keys with the count of changes.
        let seats: Vec<(Address, heartwood_primitives::KeyId)> = (after.round_keys())
            .expect("a key table")
            .seats()
            .iter()
            .map(|seat| (seat.validator, seat.consensus_key))
            .collect();
        let chain_id = &net.chain_scope.chain;
        assert_eq!(
            processed.block.block.validator_set_hash,
            validator_set_hash(chain_id.chain_id, &chain_id.genesis_hash, sequence, &seats),
            "slot {slot}"
        );
        let block = &processed.block.block;
        summary_blocks.push(format!(
            "{{\"height\":{},\"round\":{},\"producer\":{},\"mhpf\":{},\"mhp\":{},\"set_hash\":{},\"finalized\":{},\"expected\":{}}}",
            after.height(),
            after.round().number(),
            quoted(&block.producer),
            block.max_height_previously_forged,
            block.max_height_prevoted,
            quoted(&block.validator_set_hash),
            after.finalized_height().expect("a tally"),
            after.tally().expect("a tally").expected_max_height_prevoted(),
        ));
        if !seen.effects.is_empty() {
            seen.producers_after
                .insert(Address::from_bytes(processed.block.block.producer));
        }
    }
    let id = &net.chain_scope.chain;
    seen.summary = format!(
        "{{\"chain\":{{\"chain_id\":{},\"genesis_hash\":{},\"seats\":{SEATS},\"cadence\":{cadence}}},\"genesis\":{{\"seated\":{genesis_seated},\"keys\":{genesis_keys}}},\"rounds\":{},\"blocks\":{}}}\n",
        id.chain_id,
        quoted(&id.genesis_hash),
        list(summary_rounds),
        list(summary_blocks)
    );
    // FIN_GATE_SUMMARY_DIR set: the summary is also written there, to regenerate the stored ones.
    if let Ok(dir) = std::env::var("FIN_GATE_SUMMARY_DIR") {
        std::fs::write(
            format!("{dir}/gate-c{cadence}-s{last_slot}.json"),
            &seen.summary,
        )
        .expect("the summary is written");
    }
    (chain, seen)
}

/// The finality reference's judge of enforced chains (`gate_check.py`) on the summary of a chain: it
/// must accept it. The answer is the judge's JSON with sorted keys, `ok` the last of them.
fn judged(summary: &str) {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/difftest/src/lockstep/gate_check.py");
    let mut child = Command::new("python3")
        .args(["-I", "-B"])
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3 runs the judge");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(summary.as_bytes())
        .expect("the summary");
    let output = child.wait_with_output().expect("the judge's answer");
    let answer = String::from_utf8(output.stdout).expect("text");
    assert!(
        answer.contains(r#""errors": []"#) && answer.trim_end().ends_with(r#""ok": true}"#),
        "{answer}"
    );
}

#[test]
fn at_a_cadence_of_one_the_first_check_is_in_round_two_and_the_change_waits_for_finality() {
    let net = lifted::net_enforced(1);
    let (chain, seen) = build(&net, 1, 60);
    judged(&seen.summary);
    let entering = net.others[0].address;
    assert_eq!(seen.records.len(), 1, "{:?}", seen.records);
    let (round, election, _, entered) = seen.records[0];
    assert_eq!(round, 2, "the first check is in round 2");
    assert_eq!(entered, entering);
    assert_eq!(seen.effects.len(), 1);
    let (effect_round, change) = seen.effects[0];
    assert_eq!(change.election_height, election);
    assert!(
        effect_round > 2,
        "the change waits for the election block to be final"
    );
    assert!(
        seen.producers_after.contains(&entering),
        "the entering validator forges with its own key"
    );
    assert_eq!(chain.state.set_sequence(), 1);
}

#[test]
fn at_a_cadence_of_two_the_checks_are_in_the_even_rounds() {
    let net = lifted::net_enforced(2);
    let (chain, seen) = build(&net, 2, 60);
    judged(&seen.summary);
    assert_eq!(seen.records.len(), 1, "{:?}", seen.records);
    assert_eq!(seen.records[0].0, 2);
    assert_eq!(seen.effects.len(), 1);
    assert!(seen.effects[0].0 > 2);
    assert_eq!(chain.state.set_sequence(), 1);
}

/// Every state a node held, after each applied block and at each start.
#[derive(Clone)]
enum Held {
    Applied(State),
    Started(State),
}

type Log = Arc<Mutex<Vec<Held>>>;

struct Observer(Log);

impl CommitObserver for Observer {
    fn applied(&mut self, state: &State, _block: &[u8], _applied: &Applied) {
        let mut log = self.0.lock().expect("the log");
        log.push(Held::Applied(state.clone()));
    }

    fn reverted(&mut self, _state: &State) {}

    fn restarted(&mut self, state: &State) {
        let mut log = self.0.lock().expect("the log");
        log.push(Held::Started(state.clone()));
    }
}

fn spawn(net: &Arc<Net>, scratch: &Scratch, log: &Log) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let mut parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    parts.observer = Box::new(Observer(Arc::clone(log)));
    Node::spawn(config, parts, BlockProcessor).expect("the node starts")
}

fn wait_height(handle: &NodeHandle, height: u32) {
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if handle.status().expect("a status").height >= height {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for height {height}");
}

/// A node applies the chain in two runs; its second start reads the state back from the stored
/// records and holds the state it held at the stop, the pending change included; at the end it
/// holds the builder's state, and a start from the store reads it back.
#[test]
fn a_node_of_an_enforced_chain_starts_from_its_records_and_keeps_the_pending_change() {
    let net = Arc::new(lifted::net_enforced(1));
    let (chain, seen) = build(&net, 1, 40);
    let blocks = chain.blocks.clone();
    let last = chain.state.clone();
    let (_, election, _, _) = seen.records[0];
    // Stop right after the election block, while the change is pending.
    let cut = usize::try_from(election - 1).expect("an index");
    let scratch = Scratch::new("fin33-gate-restart");
    let log: Log = Arc::default();
    let mut from = 0;
    for until in [cut, blocks.len()] {
        let node = spawn(&net, &scratch, &log);
        let handle = node.handle();
        for bytes in &blocks[from..until] {
            let incoming = IncomingBlock {
                bytes: bytes.clone(),
            };
            handle
                .handle_incoming_block(incoming, false)
                .expect("queued");
        }
        wait_height(&handle, 1 + u32::try_from(until).expect("a height"));
        node.stop().expect("a clean stop");
        from = until;
    }
    let held = log.lock().expect("the log").clone();
    let mut at_cut = None;
    let mut starts = Vec::new();
    for event in &held {
        match event {
            Held::Applied(state) if state.height() == election => at_cut = Some(state.clone()),
            Held::Applied(_) => {}
            Held::Started(state) => starts.push(state.clone()),
        }
    }
    let at_cut = at_cut.expect("the state at the election block");
    assert!(pending_of(&at_cut).is_some());
    assert_eq!(starts.len(), 2);
    assert_eq!(
        starts[1], at_cut,
        "the second start holds the pending change"
    );
    let mut store = scratch.open();
    let restored =
        heartwood_blockchain::restore(&mut store, net.as_ref(), &net.pinned, &net.genesis.bytes)
            .expect("a start");
    assert_eq!(restored.path, RestorePath::FromRecords);
    assert_eq!(restored.reason, None);
    assert_eq!(restored.state, last);
}

/// The rules of `net` with other milestone entries: the same genesis block, another configuration.
struct Configured {
    net: Arc<Net>,
    milestones: Milestones,
}

impl ChainRules for Configured {
    fn milestones(&self) -> &Milestones {
        &self.milestones
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        ApplyContext {
            height: 1,
            params: self.milestones.at(1),
            scope: &self.net.genesis_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        ApplyContext {
            height,
            params: self.milestones.at(height),
            scope: &self.net.chain_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }
}

/// A node of an enforced chain (a check every round) is stopped; a start whose first milestone
/// entry differs only in a legal value (a check every second round) is refused before the records
/// are read, and a start with the configuration the chain applied reads them back.
#[test]
fn a_start_of_an_enforced_chain_refuses_a_changed_milestone_entry() {
    let net = Arc::new(lifted::net_enforced(1));
    let (chain, _) = build(&net, 1, 12);
    let blocks = chain.blocks.clone();
    let scratch = Scratch::new("fin33-gate-entries");
    let log: Log = Arc::default();
    let node = spawn(&net, &scratch, &log);
    let handle = node.handle();
    for bytes in &blocks {
        let incoming = IncomingBlock {
            bytes: bytes.clone(),
        };
        handle
            .handle_incoming_block(incoming, false)
            .expect("queued");
    }
    wait_height(&handle, 1 + u32::try_from(blocks.len()).expect("a height"));
    node.stop().expect("a clean stop");

    let changed = Configured {
        net: Arc::clone(&net),
        milestones: lifted::milestones_enforced(2),
    };
    let mut store = scratch.open();
    let refused =
        heartwood_blockchain::restore(&mut store, &changed, &net.pinned, &net.genesis.bytes);
    assert!(
        matches!(refused, Err(StartError::Milestones { height: 1 })),
        "a changed first entry is refused at the start"
    );
    let restored =
        heartwood_blockchain::restore(&mut store, net.as_ref(), &net.pinned, &net.genesis.bytes)
            .expect("a start");
    assert_eq!(restored.path, RestorePath::FromRecords);
    assert_eq!(restored.reason, None);
    assert_eq!(restored.state, chain.state);
}
