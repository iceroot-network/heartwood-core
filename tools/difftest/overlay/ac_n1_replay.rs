//! The replayer of the N-1 comparison (`make nminus1`): the stored chain of a genesis file and a chain
//! file (the form of `vectors/id/{genesis,chains}`, here by slot), applied block by block by this release's
//! state machine and handlers with the round rules of the milestones, one line per height: `<height> <the
//! height digest, hex>`.
//!
//! This file is the whole of the previous release's side. `tools/difftest/ac-n1-prev.sh` copies it into a
//! scratch checkout of the previous release as `tools/difftest/src/bin/ac_n1_replay.rs`, adds its `[[bin]]`
//! entry there and builds it; it uses only what that release's `heartwood-difftest` and crates have, so the
//! same source runs on both releases (this release's harness includes the file as a module and calls
//! [`replay`] for the chains without a later entry). Nothing in it signs, crafts or edits a block.
//!
//! Exit status 0 when every block was applied, 1 when a block was refused (the line `ERROR <message>` is
//! printed after the lines of the heights that were applied), 2 for a wrong command line.

use std::process::ExitCode;

use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_difftest::id_model_world::{Chain, tx_rules};
use heartwood_primitives::hex;
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling};
use heartwood_primitives::{ChainIdentity, Hrp, SigningContext, SigningScope};
use heartwood_state::digest;
use heartwood_state::machine::{BlockInput, State};
use heartwood_state::milestone_values::round_rules;
use heartwood_transactions::Handlers;
use serde_json::Value;

/// The signature checks of the state machine's runs, as the node's tests have them.
pub const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// The height digest of `state`, hex.
pub fn height_digest(state: &State) -> Result<String, String> {
    let csd = digest::csd2(state).map_err(|e| format!("digest: {e}"))?;
    Ok(hex::encode(&csd.height_digest))
}

/// The height digest after the genesis block and after each of `wires`, the blocks of a chain by slot.
pub fn replay(genesis: &Value, wires: &[Vec<u8>]) -> Result<Vec<String>, String> {
    let ceremony =
        hex::decode_array::<32>(genesis["ceremony_id"].as_str().ok_or("no ceremony_id")?)
            .map_err(|_| "the ceremony id")?;
    let block = hex::decode(genesis["block"].as_str().ok_or("no genesis block")?)
        .map_err(|_| "the genesis block is not hex")?;
    let config = &genesis["config"];
    let chain = Chain::start(config, ceremony, &block)?;
    let milestones = chain.milestones();
    let rules = tx_rules(config)?;
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: config["chain_id"].as_u64().ok_or("no chain_id")?,
            genesis_hash: *chain.tip_id().as_bytes(),
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
    let mut state = chain.state().clone();
    let mut out = vec![height_digest(&state)?];
    for wire in wires {
        let block = decode_block(wire, |version, _| version == 1, false)
            .map_err(|e| format!("a block: {}", e.code()))?;
        let height = block.header.height;
        let transactions: Vec<Transaction<Operation>> = block
            .transactions
            .iter()
            .map(|bytes| Transaction::decode(bytes, &rules))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("height {height}: a transaction: {}", e.code()))?;
        let input = BlockInput {
            header: &block.header,
            id: block.id,
            transactions: &transactions,
        };
        let round = round_rules(milestones, height).map_err(|e| format!("height {height}: {e}"))?;
        state
            .apply_block_in(
                &round,
                &Handlers,
                milestones.at(height),
                &scope,
                &POLICY,
                &input,
            )
            .map_err(|e| format!("height {height}: {e}"))?;
        out.push(height_digest(&state)?);
    }
    Ok(out)
}

fn read(path: &str) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))
}

fn run(genesis_path: &str, chain_path: &str) -> Result<(), String> {
    let genesis = read(genesis_path)?;
    let chain_file = read(chain_path)?;
    let wires = chain_file["blocks"]
        .as_array()
        .ok_or("no blocks")?
        .iter()
        .map(|wire| {
            hex::decode(wire.as_str().ok_or("a block is not text")?)
                .map_err(|_| "a block is not hex".to_owned())
        })
        .collect::<Result<Vec<_>, String>>()?;
    for (index, digest) in replay(&genesis, &wires)?.iter().enumerate() {
        println!("{} {digest}", index + 1);
    }
    Ok(())
}

#[allow(dead_code)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [genesis, chain] = args.as_slice() else {
        eprintln!("usage: ac-n1-replay GENESIS.json CHAIN.json");
        return ExitCode::from(2);
    };
    match run(genesis, chain) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!("ERROR {message}");
            ExitCode::FAILURE
        }
    }
}
