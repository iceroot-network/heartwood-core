//! The production state machine's half of the sequences of blocks.
//!
//! The oracle (`id_model_server.py`) runs a scenario on the reference model with the public keys of
//! a pool whose secrets this module holds. Whenever the model needs a signature (a proof of
//! possession, a transaction witness) it asks, on the same pipe, for the signature of one pool key
//! over the message the specification defines, and this module makes it. The blocks that come back
//! are therefore chains of the specification with real signatures.
//!
//! This module then applies the same blocks with the production state machine and the production
//! handlers (which verify every signature) and compares, after the genesis block and after every
//! block: the tip, the hash of each of the eight sections of the state digest (CSD-2), the height
//! digest and the running chain digest, and `State::check`. For each transaction the model refused,
//! the production machine is given the block's accepted transactions before it and then that one,
//! and must refuse it with the same code.
//!
//! Every signature made here is a valid signature of the message asked for, by the key that is
//! asked for. No signature is altered, no witness is made to mismatch, and nothing is verified
//! that was tampered with.

use std::collections::BTreeMap;

use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::AnySignature;
use heartwood_primitives::hex;
use heartwood_primitives::mldsa::{MlDsaSeed, sign_deterministic};
use heartwood_state::digest::SECTION_NAMES;
use heartwood_state::machine::BlockInput;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::id_model::{Oracle, StateReport};
use crate::id_model_world::{Chain, ChainError, tx_rules};

/// A pool of keys made from fixed seeds, so that a run repeats exactly. A key is made when the
/// oracle first asks for its index.
#[derive(Default)]
pub struct KeyPool {
    seeds: BTreeMap<usize, MlDsaSeed>,
}

impl KeyPool {
    /// An empty pool.
    pub fn new() -> KeyPool {
        KeyPool::default()
    }

    /// The seed of key `index`: the hash of a fixed text and the index.
    fn seed(&mut self, index: usize) -> &MlDsaSeed {
        self.seeds.entry(index).or_insert_with(|| {
            let mut hasher = Sha256::new();
            hasher.update(b"difftest id-model key pool/");
            hasher.update(u64::try_from(index).unwrap_or(u64::MAX).to_le_bytes());
            let bytes: [u8; 32] = hasher.finalize().into();
            MlDsaSeed::from_bytes(Zeroizing::new(bytes))
        })
    }

    /// The public key `index`, as hexadecimal text.
    pub fn public_key(&mut self, index: usize) -> String {
        hex::encode(self.seed(index).public_key().as_bytes())
    }

    /// The signature of key `index` over `message`.
    pub fn sign(&mut self, index: usize, message: &[u8]) -> Result<AnySignature, String> {
        sign_deterministic(self.seed(index), b"", message)
            .map_err(|e| format!("signing failed: {e:?}"))
    }
}

/// Switch the oracle to the pool: its keys are fetched by index as the scenarios take them.
pub fn send_pool(oracle: &mut Oracle) -> Result<(), String> {
    let answer = oracle.ask("pool", json!({}))?;
    if answer["pool"] != true {
        return Err(format!("the oracle did not take the pool: {answer}"));
    }
    Ok(())
}

/// Ask the oracle for a scenario, answering its requests for keys and signatures from `pool`.
pub fn ask_sequence(oracle: &mut Oracle, pool: &mut KeyPool, args: Value) -> Result<Value, String> {
    oracle.ask_with("sequence", args, &mut |call, args| match call {
        "key" => {
            let index = args["index"]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or("a key index")?;
            Ok(json!({"key": pool.public_key(index)}))
        }
        "sign" => {
            let key = args["key"]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or("a key index")?;
            let message = hex::decode(args["message"].as_str().ok_or("a message")?)
                .map_err(|_| "the message is not hex".to_string())?;
            let signature = pool.sign(key, &message)?;
            Ok(json!({"sig": hex::encode(signature.as_bytes())}))
        }
        other => Err(format!("the oracle asked for {other}")),
    })
}

fn bytes_of(value: &Value) -> Result<Vec<u8>, String> {
    hex::decode(value.as_str().ok_or("a hex string was expected")?)
        .map_err(|_| "a hex string was expected".to_string())
}

fn array_of(value: &Value) -> Result<[u8; 32], String> {
    <[u8; 32]>::try_from(bytes_of(value)?.as_slice()).map_err(|_| "32 bytes were expected".into())
}

/// Compare the digests of the production state (not the running chain digest) with the model's,
/// and run the state check.
fn compare_state_digests(
    chain: &Chain,
    height_digest: &Value,
    sections: &Value,
    label: &str,
    report: &mut StateReport,
) -> Result<(), String> {
    let digests = chain.digests()?;
    report.digests = report.digests.saturating_add(1);
    let sections_model = sections.as_array().ok_or("the model gave no sections")?;
    for (index, name) in SECTION_NAMES.iter().enumerate() {
        let model = bytes_of(sections_model.get(index).ok_or("a section is missing")?)?;
        if digests.sections.get(index).map(<[u8; 32]>::as_slice) != Some(model.as_slice()) {
            report.miss(format!(
                "{label}: the {name} section differs from the model's"
            ));
        }
    }
    if digests.height_digest != array_of(height_digest)? {
        report.miss(format!(
            "{label}: the height digest differs from the model's"
        ));
    }
    if let Err(error) = chain.state().check() {
        report.miss(format!("{label}: the state check fails: {error}"));
    }
    Ok(())
}

/// [`compare_state_digests`], and the running chain digest after the height.
fn compare_digests(
    chain: &Chain,
    height_digest: &Value,
    sections: &Value,
    chain_digest: &Value,
    label: &str,
    report: &mut StateReport,
) -> Result<(), String> {
    compare_state_digests(chain, height_digest, sections, label, report)?;
    if chain.digests()?.chain_digest != array_of(chain_digest)? {
        report.miss(format!(
            "{label}: the chain digest differs from the model's"
        ));
    }
    Ok(())
}

/// Judge one scenario's answer with the production state machine.
pub fn check_state(answer: &Value, report: &mut StateReport) -> Result<(), String> {
    if answer["signed"] != true {
        return Err("the oracle did not sign the scenario".into());
    }
    let genesis = bytes_of(&answer["genesis_block"])?;
    let mut chain = match Chain::start(
        &answer["config"],
        array_of(&answer["ceremony_id"])?,
        &genesis,
    ) {
        Ok(chain) => chain,
        Err(why) => {
            report.miss(format!(
                "genesis: production refuses the model's genesis block: {why}"
            ));
            return Ok(());
        }
    };
    report.chains = report.chains.saturating_add(1);
    if chain.tip_id().as_bytes().as_slice() != array_of(&answer["genesis_hash"])?.as_slice() {
        report.miss("genesis: the block id differs from the model's".into());
    }
    compare_digests(
        &chain,
        &answer["genesis_height_digest"],
        &answer["genesis_sections"],
        &answer["genesis_digest"],
        "genesis",
        report,
    )?;
    let rules = tx_rules(&answer["config"])?;
    // the model's height digest and section hashes at each height, from the genesis block up
    let mut model_digests = vec![(
        answer["genesis_height_digest"].clone(),
        answer["genesis_sections"].clone(),
    )];
    for block in answer["blocks"].as_array().ok_or("no blocks")? {
        let height = block["height"].as_u64().unwrap_or(0);
        let label = format!("block {height}");
        let wire = bytes_of(&block["block"])?;
        let decoded = decode_block(&wire, |version, _| version == 1, false)
            .map_err(|e| format!("{label}: the block does not decode: {}", e.code()))?;
        let transactions: Vec<Transaction<Operation>> = decoded
            .transactions
            .iter()
            .map(|bytes| Transaction::decode(bytes, &rules))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{label}: a transaction does not decode: {}", e.code()))?;
        // the transactions the model refused, judged on the state before this block
        for refusal in block["refused"].as_array().ok_or("no refusals")? {
            judge_refusal(
                &mut chain,
                &decoded.header,
                &transactions,
                refusal,
                &rules,
                &label,
                report,
            )?;
        }
        let input = BlockInput {
            header: &decoded.header,
            id: decoded.id,
            transactions: &transactions,
        };
        if let Err(error) = chain.apply_input(&input) {
            report.miss(format!(
                "{label}: production refuses the model's block: {error}"
            ));
            return Ok(());
        }
        report.blocks = report.blocks.saturating_add(1);
        if chain.tip_id().as_bytes().as_slice() != array_of(&block["block_id"])?.as_slice() {
            report.miss(format!(
                "{label}: the tip differs from the model's block id"
            ));
        }
        compare_digests(
            &chain,
            &block["height_digest"],
            &block["sections"],
            &block["digest"],
            &label,
            report,
        )?;
        model_digests.push((block["height_digest"].clone(), block["sections"].clone()));
    }
    // the chain is taken back block by block; the state at each height is the one the model had
    for height in (1..model_digests.len()).rev() {
        let label = format!("revert to height {height}");
        if let Err(why) = chain.revert_last() {
            report.miss(format!("{label}: {why}"));
            return Ok(());
        }
        report.reverts = report.reverts.saturating_add(1);
        if let Some((height_digest, sections)) = model_digests.get(height - 1) {
            compare_state_digests(&chain, height_digest, sections, &label, report)?;
        }
    }
    Ok(())
}

/// The production machine is given the accepted transactions that preceded a refused one in its
/// block, and then the refused one; the block is refused at that transaction with the model's code.
fn judge_refusal(
    chain: &mut Chain,
    header: &heartwood_crypto::blocks::BlockHeader,
    accepted: &[Transaction<Operation>],
    refusal: &Value,
    rules: &heartwood_crypto::transactions::TxRules,
    label: &str,
    report: &mut StateReport,
) -> Result<(), String> {
    let Some(before) = refusal["accepted_before"].as_u64() else {
        // refused before a transaction was built (the block was full): nothing to hand over
        report.not_judged = report.not_judged.saturating_add(1);
        return Ok(());
    };
    let Some(text) = refusal.get("t") else {
        report.not_judged = report.not_judged.saturating_add(1);
        return Ok(());
    };
    let code = refusal["code"].as_str().unwrap_or("?");
    let before = usize::try_from(before).map_err(|e| e.to_string())?;
    let refused = match Transaction::<Operation>::decode(&bytes_of(text)?, rules) {
        Ok(tx) => tx,
        Err(error) => {
            // a refusal of the format, before any state is read
            report.refusals = report.refusals.saturating_add(1);
            if error.code() != code {
                report.miss(format!(
                    "{label}: the model refuses a transaction with {code}, the decoder with {}",
                    error.code()
                ));
            }
            return Ok(());
        }
    };
    let mut candidate: Vec<Transaction<Operation>> =
        accepted.iter().take(before).cloned().collect();
    candidate.push(refused);
    // the header describes the transactions it is given, so that no row about the body is the one
    // that refuses (the roots are judged before a block reaches the state machine)
    let mut shifted = *header;
    shifted.number_of_transactions = u32::try_from(candidate.len()).map_err(|e| e.to_string())?;
    shifted.total_fee = candidate.iter().map(|t| t.unsigned().fee).sum();
    shifted.payload_length = u32::try_from(candidate.iter().map(Transaction::len).sum::<usize>())
        .map_err(|e| e.to_string())?;
    let input = BlockInput {
        header: &shifted,
        id: heartwood_crypto::blocks::header_id(&shifted).map_err(|e| e.to_string())?,
        transactions: &candidate,
    };
    report.refusals = report.refusals.saturating_add(1);
    let expected_index = before;
    match chain.apply_input(&input) {
        Err(ChainError::Transaction { index, code: got }) => {
            if got != code || index != expected_index {
                report.miss(format!(
                    "{label}: the model refuses transaction {expected_index} with {code}, production refuses transaction {index} with {got}"
                ));
            }
        }
        Err(other) => report.miss(format!(
            "{label}: the model refuses with {code}, production fails otherwise: {other}"
        )),
        Ok(()) => {
            // the block should have been refused for its header at least; if it was taken, the
            // chain is no longer the model's and nothing after this can be compared
            return Err(format!(
                "{label}: production accepted a block holding a transaction the model refused ({code})"
            ));
        }
    }
    Ok(())
}
