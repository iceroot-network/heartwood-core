//! The operations of the specification vectors on the genesis block: `genesis_build` (the builder
//! of `heartwood-crypto::genesis`) and `genesis_refusal` (the genesis rules of `heartwood-state`).
//!
//! `genesis_build` reads the signed transactions of a record (or, for a named chain, of the stored
//! genesis block of `vectors/id/genesis/<chain>.json`), gives the issuance lines to the builder's
//! distribution profile and the signed requests to their slots, builds the block, has the builder
//! verify its own output, applies the block with the production state machine and answers the
//! ceremony id, the block, its id and header and the digests of the state after it. The milestone
//! values are those of the model configuration of the stored devnet chain (the record carries
//! none), with the chain id, the number of validators and, as the vector generator has it, a
//! revoke delay of twice the number of validators (the generator's `Config(chain_id,
//! active_validators=n, revoke_delay=2n)`).
//!
//! `genesis_refusal` reads the transactions of the record under the genesis rules, makes the
//! genesis block of the ceremony from them with the block factory, and has the state machine apply
//! it: the first refusal, of the decoder or of the genesis rules, is the answer.
//!
//! Nothing here makes or alters a signature or a byte: the transactions are the stored ones.

use heartwood_crypto::blocks::{BodyEntry, build_genesis_block, decode_genesis_block, header_id};
use heartwood_crypto::genesis::{
    DistributionLine, DistributionSpec, GenesisInputs, GenesisProfile, SignedRegistration,
    SignedTransaction, build, verify,
};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::codec::TxRules;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::{Milestones, Network};
use heartwood_primitives::mldsa::selftest;
use heartwood_primitives::{Hrp, hex, signing};
use serde_json::{Value, json};

use super::id_blocks::header_json;
use super::{Case, Outcome, Verdict, array32, failed, number, output, refused, text};
use crate::id_model_world::{Chain, milestone_text};

type Tx = Transaction<Operation>;

/// The ceremony of a record: what the ceremony id and the network are made from.
struct Ceremony {
    chain_id: u64,
    network_name: String,
    epoch: u32,
    nonce: [u8; 32],
}

impl Ceremony {
    fn of(input: &Value) -> Outcome<Ceremony> {
        Ok(Ceremony {
            chain_id: number(input, "chain_id")?,
            network_name: text(input, "network_name")?.to_owned(),
            epoch: u32::try_from(number(input, "epoch")?).map_err(|_| failed("epoch"))?,
            nonce: array32(input, "nonce")?,
        })
    }

    fn id(&self) -> Outcome<[u8; 32]> {
        signing::ceremony_id(self.chain_id, &self.network_name, self.epoch, &self.nonce)
            .map_err(|e| failed(format!("the ceremony id: {e}")))
    }
}

/// `seconds` since 1970-01-01 as `YYYY-MM-DDTHH:MM:SSZ`, the form of `network.json`; `None` when
/// the year does not fit four digits.
pub(super) fn epoch_text(seconds: u64) -> Option<String> {
    let days = i64::try_from(seconds / 86_400).ok()?;
    let rest = seconds % 86_400;
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year <= 9_999).then(|| {
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            rest / 3_600,
            rest % 3_600 / 60,
            rest % 60
        )
    })
}

fn read(path: &std::path::Path) -> Outcome<Value> {
    let text =
        std::fs::read_to_string(path).map_err(|e| failed(format!("{}: {e}", path.display())))?;
    serde_json::from_str(&text).map_err(|e| failed(format!("{}: {e}", path.display())))
}

/// The stored genesis file of the chain `name`.
pub(super) fn stored_genesis(name: &str) -> Outcome<Value> {
    read(
        &crate::id_vectors::default_dir()
            .join("genesis")
            .join(format!("{name}.json")),
    )
}

/// The model configuration of the records that carry none: the stored development chain's, with the
/// chain id and the number of validators of the record and the revoke delay of twice their number.
fn config_of(ceremony: &Ceremony, validators: u64) -> Outcome<Value> {
    let mut config = stored_genesis("devnet-53")?["config"].clone();
    config["chain_id"] = json!(ceremony.chain_id);
    config["active_validators"] = json!(validators);
    config["revoke_delay"] = json!(validators.saturating_mul(2));
    Ok(config)
}

fn genesis_rules() -> TxRules {
    TxRules::default().for_genesis()
}

pub(super) fn decode_genesis_tx(bytes: &[u8]) -> Result<Tx, &'static str> {
    Tx::decode(bytes, &genesis_rules()).map_err(|e| e.code())
}

fn transactions_of(input: &Value) -> Outcome<Vec<Vec<u8>>> {
    input["transactions"]
        .as_array()
        .ok_or_else(|| failed("no transactions"))?
        .iter()
        .map(|t| {
            hex::decode(t.as_str().ok_or_else(|| failed("a hex transaction"))?)
                .map_err(|_| failed("a hex transaction"))
        })
        .collect()
}

/// The inputs of the distribution profile for `transactions`: the issuance records give the
/// lines, every other transaction goes to the slot of its kind (a registration to the validators,
/// a conversion to the pool conversions, anything else to the names).
fn inputs_of(
    ceremony: &Ceremony,
    config: &Value,
    transactions: &[Vec<u8>],
) -> Outcome<GenesisInputs> {
    let network = Network::load(
        &json!({
            "name": ceremony.network_name,
            "chainId": ceremony.chain_id,
            "hrp": "tice",
            "genesisHash": null,
            "epoch": epoch_text(u64::from(ceremony.epoch)).ok_or_else(|| failed("epoch"))?,
            "token": {"symbol": "ROOT", "decimals": 18},
            "slip44": 1,
            "ports": {"p2p": 27668, "api": 27669, "indexer": 27670},
        })
        .to_string(),
    )
    .map_err(|e| failed(format!("the network: {e}")))?;
    let milestones = Milestones::load(&milestone_text(config).map_err(failed)?, Hrp::Tice)
        .map_err(|e| failed(format!("the milestones: {e:?}")))?;
    let mut inputs = GenesisInputs {
        network,
        milestones,
        profile: GenesisProfile::Distribution(DistributionSpec {
            pools: Vec::new(),
            lines: Vec::new(),
        }),
        ceremony_nonce: ceremony.nonce,
        validator_requests: Vec::new(),
        pool_conversions: Vec::new(),
        names: Vec::new(),
        excluded_keys: None,
    };
    let mut lines = Vec::new();
    for bytes in transactions {
        let request = SignedTransaction(bytes.clone());
        let tx = decode_genesis_tx(bytes).map_err(|c| failed(format!("a transaction: {c}")))?;
        match &tx.unsigned().operation {
            Operation::GenesisIssue(issue) => {
                lines.extend(issue.lines.iter().map(|l| DistributionLine {
                    recipient: l.recipient,
                    amount: l.amount,
                }));
            }
            Operation::ValidatorRegister(_) => {
                inputs.validator_requests.push(SignedRegistration(request));
            }
            Operation::MultisigRegister(_) => inputs.pool_conversions.push(request),
            _ => inputs.names.push(request),
        }
    }
    inputs.profile = GenesisProfile::Distribution(DistributionSpec {
        pools: Vec::new(),
        lines,
    });
    Ok(inputs)
}

/// `genesis_build`: the block the builder makes from the signed inputs, and the state it gives.
pub(super) fn genesis_build(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let (ceremony, config, transactions, named) = match input.get("genesis") {
        Some(name) => {
            let file = stored_genesis(name.as_str().ok_or_else(|| failed("a chain name"))?)?;
            let ceremony = Ceremony {
                chain_id: number(&file, "chain_id")?,
                network_name: text(&file, "network_name")?.to_owned(),
                epoch: u32::try_from(number(&file, "epoch")?).map_err(|_| failed("epoch"))?,
                nonce: array32(&file, "ceremony_nonce")?,
            };
            let stored = hex::decode(text(&file, "block")?)
                .map_err(|_| failed("the stored genesis block is not hex"))?;
            let block = decode_genesis_block(&stored, |version, _| version == 1)
                .map_err(|e| failed(format!("the stored genesis block: {}", e.code())))?;
            let transactions = block.transactions.iter().map(|t| t.to_vec()).collect();
            (ceremony, file["config"].clone(), transactions, true)
        }
        None => {
            let ceremony = Ceremony::of(input)?;
            let config = config_of(&ceremony, number(input, "active_validators")?)?;
            (ceremony, config, transactions_of(input)?, false)
        }
    };
    selftest::run().map_err(|e| failed(format!("the verifier's self-test: {e:?}")))?;
    let inputs = inputs_of(&ceremony, &config, &transactions)?;
    let made = match build(&inputs) {
        Ok(made) => made,
        Err(error) => return refused(error.code()),
    };
    verify(&made, &inputs)
        .map_err(|e| failed(format!("the builder does not verify its block: {e}")))?;
    let chain = Chain::start_coded(&config, made.ceremony_id, &made.block.bytes)
        .map_err(|e| failed(format!("the state machine refuses the built block: {e}")))?;
    let digests = chain.digests().map_err(failed)?;
    let mut answer = json!({
        "ceremony_id": hex::encode(&made.ceremony_id),
        "block_id": hex::encode(&made.genesis_hash),
        "header": header_json(&made.block.header),
        "state": hex::encode(&digests.height_digest),
    });
    if named {
        answer["block_length"] = json!(made.block.bytes.len());
        answer["chain_digest"] = json!(hex::encode(&digests.chain_digest));
    } else {
        answer["block"] = json!(hex::encode(&made.block.bytes));
    }
    output(answer)
}

/// `genesis_refusal`: the first refusal of the genesis rules for the transactions of a record.
pub(super) fn genesis_refusal(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let ceremony = Ceremony::of(input)?;
    let config = config_of(&ceremony, number(input, "active_validators")?)?;
    let id = ceremony.id()?;
    let mut decoded = Vec::new();
    for bytes in transactions_of(input)? {
        match decode_genesis_tx(&bytes) {
            Ok(tx) => decoded.push((bytes, tx)),
            Err(code) => return refused(code),
        }
    }
    let entries: Vec<BodyEntry<'_>> = decoded
        .iter()
        .map(|(bytes, tx)| BodyEntry {
            id: tx.id().0,
            transaction: bytes,
            witness: tx.witness_bytes(),
        })
        .collect();
    let block = build_genesis_block(id, &entries)
        .map_err(|e| failed(format!("the genesis block is not written: {e}")))?;
    if header_id(&block.header).map_err(|e| failed(e.to_string()))? != block.id {
        return Err(failed("the factory's block id is not its header's"));
    }
    match Chain::start_coded(&config, id, &block.bytes) {
        Ok(_) => output(json!({ "accepted": true })),
        Err(error) => match error.code() {
            Some(code) => refused(code),
            None => Err(failed(format!("the genesis block is not judged: {error}"))),
        },
    }
}
