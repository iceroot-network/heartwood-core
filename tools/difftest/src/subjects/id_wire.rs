//! The operations of the specification vectors on the attestation of the wire protocol.
//!
//! - `attestation_message`: the body, its digest and the signing message of an attestation, from
//!   `heartwood_p2p_wire::attestation`; a version outside the limits is its `bad_attestation`.
//! - `attestation_object`: the object of a body and the genuine signature the record carries; the
//!   signing message is the one the production code makes, the object is written and read back by
//!   the production codec and the signature is verified with the public key of the record (a
//!   signature over another message would verify false).
//! - `attestation_accept`: an object offered to the node's attestation store, over a chain view
//!   whose tip is in the node's round and whose validators are those of the stored chain after
//!   `after_height` blocks, replayed by the production state machine. The consensus key of a
//!   validator for a round is the node's own rule (`heartwood_core::app::chain::key_in_force`).
//!
//! Nothing here makes or alters a signature: the objects are those of the records.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use heartwood_core::app::chain::key_in_force;
use heartwood_crypto::{Milestones, Network};
use heartwood_p2p::attestation::{self, AttestationStore, Ignored};
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::testing::server::FakeChain;
use heartwood_p2p::view::{BlockPing, ChainView, ValidatorInfo};
use heartwood_p2p_wire::attestation::{
    Attestation, AttestationBody, BadAttestation, decode, encode,
};
use heartwood_primitives::mldsa::{
    AfterAccept, AnyPublicKey, AnySignature, CrossCheckPolicy, InputKind, Sampling, VerifyOutcome,
    selftest,
};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{Address, ChainIdentity, Hrp, SchemeId, hex};
use heartwood_state::validators::ValidatorRecord;
use serde_json::{Value, json};

use super::{
    Case, Outcome, Run, Verdict, array32, bytes, failed, number, output, refused, small, text,
};
use crate::id_model_world::{Chain, milestone_text};

/// The operations of this module, by the name the manifest gives them. The comment of each entry
/// names the vector classes that use it and the code that will answer it.
pub(super) const OPS: &[(&str, Run)] = &[
    // I11: heartwood-p2p-wire (attestation v2)
    ("attestation_accept", attestation_accept),
    // I11: heartwood-p2p-wire (attestation v2)
    ("attestation_message", attestation_message),
    // I11: heartwood-p2p-wire (attestation v2)
    ("attestation_object", attestation_object),
];

fn chain_of(input: &Value) -> Outcome<ChainIdentity> {
    Ok(ChainIdentity {
        chain_id: number(input, "chain_id")?,
        genesis_hash: array32(input, "context")?,
        hrp: Hrp::Tice,
    })
}

fn body_of(input: &Value) -> Outcome<AttestationBody> {
    Ok(AttestationBody {
        validator: array32(input, "validator")?,
        round: small(input, "round")?,
        version: text(input, "version")?.to_owned(),
    })
}

/// `attestation_message`: the body, digest and signing message of an attestation.
fn attestation_message(case: &Case<'_>) -> Outcome<Verdict> {
    let body = body_of(case.input)?;
    let chain = chain_of(case.input)?;
    let (Ok(wire), Ok(digest), Ok(message)) =
        (body.to_bytes(), body.digest(), body.signing_message(&chain))
    else {
        return refused(BadAttestation.to_string());
    };
    output(json!({
        "body": hex::encode(&wire),
        "digest": hex::encode(&digest),
        "message": hex::encode(message.as_bytes()),
    }))
}

/// `attestation_object`: the signed object of a body, written and read back, and its signature
/// verified with the signer's public key.
fn attestation_object(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let body = body_of(input)?;
    let chain = chain_of(input)?;
    let message = body
        .signing_message(&chain)
        .map_err(|_| failed("the body has no signing message"))?;
    let signature = bytes(input, "signature")?;
    let attestation = Attestation {
        body,
        signature: signature.clone(),
    };
    let object = encode(&attestation).map_err(|_| failed("the object is not written"))?;
    let back = decode(&object).map_err(|_| failed("the object does not read back"))?;
    if back != attestation {
        return Err(failed("the object reads back as another attestation"));
    }
    selftest::run().map_err(|e| failed(format!("the verifier's self-test: {e:?}")))?;
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };
    let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes(input, "public_key")?)
        .map_err(|_| failed("a public key the codec does not take"))?;
    let signature = AnySignature::from_bytes(SchemeId::MlDsa65, &signature)
        .map_err(|_| failed("a signature of the wrong length"))?;
    // The path of the store: an attestation, with no cross-check.
    let valid = matches!(
        verify_outcome(&policy, InputKind::Attestation, &key, &message, &signature),
        VerifyOutcome::Accepted
    );
    output(json!({
        "object": hex::encode(&object),
        "length": object.len(),
        "signature_valid": valid,
    }))
}

/// The validators of the stored chain `name` after `height` blocks, by the production state
/// machine, kept for the next record of the same chain and height.
fn validators_after(name: &str, height: u32) -> Outcome<Arc<BTreeMap<Address, ValidatorRecord>>> {
    type Records = Arc<BTreeMap<Address, ValidatorRecord>>;
    static CACHE: OnceLock<Mutex<BTreeMap<(String, u32), Records>>> = OnceLock::new();
    let mut cache = match CACHE.get_or_init(Mutex::default).lock() {
        Ok(cache) => cache,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(found) = cache.get(&(name.to_owned(), height)) {
        return Ok(Arc::clone(found));
    }
    let dir = crate::id_vectors::default_dir();
    let read = |path: std::path::PathBuf| -> Outcome<Value> {
        let text = std::fs::read_to_string(&path)
            .map_err(|e| failed(format!("{}: {e}", path.display())))?;
        serde_json::from_str(&text).map_err(|e| failed(format!("{}: {e}", path.display())))
    };
    let genesis = read(dir.join("genesis").join(format!("{name}.json")))?;
    let stored = read(dir.join("chains").join(format!("{name}.json")))?;
    let ceremony = array32(&genesis, "ceremony_id")?;
    let block = hex::decode(text(&genesis, "block")?).map_err(|_| failed("the genesis block"))?;
    let mut chain = Chain::start(&genesis["config"], ceremony, &block).map_err(failed)?;
    let blocks = stored["blocks"]
        .as_array()
        .ok_or_else(|| failed("no blocks in the chain file"))?;
    let wanted = usize::try_from(height.saturating_sub(1)).map_err(|_| failed("height"))?;
    for (index, wire) in blocks.iter().take(wanted).enumerate() {
        let wire = hex::decode(wire.as_str().ok_or_else(|| failed("a block is not text"))?)
            .map_err(|_| failed("a block is not hex"))?;
        chain
            .apply(&wire)
            .map_err(|e| failed(format!("{name}: block {}: {e}", index.saturating_add(2))))?;
    }
    if chain.state().height() != height {
        return Err(failed(format!("the chain {name} has no height {height}")));
    }
    let records: BTreeMap<Address, ValidatorRecord> = chain
        .state()
        .ledger()
        .validators()
        .iter()
        .map(|record| (record.account, record.clone()))
        .collect();
    let records = Arc::new(records);
    cache.insert((name.to_owned(), height), Arc::clone(&records));
    Ok(records)
}

/// The node of an acceptance record: a fake tip in the node's round over the stored chain's
/// milestones and genesis, with the validators of the replayed state.
struct VectorNode {
    tip: FakeChain,
    round: u32,
    seats: u8,
    validators: Arc<BTreeMap<Address, ValidatorRecord>>,
}

impl ChainView for VectorNode {
    fn last_block(&self) -> Arc<ChainBlock> {
        self.tip.last_block()
    }
    fn last_blocks(&self) -> Vec<Arc<ChainBlock>> {
        self.tip.last_blocks()
    }
    fn milestones(&self) -> &Milestones {
        self.tip.milestones()
    }
    fn network(&self) -> &Network {
        self.tip.network()
    }
    fn chain_identity(&self) -> Option<ChainIdentity> {
        self.tip.chain_identity()
    }
    fn validator_by_address(&self, address: &Address) -> Option<ValidatorInfo> {
        self.validators.get(address).map(|record| ValidatorInfo {
            name: record.name.as_str().to_owned(),
            rank: None,
        })
    }
    fn block_key(&self, _producer: &Address, _height: u32) -> Option<AnyPublicKey> {
        None
    }
    fn consensus_key_for_round(&self, validator: &Address, round: u32) -> Option<AnyPublicKey> {
        let record = self.validators.get(validator)?;
        key_in_force(record, self.round, round, true, self.seats)
    }
    fn node_keys_of(&self, validator: &Address) -> Vec<AnyPublicKey> {
        self.validators
            .get(validator)
            .map(|record| vec![record.keys.node.key.clone()])
            .unwrap_or_default()
    }
    // Every registered validator, not the round's order the node's view returns: the attestation
    // store reads only `consensus_key_for_round`, `last_block`, `milestones` and `chain_identity`
    // of this view, so no verdict of these records depends on this list.
    fn active_validators(&self) -> Vec<Address> {
        self.validators.keys().copied().collect()
    }
    fn transaction_id(&self, _bytes: &[u8]) -> Option<TransactionId> {
        None
    }
    fn is_synced(&self) -> bool {
        true
    }
    fn is_idle(&self) -> bool {
        true
    }
    fn block_ping(&self) -> Option<BlockPing> {
        None
    }
}

/// The word of a record for the reason an object is ignored, for the variants a record can hold.
fn reason_of(ignored: Ignored) -> Option<&'static str> {
    match ignored {
        Ignored::OutsideWindow => Some("outside_window"),
        Ignored::NoKey => Some("no_key"),
        Ignored::BadSignature => Some("bad_signature"),
        Ignored::Malformed
        | Ignored::KeyReplaced
        | Ignored::NoChain
        | Ignored::VerifierUnavailable => None,
    }
}

/// `attestation_accept`: whether a node in `node_round` counts an object, and why not.
fn attestation_accept(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let name = text(input, "chain")?;
    let validators = validators_after(name, small(input, "after_height")?)?;
    let genesis = super::id_genesis_build::stored_genesis(name)?;
    let config = &genesis["config"];
    let milestones = Milestones::load(&milestone_text(config).map_err(failed)?, Hrp::Tice)
        .map_err(|e| failed(format!("the milestones: {e:?}")))?;
    let network = Network::load(
        &json!({
            "name": text(&genesis, "network_name")?,
            "chainId": number(&genesis, "chain_id")?,
            "hrp": "tice",
            "genesisHash": text(&genesis, "genesis_hash")?,
            "epoch": super::id_genesis_build::epoch_text(number(&genesis, "epoch")?)
                .ok_or_else(|| failed("epoch"))?,
        })
        .to_string(),
    )
    .map_err(|e| failed(format!("the network: {e}")))?;
    let seats = u8::try_from(number(config, "active_validators")?)
        .map_err(|_| failed("active_validators"))?;
    let round = small(input, "node_round")?;
    let first = round
        .saturating_sub(1)
        .saturating_mul(u32::from(seats))
        .saturating_add(1);
    let tip = FakeChain::at(first, milestones, network).map_err(failed)?;
    let node = VectorNode {
        tip,
        round,
        seats,
        validators,
    };
    if attestation::node_round(&node) != u64::from(round) {
        return Err(failed(
            "the store reads another round of the node than the record's",
        ));
    }
    let object = bytes(input, "object")?;
    match AttestationStore::new().offer(&node, &object) {
        Ok(_) => output(json!({ "outcome": "counted" })),
        // The reasons an object of a record is ignored are the store's `Ignored` variants that a
        // well-formed object on a known chain can meet. `Malformed`, `NoChain` and
        // `VerifierUnavailable` mean a fault of the harness or of the codec, not silence. The
        // store's `KeyReplaced` is not met through the node's chain view (it answers no key for
        // such a round), so no record carries it and a verdict of it is a failure here.
        Err(ignored) => match reason_of(ignored) {
            Some(reason) => output(json!({ "outcome": "ignored", "reason": reason })),
            None => Err(failed(format!(
                "the store could not judge the object: {ignored:?}"
            ))),
        },
    }
}
