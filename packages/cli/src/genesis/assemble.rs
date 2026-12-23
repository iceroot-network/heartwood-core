//! `genesis assemble`: judge every input of a distribution ceremony, build the genesis block and
//! write it with its manifest.
//!
//! The inputs directory holds `network.json`, `milestones.json`, `ceremony.json`,
//! `distribution.json`, optionally `exclusion.json`, and the request files in `requests/`. The
//! public development seed fixture is built into the program: a key of it anywhere in the inputs
//! is refused. Nothing is written unless the whole genesis builds.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use heartwood_crypto::blocks::decode_genesis_block;
use heartwood_crypto::genesis::devnet::DevnetSeeds;
use heartwood_crypto::genesis::distribution::{self, DRAFT, DistributionPlan};
use heartwood_crypto::genesis::{
    GenesisInputs, GenesisManifest, GenesisOutput, KeyExclusionList, ManifestEntry,
    SignedRegistration, SignedTransaction,
};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_primitives::hash::sha256;
use heartwood_primitives::{Address, hex};
use serde_json::{Map, Value, json};

use super::GenesisCliError;
use super::files::{
    RequestFile, RequestKind, json_text, make_dirs, parse_distribution, parse_exclusion, read_text,
    remove_made, write_new,
};
use super::request::{Loaded, load_texts};
use crate::network::DEVNET_SEEDS;

/// The `format` member of the genesis file.
const GENESIS_FORMAT: &str = "heartwood-genesis/1";

/// The inputs of a ceremony, read.
pub(crate) struct Published {
    pub(crate) loaded: Loaded,
    pub(crate) plan: DistributionPlan,
    pub(crate) exclusion: Option<KeyExclusionList>,
    pub(crate) fixture: DevnetSeeds,
    /// The request files by file name.
    pub(crate) requests: BTreeMap<String, RequestFile>,
    /// The text of each input file by manifest name.
    pub(crate) texts: Vec<(String, String)>,
}

/// The names the inputs directory may hold.
const INPUT_NAMES: [&str; 6] = [
    "network.json",
    "milestones.json",
    "ceremony.json",
    "distribution.json",
    "exclusion.json",
    "requests",
];

/// Read the inputs directory. A file in it that is not one of the inputs is refused, so that a
/// mis-named optional file (`exclusions.json`) or request file cannot be left out unseen; names
/// that begin with a dot (a tool's own files) are not inputs and are not read.
pub(crate) fn read_inputs(dir: &Path) -> Result<Published, GenesisCliError> {
    let listing = fs::read_dir(dir).map_err(|e| GenesisCliError::io(dir, &e))?;
    for entry in listing {
        let entry = entry.map_err(|e| GenesisCliError::io(dir, &e))?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.') {
            continue;
        }
        if !INPUT_NAMES.contains(&file_name.as_str()) {
            return Err(GenesisCliError::input(
                file_name,
                "not an input of the ceremony (network.json, milestones.json, ceremony.json, \
                 distribution.json, exclusion.json, requests/)",
            ));
        }
    }
    let mut texts = Vec::new();
    let mut text_of = |name: &str| -> Result<String, GenesisCliError> {
        let text = read_text(&dir.join(name))?;
        texts.push((format!("file/{name}"), text.clone()));
        Ok(text)
    };
    let network_text = text_of("network.json")?;
    let milestones_text = text_of("milestones.json")?;
    let ceremony_text = text_of("ceremony.json")?;
    let distribution_text = text_of("distribution.json")?;
    let loaded = load_texts(
        (&dir.join("network.json"), &network_text),
        (&dir.join("milestones.json"), &milestones_text),
        (&dir.join("ceremony.json"), &ceremony_text),
    )?;
    let hrp = loaded.network.hrp;
    let plan = parse_distribution(&distribution_text, hrp, "distribution.json")?;
    let exclusion_path = dir.join("exclusion.json");
    let exclusion = match fs::symlink_metadata(&exclusion_path) {
        Ok(_) => {
            let text = read_text(&exclusion_path)?;
            let list = parse_exclusion(&text, hrp, "exclusion.json")?;
            texts.push(("file/exclusion.json".to_owned(), text));
            Some(list)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(GenesisCliError::io(&exclusion_path, &error)),
    };
    let fixture = DevnetSeeds::parse(DEVNET_SEEDS)?;
    texts.push(("file/devnet-seeds.json".to_owned(), DEVNET_SEEDS.to_owned()));
    let requests_dir = dir.join("requests");
    let listing =
        fs::read_dir(&requests_dir).map_err(|e| GenesisCliError::io(&requests_dir, &e))?;
    let mut requests = BTreeMap::new();
    for entry in listing {
        let entry = entry.map_err(|e| GenesisCliError::io(&requests_dir, &e))?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.') {
            continue;
        }
        if !file_name.ends_with(".json") {
            return Err(GenesisCliError::input(
                format!("requests/{file_name}"),
                "not a request file (requests/ holds only .json files)",
            ));
        }
        let text = read_text(&entry.path())?;
        let request = RequestFile::parse(&text, &file_name)?;
        texts.push((format!("file/requests/{file_name}"), text));
        requests.insert(file_name, request);
    }
    texts.sort();
    Ok(Published {
        loaded,
        plan,
        exclusion,
        fixture,
        requests,
        texts,
    })
}

/// Check that each request file is for this ceremony and says what its transaction is.
fn check_requests(published: &Published) -> Result<(), GenesisCliError> {
    let rules = &published.loaded.context.rules;
    for (name, request) in &published.requests {
        if request.ceremony_id != published.loaded.ceremony.id {
            return Err(GenesisCliError::Genesis(
                heartwood_crypto::genesis::GenesisError::refused(
                    "wrong_ceremony",
                    format!("{name} is signed for another ceremony id"),
                ),
            ));
        }
        let tx: Transaction<Operation> = Transaction::decode(&request.transaction, rules)
            .map_err(|error| GenesisCliError::input(name.clone(), error.code().to_owned()))?;
        let unsigned = tx.unsigned();
        let kind = match &unsigned.operation {
            Operation::ValidatorRegister(_) => RequestKind::Validator,
            Operation::MultisigRegister(_) => RequestKind::Conversion,
            Operation::NameRegister(_) => RequestKind::Name,
            _ => {
                return Err(GenesisCliError::input(
                    name.clone(),
                    "genesis_type_not_allowed",
                ));
            }
        };
        if kind != request.kind
            || unsigned.sender != request.sender
            || unsigned.nonce != request.nonce
        {
            return Err(GenesisCliError::input(
                name.clone(),
                "the request file does not describe its transaction",
            ));
        }
    }
    Ok(())
}

/// The inputs of the builder from the published files, the requests placed in the slot of their
/// kind.
pub(crate) fn genesis_inputs(published: &Published) -> Result<GenesisInputs, GenesisCliError> {
    check_requests(published)?;
    let mut inputs = GenesisInputs {
        network: published.loaded.network.clone(),
        milestones: published.loaded.milestones.clone(),
        profile: heartwood_crypto::genesis::GenesisProfile::Distribution(published.plan.spec()?),
        ceremony_nonce: published.loaded.ceremony.nonce,
        validator_requests: Vec::new(),
        pool_conversions: Vec::new(),
        names: Vec::new(),
        excluded_keys: published.exclusion.clone(),
    };
    for request in published.requests.values() {
        let tx = SignedTransaction(request.transaction.clone());
        match request.kind {
            RequestKind::Validator => inputs.validator_requests.push(SignedRegistration(tx)),
            RequestKind::Conversion => inputs.pool_conversions.push(tx),
            RequestKind::Name => inputs.names.push(tx),
        }
    }
    Ok(inputs)
}

/// The manifest of the build with the file hashes added as `file/...` entries.
pub(crate) fn full_manifest(
    output: &GenesisOutput,
    published: &Published,
    genesis_text: &str,
    network_text: &str,
) -> GenesisManifest {
    let mut manifest = output.manifest.clone();
    let entry = |name: &str, text: &str| ManifestEntry::new(name, &sha256(text.as_bytes()));
    for (name, text) in &published.texts {
        manifest.inputs.push(entry(name, text));
    }
    manifest.outputs.extend([
        entry("file/genesisBlock.json", genesis_text),
        entry("file/network.json", network_text),
    ]);
    manifest
}

/// `genesisBlock.json`: the bytes, the id, the ceremony and a decoded view. It carries the draft
/// marking of the profile, so `genesis verify` (which compares its text) checks the marking too.
pub(crate) fn genesis_document(
    inputs: &GenesisInputs,
    output: &GenesisOutput,
    published: &Published,
) -> Result<String, GenesisCliError> {
    let mut value = genesis_value(inputs, output, &published.loaded.context.rules, Some(DRAFT))
        .map_err(|code| GenesisCliError::input("genesis block", code))?;
    if let heartwood_crypto::genesis::GenesisProfile::Distribution(spec) = &inputs.profile
        && spec.lines.len() < published.plan.lines.len()
    {
        let mut sources = BTreeMap::<String, Vec<Value>>::new();
        for (line, debit) in published.plan.lines.iter().enumerate() {
            let who = Address::from_bytes(debit.recipient).to_text(inputs.network.hrp);
            sources.entry(who).or_default().push(json!({
                "line": line, "pool": debit.pool.key(), "amount": debit.amount.to_string()
            }));
        }
        let view = value
            .get_mut("view")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| GenesisCliError::input("genesis block", "missing view"))?;
        view.insert("entitlements".into(), json!(sources));
    }
    json_text(&value)
}

/// The members of `genesisBlock.json`, with `status` after `format` when it is given; the error is
/// the code of the decoder that refused the block.
pub(crate) fn genesis_value(
    inputs: &GenesisInputs,
    output: &GenesisOutput,
    rules: &TxRules,
    status: Option<&str>,
) -> Result<Value, String> {
    let address = |bytes| Address::from_bytes(bytes).to_text(inputs.network.hrp);
    let key_id = |key: &heartwood_primitives::AnyPublicKey| json!(hex::encode(&key.key_id().0));
    let listed = |version: u8, _height: u32| version == 1;
    let block = decode_genesis_block(&output.block.bytes, listed)
        .map_err(|error| error.code().to_owned())?;
    let mut transactions = Vec::new();
    for (index, bytes) in block.transactions.iter().enumerate() {
        let tx: Transaction<Operation> =
            Transaction::decode(bytes, rules).map_err(|error| error.code().to_owned())?;
        let unsigned = tx.unsigned();
        let mut view = Map::new();
        let mut add = |key: &str, value| {
            view.insert(key.to_owned(), value);
        };
        add("index", json!(index));
        add("type", json!(tx.type_name()));
        add("id", json!(tx.id().to_hex()));
        add("length", json!(tx.len()));
        if !matches!(unsigned.operation, Operation::GenesisIssue(_)) {
            add("sender", json!(address(unsigned.sender)));
        }
        match &unsigned.operation {
            Operation::GenesisIssue(record) => {
                let lines = record
                    .lines
                    .iter()
                    .map(|line| {
                        json!({
                            "recipient": address(line.recipient),
                            "amount": line.amount.to_string(),
                        })
                    })
                    .collect();
                add("lines", lines);
            }
            Operation::ValidatorRegister(reg) => {
                add("name", json!(reg.name));
                add("consensusKeyId", key_id(&reg.consensus.key));
                add("nodeKeyId", key_id(&reg.node.key));
            }
            Operation::MultisigRegister(reg) => {
                add("threshold", json!(reg.threshold));
                add("members", json!(reg.members.len()));
            }
            Operation::NameRegister(name) => add("name", json!(name)),
            _ => {}
        }
        transactions.push(Value::Object(view));
    }
    let header = &block.header;
    let mut document = json!({
        "format": GENESIS_FORMAT,
        "status": status,
        "id": hex::encode(&output.genesis_hash),
        "ceremonyId": hex::encode(&output.ceremony_id),
        "ceremonyNonce": hex::encode(&inputs.ceremony_nonce),
        "chainId": inputs.network.chain_id,
        "networkName": inputs.network.name,
        "epoch": inputs.network.epoch,
        "block": hex::encode(&output.block.bytes),
        "view": {
            "header": {
                "version": header.version,
                "timestamp": header.timestamp,
                "height": header.height,
                "previousBlock": hex::encode(&header.previous_block),
                "numberOfTransactions": header.number_of_transactions,
                "payloadLength": header.payload_length,
                "payloadRoot": hex::encode(&header.payload_root),
                "witnessRoot": hex::encode(&header.witness_root),
                "economicsHash": hex::encode(&header.economics_hash),
            },
            "transactions": transactions,
        },
    });
    if let (None, Value::Object(object)) = (status, &mut document) {
        object.shift_remove("status");
    }
    Ok(document)
}

/// `network.json` with the genesis hash pinned.
pub(crate) fn pinned_network(
    inputs: &GenesisInputs,
    hash: [u8; 32],
) -> Result<String, GenesisCliError> {
    let mut network = inputs.network.clone();
    network.genesis_hash = Some(hash);
    json_text(&network.to_json())
}

/// What `genesis assemble` made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assembled {
    /// The directory written.
    pub out: PathBuf,
    /// The genesis hash.
    pub genesis_hash: String,
    /// The ceremony id.
    pub ceremony_id: String,
    /// The number of transactions in the block.
    pub transactions: u32,
    /// The marking of the profile: it is a draft until it is approved.
    pub status: &'static str,
}

/// Write `files` to the new directory `out`. A directory that is a link, or holds anything, or
/// cannot be listed, is refused; a failure removes what this call made.
fn write_outputs(out: &Path, files: [(&str, &str); 3]) -> Result<(), GenesisCliError> {
    let mut directories: Vec<PathBuf> = Vec::new();
    match fs::symlink_metadata(out) {
        Ok(meta) if meta.is_dir() => {
            let mut entries = fs::read_dir(out).map_err(|e| GenesisCliError::io(out, &e))?;
            if entries.next().is_some() {
                return Err(GenesisCliError::Exists(out.to_path_buf()));
            }
        }
        Ok(_) => return Err(GenesisCliError::Exists(out.to_path_buf())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            directories = make_dirs(out, 0o755)?;
        }
        Err(error) => return Err(GenesisCliError::io(out, &error)),
    }
    let mut made: Vec<PathBuf> = Vec::new();
    for (name, text) in files {
        let path = out.join(name);
        if let Err(error) = write_new(&path, text.as_bytes(), 0o644) {
            remove_made(&made, &directories);
            return Err(error);
        }
        made.push(path);
    }
    Ok(())
}

/// `genesis assemble`: build the genesis of the inputs in `inputs_dir` and write
/// `genesisBlock.json`, `genesis-manifest.json` and `network.json` to the new directory `out`.
/// `builder_commit` is recorded in the manifest.
pub fn assemble(
    inputs_dir: &Path,
    out: &Path,
    builder_commit: &str,
) -> Result<Assembled, GenesisCliError> {
    let published = read_inputs(inputs_dir)?;
    let inputs = genesis_inputs(&published)?;
    let output = distribution::build_distribution(&inputs, &published.plan, &published.fixture)?;
    let genesis_text = genesis_document(&inputs, &output, &published)?;
    let network_text = pinned_network(&inputs, output.genesis_hash)?;
    let mut manifest = full_manifest(&output, &published, &genesis_text, &network_text);
    manifest.builder_commit = builder_commit.to_owned();
    let manifest_text = manifest.to_json()?;
    write_outputs(
        out,
        [
            ("genesisBlock.json", genesis_text.as_str()),
            ("genesis-manifest.json", manifest_text.as_str()),
            ("network.json", network_text.as_str()),
        ],
    )?;
    Ok(Assembled {
        out: out.to_path_buf(),
        genesis_hash: hex::encode(&output.genesis_hash),
        ceremony_id: hex::encode(&output.ceremony_id),
        transactions: output.block.header.number_of_transactions,
        status: DRAFT,
    })
}
