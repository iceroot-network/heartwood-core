//! `network generate`: the files of a new network, from a profile.
//!
//! The devnet profile builds the genesis block with `heartwood_crypto::genesis::build` from the
//! public seed fixture and writes, under the output directory:
//!
//! - `crypto/network.json` (with the genesis hash pinned), `crypto/milestones.json`,
//!   `crypto/genesisBlock.json` (the block's bytes in hexadecimal, its id, the ceremony id and
//!   nonce, and a decoded view for people) and `crypto/exceptions.json` (exactly `{}`, which the
//!   node's loader requires beside the other three);
//! - `genesis-manifest.json`: every input and output of the build with its SHA-256, the texts of
//!   the written files included;
//! - `validators.json` (mode 0600): the forgers' consensus key seeds, one entry per validator, in
//!   the genesis block's order; a devnet splits it between its forger hosts;
//! - `wallets.json` (mode 0600): every seed of the chain (accounts, and each validator's account,
//!   consensus and node keys) with its address, for the test wallets. The seeds are public: no
//!   network that holds value may use them.
//!
//! Heartwood reads 32-byte seeds only; nothing here handles a phrase. The ceremony nonce is drawn
//! from the operating system unless one is given, and the same options and nonce give the same
//! bytes (the epoch is the clock's current second when none is given). A directory that is not
//! empty is refused without `--force`, which overwrites the files written and leaves the others.
//!
//! `--seed` has no meaning for the devnet profile (the keys come from the fixture) and is not
//! read. `--token`, `--symbol` and `--explorer` are refused: the token is ROOT with 18 decimals on
//! every network. A profile file is the distribution genesis's, built by the ceremony commands,
//! not by this one. The single-node instance files (`.env`, `app.json`, `peers.json`,
//! `config.json`) follow the configuration templates, which another group rewrites: without
//! `--chain-only` the command refuses before it writes anything.

use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use heartwood_crypto::genesis::devnet::{self, DevnetSeeds, DevnetSpec};
use heartwood_crypto::genesis::{
    GenesisError, GenesisInputs, GenesisOutput, GenesisProfile, ManifestEntry, build,
};
use heartwood_crypto::managers::epoch_seconds;
use heartwood_crypto::transactions::TxRules;
use heartwood_crypto::{Milestones, Network};
use heartwood_kernel::Clock;
use heartwood_kernel::timestamp::UtcDateTime;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::keyid::node_id;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Hrp, SchemeId, hex};
use nix::fcntl::OFlag;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::errors::NetworkError;
use crate::seams::{ChainGenerator, GenerateOptions, Generated, GeneratedValidator, Profile};

/// The public seed fixture of the development networks, as the repository holds it.
pub const DEVNET_SEEDS: &str = include_str!("../../../tools/devnet-fixtures/devnet-seeds.json");

/// The chain id of the development networks.
const DEVNET_CHAIN_ID: u64 = 27_668;

/// The ports of a development network: peer-to-peer, API and indexer.
const DEVNET_PORTS: (u16, u16, u16) = (27_668, 27_669, 27_670);

/// The text of `exceptions.json`: the file the node's loader requires, and its only content.
const EXCEPTIONS: &str = "{}\n";

/// The warning at the top of `wallets.json`.
const WARNING: &str = "DEVNET ONLY. Derived from a public seed fixture: anyone has these keys. \
                       Never use them for anything of value.";

/// The `format` member of the validator key file (`config forger`).
const VALIDATORS_FORMAT: &str = "heartwood-validator-keys/1";

/// A file to write: its path under the output directory, its text, and whether it holds keys.
struct File {
    path: &'static str,
    text: Zeroizing<String>,
    secret: bool,
}

fn profile_error(reason: impl Into<String>) -> NetworkError {
    NetworkError::Profile {
        name: "devnet".to_owned(),
        reason: reason.into(),
    }
}

fn genesis_error(error: GenesisError) -> NetworkError {
    NetworkError::Genesis(error.to_string())
}

/// Whether `name` is a network a chain made from the public development keys may carry: the
/// devnet names the node accepts plaintext seeds on, and the specification's `iceroot-devnet`.
fn is_development_name(name: &str) -> bool {
    heartwood_kernel::is_devnet_network(name) || name == "iceroot-devnet"
}

/// Build and write the network of `options`, the epoch from `clock` when the options give none.
pub fn generate(options: &GenerateOptions, clock: &dyn Clock) -> Result<Generated, NetworkError> {
    if !options.chain_only {
        return Err(NetworkError::NotYetBuilt(
            "network generate without --chain-only (it would also write the single-node instance files .env, app.json, peers.json and config.json): pass --chain-only for the chain files and use config publish for the instance files",
        ));
    }
    match &options.profile {
        Profile::Devnet => {}
        Profile::File(path) => {
            return Err(NetworkError::Profile {
                name: path.display().to_string(),
                reason:
                    "a profile file is the distribution genesis's, built by the ceremony commands"
                        .to_owned(),
            });
        }
    }
    if options.token.is_some() || options.symbol.is_some() || options.explorer.is_some() {
        return Err(profile_error(
            "the token is ROOT with 18 decimals on every network: --token, --symbol and --explorer cannot change it",
        ));
    }
    if !is_development_name(&options.network) {
        return Err(profile_error(format!(
            "the keys of the devnet profile are public: the network {:?} is not a development network (devnet, devnet-<name> or iceroot-devnet)",
            options.network
        )));
    }
    check_empty(&options.out, options.force)?;
    let hrp = match options.hrp.as_deref() {
        None | Some("tice") => Hrp::Tice,
        Some("ice") => {
            return Err(profile_error(
                "the keys of the devnet profile are public: the prefix ice is for the public networks, use tice",
            ));
        }
        Some(other) => {
            return Err(profile_error(format!(
                "the prefix {other:?} is not ice or tice"
            )));
        }
    };
    let epoch = match &options.epoch {
        Some(epoch) => normalise_epoch(epoch),
        None => clock_epoch(clock)?,
    };
    if epoch_seconds(&epoch).is_none() {
        return Err(NetworkError::Epoch { epoch });
    }
    let nonce = match &options.ceremony_nonce {
        // The reader of the genesis commands, so that the same word (`bad_input`) refuses it.
        Some(text) => crate::genesis::request::parse_nonce(text)
            .map_err(|error| NetworkError::BadInput(error.to_string()))?,
        None => draw_nonce()?,
    };
    let seeds = DevnetSeeds::parse(DEVNET_SEEDS).map_err(genesis_error)?;
    let seats = u8::try_from(seeds.validators.len())
        .map_err(|_| profile_error("the fixture holds too many validators"))?;
    let milestones_text = devnet::milestones_json_fields(
        &seeds,
        hrp,
        seats,
        options.donation_validators,
        options.rounds_by_slot,
        options.fields_from,
        &options.milestone_entries,
    )
    .map_err(genesis_error)?;
    let network = Network::load(&network_text(&options.network, hrp, &epoch, None))
        .map_err(|error| profile_error(format!("network.json: {error}")))?;
    // The asset release's loader, as the node reads the file, for the network's own chain id.
    let milestones = Milestones::load_seedbed(&milestones_text, hrp, network.chain_id)
        .map_err(|error| profile_error(format!("milestones.json: {error}")))?;
    let inputs = GenesisInputs {
        network,
        milestones,
        profile: GenesisProfile::Devnet(DevnetSpec {
            seeds: seeds.clone(),
        }),
        ceremony_nonce: nonce,
        validator_requests: Vec::new(),
        pool_conversions: Vec::new(),
        names: Vec::new(),
        excluded_keys: None,
    };
    let mut output = build(&inputs).map_err(genesis_error)?;
    output.manifest.builder_commit = option_env!("HEARTWOOD_GIT_COMMIT")
        .unwrap_or("unknown")
        .to_owned();
    let files = files(&inputs, &output, &seeds, &milestones_text, hrp, &epoch)?;
    write_all(&options.out, &files, options.force)?;
    let validators = validators_in_block_order(&output, &seeds)?
        .into_iter()
        .map(|seeds| GeneratedValidator {
            name: seeds.name.clone(),
            public_key: hex::encode(
                MlDsaSeed::from_bytes(Zeroizing::new(seeds.consensus))
                    .public_key()
                    .as_bytes(),
            ),
            secret_key: Zeroizing::new(hex::encode(&seeds.consensus)),
        })
        .collect();
    Ok(Generated {
        out: options.out.clone(),
        genesis_id: hex::encode(&output.genesis_hash),
        epoch,
        validators,
        files: files.iter().map(|file| PathBuf::from(file.path)).collect(),
    })
}

/// The [`ChainGenerator`] over [`generate`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NetworkGenerator;

impl ChainGenerator for NetworkGenerator {
    fn generate(
        &self,
        options: &GenerateOptions,
        clock: &dyn Clock,
    ) -> Result<Generated, NetworkError> {
        generate(options, clock)
    }
}

/// `2026-01-01T00:00:00.000Z` as `2026-01-01T00:00:00Z`; any other text unchanged (the epoch check
/// refuses what is not a whole second in that form).
fn normalise_epoch(epoch: &str) -> String {
    match epoch.strip_suffix(".000Z") {
        Some(time) => format!("{time}Z"),
        None => epoch.to_owned(),
    }
}

/// The clock's current second, as `network.json` writes an epoch.
fn clock_epoch(clock: &dyn Clock) -> Result<String, NetworkError> {
    let now = clock.now_ms();
    let text = now
        .div_euclid(1000)
        .checked_mul(1000)
        .and_then(UtcDateTime::from_unix_ms)
        .map(|time| time.to_iso_string())
        .and_then(|text| text.get(..19).map(|time| format!("{time}Z")));
    text.ok_or(NetworkError::Epoch {
        epoch: now.to_string(),
    })
}

/// 32 bytes from the operating system.
fn draw_nonce() -> Result<[u8; 32], NetworkError> {
    let mut nonce = [0_u8; 32];
    getrandom::fill(&mut nonce)
        .map_err(|error| profile_error(format!("the system gave no randomness: {error}")))?;
    Ok(nonce)
}

/// The text of `network.json` for the development profile, with `genesis_hash` when it is known.
fn network_text(name: &str, hrp: Hrp, epoch: &str, genesis_hash: Option<[u8; 32]>) -> String {
    let (p2p, api, indexer) = DEVNET_PORTS;
    let document = json!({
        "name": name,
        "chainId": DEVNET_CHAIN_ID,
        "hrp": hrp.as_str(),
        "genesisHash": genesis_hash.map(|hash| hex::encode(&hash)),
        "epoch": epoch,
        "token": {"symbol": "ROOT", "decimals": 18},
        "slip44": 1,
        "ports": {"p2p": p2p, "api": api, "indexer": indexer},
    });
    document_text(&document)
}

/// A JSON document as the files hold it: two-space indent and a newline at the end.
fn document_text(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(value).unwrap_or_default();
    text.push('\n');
    text
}

/// The fixture's validators in the order of the genesis block's registrations: ascending by the
/// address of the account key.
fn validators_in_block_order<'a>(
    output: &GenesisOutput,
    seeds: &'a DevnetSeeds,
) -> Result<Vec<&'a devnet::ValidatorSeeds>, NetworkError> {
    let count = usize::try_from(output.block.header.number_of_transactions)
        .unwrap_or(usize::MAX)
        .saturating_sub(1);
    let mut chosen: Vec<&devnet::ValidatorSeeds> = seeds.validators.iter().take(count).collect();
    chosen.sort_by_key(|validator| devnet::address_of_seed(&validator.account));
    if chosen.len() != count {
        return Err(profile_error(
            "the block holds more registrations than the fixture",
        ));
    }
    Ok(chosen)
}

/// The files of the chain built, in the order they are written.
fn files(
    inputs: &GenesisInputs,
    output: &GenesisOutput,
    seeds: &DevnetSeeds,
    milestones_text: &str,
    hrp: Hrp,
    epoch: &str,
) -> Result<Vec<File>, NetworkError> {
    let public = |path: &'static str, text: String| File {
        path,
        text: Zeroizing::new(text),
        secret: false,
    };
    let network = network_text(&inputs.network.name, hrp, epoch, Some(output.genesis_hash));
    let genesis = document_text(&genesis_document(inputs, output)?);
    let validators = validators_in_block_order(output, seeds)?;
    let mut manifest = output.manifest.clone();
    manifest.inputs.extend([
        ManifestEntry::new("devnet-seeds-file", &sha256(DEVNET_SEEDS.as_bytes())),
        ManifestEntry::new("milestones-file", &sha256(milestones_text.as_bytes())),
    ]);
    manifest.outputs.extend([
        ManifestEntry::new("network.json", &sha256(network.as_bytes())),
        ManifestEntry::new("milestones.json", &sha256(milestones_text.as_bytes())),
        ManifestEntry::new("genesisBlock.json", &sha256(genesis.as_bytes())),
        ManifestEntry::new("exceptions.json", &sha256(EXCEPTIONS.as_bytes())),
    ]);
    let manifest = manifest.to_json().map_err(genesis_error)?;
    Ok(vec![
        public("crypto/network.json", network),
        public("crypto/milestones.json", milestones_text.to_owned()),
        public("crypto/genesisBlock.json", genesis),
        public("crypto/exceptions.json", EXCEPTIONS.to_owned()),
        public("genesis-manifest.json", manifest),
        File {
            path: "validators.json",
            text: Zeroizing::new(document_text(&validators_document(&validators, hrp))),
            secret: true,
        },
        File {
            path: "wallets.json",
            text: Zeroizing::new(document_text(&wallets_document(seeds, &validators, hrp))),
            secret: true,
        },
    ])
}

/// `genesisBlock.json`: the bytes, the id, the ceremony and a decoded view.
fn genesis_document(inputs: &GenesisInputs, output: &GenesisOutput) -> Result<Value, NetworkError> {
    // The block is the one the ceremony builder just made, which refuses every group-3 request
    // under the height-1 switches (`Context::new`): it holds issuances only, and every rule set
    // reads those alike, so the default rules are the right ones here.
    let rules = TxRules::default().for_genesis();
    crate::genesis::assemble::genesis_value(inputs, output, &rules, None)
        .map_err(NetworkError::Genesis)
}

/// `validators.json`: per validator, named by its account address, the consensus seed and the id of
/// the key it makes.
fn validators_document(validators: &[&devnet::ValidatorSeeds], hrp: Hrp) -> Value {
    let entries: Vec<Value> = validators
        .iter()
        .map(|validator| {
            let key = MlDsaSeed::from_bytes(Zeroizing::new(validator.consensus)).public_key();
            json!({
                "address": devnet::address_of_seed(&validator.account).to_text(hrp),
                "consensus": {
                    "seed": hex::encode(&validator.consensus),
                    "keyId": hex::encode(&key.key_id().0),
                },
            })
        })
        .collect();
    json!({"format": VALIDATORS_FORMAT, "validators": entries})
}

/// `wallets.json`: the seeds and addresses of the chain.
fn wallets_document(
    seeds: &DevnetSeeds,
    validators: &[&devnet::ValidatorSeeds],
    hrp: Hrp,
) -> Value {
    let accounts: Vec<Value> = seeds
        .accounts
        .iter()
        .zip(devnet::ALLOCATIONS_ROOT)
        .map(|(account, whole)| {
            json!({
                "index": account.index,
                "path": account.path,
                "address": devnet::address_of_seed(&account.seed).to_text(hrp),
                "seed": hex::encode(&account.seed),
                "genesisBalance": format!("{whole}000000000000000000"),
            })
        })
        .collect();
    let validators: Vec<Value> = validators
        .iter()
        .map(|validator| {
            let node = MlDsaSeed::from_bytes(Zeroizing::new(validator.node)).public_key();
            json!({
                "name": validator.name,
                "address": devnet::address_of_seed(&validator.account).to_text(hrp),
                "accountSeed": hex::encode(&validator.account),
                "consensusSeed": hex::encode(&validator.consensus),
                "nodeSeed": hex::encode(&validator.node),
                "nodeId": hex::encode(&node_id(SchemeId::MlDsa65, node.as_bytes())),
            })
        })
        .collect();
    json!({"warning": WARNING, "accounts": accounts, "validators": validators})
}

/// Refuse an output directory that is not empty unless `force`.
fn check_empty(out: &Path, force: bool) -> Result<(), NetworkError> {
    if !force && fs::read_dir(out).is_ok_and(|mut entries| entries.next().is_some()) {
        return Err(NetworkError::Exists {
            path: out.to_path_buf(),
        });
    }
    Ok(())
}

/// Write `files` under `out`, refusing a directory that is not empty unless `force`.
fn write_all(out: &Path, files: &[File], force: bool) -> Result<(), NetworkError> {
    let failed = |path: &Path| {
        let path = path.to_path_buf();
        move |e: std::io::Error| NetworkError::Io {
            path,
            message: e.to_string(),
        }
    };
    check_empty(out, force)?;
    let crypto = out.join("crypto");
    fs::create_dir_all(&crypto).map_err(failed(&crypto))?;
    for File { path, text, secret } in files {
        let path = out.join(path);
        let mode = if *secret { 0o600 } else { 0o644 };
        let mut options = OpenOptions::new();
        let file = options
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
            .open(&path);
        let mut file = file.map_err(failed(&path))?;
        let metadata = file.metadata().map_err(failed(&path))?;
        if !metadata.is_file() {
            return Err(failed(&path)(std::io::Error::other("not a regular file")));
        }
        // The mode above applies only to a new file.
        let permissions = file.set_permissions(Permissions::from_mode(mode));
        permissions
            .and_then(|()| file.write_all(text.as_bytes()))
            .map_err(failed(&path))?;
    }
    Ok(())
}
