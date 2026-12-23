//! `config forger` for the validator key file, `validators.json`, and its `--next-consensus-seed`.
//!
//! The command writes the forger's file from seeds it is given or generates: per validator (named
//! by its address) the consensus seed with the id of the key it makes, and up to one pending seed.
//! There is no attestation secret: attestations are signed with the consensus keys. All writes
//! go through the writer that refuses symbolic links, with mode 0600, through a temporary file
//! that is synced and renamed over the file.
//!
//! A secret may be a plaintext one (on a devnet only) or sealed in an encrypted key file that the
//! entry names (`--consensus-keystore`, `--next-consensus-keystore`: files made by `key new` or
//! `key encrypt` in the configuration directory). A sealed entry carries no secret, only the file's
//! name and the key id the file's header states.
//!
//! The file is JSON: `{"format": "heartwood-validator-keys/1", "validators": [...]}`, each
//! validator `{"address", "consensus", "pendingConsensus"?}`. `address` is the Bech32m text of the
//! validator's account address, `consensus` the entry `{"seed", "keyId"}` (the 64 hexadecimal
//! digits of the ML-DSA-65 seed and the id of the key it makes) or, sealed, `{"keystore",
//! "keyId"}`. Seeds and secrets are never printed. The seeds come from the command line, from a
//! seed file ([`seed_from_file`]: mode 0600, 64 hexadecimal digits) or from the operating system's
//! randomness; there is no phrase anywhere.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Read;
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use heartwood_primitives::address::{Address, Hrp};
use heartwood_primitives::hex;
use heartwood_primitives::keyid::KeyId;
use heartwood_primitives::mldsa::{AnyPublicKey, MlDsaSeed};
use nix::fcntl::OFlag;
use serde_json::{Map, Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{ConfigError, read_private_file, write_key_file};

/// The name of the validator key file in the configuration directory.
pub const FILE_NAME: &str = "validators.json";

/// The `format` member of the file.
pub const FORMAT: &str = "heartwood-validator-keys/1";

/// The most validators a file lists, which the forger's loader enforces.
pub const MAX_VALIDATORS: usize = 256;

/// The validator's keys the command writes or adds: the seed is given as 64 hexadecimal digits, or
/// generated when absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatorFlags {
    /// The validator's address, as text.
    pub address: Option<String>,
    /// The consensus seed.
    pub consensus_seed: Option<String>,
    /// The encrypted key file (in the configuration directory) that holds the consensus seed.
    pub consensus_keystore: Option<String>,
}

/// What a validator of the file shows without its secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorShown {
    /// The validator's address.
    pub address: String,
    /// The key id and public key (hex) of the enacted consensus seed, if the file holds one.
    pub enacted: Option<(KeyId, String)>,
    /// The key id and public key (hex) of the pending consensus seed, if the file holds one.
    pub pending: Option<(KeyId, String)>,
}

fn keys(message: impl Into<String>) -> ConfigError {
    ConfigError::Keys(message.into())
}

/// The refusal of a plaintext secret on `network`, which is not a devnet.
pub fn plaintext_refusal(network: &str) -> ConfigError {
    plaintext_refusal_for(network, "--consensus-keystore")
}

/// [`plaintext_refusal`] naming `flag`, the key file flag of the key the secret was given for.
pub fn plaintext_refusal_for(network: &str, flag: &str) -> ConfigError {
    keys(format!(
        "the network {network} does not accept plaintext secrets: they are accepted only on a network named devnet or devnet-<name>. Seal each key in an encrypted key file (`heartwood key new`, or `heartwood key encrypt` for an existing seed) and name the files: `config forger --address ADDRESS {flag} FILE`"
    ))
}

/// Whether plaintext secrets may be written for `network`: a network named `devnet` or beginning
/// with `devnet-`.
pub fn plaintext_allowed(network: &str) -> bool {
    heartwood_kernel::network::is_devnet_network(network)
}

/// The key id of the consensus seed held in the encrypted key file `name` of `config_dir`: the
/// file is read through the checked descriptor and must hold an ML-DSA-65 seed; the id is the one
/// its header states.
fn sealed(config_dir: &Path, name: &str) -> Result<KeyId, ConfigError> {
    if !heartwood_keystore::file::plain_name(name) {
        return Err(keys(format!(
            "{name:?} is not a plain file name: the key file is named by its name in the configuration directory"
        )));
    }
    let store = heartwood_keystore::file::read(&config_dir.join(name))
        .map_err(|error| keys(error.to_string()))?;
    let info = store.info();
    if info.kind != heartwood_keystore::KeyKind::MlDsa65 {
        return Err(keys(format!(
            "the key file {name} holds a {} key where an ML-DSA-65 seed is wanted",
            info.kind.name(),
        )));
    }
    Ok(info.key_id)
}

/// Describe the configured validators and check their sealed key references without decrypting.
pub fn describe_for_start(
    config_dir: &Path,
    network: &str,
    token: &str,
) -> Result<Vec<ValidatorShown>, ConfigError> {
    describe_with(config_dir, |address, slot, name, expected| {
        let actual = sealed(config_dir, name)?;
        if actual == expected {
            return Ok(());
        }
        let address = address_text(address)?;
        let file = config_dir.join(name);
        let token = crate::instance::token_option(token);
        let prefix = format!("heartwood config forger --network {network} --address {address}");
        let command = if slot == "pendingConsensus" {
            let option = crate::node_key::keystore_option("--next-consensus-keystore", name);
            format!(
                "Rebuild the enacted entries before restoring the pending entry with `{prefix} {option}{token}`."
            )
        } else {
            let option = crate::node_key::keystore_option("--consensus-keystore", name);
            format!(
                "If this replacement is intentional, run `{prefix} {option} --force{token}`. Include every validator you intend to keep and re-add any pending entries."
            )
        };
        Err(keys(format!(
            "the key file {} holds key id {}, but {FILE_NAME} expects {} for validator {address} ({slot}). {command}",
            file.display(),
            hex::encode(&actual.0),
            hex::encode(&expected.0),
        )))
    })
}

fn sealed_consensus_entry(name: &str, id: &KeyId) -> Value {
    json!({"keystore": name, "keyId": hex::encode(&id.0)})
}

/// The key file's path in `config_dir`.
pub fn path(config_dir: &Path) -> PathBuf {
    config_dir.join(FILE_NAME)
}

/// Write the validator key file in `config_dir` for `validators`. An existing file is replaced
/// only with `force`.
pub fn write(
    config_dir: &Path,
    validators: &[ValidatorFlags],
    force: bool,
) -> Result<(), ConfigError> {
    write_for(config_dir, validators, force, None)
}

/// [`write()`](write()) for a network that refuses plaintext secrets when `refused_for` names it: a
/// validator with a seed given, or one to be generated, is then refused, and only key files are
/// written.
pub fn write_for(
    config_dir: &Path,
    validators: &[ValidatorFlags],
    force: bool,
    refused_for: Option<&str>,
) -> Result<(), ConfigError> {
    let file = path(config_dir);
    if validators.is_empty() {
        return Err(keys("give at least one validator (--address)"));
    }
    if validators.len() > MAX_VALIDATORS {
        return Err(keys(format!(
            "a file lists at most {MAX_VALIDATORS} validators"
        )));
    }
    // Every path out of this function drops the document, which overwrites the secrets in it.
    let mut document = Wiped(json!({"format": FORMAT, "validators": []}));
    let mut seen: Vec<String> = Vec::new();
    // The forger's loader refuses a key held twice: so does the command, before it writes.
    let mut ids: Vec<KeyId> = Vec::new();
    for flags in validators {
        let given = (flags.address.as_deref())
            .ok_or_else(|| keys("every validator needs its address (--address)"))?;
        let address = address_text(given)?;
        if seen.contains(&address) {
            return Err(keys(format!("the validator {address} is listed twice")));
        }
        if flags.consensus_seed.is_some() && flags.consensus_keystore.is_some() {
            return Err(keys(
                "a key is given as a seed or as an encrypted key file, not both",
            ));
        }
        // A plaintext seed, given or generated, is written only where the network accepts one.
        if let Some(network) = refused_for.filter(|_| flags.consensus_keystore.is_none()) {
            return Err(plaintext_refusal(network));
        }
        let mut entry = Map::new();
        entry.insert("address".to_owned(), Value::String(address.clone()));
        let id = match &flags.consensus_keystore {
            Some(name) => {
                let id = sealed(config_dir, name)?;
                entry.insert("consensus".to_owned(), sealed_consensus_entry(name, &id));
                id
            }
            None => {
                let (seed, id) = consensus_seed(flags.consensus_seed.as_deref())?;
                entry.insert("consensus".to_owned(), consensus_entry(&seed, &id));
                id
            }
        };
        if ids.contains(&id) {
            return Err(keys(format!(
                "the validator {address} holds a key another validator holds"
            )));
        }
        ids.push(id);
        let entry = Value::Object(entry);
        if let Some(list) = document.get_mut("validators").and_then(Value::as_array_mut) {
            list.push(entry);
        }
        seen.push(address);
    }
    // A forced write replaces a file that `--next-consensus-seed` and `--promote-consensus-seed`
    // read and write back: it takes their lock, or one of them could write the old file over it.
    let _lock = match force {
        true => {
            if let Some(dir) = file.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                fs::create_dir_all(dir).map_err(|error| crate::config::io(dir, error))?;
            }
            Some(lock(&file)?)
        }
        false => None,
    };
    save(&file, &document, force)
}

/// Add the pending consensus seed of `address` to the key file in `config_dir`: `seed`, or a
/// generated one. Returns the id of the key it makes. Refused when the validator has a pending
/// seed already, and, when `refused_for` names a network that refuses plaintext secrets, always: a
/// seed in the file is refused there, and `add_next_consensus_keystore` is the way.
pub fn add_next_consensus_seed_for(
    config_dir: &Path,
    address: &str,
    seed: Option<&str>,
    refused_for: Option<&str>,
) -> Result<KeyId, ConfigError> {
    if let Some(network) = refused_for {
        return Err(plaintext_refusal(network));
    }
    let address = address_text(address)?;
    let file = path(config_dir);
    let _lock = lock(&file)?;
    let mut document = open(&file)?;
    let (seed, id) = consensus_seed(seed)?;
    add(
        &mut document,
        &file,
        &address,
        id,
        consensus_entry(&seed, &id),
    )
}

/// Add the pending consensus key of `address`, sealed in the encrypted key file `name` of
/// `config_dir`, to the key file. Returns the key id the file's header states. Refused when the
/// validator has a pending seed already.
pub fn add_next_consensus_keystore(
    config_dir: &Path,
    address: &str,
    name: &str,
) -> Result<KeyId, ConfigError> {
    let address = address_text(address)?;
    let id = sealed(config_dir, name)?;
    let file = path(config_dir);
    let _lock = lock(&file)?;
    let mut document = open(&file)?;
    add(
        &mut document,
        &file,
        &address,
        id,
        sealed_consensus_entry(name, &id),
    )
}

/// Set the pending entry `entry` (of the key `id`) of the validator `address` in `document`, and
/// save it.
fn add(
    document: &mut Value,
    file: &Path,
    address: &str,
    id: KeyId,
    entry: Value,
) -> Result<KeyId, ConfigError> {
    // The entry holds a seed: it is wiped on every path out that does not move it.
    let mut entry = Wiped::new(entry);
    let taken = ids(document);
    let validator = validator_of(document, address)?;
    if validator.contains_key("pendingConsensus") {
        return Err(keys(format!(
            "the validator {address} has a pending consensus seed already"
        )));
    }
    if taken.contains(&id) {
        return Err(keys("the file holds that consensus key already"));
    }
    validator.insert("pendingConsensus".to_owned(), entry.take());
    save(file, document, true)?;
    Ok(id)
}

/// Make the pending consensus seed of `address` its enacted seed, once the chain has enacted the
/// key: the enacted seed it replaces is removed from the file. Returns the id of the key now
/// enacted. Refused when the validator has no pending seed.
pub fn promote_pending_consensus_seed(
    config_dir: &Path,
    address: &str,
) -> Result<KeyId, ConfigError> {
    let address = address_text(address)?;
    let file = path(config_dir);
    let _lock = lock(&file)?;
    let mut document = open(&file)?;
    promote(&mut document, &file, &address)
}

/// [`promote_pending_consensus_seed`] on the file's `document`.
fn promote(document: &mut Value, file: &Path, address: &str) -> Result<KeyId, ConfigError> {
    let validator = validator_of(document, address)?;
    // The entry that leaves the document is held by a guard at once, so that it is overwritten
    // on every path, and so is the enacted entry that it replaces.
    let pending = (validator.remove("pendingConsensus")).map(Wiped);
    let mut pending = pending.ok_or_else(|| {
        keys(format!(
            "the validator {address} has no pending consensus seed"
        ))
    })?;
    let id = pending
        .get("keyId")
        .and_then(Value::as_str)
        .and_then(|text| hex::decode_array::<32>(text).ok())
        .map(KeyId)
        .ok_or_else(|| keys("the pending entry is not valid"))?;
    // The refusal above drops the guard; success moves the entry into the document.
    let replaced = validator.insert("consensus".to_owned(), pending.take());
    drop(replaced.map(Wiped));
    save(file, document, true)?;
    Ok(id)
}

/// The lock of a key file that a command reads and writes back, held until it is dropped: two
/// commands that each read the whole file and wrote it back would lose the change of the first.
/// It is the operating system's advisory lock on a file beside the key file, so it is released
/// when the process ends, however it ends, and there is no stale lock to recover.
struct Lock(#[allow(dead_code)] File);

/// Take the lock of `file`, or refuse the command when another holds it.
fn lock(file: &Path) -> Result<Lock, ConfigError> {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let path = file.with_file_name(format!(".{name}.lock"));
    // Opened without following a link and without waiting on a pipe, and checked once open: the
    // lock is on the file that is there, and a file of someone else's making is not repaired.
    let flags = (OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits();
    let held = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(flags)
        .open(&path)
        .map_err(|error| crate::config::io(&path, error))?;
    let facts = held
        .metadata()
        .map_err(|error| crate::config::io(&path, error))?;
    if !facts.file_type().is_file() || facts.mode() & 0o077 != 0 {
        return Err(crate::config::io(
            &path,
            "is not a regular file that only its user can reach",
        ));
    }
    match held.try_lock() {
        Ok(()) => Ok(Lock(held)),
        Err(TryLockError::WouldBlock) => Err(keys(format!(
            "another command is changing {}: try again when it has ended",
            file.display()
        ))),
        Err(TryLockError::Error(error)) => Err(crate::config::io(&path, error)),
    }
}

/// A JSON document that holds secrets: every string in it is overwritten when it is dropped, on
/// every path out of the command that holds it.
pub(crate) struct Wiped(Value);

impl Wiped {
    pub(crate) fn new(document: Value) -> Wiped {
        Wiped(document)
    }

    /// The value, left null in the guard.
    fn take(&mut self) -> Value {
        std::mem::take(&mut self.0)
    }
}

impl Deref for Wiped {
    type Target = Value;

    fn deref(&self) -> &Value {
        &self.0
    }
}

impl DerefMut for Wiped {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// The validators of the key file in `config_dir`, without their secrets.
pub fn describe(config_dir: &Path) -> Result<Vec<ValidatorShown>, ConfigError> {
    describe_with(config_dir, |_, _, _, _| Ok(()))
}

fn describe_with(
    config_dir: &Path,
    check: impl Fn(&str, &str, &str, KeyId) -> Result<(), ConfigError>,
) -> Result<Vec<ValidatorShown>, ConfigError> {
    let document = open(&path(config_dir))?;
    let list = (document.get("validators").and_then(Value::as_array)).ok_or_else(invalid)?;
    if list.len() > MAX_VALIDATORS {
        return Err(keys(format!(
            "{FILE_NAME} lists more than {MAX_VALIDATORS} validators"
        )));
    }
    let shown: Vec<ValidatorShown> = list
        .iter()
        .map(|entry| shown(entry, &check))
        .collect::<Result<_, _>>()?;
    // The forger's loader refuses a key held twice, whichever entry and slot holds it.
    let mut held = std::collections::BTreeSet::new();
    for id in shown
        .iter()
        .flat_map(|v| v.enacted.iter().chain(v.pending.iter()).map(|(id, _)| id.0))
    {
        if !held.insert(id) {
            return Err(keys(format!(
                "{FILE_NAME} holds the key {} twice",
                hex::encode(&id)
            )));
        }
    }
    Ok(shown)
}

/// A consensus key as the forger starts with it: the seed itself (a development network only) or
/// the name of the encrypted key file in the configuration directory that holds it.
pub enum KeySecret {
    /// The seed, held until it is handed on.
    Seed(Zeroizing<[u8; 32]>),
    /// The key file's name.
    Keystore(String),
}

/// One consensus key of the file and the id the file states for it (checked against the seed
/// when the seed is there; checked against the key file's header when it is opened).
pub struct LoadedKey {
    /// The key id.
    pub id: KeyId,
    /// Where the key is.
    pub secret: KeySecret,
}

/// A validator of the file with its consensus keys, as the forger loads them.
pub struct LoadedValidator {
    /// The validator's account.
    pub address: Address,
    /// The consensus key in force.
    pub enacted: LoadedKey,
    /// The key the validator registered to replace it, when the file holds one.
    pub pending: Option<LoadedKey>,
}

/// The validators of the key file in `config_dir` with their consensus keys: what a forger starts
/// from. The file is read as [`describe`] reads it (private, one format, no key held twice); a
/// validator without a consensus key is refused.
pub fn load(config_dir: &Path) -> Result<Vec<LoadedValidator>, ConfigError> {
    describe(config_dir)?;
    let document = open(&path(config_dir))?;
    let list = (document.get("validators").and_then(Value::as_array)).ok_or_else(invalid)?;
    let key = |entry: &Value, name: &str| -> Result<Option<LoadedKey>, ConfigError> {
        let Some(found) = entry.get(name) else {
            return Ok(None);
        };
        let declared = (found.get("keyId").and_then(Value::as_str))
            .and_then(|text| hex::decode_array::<32>(text).ok())
            .map(KeyId)
            .ok_or_else(invalid)?;
        if let Some(file) = found.get("keystore").and_then(Value::as_str) {
            return Ok(Some(LoadedKey {
                id: declared,
                secret: KeySecret::Keystore(file.to_owned()),
            }));
        }
        let text = found.get("seed").and_then(Value::as_str);
        let (seed, _) = seed_of(text.ok_or_else(invalid)?)?;
        Ok(Some(LoadedKey {
            id: declared,
            secret: KeySecret::Seed(seed),
        }))
    };
    let mut loaded = Vec::new();
    for entry in list {
        let text = entry.get("address").and_then(Value::as_str);
        let text = text.ok_or_else(invalid)?;
        let address = [Hrp::Ice, Hrp::Tice]
            .into_iter()
            .find_map(|hrp| Address::parse(text, hrp).ok())
            .ok_or_else(invalid)?;
        let enacted = key(entry, "consensus")?
            .ok_or_else(|| keys(format!("the validator {text} has no consensus key")))?;
        loaded.push(LoadedValidator {
            address,
            enacted,
            pending: key(entry, "pendingConsensus")?,
        });
    }
    Ok(loaded)
}

fn invalid() -> ConfigError {
    keys(format!("{FILE_NAME} is not a key file of this release"))
}

/// What the validator `entry` shows.
fn shown(
    entry: &Value,
    check: &impl Fn(&str, &str, &str, KeyId) -> Result<(), ConfigError>,
) -> Result<ValidatorShown, ConfigError> {
    let address = entry
        .get("address")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    // The secrets are borrowed from the document, which wipes them when it is dropped: no owned
    // copy of one is made here.
    let seed = |name: &str| -> Result<Option<(KeyId, String)>, ConfigError> {
        let Some(found) = entry.get(name) else {
            return Ok(None);
        };
        // A sealed seed shows the key id the entry names and where the key is.
        if let Some(file) = found.get("keystore").and_then(Value::as_str) {
            let id = (found.get("keyId").and_then(Value::as_str))
                .and_then(|text| hex::decode_array::<32>(text).ok())
                .map(KeyId)
                .ok_or_else(invalid)?;
            check(address, name, file, id)?;
            return Ok(Some((id, format!("(sealed in {file}: not shown)"))));
        }
        let bytes = found
            .get("seed")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        let (_, public) = seed_of(bytes)?;
        // The id the entry names must be the id of the seed beside it.
        let declared = found.get("keyId").and_then(Value::as_str);
        if declared != Some(hex::encode(&public.key_id().0).as_str()) {
            return Err(keys(format!(
                "the keyId of the {name} entry of {FILE_NAME} is not the id of its seed"
            )));
        }
        Ok(Some((public.key_id(), hex::encode(public.as_bytes()))))
    };
    Ok(ValidatorShown {
        address: address.to_owned(),
        enacted: seed("consensus")?,
        pending: seed("pendingConsensus")?,
    })
}

/// The key file at `file`, read without following a link, as a JSON object of the format. A file
/// that its group or others can reach is refused (the opened descriptor is checked), as the
/// forger's loader refuses it: a command that wrote it back private would hide that its secrets
/// were open.
fn open(file: &Path) -> Result<Wiped, ConfigError> {
    let text = match read_private_file(file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ConfigError::Absent(file.to_path_buf()));
        }
        read => read.map_err(|error| crate::config::io(file, error))?,
    };
    let document = Wiped(json_document(&text).ok_or_else(invalid)?);
    let formatted = document.get("format").and_then(Value::as_str) == Some(FORMAT);
    if !formatted || !document.get("validators").is_some_and(Value::is_array) {
        return Err(invalid());
    }
    Ok(document)
}

/// The entry of the validator at `address` in `document`.
fn validator_of<'a>(
    document: &'a mut Value,
    address: &str,
) -> Result<&'a mut Map<String, Value>, ConfigError> {
    let list = document.get_mut("validators").and_then(Value::as_array_mut);
    let found = list.and_then(|list| {
        (list.iter_mut())
            .find(|entry| entry.get("address").and_then(Value::as_str) == Some(address))
    });
    found
        .and_then(Value::as_object_mut)
        .ok_or_else(|| keys(format!("the file lists no validator {address}")))
}

/// The key ids of every consensus seed `document` holds.
fn ids(document: &Value) -> Vec<KeyId> {
    let list = document.get("validators").and_then(Value::as_array);
    let entries = list.into_iter().flatten();
    let seeds = entries.flat_map(|e| ["consensus", "pendingConsensus"].map(|name| e.get(name)));
    let ids = seeds
        .flatten()
        .filter_map(|seed| seed.get("keyId")?.as_str());
    ids.filter_map(|text| hex::decode_array::<32>(text).ok().map(KeyId))
        .collect()
}

/// The one JSON document in `text`, nothing but white space after it: a document followed by
/// anything else is refused after it has been parsed, and its strings are overwritten first.
fn json_document(text: &str) -> Option<Value> {
    let mut stream = serde_json::Deserializer::from_str(text).into_iter::<Value>();
    let mut value = stream.next()?.ok()?;
    let rest = text.as_bytes().get(stream.byte_offset()..)?;
    if rest.iter().all(|byte| b" \t\n\r".contains(byte)) {
        return Some(value);
    }
    wipe(&mut value);
    None
}

/// The canonical text of the address `text`, which must be a Bech32m address of one of the two
/// prefixes (`ice` or `tice`).
fn address_text(text: &str) -> Result<String, ConfigError> {
    [Hrp::Ice, Hrp::Tice]
        .into_iter()
        .find_map(|hrp| Address::parse(text, hrp).ok().map(|a| a.to_text(hrp)))
        .ok_or_else(|| {
            keys(format!(
                "{text:?} is not an address: it is Bech32m text beginning ice1 or tice1"
            ))
        })
}

/// The consensus seed in the seed file `file`, as the 64 hexadecimal digits the key file and the
/// flags take. The file is private (mode 0600, a regular file, not a link) and holds 64
/// hexadecimal digits with white space around them, or a JSON object with a `seed` member of
/// them, as `key encrypt` reads one. Every buffer that held the seed is overwritten.
pub fn seed_from_file(file: &Path) -> Result<Zeroizing<String>, ConfigError> {
    let text = read_private_file(file).map_err(|error| crate::config::io(file, error))?;
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        seed_bytes(trimmed)?;
        return Ok(Zeroizing::new(trimmed.to_owned()));
    }
    let document = Wiped(
        json_document(trimmed)
            .ok_or_else(|| keys(format!("the seed file {} is not valid", file.display())))?,
    );
    let seed = document.get("seed").and_then(Value::as_str);
    let seed = seed.ok_or_else(|| keys("the seed file holds no `seed` member"))?;
    seed_bytes(seed)?;
    let seed = Zeroizing::new(seed.to_owned());
    Ok(seed)
}

/// Overwrite every string of `value`.
fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(object) => object.values_mut().for_each(wipe),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Write `document` to `file`, mode 0600, through a synced temporary file; a link is refused, and
/// with `replace` false so is an existing file, however many commands run at once.
fn save(file: &Path, document: &Value, replace: bool) -> Result<(), ConfigError> {
    if let Some(dir) = file.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(|error| crate::config::io(dir, error))?;
    }
    let text = Zeroizing::new(heartwood_crypto::utils::js::stringify(document, 4) + "\n");
    write_key_file(file, text.as_bytes(), replace)
}

/// The `{seed, keyId}` entry of a consensus seed. The seed's text is moved into the value and
/// never copied: the `json!` macro would copy a temporary that nothing overwrites.
pub(crate) fn consensus_entry(seed: &[u8; 32], id: &KeyId) -> Value {
    let mut entry = Map::new();
    entry.insert("seed".to_owned(), Value::String(hex::encode(seed)));
    entry.insert("keyId".to_owned(), Value::String(hex::encode(&id.0)));
    Value::Object(entry)
}

/// A secret of 32 bytes from the operating system's randomness.
pub(crate) fn random32() -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    let mut source = File::open("/dev/urandom").map_err(|e| keys(format!("no randomness: {e}")))?;
    source
        .read_exact(bytes.as_mut_slice())
        .map_err(|e| keys(format!("no randomness: {e}")))?;
    Ok(bytes)
}

/// The consensus seed in `given` (64 hexadecimal digits), or a generated one, and the id of the
/// key it makes.
fn consensus_seed(given: Option<&str>) -> Result<(Zeroizing<[u8; 32]>, KeyId), ConfigError> {
    let bytes = match given {
        Some(text) => seed_bytes(text)?,
        None => random32()?,
    };
    let id = MlDsaSeed::from_bytes(bytes.clone()).public_key().key_id();
    Ok((bytes, id))
}

/// The seed in `text`, 64 hexadecimal digits.
fn seed_bytes(text: &str) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    crate::key::hex_seed(text).ok_or_else(|| keys("a consensus seed must be 64 hexadecimal digits"))
}

/// The seed in `text` and the public key it makes.
fn seed_of(text: &str) -> Result<(Zeroizing<[u8; 32]>, AnyPublicKey), ConfigError> {
    let bytes = seed_bytes(text)?;
    let public = MlDsaSeed::from_bytes(bytes.clone()).public_key();
    Ok((bytes, public))
}
