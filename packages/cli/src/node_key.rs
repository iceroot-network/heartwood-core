//! `config node-key`: the relay's node key file.
//!
//! A relay holds one node key, shared by the validators it hosts; the command writes the seed of a
//! new key to `node-key.json` in the instance's configuration directory, through a temporary
//! file, with mode 0600, refusing a link in its place and an existing file without `--force`, and
//! reports the key's id (the id the validators' node key registrations name) and its public key.
//! With `--keystore FILE` the command writes no seed: it writes the file's other form, which names an
//! encrypted key file of the configuration directory (made by `key new` or `key encrypt`) and the id
//! of the key it holds, read from the key file's header. The relay opens that key file at start
//! with the passphrase it is given ([`open_sealed`]).
//! The relay reads the file at start (`heartwood_p2p::node_key`); the CLI does not link it, so the
//! round-trip test in `heartwood-core`'s tests holds the format to one definition.

use std::fs;
use std::path::Path;

use heartwood_crypto::utils::js;
use heartwood_keystore::{KeyKind, Keystore, Passphrase};
use heartwood_primitives::mldsa::{AnyPublicKey, MlDsaSeed};
use heartwood_primitives::{hex, keyid::KeyId};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::config::{ConfigError, io, write_key_file};
use crate::config_forger::{Wiped, consensus_entry, random32};
use crate::instance::{DEFAULT_TOKEN, token_option};
use crate::key::KeyError;

/// The name of the node key file in a relay's configuration directory.
pub const FILE_NAME: &str = "node-key.json";

/// The `format` member of the file.
pub const FORMAT: &str = "heartwood-node-key/1";

/// What `config node-key` wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeKeyWritten {
    /// The key's id.
    pub key_id: KeyId,
    /// The public key.
    pub public: AnyPublicKey,
}

/// Write a new node key file in `config_dir`. An existing file is replaced only with `force`.
pub fn generate(config_dir: &Path, force: bool) -> Result<NodeKeyWritten, ConfigError> {
    let file = config_dir.join(FILE_NAME);
    fs::create_dir_all(config_dir).map_err(|error| io(config_dir, error))?;
    let bytes = random32()?;
    let public = MlDsaSeed::from_bytes(bytes.clone()).public_key();
    let key_id = public.key_id();
    let document = Wiped::new(match consensus_entry(&bytes, &key_id) {
        Value::Object(mut fields) => {
            fields.insert("format".to_owned(), FORMAT.into());
            Value::Object(fields)
        }
        other => other,
    });
    let text = Zeroizing::new(js::stringify(&document, 4) + "\n");
    write_key_file(&file, text.as_bytes(), force)?;
    Ok(NodeKeyWritten { key_id, public })
}

/// Write the node key file in `config_dir` in its second form: it names the encrypted key file
/// `name` of the same directory and the id its header states. The key file must be a key file of
/// an ML-DSA-65 seed, read through the checked descriptor; it is not opened. An existing node key
/// file is replaced only with `force`. Gives the id.
pub fn name_key_file(config_dir: &Path, name: &str, force: bool) -> Result<KeyId, ConfigError> {
    let keys = |message: String| ConfigError::Keys(message);
    if !heartwood_keystore::file::plain_name(name) {
        return Err(keys(format!(
            "{name:?} is not a plain file name: the key file is named by its name in the configuration directory"
        )));
    }
    let store = heartwood_keystore::file::read(&config_dir.join(name))
        .map_err(|error| keys(error.to_string()))?;
    let info = store.info();
    if info.kind != KeyKind::MlDsa65 {
        return Err(keys(format!(
            "the key file {name} holds a {} key where a {} key is wanted",
            info.kind.name(),
            KeyKind::MlDsa65.name()
        )));
    }
    let document = serde_json::json!({
        "format": FORMAT,
        "keystore": name,
        "keyId": heartwood_primitives::hex::encode(&info.key_id.0),
    });
    let text = js::stringify(&document, 4) + "\n";
    write_key_file(&config_dir.join(FILE_NAME), text.as_bytes(), force)?;
    Ok(info.key_id)
}

/// The seed of the node key sealed in the encrypted key file `name` of `config_dir`, opened with
/// `passphrase`: the file is read through the checked descriptor, must hold an ML-DSA-65 seed and
/// must state the key id `named`, which the node key file gave. A wrong passphrase and a changed
/// file are the library's one refusal. The seed is wiped when dropped.
pub fn open_sealed(
    config_dir: &Path,
    name: &str,
    named: &KeyId,
    passphrase: &Passphrase,
) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let store = read_sealed(config_dir, name, named, "<net>", DEFAULT_TOKEN)?;
    let opened = store
        .open(passphrase)
        .map_err(|error| KeyError::Input(format!("the key file {name}: {error}")))?;
    Ok(opened.secret_bytes())
}

/// Read the checked, encrypted node key and report a stale reference before requesting a
/// passphrase. Opening the returned store authenticates those same bytes.
pub fn read_sealed(
    config_dir: &Path,
    name: &str,
    named: &KeyId,
    network: &str,
    token: &str,
) -> Result<Keystore, KeyError> {
    let wrong = |message: String| KeyError::Input(message);
    if !heartwood_keystore::file::plain_name(name) {
        return Err(wrong(format!(
            "the key file name {name:?} is not a plain file name of the configuration directory"
        )));
    }
    let store = heartwood_keystore::file::read(&config_dir.join(name))?;
    let info = store.info();
    if info.kind != KeyKind::MlDsa65 {
        return Err(wrong(format!(
            "the key file {name} holds a {} key where a {} key is wanted",
            info.kind.name(),
            KeyKind::MlDsa65.name()
        )));
    }
    if info.key_id != *named {
        let file = config_dir.join(name);
        let option = keystore_option("--keystore", name);
        return Err(wrong(format!(
            "the key file {} holds key id {}, but {FILE_NAME} expects {}. If this replacement is intentional, run `heartwood config node-key --network {network} {option} --force{}`",
            file.display(),
            hex::encode(&info.key_id.0),
            hex::encode(&named.0),
            token_option(token),
        )));
    }
    Ok(store)
}

/// The option for a verified plain keystore name. A leading dash needs the equals spelling.
pub(crate) fn keystore_option(flag: &str, name: &str) -> String {
    let separator = if name.starts_with('-') { "=" } else { " " };
    format!("{flag}{separator}{name}")
}
