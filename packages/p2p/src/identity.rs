//! The relay's node key: the key a relay is known by to the validators it hosts.
//!
//! A validator registers a node key with a proof of possession; the validators one relay hosts
//! share its one key, each registration with its own proof. The relay holds the key's seed in
//! `node-key.json` in its configuration directory, checks at start that the key is one that at
//! least one hosted validator registered, and uses it for nothing else until the transport takes
//! it. The file is refused when its group or others have any permission, and when it is a link;
//! it is read through the descriptor that was checked.
//!
//! The file is JSON, `{"format": "heartwood-node-key/1", "seed": <64 lowercase hexadecimal digits>,
//! "keyId": <64 digits>}`: the seed of an ML-DSA-65 key and the id of the key it makes (a seed
//! that makes another id, a member of another name, upper case digits and a file of more than
//! [`MAX_FILE`] bytes are refused).
//!
//! The seed may instead be sealed in an encrypted key file of the configuration directory
//! (`heartwood key encrypt`), and the file then names it: `{"format": "heartwood-node-key/1",
//! "keystore": <file name>, "keyId": <64 digits>}`. This module reads that form but does not open
//! the key file; it gives the name and the id the key file's header must state ([`Stored`]), and
//! [`NodeKey::from_seed`] makes the key of the seed that was opened. A file that holds a seed in
//! plaintext is refused, before the seed is decoded, on a network that does not accept plaintext
//! keys ([`load_stored`]).

use std::path::{Path, PathBuf};

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::ops::DerefMut;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use heartwood_primitives::hex;
use heartwood_primitives::keyid::KeyId;
use heartwood_primitives::mldsa::{AnyPublicKey, MlDsaSeed};
use rand::rand_core::{OsRng, TryRngCore};
use serde_json::Value;
use thiserror::Error;

use crate::node_id::NodeId;

pub use crate::seed::{SeedKeeper, SeedRef};

/// The name of the node key file in a relay's configuration directory.
pub const FILE_NAME: &str = "node-key.json";

/// The `format` member of the file.
pub const FORMAT: &str = "heartwood-node-key/1";

/// The longest file that is read.
pub const MAX_FILE: u64 = 4096;

/// `O_NONBLOCK` as the platform spells it, so that opening a pipe that was put in the file's place
/// after the path's check returns at once and the descriptor's own check refuses it, where a plain
/// open would wait for a writer for good. The standard library has no name for it and the crates
/// may not depend on `libc`; a platform that is not listed (none that the project builds for) opens
/// as before.
const NONBLOCK: i32 = if cfg!(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)) {
    0x0004
} else if cfg!(target_os = "linux") {
    // Linux spells it 0o4000 on every architecture but these.
    if cfg!(any(
        target_arch = "mips",
        target_arch = "mips32r6",
        target_arch = "mips64",
        target_arch = "mips64r6"
    )) {
        0x0080
    } else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
        0x4000
    } else {
        0o4000
    }
} else {
    0
};

/// Open `path` for reading without waiting on a pipe. A regular file reads as it always did.
fn open_without_waiting(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(NONBLOCK)
        .open(path)
}

/// The node key file's path in `config_dir`.
pub fn path(config_dir: &Path) -> PathBuf {
    config_dir.join(FILE_NAME)
}

/// The node key a relay holds.
pub struct NodeKey {
    seed: Held,
    public: AnyPublicKey,
    key_id: KeyId,
}

/// Where a node key's seed is: in this key, or with a keeper that the caller gave.
enum Held {
    Plain(MlDsaSeed),
    Kept(Box<dyn SeedKeeper>),
}

impl std::fmt::Debug for NodeKey {
    /// The key's id; the seed is never written.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl NodeKey {
    /// The public key.
    pub fn public(&self) -> &AnyPublicKey {
        &self.public
    }

    /// The key's id, the one the registrations name.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The id the key names the node by on the wire: the tagged hash of its scheme and bytes,
    /// the same for every connection (not the key id of the registrations).
    pub fn node_id(&self) -> NodeId {
        NodeId::of(&self.public)
    }

    /// The seed, lent for the transport that takes the key (nothing else uses it). A key whose
    /// seed is kept by a [`SeedKeeper`] lends a copy that is wiped when it is dropped.
    pub fn seed(&self) -> SeedRef<'_> {
        match &self.seed {
            Held::Plain(seed) => SeedRef::Borrowed(seed),
            // The copy is told the public key the key derived once, so that no handshake derives
            // it again from the seed.
            Held::Kept(keeper) => {
                SeedRef::Owned(keeper.copy().with_known_public_key(self.public.clone()))
            }
        }
    }

    /// Whether the seed is kept in memory locked out of swap: only a seed that a [`SeedKeeper`]
    /// holds can be.
    pub fn seed_is_locked(&self) -> bool {
        match &self.seed {
            Held::Plain(_) => false,
            Held::Kept(keeper) => keeper.is_locked(),
        }
    }

    /// The node key of `seed`, an opened encrypted key file's content, which must make the key
    /// `named`. `path` is the file the error names.
    pub fn from_seed(seed: &[u8; 32], named: KeyId, path: &Path) -> Result<NodeKey, NodeKeyError> {
        let made = MlDsaSeed::from_bytes(filled(Default::default(), seed));
        let public = made.public_key();
        NodeKey::named(public, named, path, Held::Plain(made))
    }

    /// The node key whose seed `keeper` holds, which must make the key id `named`: the key keeps
    /// no copy of the seed of its own. `path` is the file the error names.
    pub fn from_keeper(
        keeper: Box<dyn SeedKeeper>,
        named: KeyId,
        path: &Path,
    ) -> Result<NodeKey, NodeKeyError> {
        let public = keeper.copy().public_key();
        NodeKey::named(public, named, path, Held::Kept(keeper))
    }

    /// The key of `seed` when `public` makes the key id `named`.
    fn named(
        public: AnyPublicKey,
        named: KeyId,
        path: &Path,
        seed: Held,
    ) -> Result<NodeKey, NodeKeyError> {
        match public.key_id() == named {
            true => Ok(NodeKey {
                key_id: named,
                public,
                seed,
            }),
            false => Err(NodeKeyError::Malformed {
                path: path.to_owned(),
                reason: "the seed does not make the key id it names",
            }),
        }
    }
}

/// The node key file's content: the key itself, or the name of the encrypted key file that holds
/// its seed.
#[derive(Debug)]
pub enum Stored {
    /// The seed is in the file.
    Plain(NodeKey),
    /// The seed is in an encrypted key file.
    Sealed(Sealed),
}

/// The encrypted key file a node key file names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The key file's name in the configuration directory: a plain file name (the parser refuses
    /// any other, so that a name never leaves the directory).
    pub keystore: String,
    /// The id of the key the key file must hold.
    pub key_id: KeyId,
}

/// Why the node key file cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NodeKeyError {
    /// The file does not exist.
    #[error("The node key file {0} does not exist")]
    Missing(PathBuf),
    /// The file is a link, or its group or others have a permission.
    #[error("The node key file {0} is a link or can be read or written by others")]
    Unsafe(PathBuf),
    /// The file is not a node key file.
    #[error("The node key file {path} is malformed: {reason}")]
    Malformed {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        reason: &'static str,
    },
    /// The file holds the seed in plaintext, and the network does not accept that.
    #[error(
        "The node key file {} holds the node key in plaintext, and the network {network} does not accept it: \
         plaintext keys are accepted only on a network named devnet or devnet-<name>. Seal the key \
         with `heartwood key encrypt` and name the key file in node-key.json with \
         `heartwood config node-key --keystore FILE` (operating guide, section 12)",
        path.display()
    )]
    Plaintext {
        /// The file.
        path: PathBuf,
        /// The network the policy was asked for.
        network: String,
    },
    /// The file names an encrypted key file, and a reader that cannot open one read it.
    #[error("The node key file {0} names an encrypted key file, which needs its passphrase")]
    Sealed(PathBuf),
    /// A node key file is there already, and a key is never written over it.
    #[error("The node key file {0} exists already; it is not overwritten")]
    Exists(PathBuf),
    /// The new node key file could not be written.
    #[error("The node key file {0} could not be written")]
    NotWritten(PathBuf),
    /// The operating system gave no random bytes for a new key.
    #[error("The operating system's random source gave no seed for a new node key")]
    Randomness,
    /// No validator the relay hosts registered the key.
    #[error("No validator this relay hosts registered the node key {}", hex::encode(&.0.0))]
    NotRegistered(KeyId),
}

/// Make a node key from the operating system's random source and write it to the node key file in
/// `config_dir`, which must exist: the file is created with mode 0600 and never over a file or
/// link that is there already ([`NodeKeyError::Exists`]). The seed and its digits are overwritten
/// once they are written.
pub fn generate(config_dir: &Path) -> Result<NodeKey, NodeKeyError> {
    let mut seed = [0u8; 32];
    if OsRng.try_fill_bytes(&mut seed).is_err() {
        wipe(&mut seed);
        return Err(NodeKeyError::Randomness);
    }
    let made = write_seed(config_dir, &seed);
    wipe(&mut seed);
    made
}

/// The node key of `seed`, written to the node key file in `config_dir` as [`generate`] writes
/// one: for a key made elsewhere (a seed file the operator brings, or a test's fixed seed).
pub fn write_seed(config_dir: &Path, seed: &[u8; 32]) -> Result<NodeKey, NodeKeyError> {
    let file = path(config_dir);
    let made = MlDsaSeed::from_bytes(filled(Default::default(), seed));
    let public = made.public_key();
    let key_id = public.key_id();
    // The seed's digits are in these buffers only, and both are overwritten once written.
    let mut digits = hex::encode(seed).into_bytes();
    let mut text = Vec::with_capacity(160);
    text.extend_from_slice(format!("{{\"format\":\"{FORMAT}\",\"seed\":\"").as_bytes());
    text.extend_from_slice(&digits);
    text.extend_from_slice(format!("\",\"keyId\":\"{}\"}}\n", hex::encode(&key_id.0)).as_bytes());
    wipe(&mut digits);
    let written = write_new(&file, &text);
    wipe(&mut text);
    written?;
    Ok(NodeKey {
        key_id,
        public,
        seed: Held::Plain(made),
    })
}

/// Create `file` (mode 0600, `O_EXCL`: nothing is followed or replaced) and write `bytes` to it.
fn write_new(file: &Path, bytes: &[u8]) -> Result<(), NodeKeyError> {
    use std::io::Write;
    let mut created = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => NodeKeyError::Exists(file.to_owned()),
            _ => NodeKeyError::NotWritten(file.to_owned()),
        })?;
    let done = created.write_all(bytes).and_then(|()| created.sync_all());
    if done.is_err() {
        // A half-written key file must not stay behind to be read as a key.
        let _ = fs::remove_file(file);
        return Err(NodeKeyError::NotWritten(file.to_owned()));
    }
    Ok(())
}

/// Read the node key file in `config_dir`, through the descriptor that was checked. A file that
/// names an encrypted key file is [`NodeKeyError::Sealed`]: [`load_stored`] reads both forms.
pub fn load(config_dir: &Path) -> Result<NodeKey, NodeKeyError> {
    match load_stored(config_dir, None)? {
        Stored::Plain(key) => Ok(key),
        Stored::Sealed(_) => Err(NodeKeyError::Sealed(path(config_dir))),
    }
}

/// Read the node key file in `config_dir`, through the descriptor that was checked, in either
/// form. `refused_on` names the network that does not accept a plaintext key: a file that holds a
/// seed is then refused ([`NodeKeyError::Plaintext`]) once its permissions are checked and before
/// the seed is decoded.
pub fn load_stored(config_dir: &Path, refused_on: Option<&str>) -> Result<Stored, NodeKeyError> {
    load_with(config_dir, refused_on, &mut || {}, &mut || {})
}

/// [`load_stored`], calling `after_stat` once the path has been checked and before it is opened,
/// and `after_open` once it is open: the tests replace the file there.
fn load_with(
    config_dir: &Path,
    refused_on: Option<&str>,
    after_stat: &mut dyn FnMut(),
    after_open: &mut dyn FnMut(),
) -> Result<Stored, NodeKeyError> {
    let file = path(config_dir);
    let malformed = |reason| NodeKeyError::Malformed {
        path: file.clone(),
        reason,
    };
    let before = match fs::symlink_metadata(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(NodeKeyError::Missing(file));
        }
        found => found.map_err(|_| malformed("it cannot be inspected"))?,
    };
    // A file others can reach is refused before it is opened, whoever may open it.
    if !before.file_type().is_file() || before.mode() & 0o077 != 0 {
        return Err(NodeKeyError::Unsafe(file));
    }
    after_stat();
    // The descriptor is checked against the path before and after the open: a file swapped in
    // between does not pass for the one that was checked.
    let opened = open_without_waiting(&file).map_err(|_| malformed("it cannot be opened"))?;
    after_open();
    let held = opened
        .metadata()
        .map_err(|_| malformed("it cannot be inspected"))?;
    let after = fs::symlink_metadata(&file).map_err(|_| malformed("it cannot be inspected"))?;
    let same = |a: &fs::Metadata, b: &fs::Metadata| a.dev() == b.dev() && a.ino() == b.ino();
    if !held.file_type().is_file() || !same(&before, &held) || !same(&after, &held) {
        return Err(NodeKeyError::Unsafe(file));
    }
    if held.mode() & 0o077 != 0 {
        return Err(NodeKeyError::Unsafe(file));
    }
    // The buffer holds the most that is read and never grows, so no earlier, smaller copy of the
    // seed is left in the heap unwiped.
    let room = usize::try_from(MAX_FILE.saturating_add(1)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(room);
    let read = opened
        .take(MAX_FILE.saturating_add(1))
        .read_to_end(&mut bytes);
    let parsed = read
        .map_err(|_| malformed("it cannot be read"))
        .and_then(|_| parse_stored(&bytes, &file, refused_on));
    wipe(&mut bytes);
    parsed
}

/// The node key of the file `path` holding `bytes`: the decoder `load` runs on what it read and
/// the fuzz target runs on any bytes.
pub fn parse(bytes: &[u8], path: &Path) -> Result<NodeKey, NodeKeyError> {
    match parse_stored(bytes, path, None)? {
        Stored::Plain(key) => Ok(key),
        Stored::Sealed(_) => Err(NodeKeyError::Sealed(path.to_owned())),
    }
}

/// [`parse`], reading either form of the file, and refusing a seed in the file when `refused_on`
/// names a network (see [`load_stored`]).
pub fn parse_stored(
    bytes: &[u8],
    path: &Path,
    refused_on: Option<&str>,
) -> Result<Stored, NodeKeyError> {
    let malformed = |reason| NodeKeyError::Malformed {
        path: path.to_owned(),
        reason,
    };
    if u64::try_from(bytes.len()).map_or(true, |length| length > MAX_FILE) {
        return Err(malformed("it is longer than a node key file can be"));
    }
    let mut value = json_document(bytes).ok_or_else(|| malformed("it is not JSON"))?;
    let key = read(&value, refused_on);
    wipe_value(&mut value);
    key.map_err(|refusal| match refusal {
        Refusal::Plaintext(network) => NodeKeyError::Plaintext {
            path: path.to_owned(),
            network,
        },
        Refusal::Malformed(reason) => malformed(reason),
    })
}

/// Why [`read`] refuses a document.
enum Refusal {
    /// The document is not a node key file.
    Malformed(&'static str),
    /// It holds a seed, and the network named does not accept one.
    Plaintext(String),
}

impl From<&'static str> for Refusal {
    fn from(reason: &'static str) -> Refusal {
        Refusal::Malformed(reason)
    }
}

/// The one JSON document in `bytes`, nothing but white space after it: a document followed by
/// anything else is refused after it has been parsed, and its strings are overwritten first.
fn json_document(bytes: &[u8]) -> Option<Value> {
    let mut stream = serde_json::Deserializer::from_slice(bytes).into_iter::<Value>();
    let mut value = stream.next()?.ok()?;
    let rest = bytes.get(stream.byte_offset()..)?;
    if rest.iter().all(|byte| b" \t\n\r".contains(byte)) {
        return Some(value);
    }
    wipe_value(&mut value);
    None
}

/// The key of the JSON `value`, or the key file it names. A seed in the document is refused
/// before it is decoded when `refused_on` names a network.
fn read(value: &Value, refused_on: Option<&str>) -> Result<Stored, Refusal> {
    let object = value.as_object().ok_or("it is not a JSON object")?;
    let sealed = object.contains_key("keystore");
    let members: &[&str] = match sealed {
        true => &["format", "keystore", "keyId"],
        false => &["format", "seed", "keyId"],
    };
    if object.keys().any(|key| !members.contains(&key.as_str())) {
        return Err(match sealed {
            true => "it may hold only format, keystore and keyId",
            false => "it may hold only format, seed and keyId",
        }
        .into());
    }
    if object.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err("its format is not a node key file's".into());
    }
    if let (false, Some(network), true) = (sealed, refused_on, object.contains_key("seed")) {
        return Err(Refusal::Plaintext(network.to_owned()));
    }
    let digits = |name: &str| -> Result<[u8; 32], &'static str> {
        let text = object
            .get(name)
            .and_then(Value::as_str)
            .ok_or("a member is not text")?;
        // Every digit is checked before the text is decoded, so that the decoder never stops half
        // way with a vector of the seed's first digits that nothing overwrites.
        if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("a member is not 64 digits");
        }
        // The decoded vector may hold the seed: it is overwritten before it goes.
        let mut decoded = hex::decode(text).map_err(|_| "a member is not 64 digits")?;
        let mut bytes = [0u8; 32];
        let fits = decoded.len() == bytes.len();
        if fits {
            bytes.copy_from_slice(&decoded);
        }
        wipe(&mut decoded);
        if !fits || text.bytes().any(|byte| byte.is_ascii_uppercase()) {
            wipe(&mut bytes);
            return Err(if fits {
                "a member is not in lowercase"
            } else {
                "a member is not 64 digits"
            });
        }
        Ok(bytes)
    };
    if sealed {
        let keystore =
            (object.get("keystore").and_then(Value::as_str)).ok_or("a member is not text")?;
        if !plain_file_name(keystore) {
            return Err("the key file's name is not a plain file name".into());
        }
        return Ok(Stored::Sealed(Sealed {
            keystore: keystore.to_owned(),
            key_id: KeyId(digits("keyId")?),
        }));
    }
    // Both are read before either is judged, so that a bad id does not leave the seed behind.
    let (seed, named) = (digits("seed"), digits("keyId").map(KeyId));
    let (mut seed, named) = match (seed, named) {
        (Ok(seed), Ok(named)) => (seed, named),
        (Ok(mut seed), Err(reason)) => {
            wipe(&mut seed);
            return Err(reason.into());
        }
        (Err(reason), _) => return Err(reason.into()),
    };
    // `Zeroizing` is not a name this crate has: the seed's wrapper is inferred from the call.
    let made = MlDsaSeed::from_bytes(filled(Default::default(), &seed));
    wipe(&mut seed);
    let public = made.public_key();
    if public.key_id() != named {
        return Err("the seed does not make the key id it names".into());
    }
    Ok(Stored::Plain(NodeKey {
        key_id: named,
        public,
        seed: Held::Plain(made),
    }))
}

/// Whether `name` is a plain file name of the configuration directory: letters, digits, `.`, `_`
/// and `-`, at most 128 bytes, not beginning with a dot (so neither `..` nor a hidden file, and
/// never a separator). The rule of the key file library (`heartwood_keystore::file::plain_name`),
/// which this crate may not depend on; a test in the core crate holds the two together.
pub fn plain_file_name(name: &str) -> bool {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
    !name.is_empty() && name.len() <= 128 && !name.starts_with('.') && name.bytes().all(allowed)
}

/// `holder`, holding `bytes`.
fn filled<H: DerefMut<Target = [u8; 32]>>(mut holder: H, bytes: &[u8; 32]) -> H {
    *holder = *bytes;
    holder
}

/// Overwrite `bytes` with zeros, in a way the compiler keeps.
fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(&*bytes);
}

/// Overwrite every string of `value`.
fn wipe_value(value: &mut Value) {
    match value {
        Value::String(text) => {
            let mut owned = std::mem::take(text).into_bytes();
            wipe(&mut owned);
        }
        Value::Array(items) => items.iter_mut().for_each(wipe_value),
        Value::Object(object) => object.values_mut().for_each(wipe_value),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Check that `key` is a node key that at least one of the validators the relay hosts registered:
/// `registered` holds the node key id of each hosted validator that has one.
pub fn check_registered(key: &NodeKey, registered: &[KeyId]) -> Result<(), NodeKeyError> {
    match registered.contains(&key.key_id) {
        true => Ok(()),
        false => Err(NodeKeyError::NotRegistered(key.key_id)),
    }
}

#[cfg(test)]
mod tests;
