//! The files of the ceremony: their formats, their reading and the private way seeds are written.
//!
//! Every file is JSON with a `format` member. None carries a seed, a key phrase or a passphrase,
//! except the seed files `genesis request` writes, which are 64 hexadecimal digits, mode 0600.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use heartwood_crypto::genesis::KeyExclusionList;
use heartwood_crypto::genesis::distribution::{DistributionPlan, Pool, PoolLine};
use heartwood_crypto::{Network, managers::Hrp};
use heartwood_primitives::{Address, hex, signing};
use nix::fcntl::OFlag;
use serde_json::{Map, Value, json};

use super::GenesisCliError;

/// The `format` member of `ceremony.json`.
pub const CEREMONY_FORMAT: &str = "heartwood-genesis-ceremony/1";
/// The `format` member of a request file.
pub const REQUEST_FORMAT: &str = "heartwood-genesis-request/1";
/// The `format` member of an unsigned registration that waits for a wallet's signature.
pub const UNSIGNED_FORMAT: &str = "heartwood-genesis-unsigned/1";
/// The `format` member of the distribution file.
pub const DISTRIBUTION_FORMAT: &str = "heartwood-genesis-distribution/1";
/// The `format` member of the exclusion list.
pub const EXCLUSION_FORMAT: &str = "heartwood-genesis-exclusion/1";

/// The longest file the commands read.
const FILE_LIMIT: u64 = 64 * 1024 * 1024;

/// The text of the file at `path`, at most [`FILE_LIMIT`] bytes.
pub(crate) fn read_text(path: &Path) -> Result<String, GenesisCliError> {
    let io = |error: std::io::Error| GenesisCliError::io(path, &error);
    let meta = fs::metadata(path).map_err(io)?;
    if !meta.is_file() || meta.len() > FILE_LIMIT {
        return Err(GenesisCliError::input(
            path.display().to_string(),
            "not a regular file of a size the command reads",
        ));
    }
    fs::read_to_string(path).map_err(io)
}

/// Write `bytes` to the new file `path`, mode `mode`; an existing file or link is never replaced.
pub(crate) fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), GenesisCliError> {
    write_exclusive(path, bytes, mode, false)
}

/// A public schedule keeps its specified mode even under a private umask.
pub(super) fn write_exclusive(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    exact: bool,
) -> Result<(), GenesisCliError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(OFlag::O_NOFOLLOW.bits())
        .open(path)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => GenesisCliError::Exists(path.to_path_buf()),
            _ => GenesisCliError::io(path, &error),
        })?;
    let written = (|| {
        if exact {
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if let Err(error) = written {
        // The file is this call's own: a part of it is not left behind.
        let _ = fs::remove_file(path);
        return Err(GenesisCliError::io(path, &error));
    }
    Ok(())
}

/// Create the directory `dir` and the parents it lacks, mode `mode`; the directories made, leaf
/// first, so that a caller whose work fails can remove them again.
pub(crate) fn make_dirs(dir: &Path, mode: u32) -> Result<Vec<PathBuf>, GenesisCliError> {
    let made: Vec<PathBuf> = dir
        .ancestors()
        .take_while(|ancestor| fs::symlink_metadata(ancestor).is_err())
        .map(Path::to_path_buf)
        .collect();
    DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(dir)
        .map_err(|error| GenesisCliError::io(dir, &error))?;
    Ok(made)
}

/// Remove files and then the directories (leaf first) that a failed command made. Best effort.
pub(crate) fn remove_made(files: &[PathBuf], directories: &[PathBuf]) {
    for file in files {
        let _ = fs::remove_file(file);
    }
    for directory in directories {
        let _ = fs::remove_dir(directory);
    }
}

/// The pretty JSON text of `value`, ending with a newline.
pub(crate) fn json_text(value: &Value) -> Result<String, GenesisCliError> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| GenesisCliError::input("json", error.to_string()))?;
    text.push('\n');
    Ok(text)
}

pub(crate) fn parse_json(text: &str, file: &str) -> Result<Value, GenesisCliError> {
    serde_json::from_str(text).map_err(|error| GenesisCliError::input(file, error.to_string()))
}

fn bad(file: &str, reason: impl Into<String>) -> GenesisCliError {
    GenesisCliError::input(file, reason)
}

pub(super) fn check_format(value: &Value, format: &str, file: &str) -> Result<(), GenesisCliError> {
    match value.get("format").and_then(Value::as_str) {
        Some(found) if found == format => Ok(()),
        _ => Err(bad(file, format!("not a {format} file"))),
    }
}

pub(super) fn text_member<'a>(
    value: &'a Value,
    key: &str,
    file: &str,
) -> Result<&'a str, GenesisCliError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| bad(file, format!("{key}: text expected")))
}

fn number_member(value: &Value, key: &str, file: &str) -> Result<u64, GenesisCliError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| bad(file, format!("{key}: an integer expected")))
}

pub(crate) fn hex32(text: &str, what: &str, file: &str) -> Result<[u8; 32], GenesisCliError> {
    hex::decode_array::<32>(text).map_err(|_| bad(file, format!("{what}: 64 hexadecimal digits")))
}

fn hex_bytes(text: &str, what: &str, file: &str) -> Result<Vec<u8>, GenesisCliError> {
    hex::decode(text).map_err(|_| bad(file, format!("{what}: hexadecimal digits")))
}

/// An address as 64 hexadecimal digits or as the network's address text.
fn address(text: &str, hrp: Hrp, what: &str, file: &str) -> Result<[u8; 32], GenesisCliError> {
    if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return hex32(text, what, file);
    }
    Address::parse(text, hrp)
        .map(|address| *address.as_bytes())
        .map_err(|_| bad(file, format!("{what}: an address of the network")))
}

/// The ceremony: the chain, the network, the epoch and the nonce, and the id they make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ceremony {
    /// The chain id.
    pub chain_id: u64,
    /// The network name.
    pub network_name: String,
    /// The epoch in seconds.
    pub epoch: u32,
    /// The nonce.
    pub nonce: [u8; 32],
    /// The ceremony id.
    pub id: [u8; 32],
}

impl Ceremony {
    /// The ceremony of `network` with `nonce`.
    pub fn new(network: &Network, nonce: [u8; 32]) -> Result<Ceremony, GenesisCliError> {
        let id = heartwood_crypto::genesis::distribution::ceremony_id_of(network, &nonce)?;
        Ok(Ceremony {
            chain_id: network.chain_id,
            network_name: network.name.clone(),
            epoch: network.epoch_seconds,
            nonce,
            id,
        })
    }

    /// The file's text.
    pub fn to_json(&self) -> Result<String, GenesisCliError> {
        json_text(&json!({
            "format": CEREMONY_FORMAT,
            "chainId": self.chain_id,
            "networkName": self.network_name,
            "epoch": self.epoch,
            "ceremonyNonce": hex::encode(&self.nonce),
            "ceremonyId": hex::encode(&self.id),
        }))
    }

    /// Read `ceremony.json`; the id it states must be the one its members make.
    pub fn parse(text: &str, file: &str) -> Result<Ceremony, GenesisCliError> {
        let value = parse_json(text, file)?;
        check_format(&value, CEREMONY_FORMAT, file)?;
        let name = text_member(&value, "networkName", file)?.to_owned();
        let epoch = u32::try_from(number_member(&value, "epoch", file)?)
            .map_err(|_| bad(file, "epoch: seconds from 0 to 2^32 - 1"))?;
        let nonce = hex32(
            text_member(&value, "ceremonyNonce", file)?,
            "ceremonyNonce",
            file,
        )?;
        let stated = hex32(text_member(&value, "ceremonyId", file)?, "ceremonyId", file)?;
        let chain_id = number_member(&value, "chainId", file)?;
        let id = signing::ceremony_id(chain_id, &name, epoch, &nonce)
            .map_err(|error| bad(file, error.to_string()))?;
        if id != stated {
            return Err(bad(file, "ceremonyId is not the id of the other members"));
        }
        Ok(Ceremony {
            chain_id,
            network_name: name,
            epoch,
            nonce,
            id,
        })
    }

    /// Whether `network` is the network of this ceremony.
    pub fn check_network(&self, network: &Network, file: &str) -> Result<(), GenesisCliError> {
        if network.chain_id != self.chain_id
            || network.name != self.network_name
            || network.epoch_seconds != self.epoch
        {
            return Err(bad(
                file,
                "the ceremony is not the one of network.json (chain id, name or epoch differ)",
            ));
        }
        Ok(())
    }
}

/// What a request file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// A validator registration.
    Validator,
    /// The conversion of a pool or donation account to a multisig account.
    Conversion,
    /// A name.
    Name,
}

impl RequestKind {
    /// The word in the file.
    pub fn word(self) -> &'static str {
        match self {
            RequestKind::Validator => "validator",
            RequestKind::Conversion => "conversion",
            RequestKind::Name => "name",
        }
    }

    /// The kind that `word` names.
    pub fn from_word(word: &str) -> Option<RequestKind> {
        [
            RequestKind::Validator,
            RequestKind::Conversion,
            RequestKind::Name,
        ]
        .into_iter()
        .find(|kind| kind.word() == word)
    }
}

/// A request file: a signed transaction for one ceremony, and nothing secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestFile {
    /// The kind of request.
    pub kind: RequestKind,
    /// The ceremony id the transaction is signed under.
    pub ceremony_id: [u8; 32],
    /// The sender's address.
    pub sender: [u8; 32],
    /// The transaction's nonce.
    pub nonce: u64,
    /// The signed transaction, `U ‖ W`.
    pub transaction: Vec<u8>,
}

impl RequestFile {
    /// The file's text.
    pub fn to_json(&self) -> Result<String, GenesisCliError> {
        json_text(&json!({
            "format": REQUEST_FORMAT,
            "kind": self.kind.word(),
            "ceremonyId": hex::encode(&self.ceremony_id),
            "sender": hex::encode(&self.sender),
            "nonce": self.nonce,
            "transaction": hex::encode(&self.transaction),
        }))
    }

    /// Read a request file.
    pub fn parse(text: &str, file: &str) -> Result<RequestFile, GenesisCliError> {
        let value = parse_json(text, file)?;
        check_format(&value, REQUEST_FORMAT, file)?;
        let kind = RequestKind::from_word(text_member(&value, "kind", file)?)
            .ok_or_else(|| bad(file, "kind: validator, conversion or name"))?;
        Ok(RequestFile {
            kind,
            ceremony_id: hex32(text_member(&value, "ceremonyId", file)?, "ceremonyId", file)?,
            sender: hex32(text_member(&value, "sender", file)?, "sender", file)?,
            nonce: number_member(&value, "nonce", file)?,
            transaction: hex_bytes(
                text_member(&value, "transaction", file)?,
                "transaction",
                file,
            )?,
        })
    }
}

/// The pieces of a registration that waits for the wallet's account signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedFile {
    /// The ceremony id.
    pub ceremony_id: [u8; 32],
    /// The account key (raw bytes) that will sign.
    pub account_key: Vec<u8>,
    /// The transaction's nonce.
    pub nonce: u64,
    /// The validator's name, when it takes one with this registration.
    pub name: Option<String>,
    /// The consensus key and its proof.
    pub consensus: (Vec<u8>, Vec<u8>),
    /// The node key and its proof.
    pub node: (Vec<u8>, Vec<u8>),
    /// The message the account key signs, for the wallet.
    pub signing_message: Vec<u8>,
}

impl UnsignedFile {
    /// The file's text.
    pub fn to_json(&self) -> Result<String, GenesisCliError> {
        let mut value = Map::new();
        value.insert("format".into(), json!(UNSIGNED_FORMAT));
        value.insert("ceremonyId".into(), json!(hex::encode(&self.ceremony_id)));
        value.insert("accountKey".into(), json!(hex::encode(&self.account_key)));
        value.insert("nonce".into(), json!(self.nonce));
        value.insert("name".into(), json!(self.name));
        value.insert(
            "consensus".into(),
            json!({"key": hex::encode(&self.consensus.0), "proof": hex::encode(&self.consensus.1)}),
        );
        value.insert(
            "node".into(),
            json!({"key": hex::encode(&self.node.0), "proof": hex::encode(&self.node.1)}),
        );
        value.insert(
            "signingMessage".into(),
            json!(hex::encode(&self.signing_message)),
        );
        json_text(&Value::Object(value))
    }

    /// Read an unsigned file.
    pub fn parse(text: &str, file: &str) -> Result<UnsignedFile, GenesisCliError> {
        let value = parse_json(text, file)?;
        check_format(&value, UNSIGNED_FORMAT, file)?;
        let pair = |key: &str| -> Result<(Vec<u8>, Vec<u8>), GenesisCliError> {
            let inner = value
                .get(key)
                .ok_or_else(|| bad(file, format!("{key}: missing")))?;
            Ok((
                hex_bytes(text_member(inner, "key", file)?, key, file)?,
                hex_bytes(text_member(inner, "proof", file)?, key, file)?,
            ))
        };
        Ok(UnsignedFile {
            ceremony_id: hex32(text_member(&value, "ceremonyId", file)?, "ceremonyId", file)?,
            account_key: hex_bytes(text_member(&value, "accountKey", file)?, "accountKey", file)?,
            nonce: number_member(&value, "nonce", file)?,
            name: value.get("name").and_then(Value::as_str).map(str::to_owned),
            consensus: pair("consensus")?,
            node: pair("node")?,
            signing_message: hex_bytes(
                text_member(&value, "signingMessage", file)?,
                "signingMessage",
                file,
            )?,
        })
    }
}

/// An amount in base units written as plain decimal digits: ASCII digits only, no sign, no
/// space or separator, and no leading zero (the reference reads the same text the same way).
fn canonical_amount(text: &str) -> Option<u128> {
    let plain = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if plain {
        text.parse::<u128>().ok()
    } else {
        None
    }
}

/// Read the distribution file: the six pool accounts and the lines charged to pools.
pub(crate) fn parse_distribution(
    text: &str,
    hrp: Hrp,
    file: &str,
) -> Result<DistributionPlan, GenesisCliError> {
    let value = parse_json(text, file)?;
    check_format(&value, DISTRIBUTION_FORMAT, file)?;
    let pools = value
        .get("pools")
        .and_then(Value::as_object)
        .ok_or_else(|| bad(file, "pools: an object"))?;
    let mut accounts = Vec::new();
    for (key, entry) in pools {
        let pool =
            Pool::from_key(key).ok_or_else(|| bad(file, format!("pools.{key}: not a pool")))?;
        let text = entry
            .as_str()
            .ok_or_else(|| bad(file, format!("pools.{key}: an address")))?;
        accounts.push((pool, address(text, hrp, key, file)?));
    }
    accounts.sort_by_key(|(pool, _)| *pool);
    let mut lines = Vec::new();
    let listed = value
        .get("lines")
        .and_then(Value::as_array)
        .ok_or_else(|| bad(file, "lines: a list"))?;
    for (index, entry) in listed.iter().enumerate() {
        let at = |what: &str| format!("lines[{index}].{what}");
        let key = text_member(entry, "pool", file)?;
        let pool = Pool::from_key(key).ok_or_else(|| bad(file, at("pool")))?;
        let recipient = address(
            text_member(entry, "recipient", file)?,
            hrp,
            &at("recipient"),
            file,
        )?;
        let amount = canonical_amount(text_member(entry, "amount", file)?)
            .ok_or_else(|| bad(file, format!("{}: base units as digits", at("amount"))))?;
        lines.push(PoolLine {
            pool,
            recipient,
            amount,
        });
    }
    Ok(DistributionPlan { accounts, lines })
}

/// Read the exclusion list exported from the earlier public network's indexer.
pub(crate) fn parse_exclusion(
    text: &str,
    hrp: Hrp,
    file: &str,
) -> Result<KeyExclusionList, GenesisCliError> {
    let value = parse_json(text, file)?;
    check_format(&value, EXCLUSION_FORMAT, file)?;
    let list = |key: &str| -> Result<Vec<String>, GenesisCliError> {
        let items = value.get(key).and_then(Value::as_array);
        items
            .ok_or_else(|| bad(file, format!("{key}: a list")))?
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| bad(file, format!("{key}: text entries")))
            })
            .collect()
    };
    let key_ids = list("keyIds")?
        .iter()
        .map(|text| hex32(text, "keyIds", file))
        .collect::<Result<Vec<_>, _>>()?;
    let addresses = list("addresses")?
        .iter()
        .map(|text| address(text, hrp, "addresses", file))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(KeyExclusionList { key_ids, addresses })
}

#[cfg(test)]
mod tests {
    use super::canonical_amount;

    #[test]
    fn an_amount_is_plain_digits_without_sign_space_separator_or_leading_zero() {
        assert_eq!(canonical_amount("0"), Some(0));
        assert_eq!(canonical_amount("1000"), Some(1000));
        assert_eq!(
            canonical_amount("340282366920938463463374607431768211455"),
            Some(u128::MAX)
        );
        for text in [
            "",
            "+5",
            "-5",
            " 5",
            "5 ",
            "5_0",
            "05",
            "5.0",
            "340282366920938463463374607431768211456",
        ] {
            assert_eq!(canonical_amount(text), None, "{text:?}");
        }
    }
}
