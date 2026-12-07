//! The network description, `network.json` (`docs/spec/config.md`).

use serde_json::{Map, Value, json};

use crate::crypto::slots::{days_from_civil, days_in_month};
use crate::errors::{ConfigCode, ConfigError, bad};
use crate::managers::hints;

pub use heartwood_primitives::Hrp;

/// The ports of a network, each 1 to 65,535.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    /// The peer-to-peer port.
    pub p2p: u16,
    /// The API port.
    pub api: u16,
    /// The indexer port.
    pub indexer: u16,
}

/// The network description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// The network name: 1 to 64 characters from `a-z`, `0-9` and `-`.
    pub name: String,
    /// The chain id that signatures are bound to, 1 to `2^64 - 1`.
    pub chain_id: u64,
    /// The address prefix.
    pub hrp: Hrp,
    /// The genesis hash, `None` while the network has no genesis yet.
    pub genesis_hash: Option<[u8; 32]>,
    /// The network epoch as the file writes it, `YYYY-MM-DDTHH:MM:SSZ`.
    pub epoch: String,
    /// The epoch as seconds since 1970-01-01T00:00:00Z, 0 to `2^32 - 1`.
    pub epoch_seconds: u32,
    /// Whether the file states the token (always `ROOT` with 18 decimals).
    pub token: bool,
    /// The coin type of key derivation paths, when the file states one.
    pub slip44: Option<u32>,
    /// The default ports, when the file states them.
    pub ports: Option<Ports>,
}

const KEYS: [&str; 8] = [
    "name",
    "chainId",
    "hrp",
    "genesisHash",
    "epoch",
    "token",
    "slip44",
    "ports",
];

/// A JSON integer (a boolean is not one) from `lo` to `hi`.
fn int(value: &Value, lo: u64, hi: u64, key: &str) -> Result<u64, ConfigError> {
    value
        .as_u64()
        .filter(|number| (lo..=hi).contains(number))
        .ok_or_else(|| bad(key, "an integer in range"))
}

impl Network {
    /// Read `network.json`, strictly: the first old name or unknown key in file order, a missing
    /// key, then the values in the order of the table (`name`, `chainId`, `hrp`, `genesisHash`,
    /// `epoch`, `token`, `slip44`, `ports`).
    pub fn load(text: &str) -> Result<Network, ConfigError> {
        let value: Value = serde_json::from_str(text)
            .map_err(|error| ConfigError::new(ConfigCode::BadJson, error.to_string()))?;
        let Value::Object(file) = value else {
            return Err(ConfigError::new(ConfigCode::BadJson, "an object"));
        };
        for key in file.keys() {
            if let Some(hint) = hints::network_old_name(key) {
                return Err(ConfigError::new(
                    ConfigCode::RenamedKey,
                    format!("{key}: {hint}"),
                ));
            }
            if !KEYS.contains(&key.as_str()) {
                return Err(ConfigError::new(ConfigCode::UnknownKey, key.clone()));
            }
        }
        for key in ["name", "chainId", "hrp", "epoch"] {
            if !file.contains_key(key) {
                return Err(ConfigError::new(ConfigCode::MissingKey, key));
            }
        }
        let field = |key: &str| file.get(key).unwrap_or(&Value::Null);
        let name = field("name")
            .as_str()
            .filter(|name| {
                (1..=64).contains(&name.len())
                    && (name.bytes()).all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            })
            .ok_or_else(|| bad("name", "1 to 64 characters from a-z, 0-9 and -"))?
            .to_owned();
        let chain_id = int(field("chainId"), 1, u64::MAX, "chainId")?;
        let hrp = match field("hrp").as_str() {
            Some("ice") => Hrp::Ice,
            Some("tice") => Hrp::Tice,
            _ => return Err(bad("hrp", "ice or tice")),
        };
        let genesis_hash = match file.get("genesisHash") {
            None | Some(Value::Null) => None,
            Some(Value::String(digits)) => Some(
                hash_hex(digits)
                    .ok_or_else(|| bad("genesisHash", "64 lowercase hexadecimal digits"))?,
            ),
            Some(_) => return Err(bad("genesisHash", "64 lowercase hexadecimal digits")),
        };
        let epoch = field("epoch").as_str().unwrap_or_default().to_owned();
        let epoch_seconds =
            epoch_seconds(&epoch).ok_or_else(|| bad("epoch", "YYYY-MM-DDTHH:MM:SSZ"))?;
        let token = match file.get("token") {
            None => false,
            Some(value) if *value == json!({"symbol": "ROOT", "decimals": 18}) => true,
            Some(_) => return Err(bad("token", "{symbol: ROOT, decimals: 18}")),
        };
        let slip44 = match file.get("slip44") {
            None => None,
            Some(value) => Some(
                u32::try_from(int(value, 0, (1 << 31) - 1, "slip44")?)
                    .map_err(|_| bad("slip44", "an integer in range"))?,
            ),
        };
        let ports = file.get("ports").map(ports).transpose()?;
        Ok(Network {
            name,
            chain_id,
            hrp,
            genesis_hash,
            epoch,
            epoch_seconds,
            token,
            slip44,
            ports,
        })
    }

    /// The normalised form of the file: `name`, `chainId`, `hrp`, `genesisHash` (`null` when
    /// absent), `epoch`, and `token`, `slip44` and `ports` when the file has them.
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("name".into(), json!(self.name));
        map.insert("chainId".into(), json!(self.chain_id));
        map.insert("hrp".into(), json!(self.hrp.as_str()));
        let genesis = self
            .genesis_hash
            .map(|hash| heartwood_primitives::hex::encode(&hash));
        map.insert("genesisHash".into(), json!(genesis));
        map.insert("epoch".into(), json!(self.epoch));
        if self.token {
            map.insert("token".into(), json!({"symbol": "ROOT", "decimals": 18}));
        }
        if let Some(slip44) = self.slip44 {
            map.insert("slip44".into(), json!(slip44));
        }
        if let Some(ports) = self.ports {
            let value = json!({"p2p": ports.p2p, "api": ports.api, "indexer": ports.indexer});
            map.insert("ports".into(), value);
        }
        Value::Object(map)
    }
}

fn ports(value: &Value) -> Result<Ports, ConfigError> {
    let shape = || bad("ports", "p2p, api and indexer");
    let map = value
        .as_object()
        .filter(|map| map.len() == 3)
        .ok_or_else(shape)?;
    let port = |key: &str| -> Result<u16, ConfigError> {
        let value = map.get(key).ok_or_else(shape)?;
        u16::try_from(int(value, 1, 65_535, &format!("ports.{key}"))?)
            .map_err(|_| bad("ports", "a port from 1 to 65535"))
    };
    Ok(Ports {
        p2p: port("p2p")?,
        api: port("api")?,
        indexer: port("indexer")?,
    })
}

/// 32 bytes from 64 lowercase hexadecimal digits.
pub(crate) fn hash_hex(digits: &str) -> Option<[u8; 32]> {
    let lowercase =
        (digits.bytes()).all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !lowercase {
        return None;
    }
    heartwood_primitives::hex::decode_array::<32>(digits).ok()
}

/// Seconds since 1970-01-01T00:00:00Z of `YYYY-MM-DDTHH:MM:SSZ` (ASCII digits, UTC, whole
/// seconds), or `None` when the text is not that form, is not a real calendar time, or lies
/// outside 0 to `2^32 - 1`.
pub fn epoch_seconds(text: &str) -> Option<u32> {
    let bytes = text.as_bytes();
    if bytes.len() != 20 {
        return None;
    }
    let shape = b"dddd-dd-ddTdd:dd:ddZ";
    let fits = bytes.iter().zip(shape).all(|(byte, kind)| match kind {
        b'd' => byte.is_ascii_digit(),
        other => byte == other,
    });
    if !fits {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<i64> {
        bytes
            .get(from..to)?
            .iter()
            .try_fold(0_i64, |sum, byte| Some(sum * 10 + i64::from(byte - b'0')))
    };
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if !(1..=12).contains(&month) || year < 1970 {
        return None;
    }
    if !(1..=days_in_month(year, month)).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let seconds = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second;
    u32::try_from(seconds).ok()
}
