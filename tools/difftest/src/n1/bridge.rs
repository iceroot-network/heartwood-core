//! The rules model of `tools/idref` as the engine of an ID chain, served by `model_bridge.py` over
//! JSON lines (see that file for the requests).
//!
//! It stands in for the Rust state machine until that machine can apply blocks: the producer builds
//! and signs everything, the model judges and applies it, and the answers carry what the comparison
//! reads. The bridge has no rule of its own and receives no secret key.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use heartwood_primitives::hex;
use serde_json::{Value, json};

use super::Res;
use super::ids::{CHAIN_ID, GenesisBuild};
use super::projection::{Account, Height, Status, Validator};
use crate::lockstep::entry_keys::EntryKeys;
use crate::lockstep::id::{
    AppliedBlock, BlockFinality, Engine, Forged, InitAnswer, SlotAsk, StateProjection,
};

/// The bridge script.
pub fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/n1/model_bridge.py")
}

/// The reference's directory (`tools/idref`).
pub fn idref_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../idref")
}

/// A running model.
pub struct Bridge {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    timeout: Duration,
    by_slot: bool,
    keys: EntryKeys,
}

impl Bridge {
    /// Start the process (`N1_PYTHON` or `python3`, isolated, no byte-code written).
    pub fn start() -> Res<Bridge> {
        let python = std::env::var("N1_PYTHON")
            .ok()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "python3".to_owned());
        let mut child = Command::new(&python)
            .args(["-I", "-B"])
            .arg(script())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start {python}: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or("the model has no stdout")?;
        let (sender, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Bridge {
            child,
            stdin,
            lines,
            timeout: Duration::from_secs(300),
            by_slot: false,
            keys: EntryKeys::default(),
        })
    }

    /// Start the model for a chain that counts its rounds by slot (`finality.roundsBySlot` from
    /// height 1, a fresh genesis).
    pub fn start_by_slot() -> Res<Bridge> {
        let mut bridge = Bridge::start()?;
        bridge.by_slot = true;
        Ok(bridge)
    }

    /// [`Bridge::start_by_slot`] on a chain whose first entry sets the finality keys `keys`.
    pub fn start_by_slot_with(keys: &EntryKeys) -> Res<Bridge> {
        let mut bridge = Bridge::start_by_slot()?;
        bridge.keys = keys.clone();
        Ok(bridge)
    }

    /// The model's state after the last block it applied, for a comparison by section: the payload of
    /// every section of the digest and the inputs of a round start made on it (`model_bridge.py`,
    /// request `dump`). Changes nothing.
    pub fn dump(&mut self) -> Res<Value> {
        self.call(&json!({"op": "dump"}))
    }

    /// Ask the model to forge and read the block it names.
    fn read_forged(&mut self, request: &Value) -> Res<Forged> {
        let a = self.call(request)?;
        Ok(Forged {
            verdicts: a["verdicts"]
                .as_array()
                .ok_or("verdicts")?
                .iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect(),
            height: u32::try_from(a["height"].as_u64().ok_or("height")?).map_err(|_| "height")?,
            timestamp: u32::try_from(a["timestamp"].as_u64().ok_or("timestamp")?)
                .map_err(|_| "timestamp")?,
            producer: hex32(&a["producer"], "producer")?,
            block_id: hex32(&a["block_id"], "block_id")?,
            consensus_key_id: hex32(&a["consensus_kid"], "consensus_kid")?,
            header: hex::decode(a["header"].as_str().ok_or("header")?)
                .map_err(|_| "header is not hex")?,
        })
    }

    fn call(&mut self, request: &Value) -> Res<Value> {
        let stdin = self.stdin.as_mut().ok_or("the model is stopped")?;
        writeln!(stdin, "{request}").map_err(|e| format!("cannot write to the model: {e}"))?;
        stdin
            .flush()
            .map_err(|e| format!("cannot write to the model: {e}"))?;
        let line = self
            .lines
            .recv_timeout(self.timeout)
            .map_err(|e| format!("no answer from the model: {e}"))?;
        let answer: Value = serde_json::from_str(&line)
            .map_err(|e| format!("the model's answer is not JSON: {e}"))?;
        if answer["ok"] == json!(true) {
            Ok(answer)
        } else {
            Err(format!(
                "the model: {}",
                answer["error"].as_str().unwrap_or("an error without text")
            ))
        }
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

/// The model's answer about the finality rules after a block, when it gives one.
fn finality_of(v: &Value) -> Res<Option<BlockFinality>> {
    if v.is_null() {
        return Ok(None);
    }
    let height = |key: &str| -> Res<u32> {
        v[key]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| format!("finality {key}"))
    };
    let last_advance = match v["last_advance"].as_array() {
        None => None,
        Some(pair) => {
            let at = |i: usize| {
                pair.get(i)
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or("finality last_advance")
            };
            Some((at(0)?, at(1)?))
        }
    };
    Ok(Some(BlockFinality {
        paused: v["paused"].as_bool().ok_or("finality paused")?,
        finalized: height("finalized")?,
        expected: height("expected")?,
        last_advance,
    }))
}

fn hex32(v: &Value, what: &str) -> Res<[u8; 32]> {
    let text = v.as_str().ok_or_else(|| format!("{what} is text"))?;
    hex::decode_array::<32>(text).map_err(|_| format!("{what} is not 32 bytes of hex"))
}

fn amount(v: &Value, what: &str) -> Res<u128> {
    v.as_str()
        .and_then(|t| t.parse().ok())
        .ok_or_else(|| format!("{what} is not an amount"))
}

impl Engine for Bridge {
    fn name(&self) -> &'static str {
        "model"
    }

    fn entry_keys(&self) -> Option<&EntryKeys> {
        Some(&self.keys)
    }

    fn init(&mut self, genesis: &GenesisBuild, validators: u32) -> Res<InitAnswer> {
        let mut request = json!({
            "op": "init", "idref": idref_dir().to_string_lossy(), "validators": validators, "chain_id": CHAIN_ID,
            "donations": genesis.donations.iter().map(|(a, bp)| json!([hex::encode(a), bp])).collect::<Vec<_>>(),
            "ceremony": hex::encode(&genesis.ceremony),
            "genesis": genesis.transactions.iter().map(|t| hex::encode(t)).collect::<Vec<_>>(),
            "banned": true, "rounds_by_slot": self.by_slot,
        });
        if !self.keys.is_empty() {
            request["finality"] = self.keys.request();
        }
        let answer = self.call(&request)?;
        let mut accounts = Vec::new();
        for a in answer["validators"].as_array().ok_or("validators")? {
            accounts.push(hex32(a, "validator")?);
        }
        Ok(InitAnswer {
            height: u32::try_from(answer["height"].as_u64().ok_or("height")?)
                .map_err(|_| "height")?,
            genesis_id: hex32(&answer["genesis_id"], "genesis_id")?,
            digest: answer["digest"].as_str().unwrap_or("").to_owned(),
            validators: accounts,
            genesis_block: answer["genesis_block"]
                .as_str()
                .map(|text| hex::decode(text).map_err(|_| "genesis_block is not hex"))
                .transpose()?
                .unwrap_or_default(),
            config: if answer["config"].is_null() {
                String::new()
            } else {
                answer["config"].to_string()
            },
        })
    }

    fn forge(&mut self, txs: &[Vec<u8>], down: &[[u8; 32]]) -> Res<Forged> {
        let request = json!({
            "op": "forge", "txs": txs.iter().map(|t| hex::encode(t)).collect::<Vec<_>>(),
            "down": down.iter().map(|d| hex::encode(d)).collect::<Vec<_>>(),
        });
        self.read_forged(&request)
    }

    fn forge_slot(&mut self, ask: &SlotAsk<'_>) -> Res<Forged> {
        let request = json!({
            "op": "forge", "txs": ask.txs.iter().map(|t| hex::encode(t)).collect::<Vec<_>>(),
            "down_slots": ask.down.iter().map(|(a, from, to)| json!([hex::encode(a), from, to])).collect::<Vec<_>>(),
            "silent": ask.silent.iter().map(|(from, to)| json!([from, to])).collect::<Vec<_>>(),
            "from_slot": ask.from_slot,
        });
        self.read_forged(&request)
    }

    fn apply(&mut self, signature: &[u8]) -> Res<AppliedBlock> {
        let a = self.call(&json!({"op": "apply", "signature": hex::encode(signature)}))?;
        let mut missed = Vec::new();
        for m in a["missed"].as_array().ok_or("missed")? {
            missed.push(hex32(m, "missed")?);
        }
        Ok(AppliedBlock {
            height: u32::try_from(a["height"].as_u64().ok_or("height")?).map_err(|_| "height")?,
            block_id: hex32(&a["block_id"], "block_id")?,
            producer: hex32(&a["producer"], "producer")?,
            reward: amount(&a["reward"], "reward")?,
            total_fee: amount(&a["total_fee"], "total_fee")?,
            burned_fees: amount(&a["burned_fees"], "burned_fees")?,
            donations: amount(&a["donations"], "donations")?,
            missed,
            round: u32::try_from(a["round"].as_u64().ok_or("round")?).map_err(|_| "round")?,
            digest: a["digest"].as_str().unwrap_or("").to_owned(),
            block: hex::decode(a["block"].as_str().unwrap_or(""))
                .map_err(|_| "block is not hex")?,
            finality: finality_of(&a["finality"])?,
            money: None,
        })
    }

    fn project(&mut self, accounts: &[[u8; 32]]) -> Res<StateProjection> {
        let a = self.call(&json!({"op": "project", "accounts": accounts.iter().map(|d| hex::encode(d)).collect::<Vec<_>>()}))?;
        Ok(StateProjection(a))
    }

    fn revert(&mut self, blocks: u32) -> Res<String> {
        let a = self.call(&json!({"op": "revert", "blocks": blocks}))?;
        Ok(a["digest"].as_str().unwrap_or("").to_owned())
    }
}

/// Read a projection into the common form. `roles` maps an account address (hex) to its role;
/// `positions` maps a validator account address (hex) to its genesis position.
pub fn height_of(
    projection: &StateProjection,
    roles: &BTreeMap<String, String>,
    positions: &BTreeMap<String, u32>,
) -> Res<Height> {
    let v = &projection.0;
    let mut validators = BTreeMap::new();
    for (address, rec) in v["validators"].as_object().ok_or("validators")? {
        let Some(&position) = positions.get(address) else {
            continue;
        };
        validators.insert(
            position,
            Validator {
                weight: amount(&rec["weight"], "weight")?,
                rank: rec["rank"].as_u64().and_then(|r| u32::try_from(r).ok()),
                status: Status::from_id(rec["status"].as_u64().ok_or("status")?),
                produced: rec["produced"].as_u64().unwrap_or(0),
                balance: amount(&rec["balance"], "balance")?,
            },
        );
    }
    let mut accounts = BTreeMap::new();
    for (address, rec) in v["accounts"].as_object().ok_or("accounts")? {
        if let Some(role) = roles.get(address) {
            accounts.insert(
                role.clone(),
                Account {
                    balance: amount(&rec["balance"], "balance")?,
                    nonce: rec["nonce"].as_u64().unwrap_or(0),
                },
            );
        }
    }
    let seated: Vec<u32> = v["seated"]
        .as_array()
        .ok_or("seated")?
        .iter()
        .filter_map(|a| a.as_str().and_then(|a| positions.get(a)).copied())
        .collect();
    let missed: Vec<u32> = v["missed"]
        .as_array()
        .map(|m| {
            m.iter()
                .filter_map(|a| a.as_str().and_then(|a| positions.get(a)).copied())
                .collect()
        })
        .unwrap_or_default();
    Ok(Height {
        height: u32::try_from(v["height"].as_u64().ok_or("height")?).map_err(|_| "height")?,
        validators,
        accounts,
        burned: Some(amount(&v["supply"]["burned"], "burned")?),
        seated: Some(seated),
        round: v["round"].as_u64().and_then(|r| u32::try_from(r).ok()),
        missed,
    })
}
