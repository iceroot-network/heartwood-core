//! The corpus collector: what a live run's relays answered about the chain, written as the
//! directory the judge of the asset release's routes reads (`difftest ac-api --ac N --corpus
//! DIR`, `make api-compare-ac`): `corpus.json` and `answers/<route>/<key>.json`.
//!
//! `corpus.json` holds the network's prefix, the model's parameters (the chain id and the genesis
//! hash, which the ids of the assets are derived from), the model's `setup` steps, the chain's
//! `blocks` as the model's replay takes them, and the milestone file with the block the replay
//! extends. The model replays the transactions of the chain it can judge: transfers, burns and the
//! thirteen operations of the asset group. Every other transaction (votes, names, the genesis
//! block's registrations) is counted under `skipped` and left out. The accounts the replayed
//! transactions need are funded in `setup` with ROOT enough for any fee, and given the keys and the
//! nonce they had when they first appear in a replayed role, read from the relay: a sender (the
//! nonce before its transaction) and a swap's maker (the `maker_nonce` of the offer, which the node
//! requires to be the account's nonce, so a transaction of the maker that the collector leaves out
//! is already counted in it). An account whose replayed transactions are not consecutive in its
//! nonce, with a transaction that is left out between them, cannot be set up (the model has no way
//! to take that transaction in the middle of the replay) and fails the collection.
//!
//! The collector reads every transaction of every block: those `/block` lists and those it leaves
//! out under `other_transactions` (`docs/spec/api.md` 4.6, read with `/block/transaction`), and
//! the number it read must equal the block header's `number_of_transactions`, or the collection
//! fails. It also writes `supply` (`ac_supply`): the genesis issuance, each block's reward, the
//! fee of every transaction and each ROOT `BURN`, from which the judge recomputes ROOT's counters
//! by the spec, since the funded model has no genesis.
//!
//! Limits, named in `corpus.json` under `limits`: the model has no view of the finalized height of
//! each block, so a refund of a hash lock is judged at a finalized height of 0 unless the block
//! shows one; ROOT balances are not compared (the senders are funded, not replayed from the
//! genesis block), and ROOT's counters are checked against the recomputation from the chain, not
//! against the model.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use heartwood_crypto::assets::{TimeLockBounds, fields::last_slot};
use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_primitives::{Address, Hrp, hex};
use serde_json::{Value, json};

use super::api::{Api, request};
use super::run::Res;
use crate::ac_supply::{BlockSupply, FUNDED_LIMIT, Supply, amount};

/// The ROOT, in base units, each sender is funded with: a billion ROOT.
pub const FUND: &str = "1000000000000000000000000000";

/// The asset id of ROOT.
pub const ROOT_ID: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Whether the model replays a transaction of this type name.
pub fn replayed(type_name: &str) -> bool {
    matches!(type_name, "TRANSFER" | "BURN")
        || ["ASSET_", "AUTHORITY_", "TIME_LOCK_", "HTLC_"]
            .iter()
            .any(|p| type_name.starts_with(p))
        || type_name == "SWAP"
}

fn json_of(api: &dyn Api, node: u32, route: &str, network: &str, fields: Value) -> Res<Value> {
    let reply = api.post(node, route, &request(network, fields))?;
    if reply.status != 200 {
        return Err(format!("{route} answered {}: {}", reply.status, reply.body));
    }
    serde_json::from_str(&reply.body).map_err(|e| format!("{route}: {e}"))
}

fn rules() -> TxRules {
    TxRules {
        seedbed: SeedbedFeatures {
            assets: true,
            time_locks: true,
            htlc: true,
            swaps: true,
        },
        time_locks: Some(TimeLockBounds {
            max_entries: 256,
            last_slot: last_slot(8),
        }),
        ..TxRules::default()
    }
}

/// The maker of a swap, an account the replay needs although it sends nothing in the swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Maker {
    /// The maker, as hexadecimal of the 32 account bytes.
    pub account: String,
    /// The offer's `maker_nonce`: the account's nonce when the swap is applied.
    pub nonce: u64,
    /// Whether the offer's witness carries the maker's public key (an account that had none).
    pub carries_key: bool,
}

/// A transaction of the chain as the collector keeps it.
#[derive(Debug, Clone)]
pub struct Kept {
    /// The height of its block.
    pub height: u32,
    /// Its id.
    pub id: String,
    /// The bytes, hexadecimal.
    pub raw: String,
    /// The sender, as hexadecimal of the 32 account bytes.
    pub sender: Option<String>,
    /// The sender's nonce in it.
    pub nonce: Option<u64>,
    /// Whether a witness carries the sender's public key.
    pub carries_key: bool,
    /// The relay's answer, as the judge reads it.
    pub answer: Value,
    /// Every address its operations name.
    pub addresses: BTreeSet<String>,
    /// The maker, when it is a swap.
    pub maker: Option<Maker>,
}

/// What the collector read of the chain.
#[derive(Debug, Clone, Default)]
pub struct Gathered {
    /// The network's prefix.
    pub hrp: String,
    /// The chain id.
    pub chain_id: u64,
    /// The genesis hash, hexadecimal.
    pub genesis_hash: String,
    /// The milestone file.
    pub milestones: Value,
    /// The slot of the genesis block.
    pub genesis_slot: u64,
    /// The slot of each block above the genesis block, by height, and its kept transactions.
    pub blocks: BTreeMap<u32, (u64, Vec<Kept>)>,
    /// The transactions left out, by type name.
    pub skipped: BTreeMap<String, usize>,
    /// The authentication record of each sender (hex of its account), as `/account/details` shows.
    pub authentication: BTreeMap<String, Value>,
    /// `/asset/list`, every page.
    pub asset_list: Value,
    /// `/asset` by asset id.
    pub assets: BTreeMap<String, Value>,
    /// `/asset/exits` by asset id.
    pub exits: BTreeMap<String, Value>,
    /// `/account/all-balances` by address text.
    pub balances: BTreeMap<String, Value>,
    /// What the chain holds that ROOT's counters follow from.
    pub supply: Supply,
}

/// How an account the replay needs first appears in a replayed role.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Needed {
    /// The account's nonce just before that role: a sender's transaction nonce less one, a
    /// maker's `maker_nonce`.
    nonce: u64,
    /// Whether the transaction (or the offer) carries the account's public key: it had none then.
    carries_key: bool,
}

/// Every account the replayed transactions need, with how it first appears: the senders and the
/// makers of swaps (the accounts whose keys the model checks and whose nonce it advances). The
/// nonce is what the chain had at that point, so a transaction of the account that the collector
/// leaves out earlier is already in it. A later role of the account must follow on in nonce from
/// the earlier one; a gap means a transaction left out between two replayed ones, which the model
/// cannot be given in the middle of the replay, and is an error.
fn needed_accounts(gathered: &Gathered) -> Res<BTreeMap<String, Needed>> {
    let mut first: BTreeMap<String, Needed> = BTreeMap::new();
    let mut next: BTreeMap<String, u64> = BTreeMap::new();
    for (height, (_, kept)) in &gathered.blocks {
        for tx in kept {
            let mut roles: Vec<(&String, u64, bool, &str)> = Vec::new();
            if let Some(sender) = &tx.sender {
                let before = tx.nonce.unwrap_or(1).saturating_sub(1);
                roles.push((sender, before, tx.carries_key, "sends"));
            }
            if let Some(maker) = &tx.maker {
                roles.push((
                    &maker.account,
                    maker.nonce,
                    maker.carries_key,
                    "is the maker of",
                ));
            }
            for (account, before, carries_key, role) in roles {
                match next.get(account) {
                    None => {
                        first.insert(
                            account.clone(),
                            Needed {
                                nonce: before,
                                carries_key,
                            },
                        );
                    }
                    Some(expected) if *expected != before => {
                        return Err(format!(
                            "account {account} {role} transaction {} at height {height} with nonce {} before it, after a replayed role that left it at {expected}: a transaction of the account between them is left out of the replay and the model cannot take it in the middle",
                            tx.id, before
                        ));
                    }
                    Some(_) => {}
                }
                next.insert(account.clone(), before.saturating_add(1));
            }
        }
    }
    Ok(first)
}

/// The model's setup steps: each account the replayed transactions need (senders and swap makers)
/// funded, and given the keys it has on chain and the nonce it had before its first replayed role.
/// An account whose first replayed role carries its key had none then.
pub fn setup_steps(gathered: &Gathered) -> Res<Vec<Value>> {
    let first = needed_accounts(gathered)?;
    let mut steps = Vec::new();
    for (sender, needed) in &first {
        steps.push(json!({ "fund": { "account": sender, "amount": FUND } }));
        let nonce = needed.nonce;
        let record = gathered.authentication.get(sender);
        let state = record
            .and_then(|r| r.get("state"))
            .and_then(Value::as_str)
            .unwrap_or("none");
        let key = |field: &str| -> Option<Value> {
            record?.get(field)?.as_str().map(|k| json!({ "hex": k }))
        };
        let auth = if needed.carries_key {
            json!({ "account": sender, "kind": "none", "nonce": nonce })
        } else {
            match state {
                "key" => {
                    json!({ "account": sender, "kind": "key", "keys": [key("key")], "nonce": nonce })
                }
                "key_and_second" => json!({ "account": sender, "kind": "key2",
                    "keys": [key("key"), key("second_key")], "nonce": nonce }),
                "multisig" => {
                    let members: Vec<Value> = record
                        .and_then(|r| r.get("members"))
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|m| m.get("public_key").and_then(Value::as_str))
                        .map(|k| json!({ "hex": k }))
                        .collect();
                    let threshold = record
                        .and_then(|r| r.get("threshold"))
                        .cloned()
                        .unwrap_or(json!(1));
                    json!({ "account": sender, "kind": "multisig", "threshold": threshold,
                            "keys": members, "nonce": nonce })
                }
                _ => json!({ "account": sender, "kind": "none", "nonce": nonce }),
            }
        };
        steps.push(json!({ "auth": auth }));
    }
    Ok(steps)
}

/// The files of the corpus directory, by path under it.
pub fn files(gathered: &Gathered) -> Res<BTreeMap<String, Value>> {
    let mut out = BTreeMap::new();
    let mut blocks = Vec::new();
    for (height, (slot, kept)) in &gathered.blocks {
        blocks.push(json!({
            "height": height, "slot": slot,
            "txs": kept.iter().map(|t| json!({ "hex": t.raw })).collect::<Vec<_>>(),
        }));
    }
    let entries_in_force = 1;
    out.insert(
        "corpus.json".to_owned(),
        json!({
            "hrp": gathered.hrp,
            "params": { "chain_id": gathered.chain_id, "genesis_hash": gathered.genesis_hash },
            "setup": setup_steps(gathered)?,
            "blocks": blocks,
            "milestones": {
                "file": gathered.milestones,
                "chain_id": gathered.chain_id,
                "parent": { "height": 1, "slot": gathered.genesis_slot, "entries_in_force": entries_in_force },
            },
            "everyHolder": false,
            "funded": true,
            "supply": gathered.supply.to_json(),
            "skipped": gathered.skipped,
            "limits": [
                "the finalized height of each block is 0 in the replay",
                FUNDED_LIMIT,
            ],
        }),
    );
    out.insert(
        "answers/asset-list/all.json".to_owned(),
        gathered.asset_list.clone(),
    );
    for (id, answer) in &gathered.assets {
        out.insert(format!("answers/asset/{id}.json"), answer.clone());
    }
    for (id, answer) in &gathered.exits {
        out.insert(format!("answers/exits/{id}.json"), answer.clone());
    }
    for (address, answer) in &gathered.balances {
        out.insert(format!("answers/balances/{address}.json"), answer.clone());
    }
    for (_, kept) in gathered.blocks.values() {
        for tx in kept {
            out.insert(
                format!("answers/transaction/{}.json", tx.id),
                tx.answer.clone(),
            );
        }
    }
    Ok(out)
}

/// Read the chain from the first of `nodes` that answers.
pub fn gather(api: &dyn Api, network: &str, nodes: &[u32], root: &Path) -> Res<Gathered> {
    let mut last = "no node".to_owned();
    for node in nodes {
        match gather_from(api, network, *node, root) {
            Ok(g) => return Ok(g),
            Err(e) => last = format!("node {node}: {e}"),
        }
    }
    Err(last)
}

fn text_of(value: Option<&Value>, what: &str) -> Res<String> {
    value
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("no {what}"))
}

/// The maker of a swap, read from the relay's view of its body (api.md 6: `maker`, `maker_nonce`
/// and `offer_witness`, whose one entry that carries the maker's key has it).
fn maker_of(transaction: &Value, hrp: Hrp) -> Res<Maker> {
    let body = transaction
        .pointer("/metadata/body")
        .ok_or("a swap without a body")?;
    let text = text_of(body.get("maker"), "maker of a swap")?;
    let address = Address::parse(&text, hrp).map_err(|e| format!("maker {text}: {e:?}"))?;
    let nonce = amount(body.get("maker_nonce"), "maker_nonce of a swap")?;
    Ok(Maker {
        account: hex::encode(address.as_bytes()),
        nonce: u64::try_from(nonce).map_err(|_| "maker_nonce is above 64 bits".to_owned())?,
        carries_key: body
            .get("offer_witness")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|w| {
                ["public_key", "key_id"]
                    .iter()
                    .any(|name| w.get(name).is_some_and(|k| !k.is_null()))
            }),
    })
}

fn gather_from(api: &dyn Api, network: &str, node: u32, root: &Path) -> Res<Gathered> {
    let genesis = root.join("genesis").join("crypto");
    let read = |name: &str| -> Res<Value> {
        let path = genesis.join(name);
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
    };
    let net = read("network.json")?;
    let hrp_text = text_of(net.get("hrp"), "hrp in network.json")?;
    let hrp = Hrp::from_text(&hrp_text).ok_or("network.json: the hrp is not ice or tice")?;
    let mut g = Gathered {
        hrp: hrp_text,
        chain_id: net
            .get("chainId")
            .and_then(Value::as_u64)
            .ok_or("no chainId in network.json")?,
        genesis_hash: text_of(net.get("genesisHash"), "genesisHash in network.json")?,
        milestones: read("milestones.json")?,
        ..Gathered::default()
    };
    let status = json_of(api, node, "/network/status", network, json!({}))?;
    let tip = status
        .pointer("/current_block_identifier/index")
        .and_then(Value::as_u64)
        .and_then(|h| u32::try_from(h).ok())
        .ok_or("/network/status has no tip height")?;
    let rules = rules();
    let mut senders: BTreeSet<String> = BTreeSet::new();
    let mut addresses: BTreeSet<String> = BTreeSet::new();
    for height in 1..=tip {
        let answer = json_of(
            api,
            node,
            "/block",
            network,
            json!({ "block_identifier": { "index": height }, "include_raw": true }),
        )?;
        let block_hash = text_of(answer.pointer("/block/block_identifier/hash"), "block hash")?;
        let slot = answer
            .pointer("/block/metadata/timestamp_seconds")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
            .map_or(u64::from(height), |s| s / super::ac_reads::SLOT_SECONDS);
        // The whole transaction, with its bytes.
        let fetch = |id: &str| -> Res<Value> {
            let full = json_of(
                api,
                node,
                "/block/transaction",
                network,
                json!({ "block_identifier": { "index": height, "hash": block_hash },
                        "transaction_identifier": { "hash": id }, "include_raw": true }),
            )?;
            full.get("transaction")
                .cloned()
                .ok_or_else(|| format!("height {height}: no transaction {id}"))
        };
        // The block's transactions in order: those `/block` lists, then those it leaves out under
        // `other_transactions` (api.md 4.6; the block-level transaction may be among them, named by
        // the block's own hash). A listed one is kept as `/block` shows it; a left-out one is
        // read with `/block/transaction`.
        let header = |name: &str| -> Res<u128> {
            amount(
                answer.pointer(&format!("/block/metadata/{name}")),
                &format!("height {height}, header {name}"),
            )
        };
        let mut items: Vec<(String, Option<Value>)> = Vec::new();
        let mut block_level: Option<Value> = None;
        let mut from_listing = 0_usize;
        for tx in answer
            .pointer("/block/transactions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if tx.pointer("/metadata/kind").and_then(Value::as_str) == Some("block") {
                block_level = Some(tx.clone());
                continue;
            }
            let id = text_of(tx.pointer("/transaction_identifier/hash"), "transaction id")?;
            items.push((id, Some(tx.clone())));
            from_listing += 1;
        }
        for other in answer
            .get("other_transactions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let id = text_of(other.get("hash"), "hash in other_transactions")?;
            if id == block_hash {
                block_level = Some(fetch(&id)?);
            } else {
                items.push((id, None));
            }
        }
        let counted = header("number_of_transactions")?;
        if items.len() as u128 != counted {
            return Err(format!(
                "height {height}: the header counts {counted} transactions, the collector read {} ({from_listing} listed by /block, {} from other_transactions)",
                items.len(),
                items.len() - from_listing
            ));
        }
        let mut record = BlockSupply {
            height,
            reward: header("reward")?,
            total_fee: header("total_fee")?,
            forger_payout: Some(header("forger_payout")?),
            burned_fees: Some(header("burned_fees")?),
            ..BlockSupply::default()
        };
        let mut donations = 0_u128;
        for op in block_level
            .as_ref()
            .and_then(|t| t.get("operations"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if op.get("type").and_then(Value::as_str) == Some("DONATION") {
                donations += amount(
                    op.pointer("/amount/value"),
                    &format!("height {height}, a donation"),
                )?;
            }
        }
        record.donations = Some(donations);
        if height == 1 {
            g.genesis_slot = slot;
        }
        let mut kept = Vec::new();
        for (id, listed) in items {
            let mut full: Option<Value> = None;
            let view = match listed {
                Some(view) => view,
                None => full.insert(fetch(&id)?).clone(),
            };
            record.tx_fees.push(amount(
                view.pointer("/metadata/fee"),
                &format!("{id}: the fee"),
            )?);
            if height == 1 {
                // The genesis block's ROOT issuance, summed from its operations.
                for op in view
                    .get("operations")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if op.get("type").and_then(Value::as_str) == Some("GENESIS_ISSUE")
                        && op
                            .pointer("/amount/currency/metadata/asset_id")
                            .and_then(Value::as_str)
                            .is_none_or(|a| a == ROOT_ID)
                    {
                        g.supply.genesis_issue += amount(
                            op.pointer("/amount/value"),
                            &format!("{id}: a genesis issuance"),
                        )?;
                    }
                }
                continue;
            }
            let name = view
                .pointer("/metadata/type_name")
                .and_then(Value::as_str)
                .unwrap_or("?");
            if !replayed(name) {
                *g.skipped.entry(name.to_owned()).or_insert(0) += 1;
                continue;
            }
            let transaction = match full {
                Some(full) => full,
                None => fetch(&id)?,
            };
            let raw = text_of(
                transaction.pointer("/metadata/raw"),
                "raw bytes of a transaction",
            )?;
            let bytes = hex::decode(&raw).map_err(|e| format!("{id}: the raw bytes: {e:?}"))?;
            let decoded = Transaction::<Operation>::decode(&bytes, &rules).ok();
            let sender = decoded.as_ref().map(|t| hex::encode(&t.unsigned().sender));
            let nonce = decoded.as_ref().map(|t| t.unsigned().nonce);
            let carries_key = decoded
                .as_ref()
                .is_some_and(|t| t.witnesses().iter().any(|w| w.public_key.is_some()));
            let mut named = BTreeSet::new();
            for op in transaction
                .get("operations")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(a) = op.pointer("/account/address").and_then(Value::as_str) {
                    named.insert(a.to_owned());
                }
            }
            if name == "BURN"
                && transaction
                    .pointer("/metadata/body/asset_id")
                    .and_then(Value::as_str)
                    == Some(ROOT_ID)
            {
                record.root_burns.push(amount(
                    transaction.pointer("/metadata/body/amount"),
                    &format!("{id}: the amount of a ROOT burn"),
                )?);
            }
            let maker = if name == "SWAP" {
                Some(maker_of(&transaction, hrp).map_err(|e| format!("{id}: {e}"))?)
            } else {
                None
            };
            addresses.extend(named.iter().cloned());
            if let Some(s) = &sender {
                senders.insert(s.clone());
            }
            if let Some(m) = &maker {
                senders.insert(m.account.clone());
            }
            kept.push(Kept {
                height,
                id: id.clone(),
                raw: raw.clone(),
                sender,
                nonce,
                carries_key,
                answer: json!({ "block_identifier": { "index": height }, "transaction": transaction, "raw": raw }),
                addresses: named,
                maker,
            });
        }
        g.supply.blocks.push(record);
        if height > 1 {
            g.blocks.insert(height, (slot, kept));
        }
    }
    for sender in &senders {
        let bytes = hex::decode_array::<32>(sender).map_err(|e| format!("{sender}: {e:?}"))?;
        let text = Address::from_bytes(bytes).to_text(hrp);
        let details = json_of(
            api,
            node,
            "/account/details",
            network,
            json!({ "account_identifier": { "address": text }, "include_keys": true }),
        )?;
        if let Some(record) = details.get("authentication") {
            g.authentication.insert(sender.clone(), record.clone());
        }
    }
    // The assets: every page of the list, then each asset and its exits.
    let mut assets = Vec::new();
    let mut offset = 0u64;
    let mut list = json!({});
    loop {
        let page = json_of(
            api,
            node,
            "/asset/list",
            network,
            json!({ "offset": offset, "limit": 100 }),
        )?;
        let items = page
            .get("assets")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let total = page.get("total_count").and_then(Value::as_u64).unwrap_or(0);
        assets.extend(items.iter().cloned());
        offset += items.len() as u64;
        list = page;
        if items.is_empty() || offset >= total {
            break;
        }
    }
    list["assets"] = Value::Array(assets.clone());
    g.asset_list = list;
    for asset in &assets {
        let id = asset
            .pointer("/currency/metadata/asset_id")
            .and_then(Value::as_str)
            .unwrap_or(ROOT_ID)
            .to_owned();
        let one = json_of(api, node, "/asset", network, json!({ "asset_id": id }))?;
        g.assets.insert(id.clone(), one);
        if id != ROOT_ID {
            let mut exits = Vec::new();
            let mut offset = 0u64;
            let mut first = json!({});
            loop {
                let page = json_of(
                    api,
                    node,
                    "/asset/exits",
                    network,
                    json!({ "asset_id": id, "offset": offset, "limit": 100 }),
                )?;
                let items = page
                    .get("exits")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let total = page.get("total_count").and_then(Value::as_u64).unwrap_or(0);
                exits.extend(items.iter().cloned());
                offset += items.len() as u64;
                if offset == items.len() as u64 {
                    first = page;
                }
                if items.is_empty() || offset >= total {
                    break;
                }
            }
            first["exits"] = Value::Array(exits);
            g.exits.insert(id, first);
        }
    }
    for address in &addresses {
        // An account that the operations name without a balance row (the fee sink) is skipped.
        if let Ok(answer) = json_of(
            api,
            node,
            "/account/all-balances",
            network,
            json!({ "account_identifier": { "address": address } }),
        ) {
            g.balances.insert(address.clone(), answer);
        }
    }
    Ok(g)
}

/// Gather the chain and write the corpus directory `dir`; gives a one-line summary.
pub fn collect_to(
    api: &dyn Api,
    network: &str,
    nodes: &[u32],
    root: &Path,
    dir: &Path,
) -> Res<String> {
    let gathered = gather(api, network, nodes, root)?;
    let written = files(&gathered)?;
    for (path, value) in &written {
        let full = dir.join(path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        fs::write(
            &full,
            serde_json::to_string_pretty(value).map_err(|e| e.to_string())? + "\n",
        )
        .map_err(|e| format!("{}: {e}", full.display()))?;
    }
    let txs: usize = gathered.blocks.values().map(|(_, k)| k.len()).sum();
    let skipped: usize = gathered.skipped.values().sum();
    Ok(format!(
        "{} files in {}: {} replayed transactions in {} blocks, {} left out (every block's transaction count checked against its header), {} assets, {} accounts",
        written.len(),
        dir.display(),
        txs,
        gathered.blocks.len(),
        skipped,
        gathered.assets.len(),
        gathered.balances.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(height: u32, sender: &str, nonce: u64, carries: bool, id: &str) -> Kept {
        Kept {
            height,
            id: id.to_owned(),
            raw: "0a0b".to_owned(),
            sender: Some(sender.to_owned()),
            nonce: Some(nonce),
            carries_key: carries,
            answer: json!({ "raw": "0a0b" }),
            addresses: BTreeSet::new(),
            maker: None,
        }
    }

    fn swap(height: u32, taker: &str, nonce: u64, maker: &str, maker_nonce: u64, id: &str) -> Kept {
        Kept {
            maker: Some(Maker {
                account: maker.repeat(32),
                nonce: maker_nonce,
                carries_key: false,
            }),
            ..kept(height, &taker.repeat(32), nonce, false, id)
        }
    }

    fn gathered() -> Gathered {
        let a = "aa".repeat(32);
        let b = "bb".repeat(32);
        let c = "cc".repeat(32);
        let mut g = Gathered {
            hrp: "tice".to_owned(),
            chain_id: 7,
            genesis_hash: "11".repeat(32),
            milestones: json!({ "milestones": [ { "height": 1 } ] }),
            genesis_slot: 0,
            asset_list: json!({ "assets": [] }),
            ..Gathered::default()
        };
        g.blocks.insert(
            2,
            (
                2,
                vec![kept(2, &a, 5, false, "t1"), kept(2, &b, 1, true, "t2")],
            ),
        );
        g.blocks.insert(
            3,
            (
                4,
                vec![kept(3, &a, 6, false, "t3"), kept(3, &c, 3, false, "t4")],
            ),
        );
        g.authentication
            .insert(a.clone(), json!({ "state": "key", "key": "01".repeat(32) }));
        g.authentication
            .insert(b.clone(), json!({ "state": "key", "key": "02".repeat(32) }));
        g.authentication.insert(
            c.clone(),
            json!({ "state": "multisig", "threshold": 2, "members": [
                { "member": 0, "public_key": "03".repeat(32) }, { "member": 1, "public_key": "04".repeat(32) } ] }),
        );
        g
    }

    #[test]
    fn the_model_replays_transfers_burns_and_the_asset_group_and_leaves_the_rest() {
        for name in [
            "TRANSFER",
            "BURN",
            "ASSET_CREATE",
            "ASSET_EXIT",
            "AUTHORITY_PROPOSE",
            "TIME_LOCK_CLAIM",
            "HTLC_REFUND",
            "SWAP",
        ] {
            assert!(replayed(name), "{name}");
        }
        for name in [
            "VOTE",
            "NAME_CLAIM",
            "VALIDATOR_REGISTER",
            "MULTISIG_REGISTER",
            "EVIDENCE",
        ] {
            assert!(!replayed(name), "{name}");
        }
    }

    #[test]
    fn each_sender_is_funded_once_with_the_nonce_and_keys_it_had_before_its_first_replayed_transaction()
     {
        let steps = setup_steps(&gathered()).unwrap();
        let funds = steps.iter().filter(|s| s.get("fund").is_some()).count();
        assert_eq!(funds, 3);
        let auth = |who: &str| -> Value {
            steps
                .iter()
                .filter_map(|s| s.get("auth"))
                .find(|a| a["account"] == who.repeat(32))
                .cloned()
                .unwrap()
        };
        // a: a key on chain, nonce 4 before its first replayed transaction (5).
        assert_eq!(auth("aa")["kind"], "key");
        assert_eq!(auth("aa")["nonce"], 4);
        assert_eq!(auth("aa")["keys"][0]["hex"], "01".repeat(32));
        // b: its first transaction carries the key: it had none.
        assert_eq!(auth("bb")["kind"], "none");
        assert_eq!(auth("bb")["nonce"], 0);
        // c: a multisig account.
        assert_eq!(auth("cc")["kind"], "multisig");
        assert_eq!(auth("cc")["threshold"], 2);
        assert_eq!(auth("cc")["keys"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn the_files_are_the_directory_the_judge_reads() {
        let mut g = gathered();
        g.assets.insert("ab".repeat(32), json!({ "asset": {} }));
        g.exits.insert("ab".repeat(32), json!({ "exits": [] }));
        g.balances
            .insert("tice1abc".to_owned(), json!({ "account_balances": [] }));
        let out = files(&g).unwrap();
        let corpus = &out["corpus.json"];
        assert_eq!(corpus["hrp"], "tice");
        assert_eq!(corpus["params"]["chain_id"], 7);
        assert_eq!(corpus["blocks"].as_array().unwrap().len(), 2);
        assert_eq!(corpus["blocks"][0]["txs"][0]["hex"], "0a0b");
        assert_eq!(corpus["milestones"]["parent"]["height"], 1);
        assert!(out.contains_key("answers/asset-list/all.json"));
        assert!(out.contains_key(&format!("answers/asset/{}.json", "ab".repeat(32))));
        assert!(out.contains_key(&format!("answers/exits/{}.json", "ab".repeat(32))));
        assert!(out.contains_key("answers/balances/tice1abc.json"));
        assert!(out.contains_key("answers/transaction/t3.json"));
        // The judge's loader reads what is written.
        let dir = std::env::temp_dir().join(format!("ac-corpus-test-{}", std::process::id()));
        for (path, value) in &out {
            let full = dir.join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, value.to_string()).unwrap();
        }
        let loaded = crate::ac_api::Directory::load(&dir).expect("the judge reads the corpus");
        assert_eq!(loaded.corpus.answers.asset.len(), 1);
        assert_eq!(loaded.corpus.answers.transaction.len(), 4);
        assert_eq!(loaded.params.as_ref().unwrap()["chain_id"], 7);
        assert!(loaded.milestones.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_swap_maker_that_sends_nothing_is_funded_and_given_its_keys_and_the_offer_s_nonce() {
        let mut g = gathered();
        let (d, e) = ("dd".repeat(32), "ee".repeat(32));
        // The maker `dd` had a transaction left out before: the offer's nonce is 1 (2 would follow).
        g.blocks.insert(
            4,
            (
                6,
                vec![
                    swap(4, "bb", 2, "dd", 1, "t5"),
                    swap(4, "cc", 4, "ee", 0, "t6"),
                ],
            ),
        );
        g.authentication
            .insert(d.clone(), json!({ "state": "key", "key": "05".repeat(32) }));
        g.authentication
            .insert(e.clone(), json!({ "state": "key", "key": "06".repeat(32) }));
        let steps = setup_steps(&g).unwrap();
        let auth = |who: &str| -> Value {
            steps
                .iter()
                .filter_map(|s| s.get("auth"))
                .find(|a| a["account"] == who.repeat(32))
                .cloned()
                .unwrap()
        };
        assert_eq!(auth("dd")["nonce"], 1);
        assert_eq!(auth("dd")["kind"], "key");
        assert_eq!(auth("dd")["keys"][0]["hex"], "05".repeat(32));
        assert_eq!(auth("ee")["nonce"], 0);
        let funded = |who: &str| steps.iter().any(|s| s["fund"]["account"] == who.repeat(32));
        assert!(funded("dd") && funded("ee"));
        // Five accounts in all: the senders aa, bb, cc and the makers dd, ee.
        assert_eq!(steps.iter().filter(|s| s.get("fund").is_some()).count(), 5);
    }

    #[test]
    fn a_maker_whose_offer_carries_its_key_had_none() {
        let mut g = gathered();
        let mut tx = swap(4, "bb", 2, "dd", 0, "t5");
        if let Some(m) = &mut tx.maker {
            m.carries_key = true;
        }
        g.blocks.insert(4, (6, vec![tx]));
        g.authentication.insert(
            "dd".repeat(32),
            json!({ "state": "key", "key": "05".repeat(32) }),
        );
        let steps = setup_steps(&g).unwrap();
        let auth = steps
            .iter()
            .filter_map(|s| s.get("auth"))
            .find(|a| a["account"] == "dd".repeat(32))
            .unwrap();
        assert_eq!(auth["kind"], "none");
        assert_eq!(auth["nonce"], 0);
    }

    #[test]
    fn a_transaction_left_out_between_two_replayed_roles_of_an_account_fails_the_setup() {
        // `aa` sends nonce 5 and 6 in the base chain; a later nonce 8 skips the 7th.
        let mut g = gathered();
        g.blocks
            .insert(4, (6, vec![kept(4, &"aa".repeat(32), 8, false, "t5")]));
        let error = setup_steps(&g).unwrap_err();
        assert!(
            error.contains("left out") && error.contains("t5"),
            "{error}"
        );
        // Consecutive nonces, and a swap whose maker_nonce follows the sender's last, are taken.
        let mut g = gathered();
        g.blocks
            .insert(4, (6, vec![kept(4, &"aa".repeat(32), 7, false, "t5")]));
        g.blocks
            .insert(5, (8, vec![swap(5, "bb", 2, "aa", 7, "t6")]));
        assert!(setup_steps(&g).is_ok());
        g.blocks
            .insert(6, (10, vec![swap(6, "bb", 3, "aa", 12, "t7")]));
        assert!(setup_steps(&g).unwrap_err().contains("is the maker of"));
    }

    /// A relay with canned blocks: `/block` by index, `/block/transaction` by hash.
    struct Relay {
        tip: u32,
        blocks: BTreeMap<u64, Value>,
        transactions: BTreeMap<String, Value>,
    }

    impl Api for Relay {
        fn post(&self, _node: u32, route: &str, body: &str) -> Res<super::super::api::Reply> {
            let asked: Value = serde_json::from_str(body).unwrap();
            let (status, value) = match route {
                "/network/status" => (
                    200,
                    json!({ "current_block_identifier": { "index": self.tip } }),
                ),
                "/block" => match self
                    .blocks
                    .get(&asked["block_identifier"]["index"].as_u64().unwrap())
                {
                    Some(b) => (200, b.clone()),
                    None => (404, json!({})),
                },
                "/block/transaction" => {
                    let id = asked["transaction_identifier"]["hash"].as_str().unwrap();
                    match self.transactions.get(id) {
                        Some(t) => (200, json!({ "transaction": t })),
                        None => (404, json!({})),
                    }
                }
                "/asset/list" => (200, json!({ "assets": [], "total_count": 0 })),
                _ => (404, json!({})),
            };
            Ok(super::super::api::Reply {
                status,
                body: value.to_string(),
            })
        }
    }

    fn view(kind: &str, fee: &str, body: Value) -> Value {
        json!({ "operations": [],
                "metadata": { "kind": "transaction", "type_name": kind, "fee": fee, "raw": "0a0b", "body": body } })
    }

    fn with_id(id: &str, mut tx: Value) -> Value {
        tx["transaction_identifier"] = json!({ "hash": id });
        tx
    }

    /// A `/block` answer: `[reward, total_fee, burned_fees, forger_payout]` of the header, the
    /// transactions it lists and the ones it names under `other_transactions`.
    fn block_answer(
        (height, hash, count): (u64, &str, u64),
        [reward, fee, burned, payout]: [&str; 4],
        txs: Vec<Value>,
        left_out: &[&str],
    ) -> Value {
        let mut b = json!({ "block": {
            "block_identifier": { "index": height, "hash": hash },
            "transactions": txs,
            "metadata": { "timestamp_seconds": height * 8, "number_of_transactions": count,
                          "reward": reward, "total_fee": fee, "burned_fees": burned, "forger_payout": payout } } });
        if !left_out.is_empty() {
            b["other_transactions"] = json!(
                left_out
                    .iter()
                    .map(|h| json!({ "hash": h }))
                    .collect::<Vec<_>>()
            );
        }
        b
    }

    fn block_level(hash: &str, ops: &[(&str, &str)]) -> Value {
        json!({ "transaction_identifier": { "hash": hash },
                "operations": ops.iter().map(|(t, v)| json!({ "type": t, "amount": { "value": v } })).collect::<Vec<_>>(),
                "metadata": { "kind": "block", "position": 0 } })
    }

    /// Height 1 the genesis block; 2 holds a listed transfer, a listed vote, a ROOT burn and a
    /// transfer that `/block` leaves out; 3 holds nothing and its block-level transaction is left out.
    fn relay() -> Relay {
        let (h1, h2, h3) = ("a1".repeat(32), "a2".repeat(32), "a3".repeat(32));
        let (ta, tv, tb, to) = (
            "c1".repeat(32),
            "c2".repeat(32),
            "c3".repeat(32),
            "c4".repeat(32),
        );
        let genesis = {
            let mut tx = view("GENESIS_ISSUE", "0", json!({}));
            tx["operations"] = json!([
                { "type": "GENESIS_ISSUE", "amount": { "value": "60000", "currency": { "metadata": { "asset_id": ROOT_ID } } } },
                { "type": "GENESIS_ISSUE", "amount": { "value": "40000", "currency": { "metadata": { "asset_id": ROOT_ID } } } } ]);
            with_id(&"c0".repeat(32), tx)
        };
        let root_burn = json!({ "asset_id": ROOT_ID, "amount": "7" });
        let blocks = BTreeMap::from([
            (
                1,
                block_answer((1, &h1, 1), ["0", "0", "0", "0"], vec![genesis], &[]),
            ),
            (
                2,
                // Fees 1000 + 500 + 0 + 2000 = 3500; burned 900 + 450 + 0 + 1800 = 3150; the donations 10;
                // the producer is paid 100 - 10 + 3500 - 3150 = 440.
                block_answer(
                    (2, &h2, 4),
                    ["100", "3500", "3150", "440"],
                    vec![
                        with_id(&ta, view("TRANSFER", "1000", json!({}))),
                        with_id(&tv, view("VOTE", "500", json!({}))),
                        with_id(&tb, view("BURN", "0", root_burn.clone())),
                        block_level(&h2, &[("DONATION", "10"), ("REWARD", "440")]),
                    ],
                    &[&to],
                ),
            ),
            (
                3,
                block_answer((3, &h3, 0), ["100", "0", "0", "95"], vec![], &[&h3]),
            ),
        ]);
        let mut transactions = BTreeMap::new();
        transactions.insert(ta.clone(), view("TRANSFER", "1000", json!({})));
        transactions.insert(tb.clone(), view("BURN", "0", root_burn));
        transactions.insert(to.clone(), view("TRANSFER", "2000", json!({})));
        transactions.insert(
            h3.clone(),
            block_level(&h3, &[("DONATION", "5"), ("REWARD", "95")]),
        );
        Relay {
            tip: 3,
            blocks,
            transactions,
        }
    }

    fn genesis_dir(tag: &str) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("ac-corpus-gather-{tag}-{}", std::process::id()));
        let crypto = root.join("genesis").join("crypto");
        fs::create_dir_all(&crypto).unwrap();
        fs::write(
            crypto.join("network.json"),
            json!({ "hrp": "tice", "chainId": 7, "genesisHash": "11".repeat(32) }).to_string(),
        )
        .unwrap();
        fs::write(
            crypto.join("milestones.json"),
            json!({ "milestones": [ { "height": 1 } ] }).to_string(),
        )
        .unwrap();
        root
    }

    #[test]
    fn the_collector_follows_other_transactions_and_records_every_fee_and_the_block_level_transaction()
     {
        let root = genesis_dir("follow");
        let g = gather_from(&relay(), "net", 1, &root).unwrap();
        // Replayed: the listed transfer, the burn and the left-out transfer; the vote is left out.
        let ids: Vec<&str> = g.blocks[&2].1.iter().map(|k| k.id.as_str()).collect();
        assert_eq!(ids, ["c1".repeat(32), "c3".repeat(32), "c4".repeat(32)]);
        assert_eq!(g.skipped["VOTE"], 1);
        assert!(g.blocks[&3].1.is_empty());
        // The supply record: the genesis issuance, every fee (the vote's included), the ROOT burn,
        // the donations of a block-level transaction listed and of one that was left out.
        assert_eq!(g.supply.genesis_issue, 100_000);
        let b2 = &g.supply.blocks[1];
        assert_eq!(b2.tx_fees, [1000, 500, 0, 2000]);
        assert_eq!(b2.root_burns, [7]);
        assert_eq!(b2.donations, Some(10));
        assert_eq!(g.supply.blocks[2].donations, Some(5));
        let expected = g.supply.recompute();
        assert_eq!(expected.problems, Vec::<String>::new());
        assert_eq!(expected.issued, 100_000 + 100 + 100);
        assert_eq!(expected.burned, 3150 + 7);
        assert_eq!(expected.hosted, 100_200 - 3157);
    }

    #[test]
    fn a_block_whose_count_the_collector_cannot_reach_fails_the_collection_loudly() {
        let root = genesis_dir("count");
        let mut chain = relay();
        // The header counts five; the relay lists three and names one more.
        chain.blocks.get_mut(&2).unwrap()["block"]["metadata"]["number_of_transactions"] = json!(5);
        let error = gather_from(&chain, "net", 1, &root).unwrap_err();
        assert!(
            error.contains("height 2") && error.contains("counts 5") && error.contains("read 4"),
            "{error}"
        );
        // The same when the relay forgets to name the transaction it left out.
        let mut chain = relay();
        chain
            .blocks
            .get_mut(&2)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("other_transactions");
        assert!(
            gather_from(&chain, "net", 1, &root)
                .unwrap_err()
                .contains("read 3")
        );
    }

    #[test]
    fn the_maker_of_a_swap_is_read_from_the_body_with_its_nonce_and_whether_the_offer_carries_the_key()
     {
        let maker = Address::from_bytes([0xdd; 32]).to_text(Hrp::Tice);
        let tx = |witness: Value| json!({ "metadata": { "body": { "maker": maker, "maker_nonce": "3", "offer_witness": witness } } });
        let read = maker_of(&tx(json!([ { "member": 0 }, { "member": 1 } ])), Hrp::Tice).unwrap();
        assert_eq!(
            read,
            Maker {
                account: "dd".repeat(32),
                nonce: 3,
                carries_key: false
            }
        );
        let carried = maker_of(
            &tx(
                json!([ { "member": 0, "public_key": "ab" }, { "member": 1, "public_key": null } ]),
            ),
            Hrp::Tice,
        )
        .unwrap();
        assert!(carried.carries_key);
        assert!(maker_of(&json!({ "metadata": { "body": {} } }), Hrp::Tice).is_err());
    }

    #[test]
    fn the_corpus_marks_itself_funded_and_holds_the_supply_record_the_judge_recomputes_from() {
        let root = genesis_dir("files");
        let g = gather_from(&relay(), "net", 1, &root).unwrap();
        let out = files(&g).unwrap();
        let corpus = &out["corpus.json"];
        assert_eq!(corpus["funded"], true);
        assert_eq!(corpus["limits"][1], FUNDED_LIMIT);
        let read = Supply::from_json(&corpus["supply"]).unwrap();
        assert_eq!(read, g.supply);
    }
}
