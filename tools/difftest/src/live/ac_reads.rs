//! The node API as the checks of the asset release's live runs read it ([`AcReads`]), and the
//! pure readers a run needs of what the nodes show: the block at which the release takes effect,
//! the slot of the next block, the time of an epoch.
//!
//! Every answer is the JSON the route gave. A route that is served only where a feature of the
//! release is in force answers an error before it: the error text goes to the check, which fails
//! with it, so a run that asks too early says what it asked.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Value, json};

use super::ac_checks::{AcReads, PoolSwap, PoolSwaps};
use super::api::{Api, Reply, request};
use super::logs::{self, Marker};
use super::run::Res;

/// The asset id of ROOT: 64 zeros.
pub const ROOT_ID: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The seconds of a slot.
pub const SLOT_SECONDS: u64 = super::rules::BLOCK_TIME;

/// The block at which an entry at `entry_height` takes effect, from the round each block of the
/// chain shows (`(height, round)`, in height order): the first block at or above the entry that
/// opens a round, which is a block whose round is above its parent's. `None` while the chain has
/// no such block. This is the rule of `activation::effective_block`, read from the rounds the
/// node reports instead of recomputed from slots.
pub fn effective_block(rounds: &[(u32, u32)], entry_height: u32) -> Option<u32> {
    let mut previous: Option<u32> = None;
    for (height, round) in rounds {
        let opens = previous.is_some_and(|p| *round > p);
        previous = Some(*round);
        if opens && *height >= entry_height {
            return Some(*height);
        }
    }
    None
}

/// The slot of the block after the tip that the generator should be told: above the tip's own
/// slot, and not before the slot the clock is in (a stage that runs for seconds posts into the
/// slot after the clock's). `tip_seconds` is the tip's timestamp in seconds after the epoch.
pub fn next_slot(tip_seconds: u64, epoch_ms: i64, now_ms: i64) -> u32 {
    let tip_slot = tip_seconds / SLOT_SECONDS;
    let since = u64::try_from(now_ms.saturating_sub(epoch_ms)).unwrap_or(0) / (SLOT_SECONDS * 1000);
    u32::try_from((tip_slot + 1).max(since + 1)).unwrap_or(u32::MAX)
}

/// What the level of `/finality/stall` is called in a check: `none`, `alert` and `pause` for the
/// route's `ok`, `stalled` and `paused`.
pub fn stall_level(route_level: &str) -> Res<&'static str> {
    match route_level {
        "ok" => Ok("none"),
        "stalled" => Ok("alert"),
        "paused" => Ok("pause"),
        other => Err(format!("/finality/stall gives the level {other:?}")),
    }
}

/// The transactions the run has seen in blocks, by id, with the height and the hash of the block:
/// filled as the chain is read, so that a check that names a transaction by id finds its block.
#[derive(Debug, Default)]
pub struct TxIndex {
    heights: BTreeMap<String, (u32, String)>,
    scanned: u32,
}

impl TxIndex {
    /// The height of the block that holds `id`, if it has been seen.
    pub fn height_of(&self, id: &str) -> Option<u32> {
        self.heights.get(id).map(|(height, _)| *height)
    }

    /// The height and the hash of the block that holds `id`, if it has been seen.
    pub fn block_of(&self, id: &str) -> Option<(u32, &str)> {
        self.heights
            .get(id)
            .map(|(height, hash)| (*height, hash.as_str()))
    }
}

/// The readers of one node set, over an [`Api`].
pub struct ApiReads<'a> {
    api: &'a dyn Api,
    network: &'a str,
    nodes: Vec<u32>,
    root: PathBuf,
    index: &'a mut TxIndex,
}

fn json_of(reply: &Reply, route: &str) -> Res<Value> {
    if reply.status != 200 {
        return Err(format!("{route} answered {}: {}", reply.status, reply.body));
    }
    serde_json::from_str(&reply.body).map_err(|e| format!("{route}: {e}"))
}

impl<'a> ApiReads<'a> {
    /// Readers of `nodes`; `root` is the devnet's directory (the logs are under it).
    pub fn new(
        api: &'a dyn Api,
        network: &'a str,
        nodes: Vec<u32>,
        root: PathBuf,
        index: &'a mut TxIndex,
    ) -> Self {
        ApiReads {
            api,
            network,
            nodes,
            root,
            index,
        }
    }

    fn call(&self, node: u32, route: &str, fields: Value) -> Res<Value> {
        let reply = self.api.post(node, route, &request(self.network, fields))?;
        json_of(&reply, route)
    }

    /// Where `node` has the transaction `id`: `block@<height>` when a block holds it, `pool` when
    /// its pool does, `absent` when neither does.
    pub fn place_of(&mut self, node: u32, id: &str) -> Res<String> {
        self.scan(node)?;
        if let Some(height) = self.index.height_of(id) {
            return Ok(format!("block@{height}"));
        }
        let reply = self.api.post(
            node,
            "/mempool/transaction",
            &request(
                self.network,
                json!({ "transaction_identifier": { "hash": id } }),
            ),
        )?;
        Ok(if reply.status == 200 {
            "pool"
        } else {
            "absent"
        }
        .to_owned())
    }

    /// Read the blocks of `node` that the index has not seen.
    fn scan(&mut self, node: u32) -> Res<()> {
        let status = self.call(node, "/network/status", json!({}))?;
        let tip = status
            .pointer("/current_block_identifier/index")
            .and_then(Value::as_u64)
            .and_then(|h| u32::try_from(h).ok())
            .ok_or("/network/status has no tip height")?;
        while self.index.scanned < tip {
            let height = self.index.scanned + 1;
            let answer = self.call(
                node,
                "/block",
                json!({ "block_identifier": { "index": height } }),
            )?;
            let hash = answer
                .pointer("/block/block_identifier/hash")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("/block at height {height} has no block hash"))?
                .to_owned();
            let listed = answer
                .pointer("/block/transactions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten();
            for tx in listed {
                if let Some(id) = tx
                    .pointer("/transaction_identifier/hash")
                    .and_then(Value::as_str)
                {
                    self.index
                        .heights
                        .insert(id.to_owned(), (height, hash.clone()));
                }
            }
            self.index.scanned = height;
        }
        Ok(())
    }
}

impl AcReads for ApiReads<'_> {
    fn nodes(&self) -> Vec<u32> {
        self.nodes.clone()
    }

    fn asset(&mut self, node: u32, asset: &str) -> Res<Value> {
        self.call(node, "/asset", json!({ "asset_id": asset }))
    }

    fn asset_list(&mut self, node: u32) -> Res<Value> {
        self.call(node, "/asset/list", json!({ "offset": 0, "limit": 100 }))
    }

    fn balance(&mut self, node: u32, account: &str, asset: &str) -> Res<u128> {
        let answer = self.call(
            node,
            "/account/all-balances",
            json!({ "account_identifier": { "address": account } }),
        )?;
        let mut sum = 0u128;
        let entries = answer
            .get("account_balances")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|e| e.get("balance_type").and_then(Value::as_str) == Some("spendable"));
        for entry in entries {
            for amount in entry
                .get("balances")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let id = amount
                    .pointer("/currency/metadata/asset_id")
                    .and_then(Value::as_str)
                    .unwrap_or(ROOT_ID);
                if id == asset {
                    let value = amount
                        .get("value")
                        .and_then(Value::as_str)
                        .and_then(|v| v.parse::<u128>().ok())
                        .ok_or("a balance with no value")?;
                    sum += value;
                }
            }
        }
        Ok(sum)
    }

    fn exits(&mut self, node: u32, asset: &str) -> Res<Value> {
        self.call(
            node,
            "/asset/exits",
            json!({ "asset_id": asset, "offset": 0, "limit": 100 }),
        )
    }

    fn lock(&mut self, node: u32, lock: &str) -> Res<Value> {
        self.call(node, "/lock", json!({ "lock_id": lock }))
    }

    fn account_locks(&mut self, node: u32, account: &str) -> Res<Value> {
        self.call(
            node,
            "/account/locks",
            json!({ "account_identifier": { "address": account }, "offset": 0, "limit": 100 }),
        )
    }

    fn nonce(&mut self, node: u32, account: &str) -> Res<u64> {
        let answer = self.call(
            node,
            "/account/details",
            json!({ "account_identifier": { "address": account } }),
        )?;
        match answer.get("nonce") {
            Some(Value::String(text)) => text.parse().map_err(|_| format!("the nonce {text:?}")),
            Some(Value::Number(n)) => n.as_u64().ok_or_else(|| "the nonce".to_owned()),
            _ => Err("/account/details has no nonce".to_owned()),
        }
    }

    fn stall(&mut self, node: u32) -> Res<(u32, String)> {
        let status = self.call(node, "/network/status", json!({}))?;
        let round = status
            .pointer("/metadata/round")
            .and_then(Value::as_u64)
            .and_then(|r| u32::try_from(r).ok())
            .ok_or("/network/status has no round")?;
        let stall = self.call(node, "/finality/stall", json!({}))?;
        if stall.get("enforced") != Some(&Value::Bool(true)) {
            return Err("the node does not enforce finality".to_owned());
        }
        let level = stall
            .get("level")
            .and_then(Value::as_str)
            .ok_or("/finality/stall has no level")?;
        Ok((round, stall_level(level)?.to_owned()))
    }

    fn transaction(&mut self, node: u32, id: &str) -> Res<Value> {
        self.scan(node)?;
        let block = self
            .index
            .block_of(id)
            .map(|(height, hash)| (height, hash.to_owned()));
        match block {
            Some((height, hash)) => self.call(
                node,
                "/block/transaction",
                json!({
                    "block_identifier": { "index": height, "hash": hash },
                    "transaction_identifier": { "hash": id },
                }),
            ),
            None => self.call(
                node,
                "/mempool/transaction",
                json!({ "transaction_identifier": { "hash": id } }),
            ),
        }
    }

    fn reverted(&mut self, node: u32) -> Res<u32> {
        let dir = self.root.join(format!("node{node}")).join("log");
        let lines = logs::read_dir(&dir)?;
        let n = lines
            .iter()
            .filter(|l| logs::marker_of(&l.message) == Some(Marker::RollingBack))
            .count();
        u32::try_from(n).map_err(|e| e.to_string())
    }

    fn transaction_known(&mut self, node: u32, id: &str) -> Res<bool> {
        self.scan(node)?;
        if self.index.height_of(id).is_some() {
            return Ok(true);
        }
        let reply = self.api.post(
            node,
            "/mempool/transaction",
            &request(
                self.network,
                json!({ "transaction_identifier": { "hash": id } }),
            ),
        )?;
        Ok(reply.status == 200)
    }

    fn place(&mut self, node: u32, id: &str) -> Res<String> {
        self.place_of(node, id)
    }

    fn pool_swaps(&mut self, node: u32) -> Res<PoolSwaps> {
        // The pool by `/mempool` pages, each transaction by `/mempool/transaction`; a pool of more
        // than POOL_READ_LIMIT transactions is read for its first ones only.
        let mut ids: Vec<String> = Vec::new();
        let mut total = 0;
        let mut offset = 0u64;
        loop {
            let page = self.call(
                node,
                "/mempool",
                json!({ "offset": offset, "limit": POOL_PAGE }),
            )?;
            total = page
                .get("total_count")
                .and_then(Value::as_u64)
                .unwrap_or(total);
            let listed: Vec<String> = page
                .get("transaction_identifiers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|t| t.get("hash").and_then(Value::as_str).map(str::to_owned))
                .collect();
            let got = listed.len() as u64;
            ids.extend(listed);
            offset += got;
            if got == 0 || offset >= total || ids.len() >= POOL_READ_LIMIT {
                break;
            }
        }
        let partial = total > ids.len() as u64;
        let mut swaps = Vec::new();
        for id in ids.iter().take(POOL_READ_LIMIT) {
            let reply = self.api.post(
                node,
                "/mempool/transaction",
                &request(
                    self.network,
                    json!({ "transaction_identifier": { "hash": id } }),
                ),
            )?;
            if reply.status != 200 {
                continue;
            }
            let answer = json_of(&reply, "/mempool/transaction")?;
            let meta = answer.pointer("/transaction/metadata");
            if meta
                .and_then(|m| m.get("type_name"))
                .and_then(Value::as_str)
                != Some("SWAP")
            {
                continue;
            }
            let sender = meta
                .and_then(|m| m.get("sender"))
                .and_then(Value::as_str)
                .unwrap_or("?");
            let nonce = meta
                .and_then(|m| m.get("nonce"))
                .and_then(|n| n.as_u64().or_else(|| n.as_str()?.parse().ok()))
                .unwrap_or(0);
            swaps.push(PoolSwap {
                id: id.clone(),
                sender: sender.to_owned(),
                nonce,
            });
        }
        Ok(PoolSwaps {
            total,
            swaps,
            partial,
        })
    }
}

/// How many transactions of a pool one read lists in a page, and at most reads one by one.
const POOL_PAGE: u64 = 100;
const POOL_READ_LIMIT: usize = 400;

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::*;

    /// Canned answers by route; the request bodies are recorded.
    struct Canned {
        answers: BTreeMap<&'static str, (u16, Value)>,
        asked: RefCell<Vec<(String, Value)>>,
    }

    impl Api for Canned {
        fn post(&self, _node: u32, route: &str, body: &str) -> Res<Reply> {
            self.asked
                .borrow_mut()
                .push((route.to_owned(), serde_json::from_str(body).unwrap()));
            let (status, value) = self
                .answers
                .get(route)
                .cloned()
                .unwrap_or((404, json!({ "message": "route_not_found" })));
            // The node's rule for /block/transaction: the block identifier is full, index and hash.
            let (status, value) = if route == "/block/transaction"
                && serde_json::from_str::<Value>(body)
                    .unwrap()
                    .pointer("/block_identifier/hash")
                    .is_none()
            {
                (
                    400,
                    json!({ "message": "invalid_request: block_identifier.hash" }),
                )
            } else {
                (status, value)
            };
            Ok(Reply {
                status,
                body: value.to_string(),
            })
        }
    }

    fn canned(list: &[(&'static str, u16, Value)]) -> Canned {
        Canned {
            answers: list.iter().map(|(r, s, v)| (*r, (*s, v.clone()))).collect(),
            asked: RefCell::new(Vec::new()),
        }
    }

    #[test]
    fn the_effective_block_is_the_first_block_at_or_above_the_entry_that_opens_a_round() {
        let rounds: Vec<(u32, u32)> = (1..=60).map(|h| (h, if h < 54 { 1 } else { 2 })).collect();
        assert_eq!(effective_block(&rounds, 2), Some(54));
        // A missed slot moves nothing: the block that opens the round is read, not computed.
        let late: Vec<(u32, u32)> = (1..=60).map(|h| (h, if h < 52 { 1 } else { 2 })).collect();
        assert_eq!(effective_block(&late, 2), Some(52));
        // Until the chain shows a block of a later round there is none.
        assert_eq!(effective_block(&rounds[..40], 2), None);
        // An entry above the opening block waits for the next round start.
        let three: Vec<(u32, u32)> = (1..=120)
            .map(|h| {
                (
                    h,
                    if h < 54 {
                        1
                    } else if h < 107 {
                        2
                    } else {
                        3
                    },
                )
            })
            .collect();
        assert_eq!(effective_block(&three, 60), Some(107));
        assert_eq!(effective_block(&[], 2), None);
    }

    #[test]
    fn the_next_slot_is_above_the_tip_and_not_before_the_clock() {
        // The tip is at 80 s (slot 10); the clock is 81 s after the epoch.
        assert_eq!(next_slot(80, 0, 81_000), 11);
        // The clock is 12 slots on: the next block cannot be earlier than the clock's next slot.
        assert_eq!(next_slot(80, 0, 12 * 8_000 + 500), 13);
        // A clock before the epoch counts as the epoch.
        assert_eq!(next_slot(0, 5_000, 1_000), 1);
    }

    #[test]
    fn the_levels_of_the_route_are_the_levels_of_the_checks() {
        assert_eq!(stall_level("ok").unwrap(), "none");
        assert_eq!(stall_level("stalled").unwrap(), "alert");
        assert_eq!(stall_level("paused").unwrap(), "pause");
        assert!(stall_level("other").unwrap_err().contains("other"));
    }

    #[test]
    fn a_balance_is_the_spendable_sum_of_the_asset_and_root_has_no_id_in_its_currency() {
        let asset = "ab".repeat(32);
        let api = canned(&[(
            "/account/all-balances",
            200,
            json!({ "account_balances": [
                { "balance_type": "spendable", "balances": [
                    { "value": "7", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": {} } },
                    { "value": "250", "currency": { "symbol": "GLD", "decimals": 2, "metadata": { "asset_id": asset } } }
                ] },
                { "balance_type": "locked", "balances": [
                    { "value": "99", "currency": { "symbol": "GLD", "decimals": 2, "metadata": { "asset_id": asset } } }
                ] }
            ] }),
        )]);
        let mut index = TxIndex::default();
        let mut reads = ApiReads::new(
            &api,
            "devnet",
            vec![1],
            PathBuf::from("/nowhere"),
            &mut index,
        );
        assert_eq!(reads.balance(1, "tice1x", &asset).unwrap(), 250);
        assert_eq!(reads.balance(1, "tice1x", ROOT_ID).unwrap(), 7);
        let asked = api.asked.borrow();
        assert_eq!(asked[0].1["network_identifier"]["network"], "devnet");
        assert_eq!(asked[0].1["account_identifier"]["address"], "tice1x");
    }

    #[test]
    fn the_stall_level_reads_the_tip_round_and_refuses_a_network_that_does_not_enforce_finality() {
        let status = json!({ "metadata": { "round": 3 } });
        let api = canned(&[
            ("/network/status", 200, status.clone()),
            (
                "/finality/stall",
                200,
                json!({ "enforced": true, "level": "paused" }),
            ),
        ]);
        let mut index = TxIndex::default();
        let mut reads = ApiReads::new(
            &api,
            "devnet",
            vec![1],
            PathBuf::from("/nowhere"),
            &mut index,
        );
        assert_eq!(reads.stall(1).unwrap(), (3, "pause".to_owned()));
        let off = canned(&[
            ("/network/status", 200, status),
            ("/finality/stall", 200, json!({ "enforced": false })),
        ]);
        let mut index = TxIndex::default();
        let mut reads = ApiReads::new(
            &off,
            "devnet",
            vec![1],
            PathBuf::from("/nowhere"),
            &mut index,
        );
        assert!(reads.stall(1).unwrap_err().contains("does not enforce"));
    }

    #[test]
    fn a_transaction_is_found_by_the_block_that_holds_it_and_an_unknown_one_is_asked_of_the_pool() {
        let id = "cd".repeat(32);
        let api = canned(&[
            (
                "/network/status",
                200,
                json!({ "current_block_identifier": { "index": 2, "hash": "x" } }),
            ),
            (
                "/block",
                200,
                json!({ "block": {
                    "block_identifier": { "index": 1, "hash": "b1" },
                    "transactions": [ { "transaction_identifier": { "hash": id } } ] } }),
            ),
            (
                "/block/transaction",
                200,
                json!({ "transaction": { "metadata": { "memo": "m" } } }),
            ),
        ]);
        let mut index = TxIndex::default();
        let mut reads = ApiReads::new(
            &api,
            "devnet",
            vec![1],
            PathBuf::from("/nowhere"),
            &mut index,
        );
        let answer = reads.transaction(1, &id).unwrap();
        assert_eq!(answer["transaction"]["metadata"]["memo"], "m");
        {
            let asked = api.asked.borrow();
            let (_, body) = asked
                .iter()
                .find(|(r, _)| r == "/block/transaction")
                .unwrap();
            // The canned /block answers both heights alike, so the later height is the one kept.
            assert_eq!(
                body["block_identifier"],
                json!({ "index": 2, "hash": "b1" })
            );
        }
        assert!(reads.transaction_known(1, &id).unwrap());
        let other = "ef".repeat(32);
        // Not in a block and not in the pool: the pool route answers 404.
        assert!(!reads.transaction_known(1, &other).unwrap());
        let asked = api.asked.borrow();
        let blocks = asked.iter().filter(|(r, _)| r == "/block").count();
        assert_eq!(blocks, 2, "heights 1 and 2 are read once, not again");
    }

    #[test]
    fn the_swaps_of_a_pool_are_read_with_their_senders_and_nonces_and_other_kinds_are_left_out() {
        let id = "ab".repeat(32);
        let listing = json!({ "transaction_identifiers": [ { "hash": id } ], "total_count": 1 });
        let swap = json!({ "transaction": { "metadata": { "type_name": "SWAP", "sender": "tice1sender", "nonce": "2" } } });
        let api = canned(&[
            ("/mempool", 200, listing.clone()),
            ("/mempool/transaction", 200, swap),
        ]);
        let mut index = TxIndex::default();
        let mut reads = ApiReads::new(
            &api,
            "devnet",
            vec![1],
            PathBuf::from("/nowhere"),
            &mut index,
        );
        assert_eq!(
            reads.pool_swaps(1).unwrap(),
            PoolSwaps {
                total: 1,
                swaps: vec![PoolSwap {
                    id: id.clone(),
                    sender: "tice1sender".to_owned(),
                    nonce: 2
                }],
                partial: false
            }
        );
        let transfer = json!({ "transaction": { "metadata": { "type_name": "TRANSFER", "sender": "x", "nonce": "1" } } });
        let api = canned(&[
            ("/mempool", 200, listing),
            ("/mempool/transaction", 200, transfer),
        ]);
        let mut index = TxIndex::default();
        let mut reads = ApiReads::new(
            &api,
            "devnet",
            vec![1],
            PathBuf::from("/nowhere"),
            &mut index,
        );
        let dump = reads.pool_swaps(1).unwrap();
        assert_eq!((dump.total, dump.swaps.len()), (1, 0));
    }
}
