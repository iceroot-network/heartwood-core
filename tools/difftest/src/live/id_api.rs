//! The node API as a live run reads it (`docs/spec/api.md`): `POST` of a JSON object under `/api`.
//! The transport is the [`Api`] trait; [`Http`] speaks HTTP/1.1 over a plain socket to the loopback
//! address of a node, and the tests put canned answers behind the same trait. The readers turn the
//! answers into the small records the checks use.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use serde_json::{Value, json};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::run::Res;

/// What a call answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// The body.
    pub body: String,
}

/// The API of the nodes of a run.
pub trait Api {
    /// `POST body` to `route` (such as `/network/status`) of node `node`.
    fn post(&self, node: u32, route: &str, body: &str) -> Res<Reply>;

    /// The plain-socket form of this API, for a flood that needs many threads; `None` for a
    /// stand-in that has no sockets.
    fn sockets(&self) -> Option<Http> {
        None
    }
}

/// The nodes' APIs over plain sockets.
#[derive(Debug, Clone)]
pub struct Http {
    /// The API address of each node, by number.
    pub nodes: BTreeMap<u32, SocketAddr>,
    /// How long each step of a call may take.
    pub timeout: Duration,
}

impl Api for Http {
    fn sockets(&self) -> Option<Http> {
        Some(self.clone())
    }

    /// One call, and what an honest client does when the edge limits it: wait the seconds the 429
    /// names and ask again once; a second 429 is an error.
    fn post(&self, node: u32, route: &str, body: &str) -> Res<Reply> {
        let what = format!("node {node} {route}");
        after_429(
            &what,
            || self.post_once(node, route, body, None),
            |seconds| std::thread::sleep(Duration::from_secs(seconds)),
        )
    }
}

impl Http {
    /// One request, from `source` as the local address when it is given, and the answer whatever
    /// its status. A 429 is an answer here, not an error and not waited for: the flood counts it.
    pub fn post_once(
        &self,
        node: u32,
        route: &str,
        body: &str,
        source: Option<IpAddr>,
    ) -> Res<Reply> {
        let addr = self
            .nodes
            .get(&node)
            .ok_or_else(|| format!("no node {node}"))?;
        let what = format!("node {node} {route}");
        let mut stream = connect(addr, source, self.timeout).map_err(|e| format!("{what}: {e}"))?;
        for set in [
            stream.set_read_timeout(Some(self.timeout)),
            stream.set_write_timeout(Some(self.timeout)),
        ] {
            set.map_err(|e| format!("{what}: {e}"))?;
        }
        let request = format!(
            "POST /api{route} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| format!("{what}: {e}"))?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| format!("{what}: {e}"))?;
        parse_reply(&raw).map_err(|e| format!("{what}: {e}"))
    }
}

/// A connection to `addr`, from `source` as the local address when it is given. The node limits a
/// client by its remote address (`docs/spec/api.md`, section 8), and a connection that chooses no
/// source to a loopback address arrives as 127.0.0.1 whichever address it asks, so a client that
/// must count apart from the others binds one of its own first.
fn connect(
    addr: &SocketAddr,
    source: Option<IpAddr>,
    timeout: Duration,
) -> std::io::Result<TcpStream> {
    let Some(source) = source else {
        return TcpStream::connect_timeout(addr, timeout);
    };
    let socket = Socket::new(
        Domain::for_address(*addr),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.bind(&SockAddr::from(SocketAddr::new(source, 0)))?;
    socket.connect_timeout(&SockAddr::from(*addr), timeout)?;
    Ok(socket.into())
}

/// The most seconds an honest client waits on one 429: the node's own default window. A node
/// that asks for more is not waited for. (The specification names no cap; provisional.)
pub const MAX_RETRY_WAIT_SECONDS: u64 = 60;

/// The seconds a 429 asks the client to wait: `details.retry_after_seconds` of its body.
pub fn retry_after_seconds(body: &str) -> Option<u64> {
    serde_json::from_str::<Value>(body)
        .ok()?
        .pointer("/details/retry_after_seconds")?
        .as_u64()
}

/// What an honest client does with a 429 (`docs/spec/api.md`, section 8: the error is retriable and
/// names `retry_after_seconds`): wait that long, once, and ask again. The second answer is the
/// answer, except that a second 429 is an error that says so. A 429 that names no wait, or more
/// than [`MAX_RETRY_WAIT_SECONDS`], is an error at once. `call` makes the request and `wait` waits
/// the seconds given. (The number of retries is not in the specification; one is provisional.)
pub fn after_429<C, W>(what: &str, mut call: C, mut wait: W) -> Res<Reply>
where
    C: FnMut() -> Res<Reply>,
    W: FnMut(u64),
{
    let first = call()?;
    if first.status != 429 {
        return Ok(first);
    }
    let seconds = match retry_after_seconds(&first.body) {
        Some(seconds) if seconds <= MAX_RETRY_WAIT_SECONDS => seconds,
        Some(seconds) => {
            return Err(format!(
                "{what} answered 429 and asks {seconds} s, more than the {MAX_RETRY_WAIT_SECONDS} s a client waits: {}",
                first.body
            ));
        }
        None => {
            return Err(format!(
                "{what} answered 429 with no retry_after_seconds: {}",
                first.body
            ));
        }
    };
    wait(seconds);
    let second = call()?;
    if second.status == 429 {
        return Err(format!(
            "{what} answered 429 twice: again after waiting the {seconds} s the first one named: {}",
            second.body
        ));
    }
    Ok(second)
}

/// The status and body of an HTTP/1.1 answer, a chunked body put together.
pub fn parse_reply(raw: &[u8]) -> Res<Reply> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "the answer has no header".to_owned())?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| "the answer has no status".to_owned())?;
    let chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.contains("chunked"));
    let body = if chunked {
        dechunk(body)?
    } else {
        body.to_owned()
    };
    Ok(Reply { status, body })
}

fn dechunk(mut rest: &str) -> Res<String> {
    let mut out = String::new();
    loop {
        let (size, after) = rest
            .split_once("\r\n")
            .ok_or_else(|| "a chunk has no size line".to_owned())?;
        let size = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "a chunk size is not hexadecimal".to_owned())?;
        if size == 0 {
            return Ok(out);
        }
        out.push_str(
            after
                .get(..size)
                .ok_or_else(|| "a chunk is cut short".to_owned())?,
        );
        rest = after
            .get(size..)
            .and_then(|tail| tail.strip_prefix("\r\n"))
            .ok_or_else(|| "a chunk has no end".to_owned())?;
    }
}

/// The request body of a route: the network identifier and the route's own fields.
pub fn request(network: &str, fields: Value) -> String {
    let mut body = json!({ "network_identifier": { "blockchain": "iceroot", "network": network } });
    if let (Some(map), Value::Object(extra)) = (body.as_object_mut(), fields) {
        map.extend(extra);
    }
    body.to_string()
}

/// A number the API writes as a JSON number or as a decimal string.
pub fn number(value: Option<&Value>) -> Option<u128> {
    match value? {
        Value::String(text) => text.parse().ok(),
        Value::Number(n) => n.as_u64().map(u128::from),
        _ => None,
    }
}

fn get_u32(value: Option<&Value>, what: &str) -> Res<u32> {
    number(value)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("the answer has no {what}"))
}

fn get_text(value: Option<&Value>, what: &str) -> Res<String> {
    value
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("the answer has no {what}"))
}

fn json_of(reply: &Reply, route: &str) -> Res<Value> {
    if reply.status != 200 {
        return Err(format!("{route} answered {}: {}", reply.status, reply.body));
    }
    serde_json::from_str(&reply.body).map_err(|e| format!("{route}: {e}"))
}

/// A node's tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tip {
    /// Its height.
    pub height: u32,
    /// Its block id.
    pub id: String,
    /// The round of the tip block.
    pub round: u32,
    /// The seats in force.
    pub seats: u32,
    /// Whether the node says it is in step with its peers.
    pub synced: bool,
}

/// `/network/status` of `node`.
pub fn tip(api: &dyn Api, node: u32, network: &str) -> Res<Tip> {
    let reply = api.post(node, "/network/status", &request(network, json!({})))?;
    let a = json_of(&reply, "/network/status")?;
    Ok(Tip {
        height: get_u32(a.pointer("/current_block_identifier/index"), "tip height")?,
        id: get_text(a.pointer("/current_block_identifier/hash"), "tip hash")?,
        round: get_u32(a.pointer("/metadata/round"), "round")?,
        seats: get_u32(a.pointer("/metadata/seats"), "seats")?,
        synced: a
            .pointer("/sync_status/synced")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

/// A block as the checks read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRecord {
    /// The height.
    pub height: u32,
    /// The id.
    pub id: String,
    /// The parent's id.
    pub parent: String,
    /// The timestamp in seconds since the network epoch.
    pub timestamp: u64,
    /// The producer's address.
    pub producer: String,
    /// The round.
    pub round: u32,
    /// The block's reward.
    pub reward: u128,
    /// The sum of the transactions' fees.
    pub total_fee: u128,
    /// The burned part of the fees.
    pub burned_fees: u128,
    /// What the producer was paid.
    pub forger_payout: u128,
    /// The economic-results hash.
    pub economics_hash: String,
    /// The operation names of the transactions, in block order.
    pub types: Vec<String>,
    /// The ROOT burned by `BURN` transactions in the block.
    pub burned_by_burns: u128,
}

/// `/block` of `node` at `height`.
pub fn block(api: &dyn Api, node: u32, network: &str, height: u32) -> Res<BlockRecord> {
    let fields = json!({ "block_identifier": { "index": height } });
    let reply = api.post(node, "/block", &request(network, fields))?;
    block_of(&json_of(&reply, "/block")?)
}

/// The record of an answer of `/block`.
pub fn block_of(answer: &Value) -> Res<BlockRecord> {
    let b = answer.get("block").ok_or("the answer has no block")?;
    let m = b.get("metadata").ok_or("the block has no metadata")?;
    let amount =
        |key: &str| number(m.get(key)).ok_or_else(|| format!("the block metadata has no {key}"));
    let mut types = Vec::new();
    let mut burned_by_burns = 0u128;
    for tx in b
        .get("transactions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if tx.pointer("/metadata/kind").and_then(Value::as_str) == Some("block") {
            continue;
        }
        if let Some(name) = tx.pointer("/metadata/type_name").and_then(Value::as_str) {
            types.push(name.to_owned());
        }
        for op in tx
            .get("operations")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if op.get("type").and_then(Value::as_str) == Some("BURN") {
                let value = op
                    .pointer("/amount/value")
                    .and_then(Value::as_str)
                    .unwrap_or("0");
                burned_by_burns += value.trim_start_matches('-').parse::<u128>().unwrap_or(0);
            }
        }
    }
    Ok(BlockRecord {
        height: get_u32(b.pointer("/block_identifier/index"), "block height")?,
        id: get_text(b.pointer("/block_identifier/hash"), "block hash")?,
        parent: get_text(b.pointer("/parent_block_identifier/hash"), "parent hash")?,
        timestamp: u64::try_from(amount("timestamp_seconds")?).map_err(|e| e.to_string())?,
        producer: get_text(m.get("producer"), "producer")?,
        round: get_u32(m.get("round"), "round")?,
        reward: amount("reward")?,
        total_fee: amount("total_fee")?,
        burned_fees: amount("burned_fees")?,
        forger_payout: amount("forger_payout")?,
        economics_hash: get_text(m.get("economics_hash"), "economics hash")?,
        types,
        burned_by_burns,
    })
}

/// A validator as `/validator/list` gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorRow {
    /// The name.
    pub name: String,
    /// The account address.
    pub address: String,
    /// `active`, `resigned_temporary` or `resigned_permanent`.
    pub status: String,
    /// The vote weight at the latest snapshot, when the answer has one.
    pub weight: Option<u128>,
    /// The voters that carried weight there.
    pub voters: Option<u128>,
    /// The rank at the snapshot.
    pub rank: Option<u32>,
    /// The round of the newest attestation this node holds for the validator.
    pub attested_round: Option<u32>,
}

/// The validators `node` lists (every page).
pub fn validators(api: &dyn Api, node: u32, network: &str) -> Res<Vec<ValidatorRow>> {
    let mut out = Vec::new();
    let mut offset = 0u64;
    loop {
        let fields = json!({ "offset": offset, "limit": 100 });
        let reply = api.post(node, "/validator/list", &request(network, fields))?;
        let a = json_of(&reply, "/validator/list")?;
        let page = a
            .get("validators")
            .and_then(Value::as_array)
            .ok_or("no validators")?;
        for v in page {
            out.push(ValidatorRow {
                name: get_text(v.get("name"), "name")?,
                address: get_text(v.get("address"), "address")?,
                status: get_text(v.get("status"), "status")?,
                weight: number(v.pointer("/ranking/vote_weight")),
                voters: number(v.pointer("/ranking/voters")),
                rank: number(v.pointer("/ranking/rank")).and_then(|r| u32::try_from(r).ok()),
                attested_round: number(v.pointer("/attestation/round"))
                    .and_then(|r| u32::try_from(r).ok()),
            });
        }
        let total = number(a.get("total_count")).unwrap_or(0);
        offset += page.len() as u64;
        if page.is_empty() || u128::from(offset) >= total {
            return Ok(out);
        }
    }
}

/// The ROOT counters of `/asset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    /// Units issued.
    pub issued: u128,
    /// Units burned.
    pub burned: u128,
    /// Units held (`hosted`).
    pub hosted: u128,
}

/// `/asset` for ROOT (the zero asset id).
pub fn root_counters(api: &dyn Api, node: u32, network: &str) -> Res<Counters> {
    let fields = json!({ "asset_id": "0".repeat(64) });
    let reply = api.post(node, "/asset", &request(network, fields))?;
    let a = json_of(&reply, "/asset")?;
    let get = |key: &str| {
        number(a.pointer(&format!("/asset/counters/{key}"))).ok_or_else(|| format!("no {key}"))
    };
    Ok(Counters {
        issued: get("issued")?,
        burned: get("burned")?,
        hosted: get("hosted")?,
    })
}

/// An account's authentication record as `/account/details` gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authentication {
    /// `none`, `key`, `key_and_second` or `multisig`.
    pub state: String,
    /// The threshold, in state `multisig`.
    pub threshold: Option<u32>,
    /// The key ids of the members, in member order, in state `multisig`.
    pub members: Vec<String>,
}

/// `/account/details` of `address` on `node`: the authentication record.
pub fn authentication(
    api: &dyn Api,
    node: u32,
    network: &str,
    address: &str,
) -> Res<Authentication> {
    let fields = json!({ "account_identifier": { "address": address } });
    let reply = api.post(node, "/account/details", &request(network, fields))?;
    let a = json_of(&reply, "/account/details")?;
    let record = a
        .get("authentication")
        .ok_or("the answer has no authentication")?;
    let members = record
        .get("members")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|m| get_text(m.get("key_id"), "member key id"))
        .collect::<Res<Vec<_>>>()?;
    Ok(Authentication {
        state: get_text(record.get("state"), "authentication state")?,
        threshold: number(record.get("threshold")).and_then(|t| u32::try_from(t).ok()),
        members,
    })
}

/// `/account/balance` of `address` on `node`: the liquid ROOT balance.
pub fn root_balance(api: &dyn Api, node: u32, network: &str, address: &str) -> Res<u128> {
    let fields = json!({ "account_identifier": { "address": address } });
    let reply = api.post(node, "/account/balance", &request(network, fields))?;
    let a = json_of(&reply, "/account/balance")?;
    let root = "0".repeat(64);
    a.get("balances")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|b| {
            b.pointer("/currency/metadata/asset_id")
                .and_then(Value::as_str)
                == Some(root.as_str())
        })
        .and_then(|b| number(b.get("value")))
        .ok_or_else(|| "the answer has no ROOT balance".to_owned())
}

/// The ROOT the genesis block of `node` issues: the sum of the amounts of its `GENESIS_ISSUE`
/// operations. A block that did not fit in one answer is an error, not a smaller sum.
pub fn genesis_issued(api: &dyn Api, node: u32, network: &str) -> Res<u128> {
    let fields = json!({ "block_identifier": { "index": 1 } });
    let reply = api.post(node, "/block", &request(network, fields))?;
    issued_of(&json_of(&reply, "/block")?)
}

/// The sum of the `GENESIS_ISSUE` amounts of the block in an answer of `/block`.
pub fn issued_of(answer: &Value) -> Res<u128> {
    if answer
        .get("other_transactions")
        .and_then(Value::as_array)
        .is_some_and(|rest| !rest.is_empty())
    {
        return Err("the genesis block did not fit in one answer".to_owned());
    }
    let mut total = 0u128;
    for tx in answer
        .pointer("/block/transactions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for op in tx
            .get("operations")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|op| op.get("type").and_then(Value::as_str) == Some("GENESIS_ISSUE"))
        {
            if op.get("status").and_then(Value::as_str) != Some("SUCCESS") {
                return Err("a genesis issue operation is not marked SUCCESS".to_owned());
            }
            let amount =
                number(op.pointer("/amount/value")).ok_or("a genesis issue has no amount")?;
            total = total
                .checked_add(amount)
                .ok_or("the genesis issue overflows")?;
        }
    }
    Ok(total)
}

/// What one answer of `/asset` for ROOT says about the supply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootSupply {
    /// The counters.
    pub counters: Counters,
    /// Units that left the chain by migration (ROOT never exits: zero).
    pub migrated_out: u128,
    /// The sum of the block rewards (`root.block_rewards`).
    pub block_rewards: u128,
}

/// `/asset` for ROOT: the counters and the subtotal of the block rewards, from the one answer.
pub fn root_supply(api: &dyn Api, node: u32, network: &str) -> Res<RootSupply> {
    let fields = json!({ "asset_id": "0".repeat(64) });
    let reply = api.post(node, "/asset", &request(network, fields))?;
    let a = json_of(&reply, "/asset")?;
    let get = |path: &str| number(a.pointer(path)).ok_or_else(|| format!("/asset has no {path}"));
    Ok(RootSupply {
        counters: Counters {
            issued: get("/asset/counters/issued")?,
            burned: get("/asset/counters/burned")?,
            hosted: get("/asset/counters/hosted")?,
        },
        migrated_out: get("/asset/counters/migrated_out")?,
        block_rewards: get("/asset/root/block_rewards")?,
    })
}

/// A seated validator of the current round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundRow {
    /// The name.
    pub name: String,
    /// The account address.
    pub address: String,
    /// The index in the round's forging order.
    pub position: u32,
    /// The blocks it has produced in the round so far.
    pub produced: u32,
}

/// The seated validators of the current round, in rank order, and the round.
pub fn round_validators(api: &dyn Api, node: u32, network: &str) -> Res<(u32, Vec<RoundRow>)> {
    let reply = api.post(node, "/round/validators", &request(network, json!({})))?;
    let a = json_of(&reply, "/round/validators")?;
    let round = get_u32(a.get("round"), "round")?;
    let list = a
        .get("validators")
        .and_then(Value::as_array)
        .ok_or("no validators")?;
    let mut out = Vec::new();
    for v in list {
        out.push(RoundRow {
            name: get_text(v.get("name"), "name")?,
            address: get_text(v.get("address"), "address")?,
            position: get_u32(v.get("forging_position"), "forging position")?,
            produced: get_u32(v.get("blocks_produced"), "blocks produced")?,
        });
    }
    Ok((round, out))
}

/// The number of transactions in a node's pool.
pub fn mempool_count(api: &dyn Api, node: u32, network: &str) -> Res<u64> {
    let reply = api.post(
        node,
        "/mempool",
        &request(network, json!({ "offset": 0, "limit": 1 })),
    )?;
    let a = json_of(&reply, "/mempool")?;
    number(a.get("total_count"))
        .and_then(|n| u64::try_from(n).ok())
        .ok_or_else(|| "no total_count".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Canned answers by route; the requests seen.
    struct Canned {
        answers: BTreeMap<&'static str, Vec<Reply>>,
        seen: RefCell<Vec<(String, String)>>,
    }

    impl Api for Canned {
        fn post(&self, _node: u32, route: &str, body: &str) -> Res<Reply> {
            self.seen
                .borrow_mut()
                .push((route.to_owned(), body.to_owned()));
            let list = self.answers.get(route).ok_or("no answer")?;
            let at = self
                .seen
                .borrow()
                .iter()
                .filter(|(r, _)| r == route)
                .count()
                - 1;
            Ok(list[at.min(list.len() - 1)].clone())
        }
    }

    fn ok(body: Value) -> Reply {
        Reply {
            status: 200,
            body: body.to_string(),
        }
    }

    fn canned(route: &'static str, replies: Vec<Reply>) -> Canned {
        Canned {
            answers: BTreeMap::from([(route, replies)]),
            seen: RefCell::default(),
        }
    }

    #[test]
    fn the_status_of_the_specification_example_is_read() {
        let api = canned(
            "/network/status",
            vec![ok(json!({
                "current_block_identifier": { "index": 2, "hash": "a6e1" },
                "sync_status": { "current_index": 2, "target_index": 2, "stage": "idle", "synced": true },
                "metadata": { "chain_id": 27668, "protocol_version": 1, "software_version": "0.1.0", "round": 2, "seats": 1 }
            }))],
        );
        let t = tip(&api, 1, "devnet").unwrap();
        assert_eq!((t.height, t.round, t.seats, t.synced), (2, 2, 1, true));
        assert_eq!(t.id, "a6e1");
        let sent: Value = serde_json::from_str(&api.seen.borrow()[0].1).unwrap();
        assert_eq!(sent["network_identifier"]["network"], "devnet");
    }

    #[test]
    fn a_block_of_the_specification_example_is_read_with_its_burns() {
        let answer = json!({ "block": {
            "block_identifier": { "index": 3, "hash": "bb" },
            "parent_block_identifier": { "index": 2, "hash": "aa" },
            "transactions": [
                { "metadata": { "kind": "transaction", "type_name": "BURN" },
                  "operations": [
                    { "type": "FEE", "amount": { "value": "-5" } },
                    { "type": "BURN", "amount": { "value": "-100" } } ] },
                { "metadata": { "kind": "block", "position": 1 }, "operations": [] }
            ],
            "metadata": { "timestamp_seconds": 24, "producer": "tice1x", "round": 1,
                "reward": "1800000000000000000", "total_fee": "5", "burned_fees": "4",
                "forger_payout": "1710000000000000001", "economics_hash": "ee" } } });
        let record = block_of(&answer).unwrap();
        assert_eq!((record.height, record.timestamp, record.round), (3, 24, 1));
        assert_eq!(record.types, vec!["BURN".to_owned()]);
        assert_eq!(record.burned_by_burns, 100);
        assert_eq!(
            (record.reward, record.burned_fees),
            (1_800_000_000_000_000_000, 4)
        );
    }

    #[test]
    fn the_validator_list_is_read_across_pages() {
        let page = |names: &[&str], total: u64| {
            ok(json!({ "validators": names.iter().map(|n| json!({
                "name": n, "address": format!("tice1{n}"), "status": "active",
                "ranking": { "round": 1, "rank": 1, "seated": true, "vote_weight": "7", "voters": 2 },
                "attestation": { "round": 3, "software_version": "0.1.0" } })).collect::<Vec<_>>(),
                "total_count": total }))
        };
        let api = canned(
            "/validator/list",
            vec![page(&["a", "b"], 3), page(&["c"], 3)],
        );
        let rows = validators(&api, 1, "devnet").unwrap();
        assert_eq!(
            rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["a", "b", "c"]
        );
        assert_eq!(
            (rows[0].weight, rows[0].voters, rows[0].attested_round),
            (Some(7), Some(2), Some(3))
        );
    }

    #[test]
    fn the_root_counters_and_the_round_are_read() {
        let api = canned(
            "/asset",
            vec![ok(json!({ "asset": { "counters":
            { "issued": "100000001800000000000000000", "burned": "0", "migrated_out": "0",
              "hosted": "100000001800000000000000000" } } }))],
        );
        let c = root_counters(&api, 2, "devnet").unwrap();
        assert_eq!(c.issued, c.hosted);
        let api = canned(
            "/round/validators",
            vec![ok(json!({ "round": 2, "validators": [
            { "rank": 1, "name": "v", "address": "a", "forging_position": 0, "blocks_produced": 1 } ] }))],
        );
        let (round, rows) = round_validators(&api, 1, "devnet").unwrap();
        assert_eq!(
            (
                round,
                rows[0].name.as_str(),
                rows[0].address.as_str(),
                rows[0].position,
                rows[0].produced
            ),
            (2, "v", "a", 0, 1)
        );
    }

    #[test]
    fn a_multisig_account_and_a_root_balance_are_read() {
        let api = canned(
            "/account/details",
            vec![ok(
                json!({ "address": "tice1x", "exists": true, "nonce": "0",
                "authentication": { "state": "multisig", "threshold": 2, "members": [
                    { "member": 0, "key_id": "aa" }, { "member": 1, "key_id": "bb" },
                    { "member": 2, "key_id": "cc" } ] } }),
            )],
        );
        let a = authentication(&api, 3, "devnet", "tice1x").unwrap();
        assert_eq!(
            a,
            Authentication {
                state: "multisig".into(),
                threshold: Some(2),
                members: vec!["aa".into(), "bb".into(), "cc".into()],
            }
        );
        let sent: Value = serde_json::from_str(&api.seen.borrow()[0].1).unwrap();
        assert_eq!(sent["account_identifier"]["address"], "tice1x");
        let plain = canned(
            "/account/details",
            vec![ok(json!({ "authentication": { "state": "none" } }))],
        );
        let a = authentication(&plain, 1, "devnet", "tice1y").unwrap();
        assert_eq!(
            (a.state.as_str(), a.threshold, a.members.len()),
            ("none", None, 0)
        );
        let root = "0".repeat(64);
        let balance = |value: &str, asset: &str| {
            canned(
                "/account/balance",
                vec![ok(
                    json!({ "balances": [ { "value": value, "currency": { "symbol": "ROOT",
                    "decimals": 18, "metadata": { "asset_id": asset } } } ],
                    "metadata": { "nonce": "0", "exists": true } }),
                )],
            )
        };
        assert_eq!(
            root_balance(
                &balance("29975000000000000000000000", &root),
                1,
                "devnet",
                "tice1x"
            ),
            Ok(29_975_000_000_000_000_000_000_000)
        );
        assert!(root_balance(&balance("1", &"1".repeat(64)), 1, "devnet", "tice1x").is_err());
    }

    #[test]
    fn the_genesis_issue_is_summed_and_a_block_that_did_not_fit_is_an_error() {
        let issue = |value: &str| json!({ "type": "GENESIS_ISSUE", "status": "SUCCESS", "amount": { "value": value } });
        let answer = json!({ "block": { "transactions": [
            { "operations": [ issue("60"), issue("40") ] },
            { "operations": [ { "type": "FEE", "amount": { "value": "-5" } } ] } ] } });
        assert_eq!(issued_of(&answer), Ok(100));
        let mut cut = answer.clone();
        cut["other_transactions"] = json!([{ "hash": "ab" }]);
        assert!(issued_of(&cut).unwrap_err().contains("did not fit"));
        let api = canned("/block", vec![ok(answer)]);
        assert_eq!(genesis_issued(&api, 2, "devnet"), Ok(100));
        let sent: Value = serde_json::from_str(&api.seen.borrow()[0].1).unwrap();
        assert_eq!(sent["block_identifier"]["index"], 1);
    }

    #[test]
    fn the_root_supply_is_read_from_one_answer_with_its_reward_subtotal() {
        let api = canned(
            "/asset",
            vec![ok(json!({ "asset": {
                "counters": { "issued": "100000001800000000000000000", "burned": "0",
                              "migrated_out": "0", "hosted": "100000001800000000000000000" },
                "root": { "block_rewards": "1800000000000000000", "burned_fees": "0",
                          "donations": "90000000000000000" } } }))],
        );
        let s = root_supply(&api, 1, "devnet").unwrap();
        assert_eq!(s.counters.issued, 100_000_001_800_000_000_000_000_000);
        assert_eq!(
            (s.migrated_out, s.block_rewards),
            (0, 1_800_000_000_000_000_000)
        );
        let bare = canned(
            "/asset",
            vec![ok(json!({ "asset": { "counters":
            { "issued": "1", "burned": "0", "migrated_out": "0", "hosted": "1" } } }))],
        );
        assert!(
            root_supply(&bare, 1, "devnet")
                .unwrap_err()
                .contains("block_rewards")
        );
    }

    #[test]
    fn an_issue_operation_without_the_success_mark_is_not_counted() {
        let answer = json!({ "block": { "transactions": [ { "operations": [
            { "type": "GENESIS_ISSUE", "amount": { "value": "60" } } ] } ] } });
        assert!(issued_of(&answer).unwrap_err().contains("SUCCESS"));
    }

    #[test]
    fn a_refusal_is_an_error_that_names_the_route() {
        let api = canned(
            "/network/status",
            vec![Reply {
                status: 429,
                body: "{}".into(),
            }],
        );
        assert!(
            tip(&api, 1, "devnet")
                .unwrap_err()
                .contains("/network/status answered 429")
        );
    }

    fn limited(seconds: u64) -> Reply {
        Reply {
            status: 429,
            body: json!({ "code": 5000, "message": "rate_limited", "retriable": true,
                "details": { "retry_after_seconds": seconds } })
            .to_string(),
        }
    }

    /// `after_429` over a list of answers; the answers given and the seconds waited.
    fn run_after_429(answers: Vec<Reply>) -> (Res<Reply>, usize, Vec<u64>) {
        let (mut calls, mut waits) = (0usize, Vec::new());
        let result = after_429(
            "node 1 /block",
            || {
                calls += 1;
                Ok(answers[calls - 1].clone())
            },
            |s| waits.push(s),
        );
        (result, calls, waits)
    }

    #[test]
    fn a_429_is_waited_for_once_and_the_call_asked_again() {
        let (result, calls, waits) = run_after_429(vec![limited(29), ok(json!({}))]);
        assert_eq!(result.unwrap().status, 200);
        assert_eq!((calls, waits), (2, vec![29]));
        // An answer that is not limited is not waited for, whatever its status.
        let refused = Reply {
            status: 422,
            body: "{}".into(),
        };
        let (result, calls, waits) = run_after_429(vec![refused.clone()]);
        assert_eq!(result.unwrap(), refused);
        assert_eq!((calls, waits.len()), (1, 0));
    }

    #[test]
    fn a_second_429_is_a_failure_that_says_so() {
        let (result, calls, waits) = run_after_429(vec![limited(23), limited(5)]);
        let error = result.unwrap_err();
        assert!(error.contains("answered 429 twice"), "{error}");
        assert!(error.contains("23 s"), "{error}");
        assert_eq!((calls, waits), (2, vec![23]));
    }

    #[test]
    fn a_429_that_names_no_wait_or_a_wait_beyond_the_cap_is_not_waited_for() {
        let bare = Reply {
            status: 429,
            body: "{}".into(),
        };
        let (result, calls, waits) = run_after_429(vec![bare]);
        assert!(result.unwrap_err().contains("no retry_after_seconds"));
        assert_eq!((calls, waits.len()), (1, 0));
        let (result, calls, waits) = run_after_429(vec![limited(MAX_RETRY_WAIT_SECONDS + 1)]);
        assert!(result.unwrap_err().contains("more than the 60 s"));
        assert_eq!((calls, waits.len()), (1, 0));
        let (result, _, waits) =
            run_after_429(vec![limited(MAX_RETRY_WAIT_SECONDS), ok(json!({}))]);
        assert!(result.is_ok());
        assert_eq!(waits, vec![MAX_RETRY_WAIT_SECONDS]);
    }

    #[test]
    fn a_failed_connection_is_not_waited_for() {
        let mut waits = 0;
        let result = after_429(
            "node 1 /block",
            || Err("refused".to_owned()),
            |_| waits += 1,
        );
        assert_eq!(result, Err("refused".to_owned()));
        assert_eq!(waits, 0);
    }

    #[test]
    fn a_chunked_answer_is_put_together() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(
            parse_reply(raw).unwrap(),
            Reply {
                status: 200,
                body: "hello world".into()
            }
        );
        assert_eq!(
            parse_reply(b"HTTP/1.1 422 X\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap()
                .status,
            422
        );
    }
}
