//! The node's API as the generator uses it (`docs/spec/api.md`): every call is a `POST` of a JSON
//! object that names the network. The generator reads an account's nonce and the tip from
//! `/account/details` and posts transactions to `/transaction/submit`, as bytes.
//!
//! The transport is the [`Api`] trait: [`Http`] speaks HTTP/1.1 to a loopback node over a plain
//! socket, and the tests put an in-memory node behind the same trait.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use heartwood_primitives::hex;
use serde_json::{Value, json};

use crate::{Error, Result, fail};

/// The most bytes of one reply that are read: 64 MiB.
const MAX_REPLY: u64 = 64 * 1024 * 1024;

/// The most transactions one submission may carry (the pool's per-request count).
pub const SUBMIT_LIMIT: usize = 40;

/// What a call answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// The body.
    pub body: String,
}

/// A node's API: `POST` of a JSON text to a route under `/api`.
pub trait Api {
    /// Post `body` to `route` (such as `/account/details`).
    fn post(&self, route: &str, body: &str) -> Result<Reply>;
}

/// The API of the node at `node`, over a plain socket.
#[derive(Debug, Clone)]
pub struct Http {
    /// The node's API address.
    pub node: SocketAddr,
    /// How long each step of a call may take.
    pub timeout: Duration,
}

impl Api for Http {
    /// One call, and what an honest client does when the edge limits it (`api.md`, section 8: the
    /// error is retriable and names `retry_after_seconds`): wait that long, once, and ask again.
    /// A second 429 is an error that says so.
    fn post(&self, route: &str, body: &str) -> Result<Reply> {
        let what = format!("calling {} {route}", self.node);
        after_429(
            &what,
            || self.post_once(route, body),
            |seconds| std::thread::sleep(Duration::from_secs(seconds)),
        )
    }
}

impl Http {
    /// One request and its answer, whatever the status.
    pub(crate) fn post_once(&self, route: &str, body: &str) -> Result<Reply> {
        let what = format!("calling {} {route}", self.node);
        let mut stream =
            TcpStream::connect_timeout(&self.node, self.timeout).map_err(fail(&what))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(fail(&what))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(fail(&what))?;
        let request = format!(
            "POST /api{route} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.node,
            body.len()
        );
        stream.write_all(request.as_bytes()).map_err(fail(&what))?;
        let mut raw = Vec::new();
        // A node's answer is bounded; a reply that does not end is cut at the limit.
        (&mut stream)
            .take(MAX_REPLY)
            .read_to_end(&mut raw)
            .map_err(fail(&what))?;
        parse_reply(&raw).map_err(|reason| Error(format!("{what}: {reason}")))
    }
}

/// The most seconds an honest client waits on one 429: the node's own default window. A node that
/// asks for more is not waited for. (The specification names no cap; provisional.)
pub const MAX_RETRY_WAIT_SECONDS: u64 = 60;

/// The seconds a 429 asks the client to wait: `details.retry_after_seconds` of its body.
fn retry_after_seconds(body: &str) -> Option<u64> {
    serde_json::from_str::<Value>(body)
        .ok()?
        .pointer("/details/retry_after_seconds")?
        .as_u64()
}

/// A call that waits out one 429: `call` makes the request and `wait` waits the seconds given. The
/// second answer is the answer, except that a second 429 is an error. A 429 that names no wait, or
/// more than [`MAX_RETRY_WAIT_SECONDS`], is an error at once. (The number of retries is not in the
/// specification; one is provisional. The live-run harness's reads follow the same rule.)
fn after_429<C, W>(what: &str, mut call: C, mut wait: W) -> Result<Reply>
where
    C: FnMut() -> Result<Reply>,
    W: FnMut(u64),
{
    let first = call()?;
    if first.status != 429 {
        return Ok(first);
    }
    let seconds = match retry_after_seconds(&first.body) {
        Some(seconds) if seconds <= MAX_RETRY_WAIT_SECONDS => seconds,
        Some(seconds) => {
            return Err(Error(format!(
                "{what} answered 429 and asks {seconds} s, more than the {MAX_RETRY_WAIT_SECONDS} s a client waits: {}",
                first.body
            )));
        }
        None => {
            return Err(Error(format!(
                "{what} answered 429 with no retry_after_seconds: {}",
                first.body
            )));
        }
    };
    wait(seconds);
    let second = call()?;
    if second.status == 429 {
        return Err(Error(format!(
            "{what} answered 429 twice: again after waiting the {seconds} s the first one named: {}",
            second.body
        )));
    }
    Ok(second)
}

/// The status and body of an HTTP/1.1 answer, a chunked body put together.
fn parse_reply(raw: &[u8]) -> std::result::Result<Reply, String> {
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
    let chunked = head.lines().any(|line| {
        line.to_ascii_lowercase().starts_with("transfer-encoding:") && line.contains("chunked")
    });
    let body = if chunked {
        dechunk(body)?
    } else {
        body.to_owned()
    };
    Ok(Reply { status, body })
}

/// The body of a chunked answer: `size CRLF data CRLF` chunks up to the empty one.
fn dechunk(mut rest: &str) -> std::result::Result<String, String> {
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
        let data = after
            .get(..size)
            .ok_or_else(|| "a chunk is cut short".to_owned())?;
        out.push_str(data);
        rest = after
            .get(size..)
            .and_then(|tail| tail.strip_prefix("\r\n"))
            .ok_or_else(|| "a chunk has no end".to_owned())?;
    }
}

/// The network identifier every request carries.
pub fn network_identifier(network: &str) -> Value {
    json!({ "blockchain": "iceroot", "network": network })
}

/// What `/account/details` says about an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountState {
    /// The confirmed nonce.
    pub nonce: u64,
    /// The highest nonce among the account's pooled transactions, or `nonce` if it has none.
    pub mempool_nonce: u64,
    /// The height of the block the answer was read at: the tip.
    pub tip: u32,
}

pub(crate) fn number(value: Option<&Value>, what: &str) -> Result<u64> {
    let value = value.ok_or_else(|| Error(format!("the answer has no {what}")))?;
    match value {
        Value::String(text) => text.parse().map_err(fail(what)),
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| Error(format!("{what} is not a count"))),
        _ => Err(Error(format!("{what} is not a number"))),
    }
}

/// The state of the account `address` (Bech32m text) on the node.
pub fn account_state(api: &dyn Api, network: &str, address: &str) -> Result<AccountState> {
    let request = json!({ "network_identifier": network_identifier(network),
                          "account_identifier": { "address": address } });
    let reply = api.post("/account/details", &request.to_string())?;
    let answer = ok(&reply, "/account/details")?;
    let tip = number(answer.pointer("/block_identifier/index"), "the block index")?;
    Ok(AccountState {
        nonce: number(answer.get("nonce"), "the nonce")?,
        mempool_nonce: number(answer.get("mempool_nonce"), "the pool nonce")?,
        tip: u32::try_from(tip).map_err(fail("the block index"))?,
    })
}

/// The ids of the transactions of the block at `height`, as the node writes them (64 lowercase
/// hexadecimal digits): the block's own transactions and the identifiers it leaves out
/// (`other_transactions`, `docs/spec/api.md` section 4.6).
pub fn block_transactions(api: &dyn Api, network: &str, height: u32) -> Result<Vec<String>> {
    let request = json!({ "network_identifier": network_identifier(network),
                          "block_identifier": { "index": height } });
    let reply = api.post("/block", &request.to_string())?;
    let answer = ok(&reply, "/block")?;
    let mut ids: Vec<String> = Vec::new();
    for item in answer
        .pointer("/block/transactions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(id) = item
            .pointer("/transaction_identifier/hash")
            .and_then(Value::as_str)
        {
            ids.push(id.to_owned());
        }
    }
    ids.extend(hashes(answer.get("other_transactions"), "hash"));
    Ok(ids)
}

/// How many validators one page of `/validator/list` is asked for.
const LIST_PAGE: u64 = 100;

/// Active validators among `names` that hold a seat and lack an attestation. The pool
/// accepts votes for registered waiting validators without an attestation.
pub fn unattested(api: &dyn Api, network: &str, names: &[String]) -> Result<Vec<String>> {
    let mut missing = Vec::new();
    let mut offset = 0_u64;
    loop {
        let request = json!({ "network_identifier": network_identifier(network),
                              "status": ["active"], "offset": offset, "limit": LIST_PAGE });
        let reply = api.post("/validator/list", &request.to_string())?;
        let answer = ok(&reply, "/validator/list")?;
        let page = answer
            .get("validators")
            .and_then(Value::as_array)
            .ok_or_else(|| Error("/validator/list's answer has no validators".to_owned()))?;
        for row in page {
            let name = row.get("name").and_then(Value::as_str);
            if let Some(name) = name.filter(|name| names.iter().any(|n| n == name))
                && row.get("attestation").is_none_or(Value::is_null)
            {
                missing.push(name.to_owned());
            }
        }
        offset += page.len() as u64;
        let total = number(answer.get("total_count"), "the validator count")?;
        if page.is_empty() || offset >= total {
            if !missing.is_empty() {
                let roster = round_validators(api, network)?;
                missing.retain(|name| roster.iter().any(|row| row["name"].as_str() == Some(name)));
                missing.sort();
            }
            return Ok(missing);
        }
    }
}

fn round_validators(api: &dyn Api, network: &str) -> Result<Vec<Value>> {
    let request = json!({ "network_identifier": network_identifier(network) });
    let reply = api.post("/round/validators", &request.to_string())?;
    let mut answer = ok(&reply, "/round/validators")?;
    match answer["validators"].take() {
        Value::Array(rows) if !rows.is_empty() => Ok(rows),
        _ => Err(Error("/round/validators has no seats".to_owned())),
    }
}

/// The vote weight of the lowest-ranked seated validator of the round the node is in
/// (`/round/validators`, `api.md`): the last entry of the answer, which lists the seated
/// validators in rank order. A network that counts its rounds by height answers without the
/// weight, and then every genesis validator's weight is read as 0 (`votes.md`, 1.2 rule 6: the
/// genesis block carries no vote); an answer that seats nobody is an error.
pub fn lowest_seated_weight(api: &dyn Api, network: &str) -> Result<u128> {
    let seated = round_validators(api, network)?;
    let lowest = seated
        .last()
        .ok_or_else(|| Error("/round/validators seats nobody".to_owned()))?;
    match lowest.get("vote_weight") {
        None | Some(Value::Null) => Ok(0),
        Some(Value::String(text)) => text.parse().map_err(fail("the lowest vote weight")),
        Some(_) => Err(Error("the vote weight is not a decimal string".to_owned())),
    }
}

/// The JSON of a reply that is an HTTP 200.
fn ok(reply: &Reply, route: &str) -> Result<Value> {
    if reply.status != 200 {
        return Err(Error(format!(
            "{route} answered {}: {}",
            reply.status, reply.body
        )));
    }
    serde_json::from_str(&reply.body).map_err(fail(&format!("{route}'s answer")))
}

/// What `/transaction/submit` did with a submission.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Submitted {
    /// The ids of the transactions admitted to the pool.
    pub accepted: Vec<String>,
    /// For each transaction refused, its position in the submission and the refusal's code.
    pub invalid: Vec<(usize, String)>,
    /// The ids of the valid transactions that were not admitted (`pool_full`, `sender_pool_limit`).
    pub excess: Vec<String>,
}

/// Post `transactions` (each the hexadecimal of its bytes) to `/transaction/submit`: at most
/// [`SUBMIT_LIMIT`] of them.
pub fn submit(api: &dyn Api, network: &str, transactions: &[Vec<u8>]) -> Result<Submitted> {
    if transactions.len() > SUBMIT_LIMIT {
        return Err(Error(format!(
            "a submission holds at most {SUBMIT_LIMIT} transactions"
        )));
    }
    let entries: Vec<Value> = transactions
        .iter()
        .map(|bytes| json!({ "signed_transaction": hex::encode(bytes) }))
        .collect();
    let request = json!({ "network_identifier": network_identifier(network),
                          "transactions": entries });
    let reply = api.post("/transaction/submit", &request.to_string())?;
    // The answer has the same body at 200 and at 422 (none accepted).
    if reply.status != 200 && reply.status != 422 {
        return Err(Error(format!(
            "/transaction/submit answered {}: {}",
            reply.status, reply.body
        )));
    }
    let answer: Value =
        serde_json::from_str(&reply.body).map_err(fail("the submission's answer"))?;
    Ok(read_submitted(&answer))
}

fn hashes(list: Option<&Value>, key: &str) -> Vec<String> {
    let items = list.and_then(Value::as_array).into_iter().flatten();
    items
        .filter_map(|item| item.get(key).and_then(Value::as_str))
        .map(str::to_owned)
        .collect()
}

/// The answer of `/transaction/submit`.
pub(crate) fn read_submitted(answer: &Value) -> Submitted {
    let invalid = answer
        .get("invalid")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let invalid = invalid
        .filter_map(|item| {
            let index = usize::try_from(item.get("index")?.as_u64()?).ok()?;
            let code = item
                .pointer("/error/details/refusal")
                .and_then(Value::as_str);
            let code = code.or_else(|| item.pointer("/error/message").and_then(Value::as_str));
            Some((index, code.unwrap_or("unknown").to_owned()))
        })
        .collect();
    let excess = answer
        .get("excess")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let excess = excess
        .filter_map(|item| {
            item.pointer("/transaction_identifier/hash")
                .and_then(Value::as_str)
        })
        .map(str::to_owned)
        .collect();
    Submitted {
        accepted: hashes(answer.get("accepted"), "hash"),
        invalid,
        excess,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limited(seconds: u64) -> Reply {
        Reply {
            status: 429,
            body: json!({ "code": 5000, "message": "rate_limited", "retriable": true,
                "details": { "retry_after_seconds": seconds } })
            .to_string(),
        }
    }

    fn served() -> Reply {
        Reply {
            status: 200,
            body: "{}".to_owned(),
        }
    }

    /// `after_429` over a list of answers: the result, the calls made and the seconds waited.
    fn run(answers: &[Reply]) -> (Result<Reply>, usize, Vec<u64>) {
        let (mut calls, mut waits) = (0usize, Vec::new());
        let result = after_429(
            "calling node /x",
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
        let (result, calls, waits) = run(&[limited(29), served()]);
        assert_eq!(result.unwrap().status, 200);
        assert_eq!((calls, waits), (2, vec![29]));
        let refused = Reply {
            status: 422,
            body: "{}".to_owned(),
        };
        let (result, calls, waits) = run(std::slice::from_ref(&refused));
        assert_eq!(result.unwrap(), refused);
        assert_eq!((calls, waits.len()), (1, 0));
    }

    #[test]
    fn a_second_429_is_a_failure_that_says_so() {
        let (result, calls, waits) = run(&[limited(23), limited(5)]);
        let error = result.unwrap_err().0;
        assert!(error.contains("answered 429 twice"), "{error}");
        assert!(error.contains("23 s"), "{error}");
        assert_eq!((calls, waits), (2, vec![23]));
    }

    #[test]
    fn a_429_that_names_no_wait_or_a_wait_beyond_the_cap_is_not_waited_for() {
        let bare = Reply {
            status: 429,
            body: "{}".to_owned(),
        };
        let (result, calls, waits) = run(&[bare]);
        assert!(result.unwrap_err().0.contains("no retry_after_seconds"));
        assert_eq!((calls, waits.len()), (1, 0));
        let (result, calls, waits) = run(&[limited(MAX_RETRY_WAIT_SECONDS + 1)]);
        assert!(result.unwrap_err().0.contains("more than the 60 s"));
        assert_eq!((calls, waits.len()), (1, 0));
        let (result, _, waits) = run(&[limited(MAX_RETRY_WAIT_SECONDS), served()]);
        assert!(result.is_ok());
        assert_eq!(waits, vec![MAX_RETRY_WAIT_SECONDS]);
    }

    #[test]
    fn a_reply_has_its_status_and_body() {
        let raw = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
        assert_eq!(
            parse_reply(raw).unwrap(),
            Reply {
                status: 200,
                body: "{}".to_owned()
            }
        );
        assert!(parse_reply(b"nonsense").is_err());
    }

    #[test]
    fn a_chunked_reply_is_put_together() {
        let raw = b"HTTP/1.1 422 Unprocessable\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        let reply = parse_reply(raw).unwrap();
        assert_eq!((reply.status, reply.body.as_str()), (422, "{\"a\":1}"));
    }

    #[test]
    fn a_submission_answer_is_read_into_ids_refusals_and_excess() {
        let answer = json!({
            "accepted": [{ "hash": "aa" }],
            "broadcast": [{ "hash": "aa" }],
            "excess": [{ "transaction_identifier": { "hash": "bb" }, "reason": "pool_full" }],
            "invalid": [
                { "index": 2, "transaction_identifier": { "hash": "cc" },
                  "error": { "code": 3000, "message": "transaction_refused", "retriable": false,
                             "details": { "refusal": "bad_nonce" } } }
            ]
        });
        let read = read_submitted(&answer);
        assert_eq!(read.accepted, ["aa"]);
        assert_eq!(read.excess, ["bb"]);
        assert_eq!(read.invalid, [(2, "bad_nonce".to_owned())]);
    }

    #[test]
    fn the_network_identifier_names_the_blockchain_and_the_network() {
        let id = network_identifier("devnet");
        assert_eq!(id["blockchain"], "iceroot");
        assert_eq!(id["network"], "devnet");
    }

    struct Fixed(Reply);

    impl Api for Fixed {
        fn post(&self, _: &str, _: &str) -> Result<Reply> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn an_account_state_is_read_from_the_details_answer() {
        let body = json!({ "block_identifier": { "index": 9, "hash": "00" }, "nonce": "3",
                           "mempool_nonce": "5" });
        let api = Fixed(Reply {
            status: 200,
            body: body.to_string(),
        });
        let state = account_state(&api, "devnet", "tice1x").unwrap();
        assert_eq!(
            state,
            AccountState {
                nonce: 3,
                mempool_nonce: 5,
                tip: 9
            }
        );
        let refused = Fixed(Reply {
            status: 404,
            body: "{}".to_owned(),
        });
        assert!(account_state(&refused, "devnet", "tice1x").is_err());
    }

    #[test]
    fn a_submission_of_more_than_the_limit_is_not_sent() {
        let api = Fixed(Reply {
            status: 200,
            body: "{}".to_owned(),
        });
        let many = vec![vec![1_u8]; SUBMIT_LIMIT + 1];
        assert!(submit(&api, "devnet", &many).is_err());
    }

    #[test]
    fn the_lowest_seated_weight_is_the_last_entry_s_and_zero_when_the_round_gives_none() {
        let by_slot = json!({ "round": 2, "validators": [
            { "rank": 1, "name": "a", "vote_weight": "9000000000000000000000" },
            { "rank": 2, "name": "b", "vote_weight": "12345" } ] });
        let api = Fixed(Reply {
            status: 200,
            body: by_slot.to_string(),
        });
        assert_eq!(lowest_seated_weight(&api, "devnet").unwrap(), 12_345);
        let by_height = json!({ "round": 1, "validators": [{ "rank": 1, "name": "a" }] });
        let api = Fixed(Reply {
            status: 200,
            body: by_height.to_string(),
        });
        assert_eq!(lowest_seated_weight(&api, "devnet").unwrap(), 0);
        let nobody = Fixed(Reply {
            status: 200,
            body: json!({ "validators": [] }).to_string(),
        });
        assert!(lowest_seated_weight(&nobody, "devnet").is_err());
    }

    /// A node with 130 active validators and one resigned, whose list is paged by 100 as asked.
    struct Listing;

    impl Api for Listing {
        fn post(&self, route: &str, body: &str) -> Result<Reply> {
            if route == "/round/validators" {
                // v003 is registered but still waiting, despite its high list position.
                return Ok(Reply {
                    status: 200,
                    body: json!({"validators":[{"name":"v001"},{"name":"v099"},{"name":"v101"},{"name":"v129"}]}).to_string(),
                });
            }
            assert_eq!(route, "/validator/list");
            let request: Value = serde_json::from_str(body).unwrap();
            assert_eq!(request["status"], json!(["active"]));
            let offset = request["offset"].as_u64().unwrap() as usize;
            let limit = request["limit"].as_u64().unwrap() as usize;
            // Attested: the validators whose number is even; the last is not active.
            let rows: Vec<Value> = (0..130_usize)
                .map(|n| {
                    let mut row = json!({ "name": format!("v{n:03}"), "status": "active" });
                    if n % 2 == 0 {
                        row["attestation"] = json!({ "round": 1, "software_version": "0.1.0" });
                    }
                    row
                })
                .collect();
            let page: Vec<&Value> = rows.iter().skip(offset).take(limit).collect();
            Ok(Reply {
                status: 200,
                body: json!({ "validators": page, "total_count": "130" }).to_string(),
            })
        }
    }

    #[test]
    fn the_validators_without_an_attestation_are_read_over_every_page_among_the_names_asked() {
        let names: Vec<String> = [
            "v001", "v002", "v003", "v099", "v100", "v101", "v129", "nobody",
        ]
        .iter()
        .map(|n| (*n).to_owned())
        .collect();
        // v002 and v100 are attested; "nobody" is not a validator the node lists.
        assert_eq!(
            unattested(&Listing, "devnet", &names).unwrap(),
            ["v001", "v099", "v101", "v129"]
        );
        assert_eq!(
            unattested(&Listing, "devnet", &[]).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_blocks_transactions_are_its_own_and_those_it_leaves_out() {
        let answer = json!({
            "block": { "transactions": [
                { "transaction_identifier": { "hash": "aa" } },
                { "transaction_identifier": { "hash": "bb" } } ] },
            "other_transactions": [ { "hash": "cc" } ]
        });
        let api = Fixed(Reply {
            status: 200,
            body: answer.to_string(),
        });
        assert_eq!(
            block_transactions(&api, "devnet", 5).unwrap(),
            ["aa", "bb", "cc"]
        );
        let refused = Fixed(Reply {
            status: 404,
            body: "{}".to_owned(),
        });
        assert!(block_transactions(&refused, "devnet", 5).is_err());
    }
}
