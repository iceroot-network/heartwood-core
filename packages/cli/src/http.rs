//! A blocking HTTP/1.1 GET or JSON POST to a loopback address, over `std::net`, for the devnet's
//! reads of its relays' APIs and the doctor's reads of its own relay's API: no HTTP client crate,
//! no TLS, no redirects. The request asks the server to close the connection, and the response
//! is read until it does; its body is taken by its `Content-Length`, by its chunks, or whole, up
//! to [`MAX_RESPONSE`] bytes.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::errors::HttpError;
use crate::seams::{ApiBlock, ApiNodeStatus, ApiPeer, NodeApi, RelayRead};

/// The longest response read.
pub const MAX_RESPONSE: usize = 16 * 1024 * 1024;

/// An HTTP response: its status and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The body.
    pub body: Vec<u8>,
}

/// `GET <path>` from the loopback `address`, each step (the connection, the request) and the whole
/// of the response within `timeout`.
pub fn get(address: SocketAddr, path: &str, timeout: Duration) -> Result<Response, HttpError> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {address}\r\nAccept: application/json\r\n\
         Connection: close\r\n\r\n"
    );
    exchange(address, path, request.as_bytes(), timeout)
}

/// `POST <path>` of the JSON object `body` to the loopback `address`, each step within `timeout`.
pub fn post(
    address: SocketAddr,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Response, HttpError> {
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {address}\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut request = head.into_bytes();
    request.extend_from_slice(body);
    exchange(address, path, &request, timeout)
}

/// Sends `request` to the loopback `address` and reads the response; `path` is the request
/// target, checked here and named by the errors.
fn exchange(
    address: SocketAddr,
    path: &str,
    request: &[u8],
    timeout: Duration,
) -> Result<Response, HttpError> {
    let owned = || path.to_owned();
    let failed = |message: String| HttpError::Connection {
        address,
        path: owned(),
        message,
    };
    let io_error = |error: std::io::Error| match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => HttpError::Timeout {
            address,
            path: owned(),
        },
        _ => failed(error.to_string()),
    };
    if !address.ip().is_loopback() {
        return Err(HttpError::NotLoopback { address });
    }
    if !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(failed("the path is not a request target".to_owned()));
    }
    let mut stream = TcpStream::connect_timeout(&address, timeout).map_err(io_error)?;
    let timeouts = stream.set_read_timeout(Some(timeout));
    timeouts
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(io_error)?;
    stream.write_all(request).map_err(io_error)?;
    let limit = MAX_RESPONSE.saturating_add(64 * 1024);
    let deadline = Instant::now() + timeout;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    while raw.len() < limit {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io_error(ErrorKind::TimedOut.into()));
        }
        stream.set_read_timeout(Some(left)).map_err(io_error)?;
        let want = chunk.len().min(limit - raw.len());
        match stream.read(chunk.get_mut(..want).unwrap_or_default()) {
            Ok(0) => break,
            Ok(count) => raw.extend_from_slice(chunk.get(..count).unwrap_or_default()),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(io_error(error)),
        }
    }
    parse(&raw).map_err(|reason| HttpError::Response {
        address,
        path: owned(),
        reason,
    })
}

/// The position of the first `needle` in `data`.
fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len())
        .position(|window| window == needle)
}

/// The response in `raw`, the whole of what the server sent.
fn parse(raw: &[u8]) -> Result<Response, String> {
    let end = find(raw, b"\r\n\r\n").ok_or("it has no complete head")?;
    let head = String::from_utf8_lossy(raw.get(..end).unwrap_or_default());
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split(' ');
    let status = match (parts.next(), parts.next().map(str::parse)) {
        (Some("HTTP/1.1" | "HTTP/1.0"), Some(Ok(status))) => status,
        _ => return Err(format!("{first:?} is not a status line")),
    };
    let fields = lines.filter_map(|line| line.split_once(':'));
    let fields: Vec<_> = fields
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim()))
        .collect();
    let field = |name: &str| {
        fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, value)| *value)
    };
    let chunked = field("transfer-encoding").is_some_and(|v| v.contains("chunked"));
    let rest = raw.get(end.saturating_add(4)..).unwrap_or_default();
    let body = match (chunked, field("content-length")) {
        (true, _) => dechunk(rest).ok_or("its chunks are not valid")?,
        (false, Some(length)) => {
            let length: usize = length
                .parse()
                .map_err(|_| format!("{length:?} is no length"))?;
            rest.get(..length)
                .ok_or("it is shorter than its Content-Length")?
                .to_vec()
        }
        (false, None) => rest.to_vec(),
    };
    if body.len() > MAX_RESPONSE {
        return Err(format!("its body is longer than {MAX_RESPONSE} bytes"));
    }
    Ok(Response { status, body })
}

/// The body of a chunked transfer.
fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let end = find(data, b"\r\n")?;
        let line = std::str::from_utf8(data.get(..end)?).ok()?;
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        data = data.get(end.checked_add(2)?..)?;
        if size == 0 {
            return Some(body);
        }
        body.extend_from_slice(data.get(..size)?);
        data = data.get(size..)?.strip_prefix(b"\r\n")?;
    }
}

/// The base path of the node's API.
const BASE_PATH: &str = "/api";

/// The [`NodeApi`] over [`post`], each read within `timeout`. The node API (`docs/spec/api.md`)
/// answers `POST` of one JSON object on every route; a request names the network, which
/// `/network/list` gives, so each read asks it first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopbackApi {
    /// The time each step of a read may take.
    pub timeout: Duration,
}

impl LoopbackApi {
    /// The status and the JSON body (null when it is none) of `POST /api<route>` with `body`.
    fn exchange(
        &self,
        api: SocketAddr,
        route: &str,
        body: &Value,
    ) -> Result<(u16, Value), HttpError> {
        let path = format!("{BASE_PATH}{route}");
        let response = post(api, &path, body.to_string().as_bytes(), self.timeout)?;
        let value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        Ok((response.status, value))
    }

    /// `value`, the answer to `POST /api<route>`, when its status is 200 and it is an object.
    fn accepted(
        &self,
        api: SocketAddr,
        route: &str,
        answer: (u16, Value),
    ) -> Result<Value, HttpError> {
        let (status, value) = answer;
        let (address, path) = (api, format!("{BASE_PATH}{route}"));
        if status != 200 {
            return Err(HttpError::Status {
                address,
                path,
                status,
            });
        }
        let reason = "its body is not what the node API answers".to_owned();
        value.is_object().then_some(value).ok_or(HttpError::Body {
            address,
            path,
            reason,
        })
    }

    /// The `NetworkIdentifier` the node serves, from `/network/list`.
    fn network(&self, api: SocketAddr) -> Result<Value, HttpError> {
        let route = "/network/list";
        let answer = self.exchange(api, route, &json!({}))?;
        let list = self.accepted(api, route, answer)?;
        let first = list.get("network_identifiers").and_then(|n| n.get(0));
        first.cloned().ok_or_else(|| HttpError::Body {
            address: api,
            path: format!("{BASE_PATH}{route}"),
            reason: "it lists no network".to_owned(),
        })
    }

    /// The answer to `POST /api<route>` with `fields` added to the network identifier.
    fn ask(&self, api: SocketAddr, route: &str, fields: Value) -> Result<(u16, Value), HttpError> {
        let mut body = json!({ "network_identifier": self.network(api)? });
        if let (Some(extra), Some(object)) = (fields.as_object(), body.as_object_mut()) {
            object.extend(extra.clone());
        }
        self.exchange(api, route, &body)
    }

    /// What `read` takes from the answer to `POST /api<route>` with `fields` added to the network
    /// identifier.
    fn read<T>(
        &self,
        api: SocketAddr,
        route: &str,
        fields: Value,
        read: impl Fn(&Value) -> Option<T>,
    ) -> Result<T, HttpError> {
        let answer = self.ask(api, route, fields)?;
        self.taken(api, route, answer, read)
    }

    /// What `read` takes from `answer`, which must be accepted.
    fn taken<T>(
        &self,
        api: SocketAddr,
        route: &str,
        answer: (u16, Value),
        read: impl Fn(&Value) -> Option<T>,
    ) -> Result<T, HttpError> {
        let value = self.accepted(api, route, answer)?;
        let path = format!("{BASE_PATH}{route}");
        let reason = "its body is missing a member or not what the specification gives".to_owned();
        read(&value).ok_or(HttpError::Body {
            address: api,
            path,
            reason,
        })
    }
}

/// The code of the error `block_not_found`.
const BLOCK_NOT_FOUND: u64 = 2000;

fn height(value: &Value) -> Option<u32> {
    u32::try_from(value.as_u64()?).ok()
}

/// A `BlockIdentifier`: the height as `index`, the id as `hash`.
fn block(identifier: &Value) -> Option<ApiBlock> {
    let id = identifier.get("hash")?.as_str()?.to_owned();
    Some(ApiBlock {
        id,
        height: height(identifier.get("index")?)?,
    })
}

/// The sync state of a `/network/status` answer.
fn sync_state(answer: &Value) -> Option<ApiNodeStatus> {
    let sync = answer.get("sync_status")?;
    let now = height(sync.get("current_index")?)?;
    let synced = sync.get("synced")?.as_bool()?;
    // Without a peer the node has no target: it is behind nobody.
    let target = sync.get("target_index").map_or(Some(now), height)?;
    let blocks_count = i64::from(target.saturating_sub(now));
    Some(ApiNodeStatus {
        synced,
        now,
        blocks_count,
    })
}

/// The height of a `/network/status` answer whose relay is unsynced only because its tip is old:
/// stage `syncing` (not `upgrade_required`), and no target above its height (`None` otherwise).
/// A halted network leaves its relays so ([`crate::lifecycle::wait_synced`]).
fn level_on_old_tip(answer: &Value) -> Option<Option<u32>> {
    let sync = answer.get("sync_status")?;
    let now = height(sync.get("current_index")?)?;
    let synced = sync.get("synced")?.as_bool()?;
    let catching_up = sync.get("stage").and_then(Value::as_str) == Some("syncing");
    let target = match sync.get("target_index") {
        Some(target) => Some(height(target)?),
        None => None,
    };
    let level = target.is_none_or(|target| now >= target);
    Some((!synced && catching_up && level).then_some(now))
}

/// The tip of a `/network/status` answer.
fn tip(answer: &Value) -> Option<ApiBlock> {
    block(answer.get("current_block_identifier")?)
}

/// The peers of a `/network/status` answer: the list is there only when the operator discloses
/// the peers (the default is off).
fn peer_list(answer: &Value) -> Option<Option<Vec<ApiPeer>>> {
    let Some(listed) = answer.get("peers") else {
        return Some(None);
    };
    let peer = |peer: &Value| {
        let node_id = peer.get("peer_id")?.as_str()?.to_owned();
        let reported = peer.get("metadata").and_then(|m| m.get("height"));
        let height = reported.and_then(height);
        Some(ApiPeer { node_id, height })
    };
    let peers = listed.as_array()?.iter().map(peer);
    peers.collect::<Option<_>>().map(Some)
}

impl LoopbackApi {
    /// The height of the relay at `api` while it is unsynced only because its tip is old
    /// ([`crate::lifecycle::Lifecycle::level_on_old_tip`]).
    pub fn level_on_old_tip(&self, api: SocketAddr) -> Result<Option<u32>, HttpError> {
        self.read(api, "/network/status", json!({}), level_on_old_tip)
    }
}

impl NodeApi for LoopbackApi {
    fn node_status(&self, api: SocketAddr) -> Result<ApiNodeStatus, HttpError> {
        self.read(api, "/network/status", json!({}), sync_state)
    }

    fn last_block(&self, api: SocketAddr) -> Result<ApiBlock, HttpError> {
        self.read(api, "/network/status", json!({}), tip)
    }

    fn relay_view(&self, api: SocketAddr) -> Result<RelayRead, HttpError> {
        // One answer of `/network/status` gives all three: two requests, not six.
        let take = |answer: &Value| Some((sync_state(answer)?, tip(answer)?, peer_list(answer)?));
        self.read(api, "/network/status", json!({}), take)
    }

    fn block_at(&self, api: SocketAddr, height: u32) -> Result<Option<ApiBlock>, HttpError> {
        let route = "/block";
        let fields = if heartwood_crypto::managers::config::SEALING_HEIGHT.is_some() {
            json!({ "block_identifier": { "index": height }, "history_version": 1 })
        } else {
            json!({ "block_identifier": { "index": height } })
        };
        let answer = self.ask(api, route, fields)?;
        // Only the answer that says there is no such block is a missing block: another 404 (a
        // route the node does not have) is an error.
        let code = answer.1.get("code").and_then(Value::as_u64);
        if answer.0 == 404 && code == Some(BLOCK_NOT_FOUND) {
            return Ok(None);
        }
        let block = |answer: &Value| block(answer.get("block")?.get("block_identifier")?);
        self.taken(api, route, answer, block).map(Some)
    }

    fn peers(&self, api: SocketAddr) -> Result<Option<Vec<ApiPeer>>, HttpError> {
        self.read(api, "/network/status", json!({}), peer_list)
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    /// A server on a loopback port that answers one connection with `answer` and closes it, and
    /// gives the request it read.
    fn serve(answer: &'static [u8]) -> (SocketAddr, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") && socket.read(&mut byte).unwrap() == 1 {
                request.push(byte[0]);
            }
            socket.write_all(answer).unwrap();
            String::from_utf8(request).unwrap()
        });
        (address, handle)
    }

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn a_post_sends_its_body_with_the_length_and_the_json_type() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") && socket.read(&mut byte).unwrap() == 1 {
                request.push(byte[0]);
            }
            let head = String::from_utf8(request).unwrap();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .map(|n| n.parse::<usize>().unwrap())
                .unwrap();
            let mut body = vec![0u8; length];
            socket.read_exact(&mut body).unwrap();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
            (head, body)
        });
        let sent = br#"{"network_identifier":{"blockchain":"iceroot"}}"#;
        let response = post(address, "/api/network/status", sent, SECOND).unwrap();
        assert_eq!(
            response,
            Response {
                status: 200,
                body: b"{}".to_vec()
            }
        );
        let (head, body) = server.join().unwrap();
        assert!(head.starts_with("POST /api/network/status HTTP/1.1\r\n"));
        assert!(head.contains("Content-Type: application/json\r\n"));
        assert!(head.contains(&format!("Content-Length: {}\r\n", sent.len())));
        assert_eq!(body, sent);
        let remote: SocketAddr = "192.0.2.1:6003".parse().unwrap();
        assert_eq!(
            post(remote, "/", b"{}", SECOND),
            Err(HttpError::NotLoopback { address: remote })
        );
    }

    #[test]
    fn a_get_sends_a_closing_request_and_reads_the_body_by_its_length() {
        let (address, server) =
            serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello and more");
        let response = get(address, "/api/node/status", SECOND).unwrap();
        assert_eq!(
            response,
            Response {
                status: 200,
                body: b"hello".to_vec()
            }
        );
        let request = server.join().unwrap();
        assert!(request.starts_with("GET /api/node/status HTTP/1.1\r\n"));
        assert!(request.contains("Connection: close\r\n"));
        assert!(request.contains(&format!("Host: {address}\r\n")));
    }

    #[test]
    fn chunked_and_closing_bodies_are_read_whole() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nheal\r\n5;x=1\r\nthwod\r\n0\r\n\r\n";
        let (address, _server) = serve(chunked);
        assert_eq!(get(address, "/", SECOND).unwrap().body, b"healthwod");
        let (address, _server) = serve(b"HTTP/1.0 404 Not Found\r\n\r\nnone");
        assert_eq!(
            get(address, "/", SECOND).unwrap(),
            Response {
                status: 404,
                body: b"none".to_vec()
            }
        );
    }

    #[test]
    fn bad_answers_addresses_and_paths_are_refused() {
        let (address, _server) = serve(b"SSH-2.0-OpenSSH\r\n\r\n");
        assert!(matches!(
            get(address, "/", SECOND),
            Err(HttpError::Response { .. })
        ));
        let (address, _server) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort");
        assert!(matches!(
            get(address, "/", SECOND),
            Err(HttpError::Response { .. })
        ));
        let (address, _server) =
            serve(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n");
        assert!(matches!(
            get(address, "/", SECOND),
            Err(HttpError::Response { .. })
        ));
        let (address, _server) = serve(b"HTTP/1.1 200 OK\r\n");
        assert!(matches!(
            get(address, "/", SECOND),
            Err(HttpError::Response { .. })
        ));
        let remote: SocketAddr = "192.0.2.1:6003".parse().unwrap();
        assert_eq!(
            get(remote, "/", SECOND),
            Err(HttpError::NotLoopback { address: remote })
        );
        let local: SocketAddr = "127.0.0.1:9".parse().unwrap();
        assert!(matches!(
            get(local, "/a b", SECOND),
            Err(HttpError::Connection { .. })
        ));
        assert!(matches!(
            get(local, "relative", SECOND),
            Err(HttpError::Connection { .. })
        ));
    }

    #[test]
    fn a_server_that_never_answers_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _held =
            thread::spawn(move || listener.accept().map(|_socket| thread::sleep(SECOND * 2)));
        let answer = get(address, "/", Duration::from_millis(200));
        assert_eq!(
            answer,
            Err(HttpError::Timeout {
                address,
                path: "/".to_owned()
            })
        );
    }

    #[test]
    fn a_server_that_drips_bytes_is_cut_off_at_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _held = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
            for _ in 0..200 {
                if socket.write_all(b"x").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(30));
            }
        });
        let started = Instant::now();
        let answer = get(address, "/", Duration::from_millis(300));
        assert_eq!(
            answer,
            Err(HttpError::Timeout {
                address,
                path: "/".to_owned()
            })
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn a_closed_port_is_a_connection_error() {
        let address = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        assert!(matches!(
            get(address, "/", SECOND),
            Err(HttpError::Connection { .. })
        ));
    }

    /// An example of `docs/spec/api.md`: the first JSON block after the heading that starts with
    /// `heading`. The specification is the source of the answers a node gives.
    fn spec_example(heading: &str) -> Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/api.md");
        let text = std::fs::read_to_string(path).unwrap();
        let after = text.split_once(heading).expect(heading).1;
        let block = after.split_once("```json\n").expect("an example").1;
        serde_json::from_str(block.split_once("\n```").unwrap().0).unwrap()
    }

    /// A server on a loopback port that answers `count` connections as the node's API does and
    /// gives, for each, the request line it read.
    fn serve_node(
        count: usize,
        answer: impl Fn(&str, &str, &Value) -> (u16, Value) + Send + 'static,
    ) -> (SocketAddr, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut lines = Vec::new();
            for _ in 0..count {
                let (mut socket, _) = listener.accept().unwrap();
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && socket.read(&mut byte).unwrap() == 1 {
                    head.push(byte[0]);
                }
                let head = String::from_utf8(head).unwrap();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "));
                let mut body = vec![0u8; length.map_or(0, |n| n.parse().unwrap())];
                socket.read_exact(&mut body).unwrap();
                let line = head.lines().next().unwrap().to_owned();
                let (method, rest) = line.split_once(' ').unwrap();
                let path = rest.split(' ').next().unwrap();
                let json = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let (status, reply) = answer(method, path, &json);
                let reply = reply.to_string();
                let text = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
                    reply.len()
                );
                socket.write_all(text.as_bytes()).unwrap();
                lines.push(line);
            }
            lines
        });
        (address, handle)
    }

    /// The node's answers, from the specification's examples: POST only, the network named in
    /// every request but the first, block 1 and the tip served.
    fn node(method: &str, path: &str, body: &Value) -> (u16, Value) {
        let refusal = |status, code, message| {
            (
                status,
                json!({ "code": code, "message": message, "retriable": false }),
            )
        };
        if method != "POST" {
            return refusal(405, 5002, "method_not_allowed");
        }
        let named = body["network_identifier"]["network"] == "iceroot-devnet";
        match path {
            "/api/network/list" => (200, spec_example("### 4.1 `/network/list`")),
            _ if !named => refusal(400, 1001, "network_mismatch"),
            "/api/network/status" => (200, spec_example("### 4.2 `/network/status`")),
            "/api/block" if body["block_identifier"]["index"] == 1 => {
                (200, spec_example("### 4.6 `/block`"))
            }
            "/api/block" => refusal(404, 2000, "block_not_found"),
            _ => refusal(404, 5001, "route_not_found"),
        }
    }

    #[test]
    fn the_api_reads_the_routes_the_node_serves() {
        let api = LoopbackApi { timeout: SECOND };
        // The sync state and the tip: the network is asked once, then `/network/status`.
        let (address, server) = serve_node(2, node);
        assert_eq!(
            api.node_status(address).unwrap(),
            ApiNodeStatus {
                synced: true,
                now: 2,
                blocks_count: 0
            }
        );
        assert_eq!(
            server.join().unwrap(),
            [
                "POST /api/network/list HTTP/1.1",
                "POST /api/network/status HTTP/1.1"
            ]
        );
        let (address, _s) = serve_node(2, node);
        assert_eq!(
            api.last_block(address).unwrap(),
            ApiBlock {
                id: "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe".to_owned(),
                height: 2
            }
        );
        // A block by height: the one the node has, and the one it has not.
        let (address, server) = serve_node(2, node);
        let genesis = api.block_at(address, 1).unwrap().unwrap();
        assert_eq!(genesis.height, 1);
        assert!(genesis.id.starts_with("745c690e"));
        assert_eq!(server.join().unwrap()[1], "POST /api/block HTTP/1.1");
        let (address, _s) = serve_node(2, node);
        assert_eq!(api.block_at(address, 99).unwrap(), None);
    }

    #[test]
    fn a_404_is_a_missing_block_only_when_the_node_says_block_not_found() {
        let api = LoopbackApi { timeout: SECOND };
        let (address, _s) = serve_node(2, |_, path, body| {
            if path.ends_with("/block") {
                return (
                    404,
                    json!({ "code": 5001, "message": "route_not_found", "retriable": false }),
                );
            }
            node("POST", path, body)
        });
        assert!(matches!(
            api.block_at(address, 99),
            Err(HttpError::Status { status: 404, .. })
        ));
        // A 404 of the network list is no missing block either.
        let (address, _s) = serve_node(1, |_, _, _| {
            (
                404,
                json!({ "code": 5001, "message": "route_not_found", "retriable": false }),
            )
        });
        assert!(matches!(
            api.block_at(address, 1),
            Err(HttpError::Status { status: 404, .. })
        ));
    }

    #[test]
    fn a_relay_is_read_with_two_requests_whatever_the_values_asked() {
        let api = LoopbackApi { timeout: SECOND };
        // The node API limits the requests of a client: the network list and one status answer
        // give the sync state, the tip and the peers together.
        let (address, server) = serve_node(2, |method, path, body| {
            let (code, mut answer) = node(method, path, body);
            if path.ends_with("/status") {
                let peer = json!({ "peer_id": "ab".repeat(32), "metadata": { "height": 2 } });
                answer["peers"] = json!([peer]);
            }
            (code, answer)
        });
        let (status, tip, peers) = api.relay_view(address).unwrap();
        assert_eq!((status.now, status.synced, tip.height), (2, true, 2));
        let peer = ApiPeer {
            node_id: "ab".repeat(32),
            height: Some(2),
        };
        assert_eq!(peers, Some(vec![peer]));
        assert_eq!(
            server.join().unwrap(),
            [
                "POST /api/network/list HTTP/1.1",
                "POST /api/network/status HTTP/1.1"
            ]
        );
    }

    #[test]
    fn an_unready_answer_is_an_error_not_a_guess() {
        let api = LoopbackApi { timeout: SECOND };
        let (address, _s) = serve_node(2, |_, path, body| {
            if path.ends_with("/list") {
                return node("POST", path, body);
            }
            (
                503,
                json!({ "code": 6001, "message": "unavailable", "retriable": true }),
            )
        });
        assert!(matches!(
            api.node_status(address),
            Err(HttpError::Status { status: 503, .. })
        ));
    }

    #[test]
    fn a_relay_is_level_on_an_old_tip_only_while_catching_up_with_no_target_above_it() {
        let status = |synced: bool, stage: &str, target: Option<u32>| {
            let mut sync = json!({ "current_index": 50, "stage": stage, "synced": synced });
            if let Some(target) = target {
                sync["target_index"] = json!(target);
            }
            json!({ "sync_status": sync })
        };
        // A halted network: catching up, level with the peers' target or with no peer height.
        assert_eq!(
            level_on_old_tip(&status(false, "syncing", Some(50))),
            Some(Some(50))
        );
        assert_eq!(
            level_on_old_tip(&status(false, "syncing", Some(49))),
            Some(Some(50))
        );
        assert_eq!(
            level_on_old_tip(&status(false, "syncing", None)),
            Some(Some(50))
        );
        // Behind the peers, held for an activation, or synced: not a halt.
        assert_eq!(
            level_on_old_tip(&status(false, "syncing", Some(51))),
            Some(None)
        );
        assert_eq!(
            level_on_old_tip(&status(false, "upgrade_required", Some(50))),
            Some(None)
        );
        assert_eq!(
            level_on_old_tip(&status(true, "idle", Some(50))),
            Some(None)
        );
        // An answer without its sync status is no answer.
        assert_eq!(level_on_old_tip(&json!({})), None);
    }
}
