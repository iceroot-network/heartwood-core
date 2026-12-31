//! The download of `heartwood update`: the files of a release, and the channel files, fetched from
//! the project's GitHub releases over the seed refresh's TLS 1.3 client ([`crate::seed_refresh::web`],
//! the bundled roots, `User-Agent: heartwood`). Nothing fetched is trusted until `heartwood-update`
//! has checked its signature or its signed hash.
//!
//! - Only `https://` on port 443, and only the hosts of [`ALLOWED_HOSTS`]: `github.com`, which
//!   answers a release asset with a redirect, and the host that serves the asset.
//! - At most [`MAX_REDIRECTS`] redirects, each to an allowed host.
//! - The answer must give its `Content-Length`, at most [`MAX_BODY`]; a body longer or shorter than
//!   it says is refused.
//! - Each request ends within a total time, whatever the site does: [`HEAD_DEADLINE`] from the
//!   connection to the end of the answer's headers, then the time [`body_deadline`] gives the body
//!   by its `Content-Length` (a line of [`SLOWEST_LINE`] bytes a second meets it). Between two
//!   reads the site may stay silent for at most 30 seconds. A download that ends so ends the
//!   update before anything is stopped, and the update's lock is released with it.

use std::io::{Cursor, Read};
use std::time::Duration;

use heartwood_update::UpdateError;
use heartwood_update::staging::Source;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::seed_refresh::{CONNECT_TIMEOUT, Connect, Target};

/// The hosts a download may reach.
pub const ALLOWED_HOSTS: [&str; 2] = ["github.com", "release-assets.githubusercontent.com"];

/// The most redirects a download follows.
pub const MAX_REDIRECTS: usize = 3;

/// The largest file downloaded: the cap on a release archive.
pub const MAX_BODY: u64 = heartwood_update::archive::ARCHIVE_MAX;

/// The largest status line and headers read.
const MAX_HEAD: usize = 16 * 1024;

/// How long the site may stay silent between two reads.
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The most time from the start of a request to the end of the answer's headers: the connection
/// (at most [`CONNECT_TIMEOUT`] of it), the TLS handshake, the request and the headers.
pub const HEAD_DEADLINE: Duration = Duration::from_secs(60);

/// The slowest line, in bytes a second, whose download still ends within [`body_deadline`]:
/// 32 KiB/s, about 256 kbit/s, slower than a mobile line of the second generation at its best. A
/// release archive of at most [`MAX_BODY`] (64 MiB) then takes at most 34 minutes and 8 seconds.
pub const SLOWEST_LINE: u64 = 32 * 1024;

/// The most time the body of `length` bytes may take once the headers are in: 60 seconds, then a
/// second for each [`SLOWEST_LINE`] bytes, counted up.
pub fn body_deadline(length: u64) -> Duration {
    Duration::from_secs(60_u64.saturating_add(length.div_ceil(SLOWEST_LINE)))
}

/// The refusal of a request that did not end within `limit`.
fn too_slow(limit: Duration, what: &str) -> String {
    format!(
        "{what} did not come within {} s, the time a line of {} KiB/s needs: nothing was changed; run the update again later, or download the release's files yourself and pass --release-dir",
        limit.as_secs(),
        SLOWEST_LINE / 1024
    )
}

/// Where the project's releases are downloaded from: `<RELEASES>/<tag>/<file>`, and the channel
/// files from `<RELEASES>/channel/<file>`.
pub const RELEASES: &str = "https://github.com/iceroot-network/heartwood-core/releases/download";

/// The files of one GitHub release (`<RELEASES>/<release>/`), fetched over `connect`.
pub struct HttpsSource {
    connect: Connect,
    base: String,
    runtime: tokio::runtime::Runtime,
}

impl HttpsSource {
    /// The files of the release named `release` (a tag, or `channel`) under `releases`.
    pub fn new(connect: Connect, releases: &str, release: &str) -> Result<HttpsSource, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("the download's runtime: {e}"))?;
        let base = format!("{releases}/{release}");
        Ok(HttpsSource {
            connect,
            base,
            runtime,
        })
    }
}

impl Source for HttpsSource {
    fn open(&mut self, name: &str) -> Result<(Box<dyn Read>, Option<u64>), UpdateError> {
        let url = format!("{}/{name}", self.base);
        let body = self.runtime.block_on(get(&self.connect, &url));
        let body = body.map_err(|message| UpdateError::Io { path: url, message })?;
        let length = body.len() as u64;
        Ok((Box::new(Cursor::new(body)), Some(length)))
    }
}

/// The status, `Content-Length` and `Location` of the head `head`.
fn parse_head(head: &[u8]) -> Result<(u16, Option<u64>, Option<String>), String> {
    let text = std::str::from_utf8(head).map_err(|_| "the answer is not HTTP".to_owned())?;
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let mut parts = status.split(' ');
    let version = parts.next().unwrap_or_default();
    let code = parts.next().and_then(|code| code.parse().ok());
    let code = code
        .filter(|_| version.starts_with("HTTP/1."))
        .ok_or("the answer is not HTTP")?;
    let (mut length, mut location) = (None, None);
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value.parse().map_err(|_| "a bad Content-Length")?;
            if length
                .replace(parsed)
                .is_some_and(|before| before != parsed)
            {
                return Err("two Content-Length headers".to_owned());
            }
        } else if name.eq_ignore_ascii_case("location") {
            location = Some(value.to_owned());
        }
    }
    Ok((code, length, location))
}

/// Read from `stream` into `into` once, within [`READ_TIMEOUT`]; the count read.
async fn read_some(
    stream: &mut Box<dyn heartwood_p2p::transport::Stream>,
    into: &mut [u8],
) -> Result<usize, String> {
    let read = timeout(READ_TIMEOUT, stream.read(into)).await;
    let read = read.map_err(|_| "timed out".to_owned())?;
    read.map_err(|e| e.to_string())
}

/// One request to `target`: its status, its `Location`, and its body when the status is 200. The
/// headers come within [`HEAD_DEADLINE`], the body within [`body_deadline`] of its length.
async fn exchange(
    connect: &Connect,
    target: &Target,
) -> Result<(u16, Option<String>, Vec<u8>), String> {
    let head = timeout(HEAD_DEADLINE, head_of(connect, target)).await;
    let (mut stream, mut head, end) = head.map_err(|_| too_slow(HEAD_DEADLINE, "the answer"))??;
    let (code, length, location) = parse_head(head.get(..end).unwrap_or_default())?;
    if code != 200 {
        return Ok((code, location, Vec::new()));
    }
    let length = length.ok_or("the answer gives no Content-Length")?;
    if length > MAX_BODY {
        return Err(format!("the file is larger than {MAX_BODY} bytes"));
    }
    let body = head.split_off(end + 4);
    let limit = body_deadline(length);
    let body = timeout(limit, body_of(&mut stream, body, length)).await;
    let body = body.map_err(|_| too_slow(limit, &format!("the file of {length} bytes")))??;
    Ok((code, None, body))
}

/// Connect to `target`, send the request and read up to the end of the answer's headers: the
/// stream, what was read and where the headers end.
async fn head_of(
    connect: &Connect,
    target: &Target,
) -> Result<(Box<dyn heartwood_p2p::transport::Stream>, Vec<u8>, usize), String> {
    let opened = timeout(CONNECT_TIMEOUT, connect(target.clone())).await;
    let mut stream = opened
        .map_err(|_| "timed out".to_owned())?
        .map_err(|e| e.to_string())?;
    let request = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: heartwood\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        target.path, target.host
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut head = Vec::new();
    let end = loop {
        if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if head.len() > MAX_HEAD {
            return Err("the answer's headers are too large".to_owned());
        }
        let read = read_some(&mut stream, &mut buffer).await?;
        if read == 0 {
            return Err("the answer ended in its headers".to_owned());
        }
        head.extend_from_slice(buffer.get(..read).unwrap_or_default());
    };
    Ok((stream, head, end))
}

/// The body of `length` bytes, `body` being what came with the headers.
async fn body_of(
    stream: &mut Box<dyn heartwood_p2p::transport::Stream>,
    mut body: Vec<u8>,
    length: u64,
) -> Result<Vec<u8>, String> {
    let mut buffer = vec![0_u8; 64 * 1024];
    let longer = "the answer is longer than its Content-Length";
    while body.len() as u64 <= length {
        let read = read_some(stream, &mut buffer).await?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(buffer.get(..read).unwrap_or_default());
    }
    match (body.len() as u64).cmp(&length) {
        std::cmp::Ordering::Greater => Err(longer.to_owned()),
        std::cmp::Ordering::Less => Err("the answer is shorter than its Content-Length".to_owned()),
        std::cmp::Ordering::Equal => Ok(body),
    }
}

/// The body at `url`, following at most [`MAX_REDIRECTS`] redirects, every hop an allowed host.
pub async fn get(connect: &Connect, url: &str) -> Result<Vec<u8>, String> {
    let mut url = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let target = Target::parse(&url).map_err(|_| format!("{url} is not an https:// URL"))?;
        if !ALLOWED_HOSTS.contains(&target.host.as_str()) || target.port != 443 {
            let host = &target.host;
            return Err(format!(
                "{host}:{} is not a host releases are downloaded from",
                target.port
            ));
        }
        match exchange(connect, &target).await? {
            (200, _, body) => return Ok(body),
            (301 | 302 | 303 | 307 | 308, Some(next), _) => url = next,
            (code, _, _) => return Err(format!("the site answered {code}")),
        }
    }
    Err(format!("more than {MAX_REDIRECTS} redirects"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A connection that answers each host with its canned reply, and logs the requests.
    fn fake(replies: Vec<(&'static str, Vec<u8>)>, log: Arc<Mutex<Vec<String>>>) -> Connect {
        Box::new(move |target: Target| {
            let reply = replies.iter().find(|(h, _)| *h == target.host);
            let reply = reply.map(|(_, r)| r.clone()).unwrap_or_default();
            let log = log.clone();
            Box::pin(async move {
                let (near, mut far) = tokio::io::duplex(256 * 1024);
                tokio::spawn(async move {
                    let mut request = vec![0_u8; 4096];
                    let read = far.read(&mut request).await.unwrap_or(0);
                    let line = String::from_utf8_lossy(&request[..read]).to_string();
                    log.lock().unwrap().push(line);
                    let _ = far.write_all(&reply).await;
                });
                Ok(Box::new(near) as Box<dyn heartwood_p2p::transport::Stream>)
            })
        })
    }

    fn ok(body: &[u8]) -> Vec<u8> {
        let mut reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        reply.push_str(std::str::from_utf8(body).unwrap());
        reply.into_bytes()
    }

    fn redirect(to: &str) -> Vec<u8> {
        format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n").into_bytes()
    }

    fn fetch(replies: Vec<(&'static str, Vec<u8>)>) -> (Result<Vec<u8>, String>, Vec<String>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let connect = fake(replies, log.clone());
        let mut source = HttpsSource::new(connect, RELEASES, "v0.1.0-testnet.3").unwrap();
        let body = source.open("SHA256SUMS").map(|(mut reader, length)| {
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).unwrap();
            assert_eq!(length, Some(bytes.len() as u64));
            bytes
        });
        let lines = log.lock().unwrap().clone();
        (body.map_err(|e| e.to_string()), lines)
    }

    #[test]
    fn a_redirect_to_the_asset_host_is_followed_with_the_user_agent() {
        let asset = "https://release-assets.githubusercontent.com/github-production/1?sig=a";
        let (body, requests) = fetch(vec![
            ("github.com", redirect(asset)),
            ("release-assets.githubusercontent.com", ok(b"sums\n")),
        ]);
        assert_eq!(body.unwrap(), b"sums\n");
        assert!(requests[0].starts_with(
            "GET /iceroot-network/heartwood-core/releases/download/v0.1.0-testnet.3/SHA256SUMS HTTP/1.0\r\n"
        ));
        assert!(requests[0].contains("User-Agent: heartwood\r\n"));
        assert!(requests[1].starts_with("GET /github-production/1?sig=a HTTP/1.0\r\nHost: release-assets.githubusercontent.com\r\n"));
    }

    #[test]
    fn a_host_outside_the_allow_list_and_a_plain_http_redirect_are_refused() {
        let (body, requests) = fetch(vec![("github.com", redirect("https://example.org/x"))]);
        let error = body.unwrap_err();
        assert!(error.contains("example.org:443 is not a host"), "{error}");
        assert_eq!(requests.len(), 1);
        let (body, _) = fetch(vec![(
            "github.com",
            redirect("http://release-assets.githubusercontent.com/x"),
        )]);
        assert!(body.unwrap_err().contains("not an https:// URL"));
    }

    #[test]
    fn more_than_three_redirects_are_refused() {
        let again = redirect("https://github.com/again");
        let (body, requests) = fetch(vec![("github.com", again)]);
        assert!(body.unwrap_err().contains("more than 3 redirects"));
        assert_eq!(requests.len(), 4);
    }

    /// A connection that sends `first` at once, then `pieces` copies of `piece`, one every
    /// `every` (on the test's paused clock).
    fn trickle(first: Vec<u8>, piece: Vec<u8>, every: Duration, pieces: usize) -> Connect {
        Box::new(move |_target: Target| {
            let (first, piece) = (first.clone(), piece.clone());
            Box::pin(async move {
                let (near, mut far) = tokio::io::duplex(256 * 1024);
                tokio::spawn(async move {
                    let mut request = vec![0_u8; 4096];
                    let _ = far.read(&mut request).await;
                    if far.write_all(&first).await.is_err() {
                        return;
                    }
                    for _ in 0..pieces {
                        tokio::time::sleep(every).await;
                        if far.write_all(&piece).await.is_err() {
                            return;
                        }
                    }
                });
                Ok(Box::new(near) as Box<dyn heartwood_p2p::transport::Stream>)
            })
        })
    }

    const URL: &str =
        "https://github.com/iceroot-network/heartwood-core/releases/download/v1/SHA256SUMS";

    #[tokio::test(start_paused = true)]
    async fn a_body_that_trickles_in_is_ended_by_its_total_time() {
        // A byte every 20 s, never 30 s of silence: 10,000 bytes would take 55 hours. The body
        // gets 60 s and a second for each 32 KiB.
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\n".to_vec();
        let connect = trickle(head, b"x".to_vec(), Duration::from_secs(20), 10_000);
        let started = tokio::time::Instant::now();
        let error = get(&connect, URL).await.expect_err("too slow");
        assert!(
            error.contains("the file of 10000 bytes did not come within 61 s"),
            "{error}"
        );
        assert!(error.contains("--release-dir"), "{error}");
        assert!(
            started.elapsed() <= Duration::from_secs(61),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn headers_that_trickle_in_are_ended_by_their_total_time() {
        let first = b"HTTP/1.1 200 OK\r\nX-Slow: ".to_vec();
        let connect = trickle(first, b"x".to_vec(), Duration::from_secs(20), 10_000);
        let started = tokio::time::Instant::now();
        let error = get(&connect, URL).await.expect_err("too slow");
        assert!(
            error.contains("the answer did not come within 60 s"),
            "{error}"
        );
        assert!(
            started.elapsed() <= Duration::from_secs(60),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_but_steady_line_still_meets_the_total_time() {
        // 1 MiB at 32 KiB/s, in pieces of 4 KiB every eighth of a second: 32 s of the 92 s the
        // body gets.
        let length = 1024 * 1024;
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n").into_bytes();
        let every = Duration::from_millis(125);
        let connect = trickle(head, vec![7_u8; 4096], every, length / 4096);
        let body = get(&connect, URL).await.expect("the whole file");
        assert_eq!(body.len(), length);
    }

    #[test]
    fn a_body_that_is_not_its_content_length_or_has_none_is_refused() {
        let longer = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nsums\n".to_vec();
        let (body, _) = fetch(vec![("github.com", longer)]);
        assert!(body.unwrap_err().contains("longer than its Content-Length"));
        let shorter = b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\nsums\n".to_vec();
        let (body, _) = fetch(vec![("github.com", shorter)]);
        assert!(
            body.unwrap_err()
                .contains("shorter than its Content-Length")
        );
        let none = b"HTTP/1.1 200 OK\r\n\r\nsums\n".to_vec();
        let (body, _) = fetch(vec![("github.com", none)]);
        assert!(body.unwrap_err().contains("no Content-Length"));
        let huge = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        let (body, _) = fetch(vec![("github.com", huge.into_bytes())]);
        assert!(body.unwrap_err().contains("larger than"));
        let missing = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
        let (body, _) = fetch(vec![("github.com", missing)]);
        assert!(body.unwrap_err().contains("answered 404"));
    }
}
