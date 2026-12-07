//! The route corpus of the node API (`tools/difftest/api-corpus-v2`), judged against the
//! reference's answers.
//!
//! `tools/idref` (`python3 -m idref.apicorpus generate`) replays three stored chains of
//! `vectors/id` with the rules model and writes, per chain, a file of requests with the answers the
//! specification (`docs/spec/api.md`) gives on that chain. This module reads those files, serves the
//! same chain to the routes ([`crate::subjects::api_v2_served`]) and judges the answer of the in-process router
//! against each stored one. The router is called by the test (`tests/api_v2_corpus.rs`) through the
//! API's plain-value gateway (`heartwood_api::seam`); this module is the data on both sides of that
//! call.
//!
//! A case is a well-formed request or an ordinary refusal of one. Nothing in a case is altered after
//! it is built.
//!
//! How an answer is judged:
//!
//! - the HTTP status is equal;
//! - a success body is equal as JSON;
//! - an error body (an object with `code`, `message` and `retriable`) has equal code, message and
//!   retriable flag, and every key the corpus lists in `details` is equal in the answer (the answer
//!   may carry more keys; `description` is generic text and not part of any check);
//! - the one document that is not compared byte for byte, `GET /api.json`, is checked for its
//!   OpenAPI version and for a path per route of the specification.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use heartwood_api::seam::{Gateway, PlainRequest};
use serde_json::Value;

use super::api_v2_served::{HarnessValues, Served};

/// The format of the corpus files.
pub const FORMAT: &str = "heartwood-api-corpus/2";

/// The directory of the corpus, from the crate's own place in the tree.
pub fn default_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("api-corpus-v2")
}

/// The stored chains the corpus runs on.
pub const CHAINS: [&str; 3] = ["tour", "devnet-53", "donations"];

/// The stored chains of the finality release, whose rounds are counted by slot (`vectors/fin`).
pub const SLOT_CHAINS: [&str; 1] = ["slots"];

/// The directory of the stored chains by slot, from the crate's own place in the tree.
pub fn fin_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/fin")
}

/// One request and the answer the reference gives.
#[derive(Debug, Clone)]
pub struct Case {
    /// The case's name (`<chain>/<group>/<name>`).
    pub id: String,
    /// `POST`, or `GET` for the document and the refusals of a method.
    pub method: String,
    /// The path with the base path.
    pub path: String,
    /// The request's JSON object, when the request has a body.
    pub request: Option<Value>,
    /// The HTTP status of the answer.
    pub status: u16,
    /// The answer's JSON, when the case compares it whole.
    pub response: Option<Value>,
    /// The checks of a document that is not compared whole.
    pub check: Option<Value>,
}

/// A corpus file: the chain, the harness values and the cases.
#[derive(Debug, Clone)]
pub struct CorpusFile {
    /// The meta line.
    pub meta: Value,
    /// The cases in file order.
    pub cases: Vec<Case>,
}

impl CorpusFile {
    /// Read `<dir>/<chain>.jsonl`.
    pub fn load(dir: &Path, chain: &str) -> Result<CorpusFile, String> {
        let path = dir.join(format!("{chain}.jsonl"));
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut lines = text.lines();
        let first: Value = serde_json::from_str(lines.next().ok_or("an empty corpus file")?)
            .map_err(|e| format!("{}: meta line: {e}", path.display()))?;
        let meta = first
            .get("meta")
            .cloned()
            .ok_or_else(|| format!("{}: no meta line", path.display()))?;
        if meta.get("format").and_then(Value::as_str) != Some(FORMAT) {
            return Err(format!("{}: not a {FORMAT} file", path.display()));
        }
        let mut cases = Vec::new();
        for (number, line) in lines.enumerate() {
            let value: Value = serde_json::from_str(line)
                .map_err(|e| format!("{}: line {}: {e}", path.display(), number + 2))?;
            cases.push(Case::from_json(&value)?);
        }
        if meta.get("cases").and_then(Value::as_u64) != Some(cases.len() as u64) {
            return Err(format!(
                "{}: the case count differs from the meta",
                path.display()
            ));
        }
        Ok(CorpusFile { meta, cases })
    }
}

impl Case {
    fn from_json(value: &Value) -> Result<Case, String> {
        let text = |key: &str| -> Result<String, String> {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("a case has no text {key}"))
        };
        Ok(Case {
            id: text("id")?,
            method: text("method")?,
            path: text("path")?,
            request: value.get("request").cloned(),
            status: value
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|s| u16::try_from(s).ok())
                .ok_or("a case has no status")?,
            response: value.get("response").cloned(),
            check: value.get("check").cloned(),
        })
    }
}

/// What an answer differs in from the stored one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    /// The case.
    pub id: String,
    /// What differs, in words.
    pub what: String,
}

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.id, self.what)
    }
}

fn is_error(value: &Value) -> bool {
    value.get("code").is_some()
        && value.get("message").is_some()
        && value.get("retriable").is_some()
}

/// The first place where `got` and `want` differ, as a JSON pointer and the two values.
pub fn first_difference(got: &Value, want: &Value, at: &str) -> Option<String> {
    match (got, want) {
        (Value::Object(a), Value::Object(b)) => {
            for (key, expected) in b {
                match a.get(key) {
                    None => return Some(format!("{at}/{key}: missing, want {}", brief(expected))),
                    Some(found) => {
                        if let Some(d) = first_difference(found, expected, &format!("{at}/{key}")) {
                            return Some(d);
                        }
                    }
                }
            }
            a.keys()
                .find(|key| !b.contains_key(*key))
                .map(|key| format!("{at}/{key}: unexpected, got {}", brief(&a[key])))
        }
        (Value::Array(a), Value::Array(b)) => {
            for (index, (found, expected)) in a.iter().zip(b).enumerate() {
                if let Some(d) = first_difference(found, expected, &format!("{at}/{index}")) {
                    return Some(d);
                }
            }
            (a.len() != b.len()).then(|| format!("{at}: {} entries, want {}", a.len(), b.len()))
        }
        _ => (got != want).then(|| format!("{at}: got {}, want {}", brief(got), brief(want))),
    }
}

fn brief(value: &Value) -> String {
    let text = value.to_string();
    if text.len() > 160 {
        format!("{}...", text.chars().take(160).collect::<String>())
    } else {
        text
    }
}

/// Without the generic `description` of every error object inside `value`.
fn without_descriptions(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let strip = is_error(value);
            Value::Object(
                map.iter()
                    .filter(|(key, _)| !(strip && key.as_str() == "description"))
                    .map(|(key, inner)| (key.clone(), without_descriptions(inner)))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(without_descriptions).collect()),
        other => other.clone(),
    }
}

/// Judge the answer (`status`, `body`) of the router to `case`.
pub fn judge(case: &Case, status: u16, body: &Value) -> Option<Mismatch> {
    let fail = |what: String| {
        Some(Mismatch {
            id: case.id.clone(),
            what,
        })
    };
    if status != case.status {
        return fail(format!(
            "status {status}, want {}; body {}",
            case.status,
            brief(body)
        ));
    }
    if let Some(check) = &case.check {
        return judge_document(case, check, body);
    }
    let Some(want) = &case.response else {
        return fail("the case has neither a response nor a check".into());
    };
    if is_error(want) {
        if !is_error(body) {
            return fail(format!("not an error body: {}", brief(body)));
        }
        for key in ["code", "message", "retriable"] {
            if body.get(key) != want.get(key) {
                return fail(format!(
                    "{key}: got {}, want {}",
                    brief(body.get(key).unwrap_or(&Value::Null)),
                    brief(want.get(key).unwrap_or(&Value::Null))
                ));
            }
        }
        if let Some(Value::Object(details)) = want.get("details") {
            let got = body.get("details").and_then(Value::as_object);
            for (key, expected) in details {
                if got.and_then(|g| g.get(key)) != Some(expected) {
                    return fail(format!(
                        "details/{key}: got {}, want {}",
                        brief(got.and_then(|g| g.get(key)).unwrap_or(&Value::Null)),
                        brief(expected)
                    ));
                }
            }
        }
        return None;
    }
    first_difference(&without_descriptions(body), &without_descriptions(want), "").and_then(fail)
}

fn judge_document(case: &Case, check: &Value, body: &Value) -> Option<Mismatch> {
    let fail = |what: String| {
        Some(Mismatch {
            id: case.id.clone(),
            what,
        })
    };
    let prefix = check
        .get("openapi_prefix")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match body.get("openapi").and_then(Value::as_str) {
        Some(version) if version.starts_with(prefix) => {}
        other => {
            return fail(format!(
                "openapi {other:?}, want a version starting {prefix}"
            ));
        }
    }
    let Some(paths) = body.get("paths").and_then(Value::as_object) else {
        return fail("no paths".into());
    };
    for want in check
        .get("paths")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if !paths.contains_key(want) {
            return fail(format!("the document has no path {want}"));
        }
    }
    None
}

/// Run every case of the corpus file `corpus` against the stored chain `chain` under `vectors`, through the
/// router the server uses, and answer the number of cases and the differences. Panics (as a test does) when
/// a file cannot be read or the chain cannot be served.
pub async fn run_corpus(corpus: &str, chain: &str, vectors: &Path) -> (usize, Vec<String>) {
    let corpus = CorpusFile::load(&default_dir(), corpus).expect("the corpus file");
    let values = HarnessValues::from_meta(corpus.meta.get("harness").expect("a harness"))
        .expect("the harness values");
    let served =
        Arc::new(Served::load(vectors, chain, values).expect("the stored chain is served"));
    // the meta line names the tip the reference replayed
    assert_eq!(
        u64::from(served.committed.tip.height),
        corpus.meta["tip"].as_u64().expect("a tip height"),
        "{chain}: the served chain's height"
    );
    assert_eq!(
        heartwood_primitives::hex::encode(served.committed.tip.id.as_bytes()),
        corpus.meta["tip_id"].as_str().expect("a tip id"),
        "{chain}: the served chain's tip"
    );
    let gateway = Gateway::new(served.context().expect("a context"));
    let client: SocketAddr = ([127, 0, 0, 1], 0).into();
    let mut differences = Vec::new();
    for case in &corpus.cases {
        let mut headers = Vec::new();
        let body = match &case.request {
            Some(request) => {
                headers.push(("content-type".to_string(), "application/json".to_string()));
                request.to_string().into_bytes()
            }
            None => Vec::new(),
        };
        let request = PlainRequest {
            method: case.method.clone(),
            target: case.path.clone(),
            headers,
            body,
            client,
        };
        let response = gateway.respond(request).await;
        let answer: Value = match serde_json::from_slice(&response.body) {
            Ok(value) => value,
            Err(error) => {
                differences.push(format!("{}: the answer is not JSON ({error})", case.id));
                continue;
            }
        };
        if let Some(mismatch) = judge(case, response.status, &answer) {
            differences.push(mismatch.to_string());
        }
    }
    (corpus.cases.len(), differences)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn case(response: Value, status: u16) -> Case {
        Case {
            id: "t".into(),
            method: "POST".into(),
            path: "/api/x".into(),
            request: None,
            status,
            response: Some(response),
            check: None,
        }
    }

    #[test]
    fn an_equal_answer_passes_and_a_changed_value_names_its_place() {
        let want = json!({"a": {"b": [1, 2]}, "c": "x"});
        assert!(judge(&case(want.clone(), 200), 200, &want).is_none());
        let got = json!({"a": {"b": [1, 3]}, "c": "x"});
        let mismatch = judge(&case(want, 200), 200, &got).expect("a difference");
        assert!(mismatch.what.starts_with("/a/b/1"), "{}", mismatch.what);
    }

    #[test]
    fn an_error_may_carry_more_details_and_any_description() {
        let want = json!({"code": 1000, "message": "invalid_request", "retriable": false,
                          "details": {"refusal": "missing_field"}});
        let got = json!({"code": 1000, "message": "invalid_request", "retriable": false,
                         "description": "text", "details": {"refusal": "missing_field", "field": "x"}});
        assert!(judge(&case(want.clone(), 400), 400, &got).is_none());
        let other = json!({"code": 1000, "message": "invalid_request", "retriable": false,
                           "details": {"refusal": "bad_number"}});
        assert!(judge(&case(want, 400), 400, &other).is_some());
    }

    #[test]
    fn a_different_status_is_a_difference() {
        let want = json!({"a": 1});
        assert!(judge(&case(want.clone(), 200), 500, &want).is_some());
    }
}
