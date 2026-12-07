//! sign-fixtures: deterministic ML-DSA-65 signing for the specification vectors.
//!
//! ```text
//! sign-fixtures sign <requests.json> <fixture.json>   sign every request, check it with both
//!                                                      verifiers, write the fixture
//! sign-fixtures verify <fixture.json>...               check every signature of fixtures under the
//!                                                      key the fixture lists for its seed
//! ```
//!
//! Requests (`heartwood-sign-requests/1`): `seeds` maps a label to a 32-byte seed in hex;
//! `requests` lists `{seed, message}` (label, message in hex). Every message is signed in pure
//! mode with an empty context. Fixture (`heartwood-sign-fixture/1`): `keys` maps each label that
//! is used to its public key; `signatures` lists `{seed, message, signature}` sorted by seed label
//! and message. The seeds are not written. The output is the same bytes on every run.
//!
//! Every signature is checked by the authoritative verifier and by the cross-check before it is
//! written, and every public key is derived by both libraries and compared. The tool has no way
//! to make a signature that does not verify. `verify` re-checks the signatures only: the seeds are
//! not in a fixture, so a key can be derived again by `sign` alone.

use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

use heartwood_primitives::hex;
use heartwood_primitives::mldsa::{
    MlDsaSeed, PUBLIC_KEY_LEN, SIGNATURE_LEN, public_key_by_cross_check, sign_deterministic,
    verify_recorded,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const REQUESTS: &str = "heartwood-sign-requests/1";
const FIXTURE: &str = "heartwood-sign-fixture/1";

type Res<T> = Result<T, String>;

fn seed_of(text: &str) -> Res<MlDsaSeed> {
    let bytes =
        hex::decode_array::<32>(text).map_err(|_| "a seed is not 32 bytes of hex".to_string())?;
    Ok(MlDsaSeed::from_bytes(Zeroizing::new(bytes)))
}

fn key_bytes(seed: &MlDsaSeed) -> Res<[u8; PUBLIC_KEY_LEN]> {
    let key = seed.public_key();
    let other = public_key_by_cross_check(seed).ok_or("the cross-check made no key")?;
    if key.as_bytes() != other.as_bytes() {
        return Err("the two libraries derive different keys from one seed".into());
    }
    <[u8; PUBLIC_KEY_LEN]>::try_from(key.as_bytes()).map_err(|_| "key length".to_string())
}

fn both_accept(key: &[u8; PUBLIC_KEY_LEN], message: &[u8], sig: &[u8]) -> bool {
    let Ok(sig) = <&[u8; SIGNATURE_LEN]>::try_from(sig) else {
        return false;
    };
    let v = verify_recorded(key, message, sig);
    v.authoritative && v.cross_check == Some(true)
}

fn text<'a>(v: &'a Value, name: &str) -> Res<&'a str> {
    v.get(name)
        .and_then(Value::as_str)
        .ok_or(format!("missing text field {name}"))
}

fn sign(requests: &str, out: &str) -> Res<()> {
    let doc: Value = serde_json::from_str(
        &std::fs::read_to_string(requests).map_err(|e| format!("{requests}: {e}"))?,
    )
    .map_err(|e| format!("{requests}: {e}"))?;
    if text(&doc, "format")? != REQUESTS {
        return Err(format!("{requests}: not a {REQUESTS} file"));
    }
    let seeds = doc
        .get("seeds")
        .and_then(Value::as_object)
        .ok_or("no seeds")?;
    let list = doc
        .get("requests")
        .and_then(Value::as_array)
        .ok_or("no requests")?;
    let mut seen = BTreeSet::new();
    let mut keys: BTreeMap<String, String> = BTreeMap::new();
    let mut sigs: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut loaded: BTreeMap<String, (MlDsaSeed, [u8; PUBLIC_KEY_LEN])> = BTreeMap::new();
    for (label, value) in seeds {
        let seed = seed_of(value.as_str().ok_or("a seed is not text")?)?;
        let key = key_bytes(&seed)?;
        loaded.insert(label.clone(), (seed, key));
    }
    // Every seed that is named gets its public key in the fixture, used or not.
    for (label, (_, key)) in &loaded {
        keys.insert(label.clone(), hex::encode(key));
    }
    for req in list {
        let label = text(req, "seed")?.to_string();
        let message = text(req, "message")?.to_string();
        if !seen.insert((label.clone(), message.clone())) {
            continue;
        }
        let (seed, key) = loaded
            .get(&label)
            .ok_or(format!("request for unknown seed {label}"))?;
        let bytes = hex::decode(&message).map_err(|_| "a message is not hex".to_string())?;
        let sig =
            sign_deterministic(seed, &[], &bytes).map_err(|e| format!("signing failed: {e:?}"))?;
        if !both_accept(key, &bytes, sig.as_bytes()) {
            return Err(format!(
                "a signature of {label} is not accepted by both verifiers"
            ));
        }
        sigs.insert((label, message), hex::encode(sig.as_bytes()));
    }
    let signatures: Vec<Value> = sigs
        .into_iter()
        .map(|((seed, message), signature)| json!({"seed": seed, "message": message, "signature": signature}))
        .collect();
    let fixture = json!({
        "format": FIXTURE, "scheme": "ML-DSA-65", "context": "", "signing": "deterministic (FIPS 204, rnd = 0)",
        "keys": keys, "signatures": signatures,
    });
    let mut body = serde_json::to_string_pretty(&fixture).map_err(|e| e.to_string())?;
    body.push('\n');
    std::fs::write(out, body).map_err(|e| format!("{out}: {e}"))?;
    println!(
        "sign-fixtures: {} keys, {} signatures, all accepted by both verifiers: {out}",
        keys.len(),
        signatures.len()
    );
    Ok(())
}

fn verify(path: &str) -> Res<()> {
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?)
            .map_err(|e| format!("{path}: {e}"))?;
    if text(&doc, "format")? != FIXTURE {
        return Err(format!("{path}: not a {FIXTURE} file"));
    }
    let keys = doc
        .get("keys")
        .and_then(Value::as_object)
        .ok_or("no keys")?;
    let sigs = doc
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or("no signatures")?;
    let mut table: BTreeMap<&str, [u8; PUBLIC_KEY_LEN]> = BTreeMap::new();
    for (label, key) in keys {
        let key = hex::decode_array::<PUBLIC_KEY_LEN>(key.as_str().ok_or("a key is not text")?)
            .map_err(|_| format!("key {label} is not {PUBLIC_KEY_LEN} bytes"))?;
        table.insert(label, key);
    }
    for s in sigs {
        let label = text(s, "seed")?;
        let key = table
            .get(label)
            .ok_or(format!("signature for unknown key {label}"))?;
        let message =
            hex::decode(text(s, "message")?).map_err(|_| "a message is not hex".to_string())?;
        let sig =
            hex::decode(text(s, "signature")?).map_err(|_| "a signature is not hex".to_string())?;
        if !both_accept(key, &message, &sig) {
            return Err(format!(
                "{path}: a signature of {label} is not accepted by both verifiers"
            ));
        }
    }
    println!(
        "sign-fixtures: {path}: {} keys, {} signatures, all accepted by both verifiers",
        table.len(),
        sigs.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["sign", requests, out] => sign(requests, out),
        ["verify", paths @ ..] if !paths.is_empty() => paths.iter().try_for_each(|p| verify(p)),
        _ => Err(
            "usage: sign-fixtures sign <requests.json> <fixture.json> | verify <fixture.json>..."
                .into(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sign-fixtures: {e}");
            ExitCode::FAILURE
        }
    }
}
