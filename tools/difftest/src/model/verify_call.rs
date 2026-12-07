//! The answer to the model's `verify` call: the production verifier judging one signature.
//!
//! A driver request with `"signatures": "verified"` replays the stored bytes of a chain another tool
//! signed and sends each signature its provider does not hold to the caller on the pipe, as
//! `{"call": "verify", "args": {"key": hex, "message": hex, "signature": hex}}`. The caller answers
//! `{"ok": bool}` with this function, which runs the production verifier (`heartwood-primitives`'
//! ML-DSA-65 `verify`, the one every node judges a transaction's witness with) after its self-test.
//! Nothing is signed or altered here: a signature is only judged.

use std::sync::OnceLock;

use heartwood_primitives::mldsa::{
    AfterAccept, CrossCheckPolicy, InputKind, Sampling, selftest, verify,
};
use heartwood_primitives::{AnyPublicKey, AnySignature, SchemeId, hex};
use serde_json::{Value, json};

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

fn ready() -> Result<(), String> {
    static DONE: OnceLock<Result<(), String>> = OnceLock::new();
    DONE.get_or_init(|| {
        selftest::run()
            .map(|_| ())
            .map_err(|e| format!("the verifier's self-test failed: {e:?}"))
    })
    .clone()
}

fn member(args: &Value, name: &str) -> Result<Vec<u8>, String> {
    let text = args[name]
        .as_str()
        .ok_or_else(|| format!("a verify call with no {name}"))?;
    hex::decode(text).map_err(|_| format!("the {name} of a verify call is not hexadecimal"))
}

/// `{"ok": true}` when the production verifier accepts the signature of the call's `args` over its
/// message for its key, `{"ok": false}` when it does not (a key or a signature of the wrong shape
/// included). A call that is not well formed is an error of the harness.
pub fn answer_verify(args: &Value) -> Result<Value, String> {
    let (key, message, signature) = (
        member(args, "key")?,
        member(args, "message")?,
        member(args, "signature")?,
    );
    ready()?;
    let ok = match (
        AnyPublicKey::from_bytes(SchemeId::MlDsa65, &key),
        AnySignature::from_bytes(SchemeId::MlDsa65, &signature),
    ) {
        (Ok(key), Ok(signature)) => {
            verify(&POLICY, InputKind::Transaction, &key, &message, &signature)
        }
        _ => false,
    };
    Ok(json!({ "ok": ok }))
}
