//! Fuzz the node API's request reader: a body read as the relay reads it (`Fields::from_body`), its
//! shape judged against a route's table (`Fields::shape`), and the typed readers every route uses on
//! its fields (text, flag, number, list, object, paging, a partial block identifier, and the text
//! forms of hash, hexadecimal, name, amount and address).
//!
//! The first byte picks the route; the rest is the body. No step may panic, and every refusal is an
//! `invalid_request` (HTTP 400) whose `details.refusal` is a code the specification lists for the
//! reader and whose body has a code of the table of section 3. A paging window never leaves its list.
//!
//! This is a reader target: it is built and compile-checked, and run only once it is approved
//! (`make id-fuzz TARGETS=api_query_v2`).

#![no_main]

use heartwood_api::errors::{ApiError, allow_errors};
use heartwood_api::request::{Fields, PartialBlock};
use heartwood_api::routes::ROUTES;
use heartwood_api::text;
use heartwood_primitives::Hrp;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// The refusals of a value the reader judges (`api.md` sections 1 and 3, `primitives.md`).
const REFUSALS: [&str; 14] = [
    "bad_json",
    "unknown_field",
    "missing_field",
    "bad_number",
    "bad_hex",
    "bad_length",
    "bad_amount_text",
    "amount_overflow",
    "bad_name",
    "mixed_case",
    "bad_format",
    "bad_checksum",
    "wrong_network",
    "bad_padding",
];

/// A refusal of the reader is a 400 with a listed code and a refusal of the list above.
fn refused(error: &ApiError) {
    assert_eq!(error.status(), 400, "a reader refusal is HTTP 400");
    let body = error.body();
    let code = body["code"].as_u64().expect("a code");
    assert!(
        allow_errors()
            .as_array()
            .expect("a list")
            .iter()
            .any(|row| row["code"].as_u64() == Some(code)),
        "the code {code} is in the table"
    );
    let refusal = error
        .details
        .get("refusal")
        .and_then(Value::as_str)
        .expect("a refusal");
    assert!(REFUSALS.contains(&refusal), "unlisted refusal {refusal}");
}

fn check<T>(result: Result<T, ApiError>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            refused(&error);
            None
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((first, body)) = data.split_first() else {
        return;
    };
    let spec = &ROUTES[usize::from(*first) % ROUTES.len()];
    let Some(fields) = check(Fields::from_body(body)) else {
        return;
    };
    let _ = check(fields.shape(spec.allowed, spec.required));
    if let Some(paging) = check(fields.paging()) {
        for total in [0_usize, 1, 99, 100, 101, 1_000_000] {
            let (start, end) = paging.window(total);
            assert!(
                start <= end && end <= total,
                "a window stays inside its list"
            );
        }
    }
    let _ = check(PartialBlock::read(&fields, "block_identifier"));
    for name in fields.keys().map(str::to_owned).collect::<Vec<_>>() {
        if let Some(Some(value)) = check(fields.text(&name)) {
            let _ = check(text::parse_hash(value, &name));
            let _ = check(text::parse_variable(value, &name));
            let _ = check(text::parse_name(value, &name));
            let _ = check(text::parse_amount(value, &name));
            let _ = check(text::parse_address(value, Hrp::Tice, &name));
        }
        let _ = check(fields.flag(&name, false));
        let _ = check(fields.number(&name, 0, u64::MAX));
        let _ = check(fields.list(&name));
        let _ = check(fields.object(&name, spec.allowed, spec.required));
    }
});
