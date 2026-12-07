//! Fuzz the node API's text readers: text read as a decimal amount, a fixed-size or variable-size
//! hexadecimal value, a name and an address, the way a request field is read (`heartwood_api::text`).
//!
//! No input may panic. An accepted amount, hexadecimal value or address is written back as exactly the
//! text read (an address in lower case: an all-upper-case request is accepted and answered in lower
//! case); a refusal carries one of the specification's refusal codes and HTTP 400. This is the API's
//! layer over the primitives' readers (`amount_text` is the primitives' own target and stays as the
//! first format milestone left it).
//!
//! This is a reader target: it is built and compile-checked, and run only once it is approved
//! (`make id-fuzz TARGETS=api_amount_text`).

#![no_main]

use heartwood_api::errors::ApiError;
use heartwood_api::text;
use heartwood_primitives::Hrp;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn refusal_of(error: &ApiError) -> &str {
    assert_eq!(error.status(), 400, "a reader refusal is HTTP 400");
    error
        .details
        .get("refusal")
        .and_then(Value::as_str)
        .expect("a refusal")
}

fuzz_target!(|data: &[u8]| {
    let value = String::from_utf8_lossy(data);
    let value = value.as_ref();
    match text::parse_amount(value, "amount") {
        Ok(amount) => assert_eq!(text::amount_text(amount.units()), value),
        Err(error) => assert!(["bad_amount_text", "amount_overflow"].contains(&refusal_of(&error))),
    }
    match text::parse_fixed::<32>(value, "id") {
        Ok(bytes) => assert_eq!(text::hex_text(&bytes), value),
        Err(error) => assert!(["bad_hex", "bad_length"].contains(&refusal_of(&error))),
    }
    match text::parse_variable(value, "key") {
        Ok(bytes) => assert_eq!(text::hex_text(&bytes), value),
        Err(error) => assert_eq!(refusal_of(&error), "bad_hex"),
    }
    match text::parse_name(value, "name") {
        Ok(name) => assert_eq!(name.as_str(), value),
        Err(error) => assert_eq!(refusal_of(&error), "bad_name"),
    }
    match text::parse_address(value, Hrp::Tice, "address") {
        Ok(address) => assert_eq!(
            text::address_text(&address, Hrp::Tice),
            value.to_ascii_lowercase()
        ),
        Err(error) => assert!(
            [
                "mixed_case",
                "bad_format",
                "bad_checksum",
                "wrong_network",
                "bad_length",
                "bad_padding"
            ]
            .contains(&refusal_of(&error))
        ),
    }
});
