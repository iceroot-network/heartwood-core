//! The fee floor operation of the specification vectors (class I09).

use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::utils::fee_floor;
use serde_json::{Value, json};

use super::{Case, Outcome, Verdict, failed, number, output, refused, wide};

/// The `u128` at `key`: a decimal string, or a JSON number. A number above 64 bits is read through
/// its double, which is exact for a power of two such as the 2^127 of the overflow record; the
/// vectors write every other 128-bit value as a string.
fn big(value: &Value, key: &str) -> Outcome<u128> {
    match value.get(key) {
        Some(Value::String(_)) => wide(value, key),
        Some(Value::Number(n)) if n.is_u64() => number(value, key).map(u128::from),
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f < 2.0_f64.powi(128))
            .map(|f| f as u128)
            .ok_or_else(|| failed(format!("{key} is not an unsigned integer"))),
        _ => Err(failed(format!("no number {key}"))),
    }
}

/// `fee_floor`: the floor (0 for an operation that has none) of a transaction of `length` bytes with `signatures` signatures, a
/// surcharge of `addon_bytes` bytes, the base rate `min_fee` and the allowance per signature.
pub(super) fn fee_floor(case: &Case<'_>) -> Outcome<Verdict> {
    let input = case.input;
    let length = number(input, "length")?;
    let signatures = number(input, "signatures")?;
    let allowance = number(input, "allowance")?;
    let addon = big(input, "addon_bytes")?;
    let min_fee = wide(input, "min_fee")?;
    // a record of an operation names it; the burn and the resignation have a floor of 0
    if let Some(name) = input.get("operation").and_then(Value::as_str) {
        let kind = OperationKind::from_name(name)
            .ok_or_else(|| failed(format!("unknown operation {name}")))?;
        if fee_floor::addon_key(kind).is_none() {
            return output(json!({"units": "0", "fee": "0"}));
        }
    }
    let answer = fee_floor::fee_units(length, signatures, allowance, addon).and_then(|units| {
        let fee = fee_floor::fee_floor(length, signatures, allowance, addon, min_fee)?;
        Ok((units, fee))
    });
    match answer {
        Ok((units, fee)) => output(json!({"units": units.to_string(), "fee": fee.to_string()})),
        Err(error) => refused(error.code()),
    }
}
