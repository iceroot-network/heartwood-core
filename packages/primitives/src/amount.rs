//! Amounts: a `u128` count of base units (`docs/spec/primitives.md`, "Amount").
//!
//! ROOT has 18 decimals. Every sum is computed in checked arithmetic and an overflow is the typed
//! refusal [`AmountError::Overflow`], never a wrap or a panic. A product of an amount and a
//! basis-point value is computed with a widening multiplication to 256 bits before the division,
//! so no value a decoder accepts can overflow it.

use std::fmt;

use crate::errors::AmountError;

/// The largest amount, `2^128 - 1`, has 39 decimal digits.
const MAX_DIGITS: usize = 39;

/// An amount of base units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Amount(u128);

impl Amount {
    /// Nothing.
    pub const ZERO: Amount = Amount(0);

    /// The largest amount.
    pub const MAX: Amount = Amount(u128::MAX);

    /// The amount of `units` base units.
    pub const fn new(units: u128) -> Amount {
        Amount(units)
    }

    /// The count of base units.
    pub const fn units(self) -> u128 {
        self.0
    }

    /// The 16 bytes, little-endian.
    pub const fn to_le_bytes(self) -> [u8; 16] {
        self.0.to_le_bytes()
    }

    /// The amount of 16 little-endian bytes. Every 16 bytes are an amount.
    pub const fn from_le_bytes(bytes: [u8; 16]) -> Amount {
        Amount(u128::from_le_bytes(bytes))
    }

    /// The sum, or [`AmountError::Overflow`].
    pub const fn checked_add(self, other: Amount) -> Result<Amount, AmountError> {
        match self.0.checked_add(other.0) {
            Some(sum) => Ok(Amount(sum)),
            None => Err(AmountError::Overflow),
        }
    }

    /// The difference, or `None` when `other` is larger (a shortfall is a rule's refusal, not an
    /// overflow).
    pub const fn checked_sub(self, other: Amount) -> Option<Amount> {
        match self.0.checked_sub(other.0) {
            Some(difference) => Some(Amount(difference)),
            None => None,
        }
    }

    /// `floor(self * numerator / denominator)`, the product computed in 256 bits. A zero
    /// denominator, or a quotient above 128 bits, is [`AmountError::Overflow`].
    pub fn mul_div(self, numerator: u128, denominator: u128) -> Result<Amount, AmountError> {
        if denominator == 0 {
            return Err(AmountError::Overflow);
        }
        let (high, low) = widening_mul(self.0, numerator);
        div_wide(high, low, denominator)
            .map(Amount)
            .ok_or(AmountError::Overflow)
    }

    /// `floor(self * basis_points / 10_000)`: the share of `self` that `basis_points` names.
    pub fn mul_basis_points(self, basis_points: u32) -> Result<Amount, AmountError> {
        self.mul_div(u128::from(basis_points), 10_000)
    }

    /// The amount of the decimal text `text`: ASCII digits only, no sign, no leading zero (`0`
    /// alone starts with `0`), no exponent, fraction or whitespace, at most `2^128 - 1`. The
    /// digit rules are checked over the whole string whatever its length ([`AmountError::BadText`]);
    /// a well-formed string above the maximum is [`AmountError::Overflow`] without being converted.
    pub fn parse(text: &str) -> Result<Amount, AmountError> {
        let bytes = text.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            return Err(AmountError::BadText);
        }
        if bytes.len() > 1 && bytes.first() == Some(&b'0') {
            return Err(AmountError::BadText);
        }
        if bytes.len() > MAX_DIGITS {
            return Err(AmountError::Overflow);
        }
        let mut value: u128 = 0;
        for &digit in bytes {
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(u128::from(digit - b'0')))
                .ok_or(AmountError::Overflow)?;
        }
        Ok(Amount(value))
    }
}

impl fmt::Display for Amount {
    /// The decimal text of the amount.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// The 256-bit product of two 128-bit numbers as `(high, low)`.
fn widening_mul(a: u128, b: u128) -> (u128, u128) {
    const MASK: u128 = u64::MAX as u128;
    let (a_low, a_high) = (a & MASK, a >> 64);
    let (b_low, b_high) = (b & MASK, b >> 64);
    // Each partial product is below 2^128, and the sums below stay inside u128 because
    // (2^64 - 1)^2 + 2 * (2^64 - 1) = 2^128 - 1.
    let low_low = a_low * b_low;
    let low_high = a_low * b_high;
    let high_low = a_high * b_low;
    let high_high = a_high * b_high;
    let middle = (low_low >> 64) + (low_high & MASK) + (high_low & MASK);
    let low = (low_low & MASK) | (middle << 64);
    let high = high_high + (low_high >> 64) + (high_low >> 64) + (middle >> 64);
    (high, low)
}

/// `floor((high * 2^128 + low) / divisor)` when it fits in 128 bits, else `None`. The divisor is
/// not zero.
fn div_wide(high: u128, low: u128, divisor: u128) -> Option<u128> {
    if high >= divisor {
        return None;
    }
    // Binary long division of the 256-bit number: the remainder stays below the divisor, so the
    // shift below can lose a bit only when the divisor has its top bit set, which `carry` tracks.
    let mut remainder = high;
    let mut quotient: u128 = 0;
    for bit in (0..128).rev() {
        let carry = remainder >> 127;
        remainder = (remainder << 1) | ((low >> bit) & 1);
        quotient <<= 1;
        if carry == 1 || remainder >= divisor {
            remainder = remainder.wrapping_sub(divisor);
            quotient |= 1;
        }
    }
    Some(quotient)
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;
    use proptest::prelude::*;

    fn big(v: u128) -> BigUint {
        BigUint::from(v)
    }

    #[test]
    fn the_text_rules_of_the_specification() {
        let accepted = [
            ("0", 0u128),
            ("1", 1),
            ("1000000000000000000", 10u128.pow(18)),
            ("340282366920938463463374607431768211455", u128::MAX),
        ];
        for (text, value) in accepted {
            assert_eq!(Amount::parse(text), Ok(Amount::new(value)), "{text}");
            assert_eq!(Amount::new(value).to_string(), text);
        }
        for text in ["340282366920938463463374607431768211456", &"9".repeat(5000)] {
            assert_eq!(Amount::parse(text), Err(AmountError::Overflow));
        }
        let long_zero = format!("0{}", "9".repeat(4999));
        for text in [
            "01",
            "-1",
            "1e3",
            "+1",
            "",
            " 1",
            "1 ",
            "1.0",
            ".5",
            "0x10",
            "00",
            "1_000",
            "1,000",
            "\u{ff11}\u{ff12}",
            "1\n",
            &long_zero,
        ] {
            assert_eq!(Amount::parse(text), Err(AmountError::BadText), "{text:?}");
        }
    }

    #[test]
    fn sums_are_checked() {
        assert_eq!(
            Amount::MAX.checked_add(Amount::new(1)),
            Err(AmountError::Overflow)
        );
        assert_eq!(
            Amount::new(1).checked_add(Amount::new(2)),
            Ok(Amount::new(3))
        );
        assert_eq!(Amount::new(1).checked_sub(Amount::new(2)), None);
        assert_eq!(
            Amount::new(2).checked_sub(Amount::new(2)),
            Some(Amount::ZERO)
        );
    }

    #[test]
    fn basis_points_use_the_widening_product() {
        // The product of the largest amount and 10,000 does not fit in 128 bits.
        assert_eq!(Amount::MAX.mul_basis_points(10_000), Ok(Amount::MAX));
        assert_eq!(
            Amount::MAX.mul_basis_points(5_000),
            Ok(Amount::new(u128::MAX / 2))
        );
        assert_eq!(Amount::new(99).mul_basis_points(100), Ok(Amount::new(0)));
        assert_eq!(Amount::new(10_000).mul_basis_points(1), Ok(Amount::new(1)));
        // Above 100 percent the share can exceed the maximum: a typed refusal.
        assert_eq!(
            Amount::MAX.mul_basis_points(10_001),
            Err(AmountError::Overflow)
        );
        assert_eq!(Amount::new(1).mul_div(1, 0), Err(AmountError::Overflow));
    }

    #[test]
    fn the_le_bytes_round_trip() {
        for value in [0u128, 1, 255, 256, u128::MAX, 10u128.pow(26)] {
            let amount = Amount::new(value);
            assert_eq!(Amount::from_le_bytes(amount.to_le_bytes()), amount);
        }
        assert_eq!(Amount::new(1).to_le_bytes()[0], 1);
    }

    proptest! {
        #[test]
        fn mul_div_equals_big_integer_arithmetic(a: u128, n: u128, d in 1u128..) {
            let expected = big(a) * big(n) / big(d);
            let got = Amount::new(a).mul_div(n, d);
            if expected <= big(u128::MAX) {
                prop_assert_eq!(got.map(|x| big(x.units())), Ok(expected));
            } else {
                prop_assert_eq!(got, Err(AmountError::Overflow));
            }
        }

        #[test]
        fn the_text_round_trips(value: u128) {
            let text = Amount::new(value).to_string();
            prop_assert_eq!(Amount::parse(&text), Ok(Amount::new(value)));
        }
    }
}
