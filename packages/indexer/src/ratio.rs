//! Exact floors of sums of fractions (`indexer.md` sections 6.4 and 6.7: "all divisions are exact
//! rational arithmetic until a stated floor").
//!
//! A voter's expected share is `⌊ owed × (1 / R) × Σ_r w_r / W_r ⌋`, a sum of up to thousands of
//! fractions whose denominators `W_r` are all different. [`Share`] adds the terms one by one in a
//! fixed-point form that is exact for the whole part, and says when the floor is not decided by it
//! (the true sum is closer to the next whole number than the rounding of the terms can tell);
//! [`exact_floor`] then decides it with integers of any size. The first path costs a 256-bit
//! multiplication per term; the second is reached only for sums within `2^-100` of a whole
//! number, which are in practice the sums that are exactly whole.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use heartwood_primitives::Amount;

/// A value that does not fit the 128 bits of an amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overflow;

/// `2^127`, the unit of the fixed-point fraction.
const UNIT: u128 = 1 << 127;

/// `⌊ a × b / c ⌋` and `a × b mod c`; the quotient must fit 128 bits and `c` must not be 0.
pub fn mul_div_rem(a: u128, b: u128, c: u128) -> Result<(u128, u128), Overflow> {
    let quotient = Amount::new(a).mul_div(b, c).map_err(|_| Overflow)?.units();
    // The remainder is below `c`, so it is the product minus the quotient times `c` modulo 2^128.
    let remainder = a.wrapping_mul(b).wrapping_sub(quotient.wrapping_mul(c));
    Ok((quotient, remainder))
}

/// A sum of fractions `owed × w / W`, kept as a whole part and a fixed-point fraction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Share {
    whole: u128,
    /// In units of `2^-127`, below `2^127`.
    fixed: u128,
    /// The terms with a fraction: each rounded down by less than one unit of `fixed`.
    inexact: u64,
}

impl Share {
    /// Add `⌊ a × b / c ⌋` and the fraction left over; `b ≤ c` keeps the quotient within 128 bits.
    pub fn add(&mut self, a: u128, b: u128, c: u128) -> Result<(), Overflow> {
        let (quotient, remainder) = mul_div_rem(a, b, c)?;
        self.whole = self.whole.checked_add(quotient).ok_or(Overflow)?;
        if remainder > 0 {
            // remainder < c, so remainder × 2^127 / c < 2^127
            let part = Amount::new(remainder)
                .mul_div(UNIT, c)
                .map_err(|_| Overflow)?
                .units();
            self.fixed = self.fixed.checked_add(part).ok_or(Overflow)?;
            if self.fixed >= UNIT {
                self.fixed = self.fixed.wrapping_sub(UNIT);
                self.whole = self.whole.checked_add(1).ok_or(Overflow)?;
            }
            self.inexact = self.inexact.saturating_add(1);
        }
        Ok(())
    }

    /// The floor of the sum when the fixed-point form decides it, none when it does not.
    pub fn floor(&self) -> Option<u128> {
        // The true fraction is at least `fixed` and below `fixed + inexact` (units of 2^-127).
        let bound = self.fixed.checked_add(u128::from(self.inexact))?;
        (bound <= UNIT).then_some(self.whole)
    }
}

/// An unsigned integer of any size: little-endian limbs of 64 bits, no zero limb at the top.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Big(Vec<u64>);

impl Big {
    fn from_u128(value: u128) -> Big {
        let mut big = Big(vec![low(value), high(value)]);
        big.trim();
        big
    }

    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn mul(&self, factor: u128) -> Big {
        let mut out = Vec::with_capacity(self.0.len().saturating_add(2));
        let mut carry: u128 = 0;
        // (limb × factor) is split in two so that no product exceeds 128 bits.
        for &limb in &self.0 {
            let lo = u128::from(limb).wrapping_mul(u128::from(low(factor)));
            let sum = lo.wrapping_add(carry);
            out.push(low(sum));
            carry = high_part(sum);
        }
        out.push(low(carry));
        out.push(high(carry));
        let mut product = Big(out);
        product.trim();
        let upper = u128::from(high(factor));
        if upper > 0 {
            let mut shifted = Big(vec![0]);
            shifted.0.extend(self.mul_small(upper).0);
            shifted.trim();
            return product.add(&shifted);
        }
        product
    }

    /// `self × factor` for a factor that fits one limb.
    fn mul_small(&self, factor: u128) -> Big {
        let mut out = Vec::with_capacity(self.0.len().saturating_add(2));
        let mut carry: u128 = 0;
        for &limb in &self.0 {
            let product = u128::from(limb).wrapping_mul(factor).wrapping_add(carry);
            out.push(low(product));
            carry = high_part(product);
        }
        out.push(low(carry));
        out.push(high(carry));
        let mut product = Big(out);
        product.trim();
        product
    }

    fn add(&self, other: &Big) -> Big {
        let (long, short) = if self.0.len() >= other.0.len() {
            (&self.0, &other.0)
        } else {
            (&other.0, &self.0)
        };
        let mut out = Vec::with_capacity(long.len().saturating_add(1));
        let mut carry = 0_u64;
        for (at, &limb) in long.iter().enumerate() {
            let (first, c1) = limb.overflowing_add(short.get(at).copied().unwrap_or(0));
            let (second, c2) = first.overflowing_add(carry);
            out.push(second);
            carry = u64::from(c1) | u64::from(c2);
        }
        out.push(carry);
        let mut sum = Big(out);
        sum.trim();
        sum
    }

    /// `self − other`, for `self ≥ other`.
    fn sub(&self, other: &Big) -> Big {
        let mut out = Vec::with_capacity(self.0.len());
        let mut borrow = 0_u64;
        for (at, &limb) in self.0.iter().enumerate() {
            let (first, b1) = limb.overflowing_sub(other.0.get(at).copied().unwrap_or(0));
            let (second, b2) = first.overflowing_sub(borrow);
            out.push(second);
            borrow = u64::from(b1) | u64::from(b2);
        }
        let mut difference = Big(out);
        difference.trim();
        difference
    }

    fn compare(&self, other: &Big) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }
}

fn low(value: u128) -> u64 {
    u64::try_from(value & u128::from(u64::MAX)).unwrap_or(0)
}

fn high(value: u128) -> u64 {
    u64::try_from(value >> 64).unwrap_or(0)
}

fn high_part(value: u128) -> u128 {
    value >> 64
}

/// The floor of `Σ numerator / denominator`, exactly. Every denominator is above 0; a numerator
/// may be any size. Terms with one denominator are summed first, so the cost depends on the number
/// of different denominators.
pub fn exact_floor(terms: &[(u128, u128)]) -> Result<u128, Overflow> {
    let mut whole: u128 = 0;
    let mut by_denominator: BTreeMap<u128, u128> = BTreeMap::new();
    for &(numerator, denominator) in terms {
        if denominator == 0 {
            return Err(Overflow);
        }
        whole = whole
            .checked_add(numerator.checked_div(denominator).ok_or(Overflow)?)
            .ok_or(Overflow)?;
        let rest = numerator.checked_rem(denominator).ok_or(Overflow)?;
        if rest > 0 {
            let held = by_denominator.entry(denominator).or_default();
            // both are below the denominator
            let (sum, carry) = match held.checked_add(rest) {
                Some(sum) if sum < denominator => (sum, false),
                Some(sum) => (sum.wrapping_sub(denominator), true),
                None => (held.wrapping_add(rest).wrapping_sub(denominator), true),
            };
            *held = sum;
            if carry {
                whole = whole.checked_add(1).ok_or(Overflow)?;
            }
        }
    }
    // a denominator whose remainders added up to a whole number leaves nothing
    let parts: Vec<(u128, u128)> = by_denominator
        .into_iter()
        .filter(|(_, rest)| *rest > 0)
        .map(|(denominator, rest)| (rest, denominator))
        .collect();
    if parts.len() < 2 {
        return Ok(whole);
    }
    // The sum as one fraction N / P, one term at a time: N / P + r / d = (N × d + r × P) / (P × d).
    let mut product = Big::from_u128(1);
    let mut numerator = Big::default();
    for &(rest, denominator) in &parts {
        numerator = numerator.mul(denominator).add(&product.mul(rest));
        product = product.mul(denominator);
    }
    let mut extra: u128 = 0;
    while numerator.compare(&product) != Ordering::Less {
        numerator = numerator.sub(&product);
        extra = extra.checked_add(1).ok_or(Overflow)?;
    }
    whole.checked_add(extra).ok_or(Overflow)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::unwrap_used)]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn wide(&mut self, bits: u32) -> u128 {
            let raw = (u128::from(self.next()) << 64) | u128::from(self.next());
            if bits >= 128 {
                raw
            } else {
                raw & ((1_u128 << bits) - 1)
            }
        }
    }

    /// `⌊ Σ a_i b_i / c_i ⌋` with big integers (the common denominator is the product).
    fn reference(terms: &[(u128, u128, u128)]) -> BigUint {
        let product: BigUint = terms.iter().map(|t| BigUint::from(t.2)).product();
        let mut numerator = BigUint::from(0_u8);
        for (at, &(a, b, _)) in terms.iter().enumerate() {
            let mut part = BigUint::from(a) * BigUint::from(b);
            for (other, t) in terms.iter().enumerate() {
                if other != at {
                    part *= BigUint::from(t.2);
                }
            }
            numerator += part;
        }
        numerator / product
    }

    fn decided(terms: &[(u128, u128, u128)]) -> Option<u128> {
        let mut share = Share::default();
        for &(a, b, c) in terms {
            share.add(a, b, c).unwrap();
        }
        share.floor()
    }

    fn exact(terms: &[(u128, u128, u128)]) -> u128 {
        let mut pairs = Vec::new();
        let mut whole = 0_u128;
        for &(a, b, c) in terms {
            let (q, r) = mul_div_rem(a, b, c).unwrap();
            whole += q;
            pairs.push((r, c));
        }
        whole + exact_floor(&pairs).unwrap()
    }

    #[test]
    fn the_remainder_of_a_product_is_the_one_of_big_integers() {
        let mut rng = Rng(7);
        for _ in 0..2000 {
            let a = rng.wide(100);
            let c = rng.wide(90).max(1);
            let b = rng.wide(90) % c;
            let (q, r) = mul_div_rem(a, b, c).unwrap();
            let product = BigUint::from(a) * BigUint::from(b);
            assert_eq!(BigUint::from(q), &product / BigUint::from(c));
            assert_eq!(BigUint::from(r), &product % BigUint::from(c));
        }
    }

    #[test]
    fn both_paths_equal_big_integer_arithmetic_on_random_sums() {
        let mut rng = Rng(11);
        for round in 0..300 {
            let count = 1 + (rng.next() % 12) as usize;
            let terms: Vec<(u128, u128, u128)> = (0..count)
                .map(|_| {
                    let c = rng.wide(80).max(2);
                    let a = rng.wide(90);
                    let b = rng.wide(80) % (c + 1);
                    (a, b, c)
                })
                .collect();
            let want = reference(&terms);
            assert_eq!(BigUint::from(exact(&terms)), want, "exact, round {round}");
            if let Some(floor) = decided(&terms) {
                assert_eq!(BigUint::from(floor), want, "fixed, round {round}");
            }
        }
    }

    #[test]
    fn a_sum_that_is_exactly_whole_goes_to_the_exact_path_and_is_right() {
        // 1/3 + 2/3 = 1 exactly
        let terms = [(1_u128, 1_u128, 3_u128), (1, 2, 3)];
        assert_eq!(decided(&terms), None);
        assert_eq!(exact(&terms), 1);
        // 1/2 + 1/3 + 1/6 = 1, three different denominators
        let terms = [(1_u128, 1_u128, 2_u128), (1, 1, 3), (1, 1, 6)];
        assert_eq!(exact(&terms), 1);
        // 1/2 + 1/3 + 1/7 < 1 (41/42), and with 1/6 more it is above
        let below = [(1_u128, 1_u128, 2_u128), (1, 1, 3), (1, 1, 7)];
        assert_eq!(exact(&below), 0);
        let above = [(1_u128, 1_u128, 2_u128), (1, 1, 3), (1, 1, 7), (1, 1, 6)];
        assert_eq!(exact(&above), 1);
    }

    #[test]
    fn a_whole_share_has_no_fraction() {
        // a voter that holds all the weight at every snapshot
        let mut share = Share::default();
        for weight in [5_u128, 7, 1_000_003] {
            share.add(1_000, weight, weight).unwrap();
        }
        assert_eq!(share.floor(), Some(3_000));
    }

    #[test]
    fn the_exact_floor_groups_by_denominator_and_adds_whole_numerators() {
        assert_eq!(exact_floor(&[(7, 2), (7, 2)]).unwrap(), 7);
        assert_eq!(exact_floor(&[(1, 3), (1, 3), (1, 3)]).unwrap(), 1);
        assert_eq!(exact_floor(&[(5, 2), (4, 3)]).unwrap(), 3);
        assert_eq!(exact_floor(&[]).unwrap(), 0);
        // remainders that cancel within one denominator do not join the product of the others
        assert_eq!(
            exact_floor(&[(1, 3), (2, 3), (1, 5), (3, 7), (4, 7), (1, 11)]).unwrap(),
            2
        );
        assert_eq!(exact_floor(&[(1, 0)]), Err(Overflow));
    }

    #[test]
    fn big_arithmetic_equals_num_bigint() {
        let mut rng = Rng(3);
        for _ in 0..300 {
            let (a, b, c) = (rng.wide(128), rng.wide(128), rng.wide(128));
            let big = Big::from_u128(a).mul(b).add(&Big::from_u128(c));
            let want = BigUint::from(a) * BigUint::from(b) + BigUint::from(c);
            let mut bytes = Vec::new();
            for limb in &big.0 {
                bytes.extend_from_slice(&limb.to_le_bytes());
            }
            assert_eq!(BigUint::from_bytes_le(&bytes), want);
            let back = big.sub(&Big::from_u128(c));
            let mut bytes = Vec::new();
            for limb in &back.0 {
                bytes.extend_from_slice(&limb.to_le_bytes());
            }
            assert_eq!(
                BigUint::from_bytes_le(&bytes),
                BigUint::from(a) * BigUint::from(b)
            );
        }
    }
}
