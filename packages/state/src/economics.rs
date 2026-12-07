//! The economic results of a block (`docs/spec/economics.md`): the reward's donations, the burned
//! part of each fee, the producer's payout and the hash the header carries.
//!
//! Group ID2-B. `burned(tx) = floor(fee × feeBasisPoints / 10,000)` is computed per transaction
//! and the terms are summed (flooring the total instead is wrong); each donation is
//! `floor(reward × basis_points / 10,000)`; `forger_payout = reward − Σ donations + total_fee −
//! burned_fees`. Everything is checked `u128` with 256-bit products. The hash itself
//! (`economics_hash`) is in `heartwood_crypto::blocks::economics`.
use heartwood_crypto::Params;
use heartwood_crypto::blocks::economics::{
    EconomicResults, block_figures, burned_part as burned, withhold_split,
};
use heartwood_primitives::{Address, Amount};

use crate::errors::StateError;

/// A fee or a reward share is a number of basis points out of this many.
const BASIS_POINT_SCALE: u16 = 10_000;

/// The donation count byte of the economic-results hash holds at most this many entries.
const MAX_DONATIONS: usize = 255;

/// The milestone values the economics read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EconomicsRules {
    /// `feeBasisPoints`: the burned share of a fee, 9,000 (90 %).
    pub fee_basis_points: u16,
    /// `donations`: `(address, basis_points)` in strictly ascending bytewise order of the address.
    pub donations: Vec<(Address, u16)>,
}

impl EconomicsRules {
    /// The rules for a fee burn of `fee_basis_points` and these donations. The list must hold what
    /// the milestone loader guarantees (`config.md`): at most 255 entries, strictly ascending by
    /// address bytes (so no address repeats), the basis points adding up to at most 10,000, and a
    /// fee burn of at most 10,000. Anything else is an invariant error: a milestone that the loader
    /// accepted cannot produce it.
    pub fn new(
        fee_basis_points: u16,
        donations: Vec<(Address, u16)>,
    ) -> Result<EconomicsRules, StateError> {
        if fee_basis_points > BASIS_POINT_SCALE {
            return Err(StateError::Invariant("feeBasisPoints is above 10,000"));
        }
        if donations.len() > MAX_DONATIONS {
            return Err(StateError::Invariant("more than 255 donations"));
        }
        if !donations
            .iter()
            .zip(donations.iter().skip(1))
            .all(|(a, b)| a.0 < b.0)
        {
            return Err(StateError::Invariant(
                "the donations are not in strictly ascending order of address",
            ));
        }
        let mut total: u32 = 0;
        for (_, basis_points) in &donations {
            total = total
                .checked_add(u32::from(*basis_points))
                .ok_or(StateError::Invariant("the donations overflow"))?;
        }
        if total > u32::from(BASIS_POINT_SCALE) {
            return Err(StateError::Invariant("the donations add up to over 10,000"));
        }
        Ok(EconomicsRules {
            fee_basis_points,
            donations,
        })
    }

    /// The rules of the milestone `params`. A milestone that sets no `donations` pays none, and
    /// one that sets no `feeBasisPoints` burns nothing, as the fee burn and the donations of
    /// `heartwood-crypto` read them.
    pub fn from_params(params: &Params) -> Result<EconomicsRules, StateError> {
        let donations = params
            .donations
            .iter()
            .flatten()
            .map(|donation| (Address::from_bytes(donation.address), donation.basis_points))
            .collect();
        EconomicsRules::new(params.fee_basis_points.unwrap_or(0), donations)
    }
}

/// What a block pays out, derived from its reward, its fees and the milestone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockEconomics {
    /// The block's `reward`, donations included.
    pub reward: Amount,
    /// The sum of the transactions' fees.
    pub total_fee: Amount,
    /// The sum of the burned part of each fee.
    pub burned_fees: Amount,
    /// Each donation payout in the order of the milestone's list (zero amounts included).
    pub donations: Vec<(Address, Amount)>,
    /// The validator account credited.
    pub producer: Address,
    /// `reward − Σ donations + total_fee − burned_fees`, credited to the producer; for a withheld
    /// block `total_fee − burned_fees`.
    pub forger_payout: Amount,
    /// The producer's share of the reward burned instead of credited: `reward − Σ donations` for a
    /// withheld block (`docs/finality.md` 9.3), 0 for every other block. Not a field of the hash.
    pub withheld: Amount,
}

impl BlockEconomics {
    /// The economics of the same block when its producer's rewards are withheld: the donations and
    /// the fees are paid as before, the producer's share of the reward moves from the payout to
    /// `withheld`.
    pub fn withhold(self) -> Result<BlockEconomics, StateError> {
        let (forger_payout, share) = withhold_split(
            self.donations.iter().map(|(_, amount)| amount.units()),
            self.reward.units(),
            self.forger_payout.units(),
        )?;
        Ok(BlockEconomics {
            forger_payout: Amount::new(forger_payout),
            withheld: Amount::new(share),
            ..self
        })
    }
}

impl BlockEconomics {
    /// The sum of the donation payouts (checked).
    pub fn donated(&self) -> Result<Amount, StateError> {
        self.donations
            .iter()
            .try_fold(Amount::ZERO, |sum, (_, amount)| {
                Ok(sum.checked_add(*amount)?)
            })
    }

    /// The figures of the header's economics hash.
    pub fn results(&self) -> EconomicResults {
        EconomicResults {
            burned_fees: self.burned_fees.units(),
            donations: self
                .donations
                .iter()
                .map(|(address, amount)| (*address.as_bytes(), amount.units()))
                .collect(),
            producer: *self.producer.as_bytes(),
            forger_payout: self.forger_payout.units(),
        }
    }
}

/// The burned part of one fee: `floor(fee × fee_basis_points / 10,000)`, the product in 256 bits.
/// A fee burn above 10,000 basis points would burn more than the fee; the loader refuses it, so
/// it is an invariant error here (a corrupt milestone stops the node, it does not refuse a block).
pub fn burned_part(fee: Amount, fee_basis_points: u16) -> Result<Amount, StateError> {
    if fee_basis_points > BASIS_POINT_SCALE {
        return Err(StateError::Invariant("feeBasisPoints is above 10,000"));
    }
    Ok(Amount::new(burned(fee.units(), fee_basis_points)?))
}

/// The economics of a block with `reward`, whose transactions' fees are `fees` (the burned part is
/// taken from each fee on its own), produced by `producer`:
///
/// - `total_fee` is the checked sum of `fees`;
/// - `burned_fees` is the sum of `burned_part` of each fee (not the part of the total);
/// - each donation is `floor(reward × basis_points / 10,000)`, every list entry included, zero
///   amounts too, in the list's order;
/// - `forger_payout = reward − Σ donations + total_fee − burned_fees`.
///
/// Every sum is checked: past 128 bits is `amount_overflow`. For the rule sets a loaded milestone
/// gives (donations adding up to at most 10,000 basis points, a fee burn of at most 10,000) the
/// payout is made as `(reward − Σ donations) + (total_fee − burned_fees)`, which equals the rule's
/// value whenever that fits and cannot overflow on the way to it. A hand-built set that breaks
/// those bounds, with donations above the reward, is `amount_overflow` even when the fees would
/// cover the shortfall; the reference accepts that case, a loaded milestone cannot reach it.
pub fn block_economics(
    rules: &EconomicsRules,
    producer: Address,
    reward: Amount,
    fees: &[Amount],
) -> Result<BlockEconomics, StateError> {
    // The figures are `heartwood_crypto::blocks::block_figures`, the same function the forger
    // makes a block's figures with. A fee burn above 10,000 is refused as an invariant only
    // when there is a fee to burn.
    if !fees.is_empty() && rules.fee_basis_points > BASIS_POINT_SCALE {
        return Err(StateError::Invariant("feeBasisPoints is above 10,000"));
    }
    let fees: Vec<u128> = fees.iter().map(|fee| fee.units()).collect();
    let figures = block_figures(
        rules.fee_basis_points,
        rules
            .donations
            .iter()
            .map(|(address, basis_points)| (*address.as_bytes(), *basis_points)),
        *producer.as_bytes(),
        reward.units(),
        &fees,
    )?;
    Ok(BlockEconomics {
        reward,
        total_fee: Amount::new(figures.total_fee),
        burned_fees: Amount::new(figures.results.burned_fees),
        donations: rules
            .donations
            .iter()
            .zip(&figures.results.donations)
            .map(|((address, _), (_, amount))| (*address, Amount::new(*amount)))
            .collect(),
        producer,
        forger_payout: Amount::new(figures.results.forger_payout),
        withheld: Amount::ZERO,
    })
}
