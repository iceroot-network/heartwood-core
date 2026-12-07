//! DRAFT: not approved for a public network.
//!
//! The one data location of the team lock's constants: how many tranches, how much each holds, how
//! far apart they unlock and when the first does. They follow the distribution profile's team
//! allocation (20,000,000 ROOT, 2,000,000 liquid and 18,000,000 locked in 16 quarterly tranches over
//! four years). Nothing here is a real allocation, address or key; the figures stay a draft until
//! the network's approvers sign them off. A change of one is a change of this file and of the
//! reference's copy (`tools/idref/idref/teamlock.py`) with its stored cases.

/// What the schedule shows in its `status` field and what the command prints.
pub const STATUS: &str = "DRAFT: not approved for a public network";

/// The decimals of ROOT (`config.md`, `token.decimals`).
pub const DECIMALS: u32 = 18;

/// One base unit's worth of a whole ROOT.
const ROOT_UNITS: u128 = 10_u128.pow(DECIMALS);

/// The constants of one team lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// How many tranches.
    pub tranches: u32,
    /// The base units of each tranche.
    pub tranche_amount: u128,
    /// Calendar months from the genesis date to the first unlock.
    pub first_months: u32,
    /// Calendar months between two unlocks.
    pub interval_months: u32,
}

impl Profile {
    /// 16 tranches of 1,125,000 ROOT, the first three months after the genesis date and then
    /// every three months: the last is four years after it. DRAFT: not approved for a public
    /// network.
    pub const DRAFT: Profile = Profile {
        tranches: 16,
        tranche_amount: 1_125_000 * ROOT_UNITS,
        first_months: 3,
        interval_months: 3,
    };
}
