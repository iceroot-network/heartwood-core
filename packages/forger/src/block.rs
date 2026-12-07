//! The block of a slot, assembled from the relay's offer: header version 1 with the reward by rank
//! tier or the secondary reward, `total_fee`, `economics_hash` from the chosen transactions and the
//! `producer`, then signed with the consensus key active for the slot's round.
//!
//! The rules the figures come from are the milestone's at the block's height ([`BlockRules`]). The
//! economic results are the specification's (`economics.md`): the burned part of each fee on its
//! own, each donation a share of the reward, the producer's payout the rest. The state machine
//! computes the same figures from the same rules and refuses a block whose hash differs; this
//! crate may not link the state crate, so the arithmetic is written here and the tests hold it
//! equal to the state's on the same inputs.
//!
//! [`choose`] takes the longest prefix of the relay's offer that is a block: a transaction that
//! does not decode, or the first one past `block.maxTransactions` or `block.maxPayload`, ends the
//! prefix (a later transaction of the same sender may depend on an earlier one, so none is
//! skipped). [`assemble`] refuses an offer that is not a block; [`seal`] puts the signature in the
//! block witness and writes the block.

use heartwood_crypto::Params;
use heartwood_crypto::assets::TimeLockBounds;
use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BlockWitness, BodyEntry, EconomicResults, EncodeError, HEADER_VERSION_1,
    block_figures, economics_hash, encode_block, header_id, summarise_body, withhold_split,
};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules, VoteLimits};
use thiserror::Error;

/// A fee burn or a donation share is a number of basis points out of this many.
const BASIS_POINT_SCALE: u128 = heartwood_crypto::blocks::economics::BASIS_POINT_SCALE;
/// The donation count of the economic-results hash is one byte.
const MAX_DONATIONS: usize = 255;

/// What the relay tells the forger about the block of a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotFacts {
    /// The height of the block.
    pub height: u32,
    /// The block's timestamp, in seconds since the network epoch.
    pub timestamp: u32,
    /// The id of the parent block.
    pub previous_block: [u8; 32],
    /// The validator account scheduled for the slot.
    pub producer: [u8; 32],
    /// The reward the rules give the block, by the producer's rank tier or the secondary reward.
    pub reward: u128,
    /// Whether the producer's rewards are withheld in the block's round ([`withheld_in`]): the
    /// header keeps `reward` and the producer's payout is the withheld one ([`withhold`]).
    pub withheld: bool,
}

/// The milestone's values a block is made by: the header version, the economics, the limits and
/// the rules the transactions are read by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRules {
    /// `feeBasisPoints`: the burned share of each fee.
    pub fee_basis_points: u16,
    /// `donations`: `(address, basis_points)`, in the milestone's order.
    pub donations: Vec<([u8; 32], u16)>,
    /// `block.maxTransactions`.
    pub max_transactions: u32,
    /// `block.maxPayload`, in bytes.
    pub max_payload: u32,
    /// The rewards the rules can give a block: the five rank tiers and the secondary reward.
    pub rewards: Vec<u128>,
    /// The rules a transaction is decoded by at this height.
    pub transactions: TxRules,
}

impl BlockRules {
    /// The rules of the milestone `params`, which must list header version 1 and set the block
    /// limits. A milestone that sets no `donations` pays none, and one that sets no
    /// `feeBasisPoints` burns nothing, as the state reads them.
    pub fn from_params(params: &Params) -> Result<BlockRules, ForgeError> {
        if !params.lists_header_version(HEADER_VERSION_1) {
            return Err(ForgeError::HeaderVersion);
        }
        let defaults = TxRules::default();
        let transactions = TxRules {
            listed_formats: params
                .transaction_formats
                .clone()
                .unwrap_or(defaults.listed_formats),
            max_transaction_bytes: params
                .max_transaction_bytes
                .and_then(|bytes| usize::try_from(bytes).ok())
                .unwrap_or(defaults.max_transaction_bytes),
            max_witness_entries: params
                .multisig_max_keys
                .unwrap_or(defaults.max_witness_entries),
            in_genesis: false,
            evidence_active: params.rules_from == Some(true),
            seedbed: params.seedbed_features(),
            time_locks: TimeLockBounds::in_force(params),
            votes: params.vote.map_or(defaults.votes, |vote| VoteLimits {
                min_entries: usize::from(vote.min_entries),
                max_entries: usize::from(vote.max_entries),
                max_basis_points: vote.max_basis_points_per_validator,
                max_content_bytes: usize::from(vote.max_content_bytes),
            }),
        };
        Ok(BlockRules {
            fee_basis_points: params.fee_basis_points.unwrap_or(0),
            donations: params
                .donations
                .iter()
                .flatten()
                .map(|donation| (donation.address, donation.basis_points))
                .collect(),
            max_transactions: params.max_transactions.ok_or(ForgeError::NoLimits)?,
            max_payload: params.max_payload.ok_or(ForgeError::NoLimits)?,
            rewards: params
                .reward_tiers
                .iter()
                .flatten()
                .copied()
                .chain(params.reward_secondary)
                .collect(),
            transactions,
        })
    }
}

/// A block whose header is complete and whose signature is not made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedBlock {
    /// The header.
    pub header: BlockHeader,
    /// The transactions, as wire bytes, in block order.
    pub transactions: Vec<Vec<u8>>,
}

impl UnsignedBlock {
    /// The block's id: the tagged hash of the unsigned header, which the block witness signs.
    pub fn id(&self) -> Result<BlockId, ForgeError> {
        Ok(header_id(&self.header)?)
    }
}

/// A signed block, ready to post to the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgedBlock {
    /// The block's id.
    pub id: BlockId,
    /// The block's bytes.
    pub bytes: Vec<u8>,
}

/// A block that cannot be assembled or signed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ForgeError {
    /// The milestone at the height lists no header version this forger writes.
    #[error("the milestone lists no header version this forger writes")]
    HeaderVersion,
    /// The milestone sets no block limits.
    #[error("block.maxTransactions or block.maxPayload is unset")]
    NoLimits,
    /// The reward is none of the milestone's: a rank tier or the secondary reward. The forger
    /// cannot tell which of them applies to the producer (that is the round's rank and count,
    /// which the relay reports), but a figure outside the set is wrong whatever the rank.
    #[error("the reward {reward} is not one of the milestone's rewards")]
    Reward {
        /// The reward the relay reported.
        reward: u128,
    },
    /// A transaction of the offer does not decode.
    #[error("transaction {index} is not a transaction: {code}")]
    Transaction {
        /// Its place in the offer.
        index: usize,
        /// The decoder's code.
        code: &'static str,
    },
    /// More transactions than `block.maxTransactions`.
    #[error("more than {limit} transactions")]
    TooManyTransactions {
        /// The limit.
        limit: u32,
    },
    /// More payload than `block.maxPayload`.
    #[error("more than {limit} bytes of payload")]
    PayloadTooLarge {
        /// The limit.
        limit: u32,
    },
    /// A sum of amounts does not fit 128 bits, or the donations exceed the reward.
    #[error("an amount of the block overflows")]
    Amount,
    /// The block could not be written.
    #[error(transparent)]
    Encode(#[from] EncodeError),
}

/// The offer cut to a block: the transactions kept, from the start of the offer, decoded, and why
/// the rest are not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// The number of transactions kept.
    pub kept: usize,
    /// What ended the prefix, if the offer was cut.
    pub cut: Option<Cut>,
    /// The transactions kept.
    pub decoded: Vec<Transaction<Operation>>,
}

/// Why an offer was cut short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// The transaction at this place does not decode.
    Undecodable(usize, &'static str),
    /// The transaction at this place would be past `block.maxTransactions`.
    Count(usize),
    /// The transaction at this place would take the payload past `block.maxPayload`.
    Payload(usize),
    /// The transaction at this place would take the fee total past 128 bits.
    Fees(usize),
}

/// The longest prefix of `offered` that is a block under `rules`.
pub fn choose(rules: &BlockRules, offered: &[Vec<u8>]) -> Chosen {
    let mut payload: u64 = 0;
    let mut fees: u128 = 0;
    let mut decoded = Vec::new();
    let mut cut = None;
    for (index, bytes) in offered.iter().enumerate() {
        if u32::try_from(index).is_ok_and(|count| count >= rules.max_transactions) {
            cut = Some(Cut::Count(index));
            break;
        }
        let transaction = match Transaction::<Operation>::decode(bytes, &rules.transactions) {
            Ok(transaction) => transaction,
            Err(error) => {
                cut = Some(Cut::Undecodable(index, error.code()));
                break;
            }
        };
        let total = u64::try_from(bytes.len())
            .ok()
            .and_then(|length| payload.checked_add(length))
            .filter(|total| *total <= u64::from(rules.max_payload));
        let Some(total) = total else {
            cut = Some(Cut::Payload(index));
            break;
        };
        let Some(sum) = fees.checked_add(transaction.unsigned().fee) else {
            cut = Some(Cut::Fees(index));
            break;
        };
        (payload, fees) = (total, sum);
        decoded.push(transaction);
    }
    Chosen {
        kept: decoded.len(),
        cut,
        decoded,
    }
}

/// The economic results of a block of `reward` and fees `fees` by `producer` under `rules`
/// (`economics.md`): `burned_fees` is the sum of the burned part of each fee, each donation is
/// `floor(reward × basis_points / 10,000)` (every entry, zero amounts too), and the producer's
/// payout is `reward − Σ donations + total_fee − burned_fees`.
pub fn economics(
    rules: &BlockRules,
    producer: [u8; 32],
    reward: u128,
    fees: &[u128],
) -> Result<EconomicResults, ForgeError> {
    if rules.donations.len() > MAX_DONATIONS
        || u128::from(rules.fee_basis_points) > BASIS_POINT_SCALE
    {
        return Err(ForgeError::Amount);
    }
    // The figures are `heartwood_crypto::blocks::block_figures`, the same function the state
    // judges a block's figures with.
    block_figures(
        rules.fee_basis_points,
        rules.donations.iter().copied(),
        producer,
        reward,
        fees,
    )
    .map(|figures| figures.results)
    .map_err(|_| ForgeError::Amount)
}

/// Whether a block in round `round` is withheld under the withheld bound `bound` the relay's finality
/// view gives its producer (`docs/finality.md` section 9.3, `r + R`; 0 when none): the bound is
/// exclusive, so the block of round `bound - 1` is withheld and the block of round `bound` is paid.
/// The forger's block is above the height of every evidence its relay's tip has recorded.
pub fn withheld_in(round: u32, bound: u32) -> bool {
    round < bound
}

/// The economic results of the same block when its producer's rewards are withheld
/// (`economics.md`): the donations and the burned part of the fees are as before, and the producer's
/// share of the reward (`reward − Σ donations`) leaves the payout, which is `total_fee −
/// burned_fees`.
pub fn withhold(results: EconomicResults, reward: u128) -> Result<EconomicResults, ForgeError> {
    let (forger_payout, _) = withhold_split(
        results.donations.iter().map(|(_, amount)| *amount),
        reward,
        results.forger_payout,
    )
    .map_err(|_| ForgeError::Amount)?;
    Ok(EconomicResults {
        forger_payout,
        ..results
    })
}

/// Assemble the header of the slot `facts` over `transactions` under `rules`: the counts, the
/// roots, the fee total and the economic-results hash. The transactions must be a block as
/// [`choose`] keeps it: all decoded and within the limits; an offer that is not is refused.
pub fn assemble(
    facts: &SlotFacts,
    rules: &BlockRules,
    transactions: &[Vec<u8>],
) -> Result<UnsignedBlock, ForgeError> {
    let chosen = choose(rules, transactions);
    match chosen.cut {
        None => {}
        Some(Cut::Undecodable(index, code)) => return Err(ForgeError::Transaction { index, code }),
        Some(Cut::Count(_)) => {
            return Err(ForgeError::TooManyTransactions {
                limit: rules.max_transactions,
            });
        }
        Some(Cut::Payload(_)) => {
            return Err(ForgeError::PayloadTooLarge {
                limit: rules.max_payload,
            });
        }
        Some(Cut::Fees(_)) => return Err(ForgeError::Amount),
    }
    assemble_chosen(facts, rules, &chosen)
}

/// [`assemble`] over the prefix [`choose`] kept, which is already decoded and within the limits.
pub fn assemble_chosen(
    facts: &SlotFacts,
    rules: &BlockRules,
    chosen: &Chosen,
) -> Result<UnsignedBlock, ForgeError> {
    if !rules.rewards.contains(&facts.reward) {
        return Err(ForgeError::Reward {
            reward: facts.reward,
        });
    }
    let decoded = &chosen.decoded;
    let fees: Vec<u128> = decoded.iter().map(|t| t.unsigned().fee).collect();
    let total_fee = fees
        .iter()
        .try_fold(0_u128, |sum, fee| sum.checked_add(*fee))
        .ok_or(ForgeError::Amount)?;
    let mut results = economics(rules, facts.producer, facts.reward, &fees)?;
    if facts.withheld {
        results = withhold(results, facts.reward)?;
    }
    let entries: Vec<BodyEntry<'_>> = decoded
        .iter()
        .map(|transaction| BodyEntry {
            id: transaction.id().0,
            transaction: transaction.bytes(),
            witness: transaction.witness_bytes(),
        })
        .collect();
    let summary = summarise_body(&entries)?;
    let header = BlockHeader {
        version: HEADER_VERSION_1,
        timestamp: facts.timestamp,
        height: facts.height,
        previous_block: facts.previous_block,
        number_of_transactions: summary.count,
        total_fee,
        reward: facts.reward,
        payload_length: summary.payload_length,
        payload_root: summary.payload_root,
        witness_root: summary.witness_root,
        economics_hash: economics_hash(&results)?,
        producer: facts.producer,
        max_height_previously_forged: 0,
        max_height_prevoted: 0,
        validator_set_hash: [0; 32],
    };
    Ok(UnsignedBlock {
        header,
        transactions: decoded.iter().map(|t| t.bytes().to_vec()).collect(),
    })
}

/// Put `signature` (the signature of the header's id by the consensus key active for the round) in
/// the block witness and write the block.
pub fn seal(block: &UnsignedBlock, signature: &[u8]) -> Result<ForgedBlock, ForgeError> {
    let witness = BlockWitness::signed(signature)?;
    let bodies: Vec<&[u8]> = block.transactions.iter().map(Vec::as_slice).collect();
    let bytes = encode_block(&block.header, &witness, &bodies)?;
    Ok(ForgedBlock {
        id: block.id()?,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(fee_basis_points: u16, donations: &[([u8; 32], u16)]) -> BlockRules {
        BlockRules {
            fee_basis_points,
            donations: donations.to_vec(),
            max_transactions: 150,
            max_payload: 4_194_304,
            rewards: vec![1_800],
            transactions: TxRules::default(),
        }
    }

    #[test]
    fn the_burn_is_taken_from_each_fee_and_the_donations_from_the_reward() {
        let rules = rules(9_000, &[([1; 32], 500), ([2; 32], 250)]);
        // Fees of 1 and 9 burn 0 and 8 (9 × 90 % = 8.1), not floor(10 × 90 %) = 9.
        let results = economics(&rules, [7; 32], 2_000, &[1, 9]).unwrap();
        assert_eq!(results.burned_fees, 8);
        assert_eq!(results.donations, vec![([1; 32], 100), ([2; 32], 50)]);
        assert_eq!(results.producer, [7; 32]);
        // 2,000 − 150 + 10 − 8.
        assert_eq!(results.forger_payout, 1_852);
    }

    #[test]
    fn no_fee_and_no_donation_pay_the_reward_whole() {
        let results = economics(&rules(0, &[]), [7; 32], 1_800, &[]).unwrap();
        assert_eq!((results.burned_fees, results.forger_payout), (0, 1_800));
        assert!(results.donations.is_empty());
    }

    #[test]
    fn donations_above_the_reward_and_a_fee_burn_above_the_scale_are_refused() {
        let over = rules(0, &[([1; 32], 10_000), ([2; 32], 10_000)]);
        assert_eq!(economics(&over, [0; 32], 5, &[]), Err(ForgeError::Amount));
        let burn = rules(10_001, &[]);
        assert_eq!(economics(&burn, [0; 32], 5, &[1]), Err(ForgeError::Amount));
        let sum = rules(0, &[]);
        assert_eq!(
            economics(&sum, [0; 32], 5, &[u128::MAX, 1]),
            Err(ForgeError::Amount)
        );
    }

    #[test]
    fn an_empty_offer_makes_an_empty_block() {
        let facts = SlotFacts {
            height: 2,
            timestamp: 8,
            previous_block: [3; 32],
            producer: [1; 32],
            reward: 1_800,
            withheld: false,
        };
        let block = assemble(&facts, &rules(9_000, &[]), &[]).unwrap();
        let header = block.header;
        assert_eq!((header.version, header.height, header.timestamp), (1, 2, 8));
        assert_eq!(
            (header.number_of_transactions, header.payload_length),
            (0, 0)
        );
        assert_eq!((header.total_fee, header.reward), (0, 1_800));
        assert_eq!(header.previous_block, [3; 32]);
        assert_eq!(header.producer, [1; 32]);
        assert!(header.finality_fields_are_zero());
        let results = economics(&rules(9_000, &[]), [1; 32], 1_800, &[]).unwrap();
        assert_eq!(header.economics_hash, economics_hash(&results).unwrap());
    }

    #[test]
    fn a_withheld_block_pays_its_producer_the_fees_less_the_burn_and_the_donations_as_before() {
        let rules = rules(9_000, &[([1; 32], 500), ([2; 32], 250)]);
        let full = economics(&rules, [7; 32], 2_000, &[1, 9]).unwrap();
        let withheld = withhold(full.clone(), 2_000).unwrap();
        // 10 − 8: the share 2,000 − 150 is not paid; the donations and the burn are unchanged.
        assert_eq!(withheld.forger_payout, 2);
        assert_eq!(
            (withheld.burned_fees, &withheld.donations, withheld.producer),
            (full.burned_fees, &full.donations, full.producer)
        );
        let none = withhold(economics(&rules, [7; 32], 0, &[]).unwrap(), 0).unwrap();
        assert_eq!(none.forger_payout, 0);
        // A share above the payout cannot be taken from it.
        assert_eq!(withhold(full, u128::MAX), Err(ForgeError::Amount));
    }

    #[test]
    fn the_bound_withholds_the_rounds_below_it_and_pays_the_bound_s_own_round() {
        assert!(withheld_in(157, 158));
        assert!(!withheld_in(158, 158));
        assert!(!withheld_in(159, 158));
        assert!(withheld_in(0, 1));
        // No bound (0) withholds nothing.
        assert!(!withheld_in(0, 0));
        assert!(!withheld_in(u32::MAX, 0));
        assert!(withheld_in(u32::MAX - 1, u32::MAX));
    }

    #[test]
    fn a_withheld_slot_hashes_the_withheld_payout_and_keeps_the_reward_in_the_header() {
        let rules = rules(9_000, &[([1; 32], 500)]);
        let mut facts = SlotFacts {
            height: 2,
            timestamp: 8,
            previous_block: [3; 32],
            producer: [1; 32],
            reward: 1_800,
            withheld: true,
        };
        let header = assemble(&facts, &rules, &[]).unwrap().header;
        assert_eq!(header.reward, 1_800);
        let full = economics(&rules, [1; 32], 1_800, &[]).unwrap();
        let withheld = withhold(full.clone(), 1_800).unwrap();
        assert_eq!(header.economics_hash, economics_hash(&withheld).unwrap());
        facts.withheld = false;
        let paid = assemble(&facts, &rules, &[]).unwrap().header;
        assert_eq!(paid.economics_hash, economics_hash(&full).unwrap());
        assert_ne!(paid.economics_hash, header.economics_hash);
    }

    #[test]
    fn a_reward_outside_the_milestones_set_is_refused() {
        let facts = SlotFacts {
            height: 2,
            timestamp: 8,
            previous_block: [3; 32],
            producer: [1; 32],
            reward: 1_801,
            withheld: false,
        };
        assert_eq!(
            assemble(&facts, &rules(9_000, &[]), &[]),
            Err(ForgeError::Reward { reward: 1_801 })
        );
    }

    #[test]
    fn no_offer_is_a_block_with_no_cut() {
        let mut limited = rules(0, &[]);
        limited.max_transactions = 0;
        let chosen = choose(&limited, &[]);
        assert_eq!((chosen.kept, chosen.cut), (0, None));
    }
}
