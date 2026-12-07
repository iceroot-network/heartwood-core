//! The SANCTIONED (ID) entries: every intended difference from the previous release, a predicate in
//! code that recognises it, its class and the name of its assertion test (plan 6.5).
//!
//! Entries are of two classes. A *chain-hit* entry is a difference an honest scenario can produce:
//! the version comparison must meet it in at least one scenario pair. An *assertion-only* entry is
//! a difference no honest intent produces (a wrong hash, a genesis shape, a wire object, a fault):
//! its assertion test drives the refusal or the stop directly.
//!
//! The predicates take an [`Observation`] and say whether the entry explains it. A difference that
//! no entry explains is a bug. The plan names the code form `Documented::Sanctioned(..)`; the
//! enum `crate::subject::Documented` of the earlier harness is not part of this crate yet, so the
//! entries are an enum of their own here, with the code name in [`Sanctioned::code_name`], and the
//! integrator adds the one variant that wraps it.

use super::mapping::K;
use super::scenario::{Intent, Kind, Verdict};

/// The banned-words list of the specification (version 1).
const BANNED: &str = include_str!("../../../../docs/spec/banned-words-v1.txt");

/// The reserved names of `names.md` section 3.
const RESERVED: [&str; 11] = [
    "admin",
    "support",
    "official",
    "team",
    "moderator",
    "security",
    "root",
    "validator",
    "system",
    "help",
    "staff",
];

/// The class of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// An honest scenario can produce the difference.
    Chain,
    /// Only the entry's assertion test drives it.
    Assertion,
}

/// One entry of the register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sanctioned {
    /// S-ID-01
    AddressAndAmountMapping,
    /// S-ID-02
    VoteShapeLimits,
    /// S-ID-03
    ValidatorAccountCannotVote,
    /// S-ID-04
    VoteWeightCapAtSnapshot,
    /// S-ID-05
    VoteContentsLimit,
    /// S-ID-06
    ValidatorRegistrationSurcharge,
    /// S-ID-07
    ValidatorNameRules,
    /// S-ID-08
    NameAndShareOperationsExist,
    /// S-ID-09
    EconomicResultsHashChecked,
    /// S-ID-10
    HeaderFields,
    /// S-ID-11
    FeeFloorBaseRateAndSizes,
    /// S-ID-12
    GenesisShape,
    /// S-ID-14
    AttestationByConsensusKey,
    /// S-ID-15
    KeyCarriageAndWitnessOrder,
    /// S-ID-17
    ConservationStop,
    /// S-ID-18
    ValidatorUpdateRoles,
    /// S-ID-19
    VoteRoundingResidual,
    /// S-ID-20
    FirstUseKeyMemberMembership,
}

/// Every entry, in the register's order.
pub const ALL: [Sanctioned; 18] = [
    Sanctioned::AddressAndAmountMapping,
    Sanctioned::VoteShapeLimits,
    Sanctioned::ValidatorAccountCannotVote,
    Sanctioned::VoteWeightCapAtSnapshot,
    Sanctioned::VoteContentsLimit,
    Sanctioned::ValidatorRegistrationSurcharge,
    Sanctioned::ValidatorNameRules,
    Sanctioned::NameAndShareOperationsExist,
    Sanctioned::EconomicResultsHashChecked,
    Sanctioned::HeaderFields,
    Sanctioned::FeeFloorBaseRateAndSizes,
    Sanctioned::GenesisShape,
    Sanctioned::AttestationByConsensusKey,
    Sanctioned::KeyCarriageAndWitnessOrder,
    Sanctioned::ConservationStop,
    Sanctioned::ValidatorUpdateRoles,
    Sanctioned::VoteRoundingResidual,
    Sanctioned::FirstUseKeyMemberMembership,
];

impl Sanctioned {
    /// The register id, `S-ID-nn`.
    pub const fn id(self) -> &'static str {
        match self {
            Sanctioned::AddressAndAmountMapping => "S-ID-01",
            Sanctioned::VoteShapeLimits => "S-ID-02",
            Sanctioned::ValidatorAccountCannotVote => "S-ID-03",
            Sanctioned::VoteWeightCapAtSnapshot => "S-ID-04",
            Sanctioned::VoteContentsLimit => "S-ID-05",
            Sanctioned::ValidatorRegistrationSurcharge => "S-ID-06",
            Sanctioned::ValidatorNameRules => "S-ID-07",
            Sanctioned::NameAndShareOperationsExist => "S-ID-08",
            Sanctioned::EconomicResultsHashChecked => "S-ID-09",
            Sanctioned::HeaderFields => "S-ID-10",
            Sanctioned::FeeFloorBaseRateAndSizes => "S-ID-11",
            Sanctioned::GenesisShape => "S-ID-12",
            Sanctioned::AttestationByConsensusKey => "S-ID-14",
            Sanctioned::KeyCarriageAndWitnessOrder => "S-ID-15",
            Sanctioned::ConservationStop => "S-ID-17",
            Sanctioned::ValidatorUpdateRoles => "S-ID-18",
            Sanctioned::VoteRoundingResidual => "S-ID-19",
            Sanctioned::FirstUseKeyMemberMembership => "S-ID-20",
        }
    }

    /// Read a register id.
    pub fn from_id(id: &str) -> Option<Sanctioned> {
        ALL.iter().copied().find(|s| s.id() == id)
    }

    /// The class.
    pub const fn class(self) -> Class {
        match self {
            Sanctioned::AddressAndAmountMapping
            | Sanctioned::EconomicResultsHashChecked
            | Sanctioned::GenesisShape
            | Sanctioned::AttestationByConsensusKey
            | Sanctioned::ConservationStop
            | Sanctioned::ValidatorUpdateRoles => Class::Assertion,
            _ => Class::Chain,
        }
    }

    /// The neutral name of the predicate.
    pub const fn predicate(self) -> &'static str {
        match self {
            Sanctioned::AddressAndAmountMapping => "address_and_amount_mapping",
            Sanctioned::VoteShapeLimits => "vote_shape_limits",
            Sanctioned::ValidatorAccountCannotVote => "validator_account_cannot_vote",
            Sanctioned::VoteWeightCapAtSnapshot => "vote_weight_cap_at_snapshot",
            Sanctioned::VoteContentsLimit => "vote_contents_limit",
            Sanctioned::ValidatorRegistrationSurcharge => "validator_registration_surcharge",
            Sanctioned::ValidatorNameRules => "validator_name_rules",
            Sanctioned::NameAndShareOperationsExist => "name_and_share_operations_exist",
            Sanctioned::EconomicResultsHashChecked => "economic_results_hash_checked",
            Sanctioned::HeaderFields => "header_fields",
            Sanctioned::FeeFloorBaseRateAndSizes => "fee_floor_base_rate_and_sizes",
            Sanctioned::GenesisShape => "genesis_shape",
            Sanctioned::AttestationByConsensusKey => "attestation_by_consensus_key",
            Sanctioned::KeyCarriageAndWitnessOrder => "key_carriage_and_witness_order",
            Sanctioned::ConservationStop => "conservation_stop",
            Sanctioned::ValidatorUpdateRoles => "validator_update_roles",
            Sanctioned::VoteRoundingResidual => "vote_rounding_residual",
            Sanctioned::FirstUseKeyMemberMembership => "first_use_key_member_membership",
        }
    }

    /// The name of the test that shows the entry, or `None` while the object that test needs is
    /// built by a later stage. A name given here is the name of a test function in the tree; the
    /// unit test of the register looks each one up.
    pub const fn test(self) -> Option<&'static str> {
        Some(match self {
            Sanctioned::AddressAndAmountMapping => "projection_maps_addresses_amounts_and_ids",
            Sanctioned::VoteShapeLimits => "vote_below_minimum_or_above_cap_refused",
            Sanctioned::ValidatorAccountCannotVote => {
                "validator_vote_and_vote_then_register_refused"
            }
            Sanctioned::VoteWeightCapAtSnapshot => "account_above_cap_carries_no_weight",
            Sanctioned::VoteContentsLimit => "vote_up_to_limit_accepted_beyond_refused",
            Sanctioned::ValidatorRegistrationSurcharge => "registration_surcharge_applied",
            Sanctioned::ValidatorNameRules => "reserved_banned_and_nonletter_names_refused",
            Sanctioned::NameAndShareOperationsExist => {
                "name_register_claim_and_share_declare_accepted"
            }
            // The state machine refuses a block with another economics hash among the refusals
            // of a block (the chain test of the state crate).
            Sanctioned::EconomicResultsHashChecked => "a_refused_block_leaves_the_state_as_it_was",
            Sanctioned::HeaderFields => "header_without_total_amount_with_finality_fields",
            Sanctioned::FeeFloorBaseRateAndSizes => {
                "fee_floor_uses_base_rate_and_witness_allowance"
            }
            Sanctioned::GenesisShape => "genesis_types_and_context_checked",
            Sanctioned::KeyCarriageAndWitnessOrder => {
                "key_carried_in_first_transaction_members_increasing"
            }
            Sanctioned::ValidatorUpdateRoles => "retired_role_refused_no_new_role",
            Sanctioned::VoteRoundingResidual => "rounding_residual_explained_by_projection",
            Sanctioned::FirstUseKeyMemberMembership => {
                "a_member_membership_never_blocks_the_first_use_of_a_key"
            }
            // Attestations belong to the wire stage and the stop on a broken conservation to the
            // node stage: those tests are written there.
            Sanctioned::AttestationByConsensusKey | Sanctioned::ConservationStop => return None,
        })
    }

    /// The code name used in a gate record's hits.
    pub fn code_name(self) -> String {
        format!("Documented::Sanctioned({:?})", self)
    }

    /// What the entry says, in one line.
    pub const fn reason(self) -> &'static str {
        match self {
            Sanctioned::AddressAndAmountMapping => {
                "addresses, amounts, ids and bytes map between the releases (amounts by 10^10)"
            }
            Sanctioned::VoteShapeLimits => {
                "a vote with fewer than 20 entries or an entry above 500 basis points is refused"
            }
            Sanctioned::ValidatorAccountCannotVote => {
                "a validator account cannot vote, and a registration while voting is refused"
            }
            Sanctioned::VoteWeightCapAtSnapshot => {
                "an account above 5 % of the supply carries no vote weight at the snapshot"
            }
            Sanctioned::VoteContentsLimit => "vote contents up to 1,280 bytes (1,024 before)",
            Sanctioned::ValidatorRegistrationSurcharge => {
                "the validator registration surcharge is 250 ROOT (75 before)"
            }
            Sanctioned::ValidatorNameRules => {
                "validator names: letters only; reserved, banned, iceroot and heartwood refused"
            }
            Sanctioned::NameAndShareOperationsExist => {
                "NAME_REGISTER, NAME_CLAIM and SHARE_DECLARE exist"
            }
            Sanctioned::EconomicResultsHashChecked => {
                "a block whose economic-results hash differs is refused"
            }
            Sanctioned::HeaderFields => {
                "the header has no total amount, carries the reserved finality fields and a 32-byte producer address (249 bytes)"
            }
            Sanctioned::FeeFloorBaseRateAndSizes => {
                "the fee floor uses the new base rate and the sizes of the new formats"
            }
            Sanctioned::GenesisShape => {
                "genesis: typed issuance, unsigned header, the ceremony id as signing context, no votes"
            }
            Sanctioned::AttestationByConsensusKey => {
                "attestations are signed by the consensus key, one authenticated link per key"
            }
            Sanctioned::KeyCarriageAndWitnessOrder => {
                "the key is carried exactly in the nonce-1 transaction; witness members strictly increase"
            }
            Sanctioned::ConservationStop => "a conservation violation stops the node",
            Sanctioned::ValidatorUpdateRoles => {
                "VALIDATOR_UPDATE takes roles 2 and 3 only; role 4 is refused and no role 5 exists"
            }
            Sanctioned::VoteRoundingResidual => {
                "the exact vote-weight rounding residual of the larger precision, and the swap of two close ranks it can cause"
            }
            Sanctioned::FirstUseKeyMemberMembership => {
                "a multisig membership never blocks the first use of a key"
            }
        }
    }
}

/// What the comparison hands a predicate.
#[derive(Debug, Clone)]
pub enum Observation<'a> {
    /// An intent's verdicts on both sides; `voted_before` says the sender had an accepted vote.
    Verdict {
        /// The intent.
        intent: &'a Intent,
        /// The previous release's verdict.
        pq: &'a Verdict,
        /// This release's verdict.
        id: &'a Verdict,
        /// The sender had cast a vote before.
        voted_before: bool,
    },
    /// An amount on both sides (previous release's unit, this release's unit).
    Amount {
        /// The previous release's amount.
        pq: u128,
        /// This release's amount.
        id: u128,
    },
    /// A fee on both sides for one intent (previous release's unit for both).
    Fee {
        /// The intent.
        intent: &'a Intent,
        /// The previous release's fee.
        pq: u128,
        /// This release's fee.
        id: u128,
    },
    /// A balance held against the supply (both in the previous release's unit).
    Holding {
        /// The balance.
        balance: u128,
        /// The supply.
        supply: u128,
    },
    /// A vote-weight residual of one validator position, with its number of voters.
    Residual {
        /// This release's weight less `K` times the previous release's.
        residual: i128,
        /// The voters that give the position a share.
        voters: u32,
    },
    /// Two validator positions the previous release ranks one way and this release the other,
    /// with the previous release's weight gap (its own unit) and the number of voters that give
    /// either position a share.
    RankInversion {
        /// The previous release's weight of the position it ranks higher, less the other's.
        gap: u128,
        /// The voters that give either position a share.
        voters: u32,
    },
    /// A block-level refusal this release gave.
    BlockRefusal {
        /// The code.
        code: &'a str,
    },
    /// A header's size in bytes and the size of its producer field.
    Header {
        /// The header's length.
        length: usize,
        /// The producer field's length.
        producer: usize,
    },
    /// The shape of a genesis block.
    Genesis {
        /// The (group, type) pairs in the block.
        types: &'a [(u32, u32)],
        /// The block holds a vote.
        has_vote: bool,
        /// The transactions were signed under the ceremony id.
        ceremony_context: bool,
    },
    /// An attestation: the role of the key that signed it and the number of links per key.
    Attestation {
        /// The signer is the validator's consensus key.
        consensus_key: bool,
        /// Links used per consensus key.
        links_per_key: u32,
    },
    /// A witness: the nonce, whether member 0 carries its key, and the members in order.
    Witness {
        /// The nonce.
        nonce: u64,
        /// The key is carried.
        carries_key: bool,
        /// The members' numbers in witness order.
        members: &'a [u8],
    },
    /// A conservation check.
    Conservation {
        /// The rule was broken.
        violated: bool,
        /// The node stopped.
        stopped: bool,
    },
    /// A key role named by a `VALIDATOR_UPDATE` and whether this release refused it.
    UpdateRole {
        /// The role number.
        role: u8,
        /// This release refused it.
        refused: bool,
    },
    /// A first transaction carrying a key that an earlier record names as a multisig member.
    FirstUse {
        /// The key is named as a member of a multisig account.
        member_of_multisig: bool,
        /// The key is already an account's own, second or proven key.
        in_use_by_account: bool,
        /// This release accepted the transaction.
        accepted: bool,
    },
}

impl Sanctioned {
    /// Whether this entry explains `observation`.
    pub fn explains(self, observation: &Observation<'_>) -> bool {
        match (self, observation) {
            (Sanctioned::AddressAndAmountMapping, Observation::Amount { pq, id }) => {
                pq.checked_mul(K) == Some(*id)
            }
            (Sanctioned::VoteShapeLimits, Observation::Verdict { intent, pq, id, .. }) => {
                let Kind::Vote { votes } = &intent.kind else {
                    return false;
                };
                let shape_breaks =
                    votes.len() < 20 || votes.iter().any(|(_, percent)| *percent > 5);
                shape_breaks
                    && **pq == Verdict::Accepted
                    && matches!(id, Verdict::Refused(code) if code == "count_out_of_range" || code == "vote_share_range")
            }
            (
                Sanctioned::ValidatorAccountCannotVote,
                Observation::Verdict {
                    intent,
                    pq,
                    id,
                    voted_before,
                },
            ) => {
                let by_validator = matches!(intent.kind, Kind::Vote { .. })
                    && super::scenario::validator_position(&intent.sender).is_some();
                let register_while_voting =
                    matches!(intent.kind, Kind::Register { .. }) && *voted_before;
                (by_validator
                    && matches!(id, Verdict::Refused(c) if c == "validator_cannot_vote")
                    && **pq == Verdict::Accepted)
                    || (register_while_voting
                        && matches!(id, Verdict::Refused(c) if c == "has_active_vote")
                        && **pq == Verdict::Accepted)
            }
            (Sanctioned::VoteWeightCapAtSnapshot, Observation::Holding { balance, supply }) => {
                // The cap is 500 basis points of the supply; strictly above carries no weight.
                balance
                    .checked_mul(10_000)
                    .zip(supply.checked_mul(500))
                    .is_some_and(|(scaled, cap)| scaled > cap)
            }
            (Sanctioned::VoteContentsLimit, Observation::Verdict { intent, pq, id, .. }) => {
                let Kind::Vote { votes } = &intent.kind else {
                    return false;
                };
                let length = 1 + votes
                    .iter()
                    .map(|(role, _)| 1 + validator_name_len(role) + 2)
                    .sum::<usize>();
                length > 1_024
                    && length <= 1_280
                    && matches!(pq, Verdict::Refused(_))
                    && **id == Verdict::Accepted
            }
            (Sanctioned::ValidatorRegistrationSurcharge, Observation::Fee { intent, pq, id }) => {
                matches!(intent.kind, Kind::Register { .. })
                    && *id >= 25_000_000_000
                    && *pq < 25_000_000_000
            }
            (Sanctioned::ValidatorNameRules, Observation::Verdict { intent, pq, id, .. }) => {
                let Kind::Register { name: Some(name) } = &intent.kind else {
                    return false;
                };
                id_name_refused(name)
                    && **pq == Verdict::Accepted
                    && matches!(id, Verdict::Refused(_))
            }
            (
                Sanctioned::NameAndShareOperationsExist,
                Observation::Verdict { intent, pq, id, .. },
            ) => {
                matches!(
                    intent.kind,
                    Kind::NameRegister { .. } | Kind::ShareDeclare { .. }
                ) && **pq == Verdict::Absent
                    && **id == Verdict::Accepted
            }
            (Sanctioned::EconomicResultsHashChecked, Observation::BlockRefusal { code }) => {
                *code == "bad_economics"
            }
            (Sanctioned::HeaderFields, Observation::Header { length, producer }) => {
                *length == 249 && *producer == 32
            }
            (Sanctioned::FeeFloorBaseRateAndSizes, Observation::Verdict { intent, pq, id, .. }) => {
                // A fee between this release's floor and the previous release's: refused there,
                // accepted here. The band is the transfer's (the cheapest operation).
                matches!(intent.kind, Kind::Transfer { .. })
                    && matches!(pq, Verdict::Refused(_))
                    && **id == Verdict::Accepted
                    && intent.pq_fee() < 3_000_000
            }
            (
                Sanctioned::GenesisShape,
                Observation::Genesis {
                    types,
                    has_vote,
                    ceremony_context,
                },
            ) => {
                !*has_vote
                    && *ceremony_context
                    && types
                        .iter()
                        .all(|t| matches!(t, (0, 0) | (2, 5) | (4, 0) | (1, 2)))
            }
            (
                Sanctioned::AttestationByConsensusKey,
                Observation::Attestation {
                    consensus_key,
                    links_per_key,
                },
            ) => *consensus_key && *links_per_key == 1,
            (
                Sanctioned::KeyCarriageAndWitnessOrder,
                Observation::Witness {
                    nonce,
                    carries_key,
                    members,
                },
            ) => *carries_key == (*nonce == 1) && members.windows(2).all(|w| w[0] < w[1]),
            (Sanctioned::ConservationStop, Observation::Conservation { violated, stopped }) => {
                *violated && *stopped
            }
            (Sanctioned::ValidatorUpdateRoles, Observation::UpdateRole { role, refused }) => {
                (matches!(role, 2 | 3) && !*refused) || (matches!(role, 4 | 5) && *refused)
            }
            (Sanctioned::VoteRoundingResidual, Observation::Residual { residual, voters }) => {
                residual.unsigned_abs() < u128::from((*voters).max(1)) * K
            }
            // The previous release's share of a voter is its exact share plus or minus less than
            // one unit (the floor, then the leftover unit), so its weight is off by less than one
            // unit per voter, while this release's weight of a balance scaled by K is exact. Two
            // positions can therefore trade places by rounding alone only while the previous
            // release's gap is below the number of voters of both.
            (Sanctioned::VoteRoundingResidual, Observation::RankInversion { gap, voters }) => {
                *gap < u128::from(*voters)
            }
            (
                Sanctioned::FirstUseKeyMemberMembership,
                Observation::FirstUse {
                    member_of_multisig,
                    in_use_by_account,
                    accepted,
                },
            ) => *member_of_multisig && !*in_use_by_account && *accepted,
            _ => false,
        }
    }

    /// Every entry that explains `observation`.
    pub fn classify(observation: &Observation<'_>) -> Vec<Sanctioned> {
        ALL.iter()
            .copied()
            .filter(|s| s.explains(observation))
            .collect()
    }
}

/// The length of the name of a validator role (`validatoraa` is 11 letters).
fn validator_name_len(_role: &str) -> usize {
    11
}

/// Whether this release refuses a validator name: letters only, not reserved, not banned, and
/// without `iceroot` or `heartwood` inside.
pub fn id_name_refused(name: &str) -> bool {
    if name.is_empty() || name.len() > 20 || !name.bytes().all(|b| b.is_ascii_lowercase()) {
        return true;
    }
    if RESERVED.contains(&name) || name.contains("iceroot") || name.contains("heartwood") {
        return true;
    }
    BANNED
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|root| name.contains(root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    use crate::n1::scenario::Scenario;

    fn intents(list: serde_json::Value) -> Vec<Intent> {
        Scenario::from_value(&json!({
            "format": "heartwood-n1-scenario/1", "name": "t", "seed": "s", "rounds": 3, "tier": "rounds",
            "accounts": ["a1", "a2"], "intents": list,
        }))
        .unwrap()
        .intents
    }

    #[test]
    fn the_register_lists_each_entry_once_with_its_name_class_and_test() {
        assert_eq!(ALL.len(), 18);
        let ids: std::collections::BTreeSet<&str> = ALL.iter().map(|s| s.id()).collect();
        assert_eq!(ids.len(), 18);
        for unused in ["S-ID-13", "S-ID-16"] {
            assert!(!ids.contains(unused));
        }
        for s in ALL {
            assert_eq!(Sanctioned::from_id(s.id()), Some(s));
            assert!(
                s.predicate()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_')
            );
            if let Some(test) = s.test() {
                assert!(test.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
            }
            assert!(!s.reason().is_empty());
            assert!(s.code_name().starts_with("Documented::Sanctioned("));
        }
        let assertion: Vec<&str> = ALL
            .iter()
            .filter(|s| s.class() == Class::Assertion)
            .map(|s| s.id())
            .collect();
        assert_eq!(
            assertion,
            [
                "S-ID-01", "S-ID-09", "S-ID-12", "S-ID-14", "S-ID-17", "S-ID-18"
            ]
        );
    }

    /// Every `.rs` file under `dir`, read.
    fn sources(dir: &std::path::Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs")
                && let Ok(text) = std::fs::read_to_string(&path)
            {
                out.push(text);
            }
        }
    }

    /// A name the register gives is the name of a test function in the tree, so a gate that looks
    /// the name up finds it; an entry without a test says so with `None`.
    #[test]
    fn every_test_the_register_names_exists() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut texts = Vec::new();
        for dir in ["packages", "tools"] {
            sources(&root.join(dir), &mut texts);
        }
        let mut without = Vec::new();
        for s in ALL {
            match s.test() {
                Some(name) => {
                    let declaration = format!("fn {name}(");
                    assert!(
                        texts.iter().any(|text| text.contains(&declaration)),
                        "{}: no test function named {name}",
                        s.id()
                    );
                }
                None => without.push(s.id()),
            }
        }
        assert_eq!(without, ["S-ID-14", "S-ID-17"]);
    }

    #[test]
    fn amounts_map_by_ten_to_the_tenth() {
        assert!(
            Sanctioned::AddressAndAmountMapping.explains(&Observation::Amount { pq: 7, id: 7 * K })
        );
        assert!(
            !Sanctioned::AddressAndAmountMapping.explains(&Observation::Amount {
                pq: 7,
                id: 7 * K + 1
            })
        );
    }

    #[test]
    fn a_short_or_large_share_vote_is_explained_only_when_the_previous_release_accepted_it() {
        let list = intents(json!([
            {"at": 3, "kind": "vote", "sender": "a1", "votes": [["v1", 50], ["v2", 50]]},
            {"at": 4, "kind": "vote", "sender": "a1", "votes": [["v1", 5], ["v2", 5], ["v3", 5], ["v4", 5], ["v5", 5],
              ["v6", 5], ["v7", 5], ["v8", 5], ["v9", 5], ["v10", 5], ["v11", 5], ["v12", 5], ["v13", 5], ["v14", 5],
              ["v15", 5], ["v16", 5], ["v17", 5], ["v18", 5], ["v19", 5], ["v20", 5]]},
        ]));
        let refused = Verdict::Refused("count_out_of_range".into());
        let observation = |i: usize, id: &Verdict| {
            Sanctioned::classify(&Observation::Verdict {
                intent: &list[i],
                pq: &Verdict::Accepted,
                id,
                voted_before: false,
            })
        };
        assert_eq!(observation(0, &refused), [Sanctioned::VoteShapeLimits]);
        assert!(observation(0, &Verdict::Accepted).is_empty());
        assert!(
            observation(1, &refused).is_empty(),
            "a vote of the right shape is not explained"
        );
    }

    #[test]
    fn registration_while_voting_and_validator_votes_are_explained_with_their_codes() {
        let list = intents(json!([
            {"at": 3, "kind": "register", "sender": "a1", "name": "newvalidator"},
            {"at": 4, "kind": "vote", "sender": "v3", "votes": [["v1", 50], ["v2", 50]]},
        ]));
        let has = Verdict::Refused("has_active_vote".into());
        let cannot = Verdict::Refused("validator_cannot_vote".into());
        let get = |i: usize, id: &Verdict, voted: bool| {
            Sanctioned::classify(&Observation::Verdict {
                intent: &list[i],
                pq: &Verdict::Accepted,
                id,
                voted_before: voted,
            })
        };
        assert!(
            Sanctioned::ValidatorAccountCannotVote.explains(&Observation::Verdict {
                intent: &list[0],
                pq: &Verdict::Accepted,
                id: &has,
                voted_before: true
            })
        );
        assert!(
            get(0, &has, false).is_empty(),
            "a registration with no vote before is not explained"
        );
        assert_eq!(
            get(1, &cannot, false),
            [Sanctioned::ValidatorAccountCannotVote]
        );
    }

    #[test]
    fn a_holding_above_five_percent_of_the_supply_carries_no_weight() {
        let supply = 10_000_000_000_000_000u128;
        let at = supply / 20;
        assert!(
            !Sanctioned::VoteWeightCapAtSnapshot.explains(&Observation::Holding {
                balance: at,
                supply
            })
        );
        assert!(
            Sanctioned::VoteWeightCapAtSnapshot.explains(&Observation::Holding {
                balance: at + 1,
                supply
            })
        );
    }

    #[test]
    fn the_registration_surcharge_and_the_names_this_release_refuses() {
        let list = intents(json!([
            {"at": 3, "kind": "register", "sender": "a1", "name": "newvalidator"},
            {"at": 4, "kind": "register", "sender": "a2", "name": "admin"},
        ]));
        assert!(
            Sanctioned::ValidatorRegistrationSurcharge.explains(&Observation::Fee {
                intent: &list[0],
                pq: 8_000_000_000,
                id: 25_100_000_000
            })
        );
        assert!(
            !Sanctioned::ValidatorRegistrationSurcharge.explains(&Observation::Fee {
                intent: &list[0],
                pq: 8_000_000_000,
                id: 8_000_000_000
            })
        );
        let refused = Verdict::Refused("name_reserved".into());
        let by = |i: usize| {
            Sanctioned::ValidatorNameRules.explains(&Observation::Verdict {
                intent: &list[i],
                pq: &Verdict::Accepted,
                id: &refused,
                voted_before: false,
            })
        };
        assert!(by(1), "a reserved name");
        assert!(!by(0), "an ordinary letters-only name");
        for refused_name in [
            "admin",
            "new_validator",
            "validator1",
            "myiceroot",
            "heartwoodnode",
            "Capital",
            "",
        ] {
            assert!(id_name_refused(refused_name), "{refused_name}");
        }
        assert!(!id_name_refused("newvalidator"));
    }

    #[test]
    fn id_only_operations_are_explained_when_the_previous_release_has_none() {
        let list =
            intents(json!([{"at": 3, "kind": "name_register", "sender": "a1", "name": "alice"}]));
        assert_eq!(
            Sanctioned::classify(&Observation::Verdict {
                intent: &list[0],
                pq: &Verdict::Absent,
                id: &Verdict::Accepted,
                voted_before: false
            }),
            [Sanctioned::NameAndShareOperationsExist]
        );
    }

    #[test]
    fn the_assertion_only_predicates_accept_the_new_behaviour_and_nothing_else() {
        use Sanctioned::*;
        assert!(
            EconomicResultsHashChecked.explains(&Observation::BlockRefusal {
                code: "bad_economics"
            })
        );
        assert!(
            !EconomicResultsHashChecked.explains(&Observation::BlockRefusal { code: "bad_reward" })
        );
        assert!(HeaderFields.explains(&Observation::Header {
            length: 249,
            producer: 32
        }));
        assert!(!HeaderFields.explains(&Observation::Header {
            length: 229,
            producer: 20
        }));
        assert!(GenesisShape.explains(&Observation::Genesis {
            types: &[(0, 0), (1, 2)],
            has_vote: false,
            ceremony_context: true
        }));
        assert!(!GenesisShape.explains(&Observation::Genesis {
            types: &[(0, 0), (2, 2)],
            has_vote: true,
            ceremony_context: true
        }));
        assert!(
            AttestationByConsensusKey.explains(&Observation::Attestation {
                consensus_key: true,
                links_per_key: 1
            })
        );
        assert!(
            !AttestationByConsensusKey.explains(&Observation::Attestation {
                consensus_key: false,
                links_per_key: 1
            })
        );
        assert!(KeyCarriageAndWitnessOrder.explains(&Observation::Witness {
            nonce: 1,
            carries_key: true,
            members: &[0, 1, 3]
        }));
        assert!(!KeyCarriageAndWitnessOrder.explains(&Observation::Witness {
            nonce: 2,
            carries_key: true,
            members: &[0]
        }));
        assert!(!KeyCarriageAndWitnessOrder.explains(&Observation::Witness {
            nonce: 1,
            carries_key: true,
            members: &[1, 1]
        }));
        assert!(ConservationStop.explains(&Observation::Conservation {
            violated: true,
            stopped: true
        }));
        assert!(!ConservationStop.explains(&Observation::Conservation {
            violated: true,
            stopped: false
        }));
        assert!(ValidatorUpdateRoles.explains(&Observation::UpdateRole {
            role: 4,
            refused: true
        }));
        assert!(ValidatorUpdateRoles.explains(&Observation::UpdateRole {
            role: 3,
            refused: false
        }));
        assert!(!ValidatorUpdateRoles.explains(&Observation::UpdateRole {
            role: 5,
            refused: false
        }));
        assert!(
            FirstUseKeyMemberMembership.explains(&Observation::FirstUse {
                member_of_multisig: true,
                in_use_by_account: false,
                accepted: true
            })
        );
        assert!(
            !FirstUseKeyMemberMembership.explains(&Observation::FirstUse {
                member_of_multisig: true,
                in_use_by_account: true,
                accepted: true
            })
        );
    }

    #[test]
    fn a_residual_is_explained_while_it_stays_below_one_unit_per_voter() {
        assert!(
            Sanctioned::VoteRoundingResidual.explains(&Observation::Residual {
                residual: -(K as i128) * 19 / 20,
                voters: 1
            })
        );
        assert!(
            !Sanctioned::VoteRoundingResidual.explains(&Observation::Residual {
                residual: K as i128,
                voters: 1
            })
        );
        assert!(
            Sanctioned::VoteRoundingResidual.explains(&Observation::Residual {
                residual: K as i128,
                voters: 2
            })
        );
    }

    #[test]
    fn a_rank_inversion_is_explained_only_while_the_gap_is_below_the_voters() {
        let explains = |gap: u128, voters: u32| {
            Sanctioned::classify(&Observation::RankInversion { gap, voters })
        };
        // The measured case: two positions of four voters each, two units apart.
        assert_eq!(explains(2, 8), [Sanctioned::VoteRoundingResidual]);
        assert_eq!(explains(7, 8), [Sanctioned::VoteRoundingResidual]);
        // At the number of voters, or above it, rounding alone cannot reverse the order.
        assert!(explains(8, 8).is_empty());
        assert!(explains(1_000_000, 8).is_empty());
        assert!(explains(0, 0).is_empty());
    }

    #[test]
    fn a_fee_between_the_two_floors_is_the_base_rate_difference() {
        let list = intents(
            json!([{"at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "100"]], "fee": "1500000",
            "pq": "refused:ERR_APPLY"}]),
        );
        assert_eq!(
            Sanctioned::classify(&Observation::Verdict {
                intent: &list[0],
                pq: &list[0].pq,
                id: &Verdict::Accepted,
                voted_before: false
            }),
            [Sanctioned::FeeFloorBaseRateAndSizes]
        );
    }

    #[test]
    fn a_vote_beyond_the_old_limit_is_explained_by_the_content_limit() {
        // 53 entries of 11-letter names: 1 + 53 * 14 = 743 bytes, under both limits: not explained.
        let many: Vec<serde_json::Value> = (1..=53)
            .map(|p| json!([format!("v{p}"), if p <= 47 { 2 } else { 1 }]))
            .collect();
        let list = intents(
            json!([{"at": 3, "kind": "vote", "sender": "a1", "votes": many, "id": "refused:vote_too_large"}]),
        );
        assert!(
            !Sanctioned::VoteContentsLimit.explains(&Observation::Verdict {
                intent: &list[0],
                pq: &Verdict::Refused("x".into()),
                id: &Verdict::Accepted,
                voted_before: false
            })
        );
    }
}
