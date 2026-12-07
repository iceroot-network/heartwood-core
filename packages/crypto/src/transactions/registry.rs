//! The registry of operation types: the wire numbers, the names (D13) and the answer for a type
//! pair that is reserved or unknown.
//!
//! A transaction names its operation by `type_group` (`u32`) and `type` (`u16`). The pair is
//! judged as soon as the header names it, before any other field is read: a pair of the table is
//! active from height 1, except 0/1 (`EVIDENCE`), which the decoder takes only on a network that
//! enforces finality and above height 1 (elsewhere it answers `reserved_type`, as for a reserved
//! pair); the pairs 3/0 to 3/12 (the asset group) and every group of 5 or above are *reserved*
//! ("not yet", `reserved_type`); every other pair is *unknown* ("never defined", `unknown_type`).
//!
//! The thirteen operations of the asset group ([`OperationKind::ASSETS`], `docs/spec/assets.md`
//! section 2) keep that answer of [`classify`]: each is taken by the decoder only at a height at
//! which its feature key ([`OperationKind::feature`]) is true (`TxRules::takes_asset_pair`), and
//! answers `reserved_type` everywhere else, as the identity layer's registry answers it.

use crate::managers::SeedbedFeatures;

/// One operation of the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationKind {
    /// 0/0, the genesis issuance.
    GenesisIssue,
    /// 0/1, the evidence of a double sign (only on a network that enforces finality).
    Evidence,
    /// 1/1, the second key of an account.
    SecondKeyRegister,
    /// 1/2, a validator's registration.
    ValidatorRegister,
    /// 1/6, a transfer of ROOT to one or more recipients.
    Transfer,
    /// 1/7, a validator's resignation or revocation.
    ValidatorResign,
    /// 2/0, a burn.
    Burn,
    /// 2/2, a vote.
    Vote,
    /// 2/3, the replacement of the account key or the second key.
    KeyRotate,
    /// 2/4, the replacement of a validator's consensus or node key.
    ValidatorUpdate,
    /// 2/5, the conversion of an account to a multisig account.
    MultisigRegister,
    /// 4/0, the registration of a name.
    NameRegister,
    /// 4/1, the claim of a name that its holder authorised.
    NameClaim,
    /// 4/2, a validator's reward-sharing terms.
    ShareDeclare,
    /// 3/0, the creation of a native asset.
    AssetCreate,
    /// 3/1, the update of an asset's metadata pointer.
    AssetMetadataUpdate,
    /// 3/2, the proposal of a new holder of an asset's authority.
    AuthorityPropose,
    /// 3/3, the acceptance of a proposed authority.
    AuthorityAccept,
    /// 3/4, the cancellation of a proposal.
    AuthorityCancel,
    /// 3/5, the renouncement of an asset's authority.
    AuthorityRenounce,
    /// 3/6, a time-locked transfer.
    TimeLockTransfer,
    /// 3/7, the claim of time-locked entries.
    TimeLockClaim,
    /// 3/8, a hash time-locked transfer.
    HtlcLock,
    /// 3/9, the claim of a hash time-locked entry.
    HtlcClaim,
    /// 3/10, the refund of a hash time-locked entry.
    HtlcRefund,
    /// 3/11, an atomic swap.
    Swap,
    /// 3/12, the exit of an asset from the chain.
    AssetExit,
}

/// A feature switch of the asset release (`docs/spec/assets.md` sections 2 and 7): an operation of
/// the asset group is taken only at a height at which its switch is true.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeedbedFeature {
    /// `seedbed.assets`.
    Assets,
    /// `seedbed.timeLocks`.
    TimeLocks,
    /// `seedbed.htlc`.
    Htlc,
    /// `seedbed.swaps`.
    Swaps,
}

impl SeedbedFeature {
    /// The four switches, in the order of `docs/spec/assets.md` section 7.
    pub const ALL: [SeedbedFeature; 4] = [
        SeedbedFeature::Assets,
        SeedbedFeature::TimeLocks,
        SeedbedFeature::Htlc,
        SeedbedFeature::Swaps,
    ];

    /// The milestone key of the switch.
    pub const fn key(self) -> &'static str {
        match self {
            SeedbedFeature::Assets => "seedbed.assets",
            SeedbedFeature::TimeLocks => "seedbed.timeLocks",
            SeedbedFeature::Htlc => "seedbed.htlc",
            SeedbedFeature::Swaps => "seedbed.swaps",
        }
    }

    /// Whether the switch is on in `features`.
    pub const fn is_on(self, features: &SeedbedFeatures) -> bool {
        match self {
            SeedbedFeature::Assets => features.assets,
            SeedbedFeature::TimeLocks => features.time_locks,
            SeedbedFeature::Htlc => features.htlc,
            SeedbedFeature::Swaps => features.swaps,
        }
    }
}

impl OperationKind {
    /// Every operation of the identity and finality releases, in the order of the registry table.
    /// The asset release's are [`OperationKind::ASSETS`].
    pub const ALL: [OperationKind; 14] = [
        OperationKind::GenesisIssue,
        OperationKind::Evidence,
        OperationKind::SecondKeyRegister,
        OperationKind::ValidatorRegister,
        OperationKind::Transfer,
        OperationKind::ValidatorResign,
        OperationKind::Burn,
        OperationKind::Vote,
        OperationKind::KeyRotate,
        OperationKind::ValidatorUpdate,
        OperationKind::MultisigRegister,
        OperationKind::NameRegister,
        OperationKind::NameClaim,
        OperationKind::ShareDeclare,
    ];

    /// The thirteen operations of the asset group, in the order of their type numbers 3/0 to 3/12
    /// (`docs/spec/assets.md` section 2). A network takes each only where its feature key is on.
    pub const ASSETS: [OperationKind; 13] = [
        OperationKind::AssetCreate,
        OperationKind::AssetMetadataUpdate,
        OperationKind::AuthorityPropose,
        OperationKind::AuthorityAccept,
        OperationKind::AuthorityCancel,
        OperationKind::AuthorityRenounce,
        OperationKind::TimeLockTransfer,
        OperationKind::TimeLockClaim,
        OperationKind::HtlcLock,
        OperationKind::HtlcClaim,
        OperationKind::HtlcRefund,
        OperationKind::Swap,
        OperationKind::AssetExit,
    ];

    /// The operations a network takes, in the order of the registry: every one of
    /// [`OperationKind::ALL`], `EVIDENCE` only when `evidence` (a network that enforces finality),
    /// so that the lists of every other network are those of the release before it. The asset
    /// group's operations are not listed: no network of this release turns a feature of theirs on.
    pub fn listed(evidence: bool) -> Vec<OperationKind> {
        (OperationKind::ALL.into_iter())
            .filter(|kind| *kind != OperationKind::Evidence || evidence)
            .collect()
    }

    /// [`OperationKind::listed`] followed by the operations of [`OperationKind::ASSETS`] whose
    /// feature switch is on in `features`, in the order of their type numbers: the operations a
    /// network takes for a block under those switches. With every switch off it is
    /// `listed(evidence)`.
    pub fn listed_in(evidence: bool, features: &SeedbedFeatures) -> Vec<OperationKind> {
        let mut kinds = OperationKind::listed(evidence);
        kinds.extend(OperationKind::ASSETS.into_iter().filter(|kind| {
            kind.feature()
                .is_some_and(|feature| feature.is_on(features))
        }));
        kinds
    }

    /// The `type_group` number.
    pub const fn group(self) -> u32 {
        match self {
            OperationKind::GenesisIssue | OperationKind::Evidence => 0,
            OperationKind::SecondKeyRegister
            | OperationKind::ValidatorRegister
            | OperationKind::Transfer
            | OperationKind::ValidatorResign => 1,
            OperationKind::Burn
            | OperationKind::Vote
            | OperationKind::KeyRotate
            | OperationKind::ValidatorUpdate
            | OperationKind::MultisigRegister => 2,
            OperationKind::NameRegister
            | OperationKind::NameClaim
            | OperationKind::ShareDeclare => 4,
            OperationKind::AssetCreate
            | OperationKind::AssetMetadataUpdate
            | OperationKind::AuthorityPropose
            | OperationKind::AuthorityAccept
            | OperationKind::AuthorityCancel
            | OperationKind::AuthorityRenounce
            | OperationKind::TimeLockTransfer
            | OperationKind::TimeLockClaim
            | OperationKind::HtlcLock
            | OperationKind::HtlcClaim
            | OperationKind::HtlcRefund
            | OperationKind::Swap
            | OperationKind::AssetExit => 3,
        }
    }

    /// The `type` number inside the group.
    pub const fn type_id(self) -> u16 {
        match self {
            OperationKind::GenesisIssue
            | OperationKind::Burn
            | OperationKind::NameRegister
            | OperationKind::AssetCreate => 0,
            OperationKind::Evidence
            | OperationKind::SecondKeyRegister
            | OperationKind::NameClaim
            | OperationKind::AssetMetadataUpdate => 1,
            OperationKind::ValidatorRegister
            | OperationKind::Vote
            | OperationKind::ShareDeclare
            | OperationKind::AuthorityPropose => 2,
            OperationKind::KeyRotate | OperationKind::AuthorityAccept => 3,
            OperationKind::ValidatorUpdate | OperationKind::AuthorityCancel => 4,
            OperationKind::MultisigRegister | OperationKind::AuthorityRenounce => 5,
            OperationKind::Transfer | OperationKind::TimeLockTransfer => 6,
            OperationKind::ValidatorResign | OperationKind::TimeLockClaim => 7,
            OperationKind::HtlcLock => 8,
            OperationKind::HtlcClaim => 9,
            OperationKind::HtlcRefund => 10,
            OperationKind::Swap => 11,
            OperationKind::AssetExit => 12,
        }
    }

    /// The operation's type name (D13): the upper-case name of the registry table, which the API
    /// and the indexer print.
    pub const fn name(self) -> &'static str {
        match self {
            OperationKind::GenesisIssue => "GENESIS_ISSUE",
            OperationKind::Evidence => "EVIDENCE",
            OperationKind::SecondKeyRegister => "SECOND_KEY_REGISTER",
            OperationKind::ValidatorRegister => "VALIDATOR_REGISTER",
            OperationKind::Transfer => "TRANSFER",
            OperationKind::ValidatorResign => "VALIDATOR_RESIGN",
            OperationKind::Burn => "BURN",
            OperationKind::Vote => "VOTE",
            OperationKind::KeyRotate => "KEY_ROTATE",
            OperationKind::ValidatorUpdate => "VALIDATOR_UPDATE",
            OperationKind::MultisigRegister => "MULTISIG_REGISTER",
            OperationKind::NameRegister => "NAME_REGISTER",
            OperationKind::NameClaim => "NAME_CLAIM",
            OperationKind::ShareDeclare => "SHARE_DECLARE",
            OperationKind::AssetCreate => "ASSET_CREATE",
            OperationKind::AssetMetadataUpdate => "ASSET_METADATA_UPDATE",
            OperationKind::AuthorityPropose => "AUTHORITY_PROPOSE",
            OperationKind::AuthorityAccept => "AUTHORITY_ACCEPT",
            OperationKind::AuthorityCancel => "AUTHORITY_CANCEL",
            OperationKind::AuthorityRenounce => "AUTHORITY_RENOUNCE",
            OperationKind::TimeLockTransfer => "TIME_LOCK_TRANSFER",
            OperationKind::TimeLockClaim => "TIME_LOCK_CLAIM",
            OperationKind::HtlcLock => "HTLC_LOCK",
            OperationKind::HtlcClaim => "HTLC_CLAIM",
            OperationKind::HtlcRefund => "HTLC_REFUND",
            OperationKind::Swap => "SWAP",
            OperationKind::AssetExit => "ASSET_EXIT",
        }
    }

    /// The feature switch of the asset release that the operation needs, `None` for an operation
    /// of the identity and finality releases (`docs/spec/assets.md` section 2).
    pub const fn feature(self) -> Option<SeedbedFeature> {
        match self {
            OperationKind::AssetCreate
            | OperationKind::AssetMetadataUpdate
            | OperationKind::AuthorityPropose
            | OperationKind::AuthorityAccept
            | OperationKind::AuthorityCancel
            | OperationKind::AuthorityRenounce
            | OperationKind::AssetExit => Some(SeedbedFeature::Assets),
            OperationKind::TimeLockTransfer | OperationKind::TimeLockClaim => {
                Some(SeedbedFeature::TimeLocks)
            }
            OperationKind::HtlcLock | OperationKind::HtlcClaim | OperationKind::HtlcRefund => {
                Some(SeedbedFeature::Htlc)
            }
            OperationKind::Swap => Some(SeedbedFeature::Swaps),
            OperationKind::GenesisIssue
            | OperationKind::Evidence
            | OperationKind::SecondKeyRegister
            | OperationKind::ValidatorRegister
            | OperationKind::Transfer
            | OperationKind::ValidatorResign
            | OperationKind::Burn
            | OperationKind::Vote
            | OperationKind::KeyRotate
            | OperationKind::ValidatorUpdate
            | OperationKind::MultisigRegister
            | OperationKind::NameRegister
            | OperationKind::NameClaim
            | OperationKind::ShareDeclare => None,
        }
    }

    /// The operation with the type name `name`, if the registry has one (the asset group's
    /// included).
    pub fn from_name(name: &str) -> Option<OperationKind> {
        (OperationKind::ALL.into_iter())
            .chain(OperationKind::ASSETS)
            .find(|kind| kind.name() == name)
    }

    /// The operation of the pair, if the registry defines one (the asset group's included; whether
    /// a network takes it is the decoder's rule).
    pub fn from_pair(group: u32, type_id: u16) -> Option<OperationKind> {
        (OperationKind::ALL.into_iter())
            .chain(OperationKind::ASSETS)
            .find(|kind| kind.group() == group && kind.type_id() == type_id)
    }

    /// Whether the genesis block admits the operation: only the issuance, the multisig
    /// registration, the name registration and the validator registration (no operation of the
    /// asset group: `docs/spec/assets.md` section 2).
    pub const fn allowed_in_genesis(self) -> bool {
        matches!(
            self,
            OperationKind::GenesisIssue
                | OperationKind::MultisigRegister
                | OperationKind::NameRegister
                | OperationKind::ValidatorRegister
        )
    }

    /// The signatures the operation's body carries outside the witness, when the body does not
    /// depend on its content: the proofs of possession. A name claim's embedded authorization
    /// counts its own entries (`NameClaim::authorization`), so it answers 0 here.
    pub const fn fixed_body_signatures(self) -> usize {
        match self {
            OperationKind::SecondKeyRegister
            | OperationKind::KeyRotate
            | OperationKind::ValidatorUpdate => 1,
            OperationKind::ValidatorRegister => 2,
            OperationKind::GenesisIssue
            | OperationKind::Evidence
            | OperationKind::Transfer
            | OperationKind::ValidatorResign
            | OperationKind::Burn
            | OperationKind::Vote
            | OperationKind::MultisigRegister
            | OperationKind::NameRegister
            | OperationKind::NameClaim
            | OperationKind::ShareDeclare => 0,
            // A swap's offer witness counts its own entries (`Swap::witness`), so it answers 0
            // here, as a name claim does.
            OperationKind::AssetCreate
            | OperationKind::AssetMetadataUpdate
            | OperationKind::AuthorityPropose
            | OperationKind::AuthorityAccept
            | OperationKind::AuthorityCancel
            | OperationKind::AuthorityRenounce
            | OperationKind::TimeLockTransfer
            | OperationKind::TimeLockClaim
            | OperationKind::HtlcLock
            | OperationKind::HtlcClaim
            | OperationKind::HtlcRefund
            | OperationKind::Swap
            | OperationKind::AssetExit => 0,
        }
    }
}

/// The registry's answer for a type pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeClass {
    /// An operation of the registry.
    Active(OperationKind),
    /// Reserved for a later release: `reserved_type`.
    Reserved,
    /// Never defined: `unknown_type`.
    Unknown,
}

impl TypeClass {
    /// The refusal code of a pair the registry does not accept, `None` for an active pair.
    pub const fn refusal_code(self) -> Option<&'static str> {
        match self {
            TypeClass::Active(_) => None,
            TypeClass::Reserved => Some("reserved_type"),
            TypeClass::Unknown => Some("unknown_type"),
        }
    }
}

/// Classify a type pair. 3/0 to 3/12 (the asset group) and every group of 5 or above are reserved;
/// any other pair that is not in the table is unknown. 0/1 (`EVIDENCE`) is in the table: whether
/// the network takes it is the decoder's rule (`TxRules::evidence_active`). The asset group's
/// pairs stay reserved here: the decoder takes one only where its feature key is on
/// (`TxRules::takes_asset_pair`).
pub fn classify(group: u32, type_id: u16) -> TypeClass {
    let defined = OperationKind::from_pair(group, type_id);
    if let Some(kind) = defined.filter(|kind| kind.feature().is_none()) {
        return TypeClass::Active(kind);
    }
    if (group == 3 && type_id <= 12) || group >= 5 {
        TypeClass::Reserved
    } else {
        TypeClass::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_round_trips_through_its_pair_and_its_name() {
        for kind in OperationKind::ALL {
            assert_eq!(
                OperationKind::from_pair(kind.group(), kind.type_id()),
                Some(kind)
            );
            assert_eq!(OperationKind::from_name(kind.name()), Some(kind));
            assert_eq!(
                classify(kind.group(), kind.type_id()),
                TypeClass::Active(kind)
            );
        }
        let mut pairs: Vec<(u32, u16)> = OperationKind::ALL
            .iter()
            .map(|kind| (kind.group(), kind.type_id()))
            .collect();
        pairs.sort_unstable();
        pairs.dedup();
        assert_eq!(pairs.len(), 14);
        assert_eq!(classify(0, 1), TypeClass::Active(OperationKind::Evidence));
        assert_eq!(OperationKind::Evidence.name(), "EVIDENCE");
        assert!(!OperationKind::Evidence.allowed_in_genesis());
    }

    #[test]
    fn reserved_and_unknown_pairs_are_told_apart() {
        for (group, type_id) in [(3, 0), (3, 7), (3, 12), (5, 0), (9, 9), (u32::MAX, 0)] {
            assert_eq!(
                classify(group, type_id),
                TypeClass::Reserved,
                "{group}/{type_id}"
            );
        }
        for (group, type_id) in [
            (1, 9),
            (1, 0),
            (2, 1),
            (4, 3),
            (0, 2),
            (4, u16::MAX),
            (3, 13),
        ] {
            assert_eq!(
                classify(group, type_id),
                TypeClass::Unknown,
                "{group}/{type_id}"
            );
        }
        assert_eq!(classify(3, 1).refusal_code(), Some("reserved_type"));
        assert_eq!(classify(0, 2).refusal_code(), Some("unknown_type"));
        assert_eq!(classify(1, 6).refusal_code(), None);
    }

    #[test]
    fn the_asset_group_is_named_numbered_and_still_reserved_by_the_registry() {
        // `docs/spec/assets.md` section 2: the thirteen pairs, names and feature keys.
        let table = [
            ("ASSET_CREATE", 0, "seedbed.assets"),
            ("ASSET_METADATA_UPDATE", 1, "seedbed.assets"),
            ("AUTHORITY_PROPOSE", 2, "seedbed.assets"),
            ("AUTHORITY_ACCEPT", 3, "seedbed.assets"),
            ("AUTHORITY_CANCEL", 4, "seedbed.assets"),
            ("AUTHORITY_RENOUNCE", 5, "seedbed.assets"),
            ("TIME_LOCK_TRANSFER", 6, "seedbed.timeLocks"),
            ("TIME_LOCK_CLAIM", 7, "seedbed.timeLocks"),
            ("HTLC_LOCK", 8, "seedbed.htlc"),
            ("HTLC_CLAIM", 9, "seedbed.htlc"),
            ("HTLC_REFUND", 10, "seedbed.htlc"),
            ("SWAP", 11, "seedbed.swaps"),
            ("ASSET_EXIT", 12, "seedbed.assets"),
        ];
        assert_eq!(OperationKind::ASSETS.len(), table.len());
        for (kind, (name, type_id, key)) in OperationKind::ASSETS.into_iter().zip(table) {
            assert_eq!(
                (kind.group(), kind.type_id(), kind.name()),
                (3, type_id, name)
            );
            assert_eq!(OperationKind::from_pair(3, type_id), Some(kind));
            assert_eq!(OperationKind::from_name(name), Some(kind));
            assert_eq!(kind.feature().map(SeedbedFeature::key), Some(key));
            assert!(!kind.allowed_in_genesis(), "{kind:?}");
            assert_eq!(kind.fixed_body_signatures(), 0, "{kind:?}");
            // The identity layer's answer for the pair is kept: the decoder takes it only where
            // its feature key is on.
            assert_eq!(classify(3, type_id), TypeClass::Reserved, "{kind:?}");
            assert!(!OperationKind::ALL.contains(&kind));
            assert!(!OperationKind::listed(true).contains(&kind));
        }
        for kind in OperationKind::ALL {
            assert_eq!(kind.feature(), None, "{kind:?}");
        }
        assert_eq!(classify(3, 13), TypeClass::Unknown);
        let features = SeedbedFeatures {
            assets: false,
            time_locks: true,
            htlc: false,
            swaps: true,
        };
        let on: Vec<&str> = (SeedbedFeature::ALL.into_iter())
            .filter(|feature| feature.is_on(&features))
            .map(SeedbedFeature::key)
            .collect();
        assert_eq!(on, ["seedbed.timeLocks", "seedbed.swaps"]);
    }

    #[test]
    fn the_list_by_switches_is_the_plain_list_then_the_switched_on_kinds_in_type_order() {
        // All 16 settings of the four switches, with and without evidence.
        for bits in 0_u8..16 {
            let features = SeedbedFeatures {
                assets: bits & 1 != 0,
                time_locks: bits & 2 != 0,
                htlc: bits & 4 != 0,
                swaps: bits & 8 != 0,
            };
            for evidence in [false, true] {
                let listed = OperationKind::listed_in(evidence, &features);
                let plain = OperationKind::listed(evidence);
                assert_eq!(listed.get(..plain.len()), Some(plain.as_slice()));
                let added: Vec<OperationKind> = OperationKind::ASSETS
                    .into_iter()
                    .filter(|kind| {
                        kind.feature()
                            .is_some_and(|feature| feature.is_on(&features))
                    })
                    .collect();
                assert_eq!(listed.get(plain.len()..), Some(added.as_slice()));
                if bits == 0 {
                    assert_eq!(listed, plain);
                }
            }
        }
    }

    #[test]
    fn the_genesis_block_admits_four_types() {
        let allowed: Vec<&str> = OperationKind::ALL
            .into_iter()
            .filter(|kind| kind.allowed_in_genesis())
            .map(OperationKind::name)
            .collect();
        assert_eq!(
            allowed,
            [
                "GENESIS_ISSUE",
                "VALIDATOR_REGISTER",
                "MULTISIG_REGISTER",
                "NAME_REGISTER"
            ]
        );
    }
}
