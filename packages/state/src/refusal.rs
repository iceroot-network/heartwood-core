//! The catalogue of refusals that the state and the rules raise, each with its stable code.
//!
//! The codes are the lower-case identifiers of `docs/spec/operations.md` (section 11),
//! `votes.md`, `names.md`, `fees.md`, `genesis.md`, `economics.md` and `blocks.md` (Validity).
//! They never change: the interface and the vector records carry them. The decoding refusals of
//! stage 1 (`transactions.md`, the body tables) belong to the codec in `heartwood-crypto` and are
//! not repeated here. A rule of this crate or of `heartwood-transactions` that refuses returns one
//! of these; the staged judgement of a transaction wraps it with the other causes of failure.

macro_rules! refusals {
    ($($(#[$meta:meta])* $variant:ident => $code:literal,)*) => {
        /// A refusal by a rule, named by its stable code.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Refusal {
            $(
                #[doc = concat!("The refusal `", $code, "`.")]
                $(#[$meta])*
                $variant,
            )*
        }

        impl Refusal {
            /// Every refusal, in the order of this file.
            pub const ALL: &'static [Refusal] = &[$(Refusal::$variant),*];

            /// The stable code of the refusal.
            pub const fn code(self) -> &'static str {
                match self {
                    $(Refusal::$variant => $code,)*
                }
            }

            /// The refusal with this code, if there is one.
            pub fn from_code(code: &str) -> Option<Refusal> {
                match code {
                    $($code => Some(Refusal::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

refusals! {
    // Stage 2: the witness (`operations.md`, section 3).
    BadNonce => "bad_nonce",
    WitnessMembers => "witness_members",
    BadSignature => "bad_signature",

    // Stage 3: the rules of the operations. On a network that enforces finality its first check is
    // the pause of the stall rule (`docs/finality.md` section 13).
    Paused => "paused",
    GenesisOnly => "genesis_only",
    GenesisSupply => "genesis_supply",
    MultisigAccount => "multisig_account",
    SecondKeyExists => "second_key_exists",
    KeyEqualsAccountKey => "key_equals_account_key",
    KeyEqualsOtherKey => "key_equals_other_key",
    KeyUnchanged => "key_unchanged",
    NoSecondKey => "no_second_key",
    KeyIsValidatorKey => "key_is_validator_key",
    KeyInUse => "key_in_use",
    AlreadyValidator => "already_validator",
    NameGivenButHeld => "name_given_but_held",
    NameMissing => "name_missing",
    NameForbiddenSubstring => "name_forbidden_substring",
    NameReserved => "name_reserved",
    NameBanned => "name_banned",
    NameTaken => "name_taken",
    AlreadyHasName => "already_has_name",
    HasActiveVote => "has_active_vote",
    NotValidator => "not_validator",
    AlreadyPermanentlyResigned => "already_permanently_resigned",
    ResignationIrrevocable => "resignation_irrevocable",
    AlreadyTemporarilyResigned => "already_temporarily_resigned",
    RevokeTooEarly => "revoke_too_early",
    NotResigned => "not_resigned",
    TooFewValidators => "too_few_validators",
    BurnBelowMinimum => "burn_below_minimum",
    ValidatorCannotVote => "validator_cannot_vote",
    NoVoteToWithdraw => "no_vote_to_withdraw",
    VoteUnchanged => "vote_unchanged",
    UnknownValidator => "unknown_validator",
    UpdatePending => "update_pending",
    ClaimNotFirst => "claim_not_first",
    NotHolder => "not_holder",
    StaleAuthorization => "stale_authorization",
    AuthorizationExpired => "authorization_expired",
    HolderWasValidator => "holder_was_validator",
    DuplicateKey => "duplicate_key",
    // The rules of `EVIDENCE` (`operations.md` 7.14), in the order of its table.
    EvidenceProducersDiffer => "evidence_producers_differ",
    EvidenceHeight => "evidence_height",
    EvidenceNotContradicting => "evidence_not_contradicting",
    EvidenceNotValidator => "evidence_not_validator",
    EvidenceAccusedTwice => "evidence_accused_twice",
    EvidenceAccusedJailed => "evidence_accused_jailed",
    EvidenceAccusedWithheld => "evidence_accused_withheld",
    EvidencePairRecorded => "evidence_pair_recorded",
    EvidenceAlreadyPenalized => "evidence_already_penalized",
    EvidenceRoundOverflow => "evidence_round_overflow",
    // The registry, the authorities and the exit of the asset layer (`docs/spec/assets.md`
    // section 15). `OperationNotActive` and `AssetAlreadyExists` are guards that no decoded
    // transaction reaches; `AmountOverflow` and `BurnBelowMinimum` are the codes below and above.
    OperationNotActive => "operation_not_active",
    AssetNotFound => "asset_not_found",
    AssetAlreadyExists => "asset_already_exists",
    AssetHasNoAuthority => "asset_has_no_authority",
    AuthorityRenounced => "authority_renounced",
    NotAuthorityHolder => "not_authority_holder",
    NotPendingHolder => "not_pending_holder",
    NoPendingProposal => "no_pending_proposal",
    ProposalToHolder => "proposal_to_holder",
    MetadataUnchanged => "metadata_unchanged",
    RootCannotExit => "root_cannot_exit",
    // The rules of the time-locked, hash time-locked and swap operations (`assets.md` section 15).
    EntryBelowMinimum => "entry_below_minimum",
    UnlockNotInFuture => "unlock_not_in_future",
    TimeLockNotUnlocked => "time_lock_not_unlocked",
    EscrowEntryNotFound => "escrow_entry_not_found",
    EscrowKindMismatch => "escrow_kind_mismatch",
    EscrowAssetMismatch => "escrow_asset_mismatch",
    HtlcExpiryTooSoon => "htlc_expiry_too_soon",
    HtlcSecretMismatch => "htlc_secret_mismatch",
    HtlcExpired => "htlc_expired",
    HtlcNotExpired => "htlc_not_expired",
    NotLockSender => "not_lock_sender",
    SwapSelfTrade => "swap_self_trade",
    OfferExpired => "offer_expired",
    OfferNonceMismatch => "offer_nonce_mismatch",
    OfferKeyMismatch => "offer_key_mismatch",
    OfferInvalidSignature => "offer_invalid_signature",
    MakerInsufficientBalance => "maker_insufficient_balance",

    // Stage 4: the base checks.
    FeeTooLow => "fee_too_low",
    GenesisFee => "genesis_fee",
    InsufficientBalance => "insufficient_balance",

    // Stage 5: the embedded signatures.
    BadProof => "bad_proof",
    BadAuthorization => "bad_authorization",
    EvidenceSignature => "evidence_signature",

    // The genesis block (`genesis.md`).
    GenesisTypeNotAllowed => "genesis_type_not_allowed",
    GenesisOrder => "genesis_order",
    NotIncreasing => "not_increasing",
    GenesisValidatorCount => "genesis_validator_count",

    // Amounts (`economics.md`, `fees.md`).
    AmountOverflow => "amount_overflow",

    // Blocks above height 1 (`blocks.md`, Validity), the rows that read the state, and the guards.
    BadHeight => "bad_height",
    BadPrevious => "bad_previous",
    BadSlot => "bad_slot",
    WrongProducer => "wrong_producer",
    BadReward => "bad_reward",
    BadEconomics => "bad_economics",
    ConservationViolation => "conservation_violation",
    RoundStartFailed => "round_start_failed",
    // A recovery record due at the round start of the block and not applicable (`blocks.md`;
    // `docs/finality.md` section 14.2).
    RecoveryNotApplicable => "recovery_not_applicable",
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Refusal {}
