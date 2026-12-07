//! The typed refusal of a transaction (group ID2-F).
//!
//! [`TxError`] is what `TransactionHandlers::apply` returns. A refusal carries the stable code of
//! `docs/spec/operations.md` (section 11) through [`TxError::code`]; the interface and the vector
//! records read it. Two causes are not refusals of the transaction: a signature verifier that is
//! unavailable in this process ([`TxError::Unjudged`]), which says nothing against the sender, and
//! a function that is not written yet.

use heartwood_crypto::transactions::VerifyError;
use heartwood_crypto::utils::fee_floor::FeeError;
use heartwood_primitives::errors::AmountError;
use heartwood_state::errors::{NotYetBuilt, StateError};
use heartwood_state::{Refusal, Rejection};
use thiserror::Error;

/// Why a transaction was not applied.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TxError {
    /// A rule refused the transaction.
    #[error("{0}")]
    Refused(Refusal),
    /// The signature verifier could not judge here; another node may accept the transaction.
    #[error("the signature verifier is unavailable")]
    Unjudged,
    /// A change to the state could not be made (an invariant, a missing implementation).
    #[error(transparent)]
    State(StateError),
}

impl TxError {
    /// The stable refusal code, when the transaction was refused; `None` when it was not judged.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            TxError::Refused(refusal) => Some(refusal.code()),
            TxError::Unjudged => None,
            TxError::State(error) => error.code(),
        }
    }
}

impl From<Refusal> for TxError {
    fn from(refusal: Refusal) -> TxError {
        TxError::Refused(refusal)
    }
}

/// A rule of the state that refused is a refusal of the transaction: the code survives. A sum past
/// 128 bits is the same refusal (`amount_overflow`) whichever crate found it.
impl From<StateError> for TxError {
    fn from(error: StateError) -> TxError {
        match error {
            StateError::Refused(refusal) => TxError::Refused(refusal),
            // The registry's and the authority slot's refusals are the catalogue's: one refusal has
            // one representation, whichever error it came from.
            StateError::Asset(refusal) => Refusal::from_code(refusal.code())
                .map_or(TxError::State(StateError::Asset(refusal)), TxError::Refused),
            StateError::AmountOverflow => TxError::Refused(Refusal::AmountOverflow),
            other => TxError::State(other),
        }
    }
}

impl From<NotYetBuilt> for TxError {
    fn from(marker: NotYetBuilt) -> TxError {
        TxError::State(StateError::NotYetBuilt(marker))
    }
}

/// A sum or product past 128 bits is `amount_overflow`. Text that is not an amount is the
/// interface's refusal (`bad_amount_text`), which a rule never reads, so it is an invariant
/// error here and not a refusal of the transaction.
impl From<AmountError> for TxError {
    fn from(error: AmountError) -> TxError {
        match error {
            AmountError::Overflow => TxError::Refused(Refusal::AmountOverflow),
            AmountError::BadText => TxError::State(StateError::Invariant(
                "an amount text reached a transaction rule",
            )),
        }
    }
}

/// A fee floor that overflows is `amount_overflow`; a milestone value that is unset is an
/// invariant error (a node checks the milestone before it starts).
impl From<FeeError> for TxError {
    fn from(error: FeeError) -> TxError {
        match error {
            FeeError::AmountOverflow => TxError::Refused(Refusal::AmountOverflow),
            FeeError::Unset(_) => TxError::State(StateError::Invariant(
                "a dynamicFees value of the milestone is unset",
            )),
        }
    }
}

/// The witness check's verdicts: the members and signatures are refusals, an unavailable verifier
/// is not.
impl From<VerifyError> for TxError {
    fn from(error: VerifyError) -> TxError {
        match error {
            VerifyError::WitnessMembers => TxError::Refused(Refusal::WitnessMembers),
            VerifyError::BadSignature { .. } => TxError::Refused(Refusal::BadSignature),
            VerifyError::Unavailable => TxError::Unjudged,
        }
    }
}

impl Rejection for TxError {
    fn code(&self) -> Option<&'static str> {
        TxError::code(self)
    }

    fn is_unjudged(&self) -> bool {
        matches!(self, TxError::Unjudged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::errors::AmountError;

    /// Every catalogue refusal keeps its stable code through the typed error, from the refusal and
    /// from the state's wrapper of it.
    #[test]
    fn every_refusal_keeps_its_code() {
        for &refusal in Refusal::ALL {
            let direct = TxError::from(refusal);
            assert_eq!(direct.code(), Some(refusal.code()));
            assert!(!direct.is_unjudged());
            let through_state = TxError::from(StateError::Refused(refusal));
            assert_eq!(through_state, direct);
            assert_eq!(Rejection::code(&through_state), Some(refusal.code()));
        }
    }

    /// The refusals of the asset layer's registry and slots are the catalogue's, in one form.
    #[test]
    fn the_refusals_of_the_asset_layer_are_the_catalogues() {
        use heartwood_state::assets::refusal::AssetRefusal;
        for refusal in AssetRefusal::ALL {
            let catalogue = Refusal::from_code(refusal.code()).expect("a code of the catalogue");
            assert_eq!(
                TxError::from(StateError::Asset(refusal)),
                TxError::from(catalogue),
                "{}",
                refusal.code()
            );
        }
    }

    /// A cause that is not a refusal of the transaction has no code, so it never looks like one.
    #[test]
    fn causes_that_are_not_refusals_have_no_code() {
        assert_eq!(TxError::Unjudged.code(), None);
        assert!(TxError::Unjudged.is_unjudged());
        let invariant = TxError::from(StateError::Invariant("x"));
        assert_eq!(invariant.code(), None);
        assert!(!invariant.is_unjudged());
        let missing = TxError::from(NotYetBuilt::new("somewhere"));
        assert_eq!(missing.code(), None);
        assert!(!missing.is_unjudged());
    }

    /// An overflow of a floor or of a sum is `amount_overflow`; an unset milestone value is an
    /// invariant, not a refusal; the witness verdicts map one to one.
    #[test]
    fn conversions_of_the_other_errors() {
        let overflow = Some("amount_overflow");
        assert_eq!(TxError::from(FeeError::AmountOverflow).code(), overflow);
        assert_eq!(TxError::from(AmountError::Overflow).code(), overflow);
        // One refusal has one representation, whichever error it came from.
        assert_eq!(
            TxError::from(StateError::AmountOverflow),
            TxError::from(AmountError::Overflow)
        );
        assert_eq!(TxError::from(AmountError::BadText).code(), None);
        let unset = TxError::from(FeeError::Unset("dynamicFees.minFee"));
        assert_eq!(unset.code(), None);
        assert!(matches!(unset, TxError::State(StateError::Invariant(_))));
        assert_eq!(
            TxError::from(VerifyError::WitnessMembers).code(),
            Some("witness_members")
        );
        assert_eq!(
            TxError::from(VerifyError::BadSignature { member: 1 }).code(),
            Some("bad_signature")
        );
        assert_eq!(TxError::from(VerifyError::Unavailable), TxError::Unjudged);
    }
}
