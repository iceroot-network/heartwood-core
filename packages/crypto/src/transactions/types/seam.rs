//! [`Operation`] as the transaction codec's operation type: the bodies are read, written and
//! counted through [`OperationBody`].

use super::{BodyError, BodyLimits, Operation, OperationKind};
use crate::transactions::codec::{
    BodyContext, BodyError as CodecBodyError, OperationBody, Refusal, TypeClass as CodecClass,
};
use crate::transactions::registry::{self, TypeClass};
use crate::utils::bytes::{Reader, Writer};

impl Refusal for BodyError {
    fn code(&self) -> &'static str {
        BodyError::code(*self)
    }
}

/// The body limits a transaction's decoding rules give: the transaction size, the multisig size
/// (the witness entry limit), the vote limits and the time-lock bounds.
fn limits_of(context: &BodyContext) -> BodyLimits {
    BodyLimits {
        max_transaction_bytes: u32::try_from(context.max_transaction_bytes).unwrap_or(u32::MAX),
        vote_min_entries: context.votes.min_entries,
        vote_max_entries: context.votes.max_entries,
        vote_max_basis_points: context.votes.max_basis_points,
        vote_max_content_bytes: context.votes.max_content_bytes,
        multisig_max_keys: usize::from(context.max_witness_entries),
        time_locks: context.time_locks,
        other_assets: context.other_assets,
    }
}

impl OperationBody for Operation {
    type Error = BodyError;

    fn classify(group: u32, ty: u16) -> CodecClass {
        match registry::classify(group, ty) {
            TypeClass::Active(_) => CodecClass::Registered,
            TypeClass::Reserved => CodecClass::Reserved,
            TypeClass::Unknown => CodecClass::Unknown,
        }
    }

    fn decode_body(
        group: u32,
        ty: u16,
        reader: &mut Reader<'_>,
        context: &BodyContext,
    ) -> Result<Operation, CodecBodyError<BodyError>> {
        // The body readers do not report the size of the read that failed, so no count is given
        // (`needed` 0), and the text names only the offset and the bytes left.
        let end = |reader: &Reader<'_>| crate::errors::UnexpectedEnd {
            offset: reader.offset(),
            needed: 0,
            remaining: reader.remaining(),
        };
        // The decoder asks only after the registry accepted the pair; a pair that is not
        // registered has no body to read and reads as ending at once.
        let Some(kind) = OperationKind::from_pair(group, ty) else {
            return Err(CodecBodyError::Truncated(end(reader)));
        };
        Operation::read(kind, reader, context.fee, &limits_of(context)).map_err(|error| match error
        {
            BodyError::Truncated => CodecBodyError::Truncated(end(reader)),
            other => CodecBodyError::Refused(other),
        })
    }

    fn encode_body(&self, out: &mut Writer) -> Result<(), BodyError> {
        self.write(out)
    }

    fn type_pair(&self) -> (u32, u16) {
        Operation::type_pair(self)
    }

    fn type_name(&self) -> &'static str {
        Operation::type_name(self)
    }

    fn signatures_in_body(&self) -> usize {
        self.body_signature_count()
    }
}
