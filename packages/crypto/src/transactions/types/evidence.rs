//! The body of `EVIDENCE` (0/1, `operations.md` section 7.14): the evidence object of
//! `docs/finality.md` section 9.1, 7,127 bytes, read in byte order by the one reader of the object
//! (`blocks::evidence_object`) and written as it was read.

use super::BodyError;
use crate::blocks::evidence_object::{ObjectError, ObjectParts, read_object};
use crate::utils::bytes::{Reader, Writer};

/// An evidence object as a transaction carries it: its bytes, which passed the reader, and the
/// accused (the producer both headers name, when they name one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceBody {
    object: Vec<u8>,
    accused: [u8; 32],
}

impl EvidenceBody {
    /// Read the object at the cursor; the cursor is left after it.
    pub fn read(reader: &mut Reader<'_>) -> Result<EvidenceBody, BodyError> {
        let start = reader.rest();
        let parts = read_object(reader).map_err(body_error)?;
        let used = start.len().saturating_sub(reader.rest().len());
        let object = start.get(..used).unwrap_or_default().to_vec();
        Ok(EvidenceBody {
            object,
            accused: parts.a.header.producer,
        })
    }

    /// The body of the object `bytes`, which must read as one whole object.
    pub fn from_object(bytes: &[u8]) -> Result<EvidenceBody, BodyError> {
        let mut reader = Reader::new(bytes);
        let body = EvidenceBody::read(&mut reader)?;
        if reader.is_empty() {
            Ok(body)
        } else {
            Err(BodyError::Truncated)
        }
    }

    /// Append the object's bytes.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        writer.bytes(&self.object);
        Ok(())
    }

    /// The object's bytes.
    pub fn object(&self) -> &[u8] {
        &self.object
    }

    /// The producer that header A names: the accused when both headers name it (rule EVR-1).
    pub fn accused(&self) -> [u8; 32] {
        self.accused
    }

    /// The two headers of the object, read again.
    pub fn parts(&self) -> Result<ObjectParts, BodyError> {
        read_object(&mut Reader::new(&self.object)).map_err(body_error)
    }
}

/// The body refusal of an object refusal: the shared `truncated` and the object's own codes.
fn body_error(error: ObjectError) -> BodyError {
    match error {
        ObjectError::Truncated => BodyError::Truncated,
        ObjectError::Kind => BodyError::EvidenceKind,
        ObjectError::HeaderLength => BodyError::EvidenceHeaderLength,
        ObjectError::HeaderVersion => BodyError::EvidenceHeaderVersion,
        ObjectError::Identical => BodyError::EvidenceIdentical,
        ObjectError::Order => BodyError::EvidenceOrder,
    }
}
