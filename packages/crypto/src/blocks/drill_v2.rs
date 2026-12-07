//! Header version 2 of the migration drill: a TEST layout that exists for the drill and for nothing
//! else.
//!
//! The drill rehearses what the first real header change will do: a milestone adds a header
//! version to `block.headerVersions` at an activation height, the decoder reads the version byte,
//! refuses a version the list does not name at the block's height before anything is hashed, and
//! dispatches to the layout of the version it reads (`blocks.md`, Versions). This module is the
//! layout of the second version and is compiled only with the `migration-drill` feature, which no
//! default build and no release build enables. With the feature off, version 2 has no layout and
//! the decoder and the encoder are what they are without this file.
//!
//! The layout only adds a field: the 249 bytes of version 1 with the version byte `02`, then one
//! more `u32` (`drill_reserved`, 4 bytes) that is zero in this drill and refused when it is not
//! (`reserved_field_nonzero`, the code of every other reserved header field). The header is 253
//! bytes. The block id is the tagged hash of those 253 bytes, as for every version, so a version 2
//! header never has the id of a version 1 header with the same fields.
//!
//! Nothing here is part of the specification of the network: `block.headerVersions` lists 2 only in
//! the milestones of a drill network, and the loader refuses that list when the feature is off
//! (`unknown_version`).

use super::block::BlockHeader;
use super::deserialiser::read_v1;
use super::errors::BlockError;
use super::serialiser::write_v1;
use crate::utils::bytes::Reader;

/// The test header version that the drill activates.
pub const HEADER_VERSION_2: u8 = 2;

/// Reads the layout of version 2 at the cursor.
pub(super) fn read_v2(r: &mut Reader<'_>) -> Result<BlockHeader, BlockError> {
    let header = read_v1(r)?;
    if r.u32_le()? != 0 {
        return Err(BlockError::ReservedFieldNonzero);
    }
    Ok(header)
}

/// Writes the layout of version 2: the version 1 fields (the version byte as the header holds it)
/// and the zero `drill_reserved`.
pub(super) fn write_v2(header: &BlockHeader) -> Vec<u8> {
    let mut bytes = write_v1(header);
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::super::block::{BlockId, BodySummary, HEADER_V1_LEN, HEADER_VERSION_1};
    use super::super::deserialiser::decode_header;
    use super::super::errors::EncodeError;
    use super::super::serialiser::encode_header;
    use super::*;

    fn header(version: u8, height: u32) -> BlockHeader {
        let mut header = BlockHeader::genesis(
            [7; 32],
            &BodySummary {
                count: 0,
                payload_length: 0,
                payload_root: [1; 32],
                witness_root: [2; 32],
            },
        );
        header.version = version;
        header.height = height;
        header.timestamp = height.saturating_mul(8);
        header
    }

    fn lists(listed: &'static [u8]) -> impl Fn(u8, u32) -> bool {
        move |version, _| listed.contains(&version)
    }

    #[test]
    fn the_test_layout_is_the_first_one_and_a_field_longer() {
        let v1 = encode_header(&header(HEADER_VERSION_1, 5)).unwrap();
        let v2 = encode_header(&header(HEADER_VERSION_2, 5)).unwrap();
        assert_eq!((v1.len(), v2.len()), (HEADER_V1_LEN, HEADER_V1_LEN + 4));
        assert_eq!(v2.first(), Some(&2));
        assert_eq!(v1.get(1..), v2.get(1..HEADER_V1_LEN));
        assert_eq!(v2.get(HEADER_V1_LEN..), Some(&[0u8; 4][..]));
        assert_ne!(
            BlockId::of_header_bytes(&v1),
            BlockId::of_header_bytes(&v2),
            "the two versions never share an id"
        );
    }

    #[test]
    fn a_version_two_header_the_builder_wrote_reads_back_when_the_list_names_it() {
        let wanted = header(HEADER_VERSION_2, 41);
        let bytes = encode_header(&wanted).unwrap();
        assert_eq!(decode_header(&bytes, lists(&[2]), false).unwrap(), wanted);
        assert_eq!(
            decode_header(&bytes, lists(&[1, 2]), false).unwrap(),
            wanted
        );
    }

    #[test]
    fn a_header_whose_version_the_list_does_not_name_at_its_height_is_refused() {
        let at = |height: u32, version: u8| encode_header(&header(version, height)).unwrap();
        // The list at the height decides, not the version alone.
        let milestone = |version: u8, height: u32| {
            if height < 41 {
                version == 1
            } else {
                version == 2
            }
        };
        for (version, height, accepted) in [
            (1, 40, true),
            (2, 40, false),
            (1, 41, false),
            (2, 41, true),
            (2, 400, true),
            (1, 400, false),
        ] {
            let result = decode_header(&at(height, version), milestone, false);
            match (accepted, result) {
                (true, Ok(read)) => assert_eq!((read.version, read.height), (version, height)),
                (false, Err(error)) => {
                    assert_eq!(error, BlockError::HeaderVersionUnlisted);
                    assert_eq!(error.code(), "header_version_unlisted");
                }
                (accepted, result) => {
                    panic!("version {version} at {height}: accepted {accepted}, got {result:?}");
                }
            }
        }
    }

    #[test]
    fn the_list_is_asked_before_the_layout_is_read() {
        // The same bytes under a list that does not name 2: refused by the list alone.
        let bytes = encode_header(&header(HEADER_VERSION_2, 9)).unwrap();
        assert_eq!(
            decode_header(&bytes, lists(&[1]), false),
            Err(BlockError::HeaderVersionUnlisted)
        );
    }

    #[test]
    fn a_version_without_a_layout_is_still_unwritable() {
        assert_eq!(
            encode_header(&header(3, 5)),
            Err(EncodeError::UnsupportedVersion)
        );
    }
}
