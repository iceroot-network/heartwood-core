//! The header part of the codec property of finality: `decode(encode(x)) = x` for block
//! headers carrying a previous forged height, a prevoted height and a set hash, on chains counted
//! by slot (fields lifted) and by height (fields zero), and the same bytes give the same id.
//!
//! Every header is made by the forger's production builder (`assemble_chosen` over transactions
//! the production transaction builders signed, then the three finality fields as the forger writes
//! them: a previous height and a prevoted height below the block's, and the set hash of a drawn
//! seated set) from values drawn at random within the rules. The header is encoded and read back.
//! No byte is changed after the header is encoded: the half of the property that changes bytes is a
//! mutation test, and is not here.
//!

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "support/header_kit.rs"]
mod header_kit;
#[path = "support/lifted_chain.rs"]
mod lifted_chain;

use header_kit::{Kit, Rng, Scheme, header_of_case};
use heartwood_crypto::blocks::{BlockError, BlockId, decode_header, encode_header, header_id};

/// The number of cases of the property.
const CASES: u32 = 100_000;

fn only_v1(version: u8, _: u32) -> bool {
    version == 1
}

/// The cases of the property, counted.
#[test]
fn a_header_of_the_builder_reads_back_as_written_with_its_id() {
    let kit = Kit::new();
    let mut rng = Rng(0x00F6_0001);
    let (mut by_slot, mut by_height, mut refused_before_the_lift) = (0_u32, 0_u32, 0_u32);
    for case in 0..CASES {
        let scheme = if case % 2 == 0 {
            Scheme::BySlot
        } else {
            Scheme::ByHeight
        };
        let header = header_of_case(&kit, &mut rng, scheme, case % 16 == 0);
        let wire = encode_header(&header).unwrap();
        let again = encode_header(&header).unwrap();
        assert_eq!(wire, again, "case {case}");
        assert_eq!(
            header_id(&header).unwrap(),
            BlockId::of_header_bytes(&wire),
            "case {case}"
        );
        match scheme {
            Scheme::BySlot => {
                by_slot += 1;
                // The fields are lifted and carry values.
                assert!(header.max_height_previously_forged > 0, "case {case}");
                assert!(
                    header.max_height_previously_forged < header.height,
                    "case {case}"
                );
                assert!(header.max_height_prevoted > 0, "case {case}");
                assert!(header.max_height_prevoted < header.height, "case {case}");
                assert_ne!(header.validator_set_hash, [0; 32], "case {case}");
                let read = decode_header(&wire, only_v1, true);
                assert_eq!(read.as_ref(), Ok(&header), "case {case}");
                assert_eq!(encode_header(&read.unwrap()).unwrap(), wire, "case {case}");
                // Before the lift the same header is not a header: the zero rule names it.
                assert_eq!(
                    decode_header(&wire, only_v1, false),
                    Err(BlockError::ReservedFieldNonzero),
                    "case {case}"
                );
                refused_before_the_lift += 1;
            }
            Scheme::ByHeight => {
                by_height += 1;
                assert!(header.finality_fields_are_zero(), "case {case}");
                for lifted in [false, true] {
                    assert_eq!(
                        decode_header(&wire, only_v1, lifted).as_ref(),
                        Ok(&header),
                        "case {case}, lifted {lifted}"
                    );
                }
            }
        }
    }
    assert_eq!(by_slot + by_height, CASES);
    println!(
        "header codec property: {CASES} cases ({by_slot} by slot with the fields lifted, {by_height} by height with the fields zero, {refused_before_the_lift} by-slot headers refused by the zero rule before the lift)"
    );
}
