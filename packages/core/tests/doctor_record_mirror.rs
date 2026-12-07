//! The doctor reads the forger's signing record by a mirror of the forger's formats and key sets
//! (the doctor's crate does not depend on the forger). The mirror is the forger's own constants.

use heartwood_cli::doctor::sources::fs::{
    SIGNING_RECORD_KEY_FILE_KEYS, SIGNING_RECORD_KEY_FORMAT, SIGNING_RECORD_MARKER_FORMAT,
    SIGNING_RECORD_MARKER_KEYS,
};
use heartwood_forger::signing_record_by_key as record;

#[test]
fn the_doctors_signing_record_formats_and_key_sets_are_the_forgers() {
    assert_eq!(SIGNING_RECORD_MARKER_FORMAT, record::FORMAT);
    assert_eq!(SIGNING_RECORD_KEY_FORMAT, record::KEY_FORMAT);
    assert_eq!(SIGNING_RECORD_MARKER_KEYS, record::MARKER_KEYS);
    assert_eq!(SIGNING_RECORD_KEY_FILE_KEYS, record::KEY_FILE_KEYS);
}
