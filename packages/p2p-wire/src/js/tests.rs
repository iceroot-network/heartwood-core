use super::*;

#[test]
fn lossy_decoding() {
    assert_eq!(utf8_lossy(&[0x61, 0xff, 0xfe]), "a\u{FFFD}\u{FFFD}");
}
