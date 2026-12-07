//! The emoji codes that the logger replaces: only those that stand alone in the message text.

use heartwood_logger::format::emojify_tokens;

#[test]
fn only_codes_that_stand_alone_are_replaced() {
    assert_eq!(
        emojify_tokens("(:zap:) \":zap:\", :zap:; ok :zap:.", true),
        "(⚡) \"⚡\", ⚡; ok ⚡."
    );
    assert_eq!(
        emojify_tokens(":zap: x :unknown: :zap:", false),
        " x :unknown: "
    );
    // Joined to other characters, they are data.
    for text in [
        "a:zap:",
        ":zap:b",
        "::zap::",
        ":zap::zap:",
        "x:100:y",
        "12:100:05",
    ] {
        assert_eq!(emojify_tokens(text, true), text);
        assert_eq!(emojify_tokens(text, false), text);
    }
}
