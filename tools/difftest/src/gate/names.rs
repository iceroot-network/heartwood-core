//! The code names of the documented differences, as gate records count them.
//!
//! The IceRoot formats have no documented difference between the reference and Heartwood: a
//! comparison that printed one would be a failure of the format, not a counted hit. A report that
//! does list a difference under a documented-differences line is still counted, under
//! [`UNNAMED`] and its reason text, so that nothing printed goes uncounted. The earlier harness's
//! list of named differences stays in `documented.rs`, unlisted, until a comparison of a later
//! milestone brings it back.

/// What a hit is counted under when a report prints a documented difference: this prefix and the
/// reason, which no register entry claims.
pub const UNNAMED: &str = "unnamed: ";

/// The code name of the difference whose reason text a report printed: none, since no difference
/// is named for the IceRoot formats.
pub const fn name_of_reason(_reason: &str) -> Option<&'static str> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_reason_has_a_code_name() {
        assert_eq!(name_of_reason("a reason a report printed"), None);
    }
}
