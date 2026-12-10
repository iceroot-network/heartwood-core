//! The Heartwood release a reported software version names, for ordering versions only.
//!
//! The nodes of the first public test network release (`v0.1.0-testnet.1`) report the version
//! `4.3.1-heartwood.<crate version>`, a prerelease of the earlier reference's version; from
//! `v0.1.0-testnet.2` on a node reports its plain crate version. Semver orders `0.1.0` below
//! `4.3.1-heartwood.0.1.0`, so a node that ranks its peers' versions (a log mark, the doctor's
//! `version.peers`) compares the releases this module reads. The version gate does not use it: a
//! peer is admitted or refused by the version it reports, against the floors as they are written.

/// The label the versions of the first testnet release carry before the crate version.
pub const EARLIER_LABEL: &str = "4.3.1-heartwood.";

/// The release `version` names: the crate version after [`EARLIER_LABEL`] when `version` carries
/// it and something follows, else `version` itself.
pub fn release_of(version: &str) -> &str {
    match version.strip_prefix(EARLIER_LABEL) {
        Some(release) if !release.is_empty() => release,
        _ => version,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_earlier_label_is_dropped_and_a_plain_version_is_kept() {
        assert_eq!(release_of("4.3.1-heartwood.0.1.0"), "0.1.0");
        assert_eq!(release_of("4.3.1-heartwood.0.2.3"), "0.2.3");
        assert_eq!(release_of("0.1.0"), "0.1.0");
        assert_eq!(release_of("4.3.1"), "4.3.1");
        assert_eq!(release_of("4.3.1-heartwood."), "4.3.1-heartwood.");
        assert_eq!(release_of("4.4.0-heartwood.0.1.0"), "4.4.0-heartwood.0.1.0");
        assert_eq!(release_of(""), "");
    }
}
