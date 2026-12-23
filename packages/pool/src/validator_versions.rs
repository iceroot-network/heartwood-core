//! The node-local record of the software versions the validators announce, which feeds the
//! offline rule (`ERR_OFFLINE`, attestation v2). Never consensus.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use heartwood_transactions::pool_query::{OnlineValidators, VoteProduction};

/// The rounds after which an announcement no longer counts.
pub const EXPIRY_ROUNDS: u32 = 5;

/// One validator's last announcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionEntry {
    /// The validator's account address.
    pub validator: [u8; 32],
    /// The round of the announcement.
    pub round: u32,
    /// The announced software version.
    pub version: String,
}

/// The build metadata prefix reserved for the signed release in attestation v2.
const RELEASE_MARKER: &str = "+hw.";

/// The build metadata prefix of the activation a forger announces in attestation v2
/// (`docs/spec/wire.md`, "Announced activations"): `+at.<height>.<protocol version>`, then
/// `.r` and the release's prerelease when the release fits in compact form.
const ACTIVATION_MARKER: &str = "+at.";

fn triple(text: &str) -> bool {
    let number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    text.split('.').count() == 3 && text.split('.').all(number)
}

/// Whether the software version and release have the display syntax of `wire.md`.
fn release_pair(software: &str, release: &str) -> bool {
    let tag = release.strip_prefix('v').unwrap_or(release);
    let mut parts = tag.splitn(2, '-');
    triple(software)
        && parts.next().is_some_and(triple)
        && parts.next().is_none_or(|pre| {
            pre.split('.').all(|part| {
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        })
}

/// The compact release after an activation: `.r` for `v<base>`, `.r.<pre>` for `v<base>-<pre>`;
/// none for any other release, which cannot be rebuilt from the software version.
fn compact_release(base: &str, release: &str) -> Option<String> {
    let rest = release.strip_prefix('v')?.strip_prefix(base)?;
    if !release_pair(base, release) {
        return None;
    }
    match rest {
        "" => Some(".r".to_owned()),
        _ => rest.strip_prefix('-').map(|pre| format!(".r.{pre}")),
    }
}

/// The signed version text and the exact stamp it carries for status, within the wire limit.
/// An absent, malformed or oversized stamp leaves the software version alone. With `activation`,
/// the activation comes first and the release follows in compact form only when it fits; when the
/// activation itself does not fit, the text is the one without it.
pub fn announcement<'a>(
    base: &str,
    release: Option<&'a str>,
    activation: Option<(u32, u16)>,
    max: usize,
) -> (String, Option<&'a str>) {
    let valid = |&(height, version): &(u32, u16)| height > 0 && version > 0 && triple(base);
    if let Some((height, version)) = activation.filter(valid) {
        let tagged = format!("{base}{ACTIVATION_MARKER}{height}.{version}");
        if tagged.len() <= max {
            let room = max.saturating_sub(tagged.len());
            let compact = release
                .and_then(|stamp| Some((stamp, compact_release(base, stamp)?)))
                .filter(|(_, rest)| rest.len() <= room);
            return match compact {
                Some((stamp, rest)) => (format!("{tagged}{rest}"), Some(stamp)),
                None => (tagged, None),
            };
        }
    }
    let prefix = base.len().saturating_add(RELEASE_MARKER.len());
    match release {
        Some(tag) if tag.len() <= max.saturating_sub(prefix) && release_pair(base, tag) => {
            (format!("{base}{RELEASE_MARKER}{tag}"), Some(tag))
        }
        _ => (base.to_owned(), None),
    }
}

/// A number of the activation tag: decimal, written as the number is, never zero.
fn tag_number<T: std::str::FromStr + ToString>(text: &str) -> Option<T> {
    let value: T = text.parse().ok()?;
    (text != "0" && value.to_string() == text).then_some(value)
}

/// The software version, the rebuilt release and the activation of a text that carries an
/// activation tag; none for any other text.
fn tagged(text: &str) -> Option<(&str, Option<String>, (u32, u16))> {
    let (base, tag) = text.split_once(ACTIVATION_MARKER)?;
    let mut parts = tag.splitn(4, '.');
    let height = tag_number(parts.next()?)?;
    let version = tag_number(parts.next()?)?;
    let release = match (parts.next(), parts.next()) {
        (None, _) => None,
        (Some("r"), None) => Some(format!("v{base}")),
        (Some("r"), Some(pre)) => Some(format!("v{base}-{pre}")),
        _ => return None,
    };
    let release_ok = release
        .as_deref()
        .is_none_or(|stamp| release_pair(base, stamp));
    (triple(base) && release_ok).then_some((base, release, (height, version)))
}

/// The activation `(height, protocol version)` a signed version text announces, if it carries
/// the tag.
pub fn activation_of(text: &str) -> Option<(u32, u16)> {
    tagged(text).map(|(_, _, activation)| activation)
}

impl VersionEntry {
    /// Interpret the verified, length-bounded text for display only. Preserve unknown formats.
    /// The release of a text with an activation tag is rebuilt from its compact form.
    pub fn announced_version(&self) -> (&str, Option<Cow<'_, str>>) {
        if let Some((version, release, _)) = tagged(&self.version) {
            return (version, release.map(Cow::Owned));
        }
        match self.version.split_once(RELEASE_MARKER) {
            Some((version, tag)) if release_pair(version, tag) => {
                (version, Some(Cow::Borrowed(tag)))
            }
            _ => (&self.version, None),
        }
    }

    /// The activation the text announces, if it carries the tag.
    pub fn activation(&self) -> Option<(u32, u16)> {
        activation_of(&self.version)
    }
}

/// The announcements held, by validator.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatorVersions {
    entries: BTreeMap<[u8; 32], VersionEntry>,
    /// Kept apart from announcements so production can never authorize a revoke.
    production: Option<std::sync::Arc<VoteProduction>>,
    /// The validators seated in the current round or the next, when the node has told the record;
    /// not an announcement, so it is not in [`ValidatorVersions::entries`]. `None`: every
    /// validator is expected online.
    seated: Option<BTreeSet<[u8; 32]>>,
}

impl ValidatorVersions {
    /// An empty record.
    pub fn new() -> ValidatorVersions {
        ValidatorVersions::default()
    }

    /// A record made of `entries`.
    pub fn from_entries(entries: impl IntoIterator<Item = VersionEntry>) -> ValidatorVersions {
        entries.into_iter().fold(Self::new(), |mut record, entry| {
            record.set(entry.validator, entry.round, entry.version);
            record
        })
    }

    /// Every entry, ascending by validator.
    pub fn entries(&self) -> Vec<VersionEntry> {
        self.entries.values().cloned().collect()
    }

    /// The retained announcement for one account, independent of vote production.
    pub fn entry(&self, validator: &[u8; 32]) -> Option<VersionEntry> {
        self.entries.get(validator).cloned()
    }

    /// Tell the record which validators the current round and the next seat: only those are held to
    /// the online rule for a vote. A record that is never told expects every validator.
    pub fn set_seated(&mut self, seats: BTreeSet<[u8; 32]>) {
        self.seated = Some(seats);
        self.production = None;
    }

    /// Replace the seat and production snapshots together after a commit or restart.
    pub fn set_vote_view(&mut self, seats: BTreeSet<[u8; 32]>, production: VoteProduction) {
        self.seated = Some(seats);
        self.production = Some(production.into());
    }

    /// Record the announcement of `validator` in `round`; a later round replaces an earlier one.
    pub fn set(&mut self, validator: [u8; 32], round: u32, version: String) {
        let held = self.entries.get(&validator);
        if held.is_none_or(|e| e.round <= round) {
            let entry = VersionEntry {
                validator,
                round,
                version,
            };
            self.entries.insert(validator, entry);
        }
    }

    /// The version `validator` announced last, if it is held.
    pub fn version(&self, validator: &[u8; 32]) -> Option<&str> {
        self.entries.get(validator).map(|e| e.version.as_str())
    }

    /// Forget the announcements older than [`EXPIRY_ROUNDS`] rounds before `round`.
    pub fn expire(&mut self, round: u32) {
        self.entries
            .retain(|_, e| e.round.saturating_add(EXPIRY_ROUNDS) >= round);
    }
}

/// A validator is online while the record holds an entry for it; the node expires the entries at
/// each round start ([`ValidatorVersions::expire`]).
impl OnlineValidators for ValidatorVersions {
    fn is_online(&self, validator: &[u8; 32]) -> bool {
        self.version(validator).is_some()
    }

    fn vote_production(&self) -> Option<&VoteProduction> {
        self.production.as_deref()
    }

    fn expects_online(&self, account: &[u8; 32]) -> bool {
        self.seated.as_ref().is_none_or(|s| s.contains(account))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_later_round_replaces_an_earlier_one_and_old_ones_expire() {
        let mut record = ValidatorVersions::new();
        record.set([1; 32], 3, "1.0.0".to_owned());
        record.set([1; 32], 2, "0.9.0".to_owned());
        assert_eq!(record.version(&[1; 32]), Some("1.0.0"));
        record.set([2; 32], 1, "1.0.0".to_owned());
        record.expire(7);
        assert_eq!(record.version(&[2; 32]), None);
        assert_eq!(record.version(&[1; 32]), Some("1.0.0"));
    }

    /// The reading of the version text before the activation tag: a `+hw.` release or opaque.
    fn earlier_reading(text: &str) -> (&str, Option<&str>) {
        match text.split_once(RELEASE_MARKER) {
            Some((version, tag)) if release_pair(version, tag) => (version, Some(tag)),
            _ => (text, None),
        }
    }

    fn entry(version: &str) -> VersionEntry {
        VersionEntry {
            validator: [1; 32],
            round: 7,
            version: version.to_owned(),
        }
    }

    #[test]
    fn the_activation_comes_first_and_the_release_follows_in_compact_form_when_it_fits() {
        let at = Some((36_000, 3));
        for (release, text) in [
            ("v0.3.0-testnet.1", "0.3.0+at.36000.3.r.testnet.1"),
            ("v0.3.0", "0.3.0+at.36000.3.r"),
        ] {
            let (signed, label) = announcement("0.3.0", Some(release), at, 32);
            assert_eq!((signed.as_str(), label), (text, Some(release)));
            assert_eq!(signed.len(), text.len());
            let entry = entry(&signed);
            let (version, rebuilt) = entry.announced_version();
            assert_eq!((version, rebuilt.as_deref()), ("0.3.0", Some(release)));
            assert_eq!(entry.activation(), at);
            // A reader from before the tag shows the whole text, with no release.
            assert_eq!(earlier_reading(&signed), (signed.as_str(), None));
        }
        // A release the compact form cannot rebuild, or one that leaves no room, is dropped.
        for release in [
            "v0.2.9-testnet.1",
            "0.3.0-testnet.1",
            "v0.3.0-abcdefghijklmnop",
        ] {
            let (signed, label) = announcement("0.3.0", Some(release), at, 32);
            assert_eq!((signed.as_str(), label), ("0.3.0+at.36000.3", None));
            let entry = entry(&signed);
            assert_eq!(entry.announced_version(), ("0.3.0", None));
            assert_eq!(entry.activation(), at);
        }
        assert_eq!(
            announcement("0.3.0", None, at, 32),
            ("0.3.0+at.36000.3".to_owned(), None)
        );
    }

    #[test]
    fn an_activation_that_does_not_fit_or_is_zero_is_not_signed() {
        let release = Some("v0.3.0-testnet.1");
        // The activation alone is longer than the limit: the text is the one without it.
        assert_eq!(
            announcement("0.3.0", release, Some((36_000, 3)), 15),
            ("0.3.0".to_owned(), None)
        );
        assert_eq!(
            announcement("0.3.0", release, Some((36_000, 3)), 16),
            ("0.3.0+at.36000.3".to_owned(), None)
        );
        let widest = announcement("100.100.100", None, Some((u32::MAX, u16::MAX)), 32);
        assert_eq!(widest.0, "100.100.100+at.4294967295.65535");
        assert_eq!(activation_of(&widest.0), Some((u32::MAX, u16::MAX)));
        for zero in [(0, 3), (36_000, 0)] {
            assert_eq!(
                announcement("0.3.0", release, Some(zero), 32),
                ("0.3.0+hw.v0.3.0-testnet.1".to_owned(), release)
            );
        }
        assert_eq!(
            announcement("0.3", None, Some((36_000, 3)), 32),
            ("0.3".to_owned(), None)
        );
    }

    #[test]
    fn a_malformed_activation_tag_is_opaque_text_and_announces_nothing() {
        for text in [
            "0.3.0+at.36000",
            "0.3.0+at.0.3",
            "0.3.0+at.36000.0",
            "0.3.0+at.036000.3",
            "0.3.0+at.36000.03",
            "0.3.0+at.+36000.3",
            "0.3.0+at.36000.70000",
            "0.3.0+at.4294967296.3",
            "0.3.0+at.36000.3.x",
            "0.3.0+at.36000.3.r.",
            "0.3.0+at.36000.3.r.a_b",
            "0.3.0+at.36000.3.r.a..b",
            "0.3+at.36000.3",
            "v0.3.0+at.36000.3",
            "0.3.0+hw.v0.3.0+at.36000.3",
        ] {
            let entry = entry(text);
            assert_eq!(entry.activation(), None, "{text}");
            assert_eq!(entry.announced_version(), (text, None), "{text}");
        }
        // The release form is read as before.
        let entry = entry("0.2.0+hw.v0.2.0-testnet.1");
        let (version, release) = entry.announced_version();
        assert_eq!(
            (version, release.as_deref()),
            ("0.2.0", Some("v0.2.0-testnet.1"))
        );
        assert_eq!(entry.activation(), None);
    }

    #[test]
    fn the_seat_set_is_no_announcement_and_survives_a_clone_and_an_expiry() {
        let mut record = ValidatorVersions::new();
        assert!(record.expects_online(&[1; 32]), "a record never told");
        record.set([1; 32], 1, "1.0.0".to_owned());
        record.set_seated(BTreeSet::from([[1; 32], [2; 32]]));
        assert!(record.expects_online(&[2; 32]));
        assert!(!record.expects_online(&[3; 32]));
        assert_eq!(record.entries().len(), 1);
        let copy = record.clone();
        record.expire(100);
        assert!(record.entries().is_empty());
        assert!(!copy.expects_online(&[3; 32]));
        assert!(!record.expects_online(&[3; 32]));
        record.set_seated(BTreeSet::new());
        assert!(!record.expects_online(&[1; 32]));
    }
}
