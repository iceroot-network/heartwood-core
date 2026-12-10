//! Release tags and their order.
//!
//! A tag is `v` and a semantic version without build metadata: `v0.1.0`, `v0.1.0-testnet.2`. Tags
//! are ordered by semantic-version precedence: numbers as numbers (`0.1.9 < 0.1.10`), a pre-release
//! below its release (`v0.1.0-testnet.10 < v0.1.0`), and pre-release fields one by one, a number
//! below a word and a shorter list below a longer one it starts.
//!
//! Each network takes one track of tags: the public test network `vX.Y.Z-testnet.N`, the main
//! network plain `vX.Y.Z`. No other tag (a devnet's, a release candidate's) is ever installed by
//! `update`.

use std::cmp::Ordering;
use std::fmt;

use crate::UpdateError;

/// The longest tag accepted; a tag becomes part of file and directory names.
const MAX_TAG_LEN: usize = 64;

/// The tags a network installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Track {
    /// `vX.Y.Z-testnet.N`, for the `testnet` network.
    Testnet,
    /// Plain `vX.Y.Z`, for the `mainnet` network.
    Mainnet,
}

impl Track {
    /// The track of the network named `network`; other networks have none.
    pub fn of_network(network: &str) -> Option<Track> {
        match network {
            "testnet" => Some(Track::Testnet),
            "mainnet" => Some(Track::Mainnet),
            _ => None,
        }
    }
}

/// One field of a pre-release.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Field {
    Number(u64),
    Word(String),
}

impl Ord for Field {
    fn cmp(&self, other: &Field) -> Ordering {
        match (self, other) {
            (Field::Number(a), Field::Number(b)) => a.cmp(b),
            (Field::Number(_), Field::Word(_)) => Ordering::Less,
            (Field::Word(_), Field::Number(_)) => Ordering::Greater,
            (Field::Word(a), Field::Word(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for Field {
    fn partial_cmp(&self, other: &Field) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A release tag, as written and as parsed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReleaseTag {
    text: String,
    core: [u64; 3],
    pre: Vec<Field>,
}

/// A number without a leading zero (other than `0` itself).
fn number(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

impl ReleaseTag {
    /// The tag `text`, if it is one.
    pub fn parse(text: &str) -> Result<ReleaseTag, UpdateError> {
        let wrong = || UpdateError::Tag(text.to_owned());
        if text.len() > MAX_TAG_LEN {
            return Err(wrong());
        }
        let version = text.strip_prefix('v').ok_or_else(wrong)?;
        let (core_text, pre_text) = match version.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (version, None),
        };
        let parts: Vec<u64> = core_text
            .split('.')
            .map(number)
            .collect::<Option<_>>()
            .ok_or_else(wrong)?;
        let core: [u64; 3] = parts.try_into().map_err(|_| wrong())?;
        let mut pre = Vec::new();
        if let Some(pre_text) = pre_text {
            for field in pre_text.split('.') {
                let digits = !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit());
                let word = !field.is_empty()
                    && field
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-');
                pre.push(match (digits, word) {
                    (true, _) => Field::Number(number(field).ok_or_else(wrong)?),
                    (false, true) => Field::Word(field.to_owned()),
                    (false, false) => return Err(wrong()),
                });
            }
        }
        Ok(ReleaseTag {
            text: text.to_owned(),
            core,
            pre,
        })
    }

    /// The tag as written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The track the tag belongs to, if any.
    pub fn track(&self) -> Option<Track> {
        match self.pre.as_slice() {
            [] => Some(Track::Mainnet),
            [Field::Word(word), Field::Number(_)] if word == "testnet" => Some(Track::Testnet),
            _ => None,
        }
    }

    /// Whether the tag is a release of the network named `network`.
    pub fn is_for(&self, network: &str) -> bool {
        Track::of_network(network).is_some_and(|track| self.track() == Some(track))
    }

    /// The tag, if it is a release of `network`; otherwise [`UpdateError::WrongTrack`].
    pub fn require_for(self, network: &str) -> Result<ReleaseTag, UpdateError> {
        if self.is_for(network) {
            Ok(self)
        } else {
            Err(UpdateError::WrongTrack {
                tag: self.text,
                network: network.to_owned(),
            })
        }
    }
}

impl Ord for ReleaseTag {
    fn cmp(&self, other: &ReleaseTag) -> Ordering {
        self.core
            .cmp(&other.core)
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for ReleaseTag {
    fn partial_cmp(&self, other: &ReleaseTag) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for ReleaseTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}
