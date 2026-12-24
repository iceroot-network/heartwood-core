//! The signed channel file of a network: which release is newest, and which is the lowest still
//! supported.
//!
//! `channel-<network>.json` is published as an asset of the fixed release named `channel`, next to
//! `channel-<network>.json.mldsa65.sig`, the release key's signature over its exact bytes. An example follows.
//!
//! ```json
//! {"format": 1, "network": "testnet", "newest": "v0.2.0-testnet.1",
//!  "lowest_supported": "v0.1.0-testnet.2",
//!  "issued": "2026-12-11T18:00:00Z", "expires": "2027-06-09T18:00:00Z"}
//! ```
//!
//! The file is valid for at most 180 days from `issued`. Once it has expired, the release list may
//! be withheld or frozen, so the newest tag it names is not believed: [`Channel::current`] refuses,
//! and the command says so instead of saying "up to date". A tag named with `--to` is still checked
//! against the file's lowest supported tag. A file issued before the newest one accepted on the
//! same machine is refused ([`crate::record::SeenChannels`]).

use serde::Deserialize;

use crate::staging::{SIGNATURE_MAX, Source, read_small};
use crate::{ReleaseTag, TrustedKeys, UpdateError};

/// The largest channel file read.
pub const CHANNEL_MAX: u64 = 16 * 1024;

/// The longest validity a channel file may claim: 180 days.
pub const MAX_VALIDITY_SECS: u64 = 180 * 86_400;

/// How far in the future `issued` may lie before the machine's clock is suspected: one day.
const CLOCK_SLACK_SECS: u64 = 86_400;

/// The name of the channel file of `network`.
pub fn channel_name(network: &str) -> String {
    format!("channel-{network}.json")
}

/// The name of the signature file of the file named `name`.
pub fn signature_name(name: &str) -> String {
    format!("{name}.mldsa65.sig")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChannelFile {
    format: u32,
    network: String,
    newest: String,
    lowest_supported: String,
    issued: String,
    expires: String,
}

/// A channel file whose signature and contents were checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Channel {
    /// The network it is for.
    pub network: String,
    /// The newest release.
    pub newest: ReleaseTag,
    /// The lowest release still supported.
    pub lowest_supported: ReleaseTag,
    /// When it was issued, as written.
    pub issued: String,
    /// When it expires, in seconds since 1970.
    pub expires_at: u64,
    /// Whether it had expired at the time it was read.
    pub expired: bool,
    /// The key slot that signed it.
    pub signed_by: String,
}

impl Channel {
    /// The channel file in `bytes`, signed by `signature`, for `network`, read at `now` (seconds
    /// since 1970). The signature is checked before anything in the file is read.
    pub fn open(
        bytes: &[u8],
        signature: &[u8],
        keys: &TrustedKeys,
        network: &str,
        now: u64,
    ) -> Result<Channel, UpdateError> {
        let name = channel_name(network);
        let signed_by = keys.verify(&name, bytes, signature)?.to_owned();
        let bad = |message: &str| UpdateError::Channel(message.to_owned());
        let file: ChannelFile = serde_json::from_slice(bytes)
            .map_err(|error| UpdateError::Channel(error.to_string()))?;
        if file.format != 1 {
            return Err(bad("unknown format (this binary reads format 1)"));
        }
        if file.network != network {
            return Err(UpdateError::Channel(format!(
                "it is for the {} network, not {network}",
                file.network
            )));
        }
        let newest = ReleaseTag::parse(&file.newest)?.require_for(network)?;
        let lowest_supported = ReleaseTag::parse(&file.lowest_supported)?.require_for(network)?;
        if lowest_supported > newest {
            return Err(bad("the lowest supported release is above the newest"));
        }
        let issued_at =
            parse_utc(&file.issued).ok_or_else(|| bad("issued is not YYYY-MM-DDTHH:MM:SSZ"))?;
        let expires_at =
            parse_utc(&file.expires).ok_or_else(|| bad("expires is not YYYY-MM-DDTHH:MM:SSZ"))?;
        if expires_at <= issued_at || expires_at - issued_at > MAX_VALIDITY_SECS {
            return Err(bad("it must expire after it is issued, within 180 days"));
        }
        if issued_at > now.saturating_add(CLOCK_SLACK_SECS) {
            return Err(bad(
                "it is issued in the future: check this machine's clock",
            ));
        }
        Ok(Channel {
            network: file.network,
            newest,
            lowest_supported,
            issued: file.issued,
            expires_at,
            expired: now >= expires_at,
            signed_by,
        })
    }

    /// The channel file of `network` and its signature, read from `source` and checked as
    /// [`Channel::open`] does.
    pub fn fetch(
        source: &mut dyn Source,
        keys: &TrustedKeys,
        network: &str,
        now: u64,
    ) -> Result<Channel, UpdateError> {
        let name = channel_name(network);
        let bytes = read_small(source, &name, CHANNEL_MAX)?;
        let sig = signature_name(&name);
        let signature = read_small(source, &sig, SIGNATURE_MAX).map_err(|error| {
            let why = format!("its signature {sig} cannot be read, so it is not trusted ({error})");
            UpdateError::Channel(why)
        })?;
        Channel::open(&bytes, &signature, keys, network, now)
    }

    /// The channel, if it has not expired; otherwise [`UpdateError::ChannelStale`].
    pub fn current(&self) -> Result<&Channel, UpdateError> {
        if self.expired {
            Err(UpdateError::ChannelStale {
                issued: self.issued.clone(),
            })
        } else {
            Ok(self)
        }
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` as seconds since 1970, if the text is exactly that.
pub fn parse_utc(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let shape = bytes.len() == 20
        && bytes.iter().enumerate().all(|(i, &b)| match i {
            4 | 7 => b == b'-',
            10 => b == b'T',
            13 | 16 => b == b':',
            19 => b == b'Z',
            _ => b.is_ascii_digit(),
        });
    if !shape {
        return None;
    }
    let field = |range: std::ops::Range<usize>| text.get(range)?.parse::<u64>().ok();
    let (year, month, day) = (field(0..4)?, field(5..7)?, field(8..10)?);
    let (hour, minute, second) = (field(11..13)?, field(14..16)?, field(17..19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let days_in_month = *month_days.get(usize::try_from(month).ok()?.checked_sub(1)?)?;
    if year < 1970 || day == 0 || day > days_in_month || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // Days since 1970-01-01 from the civil date (the era-based count of proleptic Gregorian days).
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y / 400;
    let year_of_era = y - era * 400;
    let day_of_year = (153 * m + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = (era * 146_097 + day_of_era).checked_sub(719_468)?;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}
