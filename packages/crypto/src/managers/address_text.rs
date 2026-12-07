//! Address text (Bech32m, BIP-350) as the milestone loader needs it: the 32 bytes of a donation
//! address from its text, with the refusal order of `docs/spec/primitives.md`. The address type
//! of `heartwood-primitives` owns the rule; this module maps its refusals to the loader's codes.

use heartwood_primitives::Address;
use heartwood_primitives::errors::AddressError;

use crate::errors::ConfigCode;
use crate::managers::Hrp;

/// The 32 bytes of the address in `text`, or the first refusal: `mixed_case`, `bad_format`,
/// `bad_checksum`, `wrong_network`, `bad_length`, `bad_padding`.
pub(crate) fn parse(text: &str, expected: Hrp) -> Result<[u8; 32], ConfigCode> {
    Address::parse(text, expected)
        .map(|address| *address.as_bytes())
        .map_err(|error| match error {
            AddressError::MixedCase => ConfigCode::MixedCase,
            AddressError::Format => ConfigCode::BadFormat,
            AddressError::Checksum => ConfigCode::BadChecksum,
            AddressError::WrongNetwork => ConfigCode::WrongNetwork,
            AddressError::Length => ConfigCode::BadLength,
            AddressError::Padding => ConfigCode::BadPadding,
        })
}

/// The Bech32m text of `address` under `hrp`: 52 symbols and the checksum.
#[cfg(test)]
pub(crate) fn text(address: &[u8; 32], hrp: Hrp) -> String {
    Address::from_bytes(*address).to_text(hrp)
}
