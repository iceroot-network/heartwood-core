//! Addresses: 32 bytes, the tagged hash of a public key's scheme byte and bytes, and their
//! Bech32m text (`docs/spec/primitives.md`, "Address").
//!
//! `address = TH("heartwood/address/v1", u8 scheme || public key bytes)`. The text is
//! `prefix || "1" || 52 data symbols || 6 checksum symbols`: the 32 bytes regrouped from 8 to 5
//! bits with zero padding, no version symbol. The prefix is `ice` on mainnet and `tice` on every
//! other network. Text is written in lower case; all-upper-case input is read as lower case.

use crate::bech32m;
use crate::domain::{DomainTag, tagged_hash};
use crate::errors::AddressError;
use crate::mldsa::AnyPublicKey;
use crate::sig::SchemeId;

/// The number of data symbols of an address text.
const DATA_SYMBOLS: usize = 52;

/// The prefix of an address text: the network's human-readable part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hrp {
    /// Mainnet: `ice`.
    Ice,
    /// The public test network and every development network: `tice`.
    Tice,
}

impl Hrp {
    /// The prefix text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Hrp::Ice => "ice",
            Hrp::Tice => "tice",
        }
    }

    /// The prefix of the lower case text `text`, if it is one of the two.
    pub fn from_text(text: &str) -> Option<Hrp> {
        match text {
            "ice" => Some(Hrp::Ice),
            "tice" => Some(Hrp::Tice),
            _ => None,
        }
    }
}

/// An address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address([u8; 32]);

impl Address {
    /// The all-zero address: the sender of the genesis issuance and the producer of the genesis
    /// block. It is a normal address value.
    pub const ZERO: Address = Address([0; 32]);

    /// The address with the 32 bytes `bytes`.
    pub const fn from_bytes(bytes: [u8; 32]) -> Address {
        Address(bytes)
    }

    /// The address of `key`.
    pub fn from_public_key(key: &AnyPublicKey) -> Address {
        Address::from_key_bytes(key.scheme(), key.as_bytes())
    }

    /// The address of the key bytes `key` under `scheme` (no length prefix on the key).
    pub fn from_key_bytes(scheme: SchemeId, key: &[u8]) -> Address {
        Address(tagged_hash(
            DomainTag::Address,
            &[&[scheme.wire_value()], key],
        ))
    }

    /// The address's 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The Bech32m text, lower case.
    pub fn to_text(&self, hrp: Hrp) -> String {
        // 256 bits give 52 symbols, and the text is 62 or 63 characters, so neither step fails.
        let symbols = bech32m::convert_bits(&self.0, 8, 5, true).unwrap_or_default();
        bech32m::encode(hrp.as_str(), &symbols).unwrap_or_default()
    }

    /// The address in `text` for the network whose prefix is `hrp`. The first failing check
    /// names the refusal: mixed case, format, checksum, wrong network, length, padding.
    pub fn parse(text: &str, hrp: Hrp) -> Result<Address, AddressError> {
        let (prefix, symbols) = bech32m::decode(text)?;
        match Hrp::from_text(&prefix) {
            Some(found) if found == hrp => {}
            Some(_) => return Err(AddressError::WrongNetwork),
            None => return Err(AddressError::Format),
        }
        if symbols.len() != DATA_SYMBOLS {
            return Err(AddressError::Length);
        }
        let bytes = bech32m::convert_bits(&symbols, 5, 8, false).ok_or(AddressError::Padding)?;
        <[u8; 32]>::try_from(bytes.as_slice())
            .map(Address)
            .map_err(|_| AddressError::Padding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn the_zero_address_text_is_the_specified_one() {
        assert_eq!(
            Address::ZERO.to_text(Hrp::Ice),
            "ice1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdauwdc"
        );
        assert_eq!(
            Address::ZERO.to_text(Hrp::Tice),
            "tice1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq6mcvt"
        );
    }

    #[test]
    fn the_texts_are_62_and_63_characters_and_parse_back() {
        let bytes: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let address = Address::from_bytes(bytes);
        let mainnet = address.to_text(Hrp::Ice);
        let other = address.to_text(Hrp::Tice);
        assert_eq!(
            mainnet,
            "ice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0syfhvdp"
        );
        assert_eq!(
            other,
            "tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj"
        );
        assert_eq!((mainnet.len(), other.len()), (62, 63));
        assert_eq!(Address::parse(&mainnet, Hrp::Ice), Ok(address));
        assert_eq!(Address::parse(&other, Hrp::Tice), Ok(address));
        assert_eq!(
            Address::parse(&other.to_ascii_uppercase(), Hrp::Tice),
            Ok(address)
        );
    }

    #[test]
    fn the_refusals_come_in_the_order_of_the_specification() {
        let good = Address::ZERO.to_text(Hrp::Tice);
        assert_eq!(
            Address::parse(&good, Hrp::Ice),
            Err(AddressError::WrongNetwork)
        );
        let mut mixed = good.clone();
        mixed.replace_range(0..1, "T");
        assert_eq!(
            Address::parse(&mixed, Hrp::Tice),
            Err(AddressError::MixedCase)
        );
        let flipped = format!("{}p", &good[..good.len() - 1]);
        assert_eq!(
            Address::parse(&flipped, Hrp::Tice),
            Err(AddressError::Checksum)
        );
        // 31 bytes, a valid checksum.
        let short = bech32m::encode(
            "tice",
            &bech32m::convert_bits(&[7; 31], 8, 5, true).unwrap(),
        )
        .unwrap();
        assert_eq!(Address::parse(&short, Hrp::Tice), Err(AddressError::Length));
        // Padding bits set, a valid checksum.
        let mut symbols = bech32m::convert_bits(&[0; 32], 8, 5, true).unwrap();
        if let Some(last) = symbols.last_mut() {
            *last |= 1;
        }
        let padded = bech32m::encode("tice", &symbols).unwrap();
        assert_eq!(
            Address::parse(&padded, Hrp::Tice),
            Err(AddressError::Padding)
        );
        // Another prefix with a valid checksum, and the empty text.
        let other = bech32m::encode("abc", &symbols).unwrap();
        assert_eq!(Address::parse(&other, Hrp::Tice), Err(AddressError::Format));
        assert_eq!(Address::parse("", Hrp::Tice), Err(AddressError::Format));
    }

    #[test]
    fn the_address_of_a_key_is_the_tagged_hash_of_its_scheme_and_bytes() {
        let public_key = crate::test_support::example_key("alice");
        let key = public_key.as_bytes().to_vec();
        let address = Address::from_public_key(&public_key);
        assert_eq!(
            hex::encode(address.as_bytes()),
            "766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b724"
        );
        assert_eq!(address, Address::from_key_bytes(SchemeId::MlDsa65, &key));
        assert_eq!(
            address.to_text(Hrp::Ice),
            "ice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujq9delzh"
        );
        assert_eq!(
            address.to_text(Hrp::Tice),
            "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry"
        );
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn the_text_round_trips_for_every_address(bytes: [u8; 32]) {
                let address = Address::from_bytes(bytes);
                for hrp in [Hrp::Ice, Hrp::Tice] {
                    let text = address.to_text(hrp);
                    prop_assert_eq!(text.len(), if hrp == Hrp::Ice { 62 } else { 63 });
                    prop_assert_eq!(Address::parse(&text, hrp), Ok(address));
                    prop_assert_eq!(
                        Address::parse(&text.to_ascii_uppercase(), hrp),
                        Ok(address)
                    );
                }
                prop_assert_eq!(
                    Address::parse(&address.to_text(Hrp::Ice), Hrp::Tice),
                    Err(AddressError::WrongNetwork)
                );
            }

            #[test]
            fn any_text_gives_an_address_or_a_typed_refusal(text in "\\PC{0,100}") {
                // No panic and no accepted text that does not parse back to itself.
                if let Ok(address) = Address::parse(&text, Hrp::Tice) {
                    prop_assert_eq!(address.to_text(Hrp::Tice), text.to_ascii_lowercase());
                }
            }

            #[test]
            fn one_changed_symbol_is_never_accepted(
                bytes: [u8; 32],
                position in 5usize..63,
                replacement in 0usize..32,
            ) {
                let text = Address::from_bytes(bytes).to_text(Hrp::Tice);
                let alphabet = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
                let mut changed = text.clone().into_bytes();
                let new = alphabet[replacement];
                prop_assume!(changed[position] != new);
                changed[position] = new;
                let changed = String::from_utf8(changed).unwrap();
                prop_assert_eq!(
                    Address::parse(&changed, Hrp::Tice),
                    Err(AddressError::Checksum)
                );
            }
        }
    }
}
