//! Errors of the primitives: hex, keys, signatures, addresses, amounts, asset ids, names and roles.
//!
//! Every refusal that the specification names has a stable lowercase code (`code`), which the
//! vectors and the node API carry.

use thiserror::Error;

/// Text that is not the hex encoding of the expected bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HexError {
    /// The text has an odd number of characters.
    #[error("hex text has an odd length")]
    OddLength,
    /// A character is not a hex digit.
    #[error("invalid hex character at index {index}")]
    InvalidCharacter {
        /// Index of the character in the text.
        index: usize,
    },
    /// The text decodes to the wrong number of bytes.
    #[error("expected {expected} bytes, got {actual}")]
    WrongLength {
        /// Bytes expected.
        expected: usize,
        /// Bytes decoded.
        actual: usize,
    },
}

/// A public key was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyError {
    /// The bytes are not a public key.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// The key text is not hex of the right length.
    #[error("invalid key encoding: {0}")]
    Hex(#[from] HexError),
}

/// A signature could not be made or parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SigError {
    /// A signature does not have the length of its scheme.
    #[error("a signature has the wrong length, got {actual} bytes")]
    InvalidLength {
        /// Bytes given.
        actual: usize,
    },
    /// The operating system could not supply random bytes for a seed.
    #[error("no random bytes available")]
    Randomness,
    /// No signature exists for this key and message, or the signature made did not pass the
    /// cross-check.
    #[error("signing failed")]
    SigningFailed,
    /// A scheme byte on the wire that names no scheme (0 and every byte not assigned).
    #[error("the scheme byte {byte} names no signature scheme")]
    UnknownScheme {
        /// The byte.
        byte: u8,
    },
}

/// A Bech32m text was refused (BIP-350, with the refusal order of the specification).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Bech32Error {
    /// Both an ASCII upper case and an ASCII lower case letter occur.
    #[error("the text mixes upper and lower case")]
    MixedCase,
    /// A character outside 33 to 126, no separator, an empty prefix, fewer than six data
    /// characters, a character outside the alphabet or more than 90 characters.
    #[error("the text is not in the Bech32 format")]
    Format,
    /// The checksum does not verify.
    #[error("the checksum does not verify")]
    Checksum,
}

impl Bech32Error {
    /// The stable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Bech32Error::MixedCase => "mixed_case",
            Bech32Error::Format => "bad_format",
            Bech32Error::Checksum => "bad_checksum",
        }
    }
}

/// An address text was refused. The variants are in the order the checks run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AddressError {
    /// Both an ASCII upper case and an ASCII lower case letter occur.
    #[error("the address text mixes upper and lower case")]
    MixedCase,
    /// The text is not Bech32 text, or its prefix is neither `ice` nor `tice`.
    #[error("the address text is not in the Bech32 format")]
    Format,
    /// The checksum does not verify.
    #[error("the address checksum does not verify")]
    Checksum,
    /// The prefix is `ice` or `tice` but not the one the network expects.
    #[error("the address belongs to another network")]
    WrongNetwork,
    /// The data are not 52 symbols.
    #[error("the address does not have 52 data symbols")]
    Length,
    /// The four padding bits of the last symbol are not zero.
    #[error("the padding bits of the address are not zero")]
    Padding,
}

impl AddressError {
    /// The stable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            AddressError::MixedCase => "mixed_case",
            AddressError::Format => "bad_format",
            AddressError::Checksum => "bad_checksum",
            AddressError::WrongNetwork => "wrong_network",
            AddressError::Length => "bad_length",
            AddressError::Padding => "bad_padding",
        }
    }
}

impl From<Bech32Error> for AddressError {
    fn from(error: Bech32Error) -> AddressError {
        match error {
            Bech32Error::MixedCase => AddressError::MixedCase,
            Bech32Error::Format => AddressError::Format,
            Bech32Error::Checksum => AddressError::Checksum,
        }
    }
}

/// An amount was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AmountError {
    /// The text is not a decimal amount: empty, not only ASCII digits, or a leading zero.
    #[error("the amount text is not a decimal number of base units")]
    BadText,
    /// The value does not fit in 128 bits.
    #[error("the amount does not fit in 128 bits")]
    Overflow,
}

impl AmountError {
    /// The stable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            AmountError::BadText => "bad_amount_text",
            AmountError::Overflow => "amount_overflow",
        }
    }
}

/// An asset id text was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AssetError {
    /// A character outside `0-9a-f`.
    #[error("the asset id has a character that is not lowercase hexadecimal")]
    BadHex,
    /// Lowercase hexadecimal of a length other than 64 digits.
    #[error("the asset id is not 64 hexadecimal digits")]
    BadLength,
}

impl AssetError {
    /// The stable refusal code of the vectors.
    pub const fn code(self) -> &'static str {
        match self {
            AssetError::BadHex => "bad_hex",
            AssetError::BadLength => "bad_length",
        }
    }
}

/// A name was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NameError {
    /// Not 1 to 20 bytes of `a` to `z`, or cut short on the wire.
    #[error("a name is 1 to 20 lower case ASCII letters")]
    BadName,
}

impl NameError {
    /// The stable refusal code.
    pub const fn code(self) -> &'static str {
        "bad_name"
    }
}

/// A key role byte was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RoleError {
    /// Role 4, used by an earlier format and retired.
    #[error("the key role 4 is retired")]
    Retired,
    /// A role byte above 3 other than 4.
    #[error("the key role {byte} is unknown")]
    Unknown {
        /// The byte.
        byte: u8,
    },
}

impl RoleError {
    /// The stable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            RoleError::Retired => "retired_role",
            RoleError::Unknown { .. } => "unknown_role",
        }
    }
}

/// A genesis ceremony id could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CeremonyError {
    /// The network name is empty, longer than 255 bytes, or not ASCII.
    #[error("the network name must be 1 to 255 ASCII bytes")]
    BadNetworkName,
}

impl CeremonyError {
    /// The stable refusal code.
    pub const fn code(self) -> &'static str {
        "bad_length"
    }
}
