//! The body of `SWAP` (3/11): the maker's complete signed offer (`docs/spec/assets.md`, sections
//! 4.9 and 6).
//!
//! The offer's 141 unsigned bytes are `offer_version (1) ‖ maker (32) ‖ give_asset (32) ‖
//! give_amount (u128) ‖ want_asset (32) ‖ want_amount (u128) ‖ expiry_height (u32) ‖ maker_nonce
//! (u64)`, checked in byte order as each is read: the version (`invalid_offer_version`), the give
//! amount (`amount_zero`), the want asset against the give asset (`swap_same_asset`), the want
//! amount (`amount_zero`). The witness follows, read by the reader of a transaction's witness with
//! the same field checks in the same order; only the key rule is the offer's own: a key only on the
//! first entry, which must then be member 0 (`key_not_allowed`) and not a weak key (`key_t1_zero`),
//! judged before a key on a later entry (`key_not_allowed`), once every entry has been read.
//!
//! The witness limit is the milestone's `multisig.maxKeys`, which the caller passes. Nothing here
//! makes or checks a signature: the offer's signing message and the check of its witness against
//! the maker's keys are the swap rule's.

use heartwood_primitives::{Address, AnyPublicKey, AnySignature, AssetId, SchemeId};

use super::AssetBodyError;
use super::bodies::{body_bytes, finish, read_address, read_asset, read_u128, whole};
use super::fields::check_amount;
use super::id::OfferId;
use crate::transactions::codec::{
    RawEntry, WITNESS_KEY_LEN, WITNESS_SIGNATURE_LEN, Witness, read_entries, write_entry,
};
use crate::utils::bytes::{Reader, Writer};

/// The one version of an offer.
pub const OFFER_VERSION: u8 = 1;

/// The terms of an offer: the maker gives `give_amount` of `give_asset` for `want_amount` of
/// `want_asset`, until `expiry_height`, while its nonce is `maker_nonce`. The two assets differ and
/// both amounts are at least 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapOffer {
    maker: Address,
    give_asset: AssetId,
    give_amount: u128,
    want_asset: AssetId,
    want_amount: u128,
    expiry_height: u32,
    maker_nonce: u64,
}

impl SwapOffer {
    /// An offer, checked in byte order: the give amount (`amount_zero`), the want asset against
    /// the give asset (`swap_same_asset`), the want amount (`amount_zero`).
    pub fn new(
        maker: Address,
        give_asset: AssetId,
        give_amount: u128,
        want_asset: AssetId,
        want_amount: u128,
        expiry_height: u32,
        maker_nonce: u64,
    ) -> Result<SwapOffer, AssetBodyError> {
        let give_amount = check_amount(give_amount)?;
        check_assets_differ(&give_asset, &want_asset)?;
        let want_amount = check_amount(want_amount)?;
        Ok(SwapOffer {
            maker,
            give_asset,
            give_amount,
            want_asset,
            want_amount,
            expiry_height,
            maker_nonce,
        })
    }

    /// The maker's address.
    pub fn maker(&self) -> &Address {
        &self.maker
    }

    /// The asset the maker gives.
    pub fn give_asset(&self) -> &AssetId {
        &self.give_asset
    }

    /// The amount the maker gives, in base units.
    pub fn give_amount(&self) -> u128 {
        self.give_amount
    }

    /// The asset the maker wants.
    pub fn want_asset(&self) -> &AssetId {
        &self.want_asset
    }

    /// The amount the maker wants, in base units.
    pub fn want_amount(&self) -> u128 {
        self.want_amount
    }

    /// The first height at which the offer no longer executes.
    pub fn expiry_height(&self) -> u32 {
        self.expiry_height
    }

    /// The maker's nonce when it signed.
    pub fn maker_nonce(&self) -> u64 {
        self.maker_nonce
    }

    /// Read the 141 unsigned bytes, each field checked as soon as it is read.
    pub fn read(reader: &mut Reader<'_>) -> Result<SwapOffer, AssetBodyError> {
        if reader.u8()? != OFFER_VERSION {
            return Err(AssetBodyError::InvalidOfferVersion);
        }
        let maker = read_address(reader)?;
        let give_asset = read_asset(reader)?;
        let give_amount = check_amount(read_u128(reader)?)?;
        let want_asset = read_asset(reader)?;
        check_assets_differ(&give_asset, &want_asset)?;
        let want_amount = check_amount(read_u128(reader)?)?;
        let expiry_height = reader.u32_le()?;
        let maker_nonce = reader.u64_le()?;
        Ok(SwapOffer {
            maker,
            give_asset,
            give_amount,
            want_asset,
            want_amount,
            expiry_height,
            maker_nonce,
        })
    }

    /// Append the 141 unsigned bytes.
    pub fn write(&self, writer: &mut Writer) {
        writer.u8(OFFER_VERSION);
        writer.bytes(self.maker.as_bytes());
        writer.bytes(self.give_asset.as_bytes());
        writer.bytes(&self.give_amount.to_le_bytes());
        writer.bytes(self.want_asset.as_bytes());
        writer.bytes(&self.want_amount.to_le_bytes());
        writer.u32_le(self.expiry_height);
        writer.u64_le(self.maker_nonce);
    }

    /// The 141 unsigned bytes.
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        finish(|writer| self.write(writer))
    }

    /// The offer's id: `TH("heartwood/offer-id/v1", the 141 unsigned bytes)`.
    pub fn id(&self) -> OfferId {
        OfferId::of_unsigned(&self.unsigned_bytes())
    }
}

fn check_assets_differ(give: &AssetId, want: &AssetId) -> Result<(), AssetBodyError> {
    if give == want {
        return Err(AssetBodyError::SwapSameAsset);
    }
    Ok(())
}

/// The offer's key rule over entries that have all been read: the first entry first (a key there
/// only on member 0, `key_not_allowed`, and not a weak key, `key_t1_zero`), then a key on any later
/// entry (`key_not_allowed`). Returns the first entry's key, if it carries one.
fn judge_keys(entries: &[RawEntry<'_>]) -> Result<Option<AnyPublicKey>, AssetBodyError> {
    let Some((first, rest)) = entries.split_first() else {
        return Err(AssetBodyError::WitnessCountZero);
    };
    let carried = match first.key {
        Some(_) if first.member != 0 => return Err(AssetBodyError::KeyNotAllowed),
        Some(bytes) => Some(
            AnyPublicKey::from_bytes(SchemeId::MlDsa65, bytes)
                .map_err(|_| AssetBodyError::KeyT1Zero)?,
        ),
        None => None,
    };
    if rest.iter().any(|entry| entry.key.is_some()) {
        return Err(AssetBodyError::KeyNotAllowed);
    }
    Ok(carried)
}

/// The same rules over built entries, in the reader's order: the count, each entry's member and
/// lengths, then the key rule.
fn check_witness(witness: &[Witness], max_entries: u8) -> Result<(), AssetBodyError> {
    match u8::try_from(witness.len()) {
        Ok(0) => return Err(AssetBodyError::WitnessCountZero),
        Ok(count) if count <= max_entries => {}
        _ => return Err(AssetBodyError::WitnessCountHigh),
    }
    let mut previous: Option<u8> = None;
    for entry in witness {
        if entry.scheme != SchemeId::MlDsa65 {
            return Err(AssetBodyError::BadScheme);
        }
        if entry.member >= max_entries {
            return Err(AssetBodyError::MemberOutOfRange);
        }
        if previous.is_some_and(|p| entry.member <= p) {
            return Err(AssetBodyError::MemberOrder);
        }
        previous = Some(entry.member);
        if entry
            .public_key
            .as_ref()
            .is_some_and(|key| key.as_bytes().len() != WITNESS_KEY_LEN)
        {
            return Err(AssetBodyError::BadKeyLength);
        }
        if entry.signature.as_bytes().len() != WITNESS_SIGNATURE_LEN {
            return Err(AssetBodyError::BadSignatureLength);
        }
    }
    let (first, rest) = witness
        .split_first()
        .ok_or(AssetBodyError::WitnessCountZero)?;
    if (first.public_key.is_some() && first.member != 0)
        || rest.iter().any(|entry| entry.public_key.is_some())
    {
        return Err(AssetBodyError::KeyNotAllowed);
    }
    Ok(())
}

/// `SWAP`: the offer's unsigned bytes and its witness, exactly as the maker signed them. The
/// taker is the transaction's sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swap {
    offer: SwapOffer,
    witness: Vec<Witness>,
}

impl Swap {
    /// A swap body of `offer` signed by `witness`, under the witness limit `max_witness_entries`
    /// (`multisig.maxKeys` of the milestone in force). The witness is checked as the reader checks
    /// it; its signatures are not.
    pub fn new(
        offer: SwapOffer,
        witness: Vec<Witness>,
        max_witness_entries: u8,
    ) -> Result<Swap, AssetBodyError> {
        check_witness(&witness, max_witness_entries)?;
        Ok(Swap { offer, witness })
    }

    /// The offer.
    pub fn offer(&self) -> &SwapOffer {
        &self.offer
    }

    /// The offer's witness entries, by increasing member.
    pub fn witness(&self) -> &[Witness] {
        &self.witness
    }

    /// The key the offer's first entry carries, if any (the maker's, when its account has none).
    pub fn carried_key(&self) -> Option<&AnyPublicKey> {
        self.witness
            .first()
            .and_then(|entry| entry.public_key.as_ref())
    }

    /// Read the body: the offer's unsigned bytes, then its witness and the offer's key rule.
    pub fn read(reader: &mut Reader<'_>, max_witness_entries: u8) -> Result<Swap, AssetBodyError> {
        let offer = SwapOffer::read(reader)?;
        let entries = read_entries(reader, max_witness_entries)?;
        let mut carried = judge_keys(&entries)?;
        let mut witness = Vec::with_capacity(entries.len());
        for entry in &entries {
            let signature = AnySignature::from_bytes(SchemeId::MlDsa65, entry.signature)
                .map_err(|_| AssetBodyError::BadSignatureLength)?;
            witness.push(Witness {
                scheme: SchemeId::MlDsa65,
                member: entry.member,
                public_key: carried.take(),
                signature,
            });
        }
        Ok(Swap { offer, witness })
    }

    /// Read a whole body.
    pub fn from_bytes(bytes: &[u8], max_witness_entries: u8) -> Result<Swap, AssetBodyError> {
        whole(bytes, |reader| Swap::read(reader, max_witness_entries))
    }

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) {
        self.offer.write(writer);
        // At most the witness limit, a u8 (`new` and `read`).
        writer.u8(u8::try_from(self.witness.len()).unwrap_or(u8::MAX));
        for entry in &self.witness {
            write_entry(writer, entry);
        }
    }

    body_bytes!(to_bytes);
}

#[cfg(test)]
mod tests;
