//! `SWAP` (3 / 11): the rule, `docs/spec/assets.md` section 11 ("The swap").
//!
//! The taker's witness (stage 2) and the pause filter come first. Then the swap's own checks (stage
//! 3), cheap checks first, in this order: the maker is not the taker (`swap_self_trade`); both
//! assets are registered (`asset_not_found`); the block height is below `expiry_height`
//! (`offer_expired`); the maker's nonce equals `maker_nonce` and is below 2^64 - 1
//! (`offer_nonce_mismatch` for both); the maker's key (`offer_key_mismatch`): when the maker has no
//! key on record the offer's first entry carries one whose address is `maker`, and that key is
//! introduced with the rows of `operations.md` section 6 (`key_is_validator_key`, `key_in_use`), and
//! when the maker has any key no key is carried; the maker holds `give_amount` of `give_asset`
//! (`maker_insufficient_balance`); the taker holds `want_amount` of `want_asset` when that asset is
//! not ROOT (`insufficient_balance`). The taker's base checks follow (stage 4), with a ROOT
//! `want_asset` in the cover as a checked sum, and last the offer's witness against the maker's keys
//! over the offer message (stage 5): a wrong member set and a wrong signature are both
//! `offer_invalid_signature`.
//!
//! Effects: debit the maker `give_amount` of `give_asset`, debit the taker `want_amount` of
//! `want_asset`, credit the taker `give_amount`, credit the maker `want_amount`, set the maker's
//! nonce to `maker_nonce + 1`, and when a key was carried make it the maker's account key and add it
//! to the key index. Every change goes through the ledger's journaled mutators, so the revert of the
//! scope restores both accounts, the nonce and the key index exactly. The taker pays the fee.

use heartwood_crypto::assets::Swap;
use heartwood_crypto::transactions::{Authentication, VerifyError, verify_offer_witness};
use heartwood_primitives::{Address, Amount};
use heartwood_state::accounts::AuthRecord;
use heartwood_state::{Ledger, Refusal};

use super::assets::authority::{guard_with, slot_of};
use super::authorization::{
    advance_holder_nonce, bind_carried_key, check_carried_key, holder_nonce_matches,
};
use crate::errors::TxError;
use crate::handlers::{OperationRule, TxEnv, held};

/// The maker's authentication record: none for an account with no key on record (one that does not
/// exist included).
fn record_of(ledger: &Ledger, maker: &Address) -> AuthRecord {
    ledger
        .account(maker)
        .map_or(AuthRecord::None, |account| account.auth().clone())
}

/// The rule of `SWAP`.
#[derive(Debug, Clone, Copy)]
pub struct SwapRule;

impl OperationRule for SwapRule {
    type Body = Swap;

    fn check(env: &TxEnv<'_>, ledger: &Ledger, body: &Swap) -> Result<(), TxError> {
        guard_with(env, |features| features.swaps)?;
        let offer = body.offer();
        let maker = *offer.maker();
        if maker == env.sender {
            return Err(Refusal::SwapSelfTrade.into());
        }
        slot_of(ledger, offer.give_asset())?;
        slot_of(ledger, offer.want_asset())?;
        if env.ctx.height >= offer.expiry_height() {
            return Err(Refusal::OfferExpired.into());
        }
        if !holder_nonce_matches(ledger.account(&maker), offer.maker_nonce()) {
            return Err(Refusal::OfferNonceMismatch.into());
        }
        match (record_of(ledger, &maker).is_none(), body.carried_key()) {
            // No key on record: the offer carries the maker's key, whose address is `maker`.
            (true, Some(key)) => {
                if Address::from_public_key(key) != maker {
                    return Err(Refusal::OfferKeyMismatch.into());
                }
                check_carried_key(ledger, key)?;
            }
            (true, None) | (false, Some(_)) => return Err(Refusal::OfferKeyMismatch.into()),
            (false, None) => {}
        }
        if held(ledger, &maker, *offer.give_asset()) < Amount::new(offer.give_amount()) {
            return Err(Refusal::MakerInsufficientBalance.into());
        }
        let want = *offer.want_asset();
        if !want.is_root() && held(ledger, &env.sender, want) < Amount::new(offer.want_amount()) {
            return Err(Refusal::InsufficientBalance.into());
        }
        Ok(())
    }

    fn root_moved(body: &Swap) -> Result<Amount, TxError> {
        let offer = body.offer();
        if offer.want_asset().is_root() {
            Ok(Amount::new(offer.want_amount()))
        } else {
            Ok(Amount::ZERO)
        }
    }

    fn verify_embedded(env: &TxEnv<'_>, ledger: &Ledger, body: &Swap) -> Result<(), TxError> {
        let maker = *body.offer().maker();
        let required = match (
            record_of(ledger, &maker).authentication(),
            body.carried_key(),
        ) {
            (Some(record), _) => record,
            (None, Some(key)) => Authentication::Key(key.clone()),
            (None, None) => return Err(Refusal::OfferInvalidSignature.into()),
        };
        match verify_offer_witness(body, &required, env.ctx.scope, env.ctx.policy) {
            Ok(()) => Ok(()),
            Err(VerifyError::Unavailable) => Err(TxError::Unjudged),
            Err(VerifyError::WitnessMembers | VerifyError::BadSignature { .. }) => {
                Err(Refusal::OfferInvalidSignature.into())
            }
        }
    }

    fn effects(env: &TxEnv<'_>, ledger: &mut Ledger, body: &Swap) -> Result<(), TxError> {
        let offer = body.offer();
        let maker = *offer.maker();
        let (give, want) = (*offer.give_asset(), *offer.want_asset());
        let (give_amount, want_amount) = (
            Amount::new(offer.give_amount()),
            Amount::new(offer.want_amount()),
        );
        ledger.debit(maker, give, give_amount)?;
        ledger.debit(env.sender, want, want_amount)?;
        ledger.credit_asset(env.sender, give, give_amount)?;
        ledger.credit_asset(maker, want, want_amount)?;
        advance_holder_nonce(ledger, maker)?;
        if let Some(key) = body.carried_key() {
            bind_carried_key(ledger, maker, key)?;
        }
        Ok(())
    }
}
