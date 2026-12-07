//! Building, pricing and signing one transaction.
//!
//! The operations are built with the builders of `heartwood-crypto`, which write each body and
//! read it again under the milestone's rules, so a body the rules refuse is refused here. The fee
//! is the floor of `fees.md` for the transaction as signed: the transaction is built once with a
//! fee of 0, which has the same length as any fee (the fee is a fixed-width field), the floor is
//! computed for it, and it is built again. Signatures are the deterministic form of ML-DSA-65, so
//! that the bytes of a transaction follow from the seed. They verify under the same rules as a
//! hedged signature.

use heartwood_crypto::Params;
use heartwood_crypto::assets::{SwapOffer, TimeLockBounds};
use heartwood_crypto::transactions::builders::{BuildError, Builder};
use heartwood_crypto::transactions::types::proof_digest;
use heartwood_crypto::transactions::types::{AuthorizationEntry, Operation, ProvenKey};
use heartwood_crypto::transactions::{
    MemberKey, Transaction, TxRules, UnsignedTransaction, VoteLimits, Witness, public_key_of,
    signing_payload,
};
use heartwood_crypto::utils::fee_floor::minimum_fee_of;
use heartwood_primitives::SigningScope;
use heartwood_primitives::mldsa::sign_deterministic;
use heartwood_primitives::signing::{SigningTag, name_transfer_message};
use heartwood_primitives::{Address, Amount, AnySecretKey, AnySignature, KeyRole, Name, SchemeId};

use crate::{Error, Result, fail};

/// The rules the decoder reads a transaction by, from the milestone's values for the block at
/// `params`: the listed formats, the longest transaction, the most witness entries and the vote
/// limits. A value the milestone does not set keeps the decoder's default.
pub fn tx_rules(params: &Params) -> TxRules {
    let defaults = TxRules::default();
    TxRules {
        listed_formats: params
            .transaction_formats
            .clone()
            .unwrap_or(defaults.listed_formats),
        max_transaction_bytes: params
            .max_transaction_bytes
            .and_then(|bytes| usize::try_from(bytes).ok())
            .unwrap_or(defaults.max_transaction_bytes),
        max_witness_entries: params
            .multisig_max_keys
            .unwrap_or(defaults.max_witness_entries),
        in_genesis: false,
        evidence_active: params.rules_from == Some(true),
        seedbed: params.seedbed_features(),
        time_locks: TimeLockBounds::in_force(params),
        votes: params.vote.map_or(defaults.votes, |vote| VoteLimits {
            min_entries: usize::from(vote.min_entries),
            max_entries: usize::from(vote.max_entries),
            max_basis_points: vote.max_basis_points_per_validator,
            max_content_bytes: usize::from(vote.max_content_bytes),
        }),
    }
}

/// What a transaction pays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fee {
    /// Exactly the floor.
    Floor,
    /// One base unit under the floor, for a transaction whose floor is above 0.
    UnderFloor,
    /// Twice the floor (at least one base unit more): a transaction that outbids another of the
    /// same sender and nonce, or of the same offer.
    Double,
    /// `n` times the floor (at least the floor): the fee that outbids a swap of the same offer
    /// that pays `n - 1` times it, as the griefing case's rounds do.
    Multiple(u32),
    /// Exactly `n` base units, whatever the floor is: the price of another transaction (the floor of
    /// a shorter transfer, as the cases of a fee that is too low pay), taken from [`Maker::floor`].
    Exactly(u128),
}

/// The values every transaction of a plan shares: the chain, the rules and the height of the
/// block the transactions are priced for.
pub struct Maker<'a> {
    scope: &'a SigningScope,
    params: &'a Params,
    rules: TxRules,
    height: u32,
}

/// What a body is built with: the builder of the transaction, and the signatures of the proofs
/// and the authorization that the builder would make hedged.
pub struct Body<'a> {
    /// The builder of the transaction, for the operations.
    pub builder: Builder<'a>,
    sender: Address,
    nonce: u64,
    scope: &'a SigningScope,
}

impl Body<'_> {
    /// The proof of possession of `secret`'s key for `role`, signed deterministically.
    pub fn prove(&self, role: KeyRole, secret: &AnySecretKey) -> Result<ProvenKey> {
        let key = public_key_of(secret);
        let digest = proof_digest(role, self.sender.as_bytes(), self.nonce, &key);
        let message = self.scope.message(SigningTag::Proof(role), &digest);
        let proof = sign(secret, message.as_bytes())?;
        Ok(ProvenKey { key, proof })
    }

    /// The authorization of a claim of `name` by this transaction's sender from `holder`, signed
    /// deterministically by each of the holder's `keys`.
    pub fn authorize(
        &self,
        name: &str,
        holder: Address,
        holder_nonce: u64,
        expiry: u32,
        keys: &[MemberKey<'_>],
    ) -> Result<Vec<AuthorizationEntry>> {
        let name = Name::new(name).map_err(fail("a name"))?;
        let message = name_transfer_message(
            &name,
            &holder,
            &self.sender,
            holder_nonce,
            expiry,
            &self.scope.chain,
            self.scope.context,
        );
        keys.iter()
            .map(|key| {
                Ok(AuthorizationEntry {
                    member: key.member,
                    signature: sign(key.secret, message.as_bytes())?,
                })
            })
            .collect()
    }
}

impl Body<'_> {
    /// The maker's witness for `offer`: every key signs the offer's message in `scope` (the
    /// transaction's own scope when none is given), deterministically, by increasing member. The
    /// first entry carries the maker's key when `carry_key` says so (the maker's account has no
    /// key on chain). A scope of another chain makes an honest offer that this chain refuses.
    pub fn offer_witness(
        &self,
        offer: &SwapOffer,
        keys: &[MemberKey<'_>],
        carry_key: bool,
        scope: Option<&SigningScope>,
    ) -> Result<Vec<Witness>> {
        let scope = scope.unwrap_or(self.scope);
        let message = scope.message(SigningTag::Offer, offer.id().as_bytes());
        keys.iter()
            .map(|key| {
                Ok(Witness {
                    scheme: SchemeId::MlDsa65,
                    member: key.member,
                    public_key: (carry_key && key.member == 0).then(|| public_key_of(key.secret)),
                    signature: sign(key.secret, message.as_bytes())?,
                })
            })
            .collect()
    }
}

/// The deterministic signature of `message` by `secret`.
fn sign(secret: &AnySecretKey, message: &[u8]) -> Result<AnySignature> {
    let AnySecretKey::MlDsa65(seed) = secret;
    sign_deterministic(seed, &[], message).map_err(fail("signing"))
}

fn build_error(error: BuildError) -> Error {
    match error.code() {
        Some(code) => Error(format!("the transaction is refused ({code}): {error}")),
        None => Error(error.to_string()),
    }
}

impl<'a> Maker<'a> {
    /// A maker for transactions of the block at `height`, judged by `params`.
    pub fn new(scope: &'a SigningScope, params: &'a Params, height: u32) -> Maker<'a> {
        Maker {
            scope,
            params,
            rules: tx_rules(params),
            height,
        }
    }

    /// The height the fees are priced for.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The transaction of `sender` with `nonce`, signed by `signers` (their members in
    /// increasing order; the account key is carried when the nonce is 1), whose body `body`
    /// builds, paying `fee`.
    pub fn make(
        &self,
        sender: Address,
        nonce: u64,
        signers: &[MemberKey<'_>],
        fee: Fee,
        body: &dyn Fn(&Body<'_>) -> Result<UnsignedTransaction<Operation>>,
    ) -> Result<Transaction<Operation>> {
        let floor = self.floor(sender, nonce, signers, body)?;
        let at = |amount: u128| self.priced(sender, nonce, signers, amount, body);
        match fee {
            Fee::Floor => at(floor),
            Fee::Double => at(floor.saturating_mul(2).max(floor.saturating_add(1))),
            Fee::Multiple(n) => at(floor.saturating_mul(n.max(1).into())),
            Fee::UnderFloor if floor > 0 => at(floor - 1),
            Fee::UnderFloor => Err(Error(
                "this operation has no fee floor to go under".to_owned(),
            )),
            Fee::Exactly(n) => at(n),
        }
    }

    /// The transaction of `sender` with `nonce` whose body `body` builds, paying `amount`.
    fn priced(
        &self,
        sender: Address,
        nonce: u64,
        signers: &[MemberKey<'_>],
        amount: u128,
        body: &dyn Fn(&Body<'_>) -> Result<UnsignedTransaction<Operation>>,
    ) -> Result<Transaction<Operation>> {
        let builder = Builder::new(sender, nonce, Amount::new(amount), self.scope, &self.rules);
        let context = Body {
            builder,
            sender,
            nonce,
            scope: self.scope,
        };
        let unsigned = body(&context)?;
        self.sign(&unsigned, signers)
    }

    /// The fee floor of the transaction of `sender` with `nonce` whose body `body` builds, signed by
    /// `signers`: the transaction is built once with a fee of 0, which has the length of any fee.
    pub fn floor(
        &self,
        sender: Address,
        nonce: u64,
        signers: &[MemberKey<'_>],
        body: &dyn Fn(&Body<'_>) -> Result<UnsignedTransaction<Operation>>,
    ) -> Result<u128> {
        let unpriced = self.priced(sender, nonce, signers, 0, body)?;
        minimum_fee_of(
            &unpriced.unsigned().operation,
            unpriced.len(),
            unpriced.signature_count(),
            self.height,
            self.params,
        )
        .map_err(fail("the fee floor"))
    }

    /// Sign `unsigned` deterministically with every key of `keys` and assemble the transaction.
    fn sign(
        &self,
        unsigned: &UnsignedTransaction<Operation>,
        keys: &[MemberKey<'_>],
    ) -> Result<Transaction<Operation>> {
        let id = unsigned.id().map_err(fail("the transaction id"))?;
        let payload = signing_payload(&id, self.scope);
        let mut witnesses = Vec::with_capacity(keys.len());
        for key in keys {
            let carry = unsigned.nonce == 1 && key.member == 0;
            witnesses.push(Witness {
                scheme: SchemeId::MlDsa65,
                member: key.member,
                public_key: carry.then(|| public_key_of(key.secret)),
                signature: sign(key.secret, payload.as_bytes())?,
            });
        }
        Transaction::from_parts(unsigned, &witnesses, &self.rules).map_err(fail("assembling"))
    }
}

/// Run a builder step and turn its error into the generator's.
pub fn built<T>(result: std::result::Result<T, BuildError>) -> Result<T> {
    result.map_err(build_error)
}
