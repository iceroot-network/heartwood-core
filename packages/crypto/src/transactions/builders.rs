//! Building new transactions: one constructor for each of the fourteen operations, the proofs of
//! possession the key operations carry, the authorization a name claim carries, and the signing.
//!
//! A [`Builder`] holds what every transaction of an account shares: the sender, the nonce, the fee,
//! the memo, the signing scope (the chain and the genesis hash or ceremony id the signatures are
//! bound to) and the decoder's rules. Each constructor returns an [`UnsignedTransaction`] whose body
//! has been written and read again by the body reader under those rules, so a body the rules refuse
//! (a vote that does not sum to 10,000, a transfer of zero) is refused here and not at the node;
//! [`Builder::sign`] then signs and decodes the whole transaction, so the transaction it returns is
//! one the decoder accepts. The fee is the caller's: the floor of `fees.md` is not computed here.
//!
//! The genesis issuance has no sender, nonce, fee or witness: [`genesis_issue`] builds it and
//! [`assemble_genesis`] makes it a transaction for the genesis block. The evidence transaction has
//! none either: [`evidence_transaction`] builds it from an object; anyone may.

use heartwood_primitives::errors::{NameError, SigError};
use heartwood_primitives::signing::{
    self, AnySecretKey, SigningScope, SigningTag, name_transfer_message,
};
use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, KeyRole, Name, SchemeId};
use thiserror::Error;

use super::codec::{
    EncodeError, Memo, MemoError, Transaction, TxRules, UnsignedTransaction, Witness,
};
use super::signer::{MemberKey, SignError, public_key_of, sign_transaction};
use super::types::{
    AuthorizationEntry, BodyError, BodyLimits, Burn, EvidenceBody, GenesisIssue, IssueLine,
    KeyRotation, MultisigRegistration, NameClaim, Operation, ProvenKey, ResignKind, RotateTarget,
    SecondKey, ShareTerms, Transfer, TransferLine, ValidatorKeyUpdate, ValidatorRegistration, Vote,
    VoteEntry, proof_digest, update_role,
};
use crate::assets::{
    AssetCreate, AssetExit, AssetMetadataUpdate, AssetName, AssetSymbol, AuthorityPropose,
    AuthorityRole, AuthorityTarget, Decimals, DistributionEntry, EscrowId, HtlcClaim, HtlcLock,
    HtlcRefund, MetadataRef, Swap, SwapOffer, TimeLockClaim, TimeLockEntry, TimeLockTransfer,
};
use crate::utils::bytes::Reader;

/// A transaction could not be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BuildError {
    /// The memo is longer than 255 bytes.
    #[error("memo: {0}")]
    Memo(MemoError),
    /// A name is not 1 to 20 lower case letters.
    #[error("name: {0}")]
    Name(NameError),
    /// The body breaks a rule the body reader judges; the code is the reader's.
    #[error("body refused: {0}")]
    Body(BodyError),
    /// The key cannot sign.
    #[error("signing failed: {0}")]
    Sign(SigError),
    /// The signed transaction does not decode.
    #[error("the transaction is refused: {0}")]
    Refused(EncodeError<BodyError>),
}

impl BuildError {
    /// The stable refusal code of the reader or decoder behind the error, if there is one.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            BuildError::Body(error) => Some(error.code()),
            BuildError::Refused(EncodeError::Body(error)) => Some(error.code()),
            BuildError::Refused(EncodeError::Invalid(error)) => Some(error.code()),
            BuildError::Memo(_)
            | BuildError::Name(_)
            | BuildError::Sign(_)
            | BuildError::Refused(EncodeError::TooManyWitnesses) => None,
        }
    }
}

impl From<SignError<BodyError>> for BuildError {
    fn from(error: SignError<BodyError>) -> BuildError {
        match error {
            SignError::Transaction(error) => BuildError::Refused(error),
            SignError::Signature(error) => BuildError::Sign(error),
        }
    }
}

/// The values every transaction of an account shares, and the constructors of the operations.
#[derive(Debug, Clone)]
pub struct Builder<'a> {
    sender: Address,
    nonce: u64,
    fee: Amount,
    memo: Memo,
    scope: &'a SigningScope,
    rules: &'a TxRules,
}

impl<'a> Builder<'a> {
    /// A builder for a transaction of `sender` with `nonce` (the account's next nonce, from 1) and
    /// `fee`, signed in `scope` and judged by `rules`. The memo is empty.
    pub fn new(
        sender: Address,
        nonce: u64,
        fee: Amount,
        scope: &'a SigningScope,
        rules: &'a TxRules,
    ) -> Builder<'a> {
        Builder {
            sender,
            nonce,
            fee,
            memo: Memo::default(),
            scope,
            rules,
        }
    }

    /// The same builder with the memo `text` (at most 255 bytes).
    pub fn with_memo(mut self, text: &str) -> Result<Builder<'a>, BuildError> {
        self.memo = Memo::new(text).map_err(BuildError::Memo)?;
        Ok(self)
    }

    /// The sender.
    pub fn sender(&self) -> &Address {
        &self.sender
    }

    /// The nonce.
    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// The proof of possession of the key of `secret` for the slot of `role`: the new key signs
    /// the digest that names the role, the sender and the nonce, in this builder's scope. Use it
    /// for the keys of a registration, a rotation or an update.
    pub fn prove(&self, role: KeyRole, secret: &AnySecretKey) -> Result<ProvenKey, BuildError> {
        let key = public_key_of(secret);
        let digest = proof_digest(role, self.sender.as_bytes(), self.nonce, &key);
        let message = self.scope.message(SigningTag::Proof(role), &digest);
        let proof = signing::sign(secret, &message).map_err(BuildError::Sign)?;
        Ok(ProvenKey { key, proof })
    }

    fn limits(&self) -> BodyLimits {
        BodyLimits {
            max_transaction_bytes: u32::try_from(self.rules.max_transaction_bytes)
                .unwrap_or(u32::MAX),
            vote_min_entries: self.rules.votes.min_entries,
            vote_max_entries: self.rules.votes.max_entries,
            vote_max_basis_points: self.rules.votes.max_basis_points,
            vote_max_content_bytes: self.rules.votes.max_content_bytes,
            multisig_max_keys: usize::from(self.rules.max_witness_entries),
            time_locks: self.rules.time_locks,
            other_assets: self.rules.seedbed.assets,
        }
    }

    /// The unsigned transaction of `operation`, after the body has been written and read again.
    fn unsigned(&self, operation: Operation) -> Result<UnsignedTransaction<Operation>, BuildError> {
        let fee = self.fee.units();
        check_body(&operation, fee, &self.limits())?;
        Ok(UnsignedTransaction {
            nonce: self.nonce,
            sender: *self.sender.as_bytes(),
            fee,
            memo: self.memo.clone(),
            operation,
        })
    }

    /// `TRANSFER` of ROOT to each recipient, in the order given.
    pub fn transfer(
        &self,
        outputs: &[(Address, Amount)],
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.transfer_asset(AssetId::ROOT, outputs)
    }

    /// `TRANSFER` of `asset` to each recipient, in the order given. An asset other than ROOT is
    /// refused by the body reader (`asset_not_accepted`) under rules whose `seedbed.assets` is off.
    pub fn transfer_asset(
        &self,
        asset: AssetId,
        outputs: &[(Address, Amount)],
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        let lines = outputs
            .iter()
            .map(|(recipient, amount)| TransferLine {
                amount: amount.units(),
                recipient: *recipient.as_bytes(),
            })
            .collect();
        self.unsigned(Operation::Transfer(Transfer {
            asset_id: *asset.as_bytes(),
            lines,
        }))
    }

    /// `BURN` of ROOT.
    pub fn burn(&self, amount: Amount) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.burn_asset(AssetId::ROOT, amount)
    }

    /// `BURN` of `asset`, with the refusal of [`Builder::transfer_asset`] for another asset than ROOT.
    pub fn burn_asset(
        &self,
        asset: AssetId,
        amount: Amount,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::Burn(Burn {
            asset_id: *asset.as_bytes(),
            amount: amount.units(),
        }))
    }

    /// `ASSET_CREATE`: the asset's fields, the optional metadata and the distribution list, which
    /// is sorted by recipient here (sorting is not a consensus rule). The creator is the sender,
    /// credited the remainder.
    pub fn asset_create(
        &self,
        name: &str,
        symbol: &str,
        decimals: u8,
        supply: u128,
        metadata: Option<MetadataRef>,
        distribution: &[(Address, u128)],
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        let mut entries: Vec<DistributionEntry> = distribution
            .iter()
            .map(|(recipient, amount)| DistributionEntry {
                recipient: *recipient,
                amount: *amount,
            })
            .collect();
        entries.sort_by_key(|entry| *entry.recipient.as_bytes());
        let body = AssetCreate::new(
            AssetName::parse(name.as_bytes()).map_err(body_error)?,
            AssetSymbol::parse(symbol.as_bytes()).map_err(body_error)?,
            Decimals::new(decimals).map_err(body_error)?,
            supply,
            metadata,
            entries,
        )
        .map_err(body_error)?;
        self.unsigned(Operation::AssetCreate(body))
    }

    /// `ASSET_METADATA_UPDATE` of `asset` to `metadata` (none removes the pointer).
    pub fn asset_metadata_update(
        &self,
        asset: AssetId,
        metadata: Option<MetadataRef>,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::AssetMetadataUpdate(AssetMetadataUpdate {
            asset,
            metadata,
        }))
    }

    /// `AUTHORITY_PROPOSE`: the asset authority of `asset` is offered to `holder`.
    pub fn authority_propose(
        &self,
        asset: AssetId,
        holder: Address,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::AuthorityPropose(AuthorityPropose {
            asset,
            role: AuthorityRole::Asset,
            holder,
        }))
    }

    /// `AUTHORITY_ACCEPT` of the proposal on `asset`.
    pub fn authority_accept(
        &self,
        asset: AssetId,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::AuthorityAccept(authority_target(asset)))
    }

    /// `AUTHORITY_CANCEL` of the pending proposal on `asset`.
    pub fn authority_cancel(
        &self,
        asset: AssetId,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::AuthorityCancel(authority_target(asset)))
    }

    /// `AUTHORITY_RENOUNCE` of the asset authority of `asset`.
    pub fn authority_renounce(
        &self,
        asset: AssetId,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::AuthorityRenounce(authority_target(asset)))
    }

    /// `ASSET_EXIT` of `amount` base units of `asset`, with this builder's memo as the opaque
    /// destination. ROOT is built (the rule of the handler refuses it).
    pub fn asset_exit(
        &self,
        asset: AssetId,
        amount: u128,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        let body = AssetExit::new(asset, amount).map_err(body_error)?;
        self.unsigned(Operation::AssetExit(body))
    }

    /// `VOTE` for the validators named, as (name, basis points). The entries are put in the
    /// increasing name order the reader requires.
    pub fn vote(
        &self,
        entries: &[(&str, u16)],
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        let mut named = entries
            .iter()
            .map(|(name, basis_points)| {
                Ok(VoteEntry {
                    name: checked_name(name)?,
                    basis_points: *basis_points,
                })
            })
            .collect::<Result<Vec<_>, BuildError>>()?;
        named.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        self.unsigned(Operation::Vote(Vote { entries: named }))
    }

    /// `VALIDATOR_RESIGN` of the sender, temporary, permanent or a revocation.
    pub fn validator_resign(
        &self,
        kind: ResignKind,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::ValidatorResign(kind))
    }

    /// `SECOND_KEY_REGISTER`: the account's second key, proved for [`KeyRole::Second`] (see
    /// [`Builder::prove`]).
    pub fn second_key_register(
        &self,
        key: ProvenKey,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::SecondKeyRegister(SecondKey { key }))
    }

    /// `VALIDATOR_REGISTER` with the optional name, the consensus key proved for
    /// [`KeyRole::Consensus`] and the node key proved for [`KeyRole::Node`]. The two keys must
    /// differ.
    pub fn validator_register(
        &self,
        name: Option<&str>,
        consensus: ProvenKey,
        node: ProvenKey,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        let registration = ValidatorRegistration {
            name: name.map(checked_name).transpose()?,
            consensus,
            node,
        };
        registration
            .check_distinct_keys()
            .map_err(BuildError::Body)?;
        self.unsigned(Operation::ValidatorRegister(registration))
    }

    /// `KEY_ROTATE` of the account key or the second key, proved for the role of the target.
    pub fn key_rotate(
        &self,
        target: RotateTarget,
        key: ProvenKey,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::KeyRotate(KeyRotation { target, key }))
    }

    /// `VALIDATOR_UPDATE` of the consensus key (role 2) or the node key (role 3), proved for that
    /// role. Any other role is refused.
    pub fn validator_update(
        &self,
        role: KeyRole,
        key: ProvenKey,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        update_role(role.wire_value()).map_err(BuildError::Body)?;
        self.unsigned(Operation::ValidatorUpdate(ValidatorKeyUpdate { role, key }))
    }

    /// `MULTISIG_REGISTER`: the account becomes `threshold` of the `members`, in the order given
    /// (the order is the member numbering).
    pub fn multisig_register(
        &self,
        threshold: u8,
        members: &[AnyPublicKey],
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::MultisigRegister(MultisigRegistration {
            threshold,
            members: members.to_vec(),
        }))
    }

    /// `NAME_REGISTER` of `name`.
    pub fn name_register(&self, name: &str) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::NameRegister(checked_name(name)?))
    }

    /// `NAME_CLAIM` of `name` from `holder`, with the holder's authorization (see
    /// [`Builder::authorize_name_claim`]).
    pub fn name_claim(
        &self,
        name: &str,
        holder: Address,
        holder_nonce: u64,
        expiry: u32,
        authorization: Vec<AuthorizationEntry>,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::NameClaim(NameClaim {
            name: checked_name(name)?,
            holder: *holder.as_bytes(),
            holder_nonce,
            expiry,
            authorization,
        }))
    }

    /// The authorization of the holder's key members for a claim of `name` by this builder's
    /// sender: each member signs the name-transfer message over the name, the holder, the sender,
    /// the holder's nonce and the expiry height, in this builder's scope.
    pub fn authorize_name_claim(
        &self,
        name: &str,
        holder: Address,
        holder_nonce: u64,
        expiry: u32,
        keys: &[MemberKey<'_>],
    ) -> Result<Vec<AuthorizationEntry>, BuildError> {
        let name = Name::new(name).map_err(BuildError::Name)?;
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
                    signature: signing::sign(key.secret, &message).map_err(BuildError::Sign)?,
                })
            })
            .collect()
    }

    /// `SHARE_DECLARE`: the share of rewards in basis points, the payout interval in days (1 or
    /// 7) and the payout address.
    pub fn share_declare(
        &self,
        share_basis_points: u16,
        interval_days: u8,
        payout: Address,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::ShareDeclare(ShareTerms {
            share_basis_points,
            interval_days,
            payout: *payout.as_bytes(),
        }))
    }

    /// `TIME_LOCK_TRANSFER` of `asset`, one entry per `(recipient, amount, unlock_slot)` in the
    /// order given, under the time-lock bounds of this builder's rules (`count_out_of_range` where
    /// the rules set none).
    pub fn time_lock_transfer(
        &self,
        asset: AssetId,
        entries: &[(Address, u128, u32)],
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        let bounds = self
            .rules
            .time_locks
            .ok_or(BuildError::Body(BodyError::Asset(
                crate::assets::AssetBodyError::CountOutOfRange,
            )))?;
        let entries = entries
            .iter()
            .map(|(recipient, amount, slot)| TimeLockEntry::new(*amount, *recipient, *slot, bounds))
            .collect::<Result<Vec<_>, _>>()
            .map_err(body_error)?;
        let body = TimeLockTransfer::new(asset, entries, bounds).map_err(body_error)?;
        self.unsigned(Operation::TimeLockTransfer(body))
    }

    /// `TIME_LOCK_CLAIM` of the entries `ids` of `asset`, in the order given.
    pub fn time_lock_claim(
        &self,
        asset: AssetId,
        ids: &[EscrowId],
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        let body = TimeLockClaim::new(asset, ids.to_vec()).map_err(body_error)?;
        self.unsigned(Operation::TimeLockClaim(body))
    }

    /// `HTLC_LOCK` of `amount` base units of `asset` to `recipient` under `hash_lock`, until
    /// `expiry_height`.
    pub fn htlc_lock(
        &self,
        asset: AssetId,
        recipient: Address,
        amount: u128,
        hash_lock: [u8; 32],
        expiry_height: u32,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        let body = HtlcLock::new(asset, recipient, amount, hash_lock, expiry_height)
            .map_err(body_error)?;
        self.unsigned(Operation::HtlcLock(body))
    }

    /// `HTLC_CLAIM` of the lock `escrow` of `asset` with the 32-byte `secret`.
    pub fn htlc_claim(
        &self,
        asset: AssetId,
        escrow: EscrowId,
        secret: [u8; 32],
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::HtlcClaim(HtlcClaim {
            asset,
            escrow,
            secret,
        }))
    }

    /// `HTLC_REFUND` of the lock `escrow` of `asset`.
    pub fn htlc_refund(
        &self,
        asset: AssetId,
        escrow: EscrowId,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        self.unsigned(Operation::HtlcRefund(HtlcRefund { asset, escrow }))
    }

    /// The maker's witness for `offer`: every key signs the same offer message
    /// (`SM("heartwood/sign/offer/v1", offer id)` in this builder's scope), by increasing member.
    /// The first entry carries the maker's key when `carry_key` says so, which is exactly when the
    /// maker's account has no signing keys on chain.
    pub fn sign_offer(
        &self,
        offer: &SwapOffer,
        keys: &[MemberKey<'_>],
        carry_key: bool,
    ) -> Result<Vec<Witness>, BuildError> {
        let message = self.scope.message(SigningTag::Offer, offer.id().as_bytes());
        keys.iter()
            .map(|key| {
                Ok(Witness {
                    scheme: SchemeId::MlDsa65,
                    member: key.member,
                    public_key: (carry_key && key.member == 0).then(|| public_key_of(key.secret)),
                    signature: signing::sign(key.secret, &message).map_err(BuildError::Sign)?,
                })
            })
            .collect()
    }

    /// `SWAP`: the taker's transaction that carries the maker's `offer` and its `witness`, under the
    /// witness limit of this builder's rules.
    pub fn swap(
        &self,
        offer: SwapOffer,
        witness: Vec<Witness>,
    ) -> Result<UnsignedTransaction<Operation>, BuildError> {
        let body = Swap::new(offer, witness, self.rules.max_witness_entries).map_err(body_error)?;
        self.unsigned(Operation::Swap(body))
    }

    /// Sign `unsigned` with the members' keys and return the transaction the decoder reads back.
    /// A first transaction (nonce 1) carries the account key in member 0's entry.
    pub fn sign(
        &self,
        unsigned: &UnsignedTransaction<Operation>,
        keys: &[MemberKey<'_>],
    ) -> Result<Transaction<Operation>, BuildError> {
        sign_transaction(unsigned, keys, self.scope, self.rules).map_err(BuildError::from)
    }
}

/// `GENESIS_ISSUE` of ROOT to each recipient. The lines are put in the increasing address order
/// the reader requires; a recipient twice is refused.
pub fn genesis_issue(
    lines: &[(Address, Amount)],
    rules: &TxRules,
) -> Result<UnsignedTransaction<Operation>, BuildError> {
    let mut sorted: Vec<IssueLine> = lines
        .iter()
        .map(|(recipient, amount)| IssueLine {
            recipient: *recipient.as_bytes(),
            amount: amount.units(),
        })
        .collect();
    sorted.sort_by_key(|line| line.recipient);
    let operation = Operation::GenesisIssue(GenesisIssue::root(sorted));
    let limits = BodyLimits {
        max_transaction_bytes: u32::try_from(rules.max_transaction_bytes).unwrap_or(u32::MAX),
        ..BodyLimits::fresh()
    };
    check_body(&operation, 0, &limits)?;
    Ok(UnsignedTransaction {
        nonce: 0,
        sender: *Address::ZERO.as_bytes(),
        fee: 0,
        memo: Memo::default(),
        operation,
    })
}

/// `EVIDENCE` carrying the evidence object `object` (`operations.md` 7.14): sender 32 zero bytes,
/// nonce 0, fee 0, no memo and witness count 0, decoded back under `rules`, which take it only on a
/// network that enforces finality above height 1. The object must read as one whole object.
pub fn evidence_transaction(
    object: &[u8],
    rules: &TxRules,
) -> Result<Transaction<Operation>, BuildError> {
    let unsigned = UnsignedTransaction {
        nonce: 0,
        sender: *Address::ZERO.as_bytes(),
        fee: 0,
        memo: Memo::default(),
        operation: Operation::Evidence(
            EvidenceBody::from_object(object).map_err(BuildError::Body)?,
        ),
    };
    Transaction::from_parts(&unsigned, &[], rules).map_err(BuildError::Refused)
}

/// A transaction of the genesis block without a witness: the issuance, whose header is the genesis
/// header. `rules` are made genesis rules. Any other operation has a witness and goes through
/// [`Builder::sign`] under the ceremony scope; here it is refused with `witness_count_zero`.
pub fn assemble_genesis(
    unsigned: &UnsignedTransaction<Operation>,
    rules: &TxRules,
) -> Result<Transaction<Operation>, BuildError> {
    Transaction::from_parts(unsigned, &[], &rules.clone().for_genesis())
        .map_err(BuildError::Refused)
}

fn authority_target(asset: AssetId) -> AuthorityTarget {
    AuthorityTarget {
        asset,
        role: AuthorityRole::Asset,
    }
}

fn body_error(error: crate::assets::AssetBodyError) -> BuildError {
    BuildError::Body(BodyError::from(error))
}

fn checked_name(text: &str) -> Result<String, BuildError> {
    Name::new(text)
        .map(|name| name.as_str().to_owned())
        .map_err(BuildError::Name)
}

/// Write the body of `operation` and read it back under `limits`: the first rule the body reader
/// judges that the body breaks is the error.
fn check_body(operation: &Operation, fee: u128, limits: &BodyLimits) -> Result<(), BuildError> {
    let bytes = operation.to_bytes().map_err(BuildError::Body)?;
    Operation::read(operation.kind(), &mut Reader::new(&bytes), fee, limits)
        .map(drop)
        .map_err(BuildError::Body)
}
