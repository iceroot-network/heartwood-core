//! What a signature signs, and the signing and verification entry points of every account key.
//!
//! A signature is made over a signing message of one shape (`docs/spec/README.md`):
//!
//! `SM(tag, d) = u8(len(tag)) || tag || u64 chain_id || [32] context || [32] d`
//!
//! `tag` is a signing tag of the registry ([`SigningTag`]), `chain_id` the network's chain id,
//! `d` the 32-byte digest of the object signed, and `context` the network's genesis hash at every
//! height above 1, or the genesis ceremony id ([`ceremony_id`]) inside the genesis block
//! ([`SigningContext`]). The first byte of every message is a tag length of at most 64 and the
//! second is `h`, while a TLS 1.3 CertificateVerify input begins with 64 bytes of 0x20, so no
//! signing message is a TLS signature input.
//!
//! The message type is built only here (its fields are private): [`SigningMessage`]. A component
//! can therefore never be talked into signing a transaction disguised as a message. A signature
//! is valid for one domain, one chain and one genesis only.
//!
//! [`sign`] and [`verify`] take the message and an ML-DSA-65 key.

use crate::address::{Address, Hrp};
use crate::domain::{DomainTag, tagged_hash};
use crate::errors::{CeremonyError, SigError};
use crate::hash::sha256;
use crate::mldsa::{
    self, AnyPublicKey, AnySignature, CrossCheckPolicy, InputKind, MlDsaSeed, VerifyOutcome,
};
use crate::name::Name;
use crate::role::KeyRole;
use crate::sig::{SchemeId, SigningDomain};

pub mod tls;

/// A domain tag that may start a signing message: the signing tags of the registry, and none of
/// its hash tags. [`SigningMessage::new`] takes this type, so a key-id or state-digest tag cannot
/// build a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigningTag {
    /// A transaction: every witness signs the same message over the transaction id.
    Transaction,
    /// A block: the producer signs the message over the block id.
    Block,
    /// A proof of possession of a key: the new key signs the message over the hash of the proof
    /// body. All roles share one tag text; the role is in the body the hash covers, and names the
    /// message's signing domain.
    Proof(KeyRole),
    /// An off-chain message.
    Message,
    /// An online attestation by a consensus key.
    Attestation,
    /// A holder's off-chain authorization of a name transfer.
    NameTransfer,
    /// A maker's swap offer: the message over the offer id (`docs/spec/assets.md` section 5).
    Offer,
}

impl SigningTag {
    /// Every signing tag; the proof tag once for each role.
    pub const ALL: [SigningTag; 10] = [
        SigningTag::Transaction,
        SigningTag::Block,
        SigningTag::Proof(KeyRole::Account),
        SigningTag::Proof(KeyRole::Second),
        SigningTag::Proof(KeyRole::Consensus),
        SigningTag::Proof(KeyRole::Node),
        SigningTag::Message,
        SigningTag::Attestation,
        SigningTag::NameTransfer,
        SigningTag::Offer,
    ];

    /// The registry tag this signing tag stands for.
    pub const fn domain_tag(self) -> DomainTag {
        match self {
            SigningTag::Transaction => DomainTag::SignTransaction,
            SigningTag::Block => DomainTag::SignBlock,
            SigningTag::Proof(_) => DomainTag::SignPop,
            SigningTag::Message => DomainTag::SignMessage,
            SigningTag::Attestation => DomainTag::SignAttestation,
            SigningTag::NameTransfer => DomainTag::SignNameTransfer,
            SigningTag::Offer => DomainTag::SignOffer,
        }
    }

    /// The signing domain of a message under this tag.
    pub const fn signing_domain(self) -> SigningDomain {
        match self {
            SigningTag::Transaction => SigningDomain::Transaction,
            SigningTag::Block => SigningDomain::Block,
            SigningTag::Proof(role) => role.proof_domain(),
            SigningTag::Message => SigningDomain::Message,
            SigningTag::Attestation => SigningDomain::Attestation,
            SigningTag::NameTransfer => SigningDomain::NameTransfer,
            SigningTag::Offer => SigningDomain::SwapOffer,
        }
    }
}

/// The chain a message is bound to. The caller supplies it; this crate holds no network's values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainIdentity {
    /// The chain's id (`u64`).
    pub chain_id: u64,
    /// The hash of the chain's genesis block (the genesis block's id).
    pub genesis_hash: [u8; 32],
    /// The prefix of the network's address text.
    pub hrp: Hrp,
}

/// The 32-byte context of a signing message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningContext {
    /// The chain's genesis hash: every height above 1.
    Chain,
    /// The genesis ceremony id: inside the genesis block, whose own hash cannot be inside it.
    Ceremony([u8; 32]),
}

/// The chain and the context a message is signed under: what a caller of a transaction signer or
/// verifier supplies besides the object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningScope {
    /// The chain.
    pub chain: ChainIdentity,
    /// The context: the genesis hash, or the ceremony id inside the genesis block.
    pub context: SigningContext,
}

impl SigningScope {
    /// The message that signs `digest` under `tag` in this scope.
    pub fn message(&self, tag: SigningTag, digest: &[u8; 32]) -> SigningMessage {
        SigningMessage::new(tag, &self.chain, self.context, digest)
    }
}

/// The signing message: the only thing [`sign`] signs and [`verify`] verifies. Only this module
/// builds one, because its fields are private:
///
/// ```compile_fail
/// use heartwood_primitives::{SigningDomain, SigningMessage};
/// let _ = SigningMessage { domain: SigningDomain::Transaction, bytes: Vec::new() };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningMessage {
    domain: SigningDomain,
    bytes: Vec<u8>,
}

impl SigningMessage {
    /// `u8 len(tag) || tag || u64 chain_id (little-endian) || [32] context || [32] digest`, under
    /// the tag's domain, where the context is the chain's genesis hash or the ceremony id.
    ///
    /// Only a signing tag builds a message: [`SigningTag`] has no hash tag, so a message under a
    /// key-id or a state-digest tag does not compile:
    ///
    /// ```compile_fail
    /// use heartwood_primitives::address::Hrp;
    /// use heartwood_primitives::domain::DomainTag;
    /// use heartwood_primitives::signing::{ChainIdentity, SigningContext, SigningMessage};
    /// let chain = ChainIdentity { chain_id: 1, genesis_hash: [0; 32], hrp: Hrp::Tice };
    /// let _ = SigningMessage::new(DomainTag::KeyId, &chain, SigningContext::Chain, &[0; 32]);
    /// ```
    pub fn new(
        tag: SigningTag,
        chain: &ChainIdentity,
        context: SigningContext,
        digest: &[u8; 32],
    ) -> SigningMessage {
        let text = tag.domain_tag().as_str().as_bytes();
        let context = match context {
            SigningContext::Chain => chain.genesis_hash,
            SigningContext::Ceremony(id) => id,
        };
        let mut bytes = Vec::with_capacity(1 + text.len() + 8 + 32 + 32);
        // Every tag of the registry is at most 64 bytes long (a unit test checks it).
        bytes.push(u8::try_from(text.len()).unwrap_or(u8::MAX));
        bytes.extend_from_slice(text);
        bytes.extend_from_slice(&chain.chain_id.to_le_bytes());
        bytes.extend_from_slice(&context);
        bytes.extend_from_slice(digest);
        SigningMessage {
            domain: tag.signing_domain(),
            bytes,
        }
    }

    /// The message's domain.
    pub fn domain(&self) -> SigningDomain {
        self.domain
    }

    /// The bytes that are signed.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The signing message of an off-chain message: the message tag is fixed, and the UTF-8 `text` is
/// hashed here (plain SHA-256, untagged: the digest never enters consensus, because the signing
/// message that contains it is tagged), so no caller chooses the tag or passes the bytes of a
/// transaction as a message.
pub fn offchain_message(
    chain: &ChainIdentity,
    context: SigningContext,
    text: &str,
) -> SigningMessage {
    SigningMessage::new(
        SigningTag::Message,
        chain,
        context,
        &sha256(text.as_bytes()),
    )
}

/// The genesis ceremony id:
/// `TH("heartwood/genesis-ceremony/v1", u64 chain_id || u8 len || network name || u32 epoch ||
/// [32] ceremony_nonce)`.
///
/// `network` is the network's name in ASCII, 1 to 255 bytes ([`CeremonyError::BadNetworkName`]
/// otherwise); `epoch` is seconds since 1970-01-01 00:00:00 UTC. The nonce is 32 random bytes
/// fixed before anyone signs.
pub fn ceremony_id(
    chain_id: u64,
    network: &str,
    epoch: u32,
    nonce: &[u8; 32],
) -> Result<[u8; 32], CeremonyError> {
    let name = network.as_bytes();
    let length = u8::try_from(name.len()).map_err(|_| CeremonyError::BadNetworkName)?;
    if length == 0 || !name.is_ascii() {
        return Err(CeremonyError::BadNetworkName);
    }
    Ok(tagged_hash(
        DomainTag::GenesisCeremony,
        &[
            &chain_id.to_le_bytes(),
            &[length],
            name,
            &epoch.to_le_bytes(),
            nonce,
        ],
    ))
}

/// The digest a proof of possession signs over:
/// `TH("heartwood/pop-body/v1", u8 role || [32] account || u64 nonce || u8 key_scheme || key
/// bytes)`. `account` is the transaction's sender and `nonce` its nonce, so a proof cannot be
/// copied into another account's transaction or replayed; `role` is the role of the slot the key
/// fills, so one proof never serves two roles.
pub fn pop_digest(role: KeyRole, account: &Address, nonce: u64, key: &AnyPublicKey) -> [u8; 32] {
    tagged_hash(
        DomainTag::PopBody,
        &[
            &[role.wire_value()],
            account.as_bytes(),
            &nonce.to_le_bytes(),
            &[key.scheme().wire_value()],
            key.as_bytes(),
        ],
    )
}

/// The signing message of a proof of possession (see [`pop_digest`]).
pub fn pop_message(
    role: KeyRole,
    account: &Address,
    nonce: u64,
    key: &AnyPublicKey,
    chain: &ChainIdentity,
    context: SigningContext,
) -> SigningMessage {
    SigningMessage::new(
        SigningTag::Proof(role),
        chain,
        context,
        &pop_digest(role, account, nonce, key),
    )
}

/// The digest a holder signs to authorise a name transfer:
/// `TH("heartwood/name-transfer/v1", u8 len || name || [32] holder || [32] recipient ||
/// u64 holder_nonce || u32 expiry)`. `expiry` is a block height.
pub fn name_transfer_digest(
    name: &Name,
    holder: &Address,
    recipient: &Address,
    holder_nonce: u64,
    expiry: u32,
) -> [u8; 32] {
    tagged_hash(
        DomainTag::NameTransfer,
        &[
            &name.encode(),
            holder.as_bytes(),
            recipient.as_bytes(),
            &holder_nonce.to_le_bytes(),
            &expiry.to_le_bytes(),
        ],
    )
}

/// The signing message of a name-transfer authorization (see [`name_transfer_digest`]).
pub fn name_transfer_message(
    name: &Name,
    holder: &Address,
    recipient: &Address,
    holder_nonce: u64,
    expiry: u32,
    chain: &ChainIdentity,
    context: SigningContext,
) -> SigningMessage {
    SigningMessage::new(
        SigningTag::NameTransfer,
        chain,
        context,
        &name_transfer_digest(name, holder, recipient, holder_nonce, expiry),
    )
}

/// The secret key of an account.
pub enum AnySecretKey {
    /// An ML-DSA-65 key, held as its seed.
    MlDsa65(MlDsaSeed),
}

/// A message with any bytes, for test vectors and mutation tests only: a release build does not
/// have it.
#[cfg(any(test, feature = "difftest"))]
pub fn raw(domain: SigningDomain, bytes: Vec<u8>) -> SigningMessage {
    SigningMessage { domain, bytes }
}

/// Sign `message` with `key`. The signature is hedged and checked by the authoritative verifier
/// before it is returned.
///
/// A message of the TLS 1.3 CertificateVerify domain is refused: a key's transport use stays
/// apart from its chain roles, and that domain is signed only through [`tls::sign`].
///
/// # Errors
///
/// [`SigError::SigningFailed`] for a message of the TLS domain, and when the signature made does
/// not verify.
pub fn sign(key: &AnySecretKey, message: &SigningMessage) -> Result<AnySignature, SigError> {
    if message.domain() == SigningDomain::Tls13CertificateVerify {
        return Err(SigError::SigningFailed);
    }
    match key {
        AnySecretKey::MlDsa65(seed) => mldsa::sign_hedged(seed, message.as_bytes()),
    }
}

/// The kind of input the cross-check rule applies to: a message in the block domain is always a
/// consensus object, whatever kind the caller names, so a block can never be verified under the
/// transactions' sampling. Every other domain takes the caller's kind.
fn effective_kind(domain: SigningDomain, requested: InputKind) -> InputKind {
    match domain {
        SigningDomain::Block => InputKind::ConsensusObject,
        SigningDomain::Transaction
        | SigningDomain::Message
        | SigningDomain::AccountKeyProof
        | SigningDomain::SecondKeyProof
        | SigningDomain::ConsensusKeyProof
        | SigningDomain::NodeKeyProof
        | SigningDomain::Attestation
        | SigningDomain::NameTransfer
        | SigningDomain::SwapOffer
        | SigningDomain::Tls13CertificateVerify => requested,
    }
}

/// Whether `signature` signs `message` for `key`: the one verification entry point. The
/// authoritative verifier decides, and the cross-check runs only on an input it accepted, as
/// `policy` says for the kind of input: the caller chooses the policy and, except for a message in
/// the block domain (always a consensus object), the kind (the transactions' sampling period and
/// the consensus objects' rule are the node's, not this crate's).
pub fn verify(
    policy: &CrossCheckPolicy,
    kind: InputKind,
    key: &AnyPublicKey,
    message: &SigningMessage,
    signature: &AnySignature,
) -> bool {
    verify_outcome(policy, kind, key, message, signature) == VerifyOutcome::Accepted
}

/// [`verify`], telling a verifier that could not judge ([`VerifyOutcome::Unavailable`]) from a
/// signature that is not valid.
pub fn verify_outcome(
    policy: &CrossCheckPolicy,
    kind: InputKind,
    key: &AnyPublicKey,
    message: &SigningMessage,
    signature: &AnySignature,
) -> VerifyOutcome {
    match key.scheme() {
        SchemeId::MlDsa65 => mldsa::verify_outcome(
            policy,
            effective_kind(message.domain(), kind),
            key,
            message.as_bytes(),
            signature,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use crate::test_support::example_key;

    const CHAIN: ChainIdentity = ChainIdentity {
        chain_id: 0x0102_0304_0506_0708,
        genesis_hash: [0xab; 32],
        hrp: Hrp::Tice,
    };

    /// The development network and the stand-in genesis hash of the specification's examples
    /// (the SHA-256 of the ASCII text `spec-example/genesis-hash`).
    fn spec_chain() -> ChainIdentity {
        ChainIdentity {
            chain_id: 27668,
            genesis_hash: sha256(b"spec-example/genesis-hash"),
            hrp: Hrp::Tice,
        }
    }

    fn envelope(tag: &str, context: &[u8; 32], digest: &[u8; 32]) -> Vec<u8> {
        let mut expected = vec![u8::try_from(tag.len()).unwrap()];
        expected.extend_from_slice(tag.as_bytes());
        expected.extend_from_slice(&[8, 7, 6, 5, 4, 3, 2, 1]);
        expected.extend_from_slice(context);
        expected.extend_from_slice(digest);
        expected
    }

    #[test]
    fn the_layout_is_tag_chain_context_digest_for_every_tag() {
        let digest = [0x5a; 32];
        for tag in SigningTag::ALL {
            let message = SigningMessage::new(tag, &CHAIN, SigningContext::Chain, &digest);
            let expected = envelope(tag.domain_tag().as_str(), &[0xab; 32], &digest);
            assert_eq!(message.as_bytes(), expected.as_slice(), "{tag:?}");
            assert_eq!(message.domain(), tag.signing_domain(), "{tag:?}");
            assert_eq!(
                message.as_bytes().len(),
                1 + tag.domain_tag().as_str().len() + 72
            );
        }
    }

    #[test]
    fn the_ceremony_context_replaces_the_genesis_hash() {
        let digest = [0x5a; 32];
        let ceremony = [0xcd; 32];
        let message = SigningMessage::new(
            SigningTag::Transaction,
            &CHAIN,
            SigningContext::Ceremony(ceremony),
            &digest,
        );
        assert_eq!(
            message.as_bytes(),
            envelope("heartwood/sign/tx/v1", &ceremony, &digest).as_slice()
        );
        assert_ne!(
            message,
            SigningMessage::new(
                SigningTag::Transaction,
                &CHAIN,
                SigningContext::Chain,
                &digest
            )
        );
    }

    #[test]
    fn the_longest_tag_makes_the_longest_message() {
        let message = SigningMessage::new(
            SigningTag::NameTransfer,
            &CHAIN,
            SigningContext::Chain,
            &[0; 32],
        );
        assert_eq!(message.as_bytes().len(), 104);
        assert_eq!(message.as_bytes().first(), Some(&31));
        for tag in SigningTag::ALL {
            let length = SigningMessage::new(tag, &CHAIN, SigningContext::Chain, &[0; 32])
                .as_bytes()
                .len();
            assert!(length <= 104, "{tag:?}");
        }
    }

    #[test]
    fn no_message_starts_like_a_tls_signature_input() {
        // A TLS 1.3 CertificateVerify input begins with 64 bytes of 0x20.
        for tag in SigningTag::ALL {
            let message = SigningMessage::new(tag, &CHAIN, SigningContext::Chain, &[0x20; 32]);
            assert!(message.as_bytes().first().is_some_and(|&b| b <= 64));
            assert_eq!(message.as_bytes().get(1), Some(&b'h'));
            assert_ne!(message.as_bytes().get(..64), Some([0x20u8; 64].as_slice()));
        }
    }

    #[test]
    fn every_signing_tag_is_a_signing_registry_tag_and_distinct() {
        // An exhaustive match: a tag added to the enum is a compile error until it is placed,
        // and the list must then hold it exactly once.
        fn place(tag: SigningTag) -> usize {
            match tag {
                SigningTag::Transaction => 0,
                SigningTag::Block => 1,
                SigningTag::Proof(role) => 2 + usize::from(role.wire_value()),
                SigningTag::Message => 6,
                SigningTag::Attestation => 7,
                SigningTag::NameTransfer => 8,
                SigningTag::Offer => 9,
            }
        }
        for (index, tag) in SigningTag::ALL.into_iter().enumerate() {
            assert_eq!(place(tag), index, "{tag:?}");
            assert!(tag.domain_tag().is_signing(), "{tag:?}");
            for other in &SigningTag::ALL[..index] {
                assert_ne!(
                    (tag.domain_tag(), tag.signing_domain()),
                    (other.domain_tag(), other.signing_domain())
                );
                // One text is shared only by the roles of the proof tag.
                let same_text = tag.domain_tag() == other.domain_tag();
                assert!(
                    !same_text
                        || (matches!(tag, SigningTag::Proof(_))
                            && matches!(other, SigningTag::Proof(_))),
                    "{tag:?} and {other:?} share a text"
                );
            }
            assert_ne!(
                SigningMessage::new(tag, &CHAIN, SigningContext::Chain, &[0; 32]),
                SigningMessage::new(tag, &CHAIN, SigningContext::Chain, &[1; 32])
            );
        }
        // Every signing tag of the registry is one of these.
        for tag in DomainTag::ALL.into_iter().filter(|tag| tag.is_signing()) {
            assert!(
                SigningTag::ALL.iter().any(|s| s.domain_tag() == tag),
                "{tag:?}"
            );
        }
    }

    #[test]
    fn the_proof_roles_differ_in_the_domain_and_in_the_digest() {
        let account = Address::from_public_key(&example_key("alice"));
        let consensus = example_key("validator-consensus");
        let node = example_key("validator-node");
        let digests = [
            pop_digest(KeyRole::Consensus, &account, 1, &consensus),
            pop_digest(KeyRole::Node, &account, 1, &node),
            pop_digest(KeyRole::Node, &account, 1, &consensus),
            pop_digest(KeyRole::Consensus, &account, 1, &node),
        ];
        let expected = [
            "9b578b6b10261618525b10023dfeb5a55a94c7990d078696c9c1f4f1b44279e0",
            "b818078fa508dc96a6a36c3f5e399d6ccbabcbc106f48a179aa00994e0b31c2f",
            "2e432763f8e5465ae96205e5968bacce50ad457789b32abd83cb16b04c673fd6",
            "6182ee1b88a93f1c18424325de13de9d1942fb423922f7e4c2448c29b9be96be",
        ];
        for (digest, expected) in digests.iter().zip(expected) {
            assert_eq!(hex::encode(digest), expected);
        }
        let chain = spec_chain();
        let message = pop_message(
            KeyRole::Consensus,
            &account,
            1,
            &consensus,
            &chain,
            SigningContext::Chain,
        );
        assert_eq!(
            hex::encode(message.as_bytes()),
            "156865617274776f6f642f7369676e2f706f702f7631146c000000000000\
             bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e\
             9b578b6b10261618525b10023dfeb5a55a94c7990d078696c9c1f4f1b44279e0"
        );
        assert_eq!(message.domain(), SigningDomain::ConsensusKeyProof);
        let nonce = pop_digest(KeyRole::Consensus, &account, 2, &consensus);
        assert_ne!(nonce, digests[0]);
    }

    #[test]
    fn a_name_transfer_message_is_the_specified_one() {
        let name = Name::new("alice").unwrap();
        let holder = Address::from_public_key(&example_key("alice"));
        let recipient = Address::from_public_key(&example_key("bob"));
        let digest = name_transfer_digest(&name, &holder, &recipient, 12, 5000);
        assert_eq!(
            hex::encode(&digest),
            "8707165199a6dbe77e0c759af6c4b60797ed2940e4126cfc8e917e1ae9117f2d"
        );
        let message = name_transfer_message(
            &name,
            &holder,
            &recipient,
            12,
            5000,
            &spec_chain(),
            SigningContext::Chain,
        );
        assert_eq!(
            hex::encode(message.as_bytes()),
            "1f6865617274776f6f642f7369676e2f6e616d652d7472616e736665722f7631146c000000000000\
             bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e\
             8707165199a6dbe77e0c759af6c4b60797ed2940e4126cfc8e917e1ae9117f2d"
        );
        assert_eq!(message.as_bytes().len(), 104);
    }

    #[test]
    fn the_ceremony_id_is_the_specified_one() {
        let nonce: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let id = ceremony_id(27668, "iceroot-devnet", 1_767_225_600, &nonce).unwrap();
        assert_eq!(
            hex::encode(&id),
            "73d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a1"
        );
        let long = "x".repeat(255);
        assert!(ceremony_id(1, &long, 0, &nonce).is_ok());
        for bad in ["", "x".repeat(256).as_str(), "r\u{e9}seau"] {
            assert_eq!(
                ceremony_id(1, bad, 0, &nonce),
                Err(CeremonyError::BadNetworkName),
                "{bad:?}"
            );
        }
        // Every input is in the hash.
        let base = ceremony_id(1, "n", 0, &nonce).unwrap();
        assert_ne!(base, ceremony_id(2, "n", 0, &nonce).unwrap());
        assert_ne!(base, ceremony_id(1, "m", 0, &nonce).unwrap());
        assert_ne!(base, ceremony_id(1, "n", 1, &nonce).unwrap());
        assert_ne!(base, ceremony_id(1, "n", 0, &[1; 32]).unwrap());
    }

    #[test]
    fn offchain_message_is_the_message_tag_over_the_text_hash() {
        assert_eq!(
            offchain_message(&CHAIN, SigningContext::Chain, "hello"),
            SigningMessage::new(
                SigningTag::Message,
                &CHAIN,
                SigningContext::Chain,
                &sha256(b"hello")
            )
        );
    }

    #[test]
    fn a_block_message_is_always_a_consensus_object_and_the_other_domains_keep_the_callers_kind() {
        for requested in [InputKind::Transaction, InputKind::ConsensusObject] {
            assert_eq!(
                effective_kind(SigningDomain::Block, requested),
                InputKind::ConsensusObject
            );
            for tag in SigningTag::ALL
                .into_iter()
                .filter(|t| *t != SigningTag::Block)
            {
                assert_eq!(effective_kind(tag.signing_domain(), requested), requested);
            }
        }
    }

    #[test]
    fn chain_id_genesis_and_context_each_change_the_message() {
        let digest = [9; 32];
        let make = |chain: &ChainIdentity, context| {
            SigningMessage::new(SigningTag::Message, chain, context, &digest)
        };
        let base = make(&CHAIN, SigningContext::Chain);
        let other_id = ChainIdentity {
            chain_id: 1,
            ..CHAIN
        };
        let other_genesis = ChainIdentity {
            genesis_hash: [0; 32],
            ..CHAIN
        };
        assert_ne!(base, make(&other_id, SigningContext::Chain));
        assert_ne!(base, make(&other_genesis, SigningContext::Chain));
        assert_ne!(base, make(&CHAIN, SigningContext::Ceremony([0; 32])));
        // The prefix is not signed: it only shapes address text.
        let other_hrp = ChainIdentity {
            hrp: Hrp::Ice,
            ..CHAIN
        };
        assert_eq!(base, make(&other_hrp, SigningContext::Chain));
    }

    #[test]
    fn the_general_signer_refuses_the_tls_domain() {
        use zeroize::Zeroizing;

        let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new([6; 32])));
        let tls = tls::tls13_input(tls::TlsRole::Server, &[3; 48]);
        assert_eq!(tls.domain(), SigningDomain::Tls13CertificateVerify);
        assert_eq!(sign(&secret, &tls), Err(SigError::SigningFailed));
        // Every other domain is still signed.
        let chain = spec_chain();
        for tag in SigningTag::ALL {
            let message = SigningMessage::new(tag, &chain, SigningContext::Chain, &[1; 32]);
            assert!(sign(&secret, &message).is_ok(), "{tag:?}");
        }
    }
}
