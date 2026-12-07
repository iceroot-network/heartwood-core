//! The domain tags of Heartwood's own hashes and signing messages: one registry.
//!
//! Every hash that consensus computes carries a domain tag from [`DomainTag`], so that no two
//! kinds of hash can collide (the untagged exceptions are named in `docs/spec/README.md`):
//!
//! `tagged_hash(tag, parts) = SHA-256(u8(len(tag)) || tag || parts[0] || parts[1] || ...)`
//!
//! The tag is ASCII and at most [`MAX_TAG_LEN`] (64) bytes long. A new kind of hash adds a variant
//! here and never reuses a tag; a change of layout takes a new version suffix. The signing tags
//! (`heartwood/sign/...`) start the signing messages of [`crate::signing`] and are not used with
//! [`tagged_hash`] by any format. The tags under `heartwood/pool/` and `heartwood/p2p/` are
//! node-internal: no peer ever sees a hash made with one.

use crate::hash::sha256_concat;

/// The longest tag, in bytes.
pub const MAX_TAG_LEN: usize = 64;

/// Tags reserved for features that are not yet specified: never used for any other purpose, and
/// not variants of [`DomainTag`] until their feature is. The four tags of the asset layer were
/// reserved here until `docs/spec/assets.md` specified them (section 5); none is reserved now.
pub const RESERVED_TAGS: [&str; 0] = [];

/// A domain tag of the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainTag {
    /// A section of the canonical state digest (CSD-2: tests and replays only).
    StateDigestSection,
    /// The state digest at one height: the hash of the section hashes.
    StateDigestHeight,
    /// The running digest over the height digests of a replay.
    StateDigestChain,
    /// A milestone entry that a node has applied, recorded so that a change to it after it was
    /// applied refuses the node's start.
    MilestoneEntry,
    /// A key id: the hash of a public key's scheme byte and bytes.
    KeyId,
    /// An address: the hash of a public key's scheme byte and bytes, all 32 bytes kept.
    Address,
    /// A node's identity: the hash of its node key's scheme byte and bytes.
    NodeId,
    /// A transaction's id: the hash of its bytes before the witnesses.
    TxId,
    /// The leaf of a transaction's witnesses in a witness root: the hash of the witness bytes.
    WitnessLeaf,
    /// A block's id: the hash of its header bytes, which hold no signature.
    BlockId,
    /// The leaf hash of a Merkle tree: the hash of one 32-byte item. The empty tree is this tag
    /// over the empty string.
    MerkleLeaf,
    /// The inner node of a Merkle tree: the hash of its two children.
    MerkleNode,
    /// The economic-results hash of a block.
    Economics,
    /// The body of a proof of possession: the hash of the role, the account, the nonce and the
    /// key being proven, which the proof's signature covers.
    PopBody,
    /// The body of a holder's name-transfer authorization.
    NameTransfer,
    /// The body of an online attestation.
    Attestation,
    /// The genesis ceremony id.
    GenesisCeremony,
    /// The validator-set hash of a block header: the round's seated validators with their
    /// consensus keys (`docs/finality.md` section 5).
    ValidatorSet,
    /// The payload of the finality section of the state digest: the hash of the tally record
    /// (`docs/spec/state.md`, "The finality section").
    FinalityTally,
    /// The payload of the finality-rules section of the state digest: the hash of the rules record
    /// (`docs/spec/state.md`, "The finality-rules section").
    FinalityRules,
    /// The id of an evidence object: the hash of the chain id, the genesis hash and the object's
    /// bytes (`docs/finality.md` section 9.1).
    Evidence,
    /// The hash of a recovery record that a release publishes: the chain id, the genesis hash and
    /// the record's members (`docs/finality.md` section 14.2).
    Recovery,
    /// The tag of a transaction's signing message.
    SignTransaction,
    /// The tag of a block's signing message.
    SignBlock,
    /// The tag of a proof of possession's signing message.
    SignPop,
    /// The tag of an off-chain message's signing message.
    SignMessage,
    /// The tag of an online attestation's signing message.
    SignAttestation,
    /// The tag of a name-transfer authorization's signing message.
    SignNameTransfer,
    /// The digest of the state that authorises a pooled transaction's witness set: the keys that
    /// sign for the sender and the schemes the height lists. A node's memory only.
    PoolAuthorisation,
    /// The key of a node's memory of valid verifications: the hash of a signing message, a
    /// signature and a public key. A node's memory only.
    VerifyMemo,
    /// The key a node remembers a listed transaction by: the hash of a transaction's id and the
    /// digest of its witness section. A node's memory only.
    ListedTransaction,
    /// A native AssetID: the hash of the chain id, the genesis hash, the creator and the creating
    /// transaction's nonce (`docs/spec/assets.md` section 5).
    NativeAssetId,
    /// The id of a time-locked escrow entry: the hash of the transfer's id and the entry's index
    /// (`docs/spec/assets.md` section 5).
    EscrowTimeLock,
    /// The id of a swap offer: the hash of the offer's unsigned bytes (`docs/spec/assets.md`
    /// section 5).
    OfferId,
    /// The tag of a swap offer's signing message (`docs/spec/assets.md` section 5).
    SignOffer,
}

impl DomainTag {
    /// Every tag of the registry.
    pub const ALL: [DomainTag; 35] = [
        DomainTag::StateDigestSection,
        DomainTag::StateDigestHeight,
        DomainTag::StateDigestChain,
        DomainTag::MilestoneEntry,
        DomainTag::KeyId,
        DomainTag::Address,
        DomainTag::NodeId,
        DomainTag::TxId,
        DomainTag::WitnessLeaf,
        DomainTag::BlockId,
        DomainTag::MerkleLeaf,
        DomainTag::MerkleNode,
        DomainTag::Economics,
        DomainTag::PopBody,
        DomainTag::NameTransfer,
        DomainTag::Attestation,
        DomainTag::GenesisCeremony,
        DomainTag::ValidatorSet,
        DomainTag::FinalityTally,
        DomainTag::FinalityRules,
        DomainTag::Evidence,
        DomainTag::Recovery,
        DomainTag::SignTransaction,
        DomainTag::SignBlock,
        DomainTag::SignPop,
        DomainTag::SignMessage,
        DomainTag::SignAttestation,
        DomainTag::SignNameTransfer,
        DomainTag::PoolAuthorisation,
        DomainTag::VerifyMemo,
        DomainTag::ListedTransaction,
        DomainTag::NativeAssetId,
        DomainTag::EscrowTimeLock,
        DomainTag::OfferId,
        DomainTag::SignOffer,
    ];

    /// The tag text that the hash commits to.
    pub const fn as_str(self) -> &'static str {
        match self {
            DomainTag::StateDigestSection => "heartwood/csd2/section/v1",
            DomainTag::StateDigestHeight => "heartwood/csd2/height/v1",
            DomainTag::StateDigestChain => "heartwood/csd2/chain/v1",
            // Use `heartwood/milestone-entry/v2` for the next layout.
            DomainTag::MilestoneEntry => "heartwood/milestone-entry",
            DomainTag::KeyId => "heartwood/key-id/v1",
            DomainTag::Address => "heartwood/address/v1",
            DomainTag::NodeId => "heartwood/node-id/v1",
            DomainTag::TxId => "heartwood/tx-id/v1",
            DomainTag::WitnessLeaf => "heartwood/witness-leaf/v1",
            DomainTag::BlockId => "heartwood/block-id/v1",
            DomainTag::MerkleLeaf => "heartwood/merkle/leaf/v1",
            DomainTag::MerkleNode => "heartwood/merkle/node/v1",
            DomainTag::Economics => "heartwood/economics/v1",
            DomainTag::PopBody => "heartwood/pop-body/v1",
            DomainTag::NameTransfer => "heartwood/name-transfer/v1",
            DomainTag::Attestation => "heartwood/attestation/v1",
            DomainTag::GenesisCeremony => "heartwood/genesis-ceremony/v1",
            DomainTag::ValidatorSet => "heartwood/validator-set/v1",
            DomainTag::FinalityTally => "heartwood/finality-tally/v1",
            DomainTag::FinalityRules => "heartwood/finality-rules/v1",
            DomainTag::Evidence => "heartwood/evidence/v1",
            DomainTag::Recovery => "heartwood/recovery/v1",
            DomainTag::SignTransaction => "heartwood/sign/tx/v1",
            DomainTag::SignBlock => "heartwood/sign/block/v1",
            DomainTag::SignPop => "heartwood/sign/pop/v1",
            DomainTag::SignMessage => "heartwood/sign/message/v1",
            DomainTag::SignAttestation => "heartwood/sign/attestation/v1",
            DomainTag::SignNameTransfer => "heartwood/sign/name-transfer/v1",
            DomainTag::PoolAuthorisation => "heartwood/pool/authorisation/v1",
            DomainTag::VerifyMemo => "heartwood/pool/verification/v1",
            DomainTag::ListedTransaction => "heartwood/p2p/listed-transaction/v1",
            DomainTag::NativeAssetId => "heartwood/asset-id/native/v1",
            DomainTag::EscrowTimeLock => "heartwood/escrow/time-lock/v1",
            DomainTag::OfferId => "heartwood/offer-id/v1",
            DomainTag::SignOffer => "heartwood/sign/offer/v1",
        }
    }

    /// Whether this is a signing tag (it starts a signing message, never a hash).
    pub const fn is_signing(self) -> bool {
        matches!(
            self,
            DomainTag::SignTransaction
                | DomainTag::SignBlock
                | DomainTag::SignPop
                | DomainTag::SignMessage
                | DomainTag::SignAttestation
                | DomainTag::SignNameTransfer
                | DomainTag::SignOffer
        )
    }
}

/// SHA-256 of the tag's length byte, the tag and `parts`, concatenated (see the module
/// documentation).
pub fn tagged_hash(tag: DomainTag, parts: &[&[u8]]) -> [u8; 32] {
    let text = tag.as_str().as_bytes();
    // Every tag of the registry is at most 64 bytes long (a unit test checks it).
    let length = [u8::try_from(text.len()).unwrap_or(u8::MAX)];
    sha256_concat(
        [length.as_slice(), text]
            .into_iter()
            .chain(parts.iter().copied()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;
    use crate::hex;

    #[test]
    fn every_tag_ends_in_a_version_but_the_milestone_entry() {
        for tag in DomainTag::ALL {
            let text = tag.as_str();
            if tag == DomainTag::MilestoneEntry {
                assert_eq!(text, "heartwood/milestone-entry");
            } else {
                assert!(
                    text.rsplit_once("/v").is_some_and(|(_, version)| {
                        !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit())
                    }),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn tags_are_distinct_short_ascii() {
        for (i, tag) in DomainTag::ALL.iter().enumerate() {
            let text = tag.as_str();
            assert!(text.is_ascii() && text.len() <= MAX_TAG_LEN, "{text}");
            assert!(text.starts_with("heartwood/"), "{text}");
            assert!(
                DomainTag::ALL[..i]
                    .iter()
                    .all(|other| other.as_str() != text)
            );
            assert!(!RESERVED_TAGS.contains(&text), "{text} is reserved");
        }
    }

    #[test]
    fn the_asset_layer_tags_are_in_the_registry_and_no_tag_is_a_prefix_of_another() {
        // `docs/spec/assets.md` section 5: the four tags it uses are no longer reserved, and the
        // registry rule holds with them (every tag distinct, none a prefix of another).
        let asset_layer = [
            (DomainTag::NativeAssetId, "heartwood/asset-id/native/v1"),
            (DomainTag::EscrowTimeLock, "heartwood/escrow/time-lock/v1"),
            (DomainTag::OfferId, "heartwood/offer-id/v1"),
            (DomainTag::SignOffer, "heartwood/sign/offer/v1"),
        ];
        for (tag, text) in asset_layer {
            assert_eq!(tag.as_str(), text);
            assert!(DomainTag::ALL.contains(&tag));
        }
        assert_eq!(RESERVED_TAGS.len(), 0);
        assert!(DomainTag::SignOffer.is_signing());
        for tag in DomainTag::ALL {
            for other in DomainTag::ALL {
                if tag != other {
                    assert!(
                        !other.as_str().starts_with(tag.as_str()),
                        "{tag:?} {other:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn known_hashes() {
        // The values are the reference implementation's (`tools/idref`).
        let cases: [(DomainTag, &[&[u8]], &str); 6] = [
            (
                DomainTag::StateDigestSection,
                &[],
                "6a9ae82c67790f9775e9688f4d64d0e373b364f9ad7400f7c8493556aad29638",
            ),
            (
                DomainTag::StateDigestSection,
                &[b"#M\n"],
                "8ceeb132c5b87daa6ab3a5d19538b962974d7b4e2af504b0d2dbecf636fe6baa",
            ),
            (
                DomainTag::StateDigestHeight,
                &[&[0; 32], &[0; 32], &[0; 32], &[0; 32], &[0; 32]],
                "6c31ba06e692eb2fa130cd0e37fee51bd0dbe18d32a4435649cf7e466115672e",
            ),
            (
                DomainTag::StateDigestChain,
                &[&[0; 32], &core::array::from_fn::<u8, 32, _>(|i| i as u8)],
                "0579b383aac29aebde049b69dc10d5728b1f8bcd120a2bb7f0479396112f0e82",
            ),
            // The examples of docs/spec/README.md.
            (
                DomainTag::MerkleLeaf,
                &[],
                "2e0caa6dc066de71e91e2c1087416ff53fa06bcc599e59c5b51c2587d752ff26",
            ),
            (
                DomainTag::TxId,
                &[&[0]],
                "81651a5dbc2075ed14bdac1e88f4784620501494684bb64984cf956246224523",
            ),
        ];
        for (tag, parts, expected) in cases {
            assert_eq!(hex::encode(&tagged_hash(tag, parts)), expected, "{tag:?}");
        }
    }

    #[test]
    fn the_hash_is_the_length_prefixed_tag_and_the_parts() {
        let tag = DomainTag::StateDigestHeight;
        let mut preimage = vec![24];
        preimage.extend_from_slice(b"heartwood/csd2/height/v1");
        preimage.extend_from_slice(b"abc");
        assert_eq!(tagged_hash(tag, &[b"abc"]), sha256(&preimage));
        assert_eq!(tagged_hash(tag, &[b"a", b"", b"bc"]), sha256(&preimage));
        assert_ne!(
            tagged_hash(DomainTag::StateDigestSection, &[b"abc"]),
            tagged_hash(tag, &[b"abc"])
        );
        // The same input under any two tags gives two hashes.
        let hashes: Vec<[u8; 32]> = DomainTag::ALL
            .iter()
            .map(|tag| tagged_hash(*tag, &[b"x"]))
            .collect();
        for (i, hash) in hashes.iter().enumerate() {
            assert!(hashes[..i].iter().all(|other| other != hash));
        }
    }

    #[test]
    fn the_registry_is_exactly_the_specified_set_of_tags() {
        // Every hash tag and signing tag of docs/spec/README.md (the validator-set tag of
        // docs/finality.md section 5, the evidence tag of its section 9.1, the recovery record's tag
        // of its section 14.2 and the tags of the finality tally and the finality rules of state.md
        // among them), and
        // the three tags of a node's own memories: nothing more and nothing less, so a tag added
        // or renamed without a decision fails here.
        let mut texts: Vec<&str> = DomainTag::ALL.iter().map(|tag| tag.as_str()).collect();
        texts.sort_unstable();
        let mut expected = [
            "heartwood/address/v1",
            "heartwood/attestation/v1",
            "heartwood/block-id/v1",
            "heartwood/csd2/chain/v1",
            "heartwood/csd2/height/v1",
            "heartwood/csd2/section/v1",
            "heartwood/economics/v1",
            "heartwood/evidence/v1",
            "heartwood/finality-rules/v1",
            "heartwood/finality-tally/v1",
            "heartwood/genesis-ceremony/v1",
            "heartwood/key-id/v1",
            "heartwood/merkle/leaf/v1",
            "heartwood/merkle/node/v1",
            "heartwood/milestone-entry",
            "heartwood/name-transfer/v1",
            "heartwood/node-id/v1",
            "heartwood/p2p/listed-transaction/v1",
            "heartwood/pool/authorisation/v1",
            "heartwood/pool/verification/v1",
            "heartwood/pop-body/v1",
            "heartwood/recovery/v1",
            "heartwood/sign/attestation/v1",
            "heartwood/sign/block/v1",
            "heartwood/sign/message/v1",
            "heartwood/sign/name-transfer/v1",
            "heartwood/sign/pop/v1",
            "heartwood/sign/tx/v1",
            "heartwood/tx-id/v1",
            "heartwood/validator-set/v1",
            "heartwood/witness-leaf/v1",
            // The four tags of the asset layer (`docs/spec/assets.md` section 5).
            "heartwood/asset-id/native/v1",
            "heartwood/escrow/time-lock/v1",
            "heartwood/offer-id/v1",
            "heartwood/sign/offer/v1",
        ];
        expected.sort_unstable();
        assert_eq!(texts, expected);
    }

    #[test]
    fn the_signing_tags_are_the_ones_under_sign() {
        for tag in DomainTag::ALL {
            assert_eq!(
                tag.is_signing(),
                tag.as_str().starts_with("heartwood/sign/"),
                "{tag:?}"
            );
        }
        // A signing message starts with the tag's length (at most 64) and its first letter `h`
        // (0x68), which no TLS 1.3 CertificateVerify input does (it starts with 0x20).
        for tag in DomainTag::ALL.into_iter().filter(|tag| tag.is_signing()) {
            assert!(tag.as_str().len() <= 31);
            assert_eq!(tag.as_str().as_bytes().first(), Some(&b'h'));
        }
    }

    #[test]
    fn the_finality_rules_payload_of_the_worked_example_at_the_lift() {
        // docs/spec/state.md, "Example: the rules record at the lift": four genesis validators, the
        // accounts 1 to 4 written big-endian in their last four bytes, nothing recorded.
        let mut record = vec![
            0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0,
        ];
        for account in 1u8..=4 {
            record.extend_from_slice(&[0; 31]);
            record.push(account);
            record.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        }
        assert_eq!(record.len(), 185);
        assert_eq!(
            hex::encode(&tagged_hash(DomainTag::FinalityRules, &[&record])),
            "8e018a8738e42b83ba2e26a75837d33219adbcffc1915e2d8e244099e11ef4cb"
        );
        assert_eq!(DomainTag::FinalityRules.as_str().len(), 27);
    }
}
