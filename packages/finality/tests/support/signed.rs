//! Legal signed headers for the evidence tests: headers of version 1 made from plain field values
//! with the production header type and encoder, signed by the production signer under the
//! block-signing message of a development chain, with keys of the production key derivation
//! (a seed made of one byte).
//!
//! A double sign here is what a validator that misbehaves signs: two headers of its own, each a
//! well-formed header signed normally. No byte of a signed or encoded header is changed.

#![allow(dead_code, reason = "each test file uses its own part of the support")]

use std::sync::OnceLock;

use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, HEADER_VERSION_1, genesis_economics_hash, header_id,
};
use heartwood_finality::evidence::{Evidence, SignedHeader};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    AnyPublicKey, AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningMessage, SigningTag,
    sign,
};
use zeroize::Zeroizing;

/// The chain the headers are signed for: a development network.
pub const CHAIN: ChainIdentity = ChainIdentity {
    chain_id: 27_668,
    genesis_hash: [7; 32],
    hrp: Hrp::Tice,
};

/// How a block signature is verified: by the authoritative verifier, then the cross-check.
pub const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// The verifier refuses everything until the start-up self-test has passed: run it once.
pub fn verifier_ready() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        selftest::run().expect("the self-test passes");
    });
}

/// The seed made of the byte `n`.
pub fn seed(n: u8) -> MlDsaSeed {
    MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))
}

/// The public key of the seed made of the byte `n`.
pub fn key(n: u8) -> AnyPublicKey {
    seed(n).public_key()
}

/// The plain values of a header.
#[derive(Debug, Clone, Copy)]
pub struct Fields {
    /// The byte the producer's account is made of.
    pub producer: u8,
    /// The height.
    pub height: u32,
    /// `MHPF`.
    pub mhpf: u32,
    /// `MHP`.
    pub mhp: u32,
    /// A byte that stands for the block's content: two blocks of one slot differ in it.
    pub content: u8,
}

/// The header of `fields`: version 1, the timestamp of its slot, the content byte in the payload
/// root, the set hash of the producer.
pub fn header(fields: &Fields) -> BlockHeader {
    BlockHeader {
        version: HEADER_VERSION_1,
        timestamp: fields.height.saturating_mul(8),
        height: fields.height,
        previous_block: [0x11; 32],
        number_of_transactions: 0,
        total_fee: 0,
        reward: 0,
        payload_length: 0,
        payload_root: [fields.content; 32],
        witness_root: [0x22; 32],
        economics_hash: genesis_economics_hash(),
        producer: [fields.producer; 32],
        max_height_previously_forged: fields.mhpf,
        max_height_prevoted: fields.mhp,
        validator_set_hash: [0x33; 32],
    }
}

/// The witness of `header` signed with the key of the seed `signer`.
pub fn witness(header: &BlockHeader, signer: u8) -> BlockWitness {
    let id = header_id(header).expect("a header of version 1");
    let message = SigningMessage::new(
        SigningTag::Block,
        &CHAIN,
        SigningContext::Chain,
        id.as_bytes(),
    );
    let signature = sign(&AnySecretKey::MlDsa65(seed(signer)), &message).expect("a signature");
    BlockWitness::Signature(signature)
}

/// The header of `fields`, signed with the key of the seed `signer`.
pub fn signed(fields: &Fields, signer: u8) -> SignedHeader {
    let header = header(fields);
    SignedHeader::new(&header, &witness(&header, signer)).expect("a signed header of version 1")
}

/// The object of two headers, both signed with the key of the seed `signer`.
pub fn object(x: &Fields, y: &Fields, signer: u8) -> Evidence {
    Evidence::new(signed(x, signer), signed(y, signer)).expect("two different headers")
}

/// A double sign at one height: the same fields, another content.
pub fn double_sign(producer: u8, height: u32, mhpf: u32, mhp: u32) -> (Fields, Fields) {
    let first = Fields {
        producer,
        height,
        mhpf,
        mhp,
        content: 1,
    };
    (
        first,
        Fields {
            content: 2,
            ..first
        },
    )
}

/// A small deterministic generator (SplitMix64) for the properties' draws.
pub struct Rng(pub u64);

impl Rng {
    /// The next 64 bits.
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `n` (0 when `n` is 0).
    pub fn below(&mut self, n: u32) -> u32 {
        if n == 0 {
            0
        } else {
            u32::try_from(self.next() % u64::from(n)).expect("below a u32")
        }
    }
}

/// The fields of a header drawn by `rng`: a producer of two, a height from 2 to 121, a previous
/// forged height below it, a prevoted height at or below that and a content byte of four.
pub fn drawn(rng: &mut Rng) -> Fields {
    let height = 2 + rng.below(120);
    let mhpf = rng.below(height);
    Fields {
        producer: 40 + u8::try_from(rng.below(2)).expect("a byte"),
        height,
        mhpf,
        mhp: rng.below(mhpf + 1),
        content: u8::try_from(rng.below(4)).expect("a byte"),
    }
}
