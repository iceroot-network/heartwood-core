//! What the signer tests share: seeds and ids made from a byte, the chain and signing scope a
//! block is signed under, the verification policy of a consensus object, and a directory of a
//! test's own.

#![allow(dead_code, reason = "each test file uses its own part of the support")]

use std::fs;
use std::path::PathBuf;

use heartwood_primitives::mldsa::{
    AfterAccept, AnyPublicKey, CrossCheckPolicy, MlDsaSeed, Sampling,
};
use heartwood_primitives::signing::SigningMessage;
use heartwood_primitives::{ChainIdentity, Hrp, KeyId, SigningContext, SigningScope, SigningTag};
use zeroize::Zeroizing;

/// The chain the tests' blocks are signed for.
pub const CHAIN: ChainIdentity = ChainIdentity {
    chain_id: 27_668,
    genesis_hash: [7; 32],
    hrp: Hrp::Tice,
};

/// How a signature of a consensus object is verified: by the authoritative verifier, then the
/// cross-check.
pub const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// The seed made of the byte `n`.
pub fn seed(n: u8) -> MlDsaSeed {
    MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))
}

/// The public key of the seed made of the byte `n`.
pub fn public(n: u8) -> AnyPublicKey {
    seed(n).public_key()
}

/// The id of the key of the seed made of the byte `n`.
pub fn id(n: u8) -> KeyId {
    public(n).key_id()
}

/// The message that signs the block whose id is `byte` repeated, as the forger builds it.
pub fn block_message(byte: u8) -> SigningMessage {
    let scope = SigningScope {
        chain: CHAIN,
        context: SigningContext::Chain,
    };
    scope.message(SigningTag::Block, &[byte; 32])
}

/// A directory of a test's own, removed when dropped.
pub struct Config(pub PathBuf);

impl Config {
    pub fn new(name: &str) -> Config {
        let dir =
            std::env::temp_dir().join(format!("heartwood-signer-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Config(dir)
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
