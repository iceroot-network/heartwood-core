//! The key pool of the asset harness: the keys and signatures the model asks for on its pipe.
//!
//! This is the only file of the harness's asset modules that signs. The model builds each
//! transaction and offer of a random sequence or a chain from a description and asks, line by
//! line, for the public key of a pool index and for the signature of a pool key over the message
//! the specification defines; the answer comes from here. The pool's seeds are public:
//! `SHA-256("heartwood ac pool seed/" ‖ index as 8 bytes, little-endian)`. Signing is the
//! deterministic seam of `heartwood-primitives` (the form `tools/sign-fixtures` uses), so two runs
//! give equal bytes, and each signature is checked with the production verifier before it is
//! answered. A key that is not of the pool is refused. There is no way to ask this pool for a
//! signature over another message, to alter a signature, or to sign for a key it did not make: no
//! tampered input is made here.
//!
//! Nothing of the stored vectors passes through this file: a stored record is never signed again
//! (a source test of `tests/ac_vectors_table.rs` names the files that may name it).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::OnceLock;

use heartwood_primitives::mldsa::{
    AfterAccept, CrossCheckPolicy, InputKind, MlDsaSeed, Sampling, selftest, sign_deterministic,
    verify,
};
use heartwood_primitives::{AnyPublicKey, AnySignature};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The most keys a pool gives (the driver's own limit).
const POOL_MAX: usize = 100_000;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// The key a pool made: the seed, and its public key.
struct Made {
    seed: MlDsaSeed,
    public: AnyPublicKey,
}

/// The verifier's self-test, run once per process before the first verification.
fn verifier_ready() -> Result<(), String> {
    static DONE: OnceLock<Result<(), String>> = OnceLock::new();
    DONE.get_or_init(|| {
        selftest::run()
            .map(|_| ())
            .map_err(|e| format!("the verifier's self-test failed: {e:?}"))
    })
    .clone()
}

/// A fixed pool of keys from public seeds.
pub struct KeyPool {
    size: usize,
    made: RefCell<BTreeMap<usize, Made>>,
}

impl KeyPool {
    /// A pool of `size` keys (at most 100,000); a key is made when it is first asked for.
    pub fn new(size: usize) -> KeyPool {
        KeyPool {
            size: size.min(POOL_MAX),
            made: RefCell::new(BTreeMap::new()),
        }
    }

    /// How many keys the pool has.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.size
    }

    /// The public key of pool index `index`.
    pub fn key(&self, index: usize) -> Result<AnyPublicKey, String> {
        self.with(index, |made| made.public.clone())
    }

    /// The signature of the pool key `index` over `message`, checked with the production
    /// verifier before it is returned.
    pub fn sign(&self, index: usize, message: &[u8]) -> Result<AnySignature, String> {
        self.with(index, |made| {
            let signature = sign_deterministic(&made.seed, b"", message)
                .map_err(|e| format!("signing failed: {e:?}"))?;
            verifier_ready()?;
            if !verify(
                &POLICY,
                InputKind::Transaction,
                &made.public,
                message,
                &signature,
            ) {
                return Err("a pool signature does not verify".to_owned());
            }
            Ok(signature)
        })?
    }

    fn with<T>(&self, index: usize, read: impl FnOnce(&Made) -> T) -> Result<T, String> {
        if index >= self.size {
            return Err(format!("{index} is not a key of the pool of {}", self.size));
        }
        let mut made = self.made.borrow_mut();
        let entry = made.entry(index).or_insert_with(|| {
            let mut hasher = Sha256::new();
            hasher.update(b"heartwood ac pool seed/");
            hasher.update(u64::try_from(index).unwrap_or(u64::MAX).to_le_bytes());
            let bytes: [u8; 32] = hasher.finalize().into();
            let seed = MlDsaSeed::from_bytes(Zeroizing::new(bytes));
            let public = seed.public_key();
            Made { seed, public }
        });
        Ok(read(entry))
    }
}
