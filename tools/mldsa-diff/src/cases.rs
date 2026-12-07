//! The cases, the mutations, the rules and the report.

use std::collections::BTreeMap;
use std::path::PathBuf;

use heartwood_primitives::{AnyPublicKey, AnySignature, SchemeId};

use crate::impls::{self, Key, SIGNERS, Sig, VERIFIER_COUNT, VERIFIERS, sign_all, verify_all};
use crate::wycheproof;

pub struct Options {
    pub cases: u64,
    pub seed: u64,
    pub corpus: PathBuf,
    pub seeds_out: Option<PathBuf>,
    pub vectors: PathBuf,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            cases: 1000,
            seed: 1,
            corpus: PathBuf::from("target/mldsa-diff-corpus"),
            seeds_out: None,
            vectors: PathBuf::from("../../packages/primitives/vectors"),
        }
    }
}

/// A small deterministic generator (SplitMix64), so a failure is reproduced by its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap_or(1)).unwrap_or(0)
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        self.fill(&mut out);
        out
    }
}

/// The offset of z in a signature (after the 48-byte commitment hash) and of the hint section.
const Z_START: usize = 48;
const HINT_START: usize = 48 + 5 * 640;
const OMEGA: usize = 55;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Mutation {
    SignatureBit,
    KeyBit,
    MessageBit,
    KeyWithoutT1,
    ZAtTheUpperBound,
    ZAtTheLowerBound,
    HintCountAboveOmega,
    HintCountsDescending,
    HintPaddingNonZero,
    HintIndicesUnsorted,
    WrongMessage,
}

impl Mutation {
    const ALL: [Mutation; 11] = [
        Mutation::SignatureBit,
        Mutation::KeyBit,
        Mutation::MessageBit,
        Mutation::KeyWithoutT1,
        Mutation::ZAtTheUpperBound,
        Mutation::ZAtTheLowerBound,
        Mutation::HintCountAboveOmega,
        Mutation::HintCountsDescending,
        Mutation::HintPaddingNonZero,
        Mutation::HintIndicesUnsorted,
        Mutation::WrongMessage,
    ];

    fn name(self) -> &'static str {
        match self {
            Mutation::SignatureBit => "one bit of the signature",
            Mutation::KeyBit => "one bit of the key",
            Mutation::MessageBit => "one bit of the message",
            Mutation::KeyWithoutT1 => "key with t1 all zero",
            Mutation::ZAtTheUpperBound => "z coefficient at gamma1 - 1 in magnitude",
            Mutation::ZAtTheLowerBound => "z coefficient at gamma1",
            Mutation::HintCountAboveOmega => "hint count above omega",
            Mutation::HintCountsDescending => "hint counts that decrease",
            Mutation::HintPaddingNonZero => "hint padding not zero",
            Mutation::HintIndicesUnsorted => "hint indices out of order",
            Mutation::WrongMessage => "another message",
        }
    }
}

/// Apply `mutation`. Every result differs from a valid triple in a way the standard refuses.
fn mutate(
    mutation: Mutation,
    rng: &mut Rng,
    key: &Key,
    message: &[u8],
    signature: &Sig,
) -> (Key, Vec<u8>, Sig) {
    let (mut key, mut message, mut signature) = (*key, message.to_vec(), *signature);
    match mutation {
        Mutation::SignatureBit => {
            let bit = rng.below(signature.len() * 8);
            signature[bit / 8] ^= 1 << (bit % 8);
        }
        Mutation::KeyBit => {
            let bit = rng.below(key.len() * 8);
            key[bit / 8] ^= 1 << (bit % 8);
        }
        Mutation::MessageBit => {
            if message.is_empty() {
                message.push(rng.bytes::<1>()[0]);
            } else {
                let bit = rng.below(message.len() * 8);
                message[bit / 8] ^= 1 << (bit % 8);
            }
        }
        Mutation::KeyWithoutT1 => key[32..].fill(0),
        Mutation::ZAtTheUpperBound => {
            // Coefficient 0 of z is the 20 bits at the start of z; all ones decodes to
            // gamma1 - (2^20 - 1), whose magnitude is gamma1 - 1.
            signature[Z_START] = 0xff;
            signature[Z_START + 1] = 0xff;
            signature[Z_START + 2] |= 0x0f;
        }
        Mutation::ZAtTheLowerBound => {
            signature[Z_START] = 0;
            signature[Z_START + 1] = 0;
            signature[Z_START + 2] &= 0xf0;
        }
        Mutation::HintCountAboveOmega => {
            signature[HINT_START + OMEGA + rng.below(6)] = 56 + rng.below(200) as u8
        }
        Mutation::HintCountsDescending => {
            signature[HINT_START + OMEGA] = 3;
            signature[HINT_START + OMEGA + 1] = 2;
        }
        Mutation::HintPaddingNonZero => {
            // The last index slot is padding when the last count is below omega; where it is a real
            // index, a different value changes the hint.
            signature[HINT_START + OMEGA - 1] ^= 1 + rng.below(255) as u8;
        }
        Mutation::HintIndicesUnsorted => {
            signature[HINT_START] = 200;
            signature[HINT_START + 1] = 100;
            signature[HINT_START + OMEGA] = 2;
        }
        Mutation::WrongMessage => {
            message.push(0);
        }
    }
    (key, message, signature)
}

/// The fuzz target's raw form: an even first byte, the key, the signature, the message.
fn fuzz_input(key: &Key, message: &[u8], signature: &Sig) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend_from_slice(key);
    out.extend_from_slice(signature);
    out.extend_from_slice(message);
    out
}

struct Report {
    failures: Vec<String>,
    corpus: PathBuf,
    kept: usize,
}

impl Report {
    fn fail(&mut self, text: String, key: &Key, message: &[u8], signature: &Sig) {
        if self.failures.len() < 50 {
            self.failures.push(text);
        }
        let input = fuzz_input(key, message, signature);
        let name = format!(
            "input-{:08x}",
            input
                .iter()
                .fold(0u32, |h, b| h.rotate_left(5) ^ u32::from(*b))
        );
        if std::fs::create_dir_all(&self.corpus).is_ok()
            && std::fs::write(self.corpus.join(name), &input).is_ok()
        {
            self.kept += 1;
        }
    }
}

/// Run everything. True when every rule held.
pub fn run(options: &Options) -> bool {
    let mut report = Report {
        failures: Vec::new(),
        corpus: options.corpus.clone(),
        kept: 0,
    };
    let mut rng = Rng(options.seed);
    println!(
        "mldsa-diff: {} cases, seed {}, verifiers {:?}, signers {:?}",
        options.cases, options.seed, VERIFIERS, SIGNERS
    );

    sizes(&mut report);
    wycheproof_vectors(options, &mut report);
    conformant_and_mutated(options, &mut rng, &mut report);

    // The recorded entry must have called both backends on every input.
    let counts = heartwood_primitives::mldsa::call_counts();
    println!(
        "calls: {} to the authoritative verifier, {} to the cross-check, through the recorded entry",
        counts.recorded_authoritative, counts.recorded_cross_check
    );
    if counts.recorded_authoritative == 0
        || counts.recorded_authoritative != counts.recorded_cross_check
    {
        report.fail(
            "the recorded entry did not call both backends on every input".to_string(),
            &[0; 1952],
            &[],
            &[0; 3309],
        );
    }
    if report.kept > 0 {
        println!(
            "corpus: {} inputs written to {}",
            report.kept,
            options.corpus.display()
        );
    }
    for failure in &report.failures {
        println!("FAIL {failure}");
    }
    let ok = report.failures.is_empty();
    println!(
        "mldsa-diff: {}",
        if ok { "every rule held" } else { "FAILED" }
    );
    ok
}

/// Wrong sizes never reach a verifier: the key and signature types refuse them.
fn sizes(report: &mut Report) {
    let mut refused = 0;
    let zero_key = [0; 1952];
    let zero_sig = [0; 3309];
    for delta in [-1952i64, -1, 1, 22] {
        for (kind, len) in [("key", 1952i64), ("signature", 3309)] {
            let n = usize::try_from(len + delta).unwrap_or(0);
            let bytes = vec![7u8; n];
            let accepted = if kind == "key" {
                AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).is_ok()
            } else {
                AnySignature::from_bytes(SchemeId::MlDsa65, &bytes).is_ok()
            };
            if accepted {
                report.fail(
                    format!("a {kind} of {n} bytes was accepted by its type"),
                    &zero_key,
                    &[],
                    &zero_sig,
                );
            } else {
                refused += 1;
            }
        }
    }
    println!("sizes: {refused} wrong-size keys and signatures refused by their types");
}

fn wycheproof_vectors(options: &Options, report: &mut Report) {
    let loaded = match wycheproof::load(&options.vectors) {
        Ok(loaded) => loaded,
        Err(error) => {
            report.fail(
                format!("Wycheproof vectors unreadable: {error}"),
                &[0; 1952],
                &[],
                &[0; 3309],
            );
            return;
        }
    };
    if (loaded.usable.len(), loaded.skipped)
        != (wycheproof::EXPECTED_USABLE, wycheproof::EXPECTED_SKIPPED)
    {
        report.fail(
            format!(
                "Wycheproof vectors: {} used and {} left out, expected {} and {}",
                loaded.usable.len(),
                loaded.skipped,
                wycheproof::EXPECTED_USABLE,
                wycheproof::EXPECTED_SKIPPED
            ),
            &[0; 1952],
            &[],
            &[0; 3309],
        );
    }
    let (mut agree_label, mut weak_key_labels, mut weak_keys) = (0, 0, 0);
    for vector in &loaded.usable {
        let verdicts = verify_all(&vector.key, &vector.message, &vector.signature);
        if verdicts[0] != verdicts[1] {
            report.fail(
                format!(
                    "tcId {}: rustcrypto {} and aws-lc {} disagree",
                    vector.id, verdicts[0], verdicts[1]
                ),
                &vector.key,
                &vector.message,
                &vector.signature,
            );
        }
        let weak = vector.key[32..].iter().all(|b| *b == 0);
        weak_keys += usize::from(weak);
        if verdicts.iter().all(|v| *v == vector.valid) {
            agree_label += 1;
        } else if weak {
            weak_key_labels += 1;
        } else {
            report.fail(
                format!(
                    "tcId {}: label {}, verdicts {:?}",
                    vector.id, vector.valid, verdicts
                ),
                &vector.key,
                &vector.message,
                &vector.signature,
            );
        }
        if let Some(dir) = &options.seeds_out {
            let _ = std::fs::create_dir_all(dir);
            let _ = std::fs::write(
                dir.join(format!("wycheproof-{}", vector.id)),
                fuzz_input(&vector.key, &vector.message, &vector.signature),
            );
        }
    }
    println!(
        "wycheproof: {} vectors used ({} left out: a context or a wrong size); {} where all {} verifiers match the label; {} of the vectors have a t1-zero key (the product refuses such keys by type), and for {} of those a verifier differs from the label",
        loaded.usable.len(),
        loaded.skipped,
        agree_label,
        VERIFIER_COUNT,
        weak_keys,
        weak_key_labels
    );
}

fn conformant_and_mutated(options: &Options, rng: &mut Rng, report: &mut Report) {
    let mut keys_agree = 0u64;
    let mut signatures = [0u64; 2];
    let mut accepted_by = [0u64; VERIFIER_COUNT];
    // Per mutation: attempts and the number of times each verifier accepted.
    let mut mutants: BTreeMap<Mutation, (u64, [u64; VERIFIER_COUNT])> = BTreeMap::new();
    let (mut garbage, mut garbage_accepted) = (0u64, 0u64);

    for case in 0..options.cases {
        let seed: [u8; 32] = rng.bytes();
        let length = rng.below(300);
        let mut message = vec![0u8; length];
        rng.fill(&mut message);

        let keys = impls::keys_from_seed(&seed);
        if keys.iter().all(|k| *k == keys[0]) && keys[0] != [0; 1952] {
            keys_agree += 1;
        } else {
            report.fail(
                format!(
                    "case {case}: the verifiers' keys from seed {} differ",
                    hex(&seed)
                ),
                &keys[0],
                &message,
                &[0; 3309],
            );
            continue;
        }
        let key = keys[0];

        let made = sign_all(&seed, &message, rng.bytes());
        let mut first: Option<Sig> = None;
        for (index, signature) in made.iter().enumerate() {
            let Some(signature) = signature else {
                report.fail(
                    format!(
                        "case {case}: the {} signer made no signature",
                        SIGNERS[index]
                    ),
                    &key,
                    &message,
                    &[0; 3309],
                );
                continue;
            };
            signatures[index] += 1;
            first.get_or_insert(*signature);
            let verdicts = verify_all(&key, &message, signature);
            for (v, a) in verdicts.iter().zip(accepted_by.iter_mut()) {
                *a += u64::from(*v);
            }
            if verdicts.iter().any(|v| !v) {
                report.fail(
                    format!(
                        "case {case}: a {} signature is refused by some verifier: {verdicts:?}",
                        SIGNERS[index]
                    ),
                    &key,
                    &message,
                    signature,
                );
            }
        }
        let Some(signature) = first else { continue };

        for mutation in Mutation::ALL {
            let (k, m, s) = mutate(mutation, rng, &key, &message, &signature);
            let verdicts = verify_all(&k, &m, &s);
            let entry = mutants.entry(mutation).or_insert((0, [0; VERIFIER_COUNT]));
            entry.0 += 1;
            for (v, a) in verdicts.iter().zip(entry.1.iter_mut()) {
                *a += u64::from(*v);
            }
            if verdicts[0] {
                report.fail(
                    format!(
                        "case {case}: the authoritative verifier accepted a mutation ({})",
                        mutation.name()
                    ),
                    &k,
                    &m,
                    &s,
                );
            }
            if verdicts[0] != verdicts[1] {
                report.fail(
                    format!(
                        "case {case}: rustcrypto and aws-lc disagree on a mutation ({})",
                        mutation.name()
                    ),
                    &k,
                    &m,
                    &s,
                );
            }
        }

        if case % 10 == 0 {
            let (k, s): (Key, Sig) = (rng.bytes(), rng.bytes());
            let verdicts = verify_all(&k, &message, &s);
            garbage += 1;
            garbage_accepted += u64::from(verdicts[0]);
            if verdicts[0] != verdicts[1] {
                report.fail(
                    format!("case {case}: rustcrypto and aws-lc disagree on random bytes"),
                    &k,
                    &message,
                    &s,
                );
            }
        }
    }

    println!(
        "keys: {keys_agree} seeds gave the same key in all {} paths",
        impls::KEY_PATHS
    );
    println!(
        "signatures: primitives {}, fips204 {}; accepted by each verifier {:?}",
        signatures[0], signatures[1], accepted_by
    );
    println!("mutations (attempts; accepted by each verifier, in the order {VERIFIERS:?}):");
    for (mutation, (attempts, accepted)) in &mutants {
        println!("  {:<44} {:>8}  {:?}", mutation.name(), attempts, accepted);
    }
    println!(
        "random bytes: {garbage} inputs, {garbage_accepted} accepted by the authoritative verifier"
    );
    if let Some(dir) = &options.seeds_out {
        println!("seeds: Wycheproof inputs written to {}", dir.display());
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
