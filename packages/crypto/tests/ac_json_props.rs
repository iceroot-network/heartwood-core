//! The property P-J1 of the typed forms of the asset group (`docs/spec/api.md` sections 6.1 and
//! 6.2), the row `json_forms_round_trip` of the first milestone's property list.
//!
//! For random legal bodies of the seven operations that `seedbed.assets` alone takes, built by the
//! production builders from random plain values and signed with a test key by the production
//! signer: the submit form read back gives the same bytes, the submit form of what was read is the
//! form that was read, and the view body of the operation equals the body of the submit form.
//!
//! The size of a run is `L1_CASES` (10,000 for the gate row; 300 without it, the size of the fast
//! checks) from `L1_SEED` (7 without it). The test prints one line the gate's count check reads:
//! `L1-P json_forms_round_trip cases=<n> seed=<s> failures=<f>`.

use heartwood_crypto::assets::fields::last_slot;
use heartwood_crypto::assets::{MetadataRef, MetadataUri, TimeLockBounds};
use heartwood_crypto::managers::SeedbedFeatures;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::json::{from_submit_json, to_submit_json, to_view_body};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::signing::{AnySecretKey, SigningScope};
use heartwood_primitives::{Address, Amount, AssetId, ChainIdentity, Hrp, SigningContext};

const HRP: Hrp = Hrp::Tice;

fn scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: HRP,
        },
        context: SigningContext::Chain,
    }
}

fn rules() -> TxRules {
    TxRules {
        seedbed: SeedbedFeatures {
            assets: true,
            time_locks: true,
            htlc: true,
            swaps: true,
        },
        time_locks: Some(TimeLockBounds {
            max_entries: 256,
            last_slot: last_slot(8),
        }),
        ..TxRules::default()
    }
}

/// splitmix64: a small generator that the seed fully determines.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn between(&mut self, low: u64, high: u64) -> u64 {
        low + self.below(high - low + 1)
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_be_bytes());
        }
        out
    }

    fn text(&mut self, alphabet: &[u8], length: u64) -> String {
        let mut out = String::new();
        for _ in 0..length {
            let at = usize::try_from(self.below(alphabet.len() as u64)).unwrap_or(0);
            out.push(char::from(alphabet[at]));
        }
        out
    }

    fn amount(&mut self) -> u128 {
        let shift = u32::try_from(self.below(60)).unwrap_or(0);
        let wide = u128::from(self.next()) << shift;
        wide.max(1)
    }

    fn address(&mut self) -> Address {
        Address::from_bytes(self.bytes32())
    }

    fn asset(&mut self) -> AssetId {
        AssetId::from_bytes(self.bytes32())
    }

    fn metadata(&mut self) -> Option<MetadataRef> {
        if self.below(3) == 0 {
            return None;
        }
        let length = self.between(1, 60);
        let path = self.text(b"abcdefghijklmnopqrstuvwxyz0123456789-_", length);
        let scheme = if self.below(2) == 0 {
            "https://"
        } else {
            "ipfs://"
        };
        let content_hash = self.bytes32();
        Some(MetadataRef {
            uri: MetadataUri::parse(format!("{scheme}{path}").as_bytes()).expect("a legal URI"),
            content_hash,
        })
    }
}

const NAME: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const SYMBOL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const MEMO: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789 .:-/";

/// One random case: the transaction of one of the seven operations, signed.
fn case(
    rng: &mut Rng,
    key: &AnySecretKey,
    scope: &SigningScope,
    rules: &TxRules,
) -> Transaction<Operation> {
    let sender = Address::from_public_key(&public_key_of(key));
    let nonce = rng.between(1, 1_000_000);
    let memo_length = rng.below(40);
    let memo = rng.text(MEMO, memo_length);
    let builder = Builder::new(
        sender,
        nonce,
        Amount::new(u128::from(rng.next() >> 20)),
        scope,
        rules,
    )
    .with_memo(&memo)
    .expect("a legal memo");
    let unsigned = match rng.below(7) {
        0 => {
            let supply = rng.amount().max(1_000);
            let mut listed: Vec<(Address, u128)> = Vec::new();
            let mut left = supply;
            for _ in 0..rng.below(6) {
                let part = (left / 10).max(1).min(left);
                if left == 0 || part == 0 {
                    break;
                }
                let take = u128::from(rng.next()) % part + 1;
                let recipient = rng.address();
                listed.push((recipient, take));
                left -= take;
            }
            let (name_length, symbol_length) = (rng.between(1, 20), rng.between(1, 12));
            let name = rng.text(NAME, name_length);
            let symbol = rng.text(SYMBOL, symbol_length);
            let decimals = u8::try_from(rng.below(19)).unwrap_or(0);
            let metadata = rng.metadata();
            builder.asset_create(&name, &symbol, decimals, supply, metadata, &listed)
        }
        1 => {
            let (asset, metadata) = (rng.asset(), rng.metadata());
            builder.asset_metadata_update(asset, metadata)
        }
        2 => {
            let (asset, holder) = (rng.asset(), rng.address());
            builder.authority_propose(asset, holder)
        }
        3 => builder.authority_accept(rng.asset()),
        4 => builder.authority_cancel(rng.asset()),
        5 => builder.authority_renounce(rng.asset()),
        _ => {
            let (asset, amount) = (rng.asset(), rng.amount());
            builder.asset_exit(asset, amount)
        }
    }
    .expect("a legal body");
    builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: key,
            }],
        )
        .expect("an honest signature")
}

/// What is wrong with the forms of `tx`, if anything.
fn check(tx: &Transaction<Operation>, rules: &TxRules) -> Option<String> {
    let form = to_submit_json(tx, HRP);
    let back = match from_submit_json(&form, HRP, rules) {
        Ok(back) => back,
        Err(error) => {
            return Some(format!(
                "{}: the submit form is refused: {error}",
                tx.type_name()
            ));
        }
    };
    if back.bytes() != tx.bytes() {
        return Some(format!("{}: the bytes read back differ", tx.type_name()));
    }
    if to_submit_json(&back, HRP) != form {
        return Some(format!(
            "{}: the form of what was read back differs",
            tx.type_name()
        ));
    }
    let view = to_view_body(&tx.unsigned().operation, HRP);
    if form.get("body") != Some(&view) {
        return Some(format!(
            "{}: the view body is not the submit body",
            tx.type_name()
        ));
    }
    None
}

#[test]
fn json_forms_round_trip() {
    heartwood_primitives::mldsa::selftest::run().expect("the verifier's self-test");
    let cases: u64 = std::env::var("L1_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    let seed: u64 = std::env::var("L1_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(7);
    let (scope, rules) = (scope(), rules());
    let key = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let mut rng = Rng(seed);
    let mut failures = Vec::new();
    let mut kinds = std::collections::BTreeSet::new();
    for _ in 0..cases {
        let tx = case(&mut rng, &key, &scope, &rules);
        kinds.insert(tx.type_name());
        if let Some(problem) = check(&tx, &rules) {
            failures.push(problem);
        }
    }
    println!(
        "L1-P json_forms_round_trip cases={cases} seed={seed} failures={}",
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "{:?}",
        &failures[..failures.len().min(5)]
    );
    if cases >= 300 {
        assert_eq!(
            kinds.len(),
            7,
            "every one of the seven kinds was made: {kinds:?}"
        );
    }
}
