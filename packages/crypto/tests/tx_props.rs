//! Properties of the envelope over transactions built with the ordinary builders and real keys:
//! every transaction a builder assembles decodes to itself, re-encodes to its bytes, has an id that
//! covers `U` only, and has the length the specification gives. The case count is small because
//! every case signs; the inputs are structured values, never random bytes.

mod common;

use heartwood_crypto::transactions::codec::{Transaction, TxRules, UnsignedTransaction};
use heartwood_crypto::transactions::{
    MemberKey, Memo, address_of_key, public_key_of, sign_transaction, transaction_id,
};
use heartwood_primitives::mldsa::{MlDsaSeed, selftest};
use heartwood_primitives::signing::{AnySecretKey, SigningScope};
use heartwood_primitives::{ChainIdentity, Hrp, SigningContext};
use proptest::prelude::*;

use common::TestOp;

type Tx = Transaction<TestOp>;

fn transfer_body(outputs: &[(u128, [u8; 32])]) -> Vec<u8> {
    let mut body = vec![0u8; 32];
    body.extend_from_slice(&u16::try_from(outputs.len()).unwrap().to_le_bytes());
    for (amount, recipient) in outputs {
        body.extend_from_slice(&amount.to_le_bytes());
        body.extend_from_slice(recipient);
    }
    body
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 8, ..ProptestConfig::default() })]

    #[test]
    fn built_transactions_round_trip(
        nonce in prop_oneof![Just(1u64), 2u64..u64::MAX],
        fee in 0u128..(u128::MAX / 512),
        memo in "[ -~\u{e9}\u{4e2d}]{0,60}",
        outputs in proptest::collection::vec((1u128..u64::MAX as u128, any::<[u8; 32]>()), 1..9),
        members in proptest::sample::subsequence(vec![0u8, 1, 2, 3, 4], 1..=5),
        other_sender in any::<[u8; 32]>(),
    ) {
        selftest::run().unwrap();
        let secrets: Vec<AnySecretKey> = members
            .iter()
            .map(|_| AnySecretKey::MlDsa65(MlDsaSeed::generate().unwrap()))
            .collect();
        // a nonce-1 transaction carries member 0's key, which must hash to the sender
        let carries = nonce == 1 && members[0] == 0;
        if nonce == 1 && members[0] != 0 {
            return Ok(());
        }
        let sender = if carries { address_of_key(&public_key_of(&secrets[0])) } else { other_sender };
        let unsigned = UnsignedTransaction {
            nonce,
            sender,
            fee,
            memo: Memo::new(&memo).unwrap(),
            operation: TestOp {
                group: 1,
                ty: 6,
                name: "TRANSFER",
                body: transfer_body(&outputs),
                signatures: 0,
            },
        };
        let keys: Vec<MemberKey<'_>> = members
            .iter()
            .zip(&secrets)
            .map(|(&member, secret)| MemberKey { member, secret })
            .collect();
        let chain = SigningScope {
            chain: ChainIdentity {
                chain_id: 27_668,
                genesis_hash: [0x5c; 32],
                hrp: Hrp::Tice,
            },
            context: SigningContext::Chain,
        };
        let rules = TxRules::default();
        let tx = sign_transaction(&unsigned, &keys, &chain, &rules).unwrap();

        // decoding the bytes gives the transaction, and the fields encode to the bytes
        let decoded = Tx::decode(tx.bytes(), &rules).unwrap();
        prop_assert_eq!(&decoded, &tx);
        let rebuilt = Tx::from_parts(decoded.unsigned(), decoded.witnesses(), &rules).unwrap();
        prop_assert_eq!(rebuilt.bytes(), tx.bytes());

        // the id covers U only, and the parts add up
        prop_assert_eq!(tx.id(), transaction_id(tx.unsigned_bytes()));
        prop_assert_eq!(tx.bytes().len(), tx.unsigned_bytes().len() + tx.witness_bytes().len());
        let u_len = 64 + unsigned.memo.len() + 34 + 48 * outputs.len();
        prop_assert_eq!(tx.unsigned_bytes().len(), u_len);
        let w_len = 1 + 3315 * members.len() + if carries { 1952 } else { 0 };
        prop_assert_eq!(tx.witness_bytes().len(), w_len);
        prop_assert_eq!(tx.signature_count(), members.len());
        prop_assert_eq!(tx.carried_key().is_some(), carries);

        // the signing message depends on the id and the context, and is 93 bytes
        prop_assert_eq!(tx.signing_message(&chain).as_bytes().len(), 93);
    }
}
