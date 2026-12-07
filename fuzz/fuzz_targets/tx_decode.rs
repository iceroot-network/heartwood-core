//! Fuzz the transaction decoder: bytes read as a transaction under the rules of a block after the
//! first and under those of the genesis block. No input may panic, and an accepted transaction is
//! canonical: its bytes are exactly the input, and building it again from its decoded fields gives
//! the same bytes. Nothing is verified: the decoder judges the format only.

#![no_main]

use heartwood_crypto::transactions::codec::{Transaction, TxRules};
use heartwood_crypto::transactions::types::Operation;
use libfuzzer_sys::fuzz_target;

type Tx = Transaction<Operation>;

fuzz_target!(|data: &[u8]| {
    for rules in [TxRules::default(), TxRules::default().for_genesis()] {
        match Tx::decode(data, &rules) {
            Ok(tx) => {
                assert_eq!(tx.bytes(), data, "an accepted transaction is its input");
                assert_eq!(tx.len(), data.len());
                let again = Tx::from_parts(tx.unsigned(), tx.witnesses(), &rules)
                    .expect("a decoded transaction encodes again");
                assert_eq!(again.bytes(), data, "the fields encode to the bytes read");
                assert_eq!(again.id(), tx.id());
                // the counts and names the rules read from the decoded structure
                let _ = (tx.signature_count(), tx.type_name(), tx.carried_key());
            }
            Err(error) => {
                assert!(!error.code().is_empty());
            }
        }
    }
});
