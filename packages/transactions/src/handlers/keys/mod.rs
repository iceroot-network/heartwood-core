//! The key operations: `KEY_ROTATE` and `MULTISIG_REGISTER` (group ID2-L owns this directory), and
//! what they share with `SECOND_KEY_REGISTER`: the state rules as functions of the records they
//! read ([`rules`]) and the proof of possession of a new key ([`proof`]).

pub mod key_rotate;
pub mod multisig_register;
pub mod proof;
pub mod rules;
