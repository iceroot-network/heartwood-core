//! The operations of the core group (type group 1) and the validator-key update (2 / 4).
//!
//! `transfer` and `second_key_registration` are group ID2-L's; `validator_registration`,
//! `validator_resignation` and `validator_update` are group ID2-E's.

pub mod second_key_registration;
pub mod transfer;
pub mod validator_registration;
pub mod validator_resignation;
pub mod validator_update;
