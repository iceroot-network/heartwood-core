//! Blocks: the header and block codec, ids, roots and the economic results.
//!
//! - [`block`]: the header, the block witness, the block and the roots a body gives.
//! - [`serialiser`] and [`deserialiser`]: header version 1 (249 bytes) with the version dispatch,
//!   the block witness and the body framing, strict and byte-exact.
//! - [`merkle`]: the payload and witness roots and inclusion proofs.
//! - [`evidence_object`]: the byte-order reader of the evidence object of finality, which an
//!   `EVIDENCE` transaction carries as its body.
//! - [`economics`]: the figures of a block's economics (one copy for producer and validator) and
//!   their hash, donations in address order.
//! - [`factory`]: block ids and the genesis block with its empty witness.
//! - [`errors`]: the refusals, with the specification's codes.
//! - [`validator_set`]: the validator-set hash a header carries once the finality fields are
//!   lifted.
//! - `drill_v2` (only with the `migration-drill` test feature): the test layout of header version 2
//!   that the migration drill activates by milestone.
//!
//! Addresses and hashes are 32-byte arrays and amounts are `u128` base units in this module; the
//! transactions in a body are bytes, read by the transaction codecs.

pub mod block;
pub mod deserialiser;
#[cfg(feature = "migration-drill")]
pub mod drill_v2;
pub mod economics;
pub mod errors;
pub mod evidence_object;
pub mod factory;
pub mod merkle;
pub mod serialiser;
pub mod validator_set;

pub use self::block::{
    BLOCK_WITNESS_LEN, Block, BlockHeader, BlockId, BlockWitness, BodyEntry, BodySummary,
    GENESIS_BLOCK_WITNESS, GENESIS_HEIGHT, HEADER_V1_LEN, HEADER_VERSION_1, summarise_body,
};
pub use self::deserialiser::{
    BlockHead, decode_block, decode_block_head, decode_genesis_block, decode_header,
};
pub use self::economics::{
    BlockFigures, EconomicResults, FigureOverflow, block_figures, economics_hash,
    genesis_economics_hash, withhold_split,
};
pub use self::errors::{BlockError, EncodeError};
pub use self::factory::{BuiltBlock, build_genesis_block, header_id};
pub use self::serialiser::{encode_block, encode_block_witness, encode_body, encode_header};
pub use self::validator_set::validator_set_hash;
