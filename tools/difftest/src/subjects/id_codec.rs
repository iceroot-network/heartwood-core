//! The operations of the specification vectors on the codecs, hashes, primitives and static checks.
//!
//! Each operation that `vectors/id/manifest.json` assigns to heartwood-primitives and
//! heartwood-crypto has an entry in the table below. The functions are in `id_primitives`,
//! `id_transactions`, `id_blocks`, `id_config` and `id_fees`; every operation of this table has
//! code. The test of `subjects` keeps the table and the manifest in step.

use super::{Run, id_blocks, id_config, id_fees, id_primitives, id_transactions};

/// The operations of this module, by the name the manifest gives them. The comment of each entry
/// names the vector classes that use it and the code that will answer it.
pub(super) const OPS: &[(&str, Run)] = &[
    // I01: heartwood-primitives::address
    ("address_from_key", id_primitives::address_from_key),
    // I01: heartwood-primitives::address
    ("address_text_encode", id_primitives::address_text_encode),
    // I01: heartwood-primitives::address
    ("address_text_parse", id_primitives::address_text_parse),
    // I01: heartwood-primitives::bech32m
    ("bech32m_decode", id_primitives::bech32m_decode),
    // I02: heartwood-crypto::transactions::codec
    ("tx_decode", id_transactions::tx_decode),
    // I02: heartwood-crypto::transactions::codec
    ("tx_encode", id_transactions::tx_encode),
    // I02: heartwood-crypto::transactions::codec
    ("tx_id", id_transactions::tx_id),
    // I03: heartwood-primitives::signing
    (
        "message_signing_message",
        id_primitives::message_signing_message,
    ),
    // I03: heartwood-primitives::signing
    (
        "name_transfer_signing_message",
        id_primitives::name_transfer_signing_message,
    ),
    // I03: heartwood-primitives::signing
    ("pop_signing_message", id_primitives::pop_signing_message),
    // I03: heartwood-primitives::mldsa
    ("signature_verify", id_primitives::signature_verify),
    // I03: heartwood-primitives::signing
    ("signing_message", id_primitives::signing_message),
    // I03: heartwood-primitives::signing
    ("tx_signing_message", id_transactions::tx_signing_message),
    // I03: heartwood-crypto::transactions::codec
    ("witness_encode", id_transactions::witness_encode),
    // I04: heartwood-crypto::blocks::deserialiser
    ("block_decode", id_blocks::block_decode),
    // I04: heartwood-crypto::blocks::block
    ("block_roots", id_blocks::block_roots),
    // I04: heartwood-crypto::blocks::deserialiser
    ("header_decode", id_blocks::header_decode),
    // I04: heartwood-crypto::blocks::serialiser
    ("header_encode", id_blocks::header_encode),
    // I05: heartwood-crypto::blocks::economics
    ("economics_hash", id_blocks::economics_hash_op),
    // I06: heartwood-crypto::blocks::merkle
    ("merkle_proof", id_blocks::merkle_proof),
    // I06: heartwood-crypto::blocks::merkle
    ("merkle_root", id_blocks::merkle_root),
    // I06: heartwood-crypto::blocks::merkle
    ("merkle_verify", id_blocks::merkle_verify),
    // I07: heartwood-primitives::name
    ("name_syntax", id_primitives::name_syntax),
    // I09: heartwood-crypto::fees
    ("fee_floor", id_fees::fee_floor),
    // I10: heartwood-primitives::signing
    ("ceremony_id", id_primitives::ceremony_id),
    // I10: heartwood-crypto::blocks::block
    ("genesis_header", id_blocks::genesis_header),
    // I10: heartwood-cli (genesis ceremony --ceremony-nonce)
    ("genesis_nonce_parse", id_config::genesis_nonce_parse),
    // I13: heartwood-crypto::transactions::codec
    ("tx_static_refusal", id_transactions::tx_static_refusal),
    // I14: heartwood-primitives::amount
    ("amount_text_format", id_primitives::amount_text_format),
    // I14: heartwood-primitives::amount
    ("amount_text_parse", id_primitives::amount_text_parse),
    // I14: heartwood-primitives::asset
    ("asset_id_parse", id_primitives::asset_id_parse),
    // I14: heartwood-primitives::asset
    ("root_constants", id_primitives::root_constants),
    // I15: heartwood-crypto::transactions::json
    ("tx_from_json", id_transactions::tx_from_json),
    // I15: heartwood-crypto::transactions::json
    ("tx_to_json", id_transactions::tx_to_json),
    // I16: heartwood-cli (milestones loader)
    ("donations_load", id_config::donations_load),
    // I16: heartwood-cli (milestones loader)
    ("milestones_load", id_config::milestones_load),
    // I16: heartwood-crypto::managers (network.json reader)
    ("network_load", id_config::network_load),
    // I16: heartwood-crypto::blocks::deserialiser
    ("version_listed", id_config::version_listed),
];
