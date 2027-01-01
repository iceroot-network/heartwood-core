//! The limits of the wire (`docs/spec/wire.md`, "Limits").
//!
//! The fixed limits are constants. The sizes that follow the block parameters (the byte limit of a
//! block reply, the receive limit of a transaction reply, the largest block or transaction post a
//! server takes) are functions of `block.maxPayload`, `block.maxTransactions` and
//! `block.maxTransactionBytes`: the caller passes the values of the milestone in force.
//!
//! One message is one WebSocket message, so every size that travels is counted with the nes frame
//! it travels in ([`FRAME_HEADER_BYTES`], the route id in a request): a payload at a route's limit
//! is a message above [`MAX_MESSAGE_BYTES`] for the two routes whose limit is the message limit,
//! and [`request_room`] gives the payload that fits.
//!
//! Block download pacing is the previous release's, unchanged: one request per peer every
//! [`DOWNLOAD_SPACING`] and at most [`DOWNLOAD_PARALLEL`] chunks in parallel. Only the byte limits
//! follow the block size.

use std::time::Duration;

use heartwood_crypto::blocks::{BLOCK_WITNESS_LEN, HEADER_V1_LEN};
use heartwood_crypto::{Milestones, Params};

#[cfg(test)]
mod tests;

/// The time a TLS handshake may take from the first byte of the connection.
pub const HANDSHAKE: Duration = Duration::from_secs(10);
/// The largest WebSocket message inside the TLS stream, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 20 * 1024 * 1024;
/// The most bytes queued unwritten per socket.
pub const MAX_UNWRITTEN_BYTES: usize = 40 * 1024 * 1024;
/// The time a request head may take.
pub const REQUEST_HEAD: Duration = Duration::from_secs(60);
/// How often the server pings.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
/// The time a client has to answer a ping.
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5);
/// The ban list is swept when it exceeds this many entries.
pub const BAN_LIST_SWEEP: usize = 10_000;
/// The most entries of a getPeers reply.
pub const MAX_PEERS: usize = 2_000;
/// The most ids of a getCommonBlocks request.
pub const MAX_COMMON_BLOCK_IDS: usize = 10;
/// The most blocks of a getBlocks request or reply.
pub const MAX_BLOCKS: usize = 400;
/// The most transactions of a post or a reply.
pub const MAX_TRANSACTIONS: usize = 1_000;
/// The most ids of a getUnconfirmedTransactions exclusion list.
pub const MAX_EXCLUSIONS: usize = 15_000;
/// The most elements the protobuf reader takes into one repeated field of a message: twice the
/// longest list a schema allows in a protobuf message ([`MAX_PEERS`]; a postTransactions reply
/// has at most [`MAX_TRANSACTIONS`] ids and a getCommonBlocks request [`MAX_COMMON_BLOCK_IDS`]).
/// A list the schema refuses by its count, up to this many, still reaches the schema; one with more
/// is refused by the reader, before a message of the 20 MiB limit can hold an element for every two
/// of its bytes. No protobuf repeated field within the schemas' counts comes near it.
///
/// `getUnconfirmedTransactions`'s `exclude` list is not a protobuf repeated field: it is a packed
/// list of 32-byte ids bounded by [`MAX_EXCLUSIONS`] (15,000) through the packed-list decoder, not
/// by this constant.
pub const MAX_REPEATED_ELEMENTS: usize = 2 * MAX_PEERS;

/// The request payload limit of postBlock and postTransactions: the message limit, which the
/// frame in front of the payload leaves [`request_room`] of.
pub const POST_REQUEST: u32 = 20 * 1024 * 1024;

/// The bytes of a nes frame before its path, socket id and payload.
pub const FRAME_HEADER_BYTES: usize = 14;
/// The longest socket id of a frame.
pub const MAX_SOCKET_ID_BYTES: usize = 100;

/// The bytes a protobuf request or reply adds to its fields' values: field tags and lengths and
/// the headers (a version of at most 32 bytes and a port). Generous on purpose.
pub const MESSAGE_FRAMING_BYTES: usize = 1024;
/// The bytes before the first block of a getBlocks reply that the byte limit keeps free for
/// the frame and the list: 100 KiB, as the previous release kept.
pub const BLOCK_REPLY_MARGIN: usize = 100 * 1024;
/// The length prefix of an item of a list.
pub const ITEM_PREFIX_BYTES: usize = 4;
/// [`ITEM_PREFIX_BYTES`] as a `u64`.
const PREFIX: u64 = 4;

/// The most validators a round seats (`activeValidators`, 1 to 53), and so the most attestations a
/// status reply carries.
pub const MAX_ACTIVE_VALIDATORS: usize = SEATS as usize;
const SEATS: u8 = 53;
/// The longest online attestation object: a body of 69 bytes and a witness of 3,316.
pub const MAX_ATTESTATION_BYTES: usize = crate::attestation::MAX_OBJECT_LEN;

/// The default `block.maxPayload`.
pub const DEFAULT_MAX_PAYLOAD: u32 = 4_194_304;
/// The default `block.maxTransactions`.
pub const DEFAULT_MAX_TRANSACTIONS: u32 = 150;
/// The default `block.maxTransactionBytes`.
pub const DEFAULT_MAX_TRANSACTION_BYTES: u32 = 32_768;

/// One request per peer for blocks or transactions every this long.
pub const DOWNLOAD_SPACING: Duration = Duration::from_secs(2);
/// The most chunks of a download in parallel.
pub const DOWNLOAD_PARALLEL: usize = 10;

/// The receive limit of a reply that is small by its nature (a status, a peer list, a common
/// block, an acknowledgement): 1 MiB. A status with 53 attestations is [`status_reply_limit`]
/// of it.
pub const SMALL_REPLY: usize = 1024 * 1024;

/// The payload a request on a route whose id is `route_id_len` bytes long may carry in one
/// message: the message limit less the frame's header and path (a request has no socket id).
pub fn request_room(route_id_len: usize) -> usize {
    MAX_MESSAGE_BYTES
        .saturating_sub(FRAME_HEADER_BYTES)
        .saturating_sub(route_id_len)
}

/// The payload a response may carry in one message: the message limit less the frame's header.
pub fn response_room() -> usize {
    MAX_MESSAGE_BYTES.saturating_sub(FRAME_HEADER_BYTES)
}

/// The most bytes of a block under a milestone: the header, the witness, a length for each
/// transaction and the transactions' bytes, the numbers of `block.maxPayload` and
/// `block.maxTransactions` in force.
pub fn max_block_bytes(max_payload: u32, max_transactions: u32) -> u64 {
    let fixed = u64::try_from(HEADER_V1_LEN.saturating_add(BLOCK_WITNESS_LEN)).unwrap_or(u64::MAX);
    let lengths = u64::from(max_transactions).saturating_mul(PREFIX);
    fixed
        .saturating_add(lengths)
        .saturating_add(u64::from(max_payload))
}

/// The byte limit of a getBlocks reply for blocks of at most `max_block` bytes: the message limit
/// less [`BLOCK_REPLY_MARGIN`], counting each block with its list prefix. A block that does not fit
/// within that but fits a message goes alone, so the limit never falls below one whole block.
pub fn block_reply_limit(max_block: u64) -> usize {
    let shared = MAX_MESSAGE_BYTES.saturating_sub(BLOCK_REPLY_MARGIN);
    let alone = usize::try_from(max_block.saturating_add(PREFIX))
        .unwrap_or(usize::MAX)
        .min(response_room());
    shared.max(alone)
}

/// The most bytes of a getStatus reply with `attestations` attestation objects: the header, the
/// objects with their list prefixes and the message's framing.
pub fn status_reply_limit(attestations: usize) -> usize {
    let each = MAX_ATTESTATION_BYTES.saturating_add(ITEM_PREFIX_BYTES);
    HEADER_V1_LEN
        .saturating_add(attestations.saturating_mul(each))
        .saturating_add(MESSAGE_FRAMING_BYTES)
}

/// The most validators a finality view names: one for each seat.
pub const MAX_VIEW_VALIDATORS: usize = MAX_ACTIVE_VALIDATORS;
/// The digits of the largest `u32`, the longest a height is written.
const U32_DIGITS: usize = 10;
/// The hexadecimal digits of an account or a block id.
const HEX32_DIGITS: usize = 64;
/// The text of a finality view with no digits, no id and no entries.
const VIEW_SKELETON: &str = concat!(
    r#"{"tipHeight":,"tipId":"","expectedMaxHeightPrevoted":,"#,
    r#""finalizedHeight":,"ownLatest":[]}"#
);
/// The text of one `ownLatest` entry with no digits and no account.
const VIEW_ENTRY_SKELETON: &str = r#"{"validator":"","height":}"#;
/// The text a view's `setSequence` adds, with no digits; it is written only when it is not 0.
const VIEW_SEQUENCE_SKELETON: &str = r#","setSequence":"#;
/// The text an entry's `withheldUntilRound` adds, with no digits; it is written only when it is
/// not 0.
const VIEW_WITHHELD_SKELETON: &str = r#","withheldUntilRound":"#;
/// The text of a finality view request with no accounts.
const VIEW_REQUEST_SKELETON: &str = r#"{"validators":[]}"#;

/// The most bytes of a finality view with `entries` entries of `ownLatest`: the longest text the
/// codec writes, three heights and a set sequence of ten digits each and an id, and each entry with
/// an account, a height and a withheld round of ten digits each and its comma. The view is read
/// against this before it is parsed. More than [`MAX_VIEW_VALIDATORS`] entries are counted as that
/// many. Far below [`SMALL_REPLY`].
pub const fn finality_view_reply_limit(entries: usize) -> usize {
    let entries = if entries > MAX_VIEW_VALIDATORS {
        MAX_VIEW_VALIDATORS
    } else {
        entries
    };
    let fixed = VIEW_SKELETON
        .len()
        .saturating_add(VIEW_SEQUENCE_SKELETON.len())
        .saturating_add(U32_DIGITS.saturating_mul(4))
        .saturating_add(HEX32_DIGITS);
    let each = VIEW_ENTRY_SKELETON
        .len()
        .saturating_add(VIEW_WITHHELD_SKELETON.len())
        .saturating_add(U32_DIGITS.saturating_mul(2))
        .saturating_add(HEX32_DIGITS);
    fixed
        .saturating_add(entries.saturating_mul(each))
        .saturating_add(entries.saturating_sub(1))
}

/// The most bytes of a finality view request that names `entries` validators: each account in
/// quotes with its comma. More than [`MAX_VIEW_VALIDATORS`] are counted as that many.
pub const fn finality_view_request_limit(entries: usize) -> usize {
    let entries = if entries > MAX_VIEW_VALIDATORS {
        MAX_VIEW_VALIDATORS
    } else {
        entries
    };
    VIEW_REQUEST_SKELETON
        .len()
        .saturating_add(entries.saturating_mul(HEX32_DIGITS.saturating_add(2)))
        .saturating_add(entries.saturating_sub(1))
}

/// The most bytes of a transaction post, or of a getUnconfirmedTransactions reply, that carries
/// `count` transactions of at most `max_transaction_bytes` each.
pub fn transactions_limit(count: usize, max_transaction_bytes: u32) -> usize {
    let each = usize::try_from(max_transaction_bytes)
        .unwrap_or(usize::MAX)
        .saturating_add(ITEM_PREFIX_BYTES);
    count
        .saturating_mul(each)
        .saturating_add(MESSAGE_FRAMING_BYTES)
}

/// The receive limit of a getUnconfirmedTransactions reply: the transactions a block holds, at
/// most `max_payload` bytes of them and `max_transactions` of them, with their prefixes and the
/// message's framing. Capped at the message limit.
pub fn unconfirmed_reply_limit(max_payload: u32, max_transactions: u32) -> usize {
    let lengths = usize::try_from(max_transactions)
        .unwrap_or(usize::MAX)
        .saturating_mul(ITEM_PREFIX_BYTES);
    usize::try_from(max_payload)
        .unwrap_or(usize::MAX)
        .saturating_add(lengths)
        .saturating_add(MESSAGE_FRAMING_BYTES)
        .min(response_room())
}

/// The largest postBlock payload a server takes: one block of `max_block` bytes in a message with
/// the headers.
pub fn post_block_limit(max_block: u64) -> usize {
    usize::try_from(max_block)
        .unwrap_or(usize::MAX)
        .saturating_add(MESSAGE_FRAMING_BYTES)
        .min(usize::try_from(POST_REQUEST).unwrap_or(usize::MAX))
}

/// The block parameters the wire's sizes follow, with the specification's defaults for a key no
/// milestone sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockParams {
    /// `block.maxPayload`.
    pub max_payload: u32,
    /// `block.maxTransactions`.
    pub max_transactions: u32,
    /// `block.maxTransactionBytes`.
    pub max_transaction_bytes: u32,
    /// `activeValidators`.
    pub active_validators: u8,
}

impl BlockParams {
    /// The values of the specification's development profile.
    pub const DEFAULT: BlockParams = BlockParams {
        max_payload: DEFAULT_MAX_PAYLOAD,
        max_transactions: DEFAULT_MAX_TRANSACTIONS,
        max_transaction_bytes: DEFAULT_MAX_TRANSACTION_BYTES,
        active_validators: SEATS,
    };

    /// The values in force in `params`.
    pub fn of(params: &Params) -> BlockParams {
        let default = BlockParams::DEFAULT;
        BlockParams {
            max_payload: params.max_payload.unwrap_or(default.max_payload),
            max_transactions: params.max_transactions.unwrap_or(default.max_transactions),
            max_transaction_bytes: (params.max_transaction_bytes)
                .unwrap_or(default.max_transaction_bytes),
            active_validators: params
                .active_validators
                .unwrap_or(default.active_validators),
        }
    }

    /// The largest value of each parameter over all the milestones: a peer's tip may be under a
    /// later milestone than ours, so what the node takes and sends is bounded by the largest.
    pub fn largest(milestones: &Milestones) -> BlockParams {
        BlockParams::largest_up_to(milestones, u32::MAX)
    }

    /// [`BlockParams::largest`] over the milestones at or below `height`: the bound of a block at
    /// that height whose milestone entry is not known (on a chain by slot an entry is in force only
    /// once a round has opened at or after its height, so no entry above `height` can apply).
    pub fn largest_up_to(milestones: &Milestones, height: u32) -> BlockParams {
        let all: Vec<&Params> = (milestones.all().iter())
            .filter(|params| params.height() <= height)
            .collect();
        let most = |value: fn(&Params) -> Option<u64>, default: u64| {
            all.iter()
                .copied()
                .filter_map(value)
                .max()
                .unwrap_or(default)
        };
        let small = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
        BlockParams {
            max_payload: small(most(
                |p| p.max_payload.map(u64::from),
                u64::from(DEFAULT_MAX_PAYLOAD),
            )),
            max_transactions: small(most(
                |p| p.max_transactions.map(u64::from),
                u64::from(DEFAULT_MAX_TRANSACTIONS),
            )),
            max_transaction_bytes: small(most(
                |p| p.max_transaction_bytes.map(u64::from),
                u64::from(DEFAULT_MAX_TRANSACTION_BYTES),
            )),
            active_validators: u8::try_from(most(
                |p| p.active_validators.map(u64::from),
                u64::from(BlockParams::DEFAULT.active_validators),
            ))
            .unwrap_or(u8::MAX),
        }
    }

    /// The most bytes of a block under these values ([`max_block_bytes`]).
    pub fn max_block_bytes(self) -> u64 {
        max_block_bytes(self.max_payload, self.max_transactions)
    }

    /// The byte limit of a getBlocks reply ([`block_reply_limit`]).
    pub fn block_reply_limit(self) -> usize {
        block_reply_limit(self.max_block_bytes())
    }

    /// The most attestations a status reply holds: one for each seat.
    pub fn status_attestations(self) -> usize {
        usize::from(self.active_validators).min(MAX_ACTIVE_VALIDATORS)
    }
}
