//! The route codecs: the reference's encoder and decoder of each public route, request and
//! response, one module per reference codec file.
//!
//! Most directions encode and decode a message as it is. The others post-process, and their
//! values are the objects the reference's decoders return:
//!
//! - getStatus response ([`peer::StatusReply`]): the tip header and a list of attestation
//!   objects; a missing header is refused.
//! - getBlocks response ([`blocks::ListedBlock`]): not a message but a list of encoded blocks.
//! - postBlock request: the block is always present (empty when absent on the wire).
//! - getUnconfirmedTransactions request ([`transactions::UnconfirmedRequest`]): the exclude list
//!   as 32-byte ids.
//! - getUnconfirmedTransactions response and postTransactions request
//!   ([`transactions::WithTransactions`]): the transactions as a list.
//!
//! The encoders of the requests a node's client writes take inputs that hold each value once:
//! [`transactions::UnconfirmedRequestInput`] and [`transactions::PostTransactionsInput`] (the
//! getPeers, getCommonBlocks, getStatus, getBlocks and postBlock requests are their messages,
//! which hold nothing twice). The response encoders take the decoded values, whose message fields
//! for the lists and amounts they do not read.
//! - getPeers and postTransactions responses: the message's one repeated field.
//!
//! Where the reference spreads a decoded object and sets keys (`{...decoded, block}`), the decoder
//! notes those keys in the message's [`WireOrder`](crate::messages::WireOrder), so that
//! [`Proto::own_keys`](crate::Proto::own_keys) gives the spread object's key order.

pub mod blocks;
pub mod history;
pub mod peer;
pub mod transactions;
