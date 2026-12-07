//! `heartwood-forger`: the forger of Heartwood Core.
//!
//! A forger holds its validators' consensus keys and nothing else of a node: it opens no listening
//! socket and has no store and no API. It dials up to three relays, each pinned by its node id, and
//! answers over those links: it signs the blocks of the slots its validators forge, and the
//! attestations a relay asks for. A link presents one consensus key as its TLS client key.
//!
//! This crate holds the forger's link and its guards:
//!
//! - [`client`] and [`deadlines`]: the relay client: one nes session per relay and consensus key over
//!   `wss://`, relays pinned by node id, selection and failover, each call with its codec and its
//!   deadline.
//! - [`versions`]: the protocol version the hello states, found from the relay's tip.
//! - [`key_signer`]: the trait the forging code signs through ([`KeySigner`]: a public key and a
//!   signature of a message), the signer of an encrypted key file and the local signer.
//! - [`signing_record`] and [`signing_record_by_key`]: the persisted per-key record of what was
//!   signed, so that a slot is signed once and a retry re-sends the same bytes.
//! - [`signing_record_by_validator`]: the finality release's record, one file per validator, with
//!   its reader and its directory; [`restart`]: the rules that decide from it whether a block is
//!   signed and what a confirmation writes.
//! - [`attestation`]: the attester, which signs the attestations its relay asks for with the
//!   consensus key that is active for the round.
//! - [`node_seed`]: how a seed is held and lent.
//! - [`options`]: the component's options.
//! - [`seams`]: the traits between the parts: the relay link and the attestation link, and the
//!   small types they share; [`errors`]: the typed errors.
//!
//! - [`block`]: the block of a slot, assembled from the relay's offer under the milestone's rules:
//!   header version 1, the reward, `total_fee`, the economic-results hash, the producer.
//! - [`forger_service`]: the slot loop: the relay's round and network state, the key in force for
//!   the round, the signing record's rules, the post.
//! - [`round_entry`]: the milestone entry in force for a round, on a chain that counts its rounds
//!   by slot.
//!
//! The misbehaviour mode (`malicious.rs`, a child of [`forger_service`]) is built only with the
//! `malicious` feature: one double sign made of legal parts, for the test networks.
//!
//! Every relay answer is untrusted input: it never causes a panic, and arithmetic on it is checked.
//!
//! Features: `difftest` adds the kernel's manual clock and the mock peer of the peer-to-peer crate,
//! test seams that only test code enables; a release build never has them.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

pub mod attestation;
pub mod block;
pub mod chain_read;
pub mod client;
pub mod deadlines;
pub mod errors;
pub mod first_start;
pub mod forger_service;
pub mod key_signer;
pub mod node_seed;
pub mod options;
pub mod restart;
pub mod round_entry;
pub mod seams;
pub mod signing_record;
pub mod signing_record_by_key;
pub mod signing_record_by_validator;
pub mod versions;

pub use crate::attestation::{Attester, Schedule};
pub use crate::block::{BlockRules, ForgeError, ForgedBlock, SlotFacts, UnsignedBlock};
pub use crate::client::{Client, ClientOptions, KeyLink, LinkFacts, LinkKey};
pub use crate::errors::{AttestError, LinkError, OptionsError, RecordError, RelayError};
pub use crate::forger_service::{
    AttemptEnd, FirstStart, ForgeValidator, ForgerParts, ForgerService, NeverSigned, SignFailure,
    ValidatorKey,
};
pub use crate::key_signer::{KeySignError, KeySigner, KeystoreSigner, LocalSigner};
pub use crate::options::{Options, RelayHost};
pub use crate::seams::{
    AttestLink, Deadline, ForgerEvent, ForgingTransactions, RelayLink, ShutdownSignal,
    ShutdownTrigger, Signed, SignedOutcome,
};
pub use crate::signing_record::Decision;

#[cfg(feature = "malicious")]
pub use crate::forger_service::malicious;
