//! The controllers of the relay's routes, one file per family. Group A owns `wallets`,
//! `validators`, `votes`, `names`, `assets` and `rounds`; group B owns `node`, `blockchain`,
//! `blocks`, `transactions` and `peers`. A controller reads the request's fields, which the
//! dispatcher has already judged for shape and network, reads the views of the context and
//! answers.

pub mod assets;
pub mod blockchain;
pub mod blocks;
pub mod finality;
pub mod finality_rules;
pub mod locks;
pub mod names;
pub mod node;
pub mod peers;
pub(crate) mod pending_key;
pub mod rounds;
pub(crate) mod state_read;
pub mod transactions;
pub mod validators;
pub mod votes;
pub mod wallets;
