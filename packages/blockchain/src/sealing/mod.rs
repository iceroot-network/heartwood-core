//! Historical verification and idle maintenance. These types never change live validation.
pub use heartwood_database::sealing::*;
pub use heartwood_database::{ChainRead, Database, DatabaseError, StoredBlock};

/// Rebuild and check the signed header's identity without interpreting the body.
pub fn header(stored: &StoredBlock) -> Result<heartwood_crypto::blocks::BlockHeader, String> {
    let h = crate::branch::stored_header(&stored.block);
    let id = heartwood_crypto::blocks::header_id(&h).map_err(|e| e.to_string())?;
    if id.as_bytes() != &stored.block.id {
        return Err("history header id differs".into());
    }
    Ok(h)
}

mod execution;
mod import;
pub use import::Import;
mod proof;
mod stage;
pub use stage::{Refresh, Stage, replay_history};
mod maintenance;
pub use maintenance::Maintenance;
mod idle;
pub(crate) use idle::Idle;
