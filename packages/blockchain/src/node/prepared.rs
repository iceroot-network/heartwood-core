//! One process, one restore. The caller holds the role locks throughout.
//! No serialized object or caller-supplied state can take the checked path.
use super::{
    BlockProcess, ChainRules, ChainStore, Node, NodeConfig, NodeParts, StartError, StoreError,
};
use crate::{Restored, restore};
use std::os::unix::fs::MetadataExt;

/// The read-only view of a checked primary. Only the owning handle can launch it.
pub struct CheckedView<R> {
    /// Original writer.
    pub store: ChainStore,
    /// State produced by the normal start checks.
    pub restored: Restored,
    /// The same rules, pins and paths used for those checks.
    pub config: NodeConfig<R>,
}

/// Checked state awaiting role-specific checks under the process locks.
pub struct CheckedStart<R> {
    view: CheckedView<R>,
    version: Option<Version>,
}

impl<R> std::ops::Deref for CheckedStart<R> {
    type Target = CheckedView<R>;
    fn deref(&self) -> &Self::Target {
        &self.view
    }
}

#[derive(PartialEq, Eq)]
struct Version {
    device: u64,
    inode: u64,
    counter: i64,
}

fn changed() -> StartError {
    StoreError::Corrupt("history store changed during start".to_owned()).into()
}

fn version<R>(store: &ChainStore, config: &NodeConfig<R>) -> Result<Version, StartError> {
    let path = &config.settings.path;
    let db = store.database();
    let meta = path.symlink_metadata().map_err(|_| changed())?;
    if !meta.is_file() || meta.nlink() != 1 || db.store_path() != Some(path.as_path()) {
        return Err(changed());
    }
    Ok(Version {
        device: meta.dev(),
        inode: meta.ino(),
        counter: db.data_version().map_err(StoreError::from)?,
    })
}

impl<R: ChainRules> CheckedStart<R> {
    /// Take the open writer after any authorized clears. Bind all the
    /// inputs to a fresh verification, including the selected layout.
    pub fn verify(mut store: ChainStore, config: NodeConfig<R>) -> Result<Self, StartError> {
        let activation = store.database().activation();
        if activation != config.rules.sealing_height() {
            return Err(changed());
        }
        let before = if let Some(height) = activation {
            crate::restore::check_history_rules(&config.rules, height)?;
            crate::milestones::check_name_lists(config.rules.milestones())?;
            Some(version(&store, &config)?)
        } else {
            None
        };
        let restored = restore(
            &mut store,
            &config.rules,
            &config.pinned,
            &config.genesis_bytes,
        )?;
        Ok(Self {
            view: CheckedView {
                store,
                restored,
                config,
            },
            version: before,
        })
    }

    /// Before modifying a derived store, ensure this is still the
    /// sealed writer that supplied the read-only view.
    pub fn check_current(&self) -> Result<(), StartError> {
        let stamp = self.version.as_ref().ok_or_else(changed)?;
        if &version(&self.store, &self.config)? != stamp {
            return Err(changed());
        }
        Ok(())
    }

    /// Only a plain indexer may rewind its primary. Its state will be
    /// discarded before starting the node.
    pub fn plain_store_mut(&mut self) -> Option<&mut ChainStore> {
        self.version.is_none().then_some(&mut self.view.store)
    }

    /// Drop a plain writer and state before pool startup, as on legacy starts.
    pub fn into_launch(self) -> Launch<R> {
        let CheckedView {
            config,
            store,
            restored,
        } = self.view;
        Launch {
            config,
            history: self.version.map(|stamp| (store, restored, stamp)),
        }
    }
}

/// One-use launch bound to the checked inputs. No public constructor.
pub struct Launch<R> {
    config: NodeConfig<R>,
    history: Option<(ChainStore, Restored, Version)>,
}
impl<R: ChainRules + Send + 'static> Launch<R> {
    /// Continue through anchor, release checkpoint, journal, pool and observer startup.
    pub fn spawn<P: BlockProcess + Send + 'static>(
        self,
        parts: NodeParts,
        processor: P,
    ) -> Result<Node, StartError> {
        let Some((store, restored, stamp)) = self.history else {
            return Node::spawn(self.config, parts, processor);
        };
        if version(&store, &self.config)? != stamp {
            return Err(changed());
        }
        Node::from_restored(self.config, parts, processor, store, restored)
    }
}
