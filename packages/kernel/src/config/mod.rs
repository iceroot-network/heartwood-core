//! The node's configuration: the `.env` parser and the node's environment, the option merge,
//! `app.json` and the components' options, `peers.json`, the crypto files of a network with their
//! strict schema, the networks a release embeds, the names of the earlier node that are refused
//! with their replacements, and the version floor of the node's own version.

pub mod app;
pub mod crypto;
pub mod dot_env;
pub mod embedded;
pub mod env;
pub mod floor;
pub mod merge;
pub mod names;
pub mod peers;
pub mod schema_id;

pub use self::app::{AppConfig, AppConfigError, Options, OptionsError, PluginEntry, Role};
pub use self::crypto::{CryptoFiles, CryptoFilesError, CryptoTexts};
pub use self::embedded::{EmbeddedError, EmbeddedNetwork, Source, embedded, resolve, source};
pub use self::env::{Env, EnvError};
pub use self::floor::{FloorError, FloorWarning};
pub use self::names::{
    OldName, Renamed, check_config_dir, check_file_names, check_names, not_read_from_file,
    replacement_for, unread_in_file,
};
pub use self::peers::{PeerData, PeersError, PeersFile};
pub use self::schema_id::{KeyProblem, SchemaError};

/// A history height belongs to the compiled chain definition. The otherwise
/// permissive instance and component option maps must not suggest it took effect.
pub fn refuse_sealing_height(value: &serde_json::Value) -> Result<(), String> {
    fn supplied(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(map) => map.iter().any(|(key, child)| {
                matches!(
                    key.as_str(),
                    "sealingHeight" | "sealing_height" | "history.sealingHeight" | "sealing.height"
                ) || (key == "sealing" && child.get("height").is_some())
                    || supplied(child)
            }),
            serde_json::Value::Array(rows) => rows.iter().any(supplied),
            _ => false,
        }
    }
    if supplied(value) {
        return Err("a sealing height cannot be set in configuration".into());
    }
    Ok(())
}
