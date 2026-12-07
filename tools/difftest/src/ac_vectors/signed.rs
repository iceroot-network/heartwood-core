//! The signed twins of the rule records (`vectors/ac-signed`, written by `tools/seedbed-model` with
//! real ML-DSA-65 keys and signed by `tools/sign-fixtures`).
//!
//! The stored set `vectors/ac` carries stand-in keys and signatures, which the node cannot verify.
//! Its twin holds the same `apply` and `replay` records and setups, built from the same
//! descriptions with a real key for every label and a real signature for every signer. The runner
//! gives the node the stored bytes of the twin, unedited, and judges the twin's own output; a
//! stand-in record whose twin ran is judged through its twin and is itself given to no code.
//!
//! [`Signed::load`] checks the directory against its manifest (the SHA-256 and record count of
//! every file, the keys file and the two fixture files) and against the stored set it is the twin
//! of (`twin_of`: the SHA-256 of the three files of `vectors/ac`). [`Signed::check`] then holds the
//! two sets together record by record: every twin has a stored record of the same class and
//! operation, and the stored rule records without a twin are exactly the stand-in signature
//! records, which the manifest lists under `left_out`.
//!
//! The directory is in the tree once the model's branch that writes it is merged; until then
//! [`Signed::stored`] answers `None` and the token `signed-records` is off.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{FORMAT, Vectors, count, lines_of, sha256_hex, standin_reason};
use crate::subjects::assets_world::Fixture;

/// The directory of the signed set, from the crate's own place in the tree.
pub fn default_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/ac-signed")
}

/// The signed set.
#[derive(Debug)]
pub struct Signed {
    /// The twins, by the id they share with their stored record, with their class.
    pub records: BTreeMap<String, (String, Value)>,
    /// The setups of the set, by id.
    pub setups: BTreeMap<String, Value>,
    /// The real key of every label.
    pub keys: Fixture,
    /// The ids of the stored records that have no twin.
    pub left_out: BTreeSet<String>,
}

impl Signed {
    /// Read `dir`, the twin of the stored set in `twin_dir`, and check it against its manifest.
    pub fn load(dir: &Path, twin_dir: &Path) -> Result<Signed, String> {
        let read = |path: &Path| fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
        let manifest_path = dir.join("manifest.json");
        let manifest: Value = serde_json::from_slice(&read(&manifest_path)?)
            .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
        if manifest["format"] != FORMAT {
            return Err(format!("{}: the format is not {FORMAT}", dir.display()));
        }
        let checked = |name: &str, entry: &Value| -> Result<Vec<u8>, String> {
            if name.contains("..") || name.starts_with('/') {
                return Err(format!("{name}: a file name outside the directory"));
            }
            let bytes = read(&dir.join(name))?;
            if entry["sha256"].as_str() != Some(&sha256_hex(&bytes)) {
                return Err(format!("{name}: the SHA-256 differs from the manifest's"));
            }
            Ok(bytes)
        };
        let file_of = |entry: &Value| -> Result<String, String> {
            Ok(entry["file"]
                .as_str()
                .ok_or("a file entry has no name")?
                .to_owned())
        };
        // The stored set this one is the twin of must be the one beside it.
        let twin_of = manifest["twin_of"]["files"]
            .as_object()
            .ok_or("the manifest names no twin")?;
        for (name, hash) in twin_of {
            if name.contains('/') || name.contains("..") {
                return Err(format!("{name}: a twin file name outside its directory"));
            }
            if hash.as_str() != Some(&sha256_hex(&read(&twin_dir.join(name))?)) {
                return Err(format!(
                    "{name}: the signed set is the twin of another stored set (SHA-256 differs)"
                ));
            }
        }
        let mut records = BTreeMap::new();
        for entry in manifest["files"]
            .as_array()
            .ok_or("the manifest lists no files")?
        {
            let name = file_of(entry)?;
            let class = entry["class"].as_str().ok_or("a file entry has no class")?;
            let lines = lines_of(&name, class, checked(&name, entry)?)?;
            if count(entry, "records")? != lines.len() {
                return Err(format!(
                    "{name}: the record count differs from the manifest's"
                ));
            }
            for record in lines {
                let id = record["id"].as_str().ok_or("a twin has no id")?.to_owned();
                if records
                    .insert(id.clone(), (class.to_owned(), record))
                    .is_some()
                {
                    return Err(format!("{id}: two twins"));
                }
            }
        }
        if count(&manifest, "total_records")? != records.len() {
            return Err(format!("the manifest's total is not {}", records.len()));
        }
        let setups_entry = &manifest["setups"];
        let setups_name = file_of(setups_entry)?;
        let mut setups = BTreeMap::new();
        for setup in lines_of(
            &setups_name,
            "ac-setups",
            checked(&setups_name, setups_entry)?,
        )? {
            let id = setup["id"].as_str().ok_or("a setup has no id")?.to_owned();
            setups.insert(id, setup);
        }
        if count(setups_entry, "records")? != setups.len() {
            return Err(format!(
                "{setups_name}: the setup count differs from the manifest's"
            ));
        }
        checked(&file_of(&manifest["keys"])?, &manifest["keys"])?;
        let mut keys = None;
        for (name, entry) in manifest["fixtures"]
            .as_object()
            .ok_or("the manifest lists no fixtures")?
        {
            let bytes = checked(name, entry)?;
            if name.ends_with("signatures.json") {
                let fixture: Value =
                    serde_json::from_slice(&bytes).map_err(|e| format!("{name}: {e}"))?;
                keys = Some(Fixture::read(&fixture).map_err(|e| format!("{name}: {e}"))?);
            }
        }
        let keys = keys.ok_or("the manifest names no signature fixture")?;
        if count(&manifest["keys"], "keys")? != keys.len() {
            return Err("the fixture's key count differs from the manifest's".to_owned());
        }
        let mut left_out = BTreeSet::new();
        for ids in manifest["left_out"]["ids"]
            .as_object()
            .ok_or("the manifest lists no ids left out")?
            .values()
        {
            for id in ids.as_array().ok_or("the ids left out are no list")? {
                left_out.insert(id.as_str().ok_or("an id left out")?.to_owned());
            }
        }
        if count(&manifest["left_out"], "records")? != left_out.len() {
            return Err("the count of the ids left out differs from the manifest's".to_owned());
        }
        Ok(Signed {
            records,
            setups,
            keys,
            left_out,
        })
    }

    /// The signed set of the tree beside the stored set, or `None` when the tree has none.
    pub fn stored() -> Result<Option<Signed>, String> {
        let dir = default_dir();
        if !dir.join("manifest.json").exists() {
            return Ok(None);
        }
        Signed::load(&dir, &super::default_dir()).map(Some)
    }

    /// Hold the set against the stored set record by record: every twin has a stored record of
    /// its class and operation; a stored rule record has a twin exactly when it is no stand-in
    /// signature record; the ids left out are those records; every setup has its twin.
    pub fn check(&self, vectors: &Vectors) -> Result<(), String> {
        let mut seen = 0;
        for (class, record) in vectors.records() {
            if !matches!(record["op"].as_str(), Some("apply" | "replay")) {
                continue;
            }
            let id = record["id"].as_str().ok_or("a stored record has no id")?;
            let standin = standin_reason(record).is_some();
            match self.records.get(id) {
                Some((twin_class, twin)) => {
                    seen += 1;
                    if standin || twin_class != class || twin["op"] != record["op"] {
                        return Err(format!("{id}: the twin is not the twin of this record"));
                    }
                }
                None if standin && self.left_out.contains(id) => {}
                None => return Err(format!("{id}: no twin, and not a record left out")),
            }
            if standin != self.left_out.contains(id) {
                return Err(format!(
                    "{id}: left out and not a stand-in record, or the reverse"
                ));
            }
        }
        if seen != self.records.len() {
            return Err("a twin of no stored record".to_owned());
        }
        if !vectors.setups.keys().eq(self.setups.keys()) {
            return Err("the setups of the two sets differ".to_owned());
        }
        Ok(())
    }
}
