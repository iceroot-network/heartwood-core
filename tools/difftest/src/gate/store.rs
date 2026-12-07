//! Writing the gate records and the ledger entries into their directories.

use std::path::{Path, PathBuf};

use super::error::{Error, Result};
use super::ledger::{LedgerEntry, LedgerKind};
use super::record::GateRecord;

/// Write `record` into `dir` under its file name, or, when a record of the same target started
/// in the same second is there already, under that name with `-2`, `-3`, ... before `.json`, so
/// that no record replaces another; its path.
pub fn write_record(record: &GateRecord, dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    let name = record.file_name();
    let stem = name.strip_suffix(".json").unwrap_or(&name);
    let text = serde_json::to_string_pretty(record).map_err(|e| Error::Corpus {
        path: dir.join(&name),
        message: e.to_string(),
    })? + "\n";
    for n in 1..=1000u32 {
        let path = if n == 1 {
            dir.join(&name)
        } else {
            dir.join(format!("{stem}-{n}.json"))
        };
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path);
        match file {
            Ok(mut file) => {
                use std::io::Write as _;
                file.write_all(text.as_bytes())
                    .map_err(|e| Error::io(&path, e))?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(Error::io(&path, e)),
        }
    }
    Err(Error::Corpus {
        path: dir.join(name),
        message: "a thousand records of this target started in this second".to_owned(),
    })
}

/// The file name of a ledger entry: its start, kind, id, seed and machine.
pub fn entry_file_name(entry: &LedgerEntry) -> String {
    let safe = |text: &str| -> String {
        text.chars()
            .map(|c| match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '_' => c,
                _ => '-',
            })
            .collect()
    };
    let kind = match entry.kind {
        LedgerKind::Property => "property",
        LedgerKind::Target => "target",
    };
    let seed = entry
        .seed
        .as_deref()
        .map(|s| format!("-{}", safe(s)))
        .unwrap_or_default();
    format!(
        "{}-{kind}-{}{seed}-{}.json",
        safe(&entry.started),
        safe(&entry.id),
        safe(&entry.machine)
    )
}

/// Write `entry` into `dir` under its file name; its path, and whether it is new. An identical
/// file already there is left alone; a different one is an error, since two runs never share a
/// name.
pub fn put_entry(entry: &LedgerEntry, dir: &Path) -> Result<(PathBuf, bool)> {
    std::fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    let path = dir.join(entry_file_name(entry));
    let text = serde_json::to_string_pretty(entry).map_err(|e| Error::Corpus {
        path: path.clone(),
        message: e.to_string(),
    })? + "\n";
    match std::fs::read_to_string(&path) {
        Ok(existing) if existing == text => Ok((path, false)),
        Ok(_) => Err(Error::Corpus {
            path,
            message: "a different ledger entry with this name exists".to_owned(),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::write(&path, text).map_err(|e| Error::io(&path, e))?;
            Ok((path, true))
        }
        Err(e) => Err(Error::io(&path, e)),
    }
}

/// Write `entry` into `dir`; its path.
pub fn write_entry(entry: &LedgerEntry, dir: &Path) -> Result<PathBuf> {
    put_entry(entry, dir).map(|(path, _)| path)
}
