//! One update at a time, and the record's file.

mod support;

use std::fs;

use heartwood_update::UpdateError;
use heartwood_update::lock::acquire;
use heartwood_update::record::InstalledRecord;
use support::TempDir;

#[test]
fn a_second_update_is_refused_while_the_lock_is_held() {
    let root = TempDir::new("lock");
    let update_dir = root.join("update");
    let held = acquire(&update_dir).unwrap();
    assert_eq!(
        fs::read_to_string(update_dir.join("lock")).unwrap().trim(),
        std::process::id().to_string()
    );
    let error = acquire(&update_dir).unwrap_err();
    assert_eq!(error, UpdateError::Busy(Some(std::process::id())));
    assert_eq!(
        error.to_string(),
        format!("another update is running (pid {})", std::process::id())
    );
    drop(held);
    let again = acquire(&update_dir).unwrap();
    drop(again);
}

#[test]
fn the_record_round_trips_and_refuses_unknown_fields() {
    let root = TempDir::new("record");
    assert_eq!(InstalledRecord::read(root.path()).unwrap(), None);
    let record = InstalledRecord {
        tag: None,
        sha256: "ab".repeat(32),
        previous_tag: None,
        prev_sha256: None,
        time: 7,
    };
    record.write(root.path()).unwrap();
    assert_eq!(InstalledRecord::read(root.path()).unwrap(), Some(record));
    fs::write(root.join("installed.json"), r#"{"tag": null, "extra": 1}"#).unwrap();
    assert!(matches!(
        InstalledRecord::read(root.path()),
        Err(UpdateError::Record(_))
    ));
}
