//! Both route suites compare their responses to the same client fixture set.
//! Only an explicit refresh writes answers. The signed inputs stay fixed.

use serde_json::Value;
use std::path::Path;

/// Keep reported versions fixed across releases, like the signed inputs.
pub const VERSION: &str = "0.2.0";
pub const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/sealed-v1");

pub fn input(name: &str) -> Value {
    let path = Path::new(ROOT).join("inputs").join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

pub fn check(name: &str, body: &Value) {
    let path = Path::new(ROOT).join(format!("{name}.json"));
    let text = serde_json::to_string_pretty(body).unwrap() + "\n";
    if std::env::var("UPDATE_HISTORY_V1").as_deref() == Ok("1") {
        std::fs::write(path, text).unwrap();
    } else {
        assert!(
            std::fs::read_to_string(&path).unwrap() == text,
            "fixture differs: {name}"
        );
    }
}
