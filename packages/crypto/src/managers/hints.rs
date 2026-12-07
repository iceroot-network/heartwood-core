//! Names from earlier generations of the software, refused at load with the name to use
//! (`docs/spec/config.md`, Old names). A key under one of them never loads as an alias.

/// An old name and what to do about it.
const RENAMED: [(&str, &str); 10] = [
    ("activeDelegates", "use activeValidators"),
    ("delegates", "use validators"),
    ("username", "use name"),
    ("vendorField", "use memo"),
    ("nethash", "use chainId"),
    ("delegateRegistration", "use validatorRegistration"),
    (
        "delegateResignation",
        "removed: a resignation has no surcharge key",
    ),
    ("delegateUpdate", "use validatorUpdate"),
    ("secondSignature", "use secondKeyRegister"),
    ("totalAmount", "removed: totals are computed by the API"),
];

/// The keys of the network file that stand for the network byte of earlier generations.
const NETWORK_BYTE: [&str; 3] = ["networkByte", "wif", "pubKeyHash"];

/// What to do about `key`, if it is an old name of a milestone key or of an addon name.
pub fn old_name_hint(key: &str) -> Option<&'static str> {
    RENAMED
        .iter()
        .find_map(|(old, hint)| (*old == key).then_some(*hint))
}

/// What to do about `key`, if it is an old name in `network.json`.
pub fn network_old_name(key: &str) -> Option<&'static str> {
    old_name_hint(key).or_else(|| {
        NETWORK_BYTE
            .contains(&key)
            .then_some("removed: there is no network byte")
    })
}
