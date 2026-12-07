//! The functions the indexer holds a second copy of, because it has no edge to the API crate, are
//! kept equal to the relay's by reading the two sources: a consensus key added to one copy and
//! forgotten in the other fails here and not in a client.

/// The text of the function `name` in `source`, from its `fn` to the closing brace in the first
/// column, with the whitespace and the path of the primitives crate taken out.
fn function(source: &str, name: &str) -> String {
    let from = source
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("no function {name}"));
    let rest = &source[from..];
    let to = rest
        .find("\n}\n")
        .unwrap_or_else(|| panic!("no end of {name}"));
    rest[..to]
        .replace("heartwood_primitives::", "")
        .split_whitespace()
        .collect()
}

#[test]
fn the_milestone_values_of_the_configuration_are_the_relays() {
    let relay = include_str!("../../api/src/controllers/node.rs");
    let indexer = include_str!("../src/routes/network.rs");
    let (theirs, ours) = (
        function(relay, "milestone_values"),
        function(indexer, "milestone_values"),
    );
    assert!(
        theirs.len() > 1000,
        "the relay's function was not found whole"
    );
    assert_eq!(ours, theirs);
}

#[test]
fn the_fee_estimate_of_the_fees_is_the_relays() {
    // The estimate reads its entry through the indexer's own request reader, so the text of the
    // function differs there; what must not differ is the arithmetic after the entry is read.
    let relay = include_str!("../../api/src/controllers/node.rs");
    let indexer = include_str!("../src/routes/fees.rs");
    let tail = |source: &str| -> String {
        let body = function(source, "estimate");
        let at = body
            .find("letlimit=")
            .unwrap_or_else(|| panic!("no limit in the estimate"));
        body[at..]
            .replace("API:", "")
            .replace("Indexer:", "")
            .replace("item.path_of(\"size\")", "P")
    };
    assert_eq!(tail(indexer), tail(relay));
}
