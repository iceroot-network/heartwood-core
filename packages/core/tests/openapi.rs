//! The shipped schema covers the union of both dispatchers, including conditional routes.
use std::collections::BTreeSet;

use heartwood_api::routes::{Method, ROUTES, Route};
use serde_json::Value;

fn check_request(document: &Value, path: &str, allowed: &[&str], required: &[&str], network: bool) {
    let post = &document["paths"][path]["post"];
    let request = &post["requestBody"];
    assert_eq!(request["required"], true, "{path}");
    let reference = request["content"]["application/json"]["schema"]["$ref"]
        .as_str()
        .expect("request schema");
    let schema = document
        .pointer(reference.strip_prefix('#').expect("local schema"))
        .expect("request definition");
    let fields = schema["properties"].as_object().expect("request fields");
    assert_eq!(schema["additionalProperties"], false, "{path}");
    assert_eq!(
        fields.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        allowed.iter().copied().collect(),
        "allowed on {path}"
    );
    let mandatory: BTreeSet<_> = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|name| name.as_str().expect("field name"))
        .collect();
    assert_eq!(
        mandatory,
        required.iter().copied().collect(),
        "required on {path}"
    );
    assert_eq!(mandatory.contains("network_identifier"), network, "{path}");
    if network {
        assert_eq!(
            fields["network_identifier"]["$ref"],
            "#/components/schemas/NetworkIdentifier"
        );
    }
}

#[test]
fn all_methods_paths_and_request_fields_match_the_dispatchers() {
    let document: Value =
        serde_json::from_str(include_str!("../../api/assets/api.json")).expect("OpenAPI");
    let mut expected = BTreeSet::new();
    for route in ROUTES {
        if matches!(route.route, Route::Unsupported(_)) {
            continue;
        }
        let method = match route.method {
            Method::Get => "get",
            Method::Post => {
                check_request(
                    &document,
                    route.path,
                    route.allowed,
                    route.required,
                    route.network,
                );
                "post"
            }
        };
        expected.insert((route.path, method));
    }
    for route in heartwood_indexer::routes::ROUTES {
        check_request(
            &document,
            route.path,
            route.allowed,
            route.required,
            route.network,
        );
        expected.insert((route.path, "post"));
    }
    // The indexer's streaming endpoint is handled before the JSON dispatcher.
    expected.insert(("/events", "get"));
    let mut actual = BTreeSet::new();
    for (path, item) in document["paths"].as_object().expect("paths") {
        for method in item.as_object().expect("methods").keys() {
            actual.insert((path.as_str(), method.as_str()));
        }
    }
    assert_eq!(actual, expected);
}

#[test]
fn nested_request_objects_and_filter_bounds_match_the_readers() {
    use heartwood_crypto::transactions::codec::MAX_WITNESS_ENTRIES;
    let document: Value =
        serde_json::from_str(include_str!("../../api/assets/api.json")).expect("OpenAPI");
    let schemas = &document["components"]["schemas"];
    for (name, allowed) in [
        ("AccountIdentifier", &["address"][..]),
        ("NetworkIdentifier", &["blockchain", "network"]),
        ("ValidatorIdentifier", &["name", "address"]),
        ("TransactionIdentifier", &["hash"]),
        ("PartialBlockIdentifier", &["index", "hash"]),
        (
            "FeeEstimateRequest",
            &["operation", "size", "signatures", "units"],
        ),
    ] {
        assert_eq!(schemas[name]["additionalProperties"], false, "{name}");
        let properties = schemas[name]["properties"].as_object().expect("properties");
        assert_eq!(
            properties
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            allowed.iter().copied().collect(),
            "{name}"
        );
    }
    let estimate = &schemas["FeeEstimateRequest"]["properties"];
    assert_eq!(estimate["signatures"]["maximum"], MAX_WITNESS_ENTRIES);
    assert_eq!(estimate["size"]["maximum"], u32::MAX);
    assert_eq!(
        schemas["AssetListRequest"]["properties"]["symbol"]["pattern"],
        "^[A-Z0-9]{1,12}$"
    );
}
