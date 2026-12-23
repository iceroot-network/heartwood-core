//! Error types of the crate.
//!
//! The error model of `docs/spec/api.md` section 3, which the indexer shares with the relay.
//!
//! [`ApiError`] is an error answer in the model of `docs/spec/api.md` section 3: Mesh's `Error`,
//! `{"code": 1000, "message": "invalid_request", "retriable": false, "details": {...}}`, with the
//! HTTP status of the table. A rule or format refusal of the specification (`bad_nonce`,
//! `bad_hex`) is carried in `details.refusal`, so a client switches on the stable code of the
//! specification without a second table.

use serde_json::{Map, Value};
use thiserror::Error;

/// The most characters of a field name `details.field` echoes.
pub const FIELD_ECHO_MAX: usize = 128;

/// One row of the table of section 3: a stable code, its message, its HTTP status and whether the
/// same request may succeed later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorEntry {
    /// The integer code.
    pub code: u16,
    /// The stable message; it never changes for a code.
    pub message: &'static str,
    /// The HTTP status.
    pub status: u16,
    /// Whether the same request may succeed later.
    pub retriable: bool,
}

/// The errors of the table, in the order of section 3. `/network/options` lists exactly these
/// as `allow.errors`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApiCode {
    /// 1000: the body is not a valid request.
    InvalidRequest,
    /// 1001: `network_identifier` is not this node's.
    NetworkMismatch,
    /// 1002: the request is not JSON.
    UnsupportedMediaType,
    /// 1003: the body is over the limit.
    PayloadTooLarge,
    /// 1004: `index` and `hash` name different blocks.
    BlockIdentifierConflict,
    /// 1005: an asset id that does not exist.
    CurrencyUnknown,
    /// 1006: a symbol or decimals that differ from the asset's.
    CurrencyMismatch,
    /// 1007: a sub-account was named.
    SubAccountUnknown,
    /// 1008: a balance was asked for a block other than the tip on a process without history.
    HistoricalLookupUnsupported,
    /// 2000: no such block on the chain.
    BlockNotFound,
    /// 2001: no such transaction in the block or the pool.
    TransactionNotFound,
    /// 2002: no such validator.
    ValidatorNotFound,
    /// 2003: no such name.
    NameNotFound,
    /// 2004: no such asset.
    AssetNotFound,
    /// 2005: the round is not the one the process holds.
    RoundNotFound,
    /// 3000: inside the `invalid` list of a submission answer, never a whole answer.
    TransactionRefused,
    /// 4000: the node is far behind its peers.
    NodeSyncing,
    /// 4001: the indexer has not reached the height the request names.
    IndexerBehind,
    /// 5000: the edge's rate limit.
    RateLimited,
    /// 5001: no such path.
    RouteNotFound,
    /// 5002: a method other than `POST`.
    MethodNotAllowed,
    /// 5003: the route exists in Mesh or in the other process and is not served here.
    NotSupported,
    /// 6000: a fault in the node; the cause is logged, not sent.
    InternalError,
    /// 6001: the node is starting, stopping or overloaded.
    Unavailable,
}

/// The table of section 3, in order.
pub const ERROR_TABLE: [(ApiCode, ErrorEntry); 24] = [
    entry(ApiCode::InvalidRequest, 1000, "invalid_request", 400, false),
    entry(
        ApiCode::NetworkMismatch,
        1001,
        "network_mismatch",
        400,
        false,
    ),
    entry(
        ApiCode::UnsupportedMediaType,
        1002,
        "unsupported_media_type",
        415,
        false,
    ),
    entry(
        ApiCode::PayloadTooLarge,
        1003,
        "payload_too_large",
        413,
        false,
    ),
    entry(
        ApiCode::BlockIdentifierConflict,
        1004,
        "block_identifier_conflict",
        400,
        false,
    ),
    entry(
        ApiCode::CurrencyUnknown,
        1005,
        "currency_unknown",
        400,
        false,
    ),
    entry(
        ApiCode::CurrencyMismatch,
        1006,
        "currency_mismatch",
        400,
        false,
    ),
    entry(
        ApiCode::SubAccountUnknown,
        1007,
        "sub_account_unknown",
        400,
        false,
    ),
    entry(
        ApiCode::HistoricalLookupUnsupported,
        1008,
        "historical_lookup_unsupported",
        400,
        false,
    ),
    entry(ApiCode::BlockNotFound, 2000, "block_not_found", 404, true),
    entry(
        ApiCode::TransactionNotFound,
        2001,
        "transaction_not_found",
        404,
        true,
    ),
    entry(
        ApiCode::ValidatorNotFound,
        2002,
        "validator_not_found",
        404,
        false,
    ),
    entry(ApiCode::NameNotFound, 2003, "name_not_found", 404, false),
    entry(ApiCode::AssetNotFound, 2004, "asset_not_found", 404, false),
    entry(ApiCode::RoundNotFound, 2005, "round_not_found", 404, false),
    entry(
        ApiCode::TransactionRefused,
        3000,
        "transaction_refused",
        422,
        false,
    ),
    entry(ApiCode::NodeSyncing, 4000, "node_syncing", 503, true),
    entry(ApiCode::IndexerBehind, 4001, "indexer_behind", 503, true),
    entry(ApiCode::RateLimited, 5000, "rate_limited", 429, true),
    entry(ApiCode::RouteNotFound, 5001, "route_not_found", 404, false),
    entry(
        ApiCode::MethodNotAllowed,
        5002,
        "method_not_allowed",
        405,
        false,
    ),
    entry(ApiCode::NotSupported, 5003, "not_supported", 501, false),
    entry(ApiCode::InternalError, 6000, "internal_error", 500, false),
    entry(ApiCode::Unavailable, 6001, "unavailable", 503, true),
];

const fn entry(
    key: ApiCode,
    code: u16,
    message: &'static str,
    status: u16,
    retriable: bool,
) -> (ApiCode, ErrorEntry) {
    (
        key,
        ErrorEntry {
            code,
            message,
            status,
            retriable,
        },
    )
}

impl ApiCode {
    /// The table row of this code.
    pub fn entry(self) -> ErrorEntry {
        ERROR_TABLE.iter().find(|(key, _)| *key == self).map_or(
            ErrorEntry {
                code: 6000,
                message: "internal_error",
                status: 500,
                retriable: false,
            },
            |(_, row)| *row,
        )
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(error: rusqlite::Error) -> ApiError {
        // One rule for both: a read stopped at its time budget is `unavailable` however it failed.
        ApiError::from(crate::writer::IndexError::from(error))
    }
}

impl From<crate::writer::IndexError> for ApiError {
    fn from(error: crate::writer::IndexError) -> ApiError {
        if error == crate::writer::IndexError::Interrupted {
            // The read spent its time budget (`reader::READ_BUDGET`): retriable, not a fault.
            heartwood_kernel::warning!("Indexer: a read was stopped at its time budget");
            return ApiError::unavailable();
        }
        heartwood_kernel::error!("Indexer: the index could not be read: {error}");
        ApiError::internal()
    }
}

/// The row of `lock_not_found` (`api.md` section 3): the same row as the relay's. It is not in
/// [`ERROR_TABLE`], which is the same for every network, and is listed in `allow.errors` only
/// where a feature of the asset release is in force. The indexer has no route that answers it.
const LOCK_NOT_FOUND: ErrorEntry = ErrorEntry {
    code: 2006,
    message: "lock_not_found",
    status: 404,
    retriable: false,
};

/// The `allow.errors` list of `/network/options`: every row of the table, with the row of
/// `lock_not_found` after `round_not_found` when `locks` is set (a network where a feature of the
/// asset release is in force), as the relay lists it.
pub fn allow_errors_with(locks: bool) -> Value {
    let object = |row: &ErrorEntry| {
        let mut object = Map::new();
        object.insert("code".into(), Value::from(row.code));
        object.insert("message".into(), Value::from(row.message));
        object.insert("retriable".into(), Value::from(row.retriable));
        Value::Object(object)
    };
    let mut rows: Vec<Value> = Vec::with_capacity(ERROR_TABLE.len().saturating_add(1));
    for (key, row) in &ERROR_TABLE {
        rows.push(object(row));
        if locks && *key == ApiCode::RoundNotFound {
            rows.push(object(&LOCK_NOT_FOUND));
        }
    }
    Value::Array(rows)
}

/// An error answer: a row of the table and the values specific to the request.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{} {}", .code.entry().code, .code.entry().message)]
pub struct ApiError {
    /// The row.
    pub code: ApiCode,
    /// The values specific to the request.
    pub details: Map<String, Value>,
}

impl ApiError {
    /// An error of `code` without details.
    pub fn new(code: ApiCode) -> ApiError {
        ApiError {
            code,
            details: Map::new(),
        }
    }

    /// This error with the detail `key`.
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> ApiError {
        self.details.insert(key.into(), value.into());
        self
    }

    /// `invalid_request` with the stable `refusal` of the specification and, when a field is
    /// to blame, its name (`details.field`, a dotted path for a field inside an object).
    pub fn invalid(refusal: &str, field: Option<&str>) -> ApiError {
        let error = ApiError::new(ApiCode::InvalidRequest).with("refusal", refusal);
        match field {
            // A name the sender chose is echoed, cut at [`FIELD_ECHO_MAX`] characters.
            Some(field) => error.with(
                "field",
                field.chars().take(FIELD_ECHO_MAX).collect::<String>(),
            ),
            None => error,
        }
    }

    /// 500, with the stable text of the table: the cause is logged, not sent.
    pub fn internal() -> ApiError {
        ApiError::new(ApiCode::InternalError)
    }

    /// 503, the node is starting, stopping or overloaded.
    pub fn unavailable() -> ApiError {
        ApiError::new(ApiCode::Unavailable)
    }

    /// The HTTP status.
    pub fn status(&self) -> u16 {
        self.code.entry().status
    }

    /// The body: `code`, `message`, `retriable` and `details`
    /// when there are any.
    pub fn body(&self) -> Value {
        let row = self.code.entry();
        let mut body = Map::new();
        body.insert("code".into(), Value::from(row.code));
        body.insert("message".into(), Value::from(row.message));
        body.insert("retriable".into(), Value::from(row.retriable));
        if !self.details.is_empty() {
            body.insert("details".into(), Value::Object(self.details.clone()));
        }
        Value::Object(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_has_the_rows_of_the_specification_in_order() {
        let codes: Vec<u16> = ERROR_TABLE.iter().map(|(_, row)| row.code).collect();
        assert_eq!(
            codes,
            [
                1000, 1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 2000, 2001, 2002, 2003, 2004,
                2005, 3000, 4000, 4001, 5000, 5001, 5002, 5003, 6000, 6001
            ]
        );
        for (key, row) in ERROR_TABLE {
            assert_eq!(key.entry(), row);
        }
    }

    #[test]
    fn statuses_and_retry_flags_are_those_of_the_table() {
        assert_eq!(ApiCode::PayloadTooLarge.entry().status, 413);
        assert_eq!(ApiCode::UnsupportedMediaType.entry().status, 415);
        assert_eq!(ApiCode::RateLimited.entry().status, 429);
        assert_eq!(ApiCode::MethodNotAllowed.entry().status, 405);
        assert_eq!(ApiCode::NotSupported.entry().status, 501);
        assert!(ApiCode::BlockNotFound.entry().retriable);
        assert!(!ApiCode::ValidatorNotFound.entry().retriable);
        assert!(ApiCode::Unavailable.entry().retriable);
    }

    #[test]
    fn the_body_lists_code_message_retriable_and_details_in_order() {
        let error = ApiError::invalid("bad_hex", Some("asset_id"));
        let body = error.body();
        let keys: Vec<&str> = body
            .as_object()
            .map(|object| object.keys().map(String::as_str).collect())
            .unwrap_or_default();
        assert_eq!(keys, ["code", "message", "retriable", "details"]);
        assert_eq!(body["code"], 1000);
        assert_eq!(body["message"], "invalid_request");
        assert_eq!(body["retriable"], false);
        assert_eq!(body["details"]["refusal"], "bad_hex");
        assert_eq!(body["details"]["field"], "asset_id");
    }

    #[test]
    fn a_read_stopped_at_its_time_is_unavailable_also_through_an_index_error() {
        let stopped = || {
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_INTERRUPT),
                Some("interrupted".into()),
            )
        };
        assert_eq!(ApiError::from(stopped()).code, ApiCode::Unavailable);
        let through = crate::writer::IndexError::from(stopped());
        assert_eq!(ApiError::from(through).code, ApiCode::Unavailable);
        // Any other failure of the file stays an internal error.
        let other = crate::writer::IndexError::from(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            None,
        ));
        assert_eq!(ApiError::from(other).code, ApiCode::InternalError);
    }

    #[test]
    fn an_error_without_details_has_no_details_key() {
        let body = ApiError::internal().body();
        assert!(body.get("details").is_none());
        assert_eq!(body["message"], "internal_error");
    }

    #[test]
    fn allow_errors_lists_the_whole_table() {
        let list = allow_errors_with(false);
        assert_eq!(list.as_array().map(Vec::len), Some(24));
        assert_eq!(list[0]["message"], "invalid_request");
        assert_eq!(list[9]["retriable"], true);
    }

    #[test]
    fn allow_errors_with_locks_adds_lock_not_found_after_round_not_found() {
        let list = allow_errors_with(true);
        let rows = list.as_array().expect("a list");
        assert_eq!(rows.len(), 25);
        let at = rows
            .iter()
            .position(|row| row["message"] == "round_not_found")
            .expect("round_not_found");
        assert_eq!(
            rows[at + 1],
            serde_json::json!({ "code": 2006, "message": "lock_not_found", "retriable": false })
        );
        // Without the feature the list is the table, as before.
        assert_eq!(allow_errors_with(false).as_array().map(Vec::len), Some(24));
    }

    #[test]
    fn a_field_name_is_echoed_up_to_a_cap() {
        let long = "k".repeat(FIELD_ECHO_MAX * 4);
        let body = ApiError::invalid("unknown_field", Some(&long)).body();
        let echoed = body["details"]["field"].as_str().unwrap_or_default();
        assert_eq!(echoed.chars().count(), FIELD_ECHO_MAX);
        let short = ApiError::invalid("unknown_field", Some("limit")).body();
        assert_eq!(short["details"]["field"], "limit");
    }
}
