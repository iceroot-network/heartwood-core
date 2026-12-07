//! The edge of every request: the content type, the body limit, and the writing of answers
//! (`docs/spec/api.md` sections 1 and 8).

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use serde_json::Value;

use crate::errors::{ApiCode, ApiError};
use crate::response::{Body as ReplyBody, Reply};

/// The largest request body, in bytes (section 1, "Limits").
pub const MAX_BODY_BYTES: usize = 4_194_304;

/// The content type of every answer.
pub const JSON_TYPE: &str = "application/json; charset=utf-8";

/// Whether the `Content-Type` header value `value` names JSON: the media type
/// `application/json` (any case), with parameters allowed.
pub fn is_json_content_type(value: &str) -> bool {
    let media = value.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("application/json")
}

/// Whether a body of `declared` bytes is over `limit`.
pub fn over_limit(declared: u64, limit: usize) -> bool {
    u64::try_from(limit).is_ok_and(|limit| declared > limit)
}

/// The response of `reply`.
pub fn reply_response(reply: Reply) -> Response {
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::OK);
    match reply.body {
        ReplyBody::Json(value) => json_response(status, &value),
        ReplyBody::Text(text) => response(status, text.into_bytes()),
    }
}

/// The response of `error`: its HTTP status, its body and, for a rate limit, `Retry-After`.
pub fn error_response(error: &ApiError) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = json_response(status, &error.body());
    if let Some(seconds) = error
        .details
        .get("retry_after_seconds")
        .and_then(Value::as_u64)
        && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    if error.code == ApiCode::RateLimited {
        // The answer is about one client: a cache in front of the relay must not serve it to
        // another (the edge's own, shared 429 is the edge's).
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if error.code == ApiCode::MethodNotAllowed
        && let Some(allow) = error.details.get("allow").and_then(Value::as_str)
        && let Ok(value) = HeaderValue::from_str(allow)
    {
        response.headers_mut().insert(header::ALLOW, value);
    }
    response
}

fn json_response(status: StatusCode, value: &Value) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => response(status, bytes),
        Err(_) => response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::to_vec(&ApiError::internal().body()).unwrap_or_default(),
        ),
    }
}

fn response(status: StatusCode, bytes: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(JSON_TYPE));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_content_types_are_recognised_with_parameters_and_any_case() {
        assert!(is_json_content_type("application/json"));
        assert!(is_json_content_type("application/json; charset=utf-8"));
        assert!(is_json_content_type("Application/JSON"));
        assert!(!is_json_content_type("text/plain"));
        assert!(!is_json_content_type("application/jsonp"));
        assert!(!is_json_content_type(""));
    }

    #[test]
    fn the_body_limit_is_four_mebibytes() {
        assert_eq!(MAX_BODY_BYTES, 4 * 1024 * 1024);
        assert!(!over_limit(4_194_304, MAX_BODY_BYTES));
        assert!(over_limit(4_194_305, MAX_BODY_BYTES));
        assert!(!over_limit(0, MAX_BODY_BYTES));
    }
}
