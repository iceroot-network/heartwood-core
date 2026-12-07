//! A request and an answer as plain values, over the router the server uses.
//!
//! [`Gateway`] holds the [`crate::server::router`] of a context and answers a [`PlainRequest`]
//! (method, target, headers as name and value pairs, body bytes, the client's address) with a
//! [`PlainResponse`] (status, headers as name and value pairs, body bytes). The request goes through
//! the same edge, routing and controllers as one that arrives on a socket; no socket is opened. The
//! types of the seam are this crate's own, so a caller (the route corpus of the test harness) needs
//! neither axum nor the HTTP crates.
//!
//! One gateway keeps one router, and so one rate limit: requests made through it count together,
//! as the requests of one running server do.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use tower::ServiceExt;

use crate::context::ApiContext;
use crate::server::{Remote, router};

/// A request as plain values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainRequest {
    /// The method (`GET`, `POST`).
    pub method: String,
    /// The path with its query, as the request line carries it (`/api/network/list`).
    pub target: String,
    /// The headers, in order, as name and value pairs.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// The address the request comes from, as the connection of a server would report it.
    pub client: SocketAddr,
}

/// An answer as plain values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainResponse {
    /// The HTTP status code.
    pub status: u16,
    /// The headers, in order, as name and value pairs (a value that is not text is left out).
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl PlainResponse {
    /// The value of the first header named `name` (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// An answer that carries a status alone.
    fn status_only(status: StatusCode) -> PlainResponse {
        PlainResponse {
            status: status.as_u16(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

/// The router of a context, called with plain values.
#[derive(Debug, Clone)]
pub struct Gateway {
    router: Router,
}

impl Gateway {
    /// The gateway of `context`: a router of its own, built as the server builds it.
    pub fn new(context: Arc<ApiContext>) -> Gateway {
        Gateway {
            router: router(context),
        }
    }

    /// Answer `request`. A request that cannot be written as an HTTP request (a method, target or
    /// header that is not valid text of its kind) is answered `400` with no headers and no body; the
    /// router never sees it.
    pub async fn respond(&self, request: PlainRequest) -> PlainResponse {
        let Some(request) = build(request) else {
            return PlainResponse::status_only(StatusCode::BAD_REQUEST);
        };
        let response = match self.router.clone().oneshot(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        let (parts, body) = response.into_parts();
        let headers = parts
            .headers
            .iter()
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|value| (name.as_str().to_owned(), value.to_owned()))
            })
            .collect();
        match to_bytes(body, usize::MAX).await {
            Ok(bytes) => PlainResponse {
                status: parts.status.as_u16(),
                headers,
                body: bytes.to_vec(),
            },
            Err(_) => PlainResponse::status_only(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

/// The HTTP request of `plain`, or `None` when a part of it is not valid.
fn build(plain: PlainRequest) -> Option<Request<Body>> {
    let method = Method::from_bytes(plain.method.as_bytes()).ok()?;
    let mut builder = Request::builder().method(method).uri(plain.target.as_str());
    for (name, value) in &plain.headers {
        builder = builder.header(
            HeaderName::from_bytes(name.as_bytes()).ok()?,
            HeaderValue::from_str(value).ok()?,
        );
    }
    let mut request = builder.body(Body::from(plain.body)).ok()?;
    request.extensions_mut().insert(ConnectInfo(Remote(
        plain.client,
        crate::limits::Busy::default(),
    )));
    Some(request)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::server::{ApiConfig, RateLimitConfig};
    use crate::testkit::{NETWORK, context, context_with};

    fn client() -> SocketAddr {
        ([203, 0, 113, 7], 4000).into()
    }

    fn post(target: &str, body: &Value) -> PlainRequest {
        PlainRequest {
            method: "POST".into(),
            target: target.into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.to_string().into_bytes(),
            client: client(),
        }
    }

    fn get(target: &str) -> PlainRequest {
        PlainRequest {
            method: "GET".into(),
            target: target.into(),
            headers: Vec::new(),
            body: Vec::new(),
            client: client(),
        }
    }

    fn json_of(response: &PlainResponse) -> Value {
        serde_json::from_slice(&response.body).unwrap_or(Value::Null)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_well_formed_request_is_answered_by_the_routes() {
        let gateway = Gateway::new(context());
        let body = json!({ "metadata": {} });
        let response = gateway.respond(post("/api/network/list", &body)).await;
        assert_eq!(response.status, 200);
        assert_eq!(
            response.header("Content-Type"),
            Some("application/json; charset=utf-8")
        );
        let list = json_of(&response);
        assert_eq!(list["network_identifiers"][0]["network"], NETWORK);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_get_with_a_query_reaches_its_route() {
        let gateway = Gateway::new(context());
        let response = gateway.respond(get("/api/api.json?pretty=1")).await;
        assert_eq!(response.status, 200);
        assert!(json_of(&response).get("openapi").is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_ordinary_refusals_keep_their_codes() {
        let gateway = Gateway::new(context());
        let mut no_type = post("/api/network/list", &json!({ "metadata": {} }));
        no_type.headers.clear();
        assert_eq!(gateway.respond(no_type).await.status, 415);
        let mut wrong_method = get("/api/network/list");
        wrong_method.method = "GET".into();
        let response = gateway.respond(wrong_method).await;
        assert_eq!(response.status, 405);
        assert_eq!(json_of(&response)["message"], "method_not_allowed");
        let response = gateway.respond(get("/api/nowhere")).await;
        assert_eq!(response.status, 404);
        assert_eq!(json_of(&response)["message"], "route_not_found");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_request_that_is_not_http_text_is_a_bad_request() {
        let gateway = Gateway::new(context());
        let mut request = get("/api/api.json");
        request.method = "NOT A METHOD".into();
        let response = gateway.respond(request).await;
        assert_eq!(response.status, 400);
        assert!(response.headers.is_empty() && response.body.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_rate_limit_counts_the_requests_of_one_gateway() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.rate_limit = RateLimitConfig {
            enabled: true,
            requests: 2,
            window_seconds: 60,
        };
        let gateway = Gateway::new(context_with(config));
        assert_eq!(gateway.respond(get("/api/api.json")).await.status, 200);
        assert_eq!(gateway.respond(get("/api/api.json")).await.status, 200);
        let limited = gateway.respond(get("/api/api.json")).await;
        assert_eq!(limited.status, 429);
        assert!(limited.header("retry-after").is_some());
        // another client address has its own count
        let mut other = get("/api/api.json");
        other.client = ([203, 0, 113, 8], 4000).into();
        assert_eq!(gateway.respond(other).await.status, 200);
    }
}
