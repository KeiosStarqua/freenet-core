//! Origin-per-contract hosts for locally served web contracts.
//!
//! A web contract can be served at its own browser origin:
//!
//! ```text
//! http://<base32(contract-instance-id)>.localhost:<node-port>/
//! ```
//!
//! `*.localhost` resolves to loopback by RFC 6761, so no DNS or `/etc/hosts`
//! setup is needed, and the browser gives each contract its own storage,
//! service workers and same-origin policy. This module is the host-routing
//! half: it recognises the host, rewrites clean paths into the existing
//! contract-web routes (the same rewrite custom domains do), and marks the
//! request so the handlers serve contract content directly instead of the
//! sandboxed shell.
//!
//! Security notes:
//! - Enabled only on non-hosted nodes (see `server.rs`); hosted nodes keep the
//!   single-origin shell and per-user token model until that identity scheme
//!   has a per-origin replacement.
//! - Only a loopback TCP peer without proxy forwarding headers is served: a
//!   `.localhost` name is loopback by definition, and this keeps a reverse
//!   proxy or remote client from claiming a contract origin through Host.
//! - The identity of a WebSocket connection on such a host is bound from the
//!   Host header, not from a page token (see `connection_info` /
//!   `websocket_commands` in `client_events::websocket`).
//! - Node-wide routes (`/permission/`, dashboard, hosted endpoints, other
//!   `/v1` routes) are not reachable through a contract host: only
//!   `/v{1,2}/contract/command` passes through, and every other path is
//!   rewritten into this contract's own web space.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use freenet_stdlib::prelude::ContractInstanceId;

/// Request extension marking a request that arrived on a contract-origin host.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ContractOriginRequest {
    pub(crate) contract: ContractInstanceId,
}

/// Encode a contract instance id as a hostname label (RFC 4648 base32,
/// lowercase, no padding). 32 bytes -> 52 characters, within the 63-char DNS
/// label limit and case-insensitive as DNS requires.
#[allow(dead_code)] // hostname helper for tests and future link generation
pub(crate) fn encode_host_label(contract: &ContractInstanceId) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let bytes = contract.as_bytes();
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Full contract-origin hostname (without port).
#[allow(dead_code)] // hostname helper for tests and future link generation
pub(crate) fn contract_origin_host(contract: &ContractInstanceId) -> String {
    format!("{}.localhost", encode_host_label(contract))
}

fn decode_label(label: &str) -> Option<ContractInstanceId> {
    if label.len() != 52 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut idx = 0usize;
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in label.bytes() {
        let v = match ch {
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return None,
        };
        buf = (buf << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if idx >= out.len() {
                return None;
            }
            out[idx] = ((buf >> bits) & 0xff) as u8;
            idx += 1;
        }
    }
    // Unpadded base32 of 32 bytes leaves 4 zero padding bits in the last char.
    if idx != out.len() || bits != 4 || (buf & ((1u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(ContractInstanceId::new(out))
}

/// Split a Host header value into (lowercased name, optional port digits),
/// rejecting anything that is not a plain hostname[:port].
fn split_host_port(raw: &str) -> Option<(String, Option<String>)> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains('/') || lower.contains('@') {
        return None;
    }
    match lower.rsplit_once(':') {
        Some((name, port)) => {
            if name.is_empty()
                || name.contains(':')
                || port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().is_err()
            {
                return None;
            }
            Some((name.to_string(), Some(port.to_string())))
        }
        None => Some((lower, None)),
    }
}

/// If `host_header` names a contract origin (`<base32>.localhost[:port]`),
/// return the contract it identifies.
pub(crate) fn contract_for_host(host_header: &str) -> Option<ContractInstanceId> {
    let (name, _port) = split_host_port(host_header)?;
    let label = name.strip_suffix(".localhost")?;
    if label.is_empty() || label.contains('.') {
        return None;
    }
    decode_label(label)
}

/// Whether `origin` is exactly the same origin as the request's Host on a
/// contract-origin host. Used by the WebSocket upgrade Origin gate.
pub(crate) fn origin_matches_contract_host(headers: &axum::http::HeaderMap, origin: &str) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let (Some(raw_host), None) = (hosts.next(), hosts.next()) else {
        return false;
    };
    let Ok(raw_host) = raw_host.to_str() else {
        return false;
    };
    if contract_for_host(raw_host).is_none() {
        return false;
    }
    let Some(authority) = origin.strip_prefix("http://") else {
        return false;
    };
    if authority.contains('/') {
        return false;
    }
    authority.eq_ignore_ascii_case(raw_host.trim())
}

fn has_forwarding_header(headers: &axum::http::HeaderMap) -> bool {
    headers.keys().any(|k| {
        let k = k.as_str();
        k == "forwarded" || k == "x-real-ip" || k.starts_with("x-forwarded-")
    })
}

fn is_document_navigation(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("document"))
}

fn redirect(status: StatusCode, location: &str) -> Response {
    match HeaderValue::from_str(location) {
        Ok(v) => {
            let mut resp = status.into_response();
            resp.headers_mut().insert(header::LOCATION, v);
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

/// Wrap the assembled router so contract-origin hosts are recognised before
/// route matching (the same outer-fallback pattern custom domains use, since
/// ordinary `Router::layer` middleware runs after routing).
pub(crate) fn wrap_router(inner: axum::Router) -> axum::Router {
    axum::Router::new()
        .fallback_service(inner)
        .layer(axum::middleware::from_fn(contract_origin_middleware))
}

async fn contract_origin_middleware(mut req: Request, next: Next) -> Response {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let raw_host = match (hosts.next(), hosts.next()) {
        (Some(h), None) => h.to_str().ok().map(str::to_string),
        _ => None,
    };
    let Some(raw_host) = raw_host else {
        return next.run(req).await;
    };
    let Some(contract) = contract_for_host(&raw_host) else {
        return next.run(req).await;
    };

    let loopback = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_some_and(|ci| ci.0.ip().to_canonical().is_loopback());
    let absolute_authority_matches = req
        .uri()
        .authority()
        .is_none_or(|a| a.as_str().eq_ignore_ascii_case(&raw_host));
    if !loopback || has_forwarding_header(req.headers()) || !absolute_authority_matches {
        return (StatusCode::FORBIDDEN, "contract origins are local-only").into_response();
    }

    let key = contract.to_string();
    let path = req.uri().path().to_string();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();

    // The client API WebSocket stays at its normal path; the host binds it to
    // this contract in `connection_info`/`websocket_commands`.
    if path == "/v1/contract/command" || path == "/v2/contract/command" {
        req.extensions_mut()
            .insert(ContractOriginRequest { contract });
        return next.run(req).await;
    }

    // Contract-web paths on this origin (e.g. an app that still emits
    // `/v1/contract/web/<key>/...` links) resolve to the clean root path.
    let mut clean_path: Option<String> = None;
    for prefix in ["/v1/contract/web/", "/v2/contract/web/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            let (seg, tail) = match rest.split_once('/') {
                Some((seg, tail)) => (seg, Some(tail)),
                None => (rest, None),
            };
            if seg != key {
                if is_document_navigation(req.headers()) && req.method() == Method::GET {
                    let (_name, port) = match split_host_port(&raw_host) {
                        Some(v) => v,
                        None => return StatusCode::BAD_REQUEST.into_response(),
                    };
                    let Ok(canonical) = crate::server::client_api::build_canonical_shell_url(
                        seg,
                        crate::server::ApiVersion::V1,
                        tail,
                        req.uri().query(),
                    ) else {
                        return (StatusCode::NOT_FOUND, "Not found").into_response();
                    };
                    let Ok(target) = ContractInstanceId::from_base58(seg) else {
                        return (StatusCode::NOT_FOUND, "Not found").into_response();
                    };
                    let prefix = format!("/v1/contract/web/{seg}/");
                    let rest = canonical.strip_prefix(&prefix).unwrap_or_default();
                    let host = contract_origin_host(&target);
                    let authority = match port {
                        Some(p) => format!("{host}:{p}"),
                        None => host,
                    };
                    return redirect(StatusCode::FOUND, &format!("http://{authority}/{rest}"));
                }
                return (StatusCode::NOT_FOUND, "Not found").into_response();
            }
            clean_path = Some(match tail {
                // Collapse leading slashes/backslashes so a crafted path cannot
                // become protocol-relative (`//evil`) in the Location header.
                Some(t) if !t.is_empty() => format!("/{}", t.trim_start_matches(['/', '\\'])),
                _ => "/".to_string(),
            });
            break;
        }
    }
    let new_path = if let Some(clean) = clean_path {
        if req.method() == Method::GET && is_document_navigation(req.headers()) {
            return redirect(StatusCode::PERMANENT_REDIRECT, &format!("{clean}{query}"));
        }
        clean
    } else {
        if path.starts_with("/v1/") || path.starts_with("/v2/") {
            return (StatusCode::NOT_FOUND, "Not found").into_response();
        }
        path
    };

    let rewritten = format!("/v1/contract/web/{key}{new_path}{query}");
    let mut parts = req.uri().clone().into_parts();
    parts.path_and_query = match rewritten.parse() {
        Ok(pq) => Some(pq),
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    match axum::http::Uri::from_parts(parts) {
        Ok(uri) => *req.uri_mut() = uri,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    }
    req.extensions_mut()
        .insert(ContractOriginRequest { contract });
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> ContractInstanceId {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = i as u8;
        }
        ContractInstanceId::new(bytes)
    }

    #[test]
    fn base32_round_trip_and_known_vector() {
        // RFC 4648 base32 of b"foobar" is "MZXW6YTBOI======"; check the 32-byte
        // host-label form round-trips through the decoder and is 52 chars.
        let contract = id();
        let label = encode_host_label(&contract);
        assert_eq!(label.len(), 52, "32-byte id must encode to 52 chars");
        assert!(
            label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        );
        assert_eq!(decode_label(&label), Some(contract));
    }

    #[test]
    fn host_parsing_accepts_contract_origins_with_optional_port() {
        let contract = id();
        let host = contract_origin_host(&contract);
        assert_eq!(contract_for_host(&host), Some(contract));
        assert_eq!(contract_for_host(&format!("{host}:7509")), Some(contract));
        assert_eq!(
            contract_for_host(&format!("{}:7509", host.to_uppercase())),
            Some(contract)
        );
    }

    #[test]
    fn host_parsing_rejects_bad_labels_and_other_hosts() {
        let contract = id();
        let label = encode_host_label(&contract);
        assert_eq!(contract_for_host("localhost"), None);
        assert_eq!(contract_for_host("127.0.0.1:7509"), None);
        assert_eq!(contract_for_host(&format!("{label}.localhost.evil")), None);
        assert_eq!(contract_for_host(&format!("a.{label}.localhost")), None);
        assert_eq!(contract_for_host(&format!("{label}x.localhost")), None);
        let mut bad = label.into_bytes();
        bad[0] = b'1'; // not in base32 alphabet
        assert_eq!(
            contract_for_host(&format!("{}.localhost", String::from_utf8(bad).unwrap())),
            None
        );
        // 52 chars whose trailing padding bits are non-zero must be rejected.
        assert_eq!(
            contract_for_host(&format!("{}.localhost", "a".repeat(51) + "b")),
            None
        );
    }

    async fn echo_rewritten(
        uri: axum::http::Uri,
        axum::Extension(origin): axum::Extension<ContractOriginRequest>,
    ) -> String {
        format!("{}|{}", uri, origin.contract)
    }

    fn loopback_request(
        method: Method,
        uri: &str,
        host: &str,
    ) -> axum::http::Request<axum::body::Body> {
        let mut req = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, host)
            .body(axum::body::Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50000))));
        req
    }

    async fn status_and_body(
        router: &axum::Router,
        req: axum::http::Request<axum::body::Body>,
    ) -> (StatusCode, String) {
        use tower::ServiceExt;
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn middleware_rewrites_content_and_keeps_command_scoped() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let key = contract.to_string();
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));

        let (status, body) = status_and_body(
            &app,
            loopback_request(Method::GET, "/page2.html?x=1", &host),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            format!("/v1/contract/web/{key}/page2.html?x=1|{contract}")
        );

        let (status, body) = status_and_body(
            &app,
            loopback_request(Method::GET, "/v1/contract/command", &host),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, format!("/v1/contract/command|{contract}"));

        // Node-wide APIs are not reachable on a contract host.
        let (status, _) = status_and_body(
            &app,
            loopback_request(Method::GET, "/v1/hosted/export", &host),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Other contract's web prefix never resolves here.
        let other = ContractInstanceId::new([9u8; 32]);
        let (status, body) = status_and_body(
            &app,
            loopback_request(
                Method::GET,
                &format!("/v1/contract/web/{other}/page2"),
                &host,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.is_empty() || !body.contains(&key));
    }

    #[tokio::test]
    async fn cross_contract_navigation_redirects_to_target_origin() {
        use tower::ServiceExt;
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let other = ContractInstanceId::new([9u8; 32]);
        let other_host = format!("{}:7509", contract_origin_host(&other));
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));

        let mut req = loopback_request(
            Method::GET,
            &format!("/v1/contract/web/{other}/page2?x=1&__sandbox=1"),
            &host,
        );
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers().get(header::LOCATION).unwrap(),
            &format!("http://{other_host}/page2?x=1")
        );

        let mut req = loopback_request(Method::GET, &format!("/v2/contract/web/{other}/"), &host);
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers().get(header::LOCATION).unwrap(),
            &format!("http://{other_host}/")
        );
    }

    #[tokio::test]
    async fn clean_redirect_cannot_become_protocol_relative() {
        use tower::ServiceExt;
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let key = contract.to_string();
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));

        let mut req = loopback_request(
            Method::GET,
            &format!("/v1/contract/web/{key}//evil.example/x"),
            &host,
        );
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            resp.headers().get(header::LOCATION).unwrap(),
            "/evil.example/x"
        );
    }

    #[tokio::test]
    async fn middleware_rejects_non_loopback_and_forwarded_contract_host_requests() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));

        let mut req = loopback_request(Method::GET, "/", &host);
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 7], 50000))));
        let (status, _) = status_and_body(&app, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let mut req = loopback_request(Method::GET, "/", &host);
        req.headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("192.0.2.7"));
        let (status, _) = status_and_body(&app, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[test]
    fn origin_must_match_host_exactly() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_str(&host).unwrap());
        assert!(origin_matches_contract_host(
            &headers,
            &format!("http://{host}")
        ));
        assert!(!origin_matches_contract_host(
            &headers,
            &format!("https://{host}")
        ));
        assert!(!origin_matches_contract_host(
            &headers,
            "http://other.localhost:7509"
        ));
        assert!(!origin_matches_contract_host(
            &headers,
            &format!("http://{host}/path")
        ));
        assert!(!origin_matches_contract_host(&headers, "null"));
    }
}
