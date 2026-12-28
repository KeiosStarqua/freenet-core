//! Trusted launch/ticket HTTP surface and node-owned Permission Center.
//!
//! Tickets are issued only to a native/local trusted launcher: the request must
//! come from a loopback peer over a loopback `Host`, carry no `Origin`, no
//! `Sec-Fetch-*` header and no forwarding headers, arrive on a non-hosted node,
//! and be a bounded JSON POST. No approval is ever accepted on a contract host
//! (the contract-origin router blocks `/permission/*` there).
//!
//! The Permission Center lives on the node's own origin and is node-authored
//! HTML only: every dynamic value is escaped, responses are `no-store`,
//! non-framed and CSP-locked to no scripts. Revoke and cleanup forms require an
//! exact node `Origin` and a single-use CSRF nonce minted on page render.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use dashmap::DashMap;
use freenet_stdlib::prelude::ContractInstanceId;
use serde::Deserialize;
use tokio::time::Instant;

use super::HostedMode;
use super::contract_security::managed_browser::{ManagedStatusView, managed_status_view};
use super::contract_security::reset::ResetTokenStore;
use super::contract_security::revision::{RevisionRegistry, RevisionSnapshot};
use super::contract_security::{
    GrantCheck, GrantDecision, ParsedManifest, Principal, ProfileId, ScopeSet, SecurityCore,
    TICKET_TTL, ValidatedOrigin, WS_TICKET_AUDIENCE, effective_scopes, local_profile_id,
};
use crate::client_events::types::is_loopback_source;

/// Largest request body accepted by these routes.
const MAX_BODY_BYTES: usize = 4096;

/// Single-use CSRF nonces live only in memory, expire, and are capped so an
/// endless page refresh cannot grow the map without bound.
const NONCE_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_NONCES: usize = 256;

static NONCES: LazyLock<DashMap<String, Instant>> = LazyLock::new(DashMap::new);

const PAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; font-src 'none'; connect-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub(crate) fn routes() -> Router {
    let refused = || axum::middleware::from_fn(refuse_when_hosted);
    Router::new()
        .route(
            "/v1/contract-security/tickets",
            post(issue_ticket).layer(refused()),
        )
        .route(
            "/v1/contract-security/revoke",
            post(revoke_native).layer(refused()),
        )
        .route(
            "/v1/contract-security/managed-status",
            get(managed_status).layer(refused()),
        )
        .route(
            "/permission/contract-origins",
            get(permission_center_page).layer(refused()),
        )
        .route(
            "/permission/contract-origins/revoke",
            post(permission_revoke).layer(refused()),
        )
        .route(
            "/permission/contract-origins/clear-data",
            post(permission_clear_data).layer(refused()),
        )
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
}

async fn refuse_when_hosted(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    match req.extensions().get::<HostedMode>() {
        Some(HostedMode(false)) => next.run(req).await,
        Some(HostedMode(true)) => json_refuse(
            StatusCode::FORBIDDEN,
            "a hosted node does not serve this route",
        ),
        None => json_refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "contract security routes are misconfigured",
        ),
    }
}

fn json_refuse(status: StatusCode, reason: impl Into<String>) -> Response {
    (
        status,
        [("Cache-Control", "no-store")],
        Json(serde_json::json!({ "error": reason.into() })),
    )
        .into_response()
}

fn json_ok(value: serde_json::Value) -> Response {
    ([("Cache-Control", "no-store")], Json(value)).into_response()
}

fn html_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            ("Content-Security-Policy", PAGE_CSP),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Cache-Control", "no-store"),
        ],
        Html(body),
    )
        .into_response()
}

/// Node-authored HTML whose single form may submit to one exact contract
/// origin. Still no scripts (`default-src 'none'`).
fn html_response_with_form_action(status: StatusCode, body: String, form_action: &str) -> Response {
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; font-src 'none'; \
         connect-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; \
         base-uri 'none'; form-action {form_action}; frame-ancestors 'none'"
    );
    let mut response = Html(body).into_response();
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_str(&csp)
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static(PAGE_CSP)),
    );
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        axum::http::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

fn html_refuse(status: StatusCode, message: &str) -> Response {
    html_response(
        status,
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <title>Freenet Permission Center</title></head><body><main>\
             <h1>Request refused</h1><p>{}</p></main></body></html>",
            html_escape(message)
        ),
    )
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn has_forwarding_headers(headers: &HeaderMap) -> bool {
    headers.keys().any(|name| {
        let name = name.as_str();
        name.starts_with("x-forwarded-")
            || matches!(
                name,
                "forwarded"
                    | "x-real-ip"
                    | "via"
                    | "true-client-ip"
                    | "cf-connecting-ip"
                    | "x-client-ip"
            )
    })
}

/// Parse a loopback `Host` header and return its port (80 when omitted).
/// Rejects missing/invalid Host values, non-loopback names, empty or invalid
/// ports, and repeated Host headers.
fn loopback_host_port(headers: &HeaderMap) -> Option<u16> {
    let mut values = headers.get_all(axum::http::header::HOST).iter();
    let raw = values.next()?.to_str().ok()?.to_ascii_lowercase();
    if values.next().is_some() {
        return None;
    }
    let (name, port) = if let Some(rest) = raw.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        (format!("[{inner}]"), port)
    } else {
        match raw.split_once(':') {
            Some((name, port)) => (name.to_string(), Some(port)),
            None => (raw.clone(), None),
        }
    };
    if !matches!(name.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
        return None;
    }
    match port {
        None => Some(80),
        Some(port) if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) => None,
        Some(port) => port.parse::<u16>().ok().filter(|port| *port != 0),
    }
}

fn local_gate(
    connect_info: Option<&Extension<ConnectInfo<SocketAddr>>>,
    headers: &HeaderMap,
) -> Option<Response> {
    let peer_loopback = connect_info.is_some_and(|Extension(ci)| is_loopback_source(ci.0.ip()));
    if !peer_loopback {
        return Some(json_refuse(StatusCode::FORBIDDEN, "loopback only"));
    }
    if has_forwarding_headers(headers) {
        return Some(json_refuse(
            StatusCode::FORBIDDEN,
            "proxied requests are refused",
        ));
    }
    if loopback_host_port(headers).is_none() {
        return Some(json_refuse(StatusCode::FORBIDDEN, "loopback host only"));
    }
    None
}

/// Native launcher gate: local loopback only, no browser metadata, no Origin.
fn native_gate(
    connect_info: Option<&Extension<ConnectInfo<SocketAddr>>>,
    headers: &HeaderMap,
) -> Option<Response> {
    if let Some(refusal) = local_gate(connect_info, headers) {
        return Some(refusal);
    }
    if headers.contains_key(axum::http::header::ORIGIN) {
        return Some(json_refuse(
            StatusCode::FORBIDDEN,
            "this endpoint is for native clients; requests with an Origin are refused",
        ));
    }
    if headers
        .keys()
        .any(|name| name.as_str().starts_with("sec-fetch-"))
    {
        return Some(json_refuse(
            StatusCode::FORBIDDEN,
            "this endpoint is for native clients; browser requests are refused",
        ));
    }
    None
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
}

pub(crate) fn is_form_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

/// Exact single node `Origin` header value (`http://` + the request `Host`
/// authority). Used both to validate CSRF and to bind the reset token.
fn node_origin_header(headers: &HeaderMap) -> Option<String> {
    let mut origins = headers.get_all(axum::http::header::ORIGIN).iter();
    let origin = origins.next()?.to_str().ok()?;
    if origins.next().is_some() {
        return None;
    }
    let (scheme, authority) = origin.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    if authority.is_empty() || authority.contains(['/', '@', '?', '#', '\\', ' ', '\t']) {
        return None;
    }
    let mut hosts = headers.get_all(axum::http::header::HOST).iter();
    let host = hosts.next()?.to_str().ok()?;
    if hosts.next().is_some() {
        return None;
    }
    authority
        .eq_ignore_ascii_case(host)
        .then(|| origin.to_string())
}

/// Exact node origin: `http://` + the same authority as the request `Host`.
fn origin_is_this_node(headers: &HeaderMap) -> bool {
    node_origin_header(headers).is_some()
}

fn parse_app(text: &str) -> Option<ContractInstanceId> {
    let id = ContractInstanceId::from_base58(text).ok()?;
    (id.encode() == text).then_some(id)
}

#[derive(Deserialize)]
struct AppBody {
    app: String,
}

fn parse_json_body<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<T, Box<Response>> {
    if !is_json_content_type(headers) {
        return Err(Box::new(json_refuse(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/json",
        )));
    }
    serde_json::from_slice(body)
        .map_err(|_| Box::new(json_refuse(StatusCode::BAD_REQUEST, "invalid body")))
}

fn random_nonce() -> String {
    // OsRng, not GlobalRng: a CSRF nonce is a credential and must not come
    // from a deterministic simulation seed (`.claude/rules/code-style.md`,
    // the OsRng exception for nonce generation).
    use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn mint_nonce() -> String {
    let now = Instant::now();
    NONCES.retain(|_, deadline| now < *deadline);
    if NONCES.len() >= MAX_NONCES {
        if let Some(oldest) = NONCES
            .iter()
            .min_by_key(|entry| *entry.value())
            .map(|entry| entry.key().clone())
        {
            NONCES.remove(&oldest);
        }
    }
    let nonce = random_nonce();
    NONCES.insert(nonce.clone(), now + NONCE_TTL);
    nonce
}

fn consume_nonce(nonce: &str) -> bool {
    let now = Instant::now();
    matches!(NONCES.remove(nonce), Some((_, deadline)) if now < deadline)
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = (bytes[i + 1] as char).to_digit(16)?;
                let lo = (bytes[i + 2] as char).to_digit(16)?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

pub(crate) fn parse_form(body: &[u8]) -> Option<HashMap<String, String>> {
    if body.len() > MAX_BODY_BYTES {
        return None;
    }
    let raw = std::str::from_utf8(body).ok()?;
    let mut fields = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(key)?;
        let value = percent_decode(value)?;
        if key.is_empty() || fields.len() >= 16 {
            return None;
        }
        fields.insert(key, value);
    }
    Some(fields)
}

// ---------------------------------------------------------------------------
// Trusted launcher endpoints (native/local only)
// ---------------------------------------------------------------------------

async fn issue_ticket(
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    security: Option<Extension<Arc<SecurityCore>>>,
    registry: Option<Extension<Arc<RevisionRegistry>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(refusal) = native_gate(connect_info.as_ref(), &headers) {
        return refusal;
    }
    let body: AppBody = match parse_json_body(&headers, &body) {
        Ok(body) => body,
        Err(refusal) => return *refusal,
    };
    let Some(app) = parse_app(&body.app) else {
        return json_refuse(StatusCode::BAD_REQUEST, "invalid app");
    };
    let Some(Extension(security)) = security else {
        return json_refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "contract security is not ready",
        );
    };
    let Some(Extension(registry)) = registry else {
        return json_refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "revision registry is not ready",
        );
    };
    let Some(revision) = registry.current_digest(&app) else {
        return json_refuse(
            StatusCode::NOT_FOUND,
            "no verified bundle revision for this app",
        );
    };
    let Some(manifest) = registry.manifest(&app) else {
        return json_refuse(
            StatusCode::NOT_FOUND,
            "no verified bundle revision for this app",
        );
    };
    let manifest = match manifest {
        ParsedManifest::Valid(manifest) => manifest,
        ParsedManifest::Absent => {
            return json_refuse(
                StatusCode::FORBIDDEN,
                "app manifest is absent; public rendering only",
            );
        }
        ParsedManifest::Malformed(err) => {
            return json_refuse(StatusCode::FORBIDDEN, err.diagnostic());
        }
    };
    let Some(port) = loopback_host_port(&headers) else {
        return json_refuse(StatusCode::BAD_REQUEST, "invalid host");
    };
    let profile = local_profile_id();
    let now = Instant::now();
    if !security.grants.is_available() {
        return json_refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "grant storage is unavailable",
        );
    }
    let manifest_scopes = manifest.scope_set();
    let mut user_grants = ScopeSet::new();
    for scope in &manifest_scopes {
        match security.grants.check_record(
            &profile,
            &app,
            revision,
            scope.scope,
            &scope.canonical_resource(),
            now,
        ) {
            GrantCheck::StorageUnavailable => {
                return json_refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "grant storage is unavailable",
                );
            }
            GrantCheck::Deny => {}
            GrantCheck::Allow { .. } => {
                user_grants.insert(scope.clone());
            }
            GrantCheck::Missing | GrantCheck::Expired => {
                // The native loopback launch is the explicit approval for this
                // revision; remember it so later launches need not re-approve.
                if security
                    .grants
                    .remember_scope_grant(profile.clone(), app, revision, scope, now, None)
                    .is_err()
                {
                    return json_refuse(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "grant storage is unavailable",
                    );
                }
                user_grants.insert(scope.clone());
            }
        }
    }
    let effective = effective_scopes(&manifest, &manifest_scopes, &user_grants, &manifest_scopes);
    if effective.is_empty() {
        return json_refuse(StatusCode::FORBIDDEN, "no approved scopes for this app");
    }
    let epoch = security.grants.epoch(&profile, &app);
    let principal = Principal::new(
        profile,
        app,
        revision,
        ValidatedOrigin::for_contract(&app, port),
        epoch,
    );
    match security.issue_ticket(principal, effective, WS_TICKET_AUDIENCE, now) {
        Ok(issued) => json_ok(serde_json::json!({
            "ticket": issued.expose(),
            "expires_in_secs": TICKET_TTL.as_secs(),
            "app": app.encode(),
            "revision": revision.to_hex(),
        })),
        Err(_) => json_refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not issue a launch ticket",
        ),
    }
}

async fn revoke_native(
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    security: Option<Extension<Arc<SecurityCore>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(refusal) = native_gate(connect_info.as_ref(), &headers) {
        return refusal;
    }
    let body: AppBody = match parse_json_body(&headers, &body) {
        Ok(body) => body,
        Err(refusal) => return *refusal,
    };
    let Some(app) = parse_app(&body.app) else {
        return json_refuse(StatusCode::BAD_REQUEST, "invalid app");
    };
    let Some(Extension(security)) = security else {
        return json_refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "contract security is not ready",
        );
    };
    let profile = local_profile_id();
    let report = security.revoke_app(&profile, &app);
    json_ok(serde_json::json!({
        "ok": true,
        "app": app.encode(),
        "epoch": report.epoch,
        "sessions_invalidated": report.sessions.len(),
        "tickets_invalidated": report.tickets.len(),
        "grants_removed": report.affected_grants.len(),
    }))
}

async fn managed_status(
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(refusal) = native_gate(connect_info.as_ref(), &headers) {
        return refusal;
    }
    match serde_json::to_value(managed_status_view()) {
        Ok(value) => json_ok(value),
        Err(_) => json_refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not serialize managed browser status",
        ),
    }
}

// ---------------------------------------------------------------------------
// Permission Center (node-owned UI)
// ---------------------------------------------------------------------------

async fn permission_center_page(
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    security: Option<Extension<Arc<SecurityCore>>>,
    registry: Option<Extension<Arc<RevisionRegistry>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(refusal) = local_gate(connect_info.as_ref(), &headers) {
        return refusal;
    }
    if headers.contains_key(axum::http::header::ORIGIN) && !origin_is_this_node(&headers) {
        return html_refuse(StatusCode::FORBIDDEN, "origin mismatch");
    }
    let Some(Extension(security)) = security else {
        return html_refuse(StatusCode::SERVICE_UNAVAILABLE, "node is not ready");
    };
    let Some(Extension(registry)) = registry else {
        return html_refuse(StatusCode::SERVICE_UNAVAILABLE, "node is not ready");
    };
    let profile = local_profile_id();
    let snapshots = registry.snapshot();
    let nonce = mint_nonce();
    let managed = managed_status_view();
    let html = render_permission_center(&nonce, &snapshots, &security, &profile, &managed);
    html_response(StatusCode::OK, html)
}

fn render_permission_center(
    nonce: &str,
    snapshots: &[RevisionSnapshot],
    security: &SecurityCore,
    profile: &ProfileId,
    managed: &ManagedStatusView,
) -> String {
    let nonce = html_escape(nonce);
    let mut html = String::new();
    html.push_str(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>Freenet contract origins</title><style>\
         body{font-family:system-ui,sans-serif;max-width:64rem;margin:2rem auto;padding:0 1rem;line-height:1.5}\
         section.app{border:1px solid #888;border-radius:6px;padding:1rem;margin:1rem 0}\
         code{word-break:break-all}\
         button{font:inherit;padding:.4rem .8rem;cursor:pointer}\
         button:focus-visible,a:focus-visible{outline:3px solid #005fcc;outline-offset:2px}\
         </style></head><body><main><h1>Contract origins</h1>",
    );
    html.push_str(
        "<p>These are the locally verified contract bundles and the app access this node remembers. \
         Public rendering needs no permission; a privileged app session needs a launch ticket issued \
         by the trusted local launcher.</p>",
    );
    html.push_str(&format!(
        "<p>Pending launch tickets (node-wide): <strong>{}</strong>. \
         Remembered grants (node-wide): <strong>{}</strong>.</p>",
        security.tickets.len(),
        security.grants.len(),
    ));

    if snapshots.is_empty() {
        html.push_str("<p>No verified contract bundles are recorded yet.</p>");
    } else {
        html.push_str(
            "<form method=\"post\" action=\"/permission/contract-origins/revoke\">\
             <input type=\"hidden\" name=\"nonce\" value=\"",
        );
        html.push_str(&nonce);
        html.push_str(
            "\"><input type=\"hidden\" name=\"all\" value=\"yes\">\
             <button type=\"submit\">Revoke all app access</button></form>",
        );
    }

    for snapshot in snapshots {
        let app = snapshot.contract.encode();
        let app_html = html_escape(&app);
        let digest_hex = snapshot.digest.to_hex();
        let digest_short: String = digest_hex.chars().take(16).collect();
        let digest_html = html_escape(&digest_short);
        let sessions = security
            .sessions
            .active_count_for_app(profile, &snapshot.contract);
        let pending = security
            .sessions
            .pending_count_for_app(profile, &snapshot.contract);
        let epoch = security.grants.epoch(profile, &snapshot.contract);
        let grants = security.grants.records_for_app(profile, &snapshot.contract);

        html.push_str("<section class=\"app\"><h2>App <code>");
        html.push_str(&app_html);
        html.push_str("</code></h2><p>Revision digest: <code>");
        html.push_str(&digest_html);
        html.push_str("</code> (short)</p><p>Manifest: ");

        match &snapshot.manifest {
            ParsedManifest::Valid(manifest) => {
                if manifest.is_public_only() {
                    html.push_str("valid, public rendering only (no privileged scopes requested).");
                } else {
                    html.push_str("valid. Requested scopes:<ul>");
                    for entry in manifest.entries() {
                        // `reason` is escaped and truncated by the manifest
                        // parser via `sanitize_display`; do not double-escape.
                        html.push_str("<li><code>");
                        html.push_str(&html_escape(entry.scope.as_manifest_op()));
                        html.push_str("</code> on <code>");
                        html.push_str(&html_escape(&entry.target.encode()));
                        html.push_str("</code>");
                        if let Some(reason) = &entry.reason {
                            html.push_str(" &mdash; ");
                            html.push_str(reason);
                        }
                        html.push_str("</li>");
                    }
                    html.push_str("</ul>");
                }
            }
            ParsedManifest::Absent => {
                html.push_str("absent. Public rendering only; privileged launch is disabled.");
            }
            ParsedManifest::Malformed(err) => {
                html.push_str("malformed. Privileged launch is disabled. Diagnostic: <code>");
                html.push_str(&super::contract_security::sanitize_display(
                    &err.to_string(),
                    240,
                ));
                html.push_str("</code>");
            }
        }

        html.push_str(&format!(
            "</p><p>Active sessions: <strong>{sessions}</strong>. \
             Pending upgrades: <strong>{pending}</strong>. \
             Grant epoch: <strong>{epoch}</strong>.</p><p>Remembered grants: <strong>{}</strong>",
            grants.len()
        ));
        if !grants.is_empty() {
            html.push_str("<ul>");
            for record in &grants {
                let decision = match record.decision {
                    GrantDecision::Allow => "Allowed",
                    GrantDecision::Deny => "Denied",
                };
                html.push_str("<li>");
                html.push_str(decision);
                html.push_str(" <code>");
                html.push_str(&html_escape(record.operation.as_manifest_op()));
                html.push_str("</code> on <code>");
                html.push_str(&html_escape(&record.canonical_resource));
                html.push_str(&format!("</code> (generation {})</li>", record.generation));
            }
            html.push_str("</ul>");
        } else {
            html.push_str(" (none remembered for this revision)");
        }
        html.push_str("</p>");

        html.push_str(
            "<form method=\"post\" action=\"/permission/contract-origins/revoke\">\
             <input type=\"hidden\" name=\"nonce\" value=\"",
        );
        html.push_str(&nonce);
        html.push_str("\"><input type=\"hidden\" name=\"app\" value=\"");
        html.push_str(&app_html);
        html.push_str("\"><button type=\"submit\" aria-label=\"Revoke access for app ");
        html.push_str(&html_escape(&digest_short));
        html.push_str("\">Revoke app access</button></form>");

        html.push_str(
            "<form method=\"post\" action=\"/permission/contract-origins/clear-data\">\
             <input type=\"hidden\" name=\"nonce\" value=\"",
        );
        html.push_str(&nonce);
        html.push_str("\"><input type=\"hidden\" name=\"app\" value=\"");
        html.push_str(&app_html);
        html.push_str(
            "\"><button type=\"submit\" aria-label=\"Revoke access and review browser data cleanup for app ",
        );
        html.push_str(&html_escape(&digest_short));
        html.push_str("\">Erase app browser data</button></form>");
        html.push_str("</section>");
    }

    html.push_str(&render_managed_browser_section(managed));

    html.push_str(
        "<section><h2>Access and browser data</h2>\
         <p><strong>Revoke app access</strong> changes node decisions immediately and closes node sessions \
         and tickets, but it does <strong>not</strong> erase data stored by the browser under the \
         contract's own origin (<code>http://&lt;app-id&gt;.localhost:&lt;port&gt;</code>).</p>\
         <p><strong>Erase app browser data</strong> first revokes the app's node access, then opens a \
         node-owned confirmation page with a single-use reset form for that contract origin. Submitting \
         that form explicitly on the contract-origin page sends <code>Clear-Site-Data: \"storage\", \
         \"cache\"</code> for that app only (never a wildcard and never cookies). The node cannot prove \
         the browser applied it, and a previously installed service worker or already-open page can \
         interfere, so cleanup stays pending until the browser applies it. Close all of that app's tabs \
         and use your browser's site-data settings for the contract origin if you need certainty.\
         </p><p>A new bundle revision shares the same hostname, so data stored there can persist across \
         revisions until it is cleared in the browser or a fresh browser profile is used. Other contract \
         apps use separate origins and are unaffected.</p></section>",
    );
    html.push_str("</main></body></html>");
    html
}

fn render_managed_browser_section(status: &ManagedStatusView) -> String {
    let mut out = String::from("<section><h2>Managed browser mode</h2>");
    if status.available {
        out.push_str(
            "<p><strong>Managed browser mode: available.</strong> Linux pilot prerequisites \
             (unshare, user/network namespaces, managed supervisor and browser binaries) are \
             present. No managed browser is active until a trusted local launcher explicitly \
             starts one.</p>",
        );
    } else {
        out.push_str("<p><strong>Managed browser mode: unavailable.</strong> Reason: <code>");
        out.push_str(&html_escape(
            status.reason.as_deref().unwrap_or("prerequisites not met"),
        ));
        out.push_str("</code></p>");
    }
    out.push_str(
        "<p><strong>Ordinary browser mode</strong> is the node's normal browser view. It does \
         <strong>not</strong> provide OS-level network confinement; the browser-only guarantee \
         treats a process controlling the browser or the user's OS as outside its scope. \
         <strong>Managed browser mode</strong> runs a per-app browser process tree in a Linux \
         user+network namespace with a loopback-only proxy, inherited app-bound IPC and a \
         dedicated profile removed on revoke/drop by default.</p>",
    );
    out.push_str(
        "<p>Managed mode is never enabled silently, and a managed launch is refused when \
         managed mode is unavailable; the node never falls back to ordinary mode. This page does \
         not start a browser. Launching managed mode requires trusted local launcher/CLI \
         integration (see <code>docs/managed-browser.md</code>).</p>",
    );
    if status.available {
        out.push_str(
            "<p><button type=\"button\" disabled>Managed launch is started by the trusted local \
             launcher, not this page</button></p>",
        );
    } else {
        out.push_str(
            "<p><button type=\"button\" disabled>Managed launch refused (unavailable)</button></p>",
        );
    }
    out.push_str("</section>");
    out
}

async fn permission_revoke(
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    security: Option<Extension<Arc<SecurityCore>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(refusal) = local_gate(connect_info.as_ref(), &headers) {
        return refusal;
    }
    if !origin_is_this_node(&headers) {
        return html_refuse(StatusCode::FORBIDDEN, "origin mismatch");
    }
    if !is_form_content_type(&headers) {
        return html_refuse(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected a form submission",
        );
    }
    let Some(fields) = parse_form(&body) else {
        return html_refuse(StatusCode::BAD_REQUEST, "invalid form");
    };
    let Some(nonce) = fields.get("nonce") else {
        return html_refuse(StatusCode::FORBIDDEN, "missing form token");
    };
    if !consume_nonce(nonce) {
        return html_refuse(
            StatusCode::FORBIDDEN,
            "invalid or expired form token; reload the page and try again",
        );
    }
    let Some(Extension(security)) = security else {
        return html_refuse(StatusCode::SERVICE_UNAVAILABLE, "node is not ready");
    };
    let profile = local_profile_id();
    let summary = if fields.contains_key("all") {
        let report = security.revoke_profile(&profile);
        format!(
            "Revocation applied to all remembered apps. Active sessions invalidated: {}. \
             Unused launch tickets invalidated: {}. Remembered grants removed: {}.",
            report.sessions.len(),
            report.tickets.len(),
            report.affected_grants.len()
        )
    } else {
        let Some(app) = fields.get("app").and_then(|raw| parse_app(raw)) else {
            return html_refuse(StatusCode::BAD_REQUEST, "invalid app");
        };
        let report = security.revoke_app(&profile, &app);
        format!(
            "Revocation applied. Active sessions invalidated: {}. \
             Unused launch tickets invalidated: {}. Remembered grants removed: {}. \
             New grant epoch: {}.",
            report.sessions.len(),
            report.tickets.len(),
            report.affected_grants.len(),
            report.epoch
        )
    };
    html_response(
        StatusCode::OK,
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <title>Freenet Permission Center</title><style>\
             button:focus-visible,a:focus-visible{{outline:3px solid #005fcc;outline-offset:2px}}\
             </style></head><body><main><h1>Revocation processed</h1>\
             <p>{}</p><p>Revocation takes effect for new operations; data already sent or committed \
             cannot be recalled.</p><p><a href=\"/permission/contract-origins\">Back to contract origins</a></p>\
             </main></body></html>",
            html_escape(&summary)
        ),
    )
}

async fn permission_clear_data(
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    security: Option<Extension<Arc<SecurityCore>>>,
    registry: Option<Extension<Arc<RevisionRegistry>>>,
    reset_tokens: Option<Extension<Arc<ResetTokenStore>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(refusal) = local_gate(connect_info.as_ref(), &headers) {
        return refusal;
    }
    let Some(node_origin) = node_origin_header(&headers) else {
        return html_refuse(StatusCode::FORBIDDEN, "origin mismatch");
    };
    if !is_form_content_type(&headers) {
        return html_refuse(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected a form submission",
        );
    }
    let Some(fields) = parse_form(&body) else {
        return html_refuse(StatusCode::BAD_REQUEST, "invalid form");
    };
    let Some(nonce) = fields.get("nonce") else {
        return html_refuse(StatusCode::FORBIDDEN, "missing form token");
    };
    if !consume_nonce(nonce) {
        return html_refuse(
            StatusCode::FORBIDDEN,
            "invalid or expired form token; reload the page and try again",
        );
    }
    let Some(app) = fields.get("app").and_then(|raw| parse_app(raw)) else {
        return html_refuse(StatusCode::BAD_REQUEST, "invalid app");
    };
    let Some(Extension(security)) = security else {
        return html_refuse(StatusCode::SERVICE_UNAVAILABLE, "node is not ready");
    };
    let Some(Extension(reset_tokens)) = reset_tokens else {
        return html_refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "browser data cleanup is not ready",
        );
    };
    // Erase app data revokes node access first; browser cleanup is a separate
    // explicit step on the contract origin.
    let report = security.revoke_app(&local_profile_id(), &app);
    let revision = registry.and_then(|Extension(registry)| registry.current_digest(&app));
    let token = match reset_tokens.mint_with_revision(&app, &node_origin, revision, Instant::now())
    {
        Ok(token) => token,
        Err(_) => {
            return html_refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not prepare browser data cleanup; try again",
            );
        }
    };
    let port = loopback_host_port(&headers).unwrap_or(80);
    let contract_origin = ValidatedOrigin::for_contract(&app, port).canonical_form();
    let action = format!("{contract_origin}/__freenet/reset");
    let app_html = html_escape(&app.encode());
    let origin_html = html_escape(&contract_origin);
    let action_html = html_escape(&action);
    let token_html = html_escape(token.expose());
    let digest_short: String = revision
        .map(|d| d.to_hex().chars().take(16).collect())
        .unwrap_or_else(|| "unknown".to_string());
    let digest_html = html_escape(&digest_short);
    html_response_with_form_action(
        StatusCode::OK,
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <title>Freenet browser data cleanup</title><style>\
             body{{font-family:system-ui,sans-serif;max-width:64rem;margin:2rem auto;padding:0 1rem;line-height:1.5}}\
             code{{word-break:break-all}}\
             button{{font:inherit;padding:.4rem .8rem;cursor:pointer}}\
             button:focus-visible,a:focus-visible{{outline:3px solid #005fcc;outline-offset:2px}}\
             </style></head><body><main><h1>Erase app browser data</h1>\
             <p>App: <code>{app_html}</code><br>Contract origin: <code>{origin_html}</code><br>\
             Revision digest: <code>{digest_html}</code> (short)</p>\
             <p><strong>Node access was revoked first: active sessions invalidated {}, unused launch \
             tickets invalidated {}, remembered grants removed {}, new grant epoch {}.</strong></p>\
             <p><strong>Status: cleanup pending manual action. Nothing in the browser has been deleted \
             yet.</strong> The node cannot clear browser data from its own origin. To continue, click \
             the explicit button below. It submits a single-use reset form to the contract's own \
             origin ({origin_html}); the node never submits it automatically and this page runs no \
             scripts.</p>\
             <form method=\"post\" action=\"{action_html}\">\
             <input type=\"hidden\" name=\"token\" value=\"{token_html}\">\
             <button type=\"submit\" aria-label=\"Clear browser data for app {digest_html}\">\
             Clear browser data for this app</button></form>\
             <p>A response with <code>Clear-Site-Data: \"storage\", \"cache\"</code> asks the browser to \
             clear that app origin's storage and cache, never a wildcard and never cookies. The node \
             cannot prove deletion, and a previously installed service worker or an already-open page \
             can interfere. Close every open tab of this app and check your browser's site-data \
             settings for certainty. Other contract apps use separate origins and are unaffected. Data \
             stored under the shared contract hostname can persist across bundle revisions until \
             cleared.</p>\
             <p><a href=\"/permission/contract-origins\">Back to contract origins</a></p>\
             </main></body></html>",
            report.sessions.len(),
            report.tickets.len(),
            report.affected_grants.len(),
            report.epoch
        ),
        &contract_origin,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::contract_security::{BundleDigest, GrantRecord, ManifestError, Scope};
    use axum::body::Body;
    use axum::http::Request;
    use std::net::{IpAddr, Ipv4Addr};
    use tower::ServiceExt;

    const HOST: &str = "127.0.0.1:7509";
    const SELF_ORIGIN: &str = "http://127.0.0.1:7509";

    fn app_id() -> ContractInstanceId {
        ContractInstanceId::new([7u8; 32])
    }

    fn digest() -> BundleDigest {
        BundleDigest::new([9u8; 32])
    }

    fn valid_manifest(app: &ContractInstanceId) -> ParsedManifest {
        ParsedManifest::from_optional_bytes(
            Some(
                br#"{"version":1,"requests":[
                    {"op":"contract.read","target":"self","reason":"Read the app <script>alert(1)</script>"}
                ]}"#,
            ),
            app,
        )
    }

    fn loopback() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000)
    }

    fn router_with(
        security: Arc<SecurityCore>,
        registry: Arc<RevisionRegistry>,
        peer: SocketAddr,
        hosted: bool,
    ) -> Router {
        router_with_reset(
            security,
            registry,
            peer,
            hosted,
            Some(Arc::new(ResetTokenStore::new())),
        )
    }

    fn router_with_reset(
        security: Arc<SecurityCore>,
        registry: Arc<RevisionRegistry>,
        peer: SocketAddr,
        hosted: bool,
        reset_tokens: Option<Arc<ResetTokenStore>>,
    ) -> Router {
        let router = routes()
            .layer(Extension(security))
            .layer(Extension(registry))
            .layer(Extension(ConnectInfo(peer)))
            .layer(Extension(HostedMode(hosted)));
        match reset_tokens {
            Some(store) => router.layer(Extension(store)),
            None => router,
        }
    }

    fn build_router(security: Arc<SecurityCore>, registry: Arc<RevisionRegistry>) -> Router {
        router_with(security, registry, loopback(), false)
    }

    fn populated() -> (Arc<SecurityCore>, Arc<RevisionRegistry>) {
        let security = Arc::new(SecurityCore::new());
        let registry = Arc::new(RevisionRegistry::new());
        registry.record(app_id(), digest(), valid_manifest(&app_id()));
        (security, registry)
    }

    fn ticket_req() -> Request<Body> {
        Request::post("/v1/contract-security/tickets")
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "app": app_id().encode() }).to_string(),
            ))
            .unwrap()
    }

    async fn send(router: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    fn form_req(path: &str, body: String, origin: Option<&str>) -> Request<Body> {
        let mut builder = Request::post(path)
            .header("host", HOST)
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(origin) = origin {
            builder = builder.header("origin", origin);
        }
        builder.body(Body::from(body)).unwrap()
    }

    #[tokio::test]
    async fn ticket_gate_rejects_browser_origin_and_non_json() {
        let (security, registry) = populated();
        let router = build_router(security, registry);

        let with_origin = Request::post("/v1/contract-security/tickets")
            .header("host", HOST)
            .header("origin", SELF_ORIGIN)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "app": app_id().encode() }).to_string(),
            ))
            .unwrap();
        assert_eq!(send(&router, with_origin).await.0, StatusCode::FORBIDDEN);

        let with_fetch = Request::post("/v1/contract-security/tickets")
            .header("host", HOST)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "app": app_id().encode() }).to_string(),
            ))
            .unwrap();
        assert_eq!(send(&router, with_fetch).await.0, StatusCode::FORBIDDEN);

        let non_json = Request::post("/v1/contract-security/tickets")
            .header("host", HOST)
            .header("content-type", "text/plain")
            .body(Body::from(
                serde_json::json!({ "app": app_id().encode() }).to_string(),
            ))
            .unwrap();
        assert_eq!(
            send(&router, non_json).await.0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        let forwarded = Request::post("/v1/contract-security/tickets")
            .header("host", HOST)
            .header("x-forwarded-for", "127.0.0.1")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "app": app_id().encode() }).to_string(),
            ))
            .unwrap();
        assert_eq!(send(&router, forwarded).await.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn ticket_gate_rejects_non_loopback_and_hosted() {
        let (security, registry) = populated();
        let lan = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), 40000);
        let lan_router = router_with(security.clone(), registry.clone(), lan, false);
        assert_eq!(
            send(&lan_router, ticket_req()).await.0,
            StatusCode::FORBIDDEN
        );

        let hosted_router = router_with(security, registry, loopback(), true);
        assert_eq!(
            send(&hosted_router, ticket_req()).await.0,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn ticket_requires_valid_manifest_and_returns_expected_shape() {
        let (security, registry) = populated();
        let router = build_router(security.clone(), registry.clone());

        let (status, headers, body) = send(&router, ticket_req()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["app"], app_id().encode());
        assert_eq!(json["revision"], digest().to_hex());
        assert_eq!(json["expires_in_secs"], 30);
        let ticket = json["ticket"].as_str().unwrap();
        assert_eq!(ticket.len(), 43);

        // The issued ticket binds to the local profile, app, revision, origin
        // port from Host, epoch and WS audience.
        let expected = Principal::new(
            local_profile_id(),
            app_id(),
            digest(),
            ValidatedOrigin::for_contract(&app_id(), 7509),
            0,
        );
        let session = security
            .exchange_ticket(ticket, &expected, WS_TICKET_AUDIENCE, Instant::now())
            .expect("ticket exchanges for the bound principal");
        assert_eq!(session.principal(), &expected);

        // Absent and malformed manifests refuse privileged launch.
        let absent_registry = Arc::new(RevisionRegistry::new());
        absent_registry.record(
            app_id(),
            digest(),
            ParsedManifest::from_optional_bytes(None, &app_id()),
        );
        let absent_router = build_router(security.clone(), absent_registry);
        assert_eq!(
            send(&absent_router, ticket_req()).await.0,
            StatusCode::FORBIDDEN
        );

        let malformed_registry = Arc::new(RevisionRegistry::new());
        malformed_registry.record(
            app_id(),
            digest(),
            ParsedManifest::from_optional_bytes(Some(b"{"), &app_id()),
        );
        let malformed_router = build_router(security.clone(), malformed_registry);
        assert_eq!(
            send(&malformed_router, ticket_req()).await.0,
            StatusCode::FORBIDDEN
        );

        // No verified revision recorded at all.
        let empty_router = build_router(security, Arc::new(RevisionRegistry::new()));
        assert_eq!(
            send(&empty_router, ticket_req()).await.0,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn native_revoke_bumps_epoch_and_invalidates_sessions_and_tickets() {
        let (security, registry) = populated();
        let router = build_router(security.clone(), registry);

        let (_, _, body) = send(&router, ticket_req()).await;
        let ticket = serde_json::from_str::<serde_json::Value>(&body).unwrap()["ticket"]
            .as_str()
            .unwrap()
            .to_string();

        let revoke = Request::post("/v1/contract-security/revoke")
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "app": app_id().encode() }).to_string(),
            ))
            .unwrap();
        let (status, _, body) = send(&router, revoke).await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["epoch"], 1);
        assert_eq!(json["tickets_invalidated"], 1);
        assert_eq!(json["sessions_invalidated"], 0);

        let expected = Principal::new(
            local_profile_id(),
            app_id(),
            digest(),
            ValidatedOrigin::for_contract(&app_id(), 7509),
            0,
        );
        assert!(
            security
                .exchange_ticket(&ticket, &expected, WS_TICKET_AUDIENCE, Instant::now())
                .is_err(),
            "revoked ticket must not exchange"
        );
    }

    #[tokio::test]
    async fn permission_center_lists_snapshot_and_escapes_untrusted_text() {
        let (security, registry) = populated();
        let now = Instant::now();
        security
            .grants
            .set_decision(GrantRecord::new(
                local_profile_id(),
                app_id(),
                digest(),
                Scope::ContractRead,
                "<img src=x onerror=alert(1)>",
                GrantDecision::Allow,
                now,
                None,
            ))
            .unwrap();
        let router = build_router(security.clone(), registry);

        let req = Request::get("/permission/contract-origins")
            .header("host", HOST)
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = send(&router, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            headers.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let csp = headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(csp.starts_with("default-src 'none';"));
        assert!(csp.contains("frame-ancestors 'none'"));

        assert!(body.contains(&app_id().encode()));
        assert!(body.contains(&digest().to_hex()[..16]));
        assert!(body.contains("contract.read"));
        assert!(body.contains("Read the app &lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!body.contains("<script>alert(1)</script>"));
        assert!(!body.contains("<img src=x onerror=alert(1)>"));
        assert!(body.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(body.contains("Clear-Site-Data"));
        assert!(body.contains("Erase app browser data"));
        assert!(body.contains("Revoke app access"));
        assert!(body.contains("Revoke all app access"));
        assert!(body.contains("Access and browser data"));
    }

    #[tokio::test]
    async fn permission_center_rejects_hosted_and_non_loopback() {
        let (security, registry) = populated();
        let req = || {
            Request::get("/permission/contract-origins")
                .header("host", HOST)
                .body(Body::empty())
                .unwrap()
        };
        let hosted = router_with(security.clone(), registry.clone(), loopback(), true);
        assert_eq!(send(&hosted, req()).await.0, StatusCode::FORBIDDEN);

        let lan = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 40000);
        let lan_router = router_with(security, registry, lan, false);
        assert_eq!(send(&lan_router, req()).await.0, StatusCode::FORBIDDEN);
    }

    fn extract_hidden_field(body: &str, name: &str) -> String {
        let marker = format!("name=\"{name}\" value=\"");
        let start = body.find(marker.as_str()).expect("hidden field") + marker.len();
        let end = body[start..].find('"').expect("field end") + start;
        body[start..end].to_string()
    }

    fn extract_nonce(body: &str) -> String {
        extract_hidden_field(body, "nonce")
    }

    #[tokio::test]
    async fn revoke_form_requires_exact_origin_valid_nonce_and_is_single_use() {
        let (security, registry) = populated();
        let router = build_router(security.clone(), registry);
        let now = Instant::now();
        security
            .grants
            .remember(
                local_profile_id(),
                app_id(),
                digest(),
                Scope::ContractRead,
                app_id().encode(),
                now,
                None,
            )
            .unwrap();

        let page = Request::get("/permission/contract-origins")
            .header("host", HOST)
            .body(Body::empty())
            .unwrap();
        let (_, _, body) = send(&router, page).await;
        let nonce = extract_nonce(&body);
        let form = format!("nonce={nonce}&app={}", app_id().encode());

        // Missing or mismatched Origin is refused before consuming the nonce.
        assert_eq!(
            send(
                &router,
                form_req("/permission/contract-origins/revoke", form.clone(), None)
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(
                &router,
                form_req(
                    "/permission/contract-origins/revoke",
                    form.clone(),
                    Some("http://127.0.0.1:9999")
                )
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // Wrong nonce refused.
        let bad = form_req(
            "/permission/contract-origins/revoke",
            format!("nonce=wrong&app={}", app_id().encode()),
            Some(SELF_ORIGIN),
        );
        assert_eq!(send(&router, bad).await.0, StatusCode::FORBIDDEN);

        // Valid submission revokes once.
        let ok = form_req(
            "/permission/contract-origins/revoke",
            form.clone(),
            Some(SELF_ORIGIN),
        );
        let (status, _, body) = send(&router, ok).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Revocation processed"));
        assert_eq!(security.grants.epoch(&local_profile_id(), &app_id()), 1);
        assert!(security.grants.is_empty());

        // Replaying the consumed nonce fails.
        let replay = form_req(
            "/permission/contract-origins/revoke",
            form,
            Some(SELF_ORIGIN),
        );
        assert_eq!(send(&router, replay).await.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn clear_data_revokes_first_and_mints_explicit_contract_origin_reset_form() {
        let (security, registry) = populated();
        security
            .grants
            .remember(
                local_profile_id(),
                app_id(),
                digest(),
                Scope::ContractRead,
                app_id().encode(),
                Instant::now(),
                None,
            )
            .unwrap();
        let router = build_router(security.clone(), registry);
        let page = Request::get("/permission/contract-origins")
            .header("host", HOST)
            .body(Body::empty())
            .unwrap();
        let (_, _, body) = send(&router, page).await;
        let nonce = extract_nonce(&body);
        let form = format!("nonce={nonce}&app={}", app_id().encode());
        let (status, headers, body) = send(
            &router,
            form_req(
                "/permission/contract-origins/clear-data",
                form,
                Some(SELF_ORIGIN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // The Clear-Site-Data header is sent only on the contract origin later,
        // never by the node-origin confirmation page.
        assert!(headers.get("clear-site-data").is_none());
        assert_eq!(
            headers.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        let csp = headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("form-action http://"));
        assert!(!csp.contains("script-src"));

        // Revoke happened first and bumped the epoch.
        assert_eq!(security.grants.epoch(&local_profile_id(), &app_id()), 1);
        assert!(security.grants.is_empty());

        let contract_origin = ValidatedOrigin::for_contract(&app_id(), 7509).canonical_form();
        let action = format!("{contract_origin}/__freenet/reset");
        let action_attr = format!("action=\"{action}\"");
        assert!(body.contains(action_attr.as_str()));
        assert!(body.contains("method=\"post\""));
        assert!(body.contains("pending manual action"));
        assert!(body.contains("Nothing in the browser has been deleted"));
        assert!(body.contains("node never submits it automatically"));
        assert!(body.contains(&app_id().encode()));
        assert!(!body.contains("<script"));
        let token = extract_hidden_field(&body, "token");
        assert_eq!(token.len(), 43);
        let token_field = format!("name=\"token\" value=\"{token}\"");
        assert!(body.contains(token_field.as_str()));
        assert!(body.contains("Clear browser data for this app"));
    }

    #[tokio::test]
    async fn clear_data_without_reset_store_returns_503() {
        let (security, registry) = populated();
        let router = router_with_reset(security, registry, loopback(), false, None);
        let page = Request::get("/permission/contract-origins")
            .header("host", HOST)
            .body(Body::empty())
            .unwrap();
        let (_, _, body) = send(&router, page).await;
        let nonce = extract_nonce(&body);
        let form = format!("nonce={nonce}&app={}", app_id().encode());
        let (status, _, _) = send(
            &router,
            form_req(
                "/permission/contract-origins/clear-data",
                form,
                Some(SELF_ORIGIN),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn managed_status_route_gate_and_honest_json() {
        let (security, registry) = populated();
        let router = build_router(security.clone(), registry.clone());
        let req = || {
            Request::get("/v1/contract-security/managed-status")
                .header("host", HOST)
                .body(Body::empty())
                .unwrap()
        };
        let (status, headers, body) = send(&router, req()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["mode"], "ordinary");
        assert_eq!(json["fallback_to_ordinary_allowed"], false);
        assert_eq!(json["profile_retention"], "delete_on_drop");
        assert_eq!(json["confinement"]["network_namespace"], false);
        assert_eq!(json["confinement"]["loopback_proxy_only"], false);
        assert_eq!(json["confinement"]["ipc_authenticated"], false);
        assert!(json["available"].is_boolean());
        assert_eq!(
            json["reason"].is_string(),
            !json["available"].as_bool().unwrap()
        );

        let lan = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)), 40000);
        let lan_router = router_with(security.clone(), registry.clone(), lan, false);
        assert_eq!(send(&lan_router, req()).await.0, StatusCode::FORBIDDEN);

        let hosted = router_with(security.clone(), registry.clone(), loopback(), true);
        assert_eq!(send(&hosted, req()).await.0, StatusCode::FORBIDDEN);

        let with_origin = Request::get("/v1/contract-security/managed-status")
            .header("host", HOST)
            .header("origin", SELF_ORIGIN)
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&router, with_origin).await.0, StatusCode::FORBIDDEN);

        let with_fetch = Request::get("/v1/contract-security/managed-status")
            .header("host", HOST)
            .header("sec-fetch-site", "same-origin")
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&router, with_fetch).await.0, StatusCode::FORBIDDEN);

        let forwarded = Request::get("/v1/contract-security/managed-status")
            .header("host", HOST)
            .header("x-forwarded-for", "127.0.0.1")
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&router, forwarded).await.0, StatusCode::FORBIDDEN);

        let wrong_host = Request::get("/v1/contract-security/managed-status")
            .header("host", "evil.example:7509")
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&router, wrong_host).await.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn managed_browser_panel_is_escaped_and_distinguishes_modes() {
        use crate::server::contract_security::managed_browser::{
            RetentionPolicy, SandboxStatus, managed_status_view_from_probe,
        };

        let unavailable = managed_status_view_from_probe(
            SandboxStatus::unavailable("blocked <script>alert(1)</script> & \"quoted\""),
            RetentionPolicy::Retain,
        );
        let html = render_managed_browser_section(&unavailable);
        assert!(html.contains("Managed browser mode"));
        assert!(html.contains("unavailable"));
        assert!(
            html.contains("blocked &lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;quoted&quot;")
        );
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("Ordinary browser mode"));
        assert!(html.contains("does <strong>not</strong> provide OS-level network confinement"));
        assert!(html.contains("never falls back to ordinary mode"));
        assert!(html.contains("Managed launch refused"));
        assert!(!html.contains("<form"));

        let available = managed_status_view_from_probe(
            SandboxStatus::available(),
            RetentionPolicy::DeleteOnDrop,
        );
        let html = render_managed_browser_section(&available);
        assert!(html.contains("available"));
        assert!(html.contains("No managed browser is active"));
        assert!(html.contains("never falls back to ordinary mode"));
        assert!(html.contains("trusted local launcher"));
        assert!(!html.contains("<form"));
    }

    #[test]
    fn malformed_manifest_diagnostic_is_escaped() {
        let err = ManifestError::MalformedEntry("<script>".into());
        let rendered = super::super::contract_security::sanitize_display(&err.to_string(), 240);
        assert!(!rendered.contains("<script>"));
        assert!(rendered.contains("&lt;script&gt;"));
    }

    #[tokio::test]
    async fn native_gate_rejects_origin_on_revoke_too() {
        let (security, registry) = populated();
        let router = build_router(security, registry);
        let req = Request::post("/v1/contract-security/revoke")
            .header("host", HOST)
            .header("origin", SELF_ORIGIN)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "app": app_id().encode() }).to_string(),
            ))
            .unwrap();
        assert_eq!(send(&router, req).await.0, StatusCode::FORBIDDEN);
    }

    fn two_scope_manifest(app: &ContractInstanceId) -> ParsedManifest {
        ParsedManifest::from_optional_bytes(
            Some(
                br#"{"version":1,"requests":[
                    {"op":"contract.read","target":"self"},
                    {"op":"contract.update","target":"self"}
                ]}"#,
            ),
            app,
        )
    }

    #[tokio::test]
    async fn ticket_issuance_fails_closed_when_grant_storage_is_unavailable() {
        let (security, registry) = populated();
        security.grants.set_available(false);
        let router = build_router(security.clone(), registry);
        assert_eq!(
            send(&router, ticket_req()).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(security.tickets.is_empty(), "no ticket may be minted");
    }

    #[tokio::test]
    async fn ticket_scopes_are_effective_scopes_and_denials_persist() {
        let security = Arc::new(SecurityCore::new());
        let registry = Arc::new(RevisionRegistry::new());
        registry.record(app_id(), digest(), two_scope_manifest(&app_id()));
        security
            .grants
            .deny(
                local_profile_id(),
                app_id(),
                digest(),
                Scope::ContractRead,
                app_id().encode(),
                Instant::now(),
                None,
            )
            .unwrap();
        let router = build_router(security.clone(), registry);

        let (status, _, body) = send(&router, ticket_req()).await;
        assert_eq!(status, StatusCode::OK);
        let ticket = serde_json::from_str::<serde_json::Value>(&body).unwrap()["ticket"]
            .as_str()
            .unwrap()
            .to_string();
        let expected = Principal::new(
            local_profile_id(),
            app_id(),
            digest(),
            ValidatedOrigin::for_contract(&app_id(), 7509),
            0,
        );
        let session = security
            .exchange_ticket(&ticket, &expected, WS_TICKET_AUDIENCE, Instant::now())
            .expect("ticket exchanges");
        let scopes = session.scopes();
        assert!(
            scopes
                .iter()
                .all(|grant| grant.scope != Scope::ContractRead)
        );
        assert!(
            scopes
                .iter()
                .any(|grant| grant.scope == Scope::ContractUpdate),
            "missing scope is remembered and included"
        );
        assert_eq!(
            security.grants.check_record(
                &local_profile_id(),
                &app_id(),
                digest(),
                Scope::ContractRead,
                &app_id().encode(),
                Instant::now(),
            ),
            GrantCheck::Deny,
            "explicit denial stays persisted"
        );
    }

    #[tokio::test]
    async fn missing_scope_is_remembered_then_ticket_is_issued() {
        let (security, registry) = populated();
        let router = build_router(security.clone(), registry);
        let (status, _, _) = send(&router, ticket_req()).await;
        assert_eq!(status, StatusCode::OK);
        let record = security
            .grants
            .records_for_app(&local_profile_id(), &app_id());
        assert_eq!(record.len(), 1);
        assert_eq!(record[0].operation, Scope::ContractRead);
        assert_eq!(record[0].decision, GrantDecision::Allow);
        assert!(
            security
                .grants
                .check_record(
                    &local_profile_id(),
                    &app_id(),
                    digest(),
                    Scope::ContractRead,
                    &app_id().encode(),
                    Instant::now(),
                )
                .is_allowed()
        );
    }

    #[tokio::test]
    async fn revoked_grant_requires_fresh_launch_with_new_epoch() {
        let (security, registry) = populated();
        let router = build_router(security.clone(), registry);

        let (_, _, body) = send(&router, ticket_req()).await;
        let old_ticket = serde_json::from_str::<serde_json::Value>(&body).unwrap()["ticket"]
            .as_str()
            .unwrap()
            .to_string();
        let old_expected = Principal::new(
            local_profile_id(),
            app_id(),
            digest(),
            ValidatedOrigin::for_contract(&app_id(), 7509),
            0,
        );

        let revoke = Request::post("/v1/contract-security/revoke")
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "app": app_id().encode() }).to_string(),
            ))
            .unwrap();
        assert_eq!(send(&router, revoke).await.0, StatusCode::OK);
        assert_eq!(security.grants.epoch(&local_profile_id(), &app_id()), 1);
        assert!(security.grants.is_empty());

        // The old captured ticket is invalid under the new epoch.
        let (_, _, body) = send(&router, ticket_req()).await;
        let fresh_ticket = serde_json::from_str::<serde_json::Value>(&body).unwrap()["ticket"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            security
                .exchange_ticket(
                    &old_ticket,
                    &old_expected,
                    WS_TICKET_AUDIENCE,
                    Instant::now()
                )
                .is_err()
        );
        // A fresh launch re-approves under the current epoch only.
        assert!(
            security
                .exchange_ticket(
                    &fresh_ticket,
                    &old_expected,
                    WS_TICKET_AUDIENCE,
                    Instant::now()
                )
                .is_err()
        );
        let new_expected = Principal::new(
            local_profile_id(),
            app_id(),
            digest(),
            ValidatedOrigin::for_contract(&app_id(), 7509),
            1,
        );
        let session = security
            .exchange_ticket(
                &fresh_ticket,
                &new_expected,
                WS_TICKET_AUDIENCE,
                Instant::now(),
            )
            .expect("fresh ticket exchanges under new epoch");
        assert_eq!(session.principal().epoch(), 1);
    }
}
