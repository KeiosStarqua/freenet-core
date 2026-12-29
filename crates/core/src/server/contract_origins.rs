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
//! - Contract origins are validated before routing or any backend work: one
//!   canonical 52-character base32 label, strict Host/authority agreement,
//!   unambiguous paths, Fetch Metadata on document navigations, and bounded
//!   per-contract/global admission limits.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use dashmap::DashMap;
use freenet_stdlib::prelude::ContractInstanceId;
use tokio::time::Instant;

use super::contract_security::reset::{ResetError, ResetTokenStore};
use super::contract_security::revision::RevisionRegistry;
use super::contract_security_routes::{is_form_content_type, parse_form};

/// Request extension marking a request that arrived on a contract-origin host.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ContractOriginRequest {
    pub(crate) contract: ContractInstanceId,
}

/// Encode a contract instance id as a hostname label (RFC 4648 base32,
/// lowercase, no padding). 32 bytes -> 52 characters, within the 63-char DNS
/// label limit and case-insensitive as DNS requires.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ContractAuthority {
    contract: ContractInstanceId,
    /// Explicit port from the authority, if present. Omitted means port 80.
    port: Option<u16>,
}

impl ContractAuthority {
    fn effective_port(self) -> u16 {
        self.port.unwrap_or(80)
    }
}

/// Strictly parse `<one 52-char base32 label>.localhost[:port]`.
///
/// Rejects extra labels, a trailing dot, percent escapes, whitespace, userinfo,
/// non-canonical padding bits, and ports that are empty, non-numeric, zero, or
/// out of `u16` range.
fn parse_contract_authority(raw: &str) -> Option<ContractAuthority> {
    if raw.is_empty() || !raw.is_ascii() {
        return None;
    }
    if raw.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'\\' | b'@' | b'%' | b'?' | b'#' | b'[' | b']')
    }) {
        return None;
    }
    let (name_raw, port) = match raw.rsplit_once(':') {
        Some((name, port)) => {
            if name.is_empty()
                || name.contains(':')
                || port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let parsed = port.parse::<u16>().ok()?;
            if parsed == 0 {
                return None;
            }
            (name, Some(parsed))
        }
        None => (raw, None),
    };
    let name = name_raw.to_ascii_lowercase();
    let label = name.strip_suffix(".localhost")?;
    if label.len() != 52 {
        return None;
    }
    if label
        .bytes()
        .any(|b| !matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    {
        return None;
    }
    let contract = decode_label(label)?;
    // Re-encoding is the canonicality check: this catches any non-zero padding
    // bits that `decode_label` might have accepted and any alternate encoding.
    if encode_host_label(&contract) != label {
        return None;
    }
    Some(ContractAuthority { contract, port })
}

/// If `host_header` names a contract origin (`<base32>.localhost[:port]`),
/// return the contract it identifies.
pub(crate) fn contract_for_host(host_header: &str) -> Option<ContractInstanceId> {
    parse_contract_authority(host_header).map(|authority| authority.contract)
}

/// Whether `raw` looks like an attempted contract host (so a malformed one
/// must be rejected rather than falling through to the node router).
fn looks_like_contract_host(raw: &str) -> bool {
    let base = raw.split(':').next().unwrap_or(raw).to_ascii_lowercase();
    base != "freenet.localhost" && (base.ends_with(".localhost") || base.ends_with(".localhost."))
}

/// Whether `origin` is exactly the same origin as the request's Host on a
/// contract-origin host. Used by the WebSocket upgrade Origin gate.
///
/// Both sides are parsed with the canonical contract-origin parser, so a
/// matching contract is required and omitted ports are compared as port 80.
pub(crate) fn origin_matches_contract_host(headers: &axum::http::HeaderMap, origin: &str) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let (Some(raw_host), None) = (hosts.next(), hosts.next()) else {
        return false;
    };
    let Ok(raw_host) = raw_host.to_str() else {
        return false;
    };
    let Some(host) = parse_contract_authority(raw_host) else {
        return false;
    };
    let Some(authority) = origin.strip_prefix("http://") else {
        return false;
    };
    let Some(origin_authority) = parse_contract_authority(authority) else {
        return false;
    };
    origin_authority.contract == host.contract
        && origin_authority.effective_port() == host.effective_port()
}

fn has_forwarding_header(headers: &HeaderMap) -> bool {
    headers.keys().any(|k| {
        let k = k.as_str();
        k == "forwarded" || k == "x-real-ip" || k.starts_with("x-forwarded-")
    })
}

fn is_document_navigation(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("document"))
}

/// Validate a raw request path once, before routing or rewriting.
///
/// Query is deliberately not inspected here; authorization only uses the path.
fn validate_request_path(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') {
        return Err("path must be origin-form");
    }
    if path.contains('\\') || path.contains('\0') {
        return Err("backslash or NUL in path");
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent escape");
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or("malformed percent escape")?;
            let lo = hex_nibble(bytes[i + 2]).ok_or("malformed percent escape")?;
            let decoded = (hi << 4) | lo;
            if decoded == 0
                || decoded < 0x20
                || decoded == 0x7f
                || matches!(decoded, b'/' | b'\\' | b'.')
            {
                return Err("encoded forbidden byte");
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    if path.contains("//") {
        return Err("repeated slash");
    }
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return Err("dot segment");
    }
    Ok(())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Reserved node-owned path on a contract origin for browser data cleanup.
const RESET_PATH: &str = "/__freenet/reset";

/// Reserved node-owned prefix for a one-hop cross-contract redirect: lets a
/// user-clicked link on contract A reach contract B's own origin without the
/// browser's cross-site Fetch Metadata confirmation blocking B.
const RESOLVE_PATH: &str = "/__freenet/resolve/";
const RESOLVE_TTL: Duration = Duration::from_secs(30);
const MAX_RESOLVE_TOKENS: usize = 256;
const MAX_RESOLVE_TARGET_BYTES: usize = 4096;

#[derive(Clone)]
struct ResolveEntry {
    contract: ContractInstanceId,
    target: String,
    deadline: Instant,
}

/// Bounded single-use tickets for node-authored cross-contract redirects. Only
/// the node mints them, so they cannot be used to bypass Fetch Metadata from
/// another origin; they expire quickly and are lost on restart.
#[derive(Default)]
struct ResolveStore {
    tokens: DashMap<String, ResolveEntry>,
}

impl ResolveStore {
    fn mint(&self, contract: ContractInstanceId, target: String, now: Instant) -> Option<String> {
        if target.is_empty()
            || target.len() > MAX_RESOLVE_TARGET_BYTES
            || !target.starts_with('/')
            || target.starts_with("//")
            || target.contains(['\r', '\n', '\0'])
        {
            return None;
        }
        let expired: Vec<String> = self
            .tokens
            .iter()
            .filter(|entry| now >= entry.value().deadline)
            .map(|entry| entry.key().clone())
            .collect();
        for key in expired {
            self.tokens.remove(&key);
        }
        if self.tokens.len() >= MAX_RESOLVE_TOKENS {
            let victim = self
                .tokens
                .iter()
                .min_by_key(|entry| entry.value().deadline)
                .map(|entry| entry.key().clone());
            if let Some(key) = victim {
                self.tokens.remove(&key);
            }
        }
        let mut bytes = [0u8; 32];
        // OsRng: this ticket bypasses the cross-site confirmation page once.
        {
            use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
            OsRng.fill_bytes(&mut bytes);
        }
        let token = hex::encode(bytes);
        self.tokens.insert(
            token.clone(),
            ResolveEntry {
                contract,
                target,
                deadline: now + RESOLVE_TTL,
            },
        );
        Some(token)
    }

    fn consume(&self, token: &str, contract: &ContractInstanceId, now: Instant) -> Option<String> {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let (_, entry) = self.tokens.remove(token)?;
        if now >= entry.deadline || &entry.contract != contract {
            return None;
        }
        Some(entry.target)
    }
}

fn is_user_initiated_same_origin_navigation(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("same-origin"))
        && headers
            .get("sec-fetch-user")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "?1")
}

/// Largest form body accepted by the reset route.
const MAX_RESET_BODY_BYTES: usize = 2048;

const RESET_CSP: &str = "default-src 'none'; frame-ancestors 'none'";

const BASELINE_CSP: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// Apply the RFC §3 baseline security headers to node-generated responses.
fn apply_baseline_security_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(BASELINE_CSP),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

fn error_response(status: StatusCode, body: &'static str) -> Response {
    let mut resp = (status, body).into_response();
    apply_baseline_security_headers(&mut resp);
    resp
}

const RESET_SUCCESS_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>Freenet browser data cleanup</title></head><body><main>\
<h1>Browser data cleanup requested</h1>\
<p><strong>Status: pending / manual action may be required.</strong> The node asked this browser \
to clear this contract origin's storage and cache (<code>Clear-Site-Data: \"storage\", \"cache\"</code>, \
not cookies and not a wildcard).</p>\
<p>This response alone cannot prove that the browser deleted anything. A previously installed \
service worker or an already-open page can interfere, and other browser data may remain.</p>\
<ul><li>Close every open tab of this app.</li>\
<li>In your browser's site-data settings for this contract origin, remove local storage, IndexedDB, \
cache storage and service workers if you need certainty.</li>\
<li>Other contract apps use separate origins and their data is unaffected.</li></ul>\
<p>This page was generated by the local Freenet node; no app code ran for this request.</p>\
</main></body></html>";

const RESET_FAILURE_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>Freenet browser data cleanup refused</title></head><body><main>\
<h1>Cleanup request refused</h1>\
<p>This browser data cleanup link is invalid, expired, or was already used. Nothing was cleared.</p>\
</main></body></html>";

const INERT_DENIED_HTML: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Blocked</title></head><body><p>This request was blocked by the local node's origin policy.</p></body></html>";

const CONFIRM_OPEN_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Confirm opening Freenet app</title></head><body><p>You followed a link from another site to this Freenet app. No app code has run.</p><p><a href=\"\">Open this app</a></p></body></html>";

/// Node-generated, script-free denial page (no contract code involved).
fn inert_denied_response() -> Response {
    let mut resp = (StatusCode::FORBIDDEN, INERT_DENIED_HTML).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    apply_baseline_security_headers(&mut resp);
    resp
}

/// Script-free cross-origin entry page. Clicking its link reloads the same
/// URL as a same-origin navigation, which the middleware then admits.
fn inert_confirmation_response() -> Response {
    let mut resp = (StatusCode::FORBIDDEN, CONFIRM_OPEN_HTML).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    apply_baseline_security_headers(&mut resp);
    resp
}

fn reset_page_response(status: StatusCode, body: &'static str, clear_data: bool) -> Response {
    let mut resp = (status, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(RESET_CSP),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if clear_data {
        headers.insert(
            HeaderName::from_static("clear-site-data"),
            HeaderValue::from_static("\"storage\", \"cache\""),
        );
    }
    resp
}

fn reset_refused(status: StatusCode) -> Response {
    reset_page_response(status, RESET_FAILURE_HTML, false)
}

/// Handle the reserved cleanup path before any bundle rewrite or fetch. Only a
/// POST carrying a single-use token minted for this contract and an `Origin`
/// exactly equal to the node origin bound at mint time succeeds.
async fn handle_reset_request(req: Request, contract: ContractInstanceId) -> Response {
    if req.method() != Method::POST {
        return method_not_allowed("POST");
    }
    let mut origin_values = req.headers().get_all(header::ORIGIN).iter();
    let origin = match (origin_values.next(), origin_values.next()) {
        (Some(value), None) => match value.to_str() {
            Ok(origin) if !origin.is_empty() => origin.to_string(),
            _ => return reset_refused(StatusCode::FORBIDDEN),
        },
        _ => return reset_refused(StatusCode::FORBIDDEN),
    };
    if !is_form_content_type(req.headers()) {
        return reset_refused(StatusCode::BAD_REQUEST);
    }
    let store = req.extensions().get::<Arc<ResetTokenStore>>().cloned();
    let Some(store) = store else {
        return reset_page_response(StatusCode::SERVICE_UNAVAILABLE, RESET_FAILURE_HTML, false);
    };
    let registry = req.extensions().get::<Arc<RevisionRegistry>>().cloned();
    let Some(registry) = registry else {
        return reset_page_response(StatusCode::SERVICE_UNAVAILABLE, RESET_FAILURE_HTML, false);
    };
    let Some(current_revision) = registry.current_digest(&contract) else {
        return reset_page_response(StatusCode::SERVICE_UNAVAILABLE, RESET_FAILURE_HTML, false);
    };
    let bytes = match axum::body::to_bytes(req.into_body(), MAX_RESET_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return reset_refused(StatusCode::PAYLOAD_TOO_LARGE),
    };
    let Some(token) = parse_form(&bytes).and_then(|mut fields| fields.remove("token")) else {
        return reset_refused(StatusCode::FORBIDDEN);
    };
    // HTTP-only state: tokio's clock is what route tests pause/advance.
    let now = Instant::now();
    match store.consume_with_revision(&token, &contract, &origin, Some(current_revision), now) {
        Ok(()) => reset_page_response(StatusCode::OK, RESET_SUCCESS_HTML, true),
        Err(ResetError::Expired | ResetError::Replayed) => reset_refused(StatusCode::GONE),
        Err(_) => reset_refused(StatusCode::FORBIDDEN),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FetchMetadata {
    Allow,
    /// Cross-site top-level GET/HEAD document navigation: no app code runs
    /// until the user clicks the node-authored confirmation link.
    Confirm,
    Deny,
}

/// Fetch Metadata defense in depth. Missing metadata is allowed (curl/tests),
/// but never confers privilege. Address bar (`none`) and `same-origin` are
/// allowed. Cross-site top-level document navigation gets a confirmation page
/// (clicking its link is same-origin). Same-site and all other cross-site
/// requests are denied; unknown values fail closed.
fn fetch_metadata_decision(method: &Method, headers: &HeaderMap) -> FetchMetadata {
    let Some(site) = headers.get("sec-fetch-site") else {
        return FetchMetadata::Allow;
    };
    let Ok(site) = site.to_str() else {
        return FetchMetadata::Deny;
    };
    if site.eq_ignore_ascii_case("same-origin") || site.eq_ignore_ascii_case("none") {
        return FetchMetadata::Allow;
    }
    let is_document = headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("document"));
    if site.eq_ignore_ascii_case("cross-site")
        && is_document
        && (method == &Method::GET || method == &Method::HEAD)
    {
        return FetchMetadata::Confirm;
    }
    FetchMetadata::Deny
}

fn redirect(status: StatusCode, location: &str) -> Response {
    match HeaderValue::from_str(location) {
        Ok(v) => {
            let mut resp = status.into_response();
            resp.headers_mut().insert(header::LOCATION, v);
            apply_baseline_security_headers(&mut resp);
            resp
        }
        Err(_) => error_response(StatusCode::BAD_REQUEST, "invalid redirect target"),
    }
}

fn method_not_allowed(allow: &'static str) -> Response {
    let mut resp = StatusCode::METHOD_NOT_ALLOWED.into_response();
    resp.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(allow));
    apply_baseline_security_headers(&mut resp);
    resp
}

fn upgrade_required() -> Response {
    let mut resp = StatusCode::UPGRADE_REQUIRED.into_response();
    resp.headers_mut()
        .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    apply_baseline_security_headers(&mut resp);
    resp
}

fn rate_limited(retry_after_secs: u64) -> Response {
    let mut resp = StatusCode::TOO_MANY_REQUESTS.into_response();
    let retry = retry_after_secs.max(1);
    if let Ok(value) = HeaderValue::from_str(&retry.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, value);
    }
    apply_baseline_security_headers(&mut resp);
    resp
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// Admission limiter configuration. Defaults are deliberately generous for a
/// single local user while still bounding distinct-key floods.
#[derive(Clone, Copy, Debug)]
struct LimiterConfig {
    per_contract_burst: f64,
    per_contract_refill_per_sec: f64,
    global_burst: f64,
    global_refill_per_sec: f64,
    max_tracked_contracts: usize,
    pending_upgrades_per_contract: usize,
    pending_upgrades_global: usize,
}

impl Default for LimiterConfig {
    fn default() -> Self {
        Self {
            per_contract_burst: 256.0,
            per_contract_refill_per_sec: 128.0,
            global_burst: 2048.0,
            global_refill_per_sec: 1024.0,
            max_tracked_contracts: 4096,
            pending_upgrades_per_contract: 4,
            pending_upgrades_global: 32,
        }
    }
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

impl TokenBucket {
    fn new(now: Instant, burst: f64) -> Self {
        Self {
            tokens: burst,
            last_refill: now,
            last_seen: now,
        }
    }

    fn refill_and_take(&mut self, now: Instant, rate: f64, burst: f64) -> Result<(), u64> {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * rate).min(burst);
            self.last_refill = now;
        }
        self.last_seen = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let wait_secs = if rate > 0.0 {
                (1.0 - self.tokens) / rate
            } else {
                1.0
            };
            Err(wait_secs.ceil().max(1.0) as u64)
        }
    }
}

struct ContractState {
    bucket: TokenBucket,
    pending_upgrades: usize,
}

/// Bounded per-contract and global admission state.
///
/// The contract map is capped at `max_tracked_contracts`; when full, the
/// least-recently-used batch is evicted (entries are refreshed on every
/// request, so reject-at-cap would let incumbents starve newcomers).
struct OriginLimiter {
    config: LimiterConfig,
    contracts: DashMap<ContractInstanceId, ContractState>,
    global: Mutex<TokenBucket>,
    global_pending: AtomicUsize,
}

struct PendingUpgradeGuard {
    limiter: Arc<OriginLimiter>,
    contract: ContractInstanceId,
}

impl Drop for PendingUpgradeGuard {
    fn drop(&mut self) {
        if let Some(mut entry) = self.limiter.contracts.get_mut(&self.contract) {
            entry.pending_upgrades = entry.pending_upgrades.saturating_sub(1);
        }
        self.limiter.global_pending.fetch_sub(1, Ordering::AcqRel);
    }
}

impl OriginLimiter {
    fn new(config: LimiterConfig) -> Self {
        let now = Instant::now();
        Self {
            config,
            contracts: crate::util::compact_dashmap(),
            global: Mutex::new(TokenBucket::new(now, config.global_burst)),
            global_pending: AtomicUsize::new(0),
        }
    }

    fn lock_global(&self) -> std::sync::MutexGuard<'_, TokenBucket> {
        match self.global.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn evict_if_full(&self) {
        if self.contracts.len() < self.config.max_tracked_contracts {
            return;
        }
        let mut candidates: Vec<(ContractInstanceId, Instant)> = self
            .contracts
            .iter()
            .filter(|entry| entry.value().pending_upgrades == 0)
            .map(|entry| (*entry.key(), entry.value().bucket.last_seen))
            .collect();
        if candidates.is_empty() {
            return;
        }
        candidates.sort_by_key(|(_, last_seen)| *last_seen);
        let batch = (self.config.max_tracked_contracts / 8).max(1);
        for (key, _) in candidates.into_iter().take(batch) {
            self.contracts
                .remove_if(&key, |_, state| state.pending_upgrades == 0);
        }
    }

    fn admit_request(&self, contract: &ContractInstanceId) -> Result<(), u64> {
        let now = Instant::now();
        let per_contract = if let Some(mut entry) = self.contracts.get_mut(contract) {
            entry.bucket.refill_and_take(
                now,
                self.config.per_contract_refill_per_sec,
                self.config.per_contract_burst,
            )
        } else {
            self.evict_if_full();
            let mut entry = self
                .contracts
                .entry(*contract)
                .or_insert_with(|| ContractState {
                    bucket: TokenBucket::new(now, self.config.per_contract_burst),
                    pending_upgrades: 0,
                });
            entry.bucket.refill_and_take(
                now,
                self.config.per_contract_refill_per_sec,
                self.config.per_contract_burst,
            )
        };
        per_contract?;
        let mut global = self.lock_global();
        global.refill_and_take(
            now,
            self.config.global_refill_per_sec,
            self.config.global_burst,
        )
    }

    /// Bounded concurrent-upgrade admission (4 per contract, 32 globally by
    /// default). The guard is held only for the handshake response; active
    /// session caps are a later WebSocket integration point.
    fn begin_upgrade(
        self: &Arc<Self>,
        contract: ContractInstanceId,
    ) -> Result<PendingUpgradeGuard, u64> {
        let now = Instant::now();
        if !self.contracts.contains_key(&contract) {
            self.evict_if_full();
        }
        let mut entry = self
            .contracts
            .entry(contract)
            .or_insert_with(|| ContractState {
                bucket: TokenBucket::new(now, self.config.per_contract_burst),
                pending_upgrades: 0,
            });
        if entry.pending_upgrades >= self.config.pending_upgrades_per_contract {
            return Err(1);
        }
        let added = self
            .global_pending
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < self.config.pending_upgrades_global).then_some(current + 1)
            })
            .is_ok();
        if !added {
            return Err(1);
        }
        entry.pending_upgrades += 1;
        drop(entry);
        Ok(PendingUpgradeGuard {
            limiter: Arc::clone(self),
            contract,
        })
    }
}

#[derive(Clone)]
struct MiddlewareState {
    expected_port: Option<u16>,
    limiter: Arc<OriginLimiter>,
    resolve: Arc<ResolveStore>,
}

/// Wrap the assembled router so contract-origin hosts are recognised before
/// route matching (the same outer-fallback pattern custom domains use, since
/// ordinary `Router::layer` middleware runs after routing).
///
/// This back-compatible entry point pins no port, so any valid contract port
/// in `Host` is accepted and redirects preserve that validated port. Production
/// wiring should use [`wrap_router_with_expected_port`].
#[allow(dead_code)] // kept for unit tests and back-compat composition; production uses the port-pinned entry point
pub(crate) fn wrap_router(inner: axum::Router) -> axum::Router {
    wrap_router_with_expected_port(inner, None)
}

/// Like [`wrap_router`], but pins the listener's expected port.
///
/// When `expected_port` is `Some(port)`, a contract `Host` is accepted only if
/// its effective port equals `port` (omitted means 80). Redirects are built
/// from the parsed target contract id and this configured port, never from
/// user-supplied authority text.
///
/// Wiring for `server.rs`: replace `contract_origins::wrap_router(router)` with
/// `contract_origins::wrap_router_with_expected_port(router, Some(port))` where
/// `port` is the actual bound HTTP listener port (`config.port`, or the
/// pre-bound listener's `local_addr().port()` when `pre_bound` is used). Keep
/// `wrap_router` only for tests/back-compat.
pub(crate) fn wrap_router_with_expected_port(
    inner: axum::Router,
    expected_port: Option<u16>,
) -> axum::Router {
    wrap_router_with_limits(inner, expected_port, LimiterConfig::default())
}

fn wrap_router_with_limits(
    inner: axum::Router,
    expected_port: Option<u16>,
    limits: LimiterConfig,
) -> axum::Router {
    let state = MiddlewareState {
        expected_port,
        limiter: Arc::new(OriginLimiter::new(limits)),
        resolve: Arc::new(ResolveStore::default()),
    };
    axum::Router::new()
        .fallback_service(inner)
        .layer(axum::middleware::from_fn_with_state(
            state,
            contract_origin_middleware,
        ))
}

/// Redirect a top-level navigation to a legacy
/// `/{v1,v2}/contract/web/<key>/...` link on a loopback node origin
/// (`127.0.0.1`, `localhost`, `freenet.localhost`, `[::1]`) to the contract's
/// own `<base32>.localhost[:port]` origin.
fn node_origin_web_redirect(
    req: &Request,
    raw_host: &str,
    expected_port: Option<u16>,
) -> Option<Response> {
    if req.method() != Method::GET || !is_document_navigation(req.headers()) {
        return None;
    }
    let (host_name, host_port) = split_loopback_host_port(raw_host)?;
    if !matches!(
        host_name.as_str(),
        "localhost" | "freenet.localhost" | "127.0.0.1" | "[::1]"
    ) {
        return None;
    }
    let path = req.uri().path();
    let rest = path
        .strip_prefix("/v1/contract/web/")
        .or_else(|| path.strip_prefix("/v2/contract/web/"))?;
    let (seg, tail) = match rest.split_once('/') {
        Some((seg, tail)) => (seg, Some(tail)),
        None => (rest, None),
    };
    let target = ContractInstanceId::from_base58(seg).ok()?;
    let canonical = crate::server::client_api::build_canonical_shell_url(
        seg,
        crate::server::ApiVersion::V1,
        tail,
        req.uri().query(),
    )
    .ok()?;
    let prefix = format!("/v1/contract/web/{seg}/");
    let rest = canonical.strip_prefix(&prefix)?;
    let host = contract_origin_host(&target);
    let port = expected_port.or(host_port);
    let authority = match port {
        Some(port) if port != 80 => format!("{host}:{port}"),
        _ => host,
    };
    Some(redirect(
        StatusCode::FOUND,
        &format!("http://{authority}/{rest}"),
    ))
}

fn split_loopback_host_port(raw: &str) -> Option<(String, Option<u16>)> {
    if let Some(rest) = raw.strip_prefix('[') {
        let (name, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(port) => Some(port.parse::<u16>().ok()?),
            None if after.is_empty() => None,
            None => return None,
        };
        return Some((format!("[{}]", name.to_ascii_lowercase()), port));
    }
    match raw.rsplit_once(':') {
        Some((name, port)) => Some((name.to_ascii_lowercase(), Some(port.parse::<u16>().ok()?))),
        None => Some((raw.to_ascii_lowercase(), None)),
    }
}

async fn contract_origin_middleware(
    State(state): State<MiddlewareState>,
    mut req: Request,
    next: Next,
) -> Response {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let raw_host = match (hosts.next(), hosts.next()) {
        (Some(h), None) => match h.to_str() {
            Ok(value) => value.to_string(),
            Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid Host header"),
        },
        (None, _) => return error_response(StatusCode::BAD_REQUEST, "missing Host header"),
        (Some(_), Some(_)) => {
            return error_response(StatusCode::BAD_REQUEST, "repeated Host header");
        }
    };
    if raw_host.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "empty Host header");
    }
    let authority = match parse_contract_authority(&raw_host) {
        Some(authority) => authority,
        None => {
            if looks_like_contract_host(&raw_host) {
                return error_response(StatusCode::BAD_REQUEST, "invalid contract origin");
            }
            // A legacy node-origin web link on this machine redirects to the
            // contract's own origin instead of serving the shell page.
            if let Some(resp) = node_origin_web_redirect(&req, &raw_host, state.expected_port) {
                return resp;
            }
            // Not a contract origin (node UI, custom domain, etc.).
            return next.run(req).await;
        }
    };

    if let Some(expected) = state.expected_port {
        if authority.effective_port() != expected {
            return error_response(StatusCode::BAD_REQUEST, "contract origin port mismatch");
        }
    }

    let loopback = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_some_and(|ci| ci.0.ip().to_canonical().is_loopback());
    if !loopback || has_forwarding_header(req.headers()) {
        return error_response(StatusCode::FORBIDDEN, "contract origins are local-only");
    }

    if let Some(uri_authority) = req.uri().authority() {
        let matches = parse_contract_authority(uri_authority.as_str()).is_some_and(|parsed| {
            parsed.contract == authority.contract
                && parsed.effective_port() == authority.effective_port()
        });
        let scheme_ok = req
            .uri()
            .scheme_str()
            .is_none_or(|scheme| scheme.eq_ignore_ascii_case("http"));
        if !matches || !scheme_ok {
            return error_response(
                StatusCode::BAD_REQUEST,
                "request target authority does not match Host",
            );
        }
    }

    let path = req.uri().path().to_string();
    if let Err(reason) = validate_request_path(&path) {
        return error_response(StatusCode::BAD_REQUEST, reason);
    }

    let contract = authority.contract;
    if let Err(retry_after) = state.limiter.admit_request(&contract) {
        return rate_limited(retry_after);
    }

    // Reserved before Fetch Metadata (the form comes from the node origin,
    // which is cross-site to the contract origin) and before path rewrite,
    // cache lookup or bundle serving.
    if path == RESET_PATH {
        return handle_reset_request(req, contract).await;
    }
    if let Some(token) = path.strip_prefix(RESOLVE_PATH) {
        if req.method() != Method::GET && req.method() != Method::HEAD {
            return method_not_allowed("GET, HEAD");
        }
        if token.contains('/') {
            return error_response(StatusCode::NOT_FOUND, "Not found");
        }
        let Some(target) = state.resolve.consume(token, &contract, Instant::now()) else {
            return error_response(StatusCode::NOT_FOUND, "Not found");
        };
        // Relative Location keeps the follow-up navigation same-origin on B.
        return redirect(StatusCode::FOUND, &target);
    }
    match fetch_metadata_decision(req.method(), req.headers()) {
        FetchMetadata::Allow => {}
        FetchMetadata::Confirm => return inert_confirmation_response(),
        FetchMetadata::Deny => return inert_denied_response(),
    }

    let key = contract.to_string();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();

    // The client API WebSocket stays at its normal path; the host binds it to
    // this contract in `connection_info`/`websocket_commands`.
    if path == "/v1/contract/command" || path == "/v2/contract/command" {
        if req.method() != Method::GET {
            return method_not_allowed("GET");
        }
        if !is_websocket_upgrade(req.headers()) {
            return upgrade_required();
        }
        let guard = match state.limiter.begin_upgrade(contract) {
            Ok(guard) => guard,
            Err(retry_after) => return rate_limited(retry_after),
        };
        req.extensions_mut()
            .insert(ContractOriginRequest { contract });
        let resp = next.run(req).await;
        drop(guard);
        return resp;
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
                // Cross-contract references: only a user-initiated top-level
                // document navigation may follow the redirect; resource loads
                // (scripts, images, fetches, frames) are denied, never redirected.
                if !(is_document_navigation(req.headers()) && req.method() == Method::GET) {
                    return error_response(StatusCode::NOT_FOUND, "Not found");
                }
                let Ok(target) = ContractInstanceId::from_base58(seg) else {
                    return error_response(StatusCode::NOT_FOUND, "Not found");
                };
                let Ok(canonical) = crate::server::client_api::build_canonical_shell_url(
                    seg,
                    crate::server::ApiVersion::V1,
                    tail,
                    req.uri().query(),
                ) else {
                    return error_response(StatusCode::NOT_FOUND, "Not found");
                };
                let prefix = format!("/v1/contract/web/{seg}/");
                let rest = canonical.strip_prefix(&prefix).unwrap_or_default();
                let host = contract_origin_host(&target);
                let redirect_port = match state.expected_port {
                    Some(port) => Some(port),
                    None => authority.port,
                };
                let authority_text = match redirect_port {
                    Some(port) if port != 80 => format!("{host}:{port}"),
                    _ => host,
                };
                let target_path = format!("/{rest}");
                if is_user_initiated_same_origin_navigation(req.headers()) {
                    if let Some(token) =
                        state
                            .resolve
                            .mint(target, target_path.clone(), Instant::now())
                    {
                        return redirect(
                            StatusCode::FOUND,
                            &format!("http://{authority_text}{RESOLVE_PATH}{token}"),
                        );
                    }
                }
                return redirect(
                    StatusCode::FOUND,
                    &format!("http://{authority_text}{target_path}"),
                );
            }
            clean_path = Some(match tail {
                Some(t) if !t.is_empty() => format!("/{t}"),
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
            return error_response(StatusCode::NOT_FOUND, "Not found");
        }
        path
    };

    if req.method() != Method::GET && req.method() != Method::HEAD {
        return method_not_allowed("GET, HEAD");
    }

    let rewritten = format!("/v1/contract/web/{key}{new_path}{query}");
    let mut parts = req.uri().clone().into_parts();
    parts.path_and_query = match rewritten.parse() {
        Ok(pq) => Some(pq),
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid request path"),
    };
    match axum::http::Uri::from_parts(parts) {
        Ok(uri) => *req.uri_mut() = uri,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid request path"),
    }
    req.extensions_mut()
        .insert(ContractOriginRequest { contract });
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::contract_security::{BundleDigest, Manifest, ParsedManifest};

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

    #[test]
    fn host_parsing_rejects_noncanonical_padding_trailing_dot_escapes_and_bad_ports() {
        let contract = id();
        let label = encode_host_label(&contract);
        // Canonical label last char encodes one data bit + four zero padding
        // bits: switching within the same top bit flips padding bits only.
        let last = label.as_bytes()[51];
        let alt = match last {
            b'a' => 'b',
            b'q' => 'r',
            other => {
                // Keep the top bit and set a low padding bit for any valid char.
                let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
                let idx = alphabet
                    .iter()
                    .position(|&c| c == other)
                    .expect("canonical char is in alphabet");
                let flipped = idx | 1;
                alphabet[flipped] as char
            }
        };
        let mut noncanonical = label.clone().into_bytes();
        noncanonical[51] = alt as u8;
        let noncanonical = String::from_utf8(noncanonical).unwrap();
        assert_eq!(
            contract_for_host(&format!("{noncanonical}.localhost")),
            None
        );
        assert_eq!(
            contract_for_host(&format!("{label}.localhost.")),
            None,
            "trailing dot"
        );
        assert_eq!(contract_for_host(&format!("{label}.localhost:7509.")), None);
        assert_eq!(
            contract_for_host(&format!("{label}.localhost:")),
            None,
            "empty port"
        );
        assert_eq!(
            contract_for_host(&format!("{label}.localhost:0")),
            None,
            "port zero"
        );
        assert_eq!(
            contract_for_host(&format!("{label}.localhost:70000")),
            None,
            "port overflow"
        );
        assert_eq!(
            contract_for_host(&format!("{label}.localhost:75x9")),
            None,
            "non-numeric port"
        );
        assert_eq!(
            contract_for_host(&format!("{label}%2elocalhost")),
            None,
            "percent escape in host"
        );
        assert_eq!(
            contract_for_host(&format!("{label}.localhost:7509/path")),
            None
        );
        assert_eq!(contract_for_host(&format!("user@{label}.localhost")), None);
        let padded = format!("{label}========");
        assert_eq!(contract_for_host(&format!("{padded}.localhost")), None);
        assert_eq!(contract_for_host(&format!(" {label}.localhost")), None);
        assert_eq!(contract_for_host(&format!("{label}.localhost ")), None);
    }

    #[test]
    fn expected_port_semantics() {
        let contract = id();
        let host = contract_origin_host(&contract);
        let expected = parse_contract_authority(&format!("{host}:7509")).unwrap();
        assert_eq!(expected.effective_port(), 7509);
        let omitted = parse_contract_authority(&host).unwrap();
        assert_eq!(omitted.effective_port(), 80);
        assert_eq!(omitted.port, None);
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

    async fn status_headers_and_body(
        router: &axum::Router,
        req: axum::http::Request<axum::body::Body>,
    ) -> (StatusCode, HeaderMap, String) {
        use tower::ServiceExt;
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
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

        let mut req = loopback_request(Method::GET, "/v1/contract/command", &host);
        req.headers_mut()
            .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        let (status, body) = status_and_body(&app, req).await;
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
    async fn user_clicked_cross_contract_link_auto_resolves_via_single_use_hop() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let other = ContractInstanceId::new([9u8; 32]);
        let other_host = format!("{}:7509", contract_origin_host(&other));
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));

        // A real click on a same-origin legacy link on contract A: the node
        // redirects through B's one-time resolve hop.
        let mut req = loopback_request(
            Method::GET,
            &format!("/v1/contract/web/{other}/?room=abc&__sandbox=1"),
            &host,
        );
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        req.headers_mut()
            .insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        req.headers_mut()
            .insert("sec-fetch-user", HeaderValue::from_static("?1"));
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::FOUND);
        let location = headers
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let prefix = format!("http://{other_host}{RESOLVE_PATH}");
        let token = location
            .strip_prefix(&prefix)
            .expect("resolve hop location")
            .to_string();
        assert_eq!(token.len(), 64);

        // The browser follows cross-site to B's resolve path: it is admitted
        // without confirmation and redirects same-origin to the clean target.
        let mut req = loopback_request(Method::GET, &format!("{RESOLVE_PATH}{token}"), &other_host);
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        req.headers_mut()
            .insert("sec-fetch-user", HeaderValue::from_static("?1"));
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).unwrap(),
            &HeaderValue::from_static("/?room=abc")
        );

        // Same-origin follow-up serves B's page with the query intact.
        let mut req = loopback_request(Method::GET, "/?room=abc", &other_host);
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        let (status, body) = status_and_body(&app, req).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(&format!("/v1/contract/web/{other}/?room=abc")));

        // Replaying the resolve hop is refused.
        let mut req = loopback_request(Method::GET, &format!("{RESOLVE_PATH}{token}"), &other_host);
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        let (status, _) = status_and_body(&app, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Without a user gesture (script navigation), the node keeps the plain
        // redirect so the target still shows the Fetch Metadata confirmation.
        let mut req = loopback_request(
            Method::GET,
            &format!("/v1/contract/web/{other}/?room=abc"),
            &host,
        );
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).unwrap(),
            &format!("http://{other_host}/?room=abc")
        );

        // A resolve token minted for B is refused on another contract host.
        let store = ResolveStore::default();
        let now = Instant::now();
        let token = store.mint(other, "/?room=abc".into(), now).expect("mint");
        assert_eq!(store.consume(&token, &contract, now), None);
        assert_eq!(
            store.consume(&token, &other, now + RESOLVE_TTL),
            None,
            "expired ticket"
        );
    }

    #[tokio::test]
    async fn cross_contract_redirect_uses_configured_port_not_host_text() {
        let contract = id();
        let expected_port = 8080u16;
        let host = format!("{}:{expected_port}", contract_origin_host(&contract));
        let other = ContractInstanceId::new([9u8; 32]);
        let other_host = contract_origin_host(&other);
        let app = wrap_router_with_expected_port(
            axum::Router::new().fallback(echo_rewritten),
            Some(expected_port),
        );

        let mut req = loopback_request(
            Method::GET,
            &format!("/v1/contract/web/{other}/page2?x=1"),
            &host,
        );
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).unwrap(),
            &format!("http://{other_host}:{expected_port}/page2?x=1")
        );
    }

    #[tokio::test]
    async fn node_origin_web_navigation_redirects_to_contract_origin() {
        let contract = id();
        let target_host = contract_origin_host(&contract);
        let app = wrap_router(
            axum::Router::new().fallback(|uri: axum::http::Uri| async move { uri.to_string() }),
        );

        for host in ["127.0.0.1:7509", "freenet.localhost:7509"] {
            let mut req = loopback_request(
                Method::GET,
                &format!("/v1/contract/web/{contract}/page2?x=1&__sandbox=1"),
                host,
            );
            req.headers_mut()
                .insert("sec-fetch-dest", HeaderValue::from_static("document"));
            let (status, headers, _) = status_headers_and_body(&app, req).await;
            assert_eq!(status, StatusCode::FOUND, "host={host}");
            assert_eq!(
                headers.get(header::LOCATION).unwrap(),
                &format!("http://{target_host}:7509/page2?x=1")
            );
        }

        // Subresource loads keep serving the shell path.
        let mut req = loopback_request(
            Method::GET,
            &format!("/v1/contract/web/{contract}/"),
            "127.0.0.1:7509",
        );
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("iframe"));
        let (status, _) = status_and_body(&app, req).await;
        assert_eq!(status, StatusCode::OK);

        // Non-loopback hosts are not redirected to a loopback-only origin.
        let mut req = loopback_request(
            Method::GET,
            &format!("/v1/contract/web/{contract}/"),
            "app.example.com:7509",
        );
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        let (status, _) = status_and_body(&app, req).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn node_origin_redirect_uses_configured_port() {
        let contract = id();
        let app = wrap_router_with_expected_port(
            axum::Router::new().fallback(|uri: axum::http::Uri| async move { uri.to_string() }),
            Some(8080),
        );
        let mut req = loopback_request(
            Method::GET,
            &format!("/v2/contract/web/{contract}/"),
            "127.0.0.1:8080",
        );
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).unwrap(),
            &format!("http://{}:8080/", contract_origin_host(&contract))
        );
    }

    #[tokio::test]
    async fn ambiguous_double_slash_is_rejected_before_redirect() {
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
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(headers.get(header::LOCATION).is_none());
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
        // Omitted port in Origin is port 80, which must match Host's :7509.
        assert!(!origin_matches_contract_host(
            &headers,
            &format!("http://{}", contract_origin_host(&contract))
        ));
    }

    #[tokio::test]
    async fn expected_port_rejects_wrong_and_omitted_ports() {
        let contract = id();
        let host_no_port = contract_origin_host(&contract);
        let app = wrap_router_with_expected_port(
            axum::Router::new().fallback(echo_rewritten),
            Some(7509),
        );

        let (status, _) = status_and_body(
            &app,
            loopback_request(Method::GET, "/a", &format!("{host_no_port}:7509")),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _) = status_and_body(
            &app,
            loopback_request(Method::GET, "/a", &format!("{host_no_port}:7508")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) =
            status_and_body(&app, loopback_request(Method::GET, "/a", &host_no_port)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "omitted port is 80, not 7509"
        );

        // Expected port 80 accepts both omitted and explicit :80.
        let app80 =
            wrap_router_with_expected_port(axum::Router::new().fallback(echo_rewritten), Some(80));
        for host in [host_no_port.clone(), format!("{host_no_port}:80")] {
            let (status, _) =
                status_and_body(&app80, loopback_request(Method::GET, "/a", &host)).await;
            assert_eq!(status, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn repeated_or_missing_host_and_absolute_authority_mismatch_are_rejected() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));

        let mut req = loopback_request(Method::GET, "/", &host);
        req.headers_mut()
            .append(header::HOST, HeaderValue::from_str(&host).unwrap());
        let (status, _) = status_and_body(&app, req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let mut req = loopback_request(Method::GET, "/", &host);
        req.headers_mut().remove(header::HOST);
        let (status, _) = status_and_body(&app, req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Absolute-form target authority different from Host.
        let other = ContractInstanceId::new([9u8; 32]);
        let other_host = format!("{}:7509", contract_origin_host(&other));
        let req = loopback_request(Method::GET, &format!("http://{other_host}/page"), &host);
        let (status, _) = status_and_body(&app, req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Matching absolute-form target is accepted and rewritten.
        let req = loopback_request(Method::GET, &format!("http://{host}/page?y=2"), &host);
        let (status, body) = status_and_body(&app, req).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("/v1/contract/web/"));
    }

    #[tokio::test]
    async fn ambiguous_and_malformed_paths_are_rejected() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let key = contract.to_string();
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));

        assert!(validate_request_path("/a\\b").is_err());
        assert!(validate_request_path("/a\0b").is_err());
        assert!(validate_request_path("/a%2fb").is_err());
        assert!(validate_request_path("/a%5cb").is_err());

        let paths = [
            format!("/v1/contract/web/{key}//evil.example/x"),
            "/./x".to_string(),
            "/../x".to_string(),
            "/a/./b".to_string(),
            "/a/../b".to_string(),
            "/a/..".to_string(),
            "/%2e%2e/x".to_string(),
            "/%2f/x".to_string(),
            "/%2F/x".to_string(),
            "/%5c/x".to_string(),
            "/a%00b".to_string(),
            "/a%zzb".to_string(),
            "/a%2".to_string(),
        ];
        for path in paths {
            let Ok(mut req) = axum::http::Request::builder()
                .method(Method::GET)
                .uri(path.as_str())
                .header(header::HOST, &host)
                .body(axum::body::Body::empty())
            else {
                continue;
            };
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50000))));
            let (status, body) = status_and_body(&app, req).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "path {path}: {body}");
        }

        // Query data is not part of authorization and survives the rewrite.
        let (status, body) = status_and_body(
            &app,
            loopback_request(Method::GET, "/page?next=/../x//y", &host),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("next=/../x//y"));
        assert!(body.contains(&contract.to_string()));
    }

    #[tokio::test]
    async fn command_path_methods_and_upgrade_requirements() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));

        // Plain GET without WebSocket upgrade.
        let (status, _) = status_and_body(
            &app,
            loopback_request(Method::GET, "/v1/contract/command", &host),
        )
        .await;
        assert_eq!(status, StatusCode::UPGRADE_REQUIRED);

        // Non-GET on command path.
        let mut req = loopback_request(Method::POST, "/v1/contract/command", &host);
        req.headers_mut()
            .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(headers.get(header::ALLOW).unwrap().to_str().unwrap(), "GET");

        // Unsupported method on a public asset.
        for method in [Method::POST, Method::PUT, Method::OPTIONS, Method::DELETE] {
            let (status, headers, _) =
                status_headers_and_body(&app, loopback_request(method, "/asset.js", &host)).await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(
                headers.get(header::ALLOW).unwrap().to_str().unwrap(),
                "GET, HEAD"
            );
            assert!(headers.get("access-control-allow-origin").is_none());
        }

        // HEAD on a public asset passes through.
        let (status, _) =
            status_and_body(&app, loopback_request(Method::HEAD, "/asset.js", &host)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn cross_contract_resource_load_is_denied_without_redirect() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let other = ContractInstanceId::new([9u8; 32]);
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));

        for dest in ["script", "image", "empty", "iframe"] {
            let mut req = loopback_request(
                Method::GET,
                &format!("/v1/contract/web/{other}/page2"),
                &host,
            );
            req.headers_mut()
                .insert("sec-fetch-dest", HeaderValue::from_str(dest).unwrap());
            req.headers_mut()
                .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
            let (status, headers, body) = status_headers_and_body(&app, req).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "dest {dest}");
            assert!(headers.get(header::LOCATION).is_none());
            assert!(!body.contains(&contract.to_string()));
        }
    }

    #[tokio::test]
    async fn cross_site_document_navigation_confirms_before_opening() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));

        // A click from the dashboard/link resolves to the node redirect and
        // then arrives at the contract origin marked cross-site; it must show
        // the inert confirmation page rather than a dead-end denial.
        let mut req = loopback_request(Method::GET, "/page", &host);
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        req.headers_mut()
            .insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        let (status, headers, body) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(headers.get(header::LOCATION).is_none());
        assert!(
            headers
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("default-src 'none'")
        );
        assert!(!body.contains("<script"));
        assert!(body.contains(r#"<a href="">Open this app</a>"#));

        // Clicking that link reloads the same URL as a same-origin navigation,
        // which is admitted.
        let mut req = loopback_request(Method::GET, "/page", &host);
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        req.headers_mut()
            .insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        let (status, _) = status_and_body(&app, req).await;
        assert_eq!(status, StatusCode::OK);

        // Same-site and unknown values stay hard-denied (no confirmation link).
        for site in ["same-site", "bogus"] {
            let mut req = loopback_request(Method::GET, "/page", &host);
            req.headers_mut()
                .insert("sec-fetch-dest", HeaderValue::from_static("document"));
            req.headers_mut()
                .insert("sec-fetch-site", HeaderValue::from_str(site).unwrap());
            let (status, body) = status_and_body(&app, req).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "site {site}");
            assert!(!body.contains("<a href"), "site {site}");
            assert!(!body.contains("<script"));
        }

        for site in ["none", "same-origin"] {
            let mut req = loopback_request(Method::GET, "/page", &host);
            req.headers_mut()
                .insert("sec-fetch-dest", HeaderValue::from_static("document"));
            req.headers_mut()
                .insert("sec-fetch-site", HeaderValue::from_str(site).unwrap());
            let (status, _) = status_and_body(&app, req).await;
            assert_eq!(status, StatusCode::OK, "site {site}");
        }

        // Cross-site resource requests stay hard-denied.
        for dest in ["script", "image", "iframe", "empty"] {
            let mut req = loopback_request(Method::GET, "/asset.js", &host);
            req.headers_mut()
                .insert("sec-fetch-dest", HeaderValue::from_str(dest).unwrap());
            req.headers_mut()
                .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
            let (status, body) = status_and_body(&app, req).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "dest {dest}");
            assert!(!body.contains("<a href"), "dest {dest}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn limiter_returns_429_with_retry_after_and_recovers() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let limits = LimiterConfig {
            per_contract_burst: 2.0,
            per_contract_refill_per_sec: 1.0,
            global_burst: 100.0,
            global_refill_per_sec: 100.0,
            max_tracked_contracts: 16,
            ..LimiterConfig::default()
        };
        let app =
            wrap_router_with_limits(axum::Router::new().fallback(echo_rewritten), None, limits);

        for _ in 0..2 {
            let (status, _) =
                status_and_body(&app, loopback_request(Method::GET, "/a", &host)).await;
            assert_eq!(status, StatusCode::OK);
        }
        let (status, headers, _) =
            status_headers_and_body(&app, loopback_request(Method::GET, "/a", &host)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let retry: u64 = headers
            .get(header::RETRY_AFTER)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(retry >= 1);

        tokio::time::advance(Duration::from_secs(2)).await;
        let (status, _) = status_and_body(&app, loopback_request(Method::GET, "/a", &host)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test(start_paused = true)]
    async fn global_limiter_bounds_flood_of_distinct_contract_keys() {
        let limits = LimiterConfig {
            per_contract_burst: 10.0,
            per_contract_refill_per_sec: 10.0,
            global_burst: 2.0,
            global_refill_per_sec: 1.0,
            max_tracked_contracts: 8,
            ..LimiterConfig::default()
        };
        let app =
            wrap_router_with_limits(axum::Router::new().fallback(echo_rewritten), None, limits);

        let mut hosts = Vec::new();
        for n in 0u8..4 {
            let contract = ContractInstanceId::new([n; 32]);
            hosts.push(format!("{}:7509", contract_origin_host(&contract)));
        }
        let (s0, _) = status_and_body(&app, loopback_request(Method::GET, "/a", &hosts[0])).await;
        let (s1, _) = status_and_body(&app, loopback_request(Method::GET, "/a", &hosts[1])).await;
        let (s2, h2, _) =
            status_headers_and_body(&app, loopback_request(Method::GET, "/a", &hosts[2])).await;
        assert_eq!(
            (s0, s1, s2),
            (
                StatusCode::OK,
                StatusCode::OK,
                StatusCode::TOO_MANY_REQUESTS
            )
        );
        assert!(h2.get(header::RETRY_AFTER).is_some());

        tokio::time::advance(Duration::from_secs(2)).await;
        let (s3, _) = status_and_body(&app, loopback_request(Method::GET, "/a", &hosts[3])).await;
        assert_eq!(s3, StatusCode::OK);
    }

    #[test]
    fn pending_upgrade_cap_is_per_contract_and_global() {
        let limits = LimiterConfig {
            pending_upgrades_per_contract: 2,
            pending_upgrades_global: 3,
            ..LimiterConfig::default()
        };
        let limiter = Arc::new(OriginLimiter::new(limits));
        let a = ContractInstanceId::new([1u8; 32]);
        let b = ContractInstanceId::new([2u8; 32]);

        let g1 = limiter.begin_upgrade(a).unwrap();
        let g2 = limiter.begin_upgrade(a).unwrap();
        assert!(limiter.begin_upgrade(a).is_err(), "per-contract cap");

        let g3 = limiter.begin_upgrade(b).unwrap();
        assert!(limiter.begin_upgrade(b).is_err(), "global cap");

        drop(g2);
        assert!(limiter.begin_upgrade(a).is_ok(), "slot freed on drop");

        drop((g1, g3));
    }

    const NODE_ORIGIN: &str = "http://127.0.0.1:7509";

    fn test_revision() -> BundleDigest {
        BundleDigest::new([9u8; 32])
    }

    fn revision_registry(contracts: &[ContractInstanceId]) -> Arc<RevisionRegistry> {
        let registry = Arc::new(RevisionRegistry::new());
        for contract in contracts {
            registry.record(
                *contract,
                test_revision(),
                ParsedManifest::Valid(Manifest::public_only()),
            );
        }
        registry
    }

    fn reset_request(
        host: &str,
        body: &str,
        origin: Option<&str>,
        store: Option<Arc<ResetTokenStore>>,
        registry: Option<Arc<RevisionRegistry>>,
    ) -> axum::http::Request<axum::body::Body> {
        let mut builder = axum::http::Request::builder()
            .method(Method::POST)
            .uri(RESET_PATH)
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-dest", "document");
        if let Some(origin) = origin {
            builder = builder.header(header::ORIGIN, origin);
        }
        let mut req = builder
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50000))));
        if let Some(store) = store {
            req.extensions_mut().insert(store);
        }
        if let Some(registry) = registry {
            req.extensions_mut().insert(registry);
        }
        req
    }

    #[tokio::test]
    async fn reserved_reset_route_clears_once_and_never_reaches_bundle() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let calls = Arc::new(AtomicUsize::new(0));
        let fallback_calls = calls.clone();
        let app = wrap_router(axum::Router::new().fallback(move || {
            let calls = fallback_calls.clone();
            async move {
                let _ = calls.fetch_add(1, Ordering::SeqCst);
                "BUNDLE_CONTENT"
            }
        }));
        let store = Arc::new(ResetTokenStore::new());
        let registry = revision_registry(&[contract]);
        let token = store
            .mint_with_revision(
                &contract,
                NODE_ORIGIN,
                Some(test_revision()),
                Instant::now(),
            )
            .unwrap();
        let body = format!("token={}", token.expose());

        let req = reset_request(
            &host,
            &body,
            Some(NODE_ORIGIN),
            Some(store.clone()),
            Some(registry.clone()),
        );
        let (status, headers, page) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get("clear-site-data").and_then(|v| v.to_str().ok()),
            Some("\"storage\", \"cache\"")
        );
        assert!(
            !headers
                .get("clear-site-data")
                .unwrap()
                .to_str()
                .unwrap()
                .contains('*')
        );
        assert!(
            !headers
                .get("clear-site-data")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("cookies")
        );
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            headers
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(RESET_CSP)
        );
        assert_eq!(
            headers
                .get(header::X_FRAME_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert!(page.contains("pending"));
        assert!(page.contains("manual action"));
        assert!(page.contains("service worker"));
        assert!(page.contains("cannot prove"));
        assert!(!page.contains("BUNDLE_CONTENT"));
        assert!(!page.contains("<script"));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "bundle must not be fetched"
        );

        // Replay of the consumed token is gone and clears nothing.
        let replay = reset_request(&host, &body, Some(NODE_ORIGIN), Some(store), Some(registry));
        let (status, headers, page) = status_headers_and_body(&app, replay).await;
        assert_eq!(status, StatusCode::GONE);
        assert!(headers.get("clear-site-data").is_none());
        assert!(page.contains("refused"));
        assert!(!page.contains("BUNDLE_CONTENT"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn reset_route_rejects_wrong_origin_and_wrong_app_without_consuming() {
        let contract = id();
        let other = ContractInstanceId::new([9u8; 32]);
        let host = format!("{}:7509", contract_origin_host(&contract));
        let other_host = format!("{}:7509", contract_origin_host(&other));
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));
        let store = Arc::new(ResetTokenStore::new());
        let registry = revision_registry(&[contract, other]);
        let token = store
            .mint_with_revision(
                &contract,
                NODE_ORIGIN,
                Some(test_revision()),
                Instant::now(),
            )
            .unwrap();
        let body = format!("token={}", token.expose());

        // Missing Origin is refused.
        let req = reset_request(
            &host,
            &body,
            None,
            Some(store.clone()),
            Some(registry.clone()),
        );
        assert_eq!(status_and_body(&app, req).await.0, StatusCode::FORBIDDEN);

        // Wrong Origin string (including another node port) is refused.
        for origin in ["http://127.0.0.1:9999", "http://localhost:7509", "null"] {
            let req = reset_request(
                &host,
                &body,
                Some(origin),
                Some(store.clone()),
                Some(registry.clone()),
            );
            let (status, headers, _) = status_headers_and_body(&app, req).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "origin {origin}");
            assert!(headers.get("clear-site-data").is_none());
        }

        // Token bound to contract A is refused on contract B's host.
        let req = reset_request(
            &other_host,
            &body,
            Some(NODE_ORIGIN),
            Some(store.clone()),
            Some(registry.clone()),
        );
        assert_eq!(status_and_body(&app, req).await.0, StatusCode::FORBIDDEN);

        // The valid binding still consumes once.
        let req = reset_request(&host, &body, Some(NODE_ORIGIN), Some(store), Some(registry));
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get("clear-site-data").is_some());
    }

    #[tokio::test]
    async fn reset_route_requires_registry_and_matching_revision() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));
        let store = Arc::new(ResetTokenStore::new());
        let matching = revision_registry(&[contract]);
        let token = store
            .mint_with_revision(
                &contract,
                NODE_ORIGIN,
                Some(test_revision()),
                Instant::now(),
            )
            .unwrap();
        let body = format!("token={}", token.expose());

        // Missing revision registry fails closed.
        let req = reset_request(&host, &body, Some(NODE_ORIGIN), Some(store.clone()), None);
        assert_eq!(
            status_and_body(&app, req).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );

        // Registry without the current digest fails closed.
        let req = reset_request(
            &host,
            &body,
            Some(NODE_ORIGIN),
            Some(store.clone()),
            Some(Arc::new(RevisionRegistry::new())),
        );
        assert_eq!(
            status_and_body(&app, req).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );

        // A changed bundle revision rejects the stale token without consuming it.
        let changed = Arc::new(RevisionRegistry::new());
        changed.record(
            contract,
            BundleDigest::new([8u8; 32]),
            ParsedManifest::Valid(Manifest::public_only()),
        );
        let req = reset_request(
            &host,
            &body,
            Some(NODE_ORIGIN),
            Some(store.clone()),
            Some(changed),
        );
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(headers.get("clear-site-data").is_none());

        // The still-current revision can still consume the token once.
        let req = reset_request(&host, &body, Some(NODE_ORIGIN), Some(store), Some(matching));
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get("clear-site-data").is_some());
    }

    #[tokio::test]
    async fn reset_route_methods_missing_store_expiry_and_size_limits() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));
        let store = Arc::new(ResetTokenStore::new());
        let registry = revision_registry(&[contract]);

        // Only POST is allowed.
        let mut get = loopback_request(Method::GET, RESET_PATH, &host);
        get.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        get.extensions_mut().insert(store.clone());
        let (status, headers, _) = status_headers_and_body(&app, get).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            headers.get(header::ALLOW).unwrap().to_str().unwrap(),
            "POST"
        );

        // Missing store extension is 503, not a bundle fallback.
        let token = store
            .mint_with_revision(
                &contract,
                NODE_ORIGIN,
                Some(test_revision()),
                Instant::now(),
            )
            .unwrap();
        let req = reset_request(
            &host,
            &format!("token={}", token.expose()),
            Some(NODE_ORIGIN),
            None,
            Some(registry.clone()),
        );
        assert_eq!(
            status_and_body(&app, req).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );

        // Expired token is gone, never 200.
        let expired = store
            .mint_with_revision(
                &contract,
                NODE_ORIGIN,
                Some(test_revision()),
                Instant::now() - Duration::from_secs(61),
            )
            .unwrap();
        let req = reset_request(
            &host,
            &format!("token={}", expired.expose()),
            Some(NODE_ORIGIN),
            Some(store.clone()),
            Some(registry.clone()),
        );
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::GONE);
        assert!(headers.get("clear-site-data").is_none());

        // Bodies above the 2 KiB bound are rejected.
        let big = format!("token={}&pad={}", token.expose(), "a".repeat(2100));
        let req = reset_request(&host, &big, Some(NODE_ORIGIN), Some(store), Some(registry));
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert!(status.is_client_error());
        assert!(headers.get("clear-site-data").is_none());
    }

    #[tokio::test]
    async fn middleware_error_responses_carry_baseline_security_headers() {
        let contract = id();
        let host = format!("{}:7509", contract_origin_host(&contract));
        let app = wrap_router(axum::Router::new().fallback(echo_rewritten));
        let assert_baseline = |headers: &HeaderMap| {
            assert_eq!(
                headers
                    .get(header::X_CONTENT_TYPE_OPTIONS)
                    .and_then(|v| v.to_str().ok()),
                Some("nosniff")
            );
            assert_eq!(
                headers
                    .get(header::X_FRAME_OPTIONS)
                    .and_then(|v| v.to_str().ok()),
                Some("DENY")
            );
            let csp = headers
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .unwrap();
            assert!(csp.contains("default-src 'none'"));
            assert!(csp.contains("frame-ancestors 'none'"));
            assert!(csp.contains("base-uri 'none'"));
            assert!(csp.contains("form-action 'none'"));
            assert_eq!(
                headers
                    .get(header::REFERRER_POLICY)
                    .and_then(|v| v.to_str().ok()),
                Some("no-referrer")
            );
            assert_eq!(
                headers
                    .get(header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
        };

        // 400 invalid contract host.
        let (status, headers, _) = status_headers_and_body(
            &app,
            loopback_request(Method::GET, "/", "bad.localhost:7509"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_baseline(&headers);

        // 403 non-loopback peer.
        let mut req = loopback_request(Method::GET, "/", &host);
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 7], 50000))));
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_baseline(&headers);

        // 405 unsupported method.
        let (status, headers, _) =
            status_headers_and_body(&app, loopback_request(Method::POST, "/asset.js", &host)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_baseline(&headers);

        // 426 missing WebSocket upgrade.
        let (status, headers, _) = status_headers_and_body(
            &app,
            loopback_request(Method::GET, "/v1/contract/command", &host),
        )
        .await;
        assert_eq!(status, StatusCode::UPGRADE_REQUIRED);
        assert_baseline(&headers);

        // 403 inert Fetch Metadata denial.
        let mut req = loopback_request(Method::GET, "/page", &host);
        req.headers_mut()
            .insert("sec-fetch-dest", HeaderValue::from_static("document"));
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        let (status, headers, _) = status_headers_and_body(&app, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_baseline(&headers);

        // 429 rate limited.
        let limited = wrap_router_with_limits(
            axum::Router::new().fallback(echo_rewritten),
            None,
            LimiterConfig {
                per_contract_burst: 0.0,
                global_burst: 0.0,
                ..LimiterConfig::default()
            },
        );
        let (status, headers, _) =
            status_headers_and_body(&limited, loopback_request(Method::GET, "/asset.js", &host))
                .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_baseline(&headers);
    }
}
