//! External fetch broker (RFC §9, disabled by default).
//!
//! Apps never supply URLs, hosts, headers or credentials. They name a
//! registered endpoint and pass schema-validated parameters. DNS answers are
//! vetted for public addresses only and pinned into the HTTP client so the
//! request cannot trigger a second lookup. Redirects, proxies, cookies and
//! connection reuse are disabled. Response bytes are bounded both before and
//! after decompression, validated against a small JSON schema subset, and
//! returned as parsed data only.
//!
//! Limitations:
//! - DNS resolution still uses the OS resolver; every answer is vetted and
//!   pinned, and any unexpected follow-up lookup from reqwest is refused.
//! - Revocation during an in-flight request is enforced by discarding the
//!   result on the post-fetch authorization check and by the 10s total timeout;
//!   the broker does not own a push-based revocation signal.
//! - No real endpoints are registered here. The `weather.current` endpoint is a
//!   test-only illustrative fixture.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use flate2::read::{DeflateDecoder, GzDecoder};
use freenet_stdlib::prelude::ContractInstanceId;
use futures::StreamExt;
use parking_lot::Mutex;
use reqwest::Url;
use reqwest::header::{
    ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, HeaderMap, HeaderValue,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::Instant;

use super::SecurityCore;
use super::types::{
    Denial, DenialReason, EndpointId, Operation, Scope, ScopeGrant, SessionId, TargetId,
};

// ---------------------------------------------------------------------------
// Limits (RFC §9 initial tuning values)
// ---------------------------------------------------------------------------

pub const MAX_CONCURRENT_PER_APP: usize = 2;
pub const MAX_REQUESTS_PER_MINUTE: u32 = 10;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_COMPRESSED_BYTES: usize = 256 * 1024;
pub const MAX_DECODED_BYTES: usize = 1024 * 1024;
pub const MAX_DECOMPRESSION_RATIO: usize = 32;
pub const MAX_JSON_DEPTH: usize = 32;

pub const MAX_ENDPOINTS: usize = 64;
pub const MAX_ENDPOINT_PARAMS: usize = 16;
pub const MAX_PARAM_NAME_LEN: usize = 64;
pub const MAX_PATH_LEN: usize = 256;
pub const MAX_RESPONSE_SCHEMA_DEPTH: usize = 8;
pub const MAX_RESPONSE_ARRAY_ITEMS: usize = 4096;
pub const MAX_RESPONSE_STRING_LEN: usize = MAX_DECODED_BYTES;
pub const MAX_APP_BUDGETS: usize = 1024;
pub const APP_BUDGET_IDLE_TTL: Duration = Duration::from_secs(5 * 60);
pub const MAX_AUDIT_RECORDS: usize = 1024;

// ---------------------------------------------------------------------------
// Errors and audit
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error("external fetch broker is disabled")]
    Disabled,
    #[error("malformed external fetch request")]
    InvalidRequest,
    #[error("invalid endpoint id")]
    InvalidEndpoint,
    #[error("unknown endpoint")]
    UnknownEndpoint,
    #[error("invalid endpoint parameters")]
    InvalidParam,
    #[error("permission denied")]
    PermissionDenied,
    #[error("authorization revoked")]
    Revoked,
    #[error("too many concurrent fetches")]
    Busy,
    #[error("fetch rate limit exceeded")]
    RateLimited,
    #[error("resolved address rejected by network policy")]
    DnsPolicy,
    #[error("outbound connection failed")]
    Connect,
    #[error("fetch timed out")]
    Timeout,
    #[error("outbound redirect rejected")]
    Redirect,
    #[error("upstream returned HTTP {0}")]
    UpstreamStatus(u16),
    #[error("response content type rejected")]
    ContentType,
    #[error("response body too large")]
    TooLarge,
    #[error("response compressed encoding rejected")]
    UnsupportedEncoding,
    #[error("response decompression failed or exceeded ratio")]
    Decompression,
    #[error("response was not valid JSON")]
    InvalidJson,
    #[error("response JSON exceeded depth limit")]
    JsonDepth,
    #[error("response did not match endpoint schema")]
    SchemaMismatch,
    #[error("outbound transport failed")]
    Transport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    #[error("invalid endpoint hostname")]
    InvalidHost,
    #[error("invalid endpoint path")]
    InvalidPath,
    #[error("invalid endpoint parameter schema")]
    InvalidParamSchema,
    #[error("invalid endpoint response schema")]
    InvalidResponseSchema,
    #[error("duplicate endpoint")]
    DuplicateEndpoint,
    #[error("endpoint registry is full")]
    RegistryFull,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditCategory {
    Disabled,
    Invalid,
    Denied,
    RateLimited,
    Busy,
    DnsRejected,
    Timeout,
    Redirect,
    UpstreamFailed,
    ResponseRejected,
    Revoked,
    Success,
}

impl AuditCategory {
    fn from_error(err: &FetchError) -> Self {
        match err {
            FetchError::Disabled => AuditCategory::Disabled,
            FetchError::InvalidRequest
            | FetchError::InvalidEndpoint
            | FetchError::UnknownEndpoint
            | FetchError::InvalidParam => AuditCategory::Invalid,
            FetchError::PermissionDenied => AuditCategory::Denied,
            FetchError::Revoked => AuditCategory::Revoked,
            FetchError::RateLimited => AuditCategory::RateLimited,
            FetchError::Busy => AuditCategory::Busy,
            FetchError::DnsPolicy => AuditCategory::DnsRejected,
            FetchError::Timeout => AuditCategory::Timeout,
            FetchError::Redirect => AuditCategory::Redirect,
            FetchError::Connect
            | FetchError::Transport
            | FetchError::UpstreamStatus(_)
            | FetchError::UnsupportedEncoding => AuditCategory::UpstreamFailed,
            FetchError::ContentType
            | FetchError::TooLarge
            | FetchError::Decompression
            | FetchError::InvalidJson
            | FetchError::JsonDepth
            | FetchError::SchemaMismatch => AuditCategory::ResponseRejected,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LatencyBucket {
    Under10Ms,
    Under100Ms,
    Under1s,
    OneSecondOrMore,
}

impl LatencyBucket {
    pub fn from_duration(elapsed: Duration) -> Self {
        if elapsed < Duration::from_millis(10) {
            LatencyBucket::Under10Ms
        } else if elapsed < Duration::from_millis(100) {
            LatencyBucket::Under100Ms
        } else if elapsed < Duration::from_secs(1) {
            LatencyBucket::Under1s
        } else {
            LatencyBucket::OneSecondOrMore
        }
    }
}

/// Audit record contains only aggregate data: no endpoint, parameter, URL or
/// token values are retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub category: AuditCategory,
    pub latency: LatencyBucket,
    pub bytes: usize,
}

// ---------------------------------------------------------------------------
// Typed wire request and response
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum ExternalFetchOp {
    #[serde(rename = "external.get")]
    ExternalGet,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExternalFetchRequest {
    pub op: ExternalFetchOp,
    pub endpoint: String,
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
}

impl ExternalFetchRequest {
    pub fn parse_json(input: &str) -> Result<Self, FetchError> {
        serde_json::from_str(input).map_err(|_| FetchError::InvalidRequest)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExternalFetchResponse {
    pub endpoint: EndpointId,
    pub data: Value,
}

// ---------------------------------------------------------------------------
// Endpoint registry and schemas
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamPattern {
    AsciiAlnum,
    AsciiAlnumSpace,
    AsciiAlnumDashUnderscoreDot,
    LowercaseSlug,
}

impl ParamPattern {
    fn matches(self, value: &str) -> bool {
        match self {
            ParamPattern::AsciiAlnum => value.bytes().all(|b| b.is_ascii_alphanumeric()),
            ParamPattern::AsciiAlnumSpace => value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b' '),
            ParamPattern::AsciiAlnumDashUnderscoreDot => value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            ParamPattern::LowercaseSlug => value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum ParamSpec {
    String {
        min_len: usize,
        max_len: usize,
        pattern: ParamPattern,
        allowed: Option<Vec<String>>,
    },
    Integer {
        min: i64,
        max: i64,
    },
    Number {
        min: f64,
        max: f64,
    },
}

pub type ParamSchema = BTreeMap<String, ParamSpec>;

#[derive(Clone, Debug, PartialEq)]
pub enum ResponseSchema {
    Object(BTreeMap<String, ResponseSchema>),
    Array {
        item: Box<ResponseSchema>,
        max_items: usize,
    },
    String {
        max_len: usize,
    },
    Integer {
        min: Option<i64>,
        max: Option<i64>,
    },
    Number {
        min: Option<f64>,
        max: Option<f64>,
    },
    Boolean,
    Enum(Vec<String>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct EndpointSpec {
    pub id: EndpointId,
    pub host: String,
    pub path: String,
    pub params: ParamSchema,
    pub response: ResponseSchema,
}

impl EndpointSpec {
    fn validate(&self) -> Result<(), RegistryError> {
        validate_host(&self.host)?;
        validate_path(&self.path)?;
        if self.params.len() > MAX_ENDPOINT_PARAMS {
            return Err(RegistryError::InvalidParamSchema);
        }
        for (name, spec) in &self.params {
            validate_param_name(name).map_err(|_| RegistryError::InvalidParamSchema)?;
            validate_param_spec(spec).map_err(|_| RegistryError::InvalidParamSchema)?;
        }
        validate_response_schema(&self.response, 0)
            .map_err(|_| RegistryError::InvalidResponseSchema)?;
        Ok(())
    }

    fn validate_params(
        &self,
        raw: &BTreeMap<String, Value>,
    ) -> Result<ValidatedParams, FetchError> {
        for key in raw.keys() {
            if !self.params.contains_key(key) {
                return Err(FetchError::InvalidParam);
            }
        }
        let mut validated = BTreeMap::new();
        for (name, spec) in &self.params {
            let value = raw.get(name).ok_or(FetchError::InvalidParam)?;
            let text = validate_param_value(spec, value)?;
            validated.insert(name.clone(), text);
        }
        Ok(ValidatedParams(validated))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ValidatedParams(BTreeMap<String, String>);

#[derive(Clone, Debug)]
pub struct EndpointRegistry {
    endpoints: BTreeMap<String, EndpointSpec>,
}

impl Default for EndpointRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl EndpointRegistry {
    pub fn new() -> Self {
        Self {
            endpoints: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, spec: EndpointSpec) -> Result<(), RegistryError> {
        spec.validate()?;
        if self.endpoints.contains_key(spec.id.as_str()) {
            return Err(RegistryError::DuplicateEndpoint);
        }
        if self.endpoints.len() >= MAX_ENDPOINTS {
            return Err(RegistryError::RegistryFull);
        }
        self.endpoints.insert(spec.id.as_str().to_string(), spec);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&EndpointSpec> {
        self.endpoints.get(id)
    }
}

fn validate_host(host: &str) -> Result<(), RegistryError> {
    if host.is_empty() || host.len() > 253 || host != host.to_ascii_lowercase() {
        return Err(RegistryError::InvalidHost);
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err(RegistryError::InvalidHost);
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(RegistryError::InvalidHost);
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(RegistryError::InvalidHost);
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err(RegistryError::InvalidHost);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(RegistryError::InvalidHost);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(RegistryError::InvalidHost);
        }
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<(), RegistryError> {
    if path.is_empty() || path.len() > MAX_PATH_LEN || !path.starts_with('/') {
        return Err(RegistryError::InvalidPath);
    }
    if path.contains("//") {
        return Err(RegistryError::InvalidPath);
    }
    for segment in path.split('/').skip(1) {
        if segment == "." || segment == ".." {
            return Err(RegistryError::InvalidPath);
        }
        if segment.is_empty() {
            continue;
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
        {
            return Err(RegistryError::InvalidPath);
        }
    }
    Ok(())
}

fn validate_param_name(name: &str) -> Result<(), ()> {
    if name.is_empty() || name.len() > MAX_PARAM_NAME_LEN {
        return Err(());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(());
    }
    Ok(())
}

fn validate_param_spec(spec: &ParamSpec) -> Result<(), ()> {
    match spec {
        ParamSpec::String {
            min_len,
            max_len,
            pattern,
            allowed,
        } => {
            if min_len > max_len || *max_len > 4096 {
                return Err(());
            }
            if let Some(values) = allowed {
                if values.is_empty() {
                    return Err(());
                }
                for value in values {
                    if value.chars().count() > *max_len
                        || value.len() < *min_len
                        || value.chars().any(char::is_control)
                        || !pattern.matches(value)
                    {
                        return Err(());
                    }
                }
            }
        }
        ParamSpec::Integer { min, max } => {
            if min > max {
                return Err(());
            }
        }
        ParamSpec::Number { min, max } => {
            if !min.is_finite() || !max.is_finite() || min > max {
                return Err(());
            }
        }
    }
    Ok(())
}

fn validate_param_value(spec: &ParamSpec, value: &Value) -> Result<String, FetchError> {
    match spec {
        ParamSpec::String {
            min_len,
            max_len,
            pattern,
            allowed,
        } => {
            let s = value.as_str().ok_or(FetchError::InvalidParam)?;
            let len = s.chars().count();
            if len < *min_len || len > *max_len || s.chars().any(char::is_control) {
                return Err(FetchError::InvalidParam);
            }
            if !pattern.matches(s) {
                return Err(FetchError::InvalidParam);
            }
            if let Some(values) = allowed {
                if !values.iter().any(|v| v == s) {
                    return Err(FetchError::InvalidParam);
                }
            }
            Ok(s.to_string())
        }
        ParamSpec::Integer { min, max } => {
            let n = value.as_i64().ok_or(FetchError::InvalidParam)?;
            if !(*min..=*max).contains(&n) {
                return Err(FetchError::InvalidParam);
            }
            Ok(n.to_string())
        }
        ParamSpec::Number { min, max } => {
            let n = value.as_f64().ok_or(FetchError::InvalidParam)?;
            if !n.is_finite() || !(*min..=*max).contains(&n) {
                return Err(FetchError::InvalidParam);
            }
            Ok(n.to_string())
        }
    }
}

fn validate_response_schema(schema: &ResponseSchema, depth: usize) -> Result<(), ()> {
    if depth > MAX_RESPONSE_SCHEMA_DEPTH {
        return Err(());
    }
    match schema {
        ResponseSchema::Object(fields) => {
            if fields.len() > 64 {
                return Err(());
            }
            for (name, field) in fields {
                validate_param_name(name)?;
                validate_response_schema(field, depth + 1)?;
            }
        }
        ResponseSchema::Array { item, max_items } => {
            if *max_items == 0 || *max_items > MAX_RESPONSE_ARRAY_ITEMS {
                return Err(());
            }
            validate_response_schema(item, depth + 1)?;
        }
        ResponseSchema::String { max_len } => {
            if *max_len == 0 || *max_len > MAX_RESPONSE_STRING_LEN {
                return Err(());
            }
        }
        ResponseSchema::Integer { min, max } => {
            if let (Some(lo), Some(hi)) = (*min, *max) {
                if lo > hi {
                    return Err(());
                }
            }
        }
        ResponseSchema::Number { min, max } => {
            if let Some(v) = *min {
                if !v.is_finite() {
                    return Err(());
                }
            }
            if let Some(v) = *max {
                if !v.is_finite() {
                    return Err(());
                }
            }
            if let (Some(lo), Some(hi)) = (*min, *max) {
                if lo > hi {
                    return Err(());
                }
            }
        }
        ResponseSchema::Boolean => {}
        ResponseSchema::Enum(values) => {
            if values.is_empty() || values.len() > 256 {
                return Err(());
            }
            for value in values {
                if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                    return Err(());
                }
            }
        }
    }
    Ok(())
}

impl ResponseSchema {
    fn validate(&self, value: &Value) -> bool {
        match self {
            ResponseSchema::Object(fields) => {
                let Some(map) = value.as_object() else {
                    return false;
                };
                if map.len() != fields.len() {
                    return false;
                }
                fields.iter().all(|(name, schema)| {
                    map.get(name)
                        .map(|field_value| schema.validate(field_value))
                        .unwrap_or(false)
                })
            }
            ResponseSchema::Array { item, max_items } => {
                let Some(values) = value.as_array() else {
                    return false;
                };
                values.len() <= *max_items && values.iter().all(|v| item.validate(v))
            }
            ResponseSchema::String { max_len } => value
                .as_str()
                .map(|s| s.chars().count() <= *max_len)
                .unwrap_or(false),
            ResponseSchema::Integer { min, max } => {
                let Some(n) = value.as_i64() else {
                    return false;
                };
                let above = match min {
                    Some(lo) => n >= *lo,
                    None => true,
                };
                let below = match max {
                    Some(hi) => n <= *hi,
                    None => true,
                };
                above && below
            }
            ResponseSchema::Number { min, max } => {
                let Some(n) = value.as_f64() else {
                    return false;
                };
                let above = match min {
                    Some(lo) => n >= *lo,
                    None => true,
                };
                let below = match max {
                    Some(hi) => n <= *hi,
                    None => true,
                };
                n.is_finite() && above && below
            }
            ResponseSchema::Boolean => value.is_boolean(),
            ResponseSchema::Enum(values) => value
                .as_str()
                .map(|s| values.iter().any(|allowed| allowed == s))
                .unwrap_or(false),
        }
    }
}

// ---------------------------------------------------------------------------
// URL construction and validation
// ---------------------------------------------------------------------------

fn build_url(spec: &EndpointSpec, params: &ValidatedParams) -> Result<Url, FetchError> {
    let base = format!("https://{}{}", spec.host, spec.path);
    let mut url = Url::parse(&base).map_err(|_| FetchError::InvalidRequest)?;
    {
        let mut query = url.query_pairs_mut();
        for (name, value) in &params.0 {
            query.append_pair(name, value);
        }
    }
    validate_outbound_url(&url, spec)?;
    Ok(url)
}

fn validate_outbound_url(url: &Url, spec: &EndpointSpec) -> Result<(), FetchError> {
    if url.scheme() != "https" {
        return Err(FetchError::InvalidRequest);
    }
    if url.host_str() != Some(spec.host.as_str()) {
        return Err(FetchError::InvalidRequest);
    }
    if url.port_or_known_default() != Some(443) {
        return Err(FetchError::InvalidRequest);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(FetchError::InvalidRequest);
    }
    if url.fragment().is_some() {
        return Err(FetchError::InvalidRequest);
    }
    if url.path() != spec.path {
        return Err(FetchError::InvalidRequest);
    }
    let mut count = 0usize;
    for (name, _) in url.query_pairs() {
        count += 1;
        if count > spec.params.len() || !spec.params.contains_key(name.as_ref()) {
            return Err(FetchError::InvalidRequest);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// DNS/IP policy
// ---------------------------------------------------------------------------

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    if a == 169 && b == 254 {
        return false;
    }
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    if a == 192 && b == 168 {
        return false;
    }
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return false;
    }
    if a == 192 && b == 88 && c == 99 {
        return false;
    }
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    if a == 198 && b == 51 && c == 100 {
        return false;
    }
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    true
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    // Reject IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96) forms
    // outright, even when the embedded IPv4 address is public.
    if seg[0] == 0
        && seg[1] == 0
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && (seg[5] == 0 || seg[5] == 0xffff)
    {
        return false;
    }
    // Start from global unicast 2000::/3.
    if seg[0] & 0xe000 != 0x2000 {
        return false;
    }
    // 2001::/32 Teredo and 2001:2::/48 benchmarking.
    if seg[0] == 0x2001 && (seg[1] == 0 || seg[1] == 2) {
        return false;
    }
    // 2001:db8::/32 documentation.
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    // 2001:10::/28 and 2001:20::/28 (ORCHID).
    if seg[0] == 0x2001 && (seg[1] & 0xfff0 == 0x0010 || seg[1] & 0xfff0 == 0x0020) {
        return false;
    }
    // 2002::/16 6to4 can embed non-public IPv4.
    if seg[0] == 0x2002 {
        return false;
    }
    // 3fff::/20 documentation.
    if seg[0] & 0xfff0 == 0x3ff0 {
        return false;
    }
    true
}

/// Whether an IP address is a globally routable public unicast address.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

/// Vet every resolved address and pin them to port 443. Any non-public address
/// rejects the whole answer set (no mixed public/non-public results).
pub fn vet_resolved_addresses(addrs: &[IpAddr]) -> Result<Vec<SocketAddr>, FetchError> {
    if addrs.is_empty() {
        return Err(FetchError::DnsPolicy);
    }
    let mut vetted = Vec::with_capacity(addrs.len());
    for ip in addrs {
        if !is_public_ip(*ip) {
            return Err(FetchError::DnsPolicy);
        }
        let socket = SocketAddr::new(*ip, 443);
        if !vetted.contains(&socket) {
            vetted.push(socket);
        }
    }
    if vetted.is_empty() {
        return Err(FetchError::DnsPolicy);
    }
    Ok(vetted)
}

/// Injectable resolver interface. The production implementation uses the OS
/// resolver; all answers are vetted and pinned before any connection.
pub trait HostResolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, FetchError>> + Send + 'a>>;
}

pub struct SystemResolver;

impl HostResolver for SystemResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, FetchError>> + Send + 'a>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, 443u16))
                .await
                .map_err(|_| FetchError::DnsPolicy)?;
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            if ips.is_empty() {
                return Err(FetchError::DnsPolicy);
            }
            Ok(ips)
        })
    }
}

struct RejectAllResolver;

impl reqwest::dns::Resolve for RejectAllResolver {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async {
            let err: Box<dyn std::error::Error + Send + Sync> = Box::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "unplanned DNS lookup rejected by broker",
            ));
            let result: Result<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>> =
                Err(err);
            result
        })
    }
}

// ---------------------------------------------------------------------------
// Fetch budget (per-app concurrency + rate)
// ---------------------------------------------------------------------------

struct AppBudgetState {
    tokens: f64,
    last_refill: Instant,
    active: usize,
    last_seen: Instant,
}

/// Bounded per-app fetch budget: at most 2 concurrent calls and 10 calls per
/// minute, with idle/oldest eviction to keep tracked apps bounded.
pub struct FetchBudget {
    apps: Arc<DashMap<ContractInstanceId, AppBudgetState>>,
    max_concurrent: usize,
    capacity: f64,
    refill_per_second: f64,
    max_entries: usize,
    idle_ttl: Duration,
}

impl Default for FetchBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl FetchBudget {
    pub fn new() -> Self {
        Self {
            apps: Arc::new(DashMap::new()),
            max_concurrent: MAX_CONCURRENT_PER_APP,
            capacity: MAX_REQUESTS_PER_MINUTE as f64,
            refill_per_second: MAX_REQUESTS_PER_MINUTE as f64 / 60.0,
            max_entries: MAX_APP_BUDGETS,
            idle_ttl: APP_BUDGET_IDLE_TTL,
        }
    }

    fn evict_slot(&self, now: Instant) {
        if self.apps.len() < self.max_entries {
            return;
        }
        let mut idle = Vec::new();
        let mut oldest: Option<(ContractInstanceId, Instant)> = None;
        for entry in self.apps.iter() {
            let state = entry.value();
            if state.active != 0 {
                continue;
            }
            if now >= state.last_seen + self.idle_ttl {
                idle.push(*entry.key());
            } else if oldest.map(|(_, t)| state.last_seen < t).unwrap_or(true) {
                oldest = Some((*entry.key(), state.last_seen));
            }
        }
        for key in idle {
            self.apps.remove(&key);
        }
        if self.apps.len() >= self.max_entries {
            if let Some((key, _)) = oldest {
                self.apps.remove(&key);
            }
        }
    }

    fn acquire(&self, app: ContractInstanceId, now: Instant) -> Result<AppBudgetGuard, FetchError> {
        if !self.apps.contains_key(&app) && self.apps.len() >= self.max_entries {
            self.evict_slot(now);
            if self.apps.len() >= self.max_entries {
                return Err(FetchError::Busy);
            }
        }
        let mut entry = self.apps.entry(app).or_insert_with(|| AppBudgetState {
            tokens: self.capacity,
            last_refill: now,
            active: 0,
            last_seen: now,
        });
        let state = entry.value_mut();
        if now >= state.last_refill {
            let elapsed = now - state.last_refill;
            state.tokens =
                (state.tokens + elapsed.as_secs_f64() * self.refill_per_second).min(self.capacity);
            state.last_refill = now;
        }
        state.last_seen = now;
        if state.active >= self.max_concurrent {
            return Err(FetchError::Busy);
        }
        if state.tokens < 1.0 {
            return Err(FetchError::RateLimited);
        }
        state.tokens -= 1.0;
        state.active += 1;
        drop(entry);
        Ok(AppBudgetGuard {
            apps: self.apps.clone(),
            app,
        })
    }

    pub fn tracked_apps(&self) -> usize {
        self.apps.len()
    }
}

struct AppBudgetGuard {
    apps: Arc<DashMap<ContractInstanceId, AppBudgetState>>,
    app: ContractInstanceId,
}

impl std::fmt::Debug for AppBudgetGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppBudgetGuard")
            .field("app", &self.app)
            .finish()
    }
}

impl Drop for AppBudgetGuard {
    fn drop(&mut self) {
        if let Some(mut entry) = self.apps.get_mut(&self.app) {
            let state = entry.value_mut();
            state.active = state.active.saturating_sub(1);
        }
    }
}

// ---------------------------------------------------------------------------
// Response decoding and typed parsing
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContentEncoding {
    Identity,
    Gzip,
    Deflate,
}

fn is_json_content_type(value: Option<&str>) -> bool {
    let Some(raw) = value else {
        return false;
    };
    let essence = raw.split(';').next().map(str::trim).unwrap_or("");
    essence.eq_ignore_ascii_case("application/json")
}

fn parse_content_encoding(value: Option<&str>) -> Result<ContentEncoding, FetchError> {
    let Some(raw) = value else {
        return Ok(ContentEncoding::Identity);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("identity") {
        Ok(ContentEncoding::Identity)
    } else if trimmed.eq_ignore_ascii_case("gzip") || trimmed.eq_ignore_ascii_case("x-gzip") {
        Ok(ContentEncoding::Gzip)
    } else if trimmed.eq_ignore_ascii_case("deflate") {
        Ok(ContentEncoding::Deflate)
    } else {
        Err(FetchError::UnsupportedEncoding)
    }
}

fn read_bounded_decoded<R: Read>(
    reader: &mut R,
    ratio_limit: usize,
) -> Result<Vec<u8>, FetchError> {
    let mut output = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let read = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(FetchError::Decompression),
        };
        let total = output.len().saturating_add(read);
        if total > MAX_DECODED_BYTES {
            return Err(FetchError::TooLarge);
        }
        if total > ratio_limit {
            return Err(FetchError::Decompression);
        }
        output.extend_from_slice(&buf[..read]);
    }
    Ok(output)
}

fn decode_body(encoded: &[u8], encoding: ContentEncoding) -> Result<Vec<u8>, FetchError> {
    if encoded.len() > MAX_COMPRESSED_BYTES {
        return Err(FetchError::TooLarge);
    }
    match encoding {
        ContentEncoding::Identity => {
            if encoded.len() > MAX_DECODED_BYTES {
                return Err(FetchError::TooLarge);
            }
            Ok(encoded.to_vec())
        }
        ContentEncoding::Gzip => {
            let ratio_limit = encoded.len().saturating_mul(MAX_DECOMPRESSION_RATIO);
            let mut decoder = GzDecoder::new(encoded);
            read_bounded_decoded(&mut decoder, ratio_limit)
        }
        ContentEncoding::Deflate => {
            let ratio_limit = encoded.len().saturating_mul(MAX_DECOMPRESSION_RATIO);
            let mut decoder = DeflateDecoder::new(encoded);
            read_bounded_decoded(&mut decoder, ratio_limit)
        }
    }
}

fn json_depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(json_depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(json_depth).max().unwrap_or(0),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => 1,
    }
}

fn parse_typed_response(spec: &EndpointSpec, decoded: &[u8]) -> Result<Value, FetchError> {
    if decoded.len() > MAX_DECODED_BYTES {
        return Err(FetchError::TooLarge);
    }
    let value: Value = serde_json::from_slice(decoded).map_err(|_| FetchError::InvalidJson)?;
    if json_depth(&value) > MAX_JSON_DEPTH {
        return Err(FetchError::JsonDepth);
    }
    if !spec.response.validate(&value) {
        return Err(FetchError::SchemaMismatch);
    }
    Ok(value)
}

async fn with_deadline<F: Future>(duration: Duration, future: F) -> Result<F::Output, FetchError> {
    match tokio::time::timeout(duration, future).await {
        Ok(output) => Ok(output),
        Err(_) => Err(FetchError::Timeout),
    }
}

async fn read_body_limited(response: reqwest::Response) -> Result<Vec<u8>, FetchError> {
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| FetchError::Transport)?;
        if body.len().saturating_add(chunk.len()) > MAX_COMPRESSED_BYTES {
            return Err(FetchError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn map_reqwest_error(err: &reqwest::Error) -> FetchError {
    if err.is_timeout() {
        FetchError::Timeout
    } else if err.is_connect() {
        FetchError::Connect
    } else if err.is_redirect() {
        FetchError::Redirect
    } else {
        FetchError::Transport
    }
}

async fn fetch_http_bytes(
    url: &Url,
    host: &str,
    vetted: &[SocketAddr],
) -> Result<Vec<u8>, FetchError> {
    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate"));

    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
        .pool_max_idle_per_host(0)
        .resolve_to_addrs(host, vetted)
        .dns_resolver(Arc::new(RejectAllResolver))
        .default_headers(headers)
        .build()
        .map_err(|_| FetchError::Transport)?;

    let future = async {
        let response = client
            .get(url.clone())
            .send()
            .await
            .map_err(|err| map_reqwest_error(&err))?;
        if response.status().is_redirection() {
            return Err(FetchError::Redirect);
        }
        if response.status() != reqwest::StatusCode::OK {
            return Err(FetchError::UpstreamStatus(response.status().as_u16()));
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        if !is_json_content_type(content_type) {
            return Err(FetchError::ContentType);
        }
        let encoding = parse_content_encoding(
            response
                .headers()
                .get(CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
        )?;
        if let Some(length) = response.content_length() {
            if length > MAX_COMPRESSED_BYTES as u64 {
                return Err(FetchError::TooLarge);
            }
        }
        let encoded = read_body_limited(response).await?;
        decode_body(&encoded, encoding)
    };

    match with_deadline(TOTAL_TIMEOUT, future).await {
        Ok(result) => result,
        Err(err) => Err(err),
    }
}

// ---------------------------------------------------------------------------
// Broker
// ---------------------------------------------------------------------------

struct PreparedFetch {
    spec: EndpointSpec,
    endpoint_id: EndpointId,
    operation: Operation,
    params: ValidatedParams,
    _guard: AppBudgetGuard,
}

pub struct ExternalFetchBroker {
    registry: EndpointRegistry,
    enabled: bool,
    budget: FetchBudget,
    resolver: Arc<dyn HostResolver>,
    audit: Mutex<VecDeque<AuditRecord>>,
}

impl ExternalFetchBroker {
    /// Disabled by default: callers pass `enabled = false` unless tests or an
    /// explicitly opted-in deployment construct it enabled.
    pub fn new(registry: EndpointRegistry, enabled: bool) -> Self {
        Self::with_resolver(registry, enabled, Arc::new(SystemResolver))
    }

    /// Explicit opt-in constructor for tests; production wiring must pass an
    /// operator-controlled flag to `new`.
    pub fn enabled_for_tests(registry: EndpointRegistry) -> Self {
        Self::new(registry, true)
    }

    pub fn with_resolver(
        registry: EndpointRegistry,
        enabled: bool,
        resolver: Arc<dyn HostResolver>,
    ) -> Self {
        Self {
            registry,
            enabled,
            budget: FetchBudget::new(),
            resolver,
            audit: Mutex::new(VecDeque::new()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn audit_records(&self) -> Vec<AuditRecord> {
        self.audit.lock().iter().copied().collect()
    }

    fn record_audit(&self, record: AuditRecord) {
        let mut audit = self.audit.lock();
        if audit.len() >= MAX_AUDIT_RECORDS {
            audit.pop_front();
        }
        audit.push_back(record);
    }

    fn prepare_fetch(
        &self,
        security: &SecurityCore,
        session_id: SessionId,
        req: &ExternalFetchRequest,
        now: Instant,
    ) -> Result<PreparedFetch, FetchError> {
        if !self.enabled {
            return Err(FetchError::Disabled);
        }
        let endpoint_id =
            EndpointId::new(req.endpoint.as_str()).map_err(|_| FetchError::InvalidEndpoint)?;
        let spec = self
            .registry
            .get(endpoint_id.as_str())
            .ok_or(FetchError::UnknownEndpoint)?
            .clone();
        let params = spec.validate_params(&req.params)?;
        let operation = Operation::ExternalGet(endpoint_id.clone());
        let permit = security
            .authorize(session_id, &operation, now)
            .map_err(map_pre_auth_denial)?;
        let app = *permit.principal().app();
        let guard = self.budget.acquire(app, now)?;
        Ok(PreparedFetch {
            spec,
            endpoint_id,
            operation,
            params,
            _guard: guard,
        })
    }

    fn complete_fetch(
        &self,
        security: &SecurityCore,
        session_id: SessionId,
        prepared: &PreparedFetch,
        decoded: &[u8],
        now: Instant,
    ) -> Result<ExternalFetchResponse, FetchError> {
        security
            .authorize(session_id, &prepared.operation, now)
            .map_err(|_| FetchError::Revoked)?;
        let data = parse_typed_response(&prepared.spec, decoded)?;
        security
            .authorize(session_id, &prepared.operation, now)
            .map_err(|_| FetchError::Revoked)?;
        Ok(ExternalFetchResponse {
            endpoint: prepared.endpoint_id.clone(),
            data,
        })
    }

    /// Authorize, validate, fetch and re-check authorization before returning
    /// parsed data. Any failure records only an aggregate audit entry.
    pub async fn authorize_and_fetch(
        &self,
        security: &SecurityCore,
        session_id: SessionId,
        req: &ExternalFetchRequest,
        now: Instant,
    ) -> Result<ExternalFetchResponse, FetchError> {
        // Network broker runs on the HTTP/client path; tokio's clock is what
        // its request timeouts use, so latency bucketing uses the same clock.
        let started = tokio::time::Instant::now();
        let result = self
            .authorize_and_fetch_inner(security, session_id, req, now)
            .await;
        let (category, bytes) = match &result {
            Ok((_, bytes)) => (AuditCategory::Success, *bytes),
            Err(err) => (AuditCategory::from_error(err), 0),
        };
        self.record_audit(AuditRecord {
            category,
            latency: LatencyBucket::from_duration(started.elapsed()),
            bytes,
        });
        result.map(|(response, _)| response)
    }

    async fn authorize_and_fetch_inner(
        &self,
        security: &SecurityCore,
        session_id: SessionId,
        req: &ExternalFetchRequest,
        now: Instant,
    ) -> Result<(ExternalFetchResponse, usize), FetchError> {
        let prepared = self.prepare_fetch(security, session_id, req, now)?;
        let url = build_url(&prepared.spec, &prepared.params)?;
        let resolved = self.resolver.resolve(&prepared.spec.host).await?;
        let vetted = vet_resolved_addresses(&resolved)?;
        let decoded = fetch_http_bytes(&url, &prepared.spec.host, &vetted).await?;
        let response = self.complete_fetch(security, session_id, &prepared, &decoded, now)?;
        Ok((response, decoded.len()))
    }
}

fn map_pre_auth_denial(denial: Denial) -> FetchError {
    match denial.reason() {
        DenialReason::Revoked | DenialReason::EpochMismatch | DenialReason::Closed => {
            FetchError::Revoked
        }
        DenialReason::Unauthenticated
        | DenialReason::NotReady
        | DenialReason::Expired
        | DenialReason::IdleTimeout
        | DenialReason::RevisionMismatch
        | DenialReason::OriginMismatch
        | DenialReason::TicketInvalid
        | DenialReason::TicketExpired
        | DenialReason::TicketReplayed
        | DenialReason::AudienceMismatch
        | DenialReason::PermissionDenied
        | DenialReason::UnsupportedOperation
        | DenialReason::MalformedRequest
        | DenialReason::RateLimited
        | DenialReason::StorageUnavailable
        | DenialReason::Capacity => FetchError::PermissionDenied,
    }
}

/// Convenience scope grant for an endpoint id, used by tests and callers.
pub fn endpoint_scope_grant(endpoint: &EndpointId) -> ScopeGrant {
    ScopeGrant::new(Scope::ExternalGet, TargetId::from_endpoint(endpoint))
}

// ---------------------------------------------------------------------------
// Test registry fixture
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) fn test_weather_endpoint() -> EndpointSpec {
    let mut params = ParamSchema::new();
    params.insert(
        "city".to_string(),
        ParamSpec::String {
            min_len: 1,
            max_len: 64,
            pattern: ParamPattern::AsciiAlnumSpace,
            allowed: None,
        },
    );
    params.insert("days".to_string(), ParamSpec::Integer { min: 1, max: 7 });
    let mut fields = BTreeMap::new();
    fields.insert(
        "temperature_c".to_string(),
        ResponseSchema::Number {
            min: Some(-100.0),
            max: Some(100.0),
        },
    );
    fields.insert(
        "condition".to_string(),
        ResponseSchema::String { max_len: 32 },
    );
    fields.insert(
        "forecast_days".to_string(),
        ResponseSchema::Array {
            item: Box::new(ResponseSchema::Integer {
                min: Some(-100),
                max: Some(100),
            }),
            max_items: 7,
        },
    );
    EndpointSpec {
        id: EndpointId::new("weather.current").expect("valid fixture endpoint id"),
        host: "api.weather.example".to_string(),
        path: "/v1/current".to_string(),
        params,
        response: ResponseSchema::Object(fields),
    }
}

#[cfg(test)]
pub(crate) fn test_registry() -> EndpointRegistry {
    let mut registry = EndpointRegistry::new();
    registry
        .register(test_weather_endpoint())
        .expect("valid fixture registry");
    registry
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::contract_security::types::{
        BundleDigest, Principal, ProfileId, ScopeSet, ValidatedOrigin,
    };
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn now() -> Instant {
        Instant::now()
    }

    fn app(n: u8) -> ContractInstanceId {
        ContractInstanceId::new([n; 32])
    }

    fn setup_security(
        with_scope: bool,
    ) -> (SecurityCore, SessionId, ProfileId, ContractInstanceId) {
        let security = SecurityCore::new();
        let profile = ProfileId::new("profile-test");
        let app_id = app(7);
        let mut scopes = ScopeSet::new();
        if with_scope {
            let endpoint = EndpointId::new("weather.current").unwrap();
            scopes.insert(endpoint_scope_grant(&endpoint));
        }
        let principal = Principal::new(
            profile.clone(),
            app_id,
            BundleDigest::new([1; 32]),
            ValidatedOrigin::for_contract(&app_id, 8080),
            0,
        );
        let session = security
            .sessions
            .establish_ready(principal, scopes, now())
            .expect("ready session");
        (security, session.id(), profile, app_id)
    }

    fn valid_request() -> ExternalFetchRequest {
        let mut params = BTreeMap::new();
        params.insert("city".to_string(), Value::String("Hanoi".to_string()));
        params.insert("days".to_string(), Value::Number(2.into()));
        ExternalFetchRequest {
            op: ExternalFetchOp::ExternalGet,
            endpoint: "weather.current".to_string(),
            params,
        }
    }

    fn valid_body() -> &'static [u8] {
        br#"{"temperature_c":25.5,"condition":"sunny","forecast_days":[24,25]}"#
    }

    struct StaticResolver {
        result: Result<Vec<IpAddr>, FetchError>,
    }

    impl HostResolver for StaticResolver {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, FetchError>> + Send + 'a>> {
            let result = self.result.clone();
            Box::pin(async move { result })
        }
    }

    // -----------------------------------------------------------------------
    // Disabled default and registry
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn disabled_broker_returns_disabled_and_audits_category() {
        let (security, session, _, _) = setup_security(true);
        let broker = ExternalFetchBroker::new(test_registry(), false);
        assert!(!broker.is_enabled());
        let req = valid_request();
        let err = broker
            .authorize_and_fetch(&security, session, &req, now())
            .await
            .unwrap_err();
        assert_eq!(err, FetchError::Disabled);
        let records = broker.audit_records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].category, AuditCategory::Disabled);
        assert_eq!(records[0].bytes, 0);
    }

    #[test]
    fn registry_accepts_fixture_and_rejects_bad_hosts_paths_and_duplicates() {
        let registry = test_registry();
        let spec = registry.get("weather.current").expect("fixture registered");
        assert_eq!(spec.host, "api.weather.example");
        assert_eq!(spec.path, "/v1/current");

        let base = test_weather_endpoint();
        for bad_host in [
            "",
            "API.weather.example",
            "api.weather.example.",
            "api.weather.example:443",
            "user@api.weather.example",
            "https://api.weather.example",
            "*.weather.example",
            "api.weather.example/path",
            "localhost",
            "127.0.0.1",
            "2001:db8::1",
            "api..weather.example",
            "-api.weather.example",
        ] {
            let mut candidate = base.clone();
            candidate.id = EndpointId::new(format!("bad.host{}", bad_host.len())).unwrap();
            candidate.host = bad_host.to_string();
            let mut registry = EndpointRegistry::new();
            assert!(
                registry.register(candidate).is_err(),
                "host {bad_host:?} must be rejected"
            );
        }

        for bad_path in [
            "",
            "v1/current",
            "/v1/current?x=1",
            "/v1/current#frag",
            "/v1/../secret",
            "/v1//current",
            "/v1/cur%20rent",
            "/v1/cur rent",
            "/v1/*",
        ] {
            let mut candidate = base.clone();
            candidate.id = EndpointId::new(format!("bad.path{}", bad_path.len())).unwrap();
            candidate.path = bad_path.to_string();
            let mut registry = EndpointRegistry::new();
            assert!(
                registry.register(candidate).is_err(),
                "path {bad_path:?} must be rejected"
            );
        }

        let mut duplicate_registry = EndpointRegistry::new();
        duplicate_registry.register(base.clone()).unwrap();
        assert_eq!(
            duplicate_registry.register(base),
            Err(RegistryError::DuplicateEndpoint)
        );
    }

    #[test]
    fn registry_enforces_endpoint_and_schema_limits() {
        let base = test_weather_endpoint();

        let mut bad_param = base.clone();
        bad_param.id = EndpointId::new("bad.param").unwrap();
        bad_param
            .params
            .insert("bad*key".to_string(), ParamSpec::Integer { min: 0, max: 1 });
        assert_eq!(
            EndpointRegistry::new().register(bad_param),
            Err(RegistryError::InvalidParamSchema)
        );

        let mut bad_range = base.clone();
        bad_range.id = EndpointId::new("bad.range").unwrap();
        bad_range
            .params
            .insert("days".to_string(), ParamSpec::Integer { min: 5, max: 1 });
        assert_eq!(
            EndpointRegistry::new().register(bad_range),
            Err(RegistryError::InvalidParamSchema)
        );

        let mut bad_response = base.clone();
        bad_response.id = EndpointId::new("bad.response").unwrap();
        bad_response.response = ResponseSchema::Array {
            item: Box::new(ResponseSchema::Boolean),
            max_items: MAX_RESPONSE_ARRAY_ITEMS + 1,
        };
        assert_eq!(
            EndpointRegistry::new().register(bad_response),
            Err(RegistryError::InvalidResponseSchema)
        );

        let mut registry = EndpointRegistry::new();
        for i in 0..MAX_ENDPOINTS {
            let mut spec = base.clone();
            spec.id = EndpointId::new(format!("endpoint.{i}")).unwrap();
            registry.register(spec).unwrap();
        }
        let mut extra = base;
        extra.id = EndpointId::new("endpoint.overflow").unwrap();
        assert_eq!(registry.register(extra), Err(RegistryError::RegistryFull));
    }

    // -----------------------------------------------------------------------
    // Request/params/URL isolation
    // -----------------------------------------------------------------------

    #[test]
    fn typed_request_parses_and_rejects_unknown_fields_and_ops() {
        let raw = r#"{"op":"external.get","endpoint":"weather.current","params":{"city":"Hanoi","days":2}}"#;
        let req = ExternalFetchRequest::parse_json(raw).unwrap();
        assert_eq!(req.op, ExternalFetchOp::ExternalGet);
        assert_eq!(req.endpoint, "weather.current");

        for bad in [
            r#"{"op":"external.post","endpoint":"weather.current","params":{}}"#,
            r#"{"op":"external.get","endpoint":"weather.current","params":{},"url":"https://evil.example"}"#,
            r#"{"op":"external.get","endpoint":"weather.current","params":{},"headers":{"Host":"evil"}}"#,
            r#"{"op":"external.get","params":{}}"#,
        ] {
            assert_eq!(
                ExternalFetchRequest::parse_json(bad),
                Err(FetchError::InvalidRequest),
                "bad request {bad} must be rejected"
            );
        }
    }

    #[test]
    fn parameter_validation_enforces_schema_and_no_extra_fields() {
        let spec = test_weather_endpoint();
        let mut ok = BTreeMap::new();
        ok.insert("city".to_string(), Value::String("Ho Chi Minh".to_string()));
        ok.insert("days".to_string(), Value::Number(7.into()));
        let validated = spec.validate_params(&ok).unwrap();
        assert_eq!(
            validated.0.get("city").map(String::as_str),
            Some("Ho Chi Minh")
        );
        assert_eq!(validated.0.get("days").map(String::as_str), Some("7"));

        // Missing param.
        let mut missing = ok.clone();
        missing.remove("days");
        assert_eq!(
            spec.validate_params(&missing),
            Err(FetchError::InvalidParam)
        );

        // Extra/unknown param.
        let mut extra = ok.clone();
        extra.insert(
            "url".to_string(),
            Value::String("https://evil.example".to_string()),
        );
        assert_eq!(spec.validate_params(&extra), Err(FetchError::InvalidParam));

        // Wrong types, range, pattern, control characters and lengths.
        for (key, value) in [
            ("days", Value::String("2".to_string())),
            ("days", Value::Number(0.into())),
            ("days", Value::Number(8.into())),
            (
                "days",
                Value::Number(serde_json::Number::from_f64(2.5).unwrap()),
            ),
            ("city", Value::Number(2.into())),
            ("city", Value::String("".to_string())),
            ("city", Value::String("a".repeat(65))),
            ("city", Value::String("Hanoi\r\nX-Evil: 1".to_string())),
            ("city", Value::String("Hanoi<script>".to_string())),
        ] {
            let mut params = ok.clone();
            params.insert(key.to_string(), value);
            assert_eq!(
                spec.validate_params(&params),
                Err(FetchError::InvalidParam),
                "param {key} must reject"
            );
        }

        // Enum restriction.
        let mut enum_spec = spec.clone();
        enum_spec.params.insert(
            "city".to_string(),
            ParamSpec::String {
                min_len: 1,
                max_len: 16,
                pattern: ParamPattern::AsciiAlnum,
                allowed: Some(vec!["Hanoi".to_string(), "Hue".to_string()]),
            },
        );
        let mut enum_ok = BTreeMap::new();
        enum_ok.insert("city".to_string(), Value::String("Hue".to_string()));
        enum_ok.insert("days".to_string(), Value::Number(1.into()));
        assert!(enum_spec.validate_params(&enum_ok).is_ok());
        enum_ok.insert("city".to_string(), Value::String("Saigon".to_string()));
        assert_eq!(
            enum_spec.validate_params(&enum_ok),
            Err(FetchError::InvalidParam)
        );
    }

    #[test]
    fn url_building_uses_only_registry_host_path_port_and_validated_query() {
        let spec = test_weather_endpoint();
        let mut params = BTreeMap::new();
        params.insert("city".to_string(), Value::String("Hanoi".to_string()));
        params.insert("days".to_string(), Value::Number(2.into()));
        let validated = spec.validate_params(&params).unwrap();
        let url = build_url(&spec, &validated).unwrap();

        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("api.weather.example"));
        assert_eq!(url.port_or_known_default(), Some(443));
        assert_eq!(url.path(), "/v1/current");
        assert!(url.username().is_empty());
        assert!(url.password().is_none());
        assert!(url.fragment().is_none());
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("city".to_string(), "Hanoi".to_string()),
                ("days".to_string(), "2".to_string())
            ]
        );

        for tampered in [
            "http://api.weather.example/v1/current?city=Hanoi",
            "https://evil.example/v1/current?city=Hanoi",
            "https://user@api.weather.example/v1/current?city=Hanoi",
            "https://api.weather.example:8443/v1/current?city=Hanoi",
            "https://api.weather.example/v1/current?city=Hanoi#frag",
            "https://api.weather.example/v1/other?city=Hanoi",
            "https://api.weather.example/v1/current?city=Hanoi&extra=1",
            "https://api.weather.example/v1/current?url=https://evil.example",
        ] {
            let parsed = Url::parse(tampered).unwrap();
            assert_eq!(
                validate_outbound_url(&parsed, &spec),
                Err(FetchError::InvalidRequest),
                "tampered URL {tampered} must be rejected"
            );
        }
    }

    // -----------------------------------------------------------------------
    // SSRF IP matrix
    // -----------------------------------------------------------------------

    #[test]
    fn ssrf_classifier_matrix_for_ipv4_and_ipv6() {
        for public in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.0",
            "172.32.0.1",
            "192.0.1.1",
            "198.20.0.1",
            "203.0.114.1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2400:cb00::1",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(is_public_ip(ip), "{public} should be public");
        }

        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2002:0808:0808::1",
            "3fff::1",
            "::ffff:8.8.8.8",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::8.8.8.8",
            "64:ff9b::808:808",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_ip(ip), "{blocked} must be non-public");
        }
    }

    #[test]
    fn resolver_vetting_rejects_empty_mixed_and_pins_port_443() {
        assert_eq!(vet_resolved_addresses(&[]), Err(FetchError::DnsPolicy));

        let mixed: [IpAddr; 2] = ["8.8.8.8".parse().unwrap(), "127.0.0.1".parse().unwrap()];
        assert_eq!(vet_resolved_addresses(&mixed), Err(FetchError::DnsPolicy));

        let good: [IpAddr; 3] = [
            "8.8.8.8".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
        ];
        let vetted = vet_resolved_addresses(&good).unwrap();
        assert_eq!(vetted.len(), 2);
        assert!(vetted.iter().all(|addr| addr.port() == 443));
    }

    // -----------------------------------------------------------------------
    // Budgets, timeouts, attempt parsing
    // -----------------------------------------------------------------------

    #[test]
    fn fetch_budget_enforces_per_app_concurrency_and_rate() {
        let budget = FetchBudget::new();
        let a = app(1);
        let t0 = now();
        let g1 = budget.acquire(a, t0).unwrap();
        let g2 = budget.acquire(a, t0).unwrap();
        assert_eq!(budget.acquire(a, t0).unwrap_err(), FetchError::Busy);
        drop(g1);
        let g3 = budget.acquire(a, t0).unwrap();
        drop(g2);
        drop(g3);

        let b = app(2);
        for i in 0..MAX_REQUESTS_PER_MINUTE {
            let guard = budget
                .acquire(b, t0)
                .unwrap_or_else(|e| panic!("request {i} should fit budget: {e}"));
            drop(guard);
        }
        assert_eq!(budget.acquire(b, t0).unwrap_err(), FetchError::RateLimited);
        // 10 per minute = one token every 6 seconds.
        let later = t0 + Duration::from_secs(6);
        let guard = budget.acquire(b, later).unwrap();
        drop(guard);
        assert_eq!(
            budget.acquire(b, later).unwrap_err(),
            FetchError::RateLimited
        );
    }

    #[test]
    fn fetch_budget_map_is_bounded_and_evicts_idle_apps() {
        let mut budget = FetchBudget::new();
        budget.max_entries = 2;
        budget.idle_ttl = Duration::from_secs(60);
        let t0 = now();
        let a = app(1);
        let b = app(2);
        drop(budget.acquire(a, t0).unwrap());
        drop(budget.acquire(b, t0).unwrap());
        assert_eq!(budget.tracked_apps(), 2);

        // Still within idle TTL: oldest inactive entry is evicted for a new app.
        let c = app(3);
        let guard = budget.acquire(c, t0 + Duration::from_secs(1)).unwrap();
        assert_eq!(budget.tracked_apps(), 2);
        drop(guard);

        // After TTL, idle entries are evicted too.
        let d = app(4);
        let guard = budget.acquire(d, t0 + Duration::from_secs(120)).unwrap();
        assert!(budget.tracked_apps() <= 2);
        drop(guard);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_cancels_pending_future_and_timeout_constants_match_rfc() {
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(3));
        assert_eq!(TOTAL_TIMEOUT, Duration::from_secs(10));
        let result: Result<(), FetchError> =
            with_deadline(TOTAL_TIMEOUT, std::future::pending::<()>()).await;
        assert_eq!(result, Err(FetchError::Timeout));
    }

    #[test]
    fn latency_buckets_are_monotonic() {
        assert_eq!(
            LatencyBucket::from_duration(Duration::from_millis(9)),
            LatencyBucket::Under10Ms
        );
        assert_eq!(
            LatencyBucket::from_duration(Duration::from_millis(10)),
            LatencyBucket::Under100Ms
        );
        assert_eq!(
            LatencyBucket::from_duration(Duration::from_millis(100)),
            LatencyBucket::Under1s
        );
        assert_eq!(
            LatencyBucket::from_duration(Duration::from_secs(1)),
            LatencyBucket::OneSecondOrMore
        );
    }

    // -----------------------------------------------------------------------
    // Response type, decompression, depth and schema
    // -----------------------------------------------------------------------

    #[test]
    fn content_type_and_encoding_rules_reject_html_and_unknown_encodings() {
        assert!(is_json_content_type(Some("application/json")));
        assert!(is_json_content_type(Some(
            "Application/JSON; charset=utf-8"
        )));
        assert!(!is_json_content_type(Some("text/html")));
        assert!(!is_json_content_type(Some("application/xhtml+xml")));
        assert!(!is_json_content_type(Some("text/plain")));
        assert!(!is_json_content_type(None));

        assert_eq!(parse_content_encoding(None), Ok(ContentEncoding::Identity));
        assert_eq!(
            parse_content_encoding(Some("identity")),
            Ok(ContentEncoding::Identity)
        );
        assert_eq!(
            parse_content_encoding(Some("gzip")),
            Ok(ContentEncoding::Gzip)
        );
        assert_eq!(
            parse_content_encoding(Some("deflate")),
            Ok(ContentEncoding::Deflate)
        );
        assert_eq!(
            parse_content_encoding(Some("br")),
            Err(FetchError::UnsupportedEncoding)
        );
        assert_eq!(
            parse_content_encoding(Some("gzip, br")),
            Err(FetchError::UnsupportedEncoding)
        );
    }

    fn gzip_bytes(input: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(input).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn body_limits_enforce_compressed_decoded_and_ratio_bounds() {
        let over_compressed = vec![b'a'; MAX_COMPRESSED_BYTES + 1];
        assert_eq!(
            decode_body(&over_compressed, ContentEncoding::Identity),
            Err(FetchError::TooLarge)
        );

        let over_decoded = vec![b'a'; MAX_DECODED_BYTES + 1];
        assert_eq!(
            decode_body(&over_decoded, ContentEncoding::Identity),
            Err(FetchError::TooLarge)
        );

        let small = gzip_bytes(valid_body());
        assert_eq!(
            decode_body(&small, ContentEncoding::Gzip).unwrap(),
            valid_body()
        );

        let zero_deflate = {
            let mut encoder =
                flate2::write::DeflateEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(valid_body()).unwrap();
            encoder.finish().unwrap()
        };
        assert_eq!(
            decode_body(&zero_deflate, ContentEncoding::Deflate).unwrap(),
            valid_body()
        );

        // A gzip bomb expands far past the ratio limit.
        let bomb = gzip_bytes(&vec![0u8; 200_000]);
        let err = decode_body(&bomb, ContentEncoding::Gzip).unwrap_err();
        assert!(matches!(
            err,
            FetchError::Decompression | FetchError::TooLarge
        ));
    }

    #[test]
    fn typed_response_parses_only_valid_json_matching_schema() {
        let spec = test_weather_endpoint();
        let parsed = parse_typed_response(&spec, valid_body()).unwrap();
        assert_eq!(parsed["condition"], Value::String("sunny".to_string()));

        assert_eq!(
            parse_typed_response(&spec, b"<html><body>oops</body></html>"),
            Err(FetchError::InvalidJson)
        );
        assert_eq!(
            parse_typed_response(&spec, br#"{"temperature_c":25.5,"condition":"sunny"}"#),
            Err(FetchError::SchemaMismatch)
        );
        assert_eq!(
            parse_typed_response(
                &spec,
                br#"{"temperature_c":25.5,"condition":"sunny","forecast_days":[1],"extra":true}"#
            ),
            Err(FetchError::SchemaMismatch)
        );
        assert_eq!(
            parse_typed_response(
                &spec,
                br#"{"temperature_c":999,"condition":"sunny","forecast_days":[1]}"#
            ),
            Err(FetchError::SchemaMismatch)
        );

        let mut deep = String::new();
        for _ in 0..(MAX_JSON_DEPTH + 5) {
            deep.push('[');
        }
        deep.push('1');
        for _ in 0..(MAX_JSON_DEPTH + 5) {
            deep.push(']');
        }
        assert_eq!(
            parse_typed_response(&spec, deep.as_bytes()),
            Err(FetchError::JsonDepth)
        );
    }

    // -----------------------------------------------------------------------
    // Authorization, revocation and audit
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn authorization_denial_and_unknown_or_bad_requests() {
        let (security_denied, session_denied, _, _) = setup_security(false);
        let broker = ExternalFetchBroker::new(test_registry(), true);
        let req = valid_request();
        assert_eq!(
            broker
                .authorize_and_fetch(&security_denied, session_denied, &req, now())
                .await,
            Err(FetchError::PermissionDenied)
        );

        let (security, session, _, _) = setup_security(true);
        let mut bad_endpoint = valid_request();
        bad_endpoint.endpoint = "weather.*".to_string();
        assert_eq!(
            broker
                .authorize_and_fetch(&security, session, &bad_endpoint, now())
                .await,
            Err(FetchError::InvalidEndpoint)
        );

        let mut unknown = valid_request();
        unknown.endpoint = "weather.unknown".to_string();
        assert_eq!(
            broker
                .authorize_and_fetch(&security, session, &unknown, now())
                .await,
            Err(FetchError::UnknownEndpoint)
        );

        let mut bad_param = valid_request();
        bad_param
            .params
            .insert("days".to_string(), Value::Number(99.into()));
        assert_eq!(
            broker
                .authorize_and_fetch(&security, session, &bad_param, now())
                .await,
            Err(FetchError::InvalidParam)
        );

        // Audit entries expose only category/latency/bytes.
        let records = broker.audit_records();
        assert_eq!(records.len(), 4);
        assert!(records.iter().all(|r| r.bytes == 0));
        assert_eq!(records[0].category, AuditCategory::Denied);
        assert_eq!(records[1].category, AuditCategory::Invalid);
        assert_eq!(records[2].category, AuditCategory::Invalid);
        assert_eq!(records[3].category, AuditCategory::Invalid);
    }

    #[test]
    fn prepare_and_complete_recheck_revocation_and_discard_result() {
        let (security, session, profile, app_id) = setup_security(true);
        let broker = ExternalFetchBroker::new(test_registry(), true);
        let req = valid_request();
        let prepared = broker
            .prepare_fetch(&security, session, &req, now())
            .expect("authorized prepare");

        let response = broker
            .complete_fetch(&security, session, &prepared, valid_body(), now())
            .expect("valid response");
        assert_eq!(response.endpoint.as_str(), "weather.current");
        assert_eq!(response.data["temperature_c"], serde_json::json!(25.5));

        let prepared = broker
            .prepare_fetch(&security, session, &req, now())
            .expect("authorized prepare");
        security.revoke_app(&profile, &app_id);
        assert_eq!(
            broker.complete_fetch(&security, session, &prepared, valid_body(), now()),
            Err(FetchError::Revoked)
        );
    }

    #[tokio::test]
    async fn dns_policy_rejection_happens_without_network() {
        let (security, session, _, _) = setup_security(true);
        let resolver = Arc::new(StaticResolver {
            result: Ok(vec![
                "93.184.216.34".parse().unwrap(),
                "10.0.0.5".parse().unwrap(),
            ]),
        });
        let broker = ExternalFetchBroker::with_resolver(test_registry(), true, resolver);
        let req = valid_request();
        assert_eq!(
            broker
                .authorize_and_fetch(&security, session, &req, now())
                .await,
            Err(FetchError::DnsPolicy)
        );
        let records = broker.audit_records();
        assert_eq!(
            records.last().map(|r| r.category),
            Some(AuditCategory::DnsRejected)
        );
    }

    #[test]
    fn audit_log_is_bounded() {
        let broker = ExternalFetchBroker::new(test_registry(), false);
        for _ in 0..(MAX_AUDIT_RECORDS + 50) {
            broker.record_audit(AuditRecord {
                category: AuditCategory::Disabled,
                latency: LatencyBucket::Under10Ms,
                bytes: 0,
            });
        }
        assert_eq!(broker.audit_records().len(), MAX_AUDIT_RECORDS);
    }
}
