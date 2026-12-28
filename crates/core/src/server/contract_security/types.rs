//! Domain types for contract-origin capability enforcement.
//!
//! All values here are plain data: authorization decisions take an explicit
//! `now: Instant` and never read the ambient clock or RNG.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use freenet_stdlib::prelude::{ContractInstanceId, DelegateKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

/// Opaque local profile identifier (one per node user profile).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProfileId(String);

impl ProfileId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ProfileId {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl From<String> for ProfileId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Digest of the verified executable bundle (code + manifest) for an app.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BundleDigest([u8; 32]);

impl BundleDigest {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for BundleDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Scheme of a validated browser origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OriginScheme {
    Http,
    Https,
}

impl OriginScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            OriginScheme::Http => "http",
            OriginScheme::Https => "https",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            OriginScheme::Http => 80,
            OriginScheme::Https => 443,
        }
    }
}

/// Errors from parsing a browser `Origin` value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OriginError {
    #[error("origin is empty or null")]
    Empty,
    #[error("origin scheme must be http or https")]
    UnsupportedScheme,
    #[error("origin contains userinfo, path, query, fragment or escapes")]
    UnexpectedComponent,
    #[error("origin host is not a canonical DNS label sequence")]
    InvalidHost,
    #[error("origin port is invalid")]
    InvalidPort,
}

/// A canonical, validated browser origin: scheme, lowercased host label and
/// effective port. The raw user-provided `Origin` header is never retained.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidatedOrigin {
    scheme: OriginScheme,
    host_label: String,
    port: u16,
}

impl ValidatedOrigin {
    /// Parse an exact `http://host[:port]` or `https://host[:port]` origin.
    ///
    /// No path, userinfo, query, fragment, trailing dot, escaped host
    /// character or uppercase scheme is accepted. Host case is canonicalized
    /// to lowercase; the effective port is filled from the scheme default.
    pub fn parse(raw: &str) -> Result<Self, OriginError> {
        if raw.is_empty() || raw == "null" {
            return Err(OriginError::Empty);
        }
        let (scheme, authority) = if let Some(rest) = raw.strip_prefix("http://") {
            (OriginScheme::Http, rest)
        } else if let Some(rest) = raw.strip_prefix("https://") {
            (OriginScheme::Https, rest)
        } else {
            return Err(OriginError::UnsupportedScheme);
        };

        if authority.is_empty()
            || authority.contains('/')
            || authority.contains('?')
            || authority.contains('#')
            || authority.contains('@')
            || authority.contains('\\')
            || authority.contains('%')
        {
            return Err(OriginError::UnexpectedComponent);
        }

        let (host_raw, port_raw) = match authority.rsplit_once(':') {
            Some((host, port)) => {
                if host.contains(':') {
                    return Err(OriginError::InvalidHost);
                }
                if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(OriginError::InvalidPort);
                }
                let port: u16 = port.parse().map_err(|_| OriginError::InvalidPort)?;
                if port == 0 {
                    return Err(OriginError::InvalidPort);
                }
                (host, Some(port))
            }
            None => (authority, None),
        };

        if host_raw.is_empty() || host_raw.len() > 253 {
            return Err(OriginError::InvalidHost);
        }
        if host_raw.starts_with('.') || host_raw.ends_with('.') || host_raw.contains("..") {
            return Err(OriginError::InvalidHost);
        }
        let host_label = host_raw.to_ascii_lowercase();
        for label in host_label.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(OriginError::InvalidHost);
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(OriginError::InvalidHost);
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(OriginError::InvalidHost);
            }
        }

        let port = port_raw.unwrap_or_else(|| scheme.default_port());
        Ok(Self {
            scheme,
            host_label,
            port,
        })
    }

    /// Build the canonical origin for a contract host at the configured port.
    pub fn for_contract(contract: &ContractInstanceId, port: u16) -> Self {
        let host_label = format!(
            "{}.localhost",
            crate::server::contract_origins::encode_host_label(contract)
        );
        Self {
            scheme: OriginScheme::Http,
            host_label,
            port,
        }
    }

    pub fn scheme(&self) -> OriginScheme {
        self.scheme
    }

    pub fn host_label(&self) -> &str {
        &self.host_label
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn is_http(&self) -> bool {
        self.scheme == OriginScheme::Http
    }

    /// Whether this origin's host is exactly `contract`'s canonical
    /// `<base32-id>.localhost` label. Port is checked separately against the
    /// configured listener port.
    pub fn matches_contract_host(&self, contract: &ContractInstanceId) -> bool {
        self.host_label
            == format!(
                "{}.localhost",
                crate::server::contract_origins::encode_host_label(contract)
            )
    }

    /// Whether this origin exactly matches `contract` at the expected port.
    pub fn matches_contract_origin(&self, contract: &ContractInstanceId, port: u16) -> bool {
        self.scheme == OriginScheme::Http
            && self.port == port
            && self.matches_contract_host(contract)
    }

    /// Canonical `scheme://host:port` rendering built from validated parts.
    pub fn canonical_form(&self) -> String {
        format!(
            "{}://{}:{}",
            self.scheme.as_str(),
            self.host_label,
            self.port
        )
    }
}

impl fmt::Display for ValidatedOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.canonical_form())
    }
}

/// Canonical 32-byte target identifier used in scope grants. It is encoded as
/// base58 for manifests and grant records (same codec as contract ids).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TargetId([u8; 32]);

impl TargetId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_contract(contract: &ContractInstanceId) -> Self {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(contract.as_bytes());
        Self(bytes)
    }

    pub fn from_delegate(delegate: &DelegateId) -> Self {
        Self(delegate.0)
    }

    /// Target id of a registered external-fetch endpoint. Endpoint ids are
    /// names, so the target is `SHA-256("external.get\0" || endpoint)`.
    pub fn from_endpoint(endpoint: &EndpointId) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"external.get\0");
        hasher.update(endpoint.as_str().as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        Self(digest)
    }

    /// Parse canonical base58 text via `ContractInstanceId::from_base58`,
    /// rejecting non-canonical or short encodings (which base58 zero-pads).
    pub fn parse_base58(text: &str) -> Result<Self, TargetError> {
        if text.is_empty() || text.contains('*') || text.contains('?') {
            return Err(TargetError::InvalidTarget);
        }
        let id = ContractInstanceId::from_base58(text).map_err(|_| TargetError::InvalidTarget)?;
        if id.encode() != text {
            return Err(TargetError::InvalidTarget);
        }
        Ok(Self::from_contract(&id))
    }

    pub fn as_contract(&self) -> ContractInstanceId {
        ContractInstanceId::new(self.0)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn encode(&self) -> String {
        self.as_contract().encode()
    }
}

impl fmt::Display for TargetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    #[error("invalid target id")]
    InvalidTarget,
}

/// Manifest/delegation scopes. The string spellings are the manifest op
/// allowlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scope {
    ContractRead,
    ContractSubscribe,
    ContractUpdate,
    DelegateInvoke,
    StorageRead,
    StorageWrite,
    BrowserMicrophone,
    ExternalGet,
}

impl Scope {
    pub const ALL: [Scope; 8] = [
        Scope::ContractRead,
        Scope::ContractSubscribe,
        Scope::ContractUpdate,
        Scope::DelegateInvoke,
        Scope::StorageRead,
        Scope::StorageWrite,
        Scope::BrowserMicrophone,
        Scope::ExternalGet,
    ];

    pub fn from_manifest_op(op: &str) -> Option<Self> {
        match op {
            "contract.read" => Some(Scope::ContractRead),
            "contract.subscribe" => Some(Scope::ContractSubscribe),
            "contract.update" => Some(Scope::ContractUpdate),
            "delegate.invoke" => Some(Scope::DelegateInvoke),
            "storage.read" => Some(Scope::StorageRead),
            "storage.write" => Some(Scope::StorageWrite),
            "browser.microphone" => Some(Scope::BrowserMicrophone),
            "external.get" => Some(Scope::ExternalGet),
            _ => None,
        }
    }

    pub fn as_manifest_op(self) -> &'static str {
        match self {
            Scope::ContractRead => "contract.read",
            Scope::ContractSubscribe => "contract.subscribe",
            Scope::ContractUpdate => "contract.update",
            Scope::DelegateInvoke => "delegate.invoke",
            Scope::StorageRead => "storage.read",
            Scope::StorageWrite => "storage.write",
            Scope::BrowserMicrophone => "browser.microphone",
            Scope::ExternalGet => "external.get",
        }
    }

    /// Whether a manifest entry for this scope must carry a target.
    /// Browser permission scopes are app-wide and may omit it.
    pub fn requires_target(self) -> bool {
        !matches!(self, Scope::BrowserMicrophone)
    }
}

/// One concrete scope grant: an operation scope bound to an exact target.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScopeGrant {
    pub scope: Scope,
    pub target: TargetId,
}

impl ScopeGrant {
    pub fn new(scope: Scope, target: TargetId) -> Self {
        Self { scope, target }
    }

    pub fn canonical_resource(&self) -> String {
        self.target.encode()
    }
}

/// Set of concrete scope grants (used for manifest, node policy, user grants
/// and session scopes).
pub type ScopeSet = BTreeSet<ScopeGrant>;

/// Verb for app-owned private storage access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StorageVerb {
    Read,
    Write,
}

impl StorageVerb {
    pub fn scope(self) -> Scope {
        match self {
            StorageVerb::Read => Scope::StorageRead,
            StorageVerb::Write => Scope::StorageWrite,
        }
    }
}

/// App-owned private storage namespace. The profile + app prefix is derived
/// server-side and never chosen by contract code.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Namespace(String);

impl Namespace {
    pub fn new(raw: impl Into<String>) -> Result<Self, Denial> {
        let raw = raw.into();
        if raw.is_empty()
            || raw.contains('\0')
            || raw.split('/').any(|part| part == "." || part == "..")
        {
            return Err(Denial::permission_denied("invalid storage namespace"));
        }
        Ok(Self(raw))
    }

    pub fn app_prefix(profile: &ProfileId, app: &ContractInstanceId) -> String {
        format!("{}/{}/", profile.as_str(), app.encode())
    }

    pub fn for_app(
        profile: &ProfileId,
        app: &ContractInstanceId,
        suffix: &str,
    ) -> Result<Self, Denial> {
        if suffix.contains('\0') || suffix.split('/').any(|part| part == "." || part == "..") {
            return Err(Denial::permission_denied(
                "invalid storage namespace suffix",
            ));
        }
        let prefix = Self::app_prefix(profile, app);
        let raw = if suffix.is_empty() {
            prefix.trim_end_matches('/').to_string()
        } else {
            format!("{prefix}{suffix}")
        };
        Self::new(raw)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_owned_by(&self, profile: &ProfileId, app: &ContractInstanceId) -> bool {
        let prefix = Self::app_prefix(profile, app);
        self.0 == prefix.trim_end_matches('/') || self.0.starts_with(&prefix)
    }
}

/// 32-byte delegate identity (the `DelegateKey` key bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DelegateId(pub [u8; 32]);

impl DelegateId {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_key(key: &DelegateKey) -> Result<Self, Denial> {
        let bytes: [u8; 32] = key
            .bytes()
            .try_into()
            .map_err(|_| Denial::unsupported("delegate key has unexpected length"))?;
        Ok(Self(bytes))
    }
}

/// Method identity within a delegate invocation. The current browser wire
/// protocol does not carry a method name; classification hashes the inbound
/// application message so the permit still binds the exact payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MethodId(pub [u8; 32]);

impl MethodId {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn default_method() -> Self {
        Self([0u8; 32])
    }
}

impl Default for MethodId {
    fn default() -> Self {
        Self::default_method()
    }
}

/// Registered external-fetch endpoint id (e.g. `weather.current`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EndpointId(String);

impl EndpointId {
    pub fn new(raw: impl Into<String>) -> Result<Self, Denial> {
        let raw = raw.into();
        if raw.is_empty()
            || raw.len() > 64
            || raw.contains('*')
            || raw.contains('?')
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        {
            return Err(Denial::permission_denied("invalid endpoint id"));
        }
        Ok(Self(raw))
    }

    /// Used only after the registry has already validated the endpoint id.
    pub fn from_trusted_registry(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Typed operation derived from a client request before any dispatch.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Operation {
    Read(ContractInstanceId),
    Subscribe(ContractInstanceId),
    Update(ContractInstanceId),
    Invoke(DelegateId, MethodId),
    Storage(StorageVerb, Namespace),
    ExternalGet(EndpointId),
}

impl Operation {
    /// Concrete scope grant required for this operation under `app`.
    pub fn required_scope(&self, app: &ContractInstanceId) -> ScopeGrant {
        match self {
            Operation::Read(contract) => {
                ScopeGrant::new(Scope::ContractRead, TargetId::from_contract(contract))
            }
            Operation::Subscribe(contract) => {
                ScopeGrant::new(Scope::ContractSubscribe, TargetId::from_contract(contract))
            }
            Operation::Update(contract) => {
                ScopeGrant::new(Scope::ContractUpdate, TargetId::from_contract(contract))
            }
            Operation::Invoke(delegate, _method) => {
                ScopeGrant::new(Scope::DelegateInvoke, TargetId::from_delegate(delegate))
            }
            Operation::Storage(verb, _namespace) => {
                ScopeGrant::new(verb.scope(), TargetId::from_contract(app))
            }
            Operation::ExternalGet(endpoint) => {
                ScopeGrant::new(Scope::ExternalGet, TargetId::from_endpoint(endpoint))
            }
        }
    }
}

/// Authenticated caller identity for an app session.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Principal {
    profile: ProfileId,
    app: ContractInstanceId,
    revision: BundleDigest,
    origin: ValidatedOrigin,
    epoch: u64,
}

impl Principal {
    pub fn new(
        profile: ProfileId,
        app: ContractInstanceId,
        revision: BundleDigest,
        origin: ValidatedOrigin,
        epoch: u64,
    ) -> Self {
        Self {
            profile,
            app,
            revision,
            origin,
            epoch,
        }
    }

    pub fn profile(&self) -> &ProfileId {
        &self.profile
    }

    pub fn app(&self) -> &ContractInstanceId {
        &self.app
    }

    pub fn revision(&self) -> BundleDigest {
        self.revision
    }

    pub fn origin(&self) -> &ValidatedOrigin {
        &self.origin
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn with_epoch(&self, epoch: u64) -> Self {
        Self {
            epoch,
            ..self.clone()
        }
    }
}

/// Opaque session identifier, also used as an opaque pending-upgrade handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(u64);

impl SessionId {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Issued authorization permit. Constructors are restricted to the security
/// module; execution boundaries require a `Permit` value to dispatch.
#[derive(Clone, Debug)]
pub struct Permit {
    session_id: SessionId,
    principal: Principal,
    operation: Operation,
    scope: Scope,
    target: TargetId,
    expires_at: Instant,
    grant_epoch: u64,
}

impl Permit {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn issue(
        session_id: SessionId,
        principal: Principal,
        operation: Operation,
        scope: Scope,
        target: TargetId,
        expires_at: Instant,
        grant_epoch: u64,
    ) -> Self {
        Self {
            session_id,
            principal,
            operation,
            scope,
            target,
            expires_at,
            grant_epoch,
        }
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    pub fn operation(&self) -> &Operation {
        &self.operation
    }

    pub fn scope(&self) -> Scope {
        self.scope
    }

    pub fn target(&self) -> TargetId {
        self.target
    }

    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }

    pub fn grant_epoch(&self) -> u64 {
        self.grant_epoch
    }

    pub fn is_valid_at(&self, now: Instant) -> bool {
        now < self.expires_at
    }
}

/// Internal denial reasons. Only `external_message` is safe to show to a
/// contract; it never reveals whether a target exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DenialReason {
    Unauthenticated,
    NotReady,
    Closed,
    Expired,
    IdleTimeout,
    Revoked,
    EpochMismatch,
    RevisionMismatch,
    OriginMismatch,
    TicketInvalid,
    TicketExpired,
    TicketReplayed,
    AudienceMismatch,
    PermissionDenied,
    UnsupportedOperation,
    MalformedRequest,
    RateLimited,
    StorageUnavailable,
    Capacity,
}

/// Authorization denial: detailed internally, generic externally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Denial {
    reason: DenialReason,
    detail: String,
    retry_after_secs: Option<u64>,
}

impl Denial {
    pub fn new(reason: DenialReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
            retry_after_secs: None,
        }
    }

    pub fn permission_denied(detail: impl Into<String>) -> Self {
        Self::new(DenialReason::PermissionDenied, detail)
    }

    pub fn unsupported(detail: impl Into<String>) -> Self {
        Self::new(DenialReason::UnsupportedOperation, detail)
    }

    pub fn malformed(detail: impl Into<String>) -> Self {
        Self::new(DenialReason::MalformedRequest, detail)
    }

    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after_secs = Some(secs);
        self
    }

    pub fn reason(&self) -> &DenialReason {
        &self.reason
    }

    /// Detailed internal diagnostic for logs/audit; never send to a contract.
    pub fn internal_detail(&self) -> &str {
        &self.detail
    }

    pub fn retry_after_secs(&self) -> Option<u64> {
        self.retry_after_secs
    }

    /// Generic external message safe to return for any denied operation.
    pub fn external_message(&self) -> &'static str {
        match self.reason {
            DenialReason::Unauthenticated
            | DenialReason::NotReady
            | DenialReason::TicketInvalid
            | DenialReason::TicketExpired
            | DenialReason::TicketReplayed
            | DenialReason::AudienceMismatch => "authentication required",
            DenialReason::RateLimited => "rate limited",
            DenialReason::MalformedRequest => "malformed request",
            DenialReason::Closed
            | DenialReason::Expired
            | DenialReason::IdleTimeout
            | DenialReason::Revoked
            | DenialReason::EpochMismatch
            | DenialReason::RevisionMismatch
            | DenialReason::OriginMismatch
            | DenialReason::PermissionDenied
            | DenialReason::UnsupportedOperation
            | DenialReason::StorageUnavailable
            | DenialReason::Capacity => "permission denied",
        }
    }
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.external_message())
    }
}

impl std::error::Error for Denial {}

/// Elapsed time between two injected instants, clamped to zero.
pub(super) fn elapsed_since(now: Instant, earlier: Instant) -> Duration {
    if now >= earlier {
        now - earlier
    } else {
        Duration::ZERO
    }
}

/// Whether `now` is at or past `deadline` (injected instants only).
pub(super) fn is_at_or_after(now: Instant, deadline: Instant) -> bool {
    now >= deadline
}
