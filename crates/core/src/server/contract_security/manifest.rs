//! Versioned bundle manifest parsing and effective-scope intersection.
//!
//! Manifests are untrusted bundle input: size, entry count, duplicate keys,
//! unknown fields/scopes/versions, wildcards and malformed targets all fail
//! closed with a diagnostic. An absent manifest allows public rendering only.

use std::fmt;

use freenet_stdlib::prelude::ContractInstanceId;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use super::types::{Scope, ScopeGrant, ScopeSet, TargetId};

/// Hard limit on manifest bytes (16 KiB).
pub const MAX_MANIFEST_BYTES: usize = 16 * 1024;

/// Hard limit on request entries.
pub const MAX_MANIFEST_ENTRIES: usize = 32;

/// Maximum characters kept from an untrusted reason/display string.
pub const MAX_REASON_CHARS: usize = 120;

/// Supported manifest version.
pub const MANIFEST_VERSION: u64 = 1;

/// Manifest validation failures.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    #[error("manifest exceeds 16 KiB")]
    TooLarge,
    #[error("manifest exceeds 32 request entries")]
    TooManyEntries,
    #[error("malformed manifest JSON: {0}")]
    InvalidJson(String),
    #[error("duplicate manifest key: {0}")]
    DuplicateKey(String),
    #[error("unsupported manifest version: {0}")]
    UnsupportedVersion(u64),
    #[error("unknown or unsupported scope: {0}")]
    UnknownScope(String),
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    #[error("missing target for scope: {0}")]
    MissingTarget(String),
    #[error("wildcards are not permitted in manifest targets")]
    WildcardNotAllowed,
    #[error("malformed manifest entry: {0}")]
    MalformedEntry(String),
}

impl ManifestError {
    /// Diagnostic text safe to show in the native UI (untrusted input escaped).
    pub fn diagnostic(&self) -> String {
        sanitize_display(&self.to_string(), 240)
    }
}

#[derive(Debug)]
struct RawManifest {
    version: u64,
    requests: Vec<RawEntry>,
}

#[derive(Debug)]
struct RawEntry {
    op: String,
    target: Option<String>,
    reason: Option<String>,
}

impl<'de> Deserialize<'de> for RawManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ManifestVisitor;

        impl<'de> Visitor<'de> for ManifestVisitor {
            type Value = RawManifest;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a version 1 manifest object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<RawManifest, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut version: Option<u64> = None;
                let mut requests: Option<Vec<RawEntry>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "version" => {
                            if version.is_some() {
                                return Err(de::Error::custom("duplicate key `version`"));
                            }
                            version = Some(map.next_value()?);
                        }
                        "requests" => {
                            if requests.is_some() {
                                return Err(de::Error::custom("duplicate key `requests`"));
                            }
                            requests = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(other, &["version", "requests"]));
                        }
                    }
                }
                let version = version.ok_or_else(|| de::Error::missing_field("version"))?;
                let requests = requests.ok_or_else(|| de::Error::missing_field("requests"))?;
                Ok(RawManifest { version, requests })
            }
        }

        deserializer.deserialize_map(ManifestVisitor)
    }
}

impl<'de> Deserialize<'de> for RawEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EntryVisitor;

        impl<'de> Visitor<'de> for EntryVisitor {
            type Value = RawEntry;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a manifest request entry")
            }

            fn visit_map<A>(self, mut map: A) -> Result<RawEntry, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut op: Option<String> = None;
                let mut target: Option<Option<String>> = None;
                let mut reason: Option<Option<String>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "op" => {
                            if op.is_some() {
                                return Err(de::Error::custom("duplicate key `op`"));
                            }
                            op = Some(map.next_value()?);
                        }
                        "target" => {
                            if target.is_some() {
                                return Err(de::Error::custom("duplicate key `target`"));
                            }
                            target = Some(map.next_value()?);
                        }
                        "reason" => {
                            if reason.is_some() {
                                return Err(de::Error::custom("duplicate key `reason`"));
                            }
                            reason = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(
                                other,
                                &["op", "target", "reason"],
                            ));
                        }
                    }
                }
                let op = op.ok_or_else(|| de::Error::missing_field("op"))?;
                Ok(RawEntry {
                    op,
                    target: target.unwrap_or(None),
                    reason: reason.unwrap_or(None),
                })
            }
        }

        deserializer.deserialize_map(EntryVisitor)
    }
}

/// One validated manifest request entry, with `self` resolved to the verified
/// app id and display strings escaped/truncated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    pub scope: Scope,
    pub target: TargetId,
    pub reason: Option<String>,
}

/// Parsed manifest. An empty `entries` list means public rendering only.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Manifest {
    entries: Vec<ManifestEntry>,
}

impl Manifest {
    /// Public-rendering-only manifest (no privileged scopes).
    pub fn public_only() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Parse a manifest for verified app `app`, resolving `self` targets.
    pub fn parse(bytes: &[u8], app: &ContractInstanceId) -> Result<Self, ManifestError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::TooLarge);
        }
        let raw: RawManifest = serde_json::from_slice(bytes).map_err(|err| {
            let msg = err.to_string();
            if msg.contains("duplicate key") {
                ManifestError::DuplicateKey(msg)
            } else {
                ManifestError::InvalidJson(msg)
            }
        })?;
        if raw.version != MANIFEST_VERSION {
            return Err(ManifestError::UnsupportedVersion(raw.version));
        }
        if raw.requests.len() > MAX_MANIFEST_ENTRIES {
            return Err(ManifestError::TooManyEntries);
        }

        let mut entries = Vec::with_capacity(raw.requests.len());
        for raw_entry in raw.requests {
            let scope = Scope::from_manifest_op(&raw_entry.op)
                .ok_or_else(|| ManifestError::UnknownScope(raw_entry.op.clone()))?;
            let target = resolve_target(&raw_entry, scope, app)?;
            let reason = raw_entry
                .reason
                .as_deref()
                .map(|r| sanitize_display(r, MAX_REASON_CHARS));
            entries.push(ManifestEntry {
                scope,
                target,
                reason,
            });
        }
        Ok(Self { entries })
    }

    pub fn entries(&self) -> &[ManifestEntry] {
        &self.entries
    }

    pub fn is_public_only(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn scope_set(&self) -> ScopeSet {
        self.entries
            .iter()
            .map(|entry| ScopeGrant::new(entry.scope, entry.target))
            .collect()
    }

    pub fn allows(&self, grant: &ScopeGrant) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.scope == grant.scope && entry.target == grant.target)
    }
}

/// Result of reading an optional manifest from a verified bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedManifest {
    /// No manifest file: public rendering only, no privileged launch.
    Absent,
    /// Valid manifest.
    Valid(Manifest),
    /// Malformed manifest: privileged launch disabled, show diagnostic.
    Malformed(ManifestError),
}

impl ParsedManifest {
    pub fn from_optional_bytes(bytes: Option<&[u8]>, app: &ContractInstanceId) -> Self {
        match bytes {
            None => ParsedManifest::Absent,
            Some(bytes) => match Manifest::parse(bytes, app) {
                Ok(manifest) => ParsedManifest::Valid(manifest),
                Err(err) => ParsedManifest::Malformed(err),
            },
        }
    }

    /// Scopes usable for this bundle; absent or malformed yields empty.
    pub fn manifest(&self) -> Option<&Manifest> {
        match self {
            ParsedManifest::Valid(manifest) => Some(manifest),
            ParsedManifest::Absent | ParsedManifest::Malformed(_) => None,
        }
    }
}

fn resolve_target(
    raw: &RawEntry,
    scope: Scope,
    app: &ContractInstanceId,
) -> Result<TargetId, ManifestError> {
    match raw.target.as_deref() {
        None => {
            if scope.requires_target() {
                Err(ManifestError::MissingTarget(
                    scope.as_manifest_op().to_string(),
                ))
            } else {
                Ok(TargetId::from_contract(app))
            }
        }
        Some(target) => {
            if target == "self" {
                Ok(TargetId::from_contract(app))
            } else if target.contains('*') || target.contains('?') {
                Err(ManifestError::WildcardNotAllowed)
            } else {
                TargetId::parse_base58(target)
                    .map_err(|_| ManifestError::InvalidTarget(target.to_string()))
            }
        }
    }
}

/// Escape HTML-significant characters, neutralize control characters and
/// truncate to `max_chars` input characters, appending `...` on truncation.
pub fn sanitize_display(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for ch in input.chars() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        count += 1;
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Effective scopes are the intersection of what the bundle manifest requests,
/// what node policy allows, what the user currently grants and what the
/// session was approved for.
pub fn effective_scopes(
    manifest: &Manifest,
    node_policy: &ScopeSet,
    user_grants: &ScopeSet,
    session_scopes: &ScopeSet,
) -> ScopeSet {
    let mut effective = manifest.scope_set();
    effective.retain(|scope| {
        node_policy.contains(scope) && user_grants.contains(scope) && session_scopes.contains(scope)
    });
    effective
}
