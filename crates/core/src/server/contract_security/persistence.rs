//! Durable persistence for remembered contract-origin grants and epochs.
//!
//! The on-disk format is a versioned JSON document written atomically
//! (temp file at 0o600, fsync, rename) under a caller-supplied path. Only
//! persistent grant records and per-(profile, contract) epoch counters are
//! stored; session-only grants, tickets and sessions live in memory and are
//! never written, so a restart invalidates every authenticated session and
//! ticket while retaining remembered grants for matching verified revisions.
//!
//! Loading fails closed: corrupt, oversized, unknown-version or duplicate-key
//! files are rejected (and [`GrantStore::load_or_default`] returns an
//! unavailable store that denies everything). A failed save marks the store
//! unavailable so subsequent grants and lookups deny.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use freenet_stdlib::prelude::ContractInstanceId;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::grants::{GrantDecision, GrantRecord, GrantStore, MAX_GRANTS};
use super::types::{BundleDigest, ProfileId, Scope};

/// Version tag of the persistence document.
pub const GRANT_FILE_VERSION: u32 = 1;

/// Upper bound on the persistence file size (4 MiB, enough for MAX_GRANTS
/// records with bounded profile and resource strings).
pub const MAX_GRANT_FILE_BYTES: usize = 4 * 1024 * 1024;

const MAX_PROFILE_LEN: usize = 256;
const MAX_RESOURCE_LEN: usize = 1024;

/// Errors from loading or saving the grant persistence file.
#[derive(Debug, thiserror::Error)]
pub enum GrantPersistenceError {
    #[error("grant persistence I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("grant persistence file exceeds size limit")]
    TooLarge,
    #[error("unsupported grant persistence version {0}")]
    UnsupportedVersion(u32),
    #[error("grant persistence file is corrupt: {0}")]
    Corrupt(String),
    #[error("invalid grant record: {0}")]
    InvalidRecord(String),
    #[error("duplicate grant key in persistence file")]
    DuplicateGrantKey,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedGrantFile {
    version: u32,
    grants: Vec<PersistedGrantRecord>,
    epochs: Vec<PersistedEpoch>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedGrantRecord {
    profile: String,
    contract: String,
    bundle_digest: String,
    operation: String,
    canonical_resource: String,
    decision: String,
    created_at_unix_ms: u64,
    expires_at_unix_ms: Option<u64>,
    generation: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedEpoch {
    profile: String,
    contract: String,
    epoch: u64,
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn wall_clock_now_ms() -> u64 {
    // Wall-clock is required here: `Instant` is monotonic and cannot preserve
    // grant expiry across a process restart. Injection points exist for tests
    // (`*_at` methods), and persistence is only called from non-simulated
    // node startup/mutation paths.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn instant_to_unix_ms(at: Instant, now: Instant, now_unix_ms: u64) -> u64 {
    let ms = if at >= now {
        now_unix_ms as u128 + (at - now).as_millis()
    } else {
        (now_unix_ms as u128).saturating_sub((now - at).as_millis())
    };
    ms.min(u64::MAX as u128) as u64
}

fn unix_ms_to_instant(unix_ms: u64, now: Instant, now_unix_ms: u64) -> Instant {
    if unix_ms >= now_unix_ms {
        now.checked_add(Duration::from_millis(unix_ms - now_unix_ms))
            .unwrap_or(now)
    } else {
        now.checked_sub(Duration::from_millis(now_unix_ms - unix_ms))
            .unwrap_or(now)
    }
}

fn parse_profile(raw: &str) -> Result<ProfileId, GrantPersistenceError> {
    if raw.is_empty() || raw.len() > MAX_PROFILE_LEN || raw.contains('\0') {
        return Err(GrantPersistenceError::InvalidRecord(
            "invalid profile id".into(),
        ));
    }
    Ok(ProfileId::new(raw))
}

fn parse_contract(raw: &str) -> Result<ContractInstanceId, GrantPersistenceError> {
    let contract = ContractInstanceId::from_base58(raw)
        .map_err(|_| GrantPersistenceError::InvalidRecord("invalid contract id".into()))?;
    if contract.encode() != raw {
        return Err(GrantPersistenceError::InvalidRecord(
            "non-canonical contract id".into(),
        ));
    }
    Ok(contract)
}

fn parse_digest(raw: &str) -> Result<BundleDigest, GrantPersistenceError> {
    if raw.len() != 64 {
        return Err(GrantPersistenceError::InvalidRecord(
            "invalid bundle digest".into(),
        ));
    }
    let bytes = hex::decode(raw)
        .map_err(|_| GrantPersistenceError::InvalidRecord("invalid bundle digest".into()))?;
    if bytes.len() != 32 || hex::encode(&bytes) != raw {
        return Err(GrantPersistenceError::InvalidRecord(
            "non-canonical bundle digest".into(),
        ));
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&bytes);
    Ok(BundleDigest::new(digest))
}

fn decision_str(decision: GrantDecision) -> &'static str {
    match decision {
        GrantDecision::Allow => "allow",
        GrantDecision::Deny => "deny",
    }
}

fn parse_decision(raw: &str) -> Result<GrantDecision, GrantPersistenceError> {
    match raw {
        "allow" => Ok(GrantDecision::Allow),
        "deny" => Ok(GrantDecision::Deny),
        _ => Err(GrantPersistenceError::InvalidRecord(
            "unknown grant decision".into(),
        )),
    }
}

fn persisted_from_record(
    record: &GrantRecord,
    now: Instant,
    now_unix_ms: u64,
) -> PersistedGrantRecord {
    PersistedGrantRecord {
        profile: record.profile.as_str().to_string(),
        contract: record.contract.encode(),
        bundle_digest: record.bundle_digest.to_hex(),
        operation: record.operation.as_manifest_op().to_string(),
        canonical_resource: record.canonical_resource.clone(),
        decision: decision_str(record.decision).to_string(),
        created_at_unix_ms: instant_to_unix_ms(record.created_at, now, now_unix_ms),
        expires_at_unix_ms: record
            .expires_at
            .map(|expiry| instant_to_unix_ms(expiry, now, now_unix_ms)),
        generation: record.generation,
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), GrantPersistenceError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "grants.json".to_string());
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{}", std::process::id(), seq));

    let result = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp_path, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    result.map_err(GrantPersistenceError::from)
}

impl GrantStore {
    /// Load a store from `path` using the current wall clock.
    ///
    /// A missing file yields an empty available store bound to `path`.
    pub fn load_from_path(path: &Path) -> Result<Self, GrantPersistenceError> {
        Self::load_from_path_at(path, Instant::now(), wall_clock_now_ms())
    }

    /// Load a store from `path` with an injected `Instant`/wall-clock anchor.
    pub fn load_from_path_at(
        path: &Path,
        now: Instant,
        now_unix_ms: u64,
    ) -> Result<Self, GrantPersistenceError> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let store = Self::new();
                store.set_persistence_path(Some(path.to_path_buf()));
                return Ok(store);
            }
            Err(err) => return Err(GrantPersistenceError::Io(err)),
        };
        if !meta.file_type().is_file() {
            return Err(GrantPersistenceError::Corrupt(
                "persistence path is not a regular file".into(),
            ));
        }
        if meta.len() > MAX_GRANT_FILE_BYTES as u64 {
            return Err(GrantPersistenceError::TooLarge);
        }
        let file = std::fs::File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(GrantPersistenceError::Corrupt(
                "persistence path is not a regular file".into(),
            ));
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take((MAX_GRANT_FILE_BYTES as u64) + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_GRANT_FILE_BYTES {
            return Err(GrantPersistenceError::TooLarge);
        }

        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|err| GrantPersistenceError::Corrupt(err.to_string()))?;
        let version = value
            .get("version")
            .and_then(|value| value.as_u64())
            .ok_or_else(|| GrantPersistenceError::Corrupt("missing version field".into()))?;
        if version != GRANT_FILE_VERSION as u64 {
            return Err(GrantPersistenceError::UnsupportedVersion(
                u32::try_from(version).unwrap_or(u32::MAX),
            ));
        }
        // Deserialize from bytes (not the Value) so duplicate JSON fields are
        // also rejected.
        let parsed: PersistedGrantFile = serde_json::from_slice(&bytes)
            .map_err(|err| GrantPersistenceError::Corrupt(err.to_string()))?;

        let store = Self::with_capacity(MAX_GRANTS);
        store.set_persistence_path(Some(path.to_path_buf()));

        let mut seen_epochs: HashSet<(ProfileId, ContractInstanceId)> = HashSet::new();
        for epoch in parsed.epochs {
            let profile = parse_profile(&epoch.profile)?;
            let contract = parse_contract(&epoch.contract)?;
            if !seen_epochs.insert((profile.clone(), contract)) {
                return Err(GrantPersistenceError::Corrupt(
                    "duplicate epoch entry".into(),
                ));
            }
            store.epochs.insert((profile, contract), epoch.epoch);
        }

        let mut seen_keys: HashSet<super::grants::GrantKey> = HashSet::new();
        let mut loaded: Vec<(u64, GrantRecord)> = Vec::new();
        for raw in parsed.grants {
            let profile = parse_profile(&raw.profile)?;
            let contract = parse_contract(&raw.contract)?;
            let bundle_digest = parse_digest(&raw.bundle_digest)?;
            let operation = Scope::from_manifest_op(&raw.operation).ok_or_else(|| {
                GrantPersistenceError::InvalidRecord("unknown operation scope".into())
            })?;
            if raw.canonical_resource.is_empty() || raw.canonical_resource.len() > MAX_RESOURCE_LEN
            {
                return Err(GrantPersistenceError::InvalidRecord(
                    "invalid canonical resource".into(),
                ));
            }
            let decision = parse_decision(&raw.decision)?;
            let key = super::grants::GrantKey {
                profile: profile.clone(),
                contract,
                bundle_digest,
                operation,
                canonical_resource: raw.canonical_resource.clone(),
            };
            if !seen_keys.insert(key.clone()) {
                return Err(GrantPersistenceError::DuplicateGrantKey);
            }
            if raw
                .expires_at_unix_ms
                .is_some_and(|expiry| expiry <= now_unix_ms)
            {
                continue;
            }
            let record = GrantRecord {
                profile,
                contract,
                bundle_digest,
                operation,
                canonical_resource: raw.canonical_resource,
                decision,
                created_at: unix_ms_to_instant(raw.created_at_unix_ms, now, now_unix_ms),
                expires_at: raw
                    .expires_at_unix_ms
                    .map(|expiry| unix_ms_to_instant(expiry, now, now_unix_ms)),
                generation: raw.generation,
            };
            loaded.push((raw.created_at_unix_ms, record));
        }

        if loaded.len() > store.max_entries {
            loaded.sort_by(|a, b| {
                (
                    a.0,
                    a.1.generation,
                    &a.1.profile,
                    a.1.contract.as_bytes(),
                    a.1.bundle_digest,
                    a.1.operation,
                    &a.1.canonical_resource,
                )
                    .cmp(&(
                        b.0,
                        b.1.generation,
                        &b.1.profile,
                        b.1.contract.as_bytes(),
                        b.1.bundle_digest,
                        b.1.operation,
                        &b.1.canonical_resource,
                    ))
            });
            let excess = loaded.len() - store.max_entries;
            loaded.drain(..excess);
        }
        for (_created_ms, record) in loaded {
            store.records.insert(record.key(), record);
        }
        Ok(store)
    }

    /// Load a store from `path`, or return an unavailable store that denies
    /// everything when the file is corrupt, oversized or otherwise invalid.
    pub fn load_or_default(path: &Path) -> Self {
        match Self::load_from_path(path) {
            Ok(store) => store,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    path = %path.display(),
                    "contract-origin grant persistence unavailable; denying grants"
                );
                let store = Self::unavailable();
                store.set_persistence_path(Some(path.to_path_buf()));
                store
            }
        }
    }

    /// Save durable grants and epochs to `path` using the current wall clock.
    pub fn save_to_path(&self, path: &Path) -> Result<(), GrantPersistenceError> {
        self.save_to_path_at(path, Instant::now(), wall_clock_now_ms())
    }

    /// Save durable grants and epochs to `path` with an injected clock anchor.
    pub fn save_to_path_at(
        &self,
        path: &Path,
        now: Instant,
        now_unix_ms: u64,
    ) -> Result<(), GrantPersistenceError> {
        let _guard = self.save_lock.lock();
        let mut grants: Vec<PersistedGrantRecord> = self
            .records
            .iter()
            .map(|entry| persisted_from_record(entry.value(), now, now_unix_ms))
            .collect();
        grants.sort_by(|a, b| {
            (
                a.profile.as_str(),
                a.contract.as_str(),
                a.bundle_digest.as_str(),
                a.operation.as_str(),
                a.canonical_resource.as_str(),
            )
                .cmp(&(
                    b.profile.as_str(),
                    b.contract.as_str(),
                    b.bundle_digest.as_str(),
                    b.operation.as_str(),
                    b.canonical_resource.as_str(),
                ))
        });
        let mut epochs: Vec<PersistedEpoch> = self
            .epochs
            .iter()
            .map(|entry| PersistedEpoch {
                profile: entry.key().0.as_str().to_string(),
                contract: entry.key().1.encode(),
                epoch: *entry.value(),
            })
            .collect();
        epochs.sort_by(|a, b| {
            (a.profile.as_str(), a.contract.as_str())
                .cmp(&(b.profile.as_str(), b.contract.as_str()))
        });
        let file = PersistedGrantFile {
            version: GRANT_FILE_VERSION,
            grants,
            epochs,
        };
        let bytes = serde_json::to_vec(&file)
            .map_err(|err| GrantPersistenceError::Corrupt(err.to_string()))?;
        if bytes.len() > MAX_GRANT_FILE_BYTES {
            return Err(GrantPersistenceError::TooLarge);
        }
        write_atomic(path, &bytes)
    }

    /// Set (or clear) the path that mutations persist to.
    pub fn set_persistence_path(&self, path: Option<PathBuf>) {
        *self.persistence_path.write() = path;
    }

    pub fn persistence_path(&self) -> Option<PathBuf> {
        self.persistence_path.read().clone()
    }

    /// Persist after a mutation on a best-effort basis. A failed save marks the
    /// store unavailable so every subsequent lookup and mutation fails closed.
    pub(super) fn persist_best_effort(&self) {
        let Some(path) = self.persistence_path() else {
            return;
        };
        if self.save_to_path(&path).is_err() {
            self.set_available(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::grants::{GrantCheck, GrantError};
    use super::*;
    use crate::server::contract_security::{
        Principal, SecurityCore, TargetId, ValidatedOrigin, WS_TICKET_AUDIENCE, local_profile_id,
    };

    fn profile() -> ProfileId {
        ProfileId::new("local")
    }

    fn contract(byte: u8) -> ContractInstanceId {
        ContractInstanceId::new([byte; 32])
    }

    fn digest(byte: u8) -> BundleDigest {
        BundleDigest::new([byte; 32])
    }

    fn resource(contract: &ContractInstanceId) -> String {
        TargetId::from_contract(contract).encode()
    }

    #[test]
    fn grant_persistence_atomic_round_trip_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        let t0 = Instant::now();
        let now_ms = 1_700_000_000_000u64;
        let app = contract(1);
        let store = GrantStore::new();
        store
            .remember(
                profile(),
                app,
                digest(7),
                Scope::ContractRead,
                resource(&app),
                t0,
                Some(t0 + Duration::from_secs(60)),
            )
            .unwrap();
        store.revoke_app(&profile(), &app);
        let other = contract(2);
        store
            .remember(
                profile(),
                other,
                digest(8),
                Scope::ContractUpdate,
                resource(&other),
                t0,
                None,
            )
            .unwrap();
        store.bump_epoch(&profile(), &other);

        store.save_to_path_at(&path, t0, now_ms).unwrap();
        assert!(path.is_file());
        // No leftover temp files in the directory.
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["grants.json".to_string()]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "grant file must be 0o600, got {mode:o}");
        }

        let loaded =
            GrantStore::load_from_path_at(&path, t0 + Duration::from_secs(1), now_ms + 1000)
                .unwrap();
        assert_eq!(loaded.epoch(&profile(), &app), 1);
        assert_eq!(loaded.epoch(&profile(), &other), 1);
        let record = loaded
            .records_for_app(&profile(), &other)
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(record.decision, GrantDecision::Allow);
        assert_eq!(record.operation, Scope::ContractUpdate);
        assert_eq!(record.bundle_digest, digest(8));
        assert_eq!(record.generation, 1);
        assert!(record.expires_at.is_none());
        assert_eq!(loaded.persistence_path(), Some(path.clone()));
        assert!(loaded.is_available());
    }

    #[test]
    fn grant_persistence_keeps_epochs_and_drops_expired_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        let t0 = Instant::now();
        let now_ms = 1_700_000_000_000u64;
        let app = contract(3);
        let store = GrantStore::new();
        store
            .remember(
                profile(),
                app,
                digest(1),
                Scope::ContractRead,
                resource(&app),
                t0,
                Some(t0 + Duration::from_secs(5)),
            )
            .unwrap();
        store
            .remember(
                profile(),
                app,
                digest(1),
                Scope::ContractSubscribe,
                resource(&app),
                t0,
                Some(t0 + Duration::from_secs(600)),
            )
            .unwrap();
        store.bump_epoch(&profile(), &app);
        store.save_to_path_at(&path, t0, now_ms).unwrap();

        let loaded =
            GrantStore::load_from_path_at(&path, t0 + Duration::from_secs(10), now_ms + 10_000)
                .unwrap();
        assert_eq!(loaded.len(), 1);
        let remaining = loaded.records_for_app(&profile(), &app);
        assert_eq!(remaining[0].operation, Scope::ContractSubscribe);
        assert_eq!(loaded.epoch(&profile(), &app), 1);

        // Expired record is not revivable by any lookup, and exact-expiry is expired.
        assert_eq!(
            loaded.check_record(
                &profile(),
                &app,
                digest(1),
                Scope::ContractRead,
                &resource(&app),
                t0 + Duration::from_secs(10),
            ),
            GrantCheck::Missing
        );
    }

    #[test]
    fn grant_persistence_rejects_corrupt_oversized_unknown_and_duplicate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        let t0 = Instant::now();
        let now_ms = 1_700_000_000_000u64;

        std::fs::write(&path, b"{not json").unwrap();
        assert!(matches!(
            GrantStore::load_from_path_at(&path, t0, now_ms),
            Err(GrantPersistenceError::Corrupt(_))
        ));
        let denied = GrantStore::load_or_default(&path);
        assert!(!denied.is_available());
        assert_eq!(
            denied.check_record(
                &profile(),
                &contract(1),
                digest(1),
                Scope::ContractRead,
                &resource(&contract(1)),
                t0,
            ),
            GrantCheck::StorageUnavailable
        );
        assert!(
            denied
                .remember(
                    profile(),
                    contract(1),
                    digest(1),
                    Scope::ContractRead,
                    resource(&contract(1)),
                    t0,
                    None,
                )
                .is_err()
        );

        std::fs::write(&path, b"{\"version\":2,\"grants\":[],\"epochs\":[]}").unwrap();
        assert!(matches!(
            GrantStore::load_from_path_at(&path, t0, now_ms),
            Err(GrantPersistenceError::UnsupportedVersion(2))
        ));

        // Unknown field is rejected.
        let good = GrantStore::new();
        good.remember(
            profile(),
            contract(1),
            digest(1),
            Scope::ContractRead,
            resource(&contract(1)),
            t0,
            None,
        )
        .unwrap();
        good.save_to_path_at(&path, t0, now_ms).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let with_extra = text.replacen("\"version\":1", "\"version\":1,\"extra\":true", 1);
        std::fs::write(&path, with_extra).unwrap();
        assert!(matches!(
            GrantStore::load_from_path_at(&path, t0, now_ms),
            Err(GrantPersistenceError::Corrupt(_))
        ));

        // Duplicate composite grant keys are rejected.
        let dup = r#"{
            "version":1,
            "grants":[
                {"profile":"local","contract":"CONTRACT","bundle_digest":"DIGEST","operation":"contract.read","canonical_resource":"RESOURCE","decision":"allow","created_at_unix_ms":1700000000000,"expires_at_unix_ms":null,"generation":1},
                {"profile":"local","contract":"CONTRACT","bundle_digest":"DIGEST","operation":"contract.read","canonical_resource":"RESOURCE","decision":"deny","created_at_unix_ms":1700000000001,"expires_at_unix_ms":null,"generation":2}
            ],
            "epochs":[]
        }"#
        .replace("CONTRACT", &contract(1).encode())
        .replace("DIGEST", &digest(1).to_hex())
        .replace("RESOURCE", &resource(&contract(1)));
        std::fs::write(&path, dup).unwrap();
        assert!(matches!(
            GrantStore::load_from_path_at(&path, t0, now_ms),
            Err(GrantPersistenceError::DuplicateGrantKey)
        ));

        // Oversized file is rejected before parsing.
        std::fs::write(&path, vec![b' '; MAX_GRANT_FILE_BYTES + 1]).unwrap();
        assert!(matches!(
            GrantStore::load_from_path_at(&path, t0, now_ms),
            Err(GrantPersistenceError::TooLarge)
        ));
        assert!(!GrantStore::load_or_default(&path).is_available());
    }

    #[test]
    fn grant_persistence_never_saves_session_grants() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        let t0 = Instant::now();
        let now_ms = 1_700_000_000_000u64;
        let app = contract(4);
        let store = GrantStore::new();
        let session = crate::server::contract_security::SessionId::from_raw(9);
        let scopes: super::super::types::ScopeSet = [super::super::types::ScopeGrant::new(
            Scope::ContractRead,
            TargetId::from_contract(&app),
        )]
        .into_iter()
        .collect();
        store.set_session_grants(session, scopes).unwrap();
        store
            .remember(
                profile(),
                app,
                digest(2),
                Scope::ContractRead,
                resource(&app),
                t0,
                None,
            )
            .unwrap();
        store.save_to_path_at(&path, t0, now_ms).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("session"));

        let loaded = GrantStore::load_from_path_at(&path, t0, now_ms).unwrap();
        assert!(loaded.session_grants(session).is_none());
        assert_eq!(loaded.len(), 1);
    }

    #[test]
    fn grant_persistence_mutation_writes_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        let t0 = Instant::now();
        let app = contract(5);
        let store = GrantStore::new();
        store.set_persistence_path(Some(path.clone()));
        store
            .remember(
                profile(),
                app,
                digest(3),
                Scope::ContractRead,
                resource(&app),
                t0,
                None,
            )
            .unwrap();
        assert!(path.is_file());
        let first = GrantStore::load_or_default(&path);
        assert_eq!(first.len(), 1);
        assert!(first.is_available());

        let denied = first
            .deny(
                profile(),
                app,
                digest(3),
                Scope::ContractUpdate,
                resource(&app),
                t0,
                None,
            )
            .unwrap();
        assert_eq!(denied.decision, GrantDecision::Deny);
        let second = GrantStore::load_or_default(&path);
        assert_eq!(second.len(), 2);
        assert_eq!(
            second.check_record(
                &profile(),
                &app,
                digest(3),
                Scope::ContractUpdate,
                &resource(&app),
                t0,
            ),
            GrantCheck::Deny
        );

        second.revoke_app(&profile(), &app);
        let third = GrantStore::load_or_default(&path);
        assert!(third.is_empty());
        assert_eq!(third.epoch(&profile(), &app), 1);
    }

    #[test]
    fn grant_persistence_save_failure_marks_store_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, b"file").unwrap();
        let bad_path = blocker.join("grants.json");
        let t0 = Instant::now();
        let app = contract(6);
        let store = GrantStore::new();
        store.set_persistence_path(Some(bad_path.clone()));
        store
            .remember(
                profile(),
                app,
                digest(4),
                Scope::ContractRead,
                resource(&app),
                t0,
                None,
            )
            .unwrap();
        assert!(!store.is_available());
        assert_eq!(
            store.check_record(
                &profile(),
                &app,
                digest(4),
                Scope::ContractRead,
                &resource(&app),
                t0,
            ),
            GrantCheck::StorageUnavailable
        );
        assert!(
            store
                .user_grants(&profile(), &app, digest(4), t0)
                .is_empty()
        );
        assert_eq!(
            store
                .remember(
                    profile(),
                    app,
                    digest(4),
                    Scope::ContractUpdate,
                    resource(&app),
                    t0,
                    None,
                )
                .unwrap_err(),
            GrantError::StorageUnavailable
        );
    }

    #[test]
    fn reloaded_grants_only_match_exact_verified_digest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        let t0 = Instant::now();
        let now_ms = 1_700_000_000_000u64;
        let app = contract(7);
        let store = GrantStore::new();
        store
            .remember(
                profile(),
                app,
                digest(1),
                Scope::ContractRead,
                resource(&app),
                t0,
                None,
            )
            .unwrap();
        store.save_to_path_at(&path, t0, now_ms).unwrap();

        let loaded = GrantStore::load_from_path_at(&path, t0, now_ms).unwrap();
        assert_eq!(loaded.user_grants(&profile(), &app, digest(1), t0).len(), 1);
        assert!(
            loaded
                .user_grants(&profile(), &app, digest(2), t0)
                .is_empty()
        );
        assert_eq!(
            loaded.check_record(
                &profile(),
                &app,
                digest(2),
                Scope::ContractRead,
                &resource(&app),
                t0,
            ),
            GrantCheck::Missing
        );
    }

    #[test]
    fn restart_semantics_drop_sessions_and_tickets_but_keep_grants() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        let t0 = Instant::now();
        let now_ms = 1_700_000_000_000u64;
        let app = contract(8);
        let p = Principal::new(
            profile(),
            app,
            digest(1),
            ValidatedOrigin::parse("http://localhost:7500").unwrap(),
            0,
        );
        let scopes: super::super::types::ScopeSet = [super::super::types::ScopeGrant::new(
            Scope::ContractRead,
            TargetId::from_contract(&app),
        )]
        .into_iter()
        .collect();
        let old_core = SecurityCore::new();
        old_core
            .grants
            .remember(
                profile(),
                app,
                digest(1),
                Scope::ContractRead,
                resource(&app),
                t0,
                None,
            )
            .unwrap();
        let ticket = old_core
            .issue_ticket(p.clone(), scopes.clone(), WS_TICKET_AUDIENCE, t0)
            .unwrap();
        let session = old_core
            .exchange_ticket(ticket.expose(), &p, WS_TICKET_AUDIENCE, t0)
            .unwrap();
        let second_ticket = old_core
            .issue_ticket(p.clone(), scopes, WS_TICKET_AUDIENCE, t0)
            .unwrap();
        old_core.grants.save_to_path_at(&path, t0, now_ms).unwrap();

        let loaded = GrantStore::load_from_path_at(&path, t0, now_ms).unwrap();
        let mut new_core = SecurityCore::new();
        new_core.grants = loaded;

        // Old session and tickets do not survive restart.
        assert_eq!(
            new_core
                .authorize(session.id(), &super::super::types::Operation::Read(app), t0)
                .unwrap_err()
                .reason(),
            &super::super::types::DenialReason::Unauthenticated
        );
        assert_eq!(
            new_core
                .exchange_ticket(second_ticket.expose(), &p, WS_TICKET_AUDIENCE, t0)
                .unwrap_err()
                .reason(),
            &super::super::types::DenialReason::TicketInvalid
        );
        // Grants survive only for the same verified revision and still require
        // a fresh launch/session.
        assert_eq!(
            new_core
                .grants
                .user_grants(&local_profile_id(), &app, digest(1), t0)
                .len(),
            1
        );
        assert!(
            new_core
                .grants
                .user_grants(&local_profile_id(), &app, digest(2), t0)
                .is_empty()
        );

        // New launch ticket for the same principal works only when the epoch
        // matches the reloaded epoch counter.
        let fresh = new_core
            .issue_ticket(p.clone(), scopes_for(&app), WS_TICKET_AUDIENCE, t0)
            .unwrap();
        assert!(
            new_core
                .exchange_ticket(fresh.expose(), &p, WS_TICKET_AUDIENCE, t0)
                .is_ok()
        );
    }

    fn scopes_for(app: &ContractInstanceId) -> super::super::types::ScopeSet {
        [super::super::types::ScopeGrant::new(
            Scope::ContractRead,
            TargetId::from_contract(app),
        )]
        .into_iter()
        .collect()
    }
}
