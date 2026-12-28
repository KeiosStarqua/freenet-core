//! Grant records, per-profile/per-app epochs and grant checks.
//!
//! Records live in a bounded in-memory store for the PR3 foundation. Missing,
//! denied, expired or storage-unavailable lookups all fail closed as denial.
//! Revocation increments the app's epoch and removes matching records.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use dashmap::DashMap;
use freenet_stdlib::prelude::ContractInstanceId;
use parking_lot::{Mutex, RwLock};
use tokio::time::Instant;

use super::manifest::{Manifest, effective_scopes};
use super::types::{
    BundleDigest, DenialReason, Principal, ProfileId, Scope, ScopeGrant, ScopeSet, SessionId,
    TargetId,
};

/// Upper bound on remembered grant records.
pub const MAX_GRANTS: usize = 4096;

/// Upper bound on session-only grant entries.
pub const MAX_SESSION_GRANTS: usize = 256;

/// Stored decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GrantDecision {
    Allow,
    Deny,
}

/// Composite unique key: profile, contract, bundle digest, operation and
/// canonical resource.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GrantKey {
    pub profile: ProfileId,
    pub contract: ContractInstanceId,
    pub bundle_digest: BundleDigest,
    pub operation: Scope,
    pub canonical_resource: String,
}

/// One persisted/remembered grant record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRecord {
    pub profile: ProfileId,
    pub contract: ContractInstanceId,
    pub bundle_digest: BundleDigest,
    pub operation: Scope,
    pub canonical_resource: String,
    pub decision: GrantDecision,
    pub created_at: Instant,
    pub expires_at: Option<Instant>,
    pub generation: u64,
}

impl GrantRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        profile: ProfileId,
        contract: ContractInstanceId,
        bundle_digest: BundleDigest,
        operation: Scope,
        canonical_resource: impl Into<String>,
        decision: GrantDecision,
        created_at: Instant,
        expires_at: Option<Instant>,
    ) -> Self {
        Self {
            profile,
            contract,
            bundle_digest,
            operation,
            canonical_resource: canonical_resource.into(),
            decision,
            created_at,
            expires_at,
            generation: 0,
        }
    }

    pub fn key(&self) -> GrantKey {
        GrantKey {
            profile: self.profile.clone(),
            contract: self.contract,
            bundle_digest: self.bundle_digest,
            operation: self.operation,
            canonical_resource: self.canonical_resource.clone(),
        }
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        matches!(self.expires_at, Some(expiry) if now >= expiry)
    }

    /// Convert an allowed record into the concrete scope grant used for
    /// effective-scope intersection.
    pub fn to_scope_grant(&self) -> Option<ScopeGrant> {
        let target = match self.operation {
            Scope::StorageRead | Scope::StorageWrite | Scope::BrowserMicrophone => {
                TargetId::from_contract(&self.contract)
            }
            Scope::ContractRead
            | Scope::ContractSubscribe
            | Scope::ContractUpdate
            | Scope::DelegateInvoke
            | Scope::ExternalGet => TargetId::parse_base58(&self.canonical_resource).ok()?,
        };
        Some(ScopeGrant::new(self.operation, target))
    }
}

/// Error from mutating the grant store.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    #[error("persistent grant storage is unavailable")]
    StorageUnavailable,
    #[error("grant store is full")]
    Full,
}

/// Result of a grant lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantCheck {
    Allow { generation: u64 },
    Deny,
    Missing,
    Expired,
    StorageUnavailable,
}

impl GrantCheck {
    pub fn is_allowed(self) -> bool {
        matches!(self, GrantCheck::Allow { .. })
    }

    pub fn decision(self) -> GrantDecision {
        if self.is_allowed() {
            GrantDecision::Allow
        } else {
            GrantDecision::Deny
        }
    }
}

/// Result of revoking one app's grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRevocation {
    pub profile: ProfileId,
    pub contract: ContractInstanceId,
    pub epoch: u64,
    pub affected_keys: Vec<GrantKey>,
}

/// Result of revoking every grant for a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileGrantRevocation {
    pub profile: ProfileId,
    pub contract_epochs: Vec<(ContractInstanceId, u64)>,
    pub affected_keys: Vec<GrantKey>,
}

type EpochKey = (ProfileId, ContractInstanceId);

/// Bounded grant store with per-app epoch counters.
///
/// Without a persistence path the store is in-memory only. Once a path is set
/// (via [`GrantStore::set_persistence_path`]), mutations try to persist the
/// durable grant records and epoch counters atomically; a failed save marks
/// the store unavailable so all further lookups and mutations fail closed.
pub struct GrantStore {
    pub(super) records: DashMap<GrantKey, GrantRecord>,
    pub(super) epochs: DashMap<EpochKey, u64>,
    pub(super) session_grants: DashMap<SessionId, ScopeSet>,
    pub(super) max_entries: usize,
    pub(super) max_session_entries: usize,
    pub(super) available: AtomicBool,
    pub(super) persistence_path: RwLock<Option<PathBuf>>,
    pub(super) save_lock: Mutex<()>,
}

impl Default for GrantStore {
    fn default() -> Self {
        Self::new()
    }
}

impl GrantStore {
    pub fn new() -> Self {
        Self::with_capacity(MAX_GRANTS)
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            records: DashMap::new(),
            epochs: DashMap::new(),
            session_grants: DashMap::new(),
            max_entries,
            max_session_entries: MAX_SESSION_GRANTS,
            available: AtomicBool::new(true),
            persistence_path: RwLock::new(None),
            save_lock: Mutex::new(()),
        }
    }

    /// Store that represents unavailable persistence: every lookup denies.
    pub fn unavailable() -> Self {
        let store = Self::new();
        store.set_available(false);
        store
    }

    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }

    pub fn is_available(&self) -> bool {
        self.available.load(Ordering::SeqCst)
    }

    /// Insert/replace a record, bumping its generation.
    pub fn set_decision(&self, record: GrantRecord) -> Result<GrantRecord, GrantError> {
        if !self.is_available() {
            return Err(GrantError::StorageUnavailable);
        }
        let key = record.key();
        let generation = self
            .records
            .get(&key)
            .map(|existing| existing.value().generation + 1)
            .unwrap_or(1);
        let stored = GrantRecord {
            generation,
            ..record
        };

        if !self.records.contains_key(&key) && self.records.len() >= self.max_entries {
            self.evict_expired_records(stored.created_at);
        }
        if !self.records.contains_key(&key) && self.records.len() >= self.max_entries {
            self.evict_oldest_record();
        }
        if !self.records.contains_key(&key) && self.records.len() >= self.max_entries {
            return Err(GrantError::Full);
        }
        self.records.insert(key, stored.clone());
        self.persist_best_effort();
        Ok(stored)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn remember(
        &self,
        profile: ProfileId,
        contract: ContractInstanceId,
        bundle_digest: BundleDigest,
        operation: Scope,
        canonical_resource: impl Into<String>,
        created_at: Instant,
        expires_at: Option<Instant>,
    ) -> Result<GrantRecord, GrantError> {
        let record = GrantRecord::new(
            profile,
            contract,
            bundle_digest,
            operation,
            canonical_resource,
            GrantDecision::Allow,
            created_at,
            expires_at,
        );
        self.set_decision(record)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn deny(
        &self,
        profile: ProfileId,
        contract: ContractInstanceId,
        bundle_digest: BundleDigest,
        operation: Scope,
        canonical_resource: impl Into<String>,
        created_at: Instant,
        expires_at: Option<Instant>,
    ) -> Result<GrantRecord, GrantError> {
        let record = GrantRecord::new(
            profile,
            contract,
            bundle_digest,
            operation,
            canonical_resource,
            GrantDecision::Deny,
            created_at,
            expires_at,
        );
        self.set_decision(record)
    }

    pub fn remember_scope_grant(
        &self,
        profile: ProfileId,
        contract: ContractInstanceId,
        bundle_digest: BundleDigest,
        grant: &ScopeGrant,
        created_at: Instant,
        expires_at: Option<Instant>,
    ) -> Result<GrantRecord, GrantError> {
        self.remember(
            profile,
            contract,
            bundle_digest,
            grant.scope,
            grant.canonical_resource(),
            created_at,
            expires_at,
        )
    }

    /// Look up one exact grant record.
    pub fn check_record(
        &self,
        profile: &ProfileId,
        contract: &ContractInstanceId,
        bundle_digest: BundleDigest,
        operation: Scope,
        canonical_resource: &str,
        now: Instant,
    ) -> GrantCheck {
        if !self.is_available() {
            return GrantCheck::StorageUnavailable;
        }
        let key = GrantKey {
            profile: profile.clone(),
            contract: *contract,
            bundle_digest,
            operation,
            canonical_resource: canonical_resource.to_string(),
        };
        match self.records.get(&key) {
            None => GrantCheck::Missing,
            Some(record) if record.value().is_expired(now) => GrantCheck::Expired,
            Some(record) => match record.value().decision {
                GrantDecision::Allow => GrantCheck::Allow {
                    generation: record.value().generation,
                },
                GrantDecision::Deny => GrantCheck::Deny,
            },
        }
    }

    /// Read-only snapshot of remembered grant records for one app, sorted for
    /// stable display. Used by the Permission Center; never by authorization.
    pub fn records_for_app(
        &self,
        profile: &ProfileId,
        contract: &ContractInstanceId,
    ) -> Vec<GrantRecord> {
        let mut records: Vec<GrantRecord> = self
            .records
            .iter()
            .filter(|entry| &entry.key().profile == profile && &entry.key().contract == contract)
            .map(|entry| entry.value().clone())
            .collect();
        records.sort_by(|a, b| {
            (a.operation, a.canonical_resource.as_str())
                .cmp(&(b.operation, b.canonical_resource.as_str()))
        });
        records
    }

    /// Remembered, unexpired allow records for this exact verified revision.
    pub fn user_grants(
        &self,
        profile: &ProfileId,
        contract: &ContractInstanceId,
        bundle_digest: BundleDigest,
        now: Instant,
    ) -> ScopeSet {
        let mut out = ScopeSet::new();
        if !self.is_available() {
            return out;
        }
        for entry in self.records.iter() {
            let record = entry.value();
            if record.profile == *profile
                && record.contract == *contract
                && record.bundle_digest == bundle_digest
                && record.decision == GrantDecision::Allow
                && !record.is_expired(now)
            {
                if let Some(grant) = record.to_scope_grant() {
                    out.insert(grant);
                }
            }
        }
        out
    }

    /// Check one concrete scope grant as the intersection of manifest,
    /// node policy, current user grants and session scope.
    #[allow(clippy::too_many_arguments)]
    pub fn check_grant(
        &self,
        principal: &Principal,
        grant: &ScopeGrant,
        manifest: &Manifest,
        node_policy: &ScopeSet,
        session_scopes: &ScopeSet,
        now: Instant,
    ) -> bool {
        let user_grants = self.user_grants(
            principal.profile(),
            principal.app(),
            principal.revision(),
            now,
        );
        let effective = effective_scopes(manifest, node_policy, &user_grants, session_scopes);
        effective.contains(grant)
    }

    /// Store session-only scopes (never persisted, lost on close/restart).
    pub fn set_session_grants(
        &self,
        session_id: SessionId,
        scopes: ScopeSet,
    ) -> Result<(), GrantError> {
        if !self.is_available() {
            return Err(GrantError::StorageUnavailable);
        }
        if !self.session_grants.contains_key(&session_id)
            && self.session_grants.len() >= self.max_session_entries
        {
            let victim = self.session_grants.iter().next().map(|entry| *entry.key());
            if let Some(key) = victim {
                self.session_grants.remove(&key);
            }
        }
        if !self.session_grants.contains_key(&session_id)
            && self.session_grants.len() >= self.max_session_entries
        {
            return Err(GrantError::Full);
        }
        self.session_grants.insert(session_id, scopes);
        Ok(())
    }

    pub fn session_grants(&self, session_id: SessionId) -> Option<ScopeSet> {
        self.session_grants
            .get(&session_id)
            .map(|entry| entry.value().clone())
    }

    pub fn clear_session_grants(&self, session_id: SessionId) {
        self.session_grants.remove(&session_id);
    }

    pub fn cleanup_expired(&self, now: Instant) -> Vec<GrantKey> {
        let keys: Vec<GrantKey> = self
            .records
            .iter()
            .filter(|entry| entry.value().is_expired(now))
            .map(|entry| entry.key().clone())
            .collect();
        for key in &keys {
            self.records.remove(key);
        }
        if !keys.is_empty() {
            self.persist_best_effort();
        }
        keys
    }

    fn evict_expired_records(&self, now: Instant) {
        let _ = self.cleanup_expired(now);
    }

    fn evict_oldest_record(&self) {
        let victim = self
            .records
            .iter()
            .min_by_key(|entry| entry.value().created_at)
            .map(|entry| entry.key().clone());
        if let Some(key) = victim {
            self.records.remove(&key);
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Current grant epoch for `(profile, contract)` (0 if never revoked).
    pub fn epoch(&self, profile: &ProfileId, contract: &ContractInstanceId) -> u64 {
        self.epochs
            .get(&(profile.clone(), *contract))
            .map(|entry| *entry.value())
            .unwrap_or(0)
    }

    /// Increment and return the grant epoch for `(profile, contract)`.
    pub fn bump_epoch(&self, profile: &ProfileId, contract: &ContractInstanceId) -> u64 {
        let epoch = self.bump_epoch_unpersisted(profile, contract);
        self.persist_best_effort();
        epoch
    }

    fn bump_epoch_unpersisted(&self, profile: &ProfileId, contract: &ContractInstanceId) -> u64 {
        let key = (profile.clone(), *contract);
        let mut entry = self.epochs.entry(key).or_insert(0);
        *entry += 1;
        *entry
    }

    /// Revoke every grant record for one app and increment its epoch.
    pub fn revoke_app(
        &self,
        profile: &ProfileId,
        contract: &ContractInstanceId,
    ) -> GrantRevocation {
        let keys: Vec<GrantKey> = self
            .records
            .iter()
            .filter(|entry| &entry.key().profile == profile && &entry.key().contract == contract)
            .map(|entry| entry.key().clone())
            .collect();
        for key in &keys {
            self.records.remove(key);
        }
        let epoch = self.bump_epoch_unpersisted(profile, contract);
        self.persist_best_effort();
        GrantRevocation {
            profile: profile.clone(),
            contract: *contract,
            epoch,
            affected_keys: keys,
        }
    }

    /// Revoke matching records for one operation (optionally one resource)
    /// and increment the app epoch.
    pub fn revoke_scope(
        &self,
        profile: &ProfileId,
        contract: &ContractInstanceId,
        operation: Scope,
        canonical_resource: Option<&str>,
    ) -> GrantRevocation {
        let keys: Vec<GrantKey> = self
            .records
            .iter()
            .filter(|entry| {
                let key = entry.key();
                &key.profile == profile
                    && &key.contract == contract
                    && key.operation == operation
                    && canonical_resource
                        .map(|resource| key.canonical_resource == resource)
                        .unwrap_or(true)
            })
            .map(|entry| entry.key().clone())
            .collect();
        for key in &keys {
            self.records.remove(key);
        }
        let epoch = self.bump_epoch_unpersisted(profile, contract);
        self.persist_best_effort();
        GrantRevocation {
            profile: profile.clone(),
            contract: *contract,
            epoch,
            affected_keys: keys,
        }
    }

    /// Remove every grant for a profile, bumping each known app epoch.
    pub fn revoke_profile(&self, profile: &ProfileId) -> ProfileGrantRevocation {
        let keys: Vec<GrantKey> = self
            .records
            .iter()
            .filter(|entry| &entry.key().profile == profile)
            .map(|entry| entry.key().clone())
            .collect();
        for key in &keys {
            self.records.remove(key);
        }

        let mut contract_bytes = BTreeSet::new();
        for entry in self.epochs.iter() {
            if &entry.key().0 == profile {
                contract_bytes.insert(*entry.key().1);
            }
        }
        for key in &keys {
            contract_bytes.insert(*key.contract);
        }

        let mut contract_epochs = Vec::with_capacity(contract_bytes.len());
        for bytes in contract_bytes {
            let contract = ContractInstanceId::new(bytes);
            let epoch = self.bump_epoch_unpersisted(profile, &contract);
            contract_epochs.push((contract, epoch));
        }
        self.persist_best_effort();
        ProfileGrantRevocation {
            profile: profile.clone(),
            contract_epochs,
            affected_keys: keys,
        }
    }
}

impl From<GrantCheck> for DenialReason {
    fn from(check: GrantCheck) -> Self {
        match check {
            GrantCheck::StorageUnavailable => DenialReason::StorageUnavailable,
            GrantCheck::Expired => DenialReason::Expired,
            GrantCheck::Allow { .. } | GrantCheck::Deny | GrantCheck::Missing => {
                DenialReason::PermissionDenied
            }
        }
    }
}
