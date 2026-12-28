//! Authenticated app sessions: state machine, lifetime, caps and revocation.
//!
//! Sessions are in memory only. On node restart every session is invalidated
//! (there is nothing to restore); persistent grants are reloaded separately
//! only for matching verified revisions and must not revive old sessions,
//! tickets, subscriptions or pending prompts.
//!
//! Heartbeats prove liveness but do NOT refresh the idle timer. Only an
//! authorized non-empty command batch updates `last_activity`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use freenet_stdlib::prelude::ContractInstanceId;
use tokio::time::Instant;

use super::types::{
    Denial, DenialReason, Operation, Permit, Principal, ProfileId, ScopeSet, SessionId,
    elapsed_since,
};

/// Absolute session lifetime from creation (15 minutes pilot default).
pub const SESSION_ABSOLUTE_LIFETIME: Duration = Duration::from_secs(15 * 60);

/// Idle timeout (5 minutes pilot default); heartbeats do not refresh it.
pub const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Active (Ready) sessions per app.
pub const MAX_ACTIVE_SESSIONS_PER_APP: usize = 4;

/// Active (Ready) sessions node-wide.
pub const MAX_ACTIVE_SESSIONS_GLOBAL: usize = 64;

/// Pending WebSocket upgrades per app.
pub const MAX_PENDING_UPGRADES_PER_APP: usize = 4;

/// Pending WebSocket upgrades node-wide.
pub const MAX_PENDING_UPGRADES_GLOBAL: usize = 32;

/// How long a pending-upgrade reservation can be held before cleanup.
pub const PENDING_UPGRADE_TTL: Duration = Duration::from_secs(10);

/// Session lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    AwaitAuth,
    Ready,
    Closed,
}

/// One authenticated app session.
#[derive(Clone, Debug)]
pub struct Session {
    id: SessionId,
    principal: Principal,
    scopes: ScopeSet,
    state: SessionState,
    created_at: Instant,
    last_activity: Instant,
    expires_at: Instant,
    grant_epoch: u64,
}

impl Session {
    pub fn id(&self) -> SessionId {
        self.id
    }

    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    pub fn scopes(&self) -> &ScopeSet {
        &self.scopes
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn created_at(&self) -> Instant {
        self.created_at
    }

    pub fn last_activity(&self) -> Instant {
        self.last_activity
    }

    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }

    pub fn grant_epoch(&self) -> u64 {
        self.grant_epoch
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }

    pub fn is_idle(&self, now: Instant) -> bool {
        now >= self.last_activity + SESSION_IDLE_TIMEOUT
    }

    /// Check state, absolute lifetime and idle timeout.
    pub fn check_alive(&self, now: Instant) -> Result<(), Denial> {
        match self.state {
            SessionState::AwaitAuth => {
                return Err(Denial::new(
                    DenialReason::NotReady,
                    "session has not completed authentication",
                ));
            }
            SessionState::Closed => {
                return Err(Denial::new(DenialReason::Closed, "session is closed"));
            }
            SessionState::Ready => {}
        }
        if now >= self.expires_at {
            return Err(Denial::new(
                DenialReason::Expired,
                "session absolute lifetime elapsed",
            ));
        }
        if now >= self.last_activity + SESSION_IDLE_TIMEOUT {
            return Err(Denial::new(
                DenialReason::IdleTimeout,
                "session idle timeout elapsed",
            ));
        }
        Ok(())
    }

    /// Check one operation against this session without mutating it.
    pub fn authorize(&self, op: &Operation, now: Instant) -> Result<Permit, Denial> {
        self.check_alive(now)?;

        if let Operation::Storage(_, namespace) = op {
            if !namespace.is_owned_by(self.principal.profile(), self.principal.app()) {
                return Err(Denial::permission_denied(
                    "storage namespace is not owned by this app",
                ));
            }
        }

        let required = op.required_scope(self.principal.app());
        if !self.scopes.contains(&required) {
            return Err(Denial::permission_denied(format!(
                "missing scope {} for target {}",
                required.scope.as_manifest_op(),
                required.target
            )));
        }

        Ok(Permit::issue(
            self.id,
            self.principal.clone(),
            op.clone(),
            required.scope,
            required.target,
            self.expires_at,
            self.grant_epoch,
        ))
    }

    fn touch_activity(&mut self, now: Instant) {
        if now > self.last_activity {
            self.last_activity = now;
        }
    }
}

/// Check every operation in a batch against `session` before any side effect.
pub fn authorize_batch(
    session: &Session,
    ops: &[Operation],
    now: Instant,
) -> Result<Vec<Permit>, Denial> {
    session.check_alive(now)?;
    let mut permits = Vec::with_capacity(ops.len());
    for op in ops {
        permits.push(session.authorize(op, now)?);
    }
    Ok(permits)
}

struct PendingUpgrade {
    profile: ProfileId,
    app: ContractInstanceId,
    created_at: Instant,
}

/// In-memory bounded session and pending-upgrade store.
pub struct SessionStore {
    sessions: DashMap<SessionId, Session>,
    pending: DashMap<SessionId, PendingUpgrade>,
    next_id: AtomicU64,
    max_active_per_app: usize,
    max_active_global: usize,
    max_pending_per_app: usize,
    max_pending_global: usize,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: DashMap::new(),
            pending: DashMap::new(),
            next_id: AtomicU64::new(1),
            max_active_per_app: MAX_ACTIVE_SESSIONS_PER_APP,
            max_active_global: MAX_ACTIVE_SESSIONS_GLOBAL,
            max_pending_per_app: MAX_PENDING_UPGRADES_PER_APP,
            max_pending_global: MAX_PENDING_UPGRADES_GLOBAL,
        }
    }

    fn next_id(&self) -> SessionId {
        SessionId::from_raw(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    /// Create an AwaitAuth session (zero runtime permissions).
    pub fn create_await_auth(&self, principal: Principal, now: Instant) -> Result<Session, Denial> {
        let _ = self.evict_expired(now);
        let pending_global = self.await_auth_count_by_app(None);
        let pending_app =
            self.await_auth_count_by_app(Some((principal.profile(), principal.app())));
        if pending_app >= self.max_pending_per_app || pending_global >= self.max_pending_global {
            return Err(Denial::new(
                DenialReason::Capacity,
                "pending session cap reached",
            ));
        }
        let session = Session {
            id: self.next_id(),
            grant_epoch: principal.epoch(),
            principal,
            scopes: ScopeSet::new(),
            state: SessionState::AwaitAuth,
            created_at: now,
            last_activity: now,
            expires_at: now + SESSION_ABSOLUTE_LIFETIME,
        };
        self.sessions.insert(session.id, session.clone());
        Ok(session)
    }

    /// Transition an AwaitAuth session to Ready (ticket exchange).
    #[allow(clippy::wrong_self_convention)]
    pub fn activate(
        &self,
        session_id: SessionId,
        scopes: ScopeSet,
        now: Instant,
    ) -> Result<Session, Denial> {
        let _ = self.evict_expired(now);
        let snapshot = self
            .sessions
            .get(&session_id)
            .map(|entry| entry.value().clone())
            .ok_or_else(|| Denial::new(DenialReason::Unauthenticated, "unknown session"))?;
        if snapshot.state != SessionState::AwaitAuth {
            return Err(Denial::new(
                DenialReason::Closed,
                "session is not awaiting authentication",
            ));
        }
        self.check_active_capacity(snapshot.principal.profile(), snapshot.principal.app())?;
        let mut entry = self
            .sessions
            .get_mut(&session_id)
            .ok_or_else(|| Denial::new(DenialReason::Unauthenticated, "unknown session"))?;
        if entry.state != SessionState::AwaitAuth {
            return Err(Denial::new(
                DenialReason::Closed,
                "session state changed while activating",
            ));
        }
        {
            let value = entry.value_mut();
            value.state = SessionState::Ready;
            value.scopes = scopes;
            value.last_activity = now;
        }
        Ok(entry.value().clone())
    }

    /// Directly establish a Ready session after ticket exchange.
    pub fn establish_ready(
        &self,
        principal: Principal,
        scopes: ScopeSet,
        now: Instant,
    ) -> Result<Session, Denial> {
        let _ = self.evict_expired(now);
        self.check_active_capacity(principal.profile(), principal.app())?;
        let session = Session {
            id: self.next_id(),
            grant_epoch: principal.epoch(),
            principal,
            scopes,
            state: SessionState::Ready,
            created_at: now,
            last_activity: now,
            expires_at: now + SESSION_ABSOLUTE_LIFETIME,
        };
        self.sessions.insert(session.id, session.clone());
        Ok(session)
    }

    fn check_active_capacity(
        &self,
        profile: &ProfileId,
        app: &ContractInstanceId,
    ) -> Result<(), Denial> {
        let mut global = 0usize;
        let mut per_app = 0usize;
        for entry in self.sessions.iter() {
            let session = entry.value();
            if session.state == SessionState::Ready {
                global += 1;
                if session.principal.profile() == profile && session.principal.app() == app {
                    per_app += 1;
                }
            }
        }
        if per_app >= self.max_active_per_app || global >= self.max_active_global {
            return Err(Denial::new(
                DenialReason::Capacity,
                "active session cap reached",
            ));
        }
        Ok(())
    }

    fn await_auth_count_by_app(&self, app: Option<(&ProfileId, &ContractInstanceId)>) -> usize {
        let mut count = 0usize;
        for entry in self.sessions.iter() {
            let session = entry.value();
            if session.state != SessionState::AwaitAuth {
                continue;
            }
            match app {
                None => count += 1,
                Some((profile, contract)) => {
                    if session.principal.profile() == profile && session.principal.app() == contract
                    {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    /// Check one operation and, when authorized, record activity.
    pub fn authorize(
        &self,
        session_id: SessionId,
        op: &Operation,
        now: Instant,
    ) -> Result<Permit, Denial> {
        let permits = self.authorize_batch(session_id, std::slice::from_ref(op), now)?;
        permits
            .into_iter()
            .next()
            .ok_or_else(|| Denial::new(DenialReason::MalformedRequest, "empty permit batch"))
    }

    /// Precheck every operation in a batch; on success update activity once.
    /// On failure no permit is returned and `last_activity` is unchanged.
    pub fn authorize_batch(
        &self,
        session_id: SessionId,
        ops: &[Operation],
        now: Instant,
    ) -> Result<Vec<Permit>, Denial> {
        let mut entry = self
            .sessions
            .get_mut(&session_id)
            .ok_or_else(|| Denial::new(DenialReason::Unauthenticated, "unknown session"))?;
        let permits = authorize_batch(entry.value(), ops, now)?;
        if !ops.is_empty() {
            entry.value_mut().touch_activity(now);
        }
        Ok(permits)
    }

    /// Liveness check. Does not refresh the idle timer.
    pub fn heartbeat(&self, session_id: SessionId, now: Instant) -> Result<(), Denial> {
        let entry = self
            .sessions
            .get(&session_id)
            .ok_or_else(|| Denial::new(DenialReason::Unauthenticated, "unknown session"))?;
        entry.check_alive(now)
    }

    pub fn get(&self, session_id: SessionId) -> Option<Session> {
        self.sessions
            .get(&session_id)
            .map(|entry| entry.value().clone())
    }

    pub fn close(&self, session_id: SessionId) -> Option<Session> {
        let (_, mut session) = self.sessions.remove(&session_id)?;
        session.state = SessionState::Closed;
        Some(session)
    }

    /// Evict closed, expired and idle sessions.
    pub fn evict_expired(&self, now: Instant) -> Vec<SessionId> {
        let keys: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|entry| {
                let session = entry.value();
                session.state == SessionState::Closed
                    || session.is_expired(now)
                    || session.is_idle(now)
            })
            .map(|entry| *entry.key())
            .collect();
        for key in &keys {
            self.sessions.remove(key);
        }
        keys
    }

    /// Revoke all sessions for one app, returning ids that must be closed.
    pub fn revoke_app(&self, profile: &ProfileId, app: &ContractInstanceId) -> Vec<SessionId> {
        let keys: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|entry| {
                entry.value().principal.profile() == profile && entry.value().principal.app() == app
            })
            .map(|entry| *entry.key())
            .collect();
        for key in &keys {
            self.sessions.remove(key);
        }
        keys
    }

    /// Revoke all sessions for a profile.
    pub fn revoke_profile(&self, profile: &ProfileId) -> Vec<SessionId> {
        let keys: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|entry| entry.value().principal.profile() == profile)
            .map(|entry| *entry.key())
            .collect();
        for key in &keys {
            self.sessions.remove(key);
        }
        keys
    }

    /// Revoke sessions whose bound grant epoch differs from the current epoch.
    pub fn revoke_epoch_mismatch(
        &self,
        profile: &ProfileId,
        app: &ContractInstanceId,
        current_epoch: u64,
    ) -> Vec<SessionId> {
        let keys: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|entry| {
                let session = entry.value();
                session.principal.profile() == profile
                    && session.principal.app() == app
                    && session.grant_epoch != current_epoch
            })
            .map(|entry| *entry.key())
            .collect();
        for key in &keys {
            self.sessions.remove(key);
        }
        keys
    }

    pub fn active_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|entry| entry.value().state == SessionState::Ready)
            .count()
    }

    pub fn active_count_for_app(&self, profile: &ProfileId, app: &ContractInstanceId) -> usize {
        self.sessions
            .iter()
            .filter(|entry| {
                let session = entry.value();
                session.state == SessionState::Ready
                    && session.principal.profile() == profile
                    && session.principal.app() == app
            })
            .count()
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Reserve a pending-upgrade slot before the WebSocket upgrade completes.
    pub fn begin_pending_upgrade(
        &self,
        profile: ProfileId,
        app: ContractInstanceId,
        now: Instant,
    ) -> Result<SessionId, Denial> {
        let _ = self.cleanup_pending(now);
        let global = self.pending.len();
        let per_app = self.pending_count_for_app(&profile, &app);
        if per_app >= self.max_pending_per_app || global >= self.max_pending_global {
            return Err(Denial::new(
                DenialReason::Capacity,
                "pending upgrade cap reached",
            ));
        }
        let id = self.next_id();
        self.pending.insert(
            id,
            PendingUpgrade {
                profile,
                app,
                created_at: now,
            },
        );
        Ok(id)
    }

    pub fn finish_pending_upgrade(&self, id: SessionId) -> bool {
        self.pending.remove(&id).is_some()
    }

    pub fn cleanup_pending(&self, now: Instant) -> Vec<SessionId> {
        let keys: Vec<SessionId> = self
            .pending
            .iter()
            .filter(|entry| elapsed_since(now, entry.value().created_at) >= PENDING_UPGRADE_TTL)
            .map(|entry| *entry.key())
            .collect();
        for key in &keys {
            self.pending.remove(key);
        }
        keys
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn pending_count_for_app(&self, profile: &ProfileId, app: &ContractInstanceId) -> usize {
        self.pending
            .iter()
            .filter(|entry| &entry.value().profile == profile && &entry.value().app == app)
            .count()
    }
}
