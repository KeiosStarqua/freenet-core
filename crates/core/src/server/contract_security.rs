//! Self-contained contract-origin security core (RFC PR3 foundation).
//!
//! Runtime authorization is callable without HTTP: `SecurityCore` composes the
//! manifest/scope engine, single-use tickets, sessions, grants and rate
//! limiters, with all clock reads injected as `now: Instant` and all randomness
//! drawn from `GlobalRng` (seeded deterministic in simulation tests).
//!
//! Restart semantics: tickets, sessions, session-only grants, pending upgrades
//! and in-memory grant records are lost on restart, which invalidates every
//! authenticated session and unused ticket. Persistent grants (when wired to
//! storage) must only reload for matching verified bundle revisions; a restart
//! never revives old sockets, subscriptions, prompts or epochs from a previous
//! process. This foundation itself is in-memory only and therefore fails closed
//! after restart.

#![allow(dead_code)] // wiring lands in follow-up PR commits; remove when integrated
#![allow(unused_imports)] // re-exports are the integration API; used once wired

mod classification;
mod grants;
mod limiter;
mod manifest;
mod sessions;
mod tickets;
mod types;

// New security subsystems (declared here so parallel implementation agents can
// add files without touching other modules; wired into the node in server.rs).
pub mod external_fetch;
pub mod managed_browser;
pub mod persistence;
pub mod reset;
pub mod revision;

#[cfg(test)]
mod tests;

use freenet_stdlib::client_api::ClientRequest;
use freenet_stdlib::prelude::ContractInstanceId;
use parking_lot::RwLock;
use tokio::time::Instant;

pub use classification::classify_client_request;
pub use grants::{
    GrantCheck, GrantDecision, GrantError, GrantKey, GrantRecord, GrantRevocation, GrantStore,
    MAX_GRANTS, MAX_SESSION_GRANTS, ProfileGrantRevocation,
};
pub use limiter::{
    AUTH_FRAME_DEADLINE, COLD_KEY_PROFILE_IDLE_TTL, COLD_KEY_WINDOW, COMMAND_BUCKET_IDLE_TTL,
    COMMAND_BURST, COMMAND_RATE_PER_SECOND, MAX_AUTHENTICATED_CONTROL_MESSAGE_BYTES,
    MAX_COLD_KEY_PROFILES, MAX_COMMAND_BUCKETS, MAX_UNAUTHENTICATED_FRAME_BYTES,
    NEW_COLD_KEYS_PER_MINUTE, RateLimitMeta, RateLimitRejection, RateLimiter,
    TOO_MANY_REQUESTS_STATUS,
};
pub use manifest::{
    MANIFEST_VERSION, MAX_MANIFEST_BYTES, MAX_MANIFEST_ENTRIES, MAX_REASON_CHARS, Manifest,
    ManifestEntry, ManifestError, ParsedManifest, effective_scopes, sanitize_display,
};
pub use sessions::{
    MAX_ACTIVE_SESSIONS_GLOBAL, MAX_ACTIVE_SESSIONS_PER_APP, MAX_PENDING_UPGRADES_GLOBAL,
    MAX_PENDING_UPGRADES_PER_APP, PENDING_UPGRADE_TTL, SESSION_ABSOLUTE_LIFETIME,
    SESSION_IDLE_TIMEOUT, Session, SessionState, SessionStore, authorize_batch,
};
pub use tickets::{
    IssuedTicket, MAX_AUDIENCE_BYTES, MAX_TICKETS, TICKET_BYTES, TICKET_TTL, TicketDigest,
    TicketError, TicketGrant, TicketStore,
};
pub use types::{
    BundleDigest, DelegateId, Denial, DenialReason, EndpointId, MethodId, Namespace, Operation,
    OriginError, OriginScheme, Permit, Principal, ProfileId, Scope, ScopeGrant, ScopeSet,
    SessionId, StorageVerb, TargetError, TargetId, ValidatedOrigin,
};

use types::DenialReason as Reason;

/// Protocol audience bound into contract-origin launch tickets. The launcher
/// and the WebSocket ticket exchange must agree on this value.
pub const WS_TICKET_AUDIENCE: &str = "freenet-contract-ws-v1";

/// Local single-user profile id used for contract-origin grants until
/// multi-profile support exists.
pub fn local_profile_id() -> ProfileId {
    ProfileId::new("local")
}

/// Result of revoking one app: epoch, invalidated sessions/tickets and grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationReport {
    pub profile: ProfileId,
    pub contract: ContractInstanceId,
    pub epoch: u64,
    pub sessions: Vec<SessionId>,
    pub tickets: Vec<TicketDigest>,
    pub affected_grants: Vec<GrantKey>,
}

/// Result of revoking an entire profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileRevocationReport {
    pub profile: ProfileId,
    pub contract_epochs: Vec<(ContractInstanceId, u64)>,
    pub sessions: Vec<SessionId>,
    pub tickets: Vec<TicketDigest>,
    pub affected_grants: Vec<GrantKey>,
}

/// Composed security state. The `RwLock` barrier serializes revocation with
/// authorization admission so no operation is admitted under a revoked epoch.
pub struct SecurityCore {
    pub grants: GrantStore,
    pub tickets: TicketStore,
    pub sessions: SessionStore,
    pub limiter: RateLimiter,
    barrier: RwLock<()>,
}

impl Default for SecurityCore {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityCore {
    pub fn new() -> Self {
        Self {
            grants: GrantStore::new(),
            tickets: TicketStore::new(),
            sessions: SessionStore::new(),
            limiter: RateLimiter::new(),
            barrier: RwLock::new(()),
        }
    }

    pub fn issue_ticket(
        &self,
        principal: Principal,
        scopes: ScopeSet,
        audience: impl Into<String>,
        now: Instant,
    ) -> Result<IssuedTicket, TicketError> {
        self.tickets.issue(principal, scopes, audience, now)
    }

    /// Consume a ticket and establish a Ready session. The ticket binding is
    /// validated against `expected_principal` (profile, app, revision, origin,
    /// epoch), audience and deadline; the granted scopes are the ticket's.
    pub fn exchange_ticket(
        &self,
        ticket: &str,
        expected_principal: &Principal,
        audience: &str,
        now: Instant,
    ) -> Result<Session, Denial> {
        let _guard = self.barrier.read();
        let grant = self
            .tickets
            .consume(ticket, expected_principal, audience, now)
            .map_err(|err| {
                let reason = match err {
                    TicketError::Expired => Reason::TicketExpired,
                    TicketError::Replayed => Reason::TicketReplayed,
                    TicketError::Mismatch | TicketError::InvalidAudience => {
                        Reason::AudienceMismatch
                    }
                    TicketError::InvalidFormat | TicketError::NotFound | TicketError::Full => {
                        Reason::TicketInvalid
                    }
                };
                Denial::new(reason, format!("ticket rejected: {err}"))
            })?;
        let principal = grant.principal().clone();
        let current_epoch = self.grants.epoch(principal.profile(), principal.app());
        if principal.epoch() != current_epoch {
            return Err(Denial::new(
                Reason::EpochMismatch,
                "ticket bound to a stale grant epoch",
            ));
        }
        let scopes = grant.scopes().clone();
        self.sessions.establish_ready(principal, scopes, now)
    }

    /// Authorize one operation for a session under the revocation barrier.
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
            .ok_or_else(|| Denial::new(Reason::MalformedRequest, "empty permit batch"))
    }

    /// Precheck every operation in a batch before any side effect.
    pub fn authorize_batch(
        &self,
        session_id: SessionId,
        ops: &[Operation],
        now: Instant,
    ) -> Result<Vec<Permit>, Denial> {
        let _guard = self.barrier.read();
        let (profile, app, session_epoch, principal_epoch) = {
            let snapshot = self
                .sessions
                .get(session_id)
                .ok_or_else(|| Denial::new(Reason::Unauthenticated, "unknown session"))?;
            (
                snapshot.principal().profile().clone(),
                *snapshot.principal().app(),
                snapshot.grant_epoch(),
                snapshot.principal().epoch(),
            )
        };
        let current_epoch = self.grants.epoch(&profile, &app);
        if session_epoch != current_epoch || principal_epoch != current_epoch {
            return Err(Denial::new(
                Reason::EpochMismatch,
                "session bound to a stale grant epoch",
            ));
        }
        self.sessions.authorize_batch(session_id, ops, now)
    }

    /// Classify a browser request, then authorize the whole operation batch.
    pub fn authorize_request(
        &self,
        session_id: SessionId,
        req: &ClientRequest<'_>,
        now: Instant,
    ) -> Result<Vec<Permit>, Denial> {
        let ops = classify_client_request(req)?;
        self.authorize_batch(session_id, &ops, now)
    }

    /// Check one scope grant against manifest, node policy, stored user grants
    /// and session scopes.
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
        self.grants
            .check_grant(principal, grant, manifest, node_policy, session_scopes, now)
    }

    /// Revoke an app's grants and bump its epoch; returns sessions to close and
    /// tickets/subscriptions to cancel.
    pub fn revoke_app(&self, profile: &ProfileId, app: &ContractInstanceId) -> RevocationReport {
        let _guard = self.barrier.write();
        let rev = self.grants.revoke_app(profile, app);
        let tickets = self.tickets.revoke_app(profile, app);
        let sessions = self.sessions.revoke_app(profile, app);
        for id in &sessions {
            self.grants.clear_session_grants(*id);
        }
        RevocationReport {
            profile: profile.clone(),
            contract: *app,
            epoch: rev.epoch,
            sessions,
            tickets,
            affected_grants: rev.affected_keys,
        }
    }

    /// Revoke one scope (optionally one resource) for an app. The epoch bump
    /// invalidates all of that app's sessions and tickets as well.
    pub fn revoke_scope(
        &self,
        profile: &ProfileId,
        app: &ContractInstanceId,
        operation: Scope,
        canonical_resource: Option<&str>,
    ) -> RevocationReport {
        let _guard = self.barrier.write();
        let rev = self
            .grants
            .revoke_scope(profile, app, operation, canonical_resource);
        let tickets = self.tickets.revoke_app(profile, app);
        let sessions = self.sessions.revoke_app(profile, app);
        for id in &sessions {
            self.grants.clear_session_grants(*id);
        }
        RevocationReport {
            profile: profile.clone(),
            contract: *app,
            epoch: rev.epoch,
            sessions,
            tickets,
            affected_grants: rev.affected_keys,
        }
    }

    /// Revoke all grants, sessions and tickets for a profile.
    pub fn revoke_profile(&self, profile: &ProfileId) -> ProfileRevocationReport {
        let _guard = self.barrier.write();
        let rev = self.grants.revoke_profile(profile);
        let tickets = self.tickets.revoke_profile(profile);
        let sessions = self.sessions.revoke_profile(profile);
        for id in &sessions {
            self.grants.clear_session_grants(*id);
        }
        ProfileRevocationReport {
            profile: profile.clone(),
            contract_epochs: rev.contract_epochs,
            sessions,
            tickets,
            affected_grants: rev.affected_keys,
        }
    }
}
