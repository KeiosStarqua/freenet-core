//! Single-use launch tickets.
//!
//! Tickets are 32 bytes from the OS CSPRNG, encoded as unpadded base64url.
//! Only the SHA-256 digest of the presented ticket is stored in memory, along
//! with the bound principal, approved scopes, protocol audience and deadline.
//! Consumption is atomic under a shard write lock: under concurrent use only
//! one caller reaches Ready.

use std::fmt;
use std::time::Duration;

use dashmap::DashMap;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::config::GlobalRng;

use super::types::{Denial, DenialReason, Principal, ScopeSet};

/// Ticket lifetime from issue.
pub const TICKET_TTL: Duration = Duration::from_secs(30);

/// Raw ticket entropy length.
pub const TICKET_BYTES: usize = 32;

/// Maximum tickets kept in memory before evicting the oldest.
pub const MAX_TICKETS: usize = 512;

/// Maximum protocol audience label length.
pub const MAX_AUDIENCE_BYTES: usize = 64;

/// SHA-256 digest of a presented ticket. Safe to use as an identifier in
/// logs/revocation reports; it cannot be presented in place of the ticket.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TicketDigest([u8; 32]);

impl TicketDigest {
    fn of_ticket(ticket: &str) -> Self {
        let digest: [u8; 32] = Sha256::digest(ticket.as_bytes()).into();
        Self(digest)
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for TicketDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Display for TicketDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Error from issuing or consuming a ticket.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TicketError {
    #[error("malformed ticket")]
    InvalidFormat,
    #[error("ticket not found")]
    NotFound,
    #[error("ticket already used")]
    Replayed,
    #[error("ticket expired")]
    Expired,
    #[error("ticket binding mismatch")]
    Mismatch,
    #[error("invalid ticket audience")]
    InvalidAudience,
    #[error("ticket store full")]
    Full,
}

impl TicketError {
    pub(super) fn into_denial(self) -> Denial {
        let reason = match self {
            TicketError::Expired => DenialReason::TicketExpired,
            TicketError::Replayed => DenialReason::TicketReplayed,
            TicketError::Mismatch => DenialReason::AudienceMismatch,
            TicketError::InvalidAudience => DenialReason::AudienceMismatch,
            TicketError::InvalidFormat | TicketError::NotFound | TicketError::Full => {
                DenialReason::TicketInvalid
            }
        };
        Denial::new(reason, format!("ticket rejected: {self}"))
    }
}

/// Result of a successful ticket issue. The raw ticket is only available from
/// [`IssuedTicket::expose`]; `Debug` redacts it.
pub struct IssuedTicket {
    ticket: String,
    digest: TicketDigest,
    deadline: Instant,
}

impl IssuedTicket {
    pub fn expose(&self) -> &str {
        &self.ticket
    }

    pub fn digest(&self) -> TicketDigest {
        self.digest
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }
}

impl fmt::Debug for IssuedTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedTicket")
            .field("ticket", &"<redacted>")
            .field("digest", &self.digest)
            .field("deadline", &self.deadline)
            .finish()
    }
}

/// Scopes and principal released by a successful ticket consumption.
#[derive(Clone, Debug)]
pub struct TicketGrant {
    principal: Principal,
    scopes: ScopeSet,
}

impl TicketGrant {
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    pub fn scopes(&self) -> &ScopeSet {
        &self.scopes
    }
}

struct StoredTicket {
    principal: Principal,
    scopes: ScopeSet,
    audience: String,
    deadline: Instant,
    used: bool,
}

/// In-memory bounded ticket store. Everything is lost on node restart, which
/// invalidates all outstanding tickets.
pub struct TicketStore {
    tickets: DashMap<TicketDigest, StoredTicket>,
    max_entries: usize,
}

impl Default for TicketStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TicketStore {
    pub fn new() -> Self {
        Self::with_capacity(MAX_TICKETS)
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            tickets: DashMap::new(),
            max_entries,
        }
    }

    /// Mint a fresh single-use ticket. Only its digest is retained.
    pub fn issue(
        &self,
        principal: Principal,
        scopes: ScopeSet,
        audience: impl Into<String>,
        now: Instant,
    ) -> Result<IssuedTicket, TicketError> {
        let mut bytes = [0u8; TICKET_BYTES];
        GlobalRng::fill_bytes(&mut bytes);
        self.issue_with_bytes(bytes, principal, scopes, audience, now)
    }

    /// Deterministic issuance for tests: same storage path, supplied entropy.
    pub(super) fn issue_with_bytes(
        &self,
        bytes: [u8; TICKET_BYTES],
        principal: Principal,
        scopes: ScopeSet,
        audience: impl Into<String>,
        now: Instant,
    ) -> Result<IssuedTicket, TicketError> {
        let audience = audience.into();
        if audience.is_empty() || audience.len() > MAX_AUDIENCE_BYTES {
            return Err(TicketError::InvalidAudience);
        }
        let _ = self.cleanup_expired(now);

        if !self.tickets.is_empty() && self.tickets.len() >= self.max_entries {
            self.evict_oldest();
        }
        if self.tickets.len() >= self.max_entries {
            return Err(TicketError::Full);
        }

        let ticket = base64url_encode(&bytes);
        let digest = TicketDigest::of_ticket(&ticket);
        let deadline = now + TICKET_TTL;
        self.tickets.insert(
            digest,
            StoredTicket {
                principal,
                scopes,
                audience,
                deadline,
                used: false,
            },
        );
        Ok(IssuedTicket {
            ticket,
            digest,
            deadline,
        })
    }

    /// Atomically validate and consume a ticket against the expected binding.
    ///
    /// Checks expiry, use, audience, profile, app, verified revision, origin
    /// and epoch. Under concurrent use exactly one caller succeeds.
    pub fn consume(
        &self,
        ticket: &str,
        expected: &Principal,
        audience: &str,
        now: Instant,
    ) -> Result<TicketGrant, TicketError> {
        if !is_canonical_ticket(ticket) {
            return Err(TicketError::InvalidFormat);
        }
        let digest = TicketDigest::of_ticket(ticket);
        let mut entry = self.tickets.get_mut(&digest).ok_or(TicketError::NotFound)?;
        if entry.used {
            return Err(TicketError::Replayed);
        }
        if now >= entry.deadline {
            return Err(TicketError::Expired);
        }
        if entry.audience != audience {
            return Err(TicketError::Mismatch);
        }
        if entry.principal.profile() != expected.profile()
            || entry.principal.app() != expected.app()
            || entry.principal.revision() != expected.revision()
            || entry.principal.origin() != expected.origin()
            || entry.principal.epoch() != expected.epoch()
        {
            return Err(TicketError::Mismatch);
        }
        entry.used = true;
        let grant = TicketGrant {
            principal: entry.principal.clone(),
            scopes: entry.scopes.clone(),
        };
        drop(entry);
        Ok(grant)
    }

    /// Remove a ticket by its digest (revocation helper).
    pub fn revoke(&self, digest: &TicketDigest) -> bool {
        self.tickets.remove(digest).is_some()
    }

    /// Invalidate every unused ticket bound to `(profile, app)`.
    pub fn revoke_app(
        &self,
        profile: &super::types::ProfileId,
        app: &freenet_stdlib::prelude::ContractInstanceId,
    ) -> Vec<TicketDigest> {
        let keys: Vec<TicketDigest> = self
            .tickets
            .iter()
            .filter(|entry| {
                entry.value().principal.profile() == profile && entry.value().principal.app() == app
            })
            .map(|entry| *entry.key())
            .collect();
        for key in &keys {
            self.tickets.remove(key);
        }
        keys
    }

    /// Invalidate every unused ticket for a profile.
    pub fn revoke_profile(&self, profile: &super::types::ProfileId) -> Vec<TicketDigest> {
        let keys: Vec<TicketDigest> = self
            .tickets
            .iter()
            .filter(|entry| entry.value().principal.profile() == profile)
            .map(|entry| *entry.key())
            .collect();
        for key in &keys {
            self.tickets.remove(key);
        }
        keys
    }

    /// Remove expired and already-used tickets.
    pub fn cleanup_expired(&self, now: Instant) -> Vec<TicketDigest> {
        let keys: Vec<TicketDigest> = self
            .tickets
            .iter()
            .filter(|entry| entry.value().used || now >= entry.value().deadline)
            .map(|entry| *entry.key())
            .collect();
        for key in &keys {
            self.tickets.remove(key);
        }
        keys
    }

    pub fn len(&self) -> usize {
        self.tickets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tickets.is_empty()
    }

    fn evict_oldest(&self) {
        let victim = self
            .tickets
            .iter()
            .min_by_key(|entry| entry.value().deadline)
            .map(|entry| *entry.key());
        if let Some(key) = victim {
            self.tickets.remove(&key);
        }
    }
}

fn is_canonical_ticket(ticket: &str) -> bool {
    ticket.len() == 43
        && ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// RFC 4648 base64url without padding.
pub(super) fn base64url_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0usize;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        out.push(ALPHABET[(n & 63) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}
