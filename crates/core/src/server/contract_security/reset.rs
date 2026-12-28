//! Single-use authorization for node-initiated browser data cleanup.
//!
//! A reset token authorizes one `Clear-Site-Data: "storage", "cache"` response
//! on the affected contract's own origin (RFC §7). Tokens are 32 bytes from the
//! OS CSPRNG, encoded as unpadded base64url; only the SHA-256 digest of the
//! presented token is stored in memory, bound to the contract id, the expected
//! node `Origin` string and an optional bundle revision digest. Consumption is
//! atomic under a shard write lock so a token is accepted exactly once.

use std::fmt;
use std::time::Duration;

use dashmap::DashMap;
use freenet_stdlib::prelude::ContractInstanceId;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use super::tickets::base64url_encode;
use super::types::BundleDigest;

/// Reset token lifetime from mint.
pub const RESET_TTL: Duration = Duration::from_secs(60);

/// Raw reset token entropy length.
pub const RESET_BYTES: usize = 32;

/// Maximum outstanding reset tokens kept in memory.
pub const MAX_RESET_TOKENS: usize = 256;

/// Maximum bound origin string length.
const MAX_ORIGIN_BYTES: usize = 256;

/// Error from minting or consuming a reset token.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResetError {
    #[error("malformed reset token")]
    InvalidFormat,
    #[error("reset token not found")]
    NotFound,
    #[error("reset token already used")]
    Replayed,
    #[error("reset token expired")]
    Expired,
    #[error("reset token binding mismatch")]
    Mismatch,
    #[error("invalid reset token binding")]
    InvalidBinding,
    #[error("reset token store full")]
    Full,
}

/// A freshly minted single-use reset token. `Debug` redacts the value.
#[derive(Clone, PartialEq, Eq)]
pub struct ResetToken(String);

impl ResetToken {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ResetToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResetToken")
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ResetDigest([u8; 32]);

impl ResetDigest {
    fn of_token(token: &str) -> Self {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        Self(digest)
    }
}

#[derive(Clone)]
struct StoredReset {
    contract: ContractInstanceId,
    origin: String,
    revision: Option<BundleDigest>,
    deadline: Instant,
    used: bool,
}

/// Bounded in-memory reset authorization store. Everything is lost on restart,
/// so any outstanding reset token becomes invalid.
#[derive(Clone, Default)]
pub struct ResetTokenStore {
    tokens: DashMap<ResetDigest, StoredReset>,
    /// Zero (the derived default) means [`MAX_RESET_TOKENS`].
    max_entries: usize,
}

impl ResetTokenStore {
    pub fn new() -> Self {
        Self::with_capacity(MAX_RESET_TOKENS)
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            tokens: DashMap::new(),
            max_entries: max_entries.max(1),
        }
    }

    fn capacity(&self) -> usize {
        if self.max_entries == 0 {
            MAX_RESET_TOKENS
        } else {
            self.max_entries
        }
    }

    /// Mint a fresh single-use reset token bound to `contract` and `origin`.
    pub fn mint(
        &self,
        contract: &ContractInstanceId,
        origin: &str,
        now: Instant,
    ) -> Result<ResetToken, ResetError> {
        self.mint_with_revision(contract, origin, None, now)
    }

    /// Mint a reset token that also records the current verified bundle
    /// revision digest (checked by [`Self::consume_with_revision`]).
    pub fn mint_with_revision(
        &self,
        contract: &ContractInstanceId,
        origin: &str,
        revision: Option<BundleDigest>,
        now: Instant,
    ) -> Result<ResetToken, ResetError> {
        if origin.is_empty()
            || origin.len() > MAX_ORIGIN_BYTES
            || origin.contains(['\r', '\n', '\0'])
        {
            return Err(ResetError::InvalidBinding);
        }
        let _ = self.cleanup_expired(now);

        if self.tokens.len() >= self.capacity() {
            self.evict_oldest();
        }
        if self.tokens.len() >= self.capacity() {
            return Err(ResetError::Full);
        }

        let mut bytes = [0u8; RESET_BYTES];
        // OsRng, not GlobalRng: this token is a credential that authorizes
        // clearing an origin's browser data, so it must not come from a
        // deterministic simulation seed (`.claude/rules/code-style.md`).
        {
            use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
            OsRng.fill_bytes(&mut bytes);
        }
        let token = base64url_encode(&bytes);
        let digest = ResetDigest::of_token(&token);
        self.tokens.insert(
            digest,
            StoredReset {
                contract: *contract,
                origin: origin.to_string(),
                revision,
                deadline: now + RESET_TTL,
                used: false,
            },
        );
        Ok(ResetToken(token))
    }

    /// Atomically validate and consume a reset token exactly once.
    pub fn consume(
        &self,
        token: &str,
        contract: &ContractInstanceId,
        origin: &str,
        now: Instant,
    ) -> Result<(), ResetError> {
        self.consume_with_revision(token, contract, origin, None, now)
    }

    /// Like [`Self::consume`], and when `revision` is given also requires the
    /// token to have been bound to that exact revision digest.
    pub fn consume_with_revision(
        &self,
        token: &str,
        contract: &ContractInstanceId,
        origin: &str,
        revision: Option<BundleDigest>,
        now: Instant,
    ) -> Result<(), ResetError> {
        if !is_canonical_token(token) {
            return Err(ResetError::InvalidFormat);
        }
        let digest = ResetDigest::of_token(token);
        let mut entry = self.tokens.get_mut(&digest).ok_or(ResetError::NotFound)?;
        if entry.used {
            return Err(ResetError::Replayed);
        }
        if now >= entry.deadline {
            return Err(ResetError::Expired);
        }
        if &entry.contract != contract || entry.origin != origin {
            return Err(ResetError::Mismatch);
        }
        if revision.is_some_and(|expected| entry.revision != Some(expected)) {
            return Err(ResetError::Mismatch);
        }
        entry.used = true;
        Ok(())
    }

    /// Remove expired and already-used tokens; returns how many were removed.
    pub fn cleanup_expired(&self, now: Instant) -> usize {
        let keys: Vec<ResetDigest> = self
            .tokens
            .iter()
            .filter(|entry| entry.value().used || now >= entry.value().deadline)
            .map(|entry| *entry.key())
            .collect();
        let removed = keys.len();
        for key in keys {
            self.tokens.remove(&key);
        }
        removed
    }

    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    fn evict_oldest(&self) {
        let victim = self
            .tokens
            .iter()
            .min_by_key(|entry| entry.value().deadline)
            .map(|entry| *entry.key());
        if let Some(key) = victim {
            self.tokens.remove(&key);
        }
    }
}

fn is_canonical_token(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> ContractInstanceId {
        ContractInstanceId::new([3u8; 32])
    }

    fn other_app() -> ContractInstanceId {
        ContractInstanceId::new([4u8; 32])
    }

    const ORIGIN: &str = "http://127.0.0.1:7509";

    #[test]
    fn token_is_single_use_and_replay_is_rejected() {
        let store = ResetTokenStore::new();
        let now = Instant::now();
        let token = store.mint(&app(), ORIGIN, now).unwrap();
        assert_eq!(token.expose().len(), 43);
        assert_eq!(store.len(), 1);

        store
            .consume(token.expose(), &app(), ORIGIN, now)
            .expect("first consume succeeds");
        assert_eq!(
            store.consume(token.expose(), &app(), ORIGIN, now),
            Err(ResetError::Replayed)
        );
        // Used tokens are swept by cleanup.
        assert_eq!(store.cleanup_expired(now), 1);
        assert!(store.is_empty());
    }

    #[test]
    fn token_expires_and_expired_is_not_consumable() {
        let store = ResetTokenStore::new();
        let now = Instant::now();
        let token = store.mint(&app(), ORIGIN, now).unwrap();
        assert_eq!(
            store.consume(token.expose(), &app(), ORIGIN, now + RESET_TTL),
            Err(ResetError::Expired)
        );
        assert_eq!(
            store.cleanup_expired(now + RESET_TTL),
            1,
            "expired token is swept"
        );
        assert_eq!(
            store.consume(token.expose(), &app(), ORIGIN, now + RESET_TTL),
            Err(ResetError::NotFound)
        );
    }

    #[test]
    fn wrong_app_origin_and_malformed_token_are_rejected_without_consuming() {
        let store = ResetTokenStore::new();
        let now = Instant::now();
        let token = store.mint(&app(), ORIGIN, now).unwrap();

        assert_eq!(
            store.consume(token.expose(), &other_app(), ORIGIN, now),
            Err(ResetError::Mismatch)
        );
        assert_eq!(
            store.consume(token.expose(), &app(), "http://127.0.0.1:9999", now),
            Err(ResetError::Mismatch)
        );
        assert_eq!(
            store.consume("not-a-token", &app(), ORIGIN, now),
            Err(ResetError::InvalidFormat)
        );
        assert_eq!(
            store.consume(token.expose(), &app(), ORIGIN, now),
            Ok(()),
            "mismatch attempts must not burn the valid token"
        );
    }

    #[test]
    fn revision_binding_is_checked_when_requested() {
        let store = ResetTokenStore::new();
        let now = Instant::now();
        let revision = BundleDigest::new([9u8; 32]);
        let token = store
            .mint_with_revision(&app(), ORIGIN, Some(revision), now)
            .unwrap();
        assert_eq!(
            store.consume_with_revision(
                token.expose(),
                &app(),
                ORIGIN,
                Some(BundleDigest::new([8u8; 32])),
                now
            ),
            Err(ResetError::Mismatch)
        );
        assert_eq!(
            store.consume_with_revision(token.expose(), &app(), ORIGIN, Some(revision), now),
            Ok(())
        );
    }

    #[test]
    fn capacity_evicts_oldest_and_prefers_expired_cleanup() {
        let store = ResetTokenStore::with_capacity(2);
        let t0 = Instant::now();
        let first = store.mint(&app(), ORIGIN, t0).unwrap();
        let second = store
            .mint(&app(), ORIGIN, t0 + Duration::from_secs(1))
            .unwrap();
        let third = store
            .mint(&app(), ORIGIN, t0 + Duration::from_secs(2))
            .unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(
            store.consume(first.expose(), &app(), ORIGIN, t0 + Duration::from_secs(3)),
            Err(ResetError::NotFound),
            "oldest token was evicted"
        );
        // At t0+61 `second` (deadline t0+61) is expired while `third`
        // (deadline t0+62) is still live: minting cleans the expired entry
        // instead of evicting the live one.
        let later = t0 + Duration::from_secs(61);
        let fourth = store.mint(&app(), ORIGIN, later).unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(
            store.consume(second.expose(), &app(), ORIGIN, later),
            Err(ResetError::NotFound)
        );
        store
            .consume(third.expose(), &app(), ORIGIN, later)
            .unwrap();
        store
            .consume(fourth.expose(), &app(), ORIGIN, later)
            .unwrap();
    }

    #[test]
    fn derived_default_uses_default_capacity() {
        let store = ResetTokenStore::default();
        let token = store.mint(&app(), ORIGIN, Instant::now()).unwrap();
        store
            .consume(token.expose(), &app(), ORIGIN, Instant::now())
            .unwrap();
    }

    #[test]
    fn empty_or_oversized_origin_is_rejected() {
        let store = ResetTokenStore::new();
        let now = Instant::now();
        assert_eq!(store.mint(&app(), "", now), Err(ResetError::InvalidBinding));
        let long = format!("http://{}.localhost:7509", "a".repeat(300));
        assert_eq!(
            store.mint(&app(), &long, now),
            Err(ResetError::InvalidBinding)
        );
        assert!(store.is_empty());
    }
}
