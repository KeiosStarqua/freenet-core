//! Bundle revision/digest and manifest discovery for contract origins.
//!
//! The revision is a stable, versioned digest over the unpacked bundle files
//! (excluding cache metadata) plus the optional permission manifest. It is
//! cached per contract in a [`RevisionRegistry`] so serving a document or asset
//! can bind a session or grant to the exact verified revision cheaply.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dashmap::DashMap;
use freenet_stdlib::prelude::ContractInstanceId;
use parking_lot::RwLock;

use super::manifest::{MAX_MANIFEST_BYTES, ParsedManifest};
use super::types::BundleDigest;

/// File name of the bundle permission manifest at the bundle root.
pub const MANIFEST_FILE_NAME: &str = "freenet-manifest.json";

/// Domain separator for the stable versioned bundle digest.
const BUNDLE_DIGEST_DOMAIN: &[u8] = b"freenet-contract-bundle-v1\0";

/// One recorded bundle revision snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionSnapshot {
    pub contract: ContractInstanceId,
    pub digest: BundleDigest,
    pub manifest: ParsedManifest,
}

#[derive(Clone, Debug)]
struct RevisionRecord {
    digest: BundleDigest,
    manifest: ParsedManifest,
}

/// Callback invoked once when a known contract transitions to a different
/// bundle digest: `(contract, old_digest, new_digest)`.
pub type RevisionChangeCallback =
    Arc<dyn Fn(ContractInstanceId, BundleDigest, BundleDigest) + Send + Sync>;

/// Thread-safe per-contract revision cache.
#[derive(Clone)]
pub struct RevisionRegistry {
    entries: Arc<DashMap<ContractInstanceId, RevisionRecord>>,
    on_revision_change: Arc<RwLock<Option<RevisionChangeCallback>>>,
}

impl Default for RevisionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for RevisionRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevisionRegistry")
            .field("entries", &self.entries)
            .finish_non_exhaustive()
    }
}

impl RevisionRegistry {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(DashMap::new()),
            on_revision_change: Arc::new(RwLock::new(None)),
        }
    }

    /// Install an optional observer invoked once whenever `record` observes an
    /// existing contract whose digest changed (code, manifest or rollback).
    /// First records and same-digest re-records never fire it.
    pub fn set_on_revision_change(&self, callback: RevisionChangeCallback) {
        *self.on_revision_change.write() = Some(callback);
    }

    pub fn record(
        &self,
        contract: ContractInstanceId,
        digest: BundleDigest,
        manifest: ParsedManifest,
    ) {
        let previous = self
            .entries
            .insert(contract, RevisionRecord { digest, manifest })
            .map(|old| old.digest);
        if let Some(old_digest) = previous.filter(|old| *old != digest) {
            let callback = self.on_revision_change.read().clone();
            if let Some(callback) = callback {
                callback(contract, old_digest, digest);
            }
        }
    }

    /// Record a revision when the caller cleared the entry while rewriting the
    /// bundle directory, carrying the digest observed before the clear so the
    /// revision-change callback still fires on a real update/rollback.
    pub fn record_transition(
        &self,
        contract: ContractInstanceId,
        digest: BundleDigest,
        manifest: ParsedManifest,
        previous: Option<BundleDigest>,
    ) {
        self.entries
            .insert(contract, RevisionRecord { digest, manifest });
        if let Some(old_digest) = previous.filter(|old| *old != digest) {
            let callback = self.on_revision_change.read().clone();
            if let Some(callback) = callback {
                callback(contract, old_digest, digest);
            }
        }
    }

    pub fn current_digest(&self, contract: &ContractInstanceId) -> Option<BundleDigest> {
        self.entries.get(contract).map(|entry| entry.digest)
    }

    pub fn manifest(&self, contract: &ContractInstanceId) -> Option<ParsedManifest> {
        self.entries
            .get(contract)
            .map(|entry| entry.manifest.clone())
    }

    pub fn snapshot(&self) -> Vec<RevisionSnapshot> {
        let mut snapshots: Vec<RevisionSnapshot> = self
            .entries
            .iter()
            .map(|entry| RevisionSnapshot {
                contract: *entry.key(),
                digest: entry.value().digest,
                manifest: entry.value().manifest.clone(),
            })
            .collect();
        snapshots.sort_by_key(|snapshot| snapshot.contract.encode());
        snapshots
    }

    pub fn remove(&self, contract: &ContractInstanceId) {
        self.entries.remove(contract);
    }
}

/// Wire revision changes to revoke every remembered grant for the local
/// profile, which also bumps the app epoch and invalidates its sessions and
/// tickets.
///
/// `server.rs` builds one shared `SecurityCore` and one shared
/// `RevisionRegistry`; wire them before serving requests:
///
/// ```ignore
/// let security_core = Arc::new(SecurityCore::new());
/// let revisions = Arc::new(RevisionRegistry::new());
/// contract_security::revision::wire_revision_revocation(&revisions, security_core.clone());
/// ```
///
/// The callback is equivalent to:
///
/// ```ignore
/// revisions.set_on_revision_change(Arc::new({
///     let security = security_core.clone();
///     move |contract, old, new| {
///         if old != new {
///             let _ = security.revoke_app(&local_profile_id(), &contract);
///         }
///     }
/// }));
/// ```
pub fn wire_revision_revocation(registry: &RevisionRegistry, security: Arc<super::SecurityCore>) {
    let profile = super::local_profile_id();
    registry.set_on_revision_change(Arc::new(move |contract, old, new| {
        if old != new {
            let _ = security.revoke_app(&profile, &contract);
        }
    }));
}

/// Read the optional manifest file at the bundle root.
///
/// Returns `Ok(None)` when absent. A symlink or non-regular file and an
/// oversized manifest are I/O errors so callers fail closed on them.
pub fn read_manifest_bytes(root: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let path = root.join(MANIFEST_FILE_NAME);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "manifest is not a regular file",
        ));
    }
    if meta.len() > MAX_MANIFEST_BYTES as u64 {
        return Err(std::io::Error::other(format!(
            "manifest exceeds {MAX_MANIFEST_BYTES} bytes"
        )));
    }
    let file = std::fs::File::open(&path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "manifest is not a regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_MANIFEST_BYTES as u64) + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(std::io::Error::other(format!(
            "manifest exceeds {MAX_MANIFEST_BYTES} bytes"
        )));
    }
    Ok(Some(bytes))
}

/// Compute the stable versioned digest over all regular bundle files and the
/// optional manifest bytes.
///
/// Files are visited in sorted slash-normalized relative path order, excluding
/// the manifest (hashed separately with a distinct marker) and cache metadata
/// sentinels (`<contract-id>.hash`). Symlinks and other non-regular entries are
/// skipped. File contents are streamed so large bundles do not need to fit in
/// memory.
pub fn compute_bundle_digest(
    root: &Path,
    manifest_bytes: Option<&[u8]>,
) -> std::io::Result<BundleDigest> {
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_files(root, root, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = blake3::Hasher::new();
    hasher.update(BUNDLE_DIGEST_DOMAIN);

    let mut buf = [0u8; 64 * 1024];
    for (rel, path) in files {
        hasher.update(b"F");
        write_len(&mut hasher, rel.len() as u64);
        hasher.update(rel.as_bytes());

        let file = std::fs::File::open(&path)?;
        let len = file.metadata()?.len();
        write_len(&mut hasher, len);
        let mut reader = file;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    }

    if let Some(bytes) = manifest_bytes {
        hasher.update(b"M");
        write_len(&mut hasher, bytes.len() as u64);
        hasher.update(bytes);
    }

    Ok(BundleDigest::new(*hasher.finalize().as_bytes()))
}

fn write_len(hasher: &mut blake3::Hasher, len: u64) {
    hasher.update(&len.to_le_bytes());
}

fn collect_files(
    root: &Path,
    dir: &Path,
    files: &mut Vec<(String, PathBuf)>,
) -> std::io::Result<()> {
    // `BTreeMap` gives deterministic depth-first traversal; the final sort
    // makes the result independent of directory iteration order anyway.
    let mut entries: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if !file_type.is_dir() && !file_type.is_file() {
            // Skip symlinks, sockets, devices and other non-regular entries.
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy().into_owned();
        entries.insert(name, entry.path());
    }
    for (_name, path) in entries {
        let file_type = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta.file_type(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect_files(root, &path, files)?;
        } else if file_type.is_file() {
            let rel_path = path.strip_prefix(root).unwrap_or(&path);
            let rel = slash_normalize(rel_path);
            if rel == MANIFEST_FILE_NAME && !rel.contains('/') {
                continue;
            }
            if !rel.contains('/') && is_cache_sentinel_name(&rel) {
                continue;
            }
            files.push((rel, path));
        }
    }
    Ok(())
}

fn slash_normalize(path: &Path) -> String {
    let mut out = String::new();
    for (idx, component) in path.components().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(&component.as_os_str().to_string_lossy());
    }
    out
}

/// Whether `name` is a canonical `<contract-id>.hash` cache sentinel file.
fn is_cache_sentinel_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".hash") else {
        return false;
    };
    if stem.is_empty() {
        return false;
    }
    match ContractInstanceId::from_base58(stem) {
        Ok(id) => id.encode() == stem,
        Err(_) => false,
    }
}

/// Read the manifest, digest the bundle and parse the manifest for `contract`.
///
/// An absent or malformed manifest still yields a digest and the corresponding
/// `Absent`/`Malformed` [`ParsedManifest`].
pub fn revision_for_bundle(
    contract: &ContractInstanceId,
    root: &Path,
) -> std::io::Result<(BundleDigest, ParsedManifest)> {
    let manifest_bytes = read_manifest_bytes(root)?;
    let digest = compute_bundle_digest(root, manifest_bytes.as_deref())?;
    let manifest = ParsedManifest::from_optional_bytes(manifest_bytes.as_deref(), contract);
    Ok((digest, manifest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> ContractInstanceId {
        ContractInstanceId::new([byte; 32])
    }

    fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn digest_is_deterministic_across_insertion_order() {
        let a = tempfile::tempdir().unwrap();
        write_file(a.path(), "index.html", b"<html>a</html>");
        write_file(a.path(), "assets/app.js", b"console.log(1)");
        write_file(a.path(), "z.txt", b"last");

        let b = tempfile::tempdir().unwrap();
        write_file(b.path(), "z.txt", b"last");
        write_file(b.path(), "assets/app.js", b"console.log(1)");
        write_file(b.path(), "index.html", b"<html>a</html>");

        let da = compute_bundle_digest(a.path(), None).unwrap();
        let db = compute_bundle_digest(b.path(), None).unwrap();
        assert_eq!(da, db);
    }

    #[test]
    fn digest_changes_for_content_path_and_manifest() {
        let root = tempfile::tempdir().unwrap();
        write_file(root.path(), "index.html", b"one");
        write_file(root.path(), "assets/app.js", b"js");
        let base = compute_bundle_digest(root.path(), None).unwrap();

        // Content change.
        std::fs::write(root.path().join("index.html"), b"two").unwrap();
        let content = compute_bundle_digest(root.path(), None).unwrap();
        assert_ne!(base, content);

        // Path change (same bytes, different file path).
        std::fs::remove_file(root.path().join("index.html")).unwrap();
        std::fs::write(root.path().join("index.html"), b"one").unwrap();
        std::fs::rename(
            root.path().join("assets/app.js"),
            root.path().join("assets/other.js"),
        )
        .unwrap();
        let path_changed = compute_bundle_digest(root.path(), None).unwrap();
        assert_ne!(base, path_changed);

        // Manifest change.
        let with_manifest = compute_bundle_digest(root.path(), Some(&b"{}"[..])).unwrap();
        let with_other_manifest =
            compute_bundle_digest(root.path(), Some(&b"{\"version\":1}"[..])).unwrap();
        assert_ne!(with_manifest, with_other_manifest);
        assert_ne!(path_changed, with_manifest);
    }

    #[test]
    fn manifest_file_is_not_double_hashed_or_hashed_as_a_bundle_file() {
        let root = tempfile::tempdir().unwrap();
        write_file(root.path(), "index.html", b"hello");
        let manifest = br#"{"version":1,"requests":[]}"#;
        write_file(root.path(), MANIFEST_FILE_NAME, manifest);

        let explicit = compute_bundle_digest(root.path(), Some(&manifest[..])).unwrap();
        // Without the manifest argument, the manifest file itself is skipped.
        let absent = compute_bundle_digest(root.path(), None).unwrap();
        assert_ne!(explicit, absent);

        std::fs::remove_file(root.path().join(MANIFEST_FILE_NAME)).unwrap();
        let without_file = compute_bundle_digest(root.path(), None).unwrap();
        assert_eq!(absent, without_file);
    }

    #[test]
    fn digest_skips_cache_sentinel_and_symlinks() {
        let root = tempfile::tempdir().unwrap();
        write_file(root.path(), "index.html", b"hello");
        let base = compute_bundle_digest(root.path(), None).unwrap();

        let sentinel = format!("{}.hash", id(0x42).encode());
        write_file(root.path(), &sentinel, &123u64.to_be_bytes());
        let with_sentinel = compute_bundle_digest(root.path(), None).unwrap();
        assert_eq!(base, with_sentinel);

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                root.path().join("index.html"),
                root.path().join("link.html"),
            )
            .unwrap();
            let with_link = compute_bundle_digest(root.path(), None).unwrap();
            assert_eq!(base, with_link);
        }
    }

    #[test]
    fn read_manifest_bytes_absent_valid_oversized_and_symlink() {
        let root = tempfile::tempdir().unwrap();
        assert!(read_manifest_bytes(root.path()).unwrap().is_none());

        write_file(root.path(), MANIFEST_FILE_NAME, b"{}");
        assert_eq!(
            read_manifest_bytes(root.path()).unwrap().as_deref(),
            Some(&b"{}"[..])
        );

        // Oversized manifest is an error.
        let big = vec![b' '; MAX_MANIFEST_BYTES + 1];
        write_file(root.path(), MANIFEST_FILE_NAME, &big);
        assert!(read_manifest_bytes(root.path()).is_err());

        // Symlink manifest is rejected.
        #[cfg(unix)]
        {
            let other = tempfile::tempdir().unwrap();
            write_file(other.path(), "m.json", b"{}");
            std::fs::remove_file(root.path().join(MANIFEST_FILE_NAME)).unwrap();
            std::os::unix::fs::symlink(
                other.path().join("m.json"),
                root.path().join(MANIFEST_FILE_NAME),
            )
            .unwrap();
            assert!(read_manifest_bytes(root.path()).is_err());
        }
    }

    #[test]
    fn revision_for_bundle_handles_present_absent_and_malformed_manifest() {
        let contract = id(7);
        let root = tempfile::tempdir().unwrap();
        write_file(root.path(), "index.html", b"hello");

        let (digest_absent, manifest_absent) = revision_for_bundle(&contract, root.path()).unwrap();
        assert_eq!(manifest_absent, ParsedManifest::Absent);

        write_file(
            root.path(),
            MANIFEST_FILE_NAME,
            br#"{"version":1,"requests":[{"op":"contract.read","target":"self"}]}"#,
        );
        let (digest_valid, manifest_valid) = revision_for_bundle(&contract, root.path()).unwrap();
        assert_ne!(digest_absent, digest_valid);
        assert!(matches!(manifest_valid, ParsedManifest::Valid(_)));

        write_file(root.path(), MANIFEST_FILE_NAME, b"{not json");
        let (digest_bad, manifest_bad) = revision_for_bundle(&contract, root.path()).unwrap();
        assert_ne!(digest_valid, digest_bad);
        assert!(matches!(manifest_bad, ParsedManifest::Malformed(_)));
    }

    #[test]
    fn registry_records_reads_snapshots_and_removes() {
        let registry = RevisionRegistry::new();
        let a = id(1);
        let b = id(2);
        let da = BundleDigest::new([1u8; 32]);
        let db = BundleDigest::new([2u8; 32]);

        assert!(registry.current_digest(&a).is_none());
        assert!(registry.manifest(&a).is_none());

        registry.record(a, da, ParsedManifest::Absent);
        registry.record(
            b,
            db,
            ParsedManifest::Malformed(super::super::manifest::ManifestError::TooLarge),
        );

        assert_eq!(registry.current_digest(&a), Some(da));
        assert_eq!(registry.manifest(&a), Some(ParsedManifest::Absent));
        assert_eq!(registry.current_digest(&b), Some(db));

        let snapshots = registry.snapshot();
        assert_eq!(snapshots.len(), 2);

        registry.remove(&a);
        assert!(registry.current_digest(&a).is_none());
        assert_eq!(registry.snapshot().len(), 1);
    }

    type RevisionEvents =
        std::sync::Arc<std::sync::Mutex<Vec<(ContractInstanceId, BundleDigest, BundleDigest)>>>;

    fn callback_recorder() -> (RevisionEvents, RevisionChangeCallback) {
        let events: RevisionEvents = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = events.clone();
        let callback: RevisionChangeCallback =
            std::sync::Arc::new(move |contract, old_digest, new_digest| {
                sink.lock()
                    .unwrap()
                    .push((contract, old_digest, new_digest));
            });
        (events, callback)
    }

    #[test]
    fn revision_callback_ignores_first_record_and_same_digest() {
        let registry = RevisionRegistry::new();
        let (events, callback) = callback_recorder();
        registry.set_on_revision_change(callback);
        let contract = id(3);
        let d1 = BundleDigest::new([1u8; 32]);

        registry.record(contract, d1, ParsedManifest::Absent);
        assert!(events.lock().unwrap().is_empty());

        registry.record(contract, d1, ParsedManifest::Absent);
        assert!(events.lock().unwrap().is_empty());
    }

    #[test]
    fn revision_callback_fires_on_code_change_manifest_change_and_rollback() {
        let registry = RevisionRegistry::new();
        let (events, callback) = callback_recorder();
        registry.set_on_revision_change(callback);
        let contract = id(4);
        let d1 = BundleDigest::new([1u8; 32]);
        let d2 = BundleDigest::new([2u8; 32]);
        let d3 = BundleDigest::new([3u8; 32]);

        // First record: no event.
        registry.record(contract, d1, ParsedManifest::Absent);
        assert!(events.lock().unwrap().is_empty());

        // Changed executable digest.
        registry.record(contract, d2, ParsedManifest::Absent);
        {
            let events = events.lock().unwrap();
            assert_eq!(*events, vec![(contract, d1, d2)]);
        }

        // Manifest-only change (different manifest, different digest).
        let manifest = ParsedManifest::Malformed(super::super::manifest::ManifestError::TooLarge);
        registry.record(contract, d3, manifest);
        {
            let events = events.lock().unwrap();
            assert_eq!(events.len(), 2);
            assert_eq!(events[1], (contract, d2, d3));
        }

        // Rollback to an earlier revision fires again with old/new args.
        registry.record(contract, d1, ParsedManifest::Absent);
        {
            let events = events.lock().unwrap();
            assert_eq!(events.len(), 3);
            assert_eq!(events[2], (contract, d3, d1));
        }
    }

    #[test]
    fn revision_remove_resets_to_first_record_without_callback() {
        let registry = RevisionRegistry::new();
        let (events, callback) = callback_recorder();
        registry.set_on_revision_change(callback);
        let contract = id(5);
        let d1 = BundleDigest::new([1u8; 32]);
        let d2 = BundleDigest::new([2u8; 32]);

        registry.record(contract, d1, ParsedManifest::Absent);
        registry.remove(&contract);
        assert!(events.lock().unwrap().is_empty());

        registry.record(contract, d2, ParsedManifest::Absent);
        assert!(events.lock().unwrap().is_empty());
    }

    #[test]
    fn wire_revision_revocation_revokes_grants_on_change() {
        use crate::server::contract_security::{
            GrantCheck, Scope, SecurityCore, TargetId, local_profile_id,
        };

        let security = std::sync::Arc::new(SecurityCore::new());
        let registry = RevisionRegistry::new();
        wire_revision_revocation(&registry, security.clone());
        let contract = id(6);
        let d1 = BundleDigest::new([1u8; 32]);
        let d2 = BundleDigest::new([2u8; 32]);
        let t0 = tokio::time::Instant::now();
        let resource = TargetId::from_contract(&contract).encode();
        security
            .grants
            .remember(
                local_profile_id(),
                contract,
                d1,
                Scope::ContractRead,
                resource.clone(),
                t0,
                None,
            )
            .unwrap();

        registry.record(contract, d1, ParsedManifest::Absent);
        assert_eq!(
            security.grants.check_record(
                &local_profile_id(),
                &contract,
                d1,
                Scope::ContractRead,
                &resource,
                t0,
            ),
            GrantCheck::Allow { generation: 1 }
        );

        registry.record(contract, d2, ParsedManifest::Absent);
        assert_eq!(security.grants.epoch(&local_profile_id(), &contract), 1);
        assert_eq!(
            security.grants.check_record(
                &local_profile_id(),
                &contract,
                d1,
                Scope::ContractRead,
                &resource,
                t0,
            ),
            GrantCheck::Missing
        );
    }
}
