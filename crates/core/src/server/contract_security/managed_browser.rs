//! RFC §10 managed browser sandbox — Linux pilot.
//!
//! This module is a self-contained, fail-closed planning and lifecycle layer
//! for a per-app isolated browser process tree. It does not require privileged
//! namespaces for construction or unit tests: the namespace/proxy supervisor
//! is a separate trusted helper binary (`supervisor_binary`) and all side
//! effects go through the injectable [`SandboxRuntime`] trait.
//!
//! Runtime expectation:
//! - The outer command is `unshare --user --map-root-user --net --mount-proc
//!   -- supervisor --proxy-config-stdin ...`. User namespaces map the caller to
//!   root inside a fresh network namespace whose only interface is loopback.
//! - The supervisor reads [`render_proxy_config`] output from stdin (never
//!   from argv/env, so the IPC token is not visible to the browser), starts a
//!   minimal proxy bound to `127.0.0.1:<contract-origin-port>` that accepts
//!   only the exact assigned contract origin and approved routes, forwards
//!   approved requests over the inherited app-bound IPC channel (`ipc_fd`)
//!   authenticated with `ipc_token`/`session_token`, and then execs the
//!   browser with the hardened flags in [`LaunchPlan::browser_argv`].
//! - There is no DNS, no `CONNECT`, no arbitrary forwarding and no other host
//!   in the config. Any traffic to another IP is denied at the OS boundary by
//!   the network namespace. If namespace setup or profile creation fails,
//!   launch refuses; there is no silent fallback to ordinary mode.
//!
//! Not implemented here (documented limitations, see [`ConfinementSummary`]):
//! the supervisor/proxy binary itself, policy enforcement beyond browser flags
//! and best-effort preference files (which need per-engine verification), and
//! non-Linux sandboxes. `ManagedLaunch` process-tree termination targets the
//! supervisor's process group.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use freenet_stdlib::prelude::ContractInstanceId;
use serde::Serialize;

use super::types::{BundleDigest, ProfileId, ValidatedOrigin};

// ---------------------------------------------------------------------------
// Types: configuration, status and probes
// ---------------------------------------------------------------------------

/// Browser isolation mode requested by the caller. Ordinary mode is explicit
/// and never used as a fallback from a failed managed launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManagedMode {
    Ordinary,
    Managed(ManagedConfig),
}

/// UI-facing mode kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedModeKind {
    Ordinary,
    Managed,
}

/// Whether the dedicated profile is removed when the launch is revoked/dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionPolicy {
    DeleteOnDrop,
    Retain,
}

/// Configuration for a managed launch. `browser_binary` and
/// `supervisor_binary` are trusted executables supplied by the node, never by
/// a contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedConfig {
    pub browser_binary: PathBuf,
    pub unshare_binary: PathBuf,
    pub supervisor_binary: PathBuf,
    pub profile_base: PathBuf,
    pub retention: RetentionPolicy,
    /// Profile revision isolation is fresh per revision by default; reuse is
    /// only enabled explicitly here.
    pub reuse_profile: bool,
}

impl ManagedConfig {
    pub fn new(
        browser_binary: impl Into<PathBuf>,
        supervisor_binary: impl Into<PathBuf>,
        profile_base: impl Into<PathBuf>,
    ) -> Self {
        Self {
            browser_binary: browser_binary.into(),
            unshare_binary: PathBuf::from("/usr/bin/unshare"),
            supervisor_binary: supervisor_binary.into(),
            profile_base: profile_base.into(),
            retention: RetentionPolicy::DeleteOnDrop,
            reuse_profile: false,
        }
    }
}

/// Availability result. `reason` is `None` only when `available` is true.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxStatus {
    pub available: bool,
    pub reason: Option<String>,
}

impl SandboxStatus {
    pub fn available() -> Self {
        Self {
            available: true,
            reason: None,
        }
    }

    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            available: false,
            reason: Some(reason.into()),
        }
    }
}

/// Pure probe inputs so availability can be tested without the host OS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeInputs {
    pub target_os: String,
    pub unshare_binary: PathBuf,
    pub unshare_executable: bool,
    pub supervisor_binary: PathBuf,
    pub supervisor_executable: bool,
    pub browser_binary: PathBuf,
    pub browser_executable: bool,
    pub userns_max: Option<u64>,
    pub unprivileged_userns_clone: Option<bool>,
}

/// Pure availability evaluation, fail-closed on every missing prerequisite.
pub fn evaluate_availability(inputs: &ProbeInputs) -> SandboxStatus {
    if inputs.target_os != "linux" {
        return SandboxStatus::unavailable(format!(
            "managed browser sandbox requires Linux user+network namespaces (current OS: {})",
            inputs.target_os
        ));
    }
    if inputs.userns_max == Some(0) {
        return SandboxStatus::unavailable("user namespaces are disabled (max_user_namespaces=0)");
    }
    if inputs.unprivileged_userns_clone == Some(false) {
        return SandboxStatus::unavailable(
            "unprivileged user namespaces are disabled (kernel.unprivileged_userns_clone=0)",
        );
    }
    if !inputs.unshare_executable {
        return SandboxStatus::unavailable(format!(
            "unshare binary is missing or not executable: {}",
            inputs.unshare_binary.display()
        ));
    }
    if !inputs.supervisor_executable {
        return SandboxStatus::unavailable(format!(
            "managed supervisor binary is missing or not executable: {}",
            inputs.supervisor_binary.display()
        ));
    }
    if !inputs.browser_executable {
        return SandboxStatus::unavailable(format!(
            "managed browser binary is missing or not executable: {}",
            inputs.browser_binary.display()
        ));
    }
    SandboxStatus::available()
}

fn read_userns_max() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/sys/user/max_user_namespaces")
            .ok()
            .and_then(|v| v.trim().parse().ok())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn read_unprivileged_userns_clone() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
            .ok()
            .map(|v| v.trim() != "0")
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// System-level prerequisite probe (Linux, user namespaces, `unshare`).
pub fn probe_availability() -> SandboxStatus {
    let unshare_binary =
        find_in_path("unshare").unwrap_or_else(|| PathBuf::from("/usr/bin/unshare"));
    let inputs = ProbeInputs {
        target_os: std::env::consts::OS.to_string(),
        unshare_executable: is_executable_file(&unshare_binary),
        unshare_binary,
        // System-level probe cannot know configured binaries; per-config
        // probing additionally checks them in `probe_availability_for`.
        supervisor_binary: PathBuf::new(),
        supervisor_executable: true,
        browser_binary: PathBuf::new(),
        browser_executable: true,
        userns_max: read_userns_max(),
        unprivileged_userns_clone: read_unprivileged_userns_clone(),
    };
    evaluate_availability(&inputs)
}

/// Full probe including configured trusted binaries.
pub fn probe_availability_for(config: &ManagedConfig) -> SandboxStatus {
    let inputs = ProbeInputs {
        target_os: std::env::consts::OS.to_string(),
        unshare_binary: config.unshare_binary.clone(),
        unshare_executable: is_executable_file(&config.unshare_binary),
        supervisor_binary: config.supervisor_binary.clone(),
        supervisor_executable: is_executable_file(&config.supervisor_binary),
        browser_binary: config.browser_binary.clone(),
        browser_executable: is_executable_file(&config.browser_binary),
        userns_max: read_userns_max(),
        unprivileged_userns_clone: read_unprivileged_userns_clone(),
    };
    evaluate_availability(&inputs)
}

// ---------------------------------------------------------------------------
// IPC token
// ---------------------------------------------------------------------------

/// Random 256-bit IPC/session credential. Generated from the OS CSPRNG
/// (`OsRng`) because it authenticates the privileged proxy-to-node channel;
/// see `.claude/rules/code-style.md` (cryptographic-material exception).
#[derive(Clone, PartialEq, Eq)]
pub struct IpcToken(String);

impl IpcToken {
    pub fn generate() -> Self {
        use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
        // OsRng: IPC authentication credential — must not come from the
        // simulation-seeded GlobalRng (crypto-material exception).
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(hex::encode(bytes))
    }

    pub fn from_hex(raw: impl Into<String>) -> Result<Self, NetworkPlanError> {
        let raw = raw.into();
        if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NetworkPlanError::InvalidToken);
        }
        Ok(Self(raw))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

impl fmt::Debug for IpcToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IpcToken(<redacted>)")
    }
}

// ---------------------------------------------------------------------------
// Network plan: allowed origin, approved routes, IPC channel
// ---------------------------------------------------------------------------

pub const PROXY_LOOPBACK: &str = "127.0.0.1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Head,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Head => "HEAD",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteMatch {
    Exact,
    Prefix,
}

impl RouteMatch {
    pub fn as_str(self) -> &'static str {
        match self {
            RouteMatch::Exact => "exact",
            RouteMatch::Prefix => "prefix",
        }
    }
}

/// One explicitly approved route under the assigned contract origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedRoute {
    pub method: HttpMethod,
    pub kind: RouteMatch,
    pub path: String,
}

impl ApprovedRoute {
    pub fn exact(method: HttpMethod, path: impl Into<String>) -> Result<Self, NetworkPlanError> {
        Self::new(method, RouteMatch::Exact, path.into())
    }

    pub fn prefix(method: HttpMethod, path: impl Into<String>) -> Result<Self, NetworkPlanError> {
        Self::new(method, RouteMatch::Prefix, path.into())
    }

    fn new(method: HttpMethod, kind: RouteMatch, path: String) -> Result<Self, NetworkPlanError> {
        validate_route_path(&path)?;
        Ok(Self { method, kind, path })
    }

    pub fn matches(&self, method: HttpMethod, path: &str) -> bool {
        if self.method != method {
            return false;
        }
        match self.kind {
            RouteMatch::Exact => self.path == path,
            RouteMatch::Prefix => path.starts_with(&self.path),
        }
    }
}

fn validate_route_path(path: &str) -> Result<(), NetworkPlanError> {
    if path.is_empty() || path.len() > 256 || !path.starts_with('/') {
        return Err(NetworkPlanError::InvalidRoute);
    }
    if path.contains('*')
        || path.contains('?')
        || path.contains('#')
        || path.contains('\'')
        || path.contains('"')
        || path.contains('\\')
        || path.contains('\n')
        || path.contains('\r')
        || path.contains('\0')
        || path.contains("..")
        || path.contains("//")
    {
        return Err(NetworkPlanError::InvalidRoute);
    }
    if !path.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(NetworkPlanError::InvalidRoute);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NetworkPlanError {
    #[error("allowed origin must be a concrete http contract origin (<id>.localhost)")]
    InvalidOrigin,
    #[error("at least one approved route is required")]
    NoApprovedRoutes,
    #[error("approved route is invalid (must be an absolute path without wildcards or traversal)")]
    InvalidRoute,
    #[error("IPC fd must be an inherited descriptor >= 3")]
    InvalidIpcFd,
    #[error("IPC token must be 64 hex characters")]
    InvalidToken,
    #[error("approved route does not match allowed origin")]
    RouteOriginMismatch,
}

/// Network confinement contract for one managed app. Pure data consumed by the
/// in-namespace proxy; contains no other host, no DNS, no CONNECT and no
/// forwarding permission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkPlan {
    pub allowed_origin: ValidatedOrigin,
    pub approved_routes: Vec<ApprovedRoute>,
    /// Inherited fd carrying the app-bound IPC channel (never a host socket).
    pub ipc_fd: i32,
    pub ipc_token: IpcToken,
    pub session_token: IpcToken,
    pub proxy_bind_port: u16,
}

impl NetworkPlan {
    pub fn new(
        allowed_origin: ValidatedOrigin,
        approved_routes: Vec<ApprovedRoute>,
        ipc_fd: i32,
    ) -> Result<Self, NetworkPlanError> {
        Self::new_with_tokens(
            allowed_origin,
            approved_routes,
            ipc_fd,
            IpcToken::generate(),
            IpcToken::generate(),
        )
    }

    fn new_with_tokens(
        allowed_origin: ValidatedOrigin,
        approved_routes: Vec<ApprovedRoute>,
        ipc_fd: i32,
        ipc_token: IpcToken,
        session_token: IpcToken,
    ) -> Result<Self, NetworkPlanError> {
        validate_contract_origin(&allowed_origin)?;
        if approved_routes.is_empty() {
            return Err(NetworkPlanError::NoApprovedRoutes);
        }
        for route in &approved_routes {
            validate_route_path(&route.path)?;
        }
        if ipc_fd < 3 {
            return Err(NetworkPlanError::InvalidIpcFd);
        }
        Ok(Self {
            proxy_bind_port: allowed_origin.port(),
            allowed_origin,
            approved_routes,
            ipc_fd,
            ipc_token,
            session_token,
        })
    }

    /// The proxy binds loopback on the same port as the contract origin, so
    /// the browser navigates to the canonical contract origin unchanged.
    pub fn proxy_bind(&self) -> String {
        format!("{PROXY_LOOPBACK}:{}", self.proxy_bind_port)
    }
}

fn validate_contract_origin(origin: &ValidatedOrigin) -> Result<(), NetworkPlanError> {
    if !origin.is_http() || origin.port() == 0 {
        return Err(NetworkPlanError::InvalidOrigin);
    }
    let label = origin
        .host_label()
        .strip_suffix(".localhost")
        .ok_or(NetworkPlanError::InvalidOrigin)?;
    if label.is_empty() || label.contains('.') || label.contains('*') {
        return Err(NetworkPlanError::InvalidOrigin);
    }
    Ok(())
}

/// Binding of a managed browser instance to the selected profile, app
/// revision and grant epoch. Rendered into the proxy config from stdin only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchBinding {
    pub profile: ProfileId,
    pub app: ContractInstanceId,
    pub revision: BundleDigest,
    pub origin: ValidatedOrigin,
    pub grant_epoch: u64,
}

impl LaunchBinding {
    pub fn new(
        profile: ProfileId,
        app: ContractInstanceId,
        revision: BundleDigest,
        origin: ValidatedOrigin,
        grant_epoch: u64,
    ) -> Self {
        Self {
            profile,
            app,
            revision,
            origin,
            grant_epoch,
        }
    }
}

fn validate_binding(binding: &LaunchBinding) -> Result<(), LaunchError> {
    validate_profile_id(&binding.profile).map_err(LaunchError::InvalidRequest)?;
    validate_contract_origin(&binding.origin).map_err(|_| {
        LaunchError::InvalidRequest(
            "binding origin must be a concrete http contract origin".to_string(),
        )
    })?;
    if !binding.origin.matches_contract_host(&binding.app) {
        return Err(LaunchError::InvalidRequest(
            "binding origin does not match the app contract id".to_string(),
        ));
    }
    Ok(())
}

/// Deterministic proxy config consumed by the trusted supervisor on stdin.
/// Explicit deny flags are part of the wire contract; the proxy must reject
/// any request not matching the single origin and route list.
pub fn render_proxy_config(network: &NetworkPlan, binding: &LaunchBinding) -> String {
    let mut out = String::new();
    out.push_str("# freenet managed browser proxy config (fail-closed)\n");
    out.push_str(&format!("bind = \"{}\"\n", network.proxy_bind()));
    if validate_contract_origin(&network.allowed_origin).is_ok() {
        out.push_str(&format!(
            "allowed_origin = \"{}\"\n",
            network.allowed_origin.canonical_form()
        ));
    } else {
        out.push_str("allowed_origin = \"\"\n");
    }
    out.push_str("allow_other_hosts = false\n");
    out.push_str("allow_connect = false\n");
    out.push_str("allow_remote_dns = false\n");
    out.push_str("allow_arbitrary_forwarding = false\n");
    out.push_str("deny_other_ip_traffic = true\n");
    out.push_str(&format!("ipc_fd = {}\n", network.ipc_fd));
    out.push_str(&format!("ipc_token = \"{}\"\n", network.ipc_token.as_str()));
    out.push_str(&format!(
        "session_token = \"{}\"\n",
        network.session_token.as_str()
    ));
    // Untrusted values are re-validated here so a hand-built struct cannot
    // inject extra proxy directives; invalid fields are emitted empty so the
    // proxy rejects the config.
    let profile = if validate_profile_id(&binding.profile).is_ok() {
        binding.profile.as_str().to_string()
    } else {
        String::new()
    };
    out.push_str(&format!("binding_profile = \"{profile}\"\n"));
    out.push_str(&format!("binding_app = \"{}\"\n", binding.app.encode()));
    out.push_str(&format!(
        "binding_revision = \"{}\"\n",
        binding.revision.to_hex()
    ));
    out.push_str(&format!("binding_epoch = {}\n", binding.grant_epoch));
    out.push_str("approved_routes = [\n");
    if validate_contract_origin(&network.allowed_origin).is_ok() {
        for route in &network.approved_routes {
            if validate_route_path(&route.path).is_ok() {
                out.push_str(&format!(
                    "  \"{} {} {}\",\n",
                    route.method.as_str(),
                    route.kind.as_str(),
                    route.path
                ));
            }
        }
    }
    out.push_str("]\n");
    out
}

// ---------------------------------------------------------------------------
// Dedicated isolated profile
// ---------------------------------------------------------------------------

const PROFILE_MARKER_FILE: &str = ".freenet-managed-profile";
const PROFILE_PREFERENCES_PATH: &str = "Default/Preferences";
/// Defense-in-depth Chromium-family preference fragment written per profile.
/// This is not the primary isolation boundary; verify per browser version.
const PROFILE_PREFERENCES_JSON: &str = r#"{
  "profile": {
    "default_content_setting_values": {
      "camera": 2,
      "microphone": 2,
      "geolocation": 2,
      "notifications": 2,
      "automatic_downloads": 2,
      "clipboard": 2,
      "midi_sysex": 2,
      "usb_guard": 2,
      "serial_guard": 2,
      "hid_guard": 2,
      "bluetooth_guard": 2
    }
  },
  "download": { "prompt_for_download": true },
  "devtools": { "remote_enabled": false }
}
"#;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    #[error("profile base must be an absolute path")]
    BaseNotAbsolute,
    #[error("profile base is a shared browser profile or the user's home directory")]
    ForbiddenBase,
    #[error("invalid profile or app identifier for a profile path")]
    InvalidIdentifier,
    #[error("profile path traverses a symlink or is not a directory")]
    UnsafeProfilePath,
    #[error("reuse requested for a directory that is not this app/revision managed profile")]
    ReusedProfileNotManaged,
    #[error("profile filesystem error: {0}")]
    Io(String),
}

fn io_err(err: std::io::Error) -> ProfileError {
    ProfileError::Io(err.to_string())
}

fn validate_profile_id(id: &ProfileId) -> Result<(), String> {
    let raw = id.as_str();
    if raw.is_empty()
        || raw.len() > 64
        || raw == "."
        || raw == ".."
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("profile id must be 1..=64 ASCII alphanumeric, '-' or '_'".to_string());
    }
    Ok(())
}

fn is_forbidden_base(base: &Path) -> bool {
    if !base.is_absolute() {
        return true;
    }
    if base.components().count() <= 1 {
        // Root directory itself.
        return true;
    }
    if let Some(home) = std::env::var_os("HOME") {
        if base == Path::new(&home) {
            return true;
        }
    }
    let forbidden = [
        ".config",
        ".mozilla",
        "google-chrome",
        "chromium",
        "chromium-browser",
        "firefox",
        "bravesoftware",
        "default",
        "application support",
    ];
    base.components().any(|c| match c {
        Component::Normal(part) => {
            let lower = part.to_string_lossy().to_ascii_lowercase();
            forbidden.contains(&lower.as_str())
        }
        Component::RootDir | Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
            false
        }
    })
}

static RUN_COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_run_id() -> String {
    let n = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("run-{:x}-{:x}", std::process::id(), n)
}

fn expected_marker(binding: &LaunchBinding) -> String {
    format!(
        "profile={}\napp={}\nrevision={}\n",
        binding.profile.as_str(),
        binding.app.encode(),
        binding.revision.to_hex()
    )
}

fn ensure_private_dir(path: &Path) -> Result<(), ProfileError> {
    fs::create_dir_all(path).map_err(io_err)?;
    // Reject symlinks at the leaf; intermediate components are created by us
    // under the validated base.
    let meta = fs::symlink_metadata(path).map_err(io_err)?;
    if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
        return Err(ProfileError::UnsafeProfilePath);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(io_err)?;
    }
    Ok(())
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), ProfileError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    fs::write(path, contents).map_err(io_err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(io_err)?;
    }
    Ok(())
}

/// Per-launch profile guard. Drop removes the profile according to
/// [`RetentionPolicy`]; `cleanup` is idempotent.
#[derive(Debug)]
pub struct ProfileGuard {
    path: PathBuf,
    retention: RetentionPolicy,
    cleaned: bool,
}

impl ProfileGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn retention(&self) -> RetentionPolicy {
        self.retention
    }

    pub fn is_removed(&self) -> bool {
        self.cleaned || !self.path.exists()
    }

    /// Remove the profile if the retention policy allows it. Returns whether
    /// the directory was removed by this call.
    pub fn cleanup(&mut self) -> bool {
        if self.cleaned || !matches!(self.retention, RetentionPolicy::DeleteOnDrop) {
            return false;
        }
        self.cleaned = true;
        match fs::remove_dir_all(&self.path) {
            Ok(()) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        }
    }
}

impl Drop for ProfileGuard {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

/// Create the app/revision-bound profile directory with 0700 permissions and a
/// 0600 marker/preferences file. Fresh per revision unless `reuse_profile` is
/// explicitly enabled; reuse of an unmanaged/shared directory is rejected.
pub fn prepare_profile(
    profile_base: &Path,
    binding: &LaunchBinding,
    retention: RetentionPolicy,
    reuse_profile: bool,
) -> Result<ProfileGuard, ProfileError> {
    if !profile_base.is_absolute() {
        return Err(ProfileError::BaseNotAbsolute);
    }
    if is_forbidden_base(profile_base) {
        return Err(ProfileError::ForbiddenBase);
    }
    validate_profile_id(&binding.profile).map_err(|_| ProfileError::InvalidIdentifier)?;

    ensure_private_dir(profile_base)?;
    let revision_hex = binding.revision.to_hex();
    if revision_hex.is_empty() || !revision_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ProfileError::InvalidIdentifier);
    }
    let app_id = binding.app.encode();
    if app_id.is_empty()
        || !app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ProfileError::InvalidIdentifier);
    }
    let profile_root = profile_base.join(binding.profile.as_str());
    let app_dir = profile_root.join(&app_id);
    let profile_dir = app_dir.join(&revision_hex);
    for dir in [&profile_root, &app_dir, &profile_dir] {
        ensure_private_dir(dir)?;
    }
    let path = if reuse_profile {
        profile_dir
    } else {
        profile_dir.join(next_run_id())
    };

    let marker = expected_marker(binding);
    if reuse_profile && path.exists() {
        let meta = fs::symlink_metadata(&path).map_err(io_err)?;
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return Err(ProfileError::UnsafeProfilePath);
        }
        let found = fs::read_to_string(path.join(PROFILE_MARKER_FILE)).unwrap_or_default();
        if found != marker {
            return Err(ProfileError::ReusedProfileNotManaged);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0o700 {
                return Err(ProfileError::UnsafeProfilePath);
            }
        }
    } else {
        ensure_private_dir(&path)?;
        write_private_file(&path.join(PROFILE_MARKER_FILE), marker.as_bytes())?;
        write_private_file(
            &path.join(PROFILE_PREFERENCES_PATH),
            PROFILE_PREFERENCES_JSON.as_bytes(),
        )?;
    }
    Ok(ProfileGuard {
        path,
        retention,
        cleaned: false,
    })
}

// ---------------------------------------------------------------------------
// Launch plan
// ---------------------------------------------------------------------------

/// Hardened browser flags shared by every managed launch. Browser process
/// sandboxing is left enabled by never emitting `--no-sandbox`; remote
/// debugging is disabled by never emitting a debugging flag/port.
const BASE_BROWSER_FLAGS: &[&str] = &[
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-translate",
    "--disable-domain-reliability",
    "--metrics-recording-only",
    "--disable-crash-reporter",
    "--disable-client-side-phishing-detection",
    "--disable-default-apps",
    "--disable-extensions",
    "--disable-plugins",
];

/// Optional caller flags allowed after validation; everything else is refused.
const ALLOWED_EXTRA_BROWSER_FLAGS: &[&str] = &["--headless=new"];

const FORBIDDEN_BROWSER_FLAG_PREFIXES: &[&str] = &[
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-seccomp-filter-sandbox",
    "--remote-debugging",
    "--remote-allow-origins",
    "--disable-web-security",
    "--proxy-server",
    "--proxy-bypass-list",
    "--host-resolver-rules",
    "--load-extension",
    "--disable-extensions-except",
    "--allow-running-insecure-content",
    "--disable-site-isolation",
    "--single-process",
    "--in-process-gpu",
    "--user-data-dir",
    "--profile-directory",
    "--devtools",
];

pub fn validate_extra_browser_arg(arg: &str) -> Result<(), LaunchError> {
    if FORBIDDEN_BROWSER_FLAG_PREFIXES
        .iter()
        .any(|bad| arg.starts_with(bad))
    {
        return Err(LaunchError::DangerousBrowserArg(arg.to_string()));
    }
    if ALLOWED_EXTRA_BROWSER_FLAGS.contains(&arg) {
        Ok(())
    } else {
        Err(LaunchError::UnsupportedBrowserArg(arg.to_string()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub env_clear: bool,
    pub process_group: bool,
}

/// Concrete launch plan. The token lives only in `proxy_config` (fed to the
/// supervisor over stdin) and never in argv/env/browser flags.
#[derive(Clone)]
pub struct LaunchPlan {
    pub command: CommandSpec,
    pub preflight: CommandSpec,
    pub browser_argv: Vec<String>,
    pub proxy_config: String,
    pub profile_path: PathBuf,
    pub network: NetworkPlan,
}

impl fmt::Debug for LaunchPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchPlan")
            .field("command", &self.command)
            .field("preflight", &self.preflight)
            .field("browser_argv", &self.browser_argv)
            .field("proxy_config", &"<redacted>")
            .field("profile_path", &self.profile_path)
            .field("network", &self.network)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LaunchError {
    #[error("managed browser sandbox unavailable: {0:?}")]
    SandboxUnavailable(SandboxStatus),
    #[error("invalid managed launch request: {0}")]
    InvalidRequest(String),
    #[error("network plan rejected: {0}")]
    Network(#[from] NetworkPlanError),
    #[error("profile setup failed: {0}")]
    Profile(#[from] ProfileError),
    #[error("dangerous browser argument rejected: {0}")]
    DangerousBrowserArg(String),
    #[error("unsupported browser argument rejected: {0}")]
    UnsupportedBrowserArg(String),
    #[error("namespace setup failed: {0}")]
    NamespaceSetupFailed(String),
    #[error("failed to spawn managed browser: {0}")]
    SpawnFailed(String),
}

/// Pure launch plan builder. No shell interpolation: every value is a separate
/// argv entry on an argument vector.
pub fn build_launch_plan(
    config: &ManagedConfig,
    binding: &LaunchBinding,
    network: &NetworkPlan,
    profile_path: &Path,
    extra_browser_args: &[String],
) -> Result<LaunchPlan, LaunchError> {
    validate_binding(binding)?;
    validate_contract_origin(&network.allowed_origin)
        .map_err(|_| LaunchError::InvalidRequest("network plan origin is invalid".into()))?;
    if network.allowed_origin != binding.origin {
        return Err(LaunchError::InvalidRequest(
            "network plan origin does not match launch binding".to_string(),
        ));
    }
    if network.approved_routes.is_empty() {
        return Err(LaunchError::Network(NetworkPlanError::NoApprovedRoutes));
    }
    for arg in extra_browser_args {
        validate_extra_browser_arg(arg)?;
    }

    let profile_str = profile_path.to_string_lossy().into_owned();
    if profile_str.contains('\n') || profile_str.contains('\r') || profile_str.contains('\0') {
        return Err(LaunchError::InvalidRequest(
            "profile path contains control characters".to_string(),
        ));
    }

    let mut browser_argv =
        Vec::with_capacity(2 + BASE_BROWSER_FLAGS.len() + extra_browser_args.len());
    browser_argv.push(config.browser_binary.to_string_lossy().into_owned());
    browser_argv.push(format!("--user-data-dir={profile_str}"));
    for flag in BASE_BROWSER_FLAGS {
        browser_argv.push((*flag).to_string());
    }
    for flag in extra_browser_args {
        browser_argv.push(flag.clone());
    }
    // Defense-in-depth check: generated argv must never contain forbidden
    // flags even if internal constants drift.
    for arg in &browser_argv {
        if FORBIDDEN_BROWSER_FLAG_PREFIXES
            .iter()
            .any(|bad| arg.starts_with(bad))
        {
            return Err(LaunchError::DangerousBrowserArg(arg.clone()));
        }
    }

    // Outer command: unshare into fresh user+network+mount namespace, then
    // the trusted supervisor. The supervisor receives proxy config on stdin.
    let preflight = CommandSpec {
        program: config.unshare_binary.clone(),
        args: vec![
            "--user".to_string(),
            "--map-root-user".to_string(),
            "--net".to_string(),
            "--".to_string(),
            "true".to_string(),
        ],
        env: Vec::new(),
        env_clear: true,
        process_group: true,
    };

    let mut args = vec![
        "--user".to_string(),
        "--map-root-user".to_string(),
        "--net".to_string(),
        "--mount-proc".to_string(),
        "--".to_string(),
        config.supervisor_binary.to_string_lossy().into_owned(),
        "--proxy-config-stdin".to_string(),
        "--profile".to_string(),
        profile_str.clone(),
        "--browser".to_string(),
        config.browser_binary.to_string_lossy().into_owned(),
    ];
    for arg in &browser_argv[1..] {
        args.push("--browser-arg".to_string());
        args.push(arg.clone());
    }
    let env = vec![
        ("HOME".to_string(), profile_str.clone()),
        (
            "XDG_CONFIG_HOME".to_string(),
            format!("{profile_str}/config"),
        ),
        ("XDG_CACHE_HOME".to_string(), format!("{profile_str}/cache")),
    ];
    let command = CommandSpec {
        program: config.unshare_binary.clone(),
        args,
        env,
        env_clear: true,
        process_group: true,
    };

    let proxy_config = render_proxy_config(network, binding);
    Ok(LaunchPlan {
        command,
        preflight,
        browser_argv,
        proxy_config,
        profile_path: profile_path.to_path_buf(),
        network: network.clone(),
    })
}

// ---------------------------------------------------------------------------
// Runtime abstraction and fail-closed launch
// ---------------------------------------------------------------------------

/// Injectable side-effect boundary. Production uses [`SystemRuntime`]; tests
/// substitute a fake without requiring namespaces or a real browser.
pub trait SandboxRuntime {
    fn probe(&self, config: &ManagedConfig) -> SandboxStatus;
    fn spawn(&mut self, plan: &LaunchPlan) -> Result<Child, LaunchError>;
}

/// Real Linux runtime: runs the `unshare` preflight, then spawns the launch
/// command with a cleared environment and feeds the proxy config via stdin.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRuntime;

impl SandboxRuntime for SystemRuntime {
    fn probe(&self, config: &ManagedConfig) -> SandboxStatus {
        probe_availability_for(config)
    }

    fn spawn(&mut self, plan: &LaunchPlan) -> Result<Child, LaunchError> {
        let preflight = run_preflight(&plan.preflight)?;
        if !preflight {
            return Err(LaunchError::NamespaceSetupFailed(
                "unshare user+network namespace preflight failed (namespaces disabled or blocked)"
                    .to_string(),
            ));
        }
        let mut command = Command::new(&plan.command.program);
        command
            .args(&plan.command.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if plan.command.env_clear {
            command.env_clear();
        }
        for (key, value) in &plan.command.env {
            command.env(key, value);
        }
        #[cfg(unix)]
        if plan.command.process_group {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let mut child = command
            .spawn()
            .map_err(|err| LaunchError::SpawnFailed(err.to_string()))?;
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(err) = stdin.write_all(plan.proxy_config.as_bytes()) {
                let _ = terminate_child(&mut child, plan.command.process_group);
                return Err(LaunchError::SpawnFailed(format!(
                    "failed to deliver proxy config to supervisor: {err}"
                )));
            }
        }
        Ok(child)
    }
}

fn run_preflight(spec: &CommandSpec) -> Result<bool, LaunchError> {
    let output = Command::new(&spec.program)
        .args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| LaunchError::NamespaceSetupFailed(err.to_string()))?;
    Ok(output.success())
}

/// Request for one managed launch.
pub struct LaunchRequest {
    pub binding: LaunchBinding,
    pub approved_routes: Vec<ApprovedRoute>,
    pub ipc_fd: i32,
    pub extra_browser_args: Vec<String>,
    /// Optional injected IPC/session credentials for deterministic tests.
    pub tokens: Option<(IpcToken, IpcToken)>,
}

impl LaunchRequest {
    pub fn new(binding: LaunchBinding, approved_routes: Vec<ApprovedRoute>, ipc_fd: i32) -> Self {
        Self {
            binding,
            approved_routes,
            ipc_fd,
            extra_browser_args: Vec::new(),
            tokens: None,
        }
    }
}

/// One active managed browser context. Drop revokes it best-effort.
pub struct ManagedLaunch {
    binding: LaunchBinding,
    profile: ProfileGuard,
    child: Child,
    ipc_fd: i32,
    ipc_token: IpcToken,
    session_token: IpcToken,
    process_group: bool,
    reused_profile: bool,
    available_status: SandboxStatus,
    confinement: ConfinementSummary,
    revoked: bool,
    last_revocation: Option<LaunchRevocation>,
}

/// Outcome of revoking a managed launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchRevocation {
    pub terminated: bool,
    pub profile_removed: bool,
}

impl ManagedLaunch {
    pub fn binding(&self) -> &LaunchBinding {
        &self.binding
    }

    pub fn profile_path(&self) -> &Path {
        self.profile.path()
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Kill the managed process tree (SIGTERM then SIGKILL on Unix), drop the
    /// IPC credential and remove the profile per retention policy. Idempotent.
    pub fn revoke(&mut self) -> LaunchRevocation {
        if let Some(last) = self.last_revocation {
            return last;
        }
        self.revoked = true;
        let terminated = terminate_child(&mut self.child, self.process_group);
        self.ipc_token.clear();
        self.session_token.clear();
        self.ipc_fd = -1;
        let profile_removed = self.profile.cleanup();
        let report = LaunchRevocation {
            terminated,
            profile_removed,
        };
        self.last_revocation = Some(report);
        report
    }

    /// Clear security status for UI. Never claims confinement that this module
    /// does not implement.
    pub fn security_status(&self) -> ManagedSecurityStatus {
        ManagedSecurityStatus {
            available: self.available_status.available,
            mode: ManagedModeKind::Managed,
            reason: if self.revoked {
                Some("managed browser context revoked".to_string())
            } else {
                None
            },
            profile: Some(ProfileStatus {
                profile_id: self.binding.profile.as_str().to_string(),
                app: self.binding.app.encode(),
                revision: self.binding.revision.to_hex(),
                path: self.profile.path().to_path_buf(),
                reused: self.reused_profile,
            }),
            confinement: self.confinement.clone(),
        }
    }
}

impl fmt::Debug for ManagedLaunch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedLaunch")
            .field("binding", &self.binding)
            .field("profile_path", &self.profile.path())
            .field("ipc_fd", &self.ipc_fd)
            .field("revoked", &self.revoked)
            .finish()
    }
}

impl Drop for ManagedLaunch {
    fn drop(&mut self) {
        let _ = self.revoke();
    }
}

fn terminate_child(child: &mut Child, process_group: bool) -> bool {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return true;
    }
    #[cfg(unix)]
    if process_group {
        let pid = child.id() as i32;
        // SAFETY: kill(2) with a negative pid targets the process group we
        // created with process_group(0); errors are handled as fallthrough.
        unsafe {
            libc::kill(-pid, libc::SIGTERM);
        }
        for _ in 0..20 {
            match child.try_wait() {
                Ok(Some(_)) => return true,
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
                Err(_) => break,
            }
        }
        // SAFETY: kill(2) with a negative pid targets the process group we
        // created with process_group(0); the child is already reaped below.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
        drop(child.wait());
        return matches!(child.try_wait(), Ok(Some(_)));
    }
    drop(child.kill());
    drop(child.wait());
    matches!(child.try_wait(), Ok(Some(_)))
}

fn profile_prepare_for_request(
    config: &ManagedConfig,
    binding: &LaunchBinding,
) -> Result<ProfileGuard, LaunchError> {
    prepare_profile(
        &config.profile_base,
        binding,
        config.retention,
        config.reuse_profile,
    )
    .map_err(LaunchError::from)
}

/// Launch a managed browser context, failing closed on unavailable sandbox,
/// invalid request/network plan, profile failure or namespace setup failure.
/// Never falls back to ordinary mode.
pub fn launch_managed(
    config: &ManagedConfig,
    request: LaunchRequest,
    runtime: &mut dyn SandboxRuntime,
) -> Result<ManagedLaunch, LaunchError> {
    let status = runtime.probe(config);
    if !status.available {
        return Err(LaunchError::SandboxUnavailable(status));
    }
    validate_binding(&request.binding)?;
    let (ipc_token, session_token) = match request.tokens {
        Some((a, b)) => (a, b),
        None => (IpcToken::generate(), IpcToken::generate()),
    };
    let network = NetworkPlan::new_with_tokens(
        request.binding.origin.clone(),
        request.approved_routes,
        request.ipc_fd,
        ipc_token.clone(),
        session_token.clone(),
    )?;
    // Validate arguments before creating the profile so rejected args leave no
    // directories behind.
    build_launch_plan(
        config,
        &request.binding,
        &network,
        &config.profile_base,
        &request.extra_browser_args,
    )?;
    let mut profile = profile_prepare_for_request(config, &request.binding)?;
    let plan = build_launch_plan(
        config,
        &request.binding,
        &network,
        profile.path(),
        &request.extra_browser_args,
    )?;
    let child = match runtime.spawn(&plan) {
        Ok(child) => child,
        Err(err) => {
            profile.cleanup();
            return Err(err);
        }
    };
    let confinement = ConfinementSummary::managed_linux(config.reuse_profile);
    Ok(ManagedLaunch {
        binding: request.binding,
        profile,
        child,
        ipc_fd: network.ipc_fd,
        ipc_token,
        session_token,
        process_group: plan.command.process_group,
        reused_profile: config.reuse_profile,
        available_status: status,
        confinement,
        revoked: false,
        last_revocation: None,
    })
}

// ---------------------------------------------------------------------------
// External navigation / downloads / protocol handlers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalNavigation {
    /// Canonical origin only; path/query/fragment/userinfo are never retained.
    pub target_origin: String,
    pub requires_user_confirmation: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NavigationDecision {
    AllowSameOrigin,
    TrustedConfirmation(ExternalNavigation),
    Deny { reason: String },
}

/// Classify a navigation by its validated target origin. Same-origin
/// navigation is allowed only when at least one route is approved; every
/// other origin goes to trusted confirmation outside the renderer. Secret
/// fragments/queries are never forwarded because only the origin is retained.
pub fn classify_navigation(
    target_origin: &ValidatedOrigin,
    allowed_origin: &ValidatedOrigin,
    approved_routes: &[ApprovedRoute],
) -> NavigationDecision {
    if target_origin == allowed_origin {
        if approved_routes.is_empty() {
            return NavigationDecision::Deny {
                reason: "no approved routes for contract origin".to_string(),
            };
        }
        return NavigationDecision::AllowSameOrigin;
    }
    NavigationDecision::TrustedConfirmation(ExternalNavigation {
        target_origin: target_origin.canonical_form(),
        requires_user_confirmation: true,
    })
}

fn strip_fragment_and_query(url: &str) -> &str {
    let without_fragment = url.split('#').next().unwrap_or(url);
    without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment)
}

/// Raw URL navigation entry point: classifies protocol, origin and approved
/// route. Fragments/queries are stripped before any decision or confirmation,
/// so secret fragments are never forwarded automatically.
pub fn classify_navigation_target(
    raw_target: &str,
    allowed_origin: &ValidatedOrigin,
    approved_routes: &[ApprovedRoute],
) -> NavigationDecision {
    let trimmed = raw_target.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return NavigationDecision::Deny {
            reason: "unsupported or missing URL scheme".to_string(),
        };
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return NavigationDecision::Deny {
            reason: "non-http protocol handler denied".to_string(),
        };
    }
    let without_frag = strip_fragment_and_query(trimmed);
    let after_scheme = without_frag
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(rest);
    let (authority, path) = match after_scheme.split_once('/') {
        Some((auth, path)) => (auth, format!("/{path}")),
        None => (after_scheme, "/".to_string()),
    };
    let origin = match ValidatedOrigin::parse(&format!("{scheme_lower}://{authority}")) {
        Ok(origin) => origin,
        Err(_) => {
            return NavigationDecision::Deny {
                reason: "invalid navigation origin".to_string(),
            };
        }
    };
    if &origin == allowed_origin {
        if approved_routes.is_empty() {
            return NavigationDecision::Deny {
                reason: "no approved routes for contract origin".to_string(),
            };
        }
        if !route_allowed(approved_routes, HttpMethod::Get, &path) {
            return NavigationDecision::Deny {
                reason: "unapproved contract route".to_string(),
            };
        }
        return NavigationDecision::AllowSameOrigin;
    }
    classify_navigation(&origin, allowed_origin, approved_routes)
}

fn route_allowed(routes: &[ApprovedRoute], method: HttpMethod, path: &str) -> bool {
    routes.iter().any(|route| route.matches(method, path))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceDecision {
    Allow,
    Deny,
}

/// External protocol handlers are denied unless the scheme is the managed
/// http/https pair handled by navigation classification.
pub fn classify_protocol_handler(scheme: &str) -> ResourceDecision {
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "https" => ResourceDecision::Allow,
        _ => ResourceDecision::Deny,
    }
}

/// Downloads are denied by default; only an explicit MIME allowlist entry
/// (case-insensitive, exact match) permits a download.
pub fn classify_download(mime: &str, approved_mimes: &[String]) -> ResourceDecision {
    let mime = mime.trim().to_ascii_lowercase();
    if mime.is_empty() {
        return ResourceDecision::Deny;
    }
    if approved_mimes
        .iter()
        .any(|allowed| allowed.trim().eq_ignore_ascii_case(&mime))
    {
        ResourceDecision::Allow
    } else {
        ResourceDecision::Deny
    }
}

// ---------------------------------------------------------------------------
// UI security status and explicit refusal
// ---------------------------------------------------------------------------

/// Honest confinement summary for UI. `limitation` states what managed mode
/// does not prevent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConfinementSummary {
    pub network_namespace: bool,
    pub user_namespace: bool,
    pub loopback_proxy_only: bool,
    pub browser_sandbox_enabled: bool,
    pub remote_debugging_disabled: bool,
    pub fresh_profile: bool,
    pub ipc_authenticated: bool,
    pub limitation: String,
}

impl ConfinementSummary {
    pub fn ordinary() -> Self {
        Self {
            network_namespace: false,
            user_namespace: false,
            loopback_proxy_only: false,
            browser_sandbox_enabled: false,
            remote_debugging_disabled: false,
            fresh_profile: false,
            ipc_authenticated: false,
            limitation:
                "Ordinary mode has no OS-level network confinement or managed profile isolation."
                    .to_string(),
        }
    }

    pub fn unavailable(note: &str) -> Self {
        Self {
            limitation: note.to_string(),
            ..Self::ordinary()
        }
    }

    pub fn managed_linux(reuse_profile: bool) -> Self {
        Self {
            network_namespace: true,
            user_namespace: true,
            loopback_proxy_only: true,
            browser_sandbox_enabled: true,
            remote_debugging_disabled: true,
            fresh_profile: !reuse_profile,
            ipc_authenticated: true,
            limitation: "Linux pilot: user+network namespaces confine browser traffic to a loopback-only proxy; approved contract operations remain reachable. Browser flags/preferences are defense-in-depth and require per-engine verification. Supervisor/proxy enforcement must match the rendered config."
                .to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileStatus {
    pub profile_id: String,
    pub app: String,
    pub revision: String,
    pub path: PathBuf,
    pub reused: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedSecurityStatus {
    pub available: bool,
    pub mode: ManagedModeKind,
    pub reason: Option<String>,
    pub profile: Option<ProfileStatus>,
    pub confinement: ConfinementSummary,
}

/// Explicit refusal returned instead of ever falling back to ordinary mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedRefusal {
    pub status: ManagedSecurityStatus,
    pub message: String,
}

impl fmt::Display for ManagedRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ManagedRefusal {}

/// Node-level status view exposed to the node UI/API. It describes managed
/// mode *availability*, never an active confined launch: managed mode is
/// opt-in per launch, so `mode` stays `Ordinary` and no confinement is claimed
/// unless a managed launch is actually running.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ManagedStatusView {
    pub available: bool,
    pub mode: ManagedModeKind,
    pub reason: Option<String>,
    pub confinement: ConfinementSummary,
    pub profile_retention: RetentionPolicy,
    /// Managed launches are refused when unavailable; no fallback is ever
    /// offered to ordinary mode.
    pub fallback_to_ordinary_allowed: bool,
}

/// Pure status construction from an already-evaluated probe so tests and the
/// UI/API can share one honest shape without touching the host OS.
pub fn managed_status_view_from_probe(
    probe: SandboxStatus,
    profile_retention: RetentionPolicy,
) -> ManagedStatusView {
    let limitation = match &probe.reason {
        Some(reason) => format!(
            "Managed browser mode is unavailable ({reason}). No managed browser is running and no OS-level network confinement is claimed."
        ),
        None => "Managed browser prerequisites are available, but no managed browser is active; managed mode is opt-in per launch. Ordinary/browser-only mode provides no OS-level network confinement.".to_string(),
    };
    ManagedStatusView {
        available: probe.available,
        mode: ManagedModeKind::Ordinary,
        reason: probe.reason,
        confinement: ConfinementSummary::unavailable(&limitation),
        profile_retention,
        fallback_to_ordinary_allowed: false,
    }
}

/// System-level managed status view (`probe_availability()`).
pub fn managed_status_view() -> ManagedStatusView {
    managed_status_view_from_probe(probe_availability(), RetentionPolicy::DeleteOnDrop)
}

pub fn ordinary_security_status(availability: SandboxStatus) -> ManagedSecurityStatus {
    ManagedSecurityStatus {
        available: availability.available,
        mode: ManagedModeKind::Ordinary,
        reason: Some(
            "managed sandbox is not active in Ordinary mode; no network confinement is claimed"
                .to_string(),
        ),
        profile: None,
        confinement: ConfinementSummary::ordinary(),
    }
}

/// Launch in the requested mode, refusing explicitly instead of falling back.
#[allow(clippy::result_large_err)]
pub fn launch_or_refuse(
    mode: &ManagedMode,
    request: LaunchRequest,
    runtime: &mut dyn SandboxRuntime,
) -> Result<ManagedLaunch, ManagedRefusal> {
    match mode {
        ManagedMode::Ordinary => {
            let availability = runtime.probe(&ManagedConfig::new(
                PathBuf::new(),
                PathBuf::new(),
                PathBuf::new(),
            ));
            Err(ManagedRefusal {
                status: ordinary_security_status(availability),
                message:
                    "managed mode is disabled (Ordinary); refusing to launch unconfined browser"
                        .to_string(),
            })
        }
        ManagedMode::Managed(config) => {
            let probe = runtime.probe(config);
            match launch_managed(config, request, runtime) {
                Ok(launch) => Ok(launch),
                Err(err) => Err(ManagedRefusal {
                    status: ManagedSecurityStatus {
                        available: probe.available,
                        mode: ManagedModeKind::Managed,
                        reason: Some(err.to_string()),
                        profile: None,
                        confinement: ConfinementSummary::unavailable(
                            "Managed launch refused; no sandboxed browser is running.",
                        ),
                    },
                    message: format!(
                        "managed launch refused (no fallback to ordinary mode): {err}"
                    ),
                }),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn app(n: u8) -> ContractInstanceId {
        ContractInstanceId::new([n; 32])
    }

    fn origin(app_id: ContractInstanceId, port: u16) -> ValidatedOrigin {
        ValidatedOrigin::for_contract(&app_id, port)
    }

    fn binding(rev: u8) -> LaunchBinding {
        let app_id = app(7);
        LaunchBinding::new(
            ProfileId::new("local"),
            app_id,
            BundleDigest::new([rev; 32]),
            origin(app_id, 8080),
            3,
        )
    }

    fn good_inputs() -> ProbeInputs {
        ProbeInputs {
            target_os: "linux".to_string(),
            unshare_binary: PathBuf::from("/usr/bin/unshare"),
            unshare_executable: true,
            supervisor_binary: PathBuf::from("/usr/libexec/freenet-supervisor"),
            supervisor_executable: true,
            browser_binary: PathBuf::from("/usr/bin/chromium"),
            browser_executable: true,
            userns_max: Some(1000),
            unprivileged_userns_clone: Some(true),
        }
    }

    fn routes() -> Vec<ApprovedRoute> {
        vec![
            ApprovedRoute::exact(HttpMethod::Get, "/index.html").unwrap(),
            ApprovedRoute::prefix(HttpMethod::Get, "/assets/").unwrap(),
        ]
    }

    fn tokens() -> (IpcToken, IpcToken) {
        (
            IpcToken::from_hex("11".repeat(32)).unwrap(),
            IpcToken::from_hex("22".repeat(32)).unwrap(),
        )
    }

    fn network() -> NetworkPlan {
        let (a, b) = tokens();
        NetworkPlan::new_with_tokens(origin(app(7), 8080), routes(), 9, a, b).unwrap()
    }

    fn request() -> LaunchRequest {
        let mut req = LaunchRequest::new(binding(1), routes(), 9);
        req.tokens = Some(tokens());
        req
    }

    fn config(base: &Path) -> ManagedConfig {
        ManagedConfig::new("/usr/bin/chromium", "/usr/libexec/freenet-supervisor", base)
    }

    struct FakeRuntime {
        status: SandboxStatus,
        spawn_error: Option<LaunchError>,
        spawn_calls: AtomicUsize,
        last_plan: Option<LaunchPlan>,
    }

    impl FakeRuntime {
        fn available() -> Self {
            Self {
                status: SandboxStatus::available(),
                spawn_error: None,
                spawn_calls: AtomicUsize::new(0),
                last_plan: None,
            }
        }

        fn unavailable(reason: &str) -> Self {
            Self {
                status: SandboxStatus::unavailable(reason),
                spawn_error: None,
                spawn_calls: AtomicUsize::new(0),
                last_plan: None,
            }
        }
    }

    impl SandboxRuntime for FakeRuntime {
        fn probe(&self, _config: &ManagedConfig) -> SandboxStatus {
            self.status.clone()
        }

        fn spawn(&mut self, plan: &LaunchPlan) -> Result<Child, LaunchError> {
            self.spawn_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(err) = &self.spawn_error {
                return Err(err.clone());
            }
            self.last_plan = Some(plan.clone());
            #[cfg(unix)]
            {
                let mut cmd = Command::new("sleep");
                cmd.arg("30");
                #[cfg(unix)]
                {
                    use std::os::unix::process::CommandExt;
                    cmd.process_group(0);
                }
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| LaunchError::SpawnFailed(e.to_string()))
            }
            #[cfg(not(unix))]
            {
                Command::new("true")
                    .spawn()
                    .map_err(|e| LaunchError::SpawnFailed(e.to_string()))
            }
        }
    }

    // --- availability ---

    #[test]
    fn availability_non_linux_is_unavailable_with_reason() {
        let mut inputs = good_inputs();
        inputs.target_os = "macos".to_string();
        let status = evaluate_availability(&inputs);
        assert!(!status.available);
        let reason = status.reason.unwrap();
        assert!(reason.contains("Linux"), "reason: {reason}");
    }

    #[test]
    fn availability_requires_each_prerequisite_fail_closed() {
        type ProbeMutator = Box<dyn Fn(&mut ProbeInputs)>;
        let cases: Vec<(ProbeMutator, &str)> = vec![
            (Box::new(|i| i.userns_max = Some(0)), "user namespaces"),
            (
                Box::new(|i| i.unprivileged_userns_clone = Some(false)),
                "unprivileged user namespaces",
            ),
            (Box::new(|i| i.unshare_executable = false), "unshare"),
            (Box::new(|i| i.supervisor_executable = false), "supervisor"),
            (Box::new(|i| i.browser_executable = false), "browser"),
        ];
        for (mutate, needle) in cases {
            let mut inputs = good_inputs();
            mutate(&mut inputs);
            let status = evaluate_availability(&inputs);
            assert!(!status.available, "expected unavailable for {needle}");
            let reason = status.reason.unwrap();
            assert!(
                reason.contains(needle),
                "reason {reason:?} lacks {needle:?}"
            );
        }
    }

    #[test]
    fn availability_accepts_complete_linux_prerequisites() {
        let status = evaluate_availability(&good_inputs());
        assert_eq!(status, SandboxStatus::available());
        assert_eq!(status.reason, None);
    }

    // --- network plan / proxy config ---

    #[test]
    fn network_plan_rejects_wildcard_and_non_contract_origins() {
        for raw in [
            "http://*.localhost:8080",
            "http://evil.example.com:8080",
            "http://a.b.localhost:8080",
            "https://abc.localhost:8080",
        ] {
            let parsed = ValidatedOrigin::parse(raw);
            if let Ok(origin) = parsed {
                let (a, b) = tokens();
                let err = NetworkPlan::new_with_tokens(origin, routes(), 9, a, b);
                assert!(err.is_err(), "expected rejection for {raw}");
            }
        }
    }

    #[test]
    fn network_plan_rejects_bad_routes_and_ipc_fd() {
        for bad in [
            "",
            "relative",
            "/assets/*",
            "/a/../b",
            "/a//b",
            "/a?x=1",
            "/a#frag",
            "/a\"b",
            "/a\\b",
        ] {
            assert!(
                validate_route_path(bad).is_err(),
                "expected route rejection for {bad:?}"
            );
        }
        assert!(ApprovedRoute::exact(HttpMethod::Get, "/ok").is_ok());
        let (a, b) = tokens();
        let no_routes = NetworkPlan::new_with_tokens(origin(app(7), 8080), vec![], 9, a, b);
        assert_eq!(no_routes, Err(NetworkPlanError::NoApprovedRoutes));
        let (a, b) = tokens();
        for fd in [0, 1, 2] {
            let res = NetworkPlan::new_with_tokens(
                origin(app(7), 8080),
                routes(),
                fd,
                a.clone(),
                b.clone(),
            );
            assert_eq!(res, Err(NetworkPlanError::InvalidIpcFd));
        }
    }

    #[test]
    fn proxy_config_is_explicitly_deny_by_default_and_binds_identity() {
        let binding = binding(1);
        let net = network();
        let config = render_proxy_config(&net, &binding);
        assert!(config.contains("bind = \"127.0.0.1:8080\""));
        assert!(config.contains(&format!(
            "allowed_origin = \"{}\"",
            binding.origin.canonical_form()
        )));
        assert!(config.contains("allow_other_hosts = false"));
        assert!(config.contains("allow_connect = false"));
        assert!(config.contains("allow_remote_dns = false"));
        assert!(config.contains("allow_arbitrary_forwarding = false"));
        assert!(config.contains("deny_other_ip_traffic = true"));
        assert!(config.contains("ipc_fd = 9"));
        assert!(config.contains(&format!("ipc_token = \"{}\"", net.ipc_token.as_str())));
        assert!(config.contains("binding_app = "));
        assert!(config.contains(&format!(
            "binding_revision = \"{}\"",
            binding.revision.to_hex()
        )));
        assert!(config.contains("\"GET exact /index.html\""));
        assert!(config.contains("\"GET prefix /assets/\""));
        assert_eq!(config.matches("GET ").count(), 2);
        assert!(!config.contains("CONNECT"));
    }

    #[test]
    fn ipc_token_is_redacted_in_debug_and_random_when_generated() {
        let a = IpcToken::generate();
        let b = IpcToken::generate();
        assert_eq!(a.as_str().len(), 64);
        assert_ne!(a, b);
        assert_eq!(format!("{a:?}"), "IpcToken(<redacted>)");
        assert!(IpcToken::from_hex("zz").is_err());
        assert!(IpcToken::from_hex("11".repeat(32)).is_ok());
    }

    // --- launch plan ---

    #[test]
    fn launch_plan_uses_unshare_and_keeps_browser_sandbox_enabled() {
        let cfg = config(Path::new("/tmp/freenet-managed-test"));
        let net = network();
        let b = binding(1);
        let plan = build_launch_plan(
            &cfg,
            &b,
            &net,
            Path::new("/tmp/freenet-managed-test/local/app/rev/run"),
            &[],
        )
        .unwrap();
        assert_eq!(plan.command.program, PathBuf::from("/usr/bin/unshare"));
        let args = &plan.command.args;
        for required in ["--user", "--map-root-user", "--net", "--mount-proc", "--"] {
            assert!(args.iter().any(|a| a == required), "missing {required}");
        }
        assert_eq!(plan.preflight.program, PathBuf::from("/usr/bin/unshare"));
        assert!(plan.preflight.args.contains(&"--net".to_string()));
        assert!(plan.browser_argv[0].ends_with("chromium"));
        assert!(
            plan.browser_argv
                .iter()
                .any(|a| a.starts_with("--user-data-dir=/tmp/freenet-managed-test/"))
        );
        assert!(
            !plan
                .browser_argv
                .iter()
                .any(|a| a.starts_with("--remote-debugging"))
        );
        assert!(!plan.browser_argv.iter().any(|a| a.contains("--no-sandbox")));
        assert!(plan.browser_argv.iter().any(|a| a == "--disable-sync"));
        assert!(plan.command.env_clear);
        assert!(
            plan.command
                .env
                .iter()
                .any(|(k, v)| k == "HOME" && v.starts_with("/tmp/freenet-managed-test"))
        );
        // Proxy config (and token) go to supervisor stdin, never argv/env.
        let joined = format!(
            "{:?} {:?} {:?}",
            plan.command.args, plan.command.env, plan.browser_argv
        );
        for tok in [net.ipc_token.as_str(), net.session_token.as_str()] {
            assert!(!joined.contains(tok));
            assert!(plan.proxy_config.contains(tok));
        }
        assert!(
            plan.command
                .args
                .iter()
                .any(|a| a == "--proxy-config-stdin")
        );
    }

    #[test]
    fn launch_plan_rejects_dangerous_and_unknown_extra_args() {
        let cfg = config(Path::new("/tmp/freenet-managed-test"));
        let net = network();
        let b = binding(1);
        for bad in [
            "--no-sandbox",
            "--remote-debugging-port=9222",
            "--remote-debugging-pipe",
            "--disable-web-security",
            "--proxy-server=http://evil",
            "--proxy-bypass-list=*",
            "--host-resolver-rules=MAP * 1.2.3.4",
            "--load-extension=/tmp/x",
            "--user-data-dir=/home/u/.config/chromium",
            "--disable-site-isolation-trials",
            "--single-process",
            "--whatever-unknown",
        ] {
            let err = build_launch_plan(&cfg, &b, &net, Path::new("/tmp/p"), &[bad.to_string()]);
            assert!(err.is_err(), "expected rejection for {bad}");
        }
        let plan = build_launch_plan(
            &cfg,
            &b,
            &net,
            Path::new("/tmp/p"),
            &["--headless=new".to_string()],
        )
        .unwrap();
        assert!(plan.browser_argv.contains(&"--headless=new".to_string()));
        assert!(!plan.browser_argv.contains(&"--no-sandbox".to_string()));
    }

    #[test]
    fn launch_plan_rejects_origin_mismatch_between_binding_and_network() {
        let cfg = config(Path::new("/tmp/freenet-managed-test"));
        let net = network();
        let other_app = app(8);
        let wrong = LaunchBinding::new(
            ProfileId::new("local"),
            other_app,
            BundleDigest::new([1; 32]),
            origin(other_app, 8080),
            0,
        );
        let err = build_launch_plan(&cfg, &wrong, &net, Path::new("/tmp/p"), &[]);
        assert!(err.is_err());
    }

    // --- profiles ---

    #[cfg(unix)]
    #[test]
    fn profile_created_private_app_bound_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let binding = binding(1);
        let path;
        {
            let guard = prepare_profile(tmp.path(), &binding, RetentionPolicy::DeleteOnDrop, false)
                .unwrap();
            path = guard.path().to_path_buf();
            assert!(path.is_dir());
            assert!(path.to_string_lossy().contains(&binding.app.encode()));
            assert!(path.to_string_lossy().contains(&binding.revision.to_hex()));
            assert!(path.to_string_lossy().contains("local"));
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "profile dir must be 0700");
            let marker = path.join(PROFILE_MARKER_FILE);
            assert_eq!(
                fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let prefs = path.join(PROFILE_PREFERENCES_PATH);
            assert_eq!(
                fs::metadata(&prefs).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let prefs_text = fs::read_to_string(&prefs).unwrap();
            assert!(prefs_text.contains("\"camera\": 2"));
            assert!(prefs_text.contains("\"microphone\": 2"));
        }
        assert!(!path.exists(), "DeleteOnDrop must remove profile");
    }

    #[test]
    fn profile_retention_keep_leaves_directory_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let path;
        {
            let guard =
                prepare_profile(tmp.path(), &binding(1), RetentionPolicy::Retain, false).unwrap();
            path = guard.path().to_path_buf();
        }
        assert!(path.is_dir());
        let mut guard =
            prepare_profile(tmp.path(), &binding(1), RetentionPolicy::Retain, true).unwrap();
        assert_eq!(guard.path(), path);
        assert!(!guard.cleanup());
        assert!(path.is_dir());
    }

    #[test]
    fn profile_revision_change_yields_new_path_and_old_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let mut g1 = prepare_profile(
            tmp.path(),
            &binding(1),
            RetentionPolicy::DeleteOnDrop,
            false,
        )
        .unwrap();
        let p1 = g1.path().to_path_buf();
        let g2 = prepare_profile(
            tmp.path(),
            &binding(2),
            RetentionPolicy::DeleteOnDrop,
            false,
        )
        .unwrap();
        let p2 = g2.path().to_path_buf();
        assert_ne!(p1, p2);
        assert!(
            p1.to_string_lossy()
                .contains(&BundleDigest::new([1; 32]).to_hex())
        );
        assert!(
            p2.to_string_lossy()
                .contains(&BundleDigest::new([2; 32]).to_hex())
        );
        assert!(p2.exists());
        assert!(g1.cleanup());
        assert!(!p1.exists());
        assert!(p2.exists());
    }

    #[test]
    fn profile_fresh_run_per_launch_without_explicit_reuse() {
        let tmp = tempfile::tempdir().unwrap();
        let a = prepare_profile(
            tmp.path(),
            &binding(1),
            RetentionPolicy::DeleteOnDrop,
            false,
        )
        .unwrap();
        let b = prepare_profile(
            tmp.path(),
            &binding(1),
            RetentionPolicy::DeleteOnDrop,
            false,
        )
        .unwrap();
        assert_ne!(a.path(), b.path());
    }

    #[test]
    fn profile_reuse_rejects_unmanaged_shared_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp
            .path()
            .join("local")
            .join(app(7).encode())
            .join(BundleDigest::new([1; 32]).to_hex());
        fs::create_dir_all(&path).unwrap();
        let err = prepare_profile(tmp.path(), &binding(1), RetentionPolicy::DeleteOnDrop, true);
        assert_eq!(err.unwrap_err(), ProfileError::ReusedProfileNotManaged);
    }

    #[test]
    fn profile_rejects_default_and_relative_bases() {
        for base in [
            PathBuf::from("/home/u/.config/chromium"),
            PathBuf::from("/home/u/.mozilla/firefox"),
            PathBuf::from("/home/u/.config/google-chrome"),
            PathBuf::from("/"),
            PathBuf::from("relative/base"),
        ] {
            let err = prepare_profile(&base, &binding(1), RetentionPolicy::DeleteOnDrop, false);
            assert!(err.is_err(), "expected rejection for {}", base.display());
        }
    }

    #[test]
    fn profile_rejects_invalid_profile_id() {
        let tmp = tempfile::tempdir().unwrap();
        let bad = LaunchBinding::new(
            ProfileId::new("../escape"),
            app(7),
            BundleDigest::new([1; 32]),
            origin(app(7), 8080),
            0,
        );
        let err = prepare_profile(tmp.path(), &bad, RetentionPolicy::DeleteOnDrop, false);
        assert_eq!(err.unwrap_err(), ProfileError::InvalidIdentifier);
    }

    // --- navigation / downloads / protocols ---

    #[test]
    fn navigation_allows_same_origin_only_when_routes_exist() {
        let allowed = origin(app(7), 8080);
        let routes = routes();
        assert_eq!(
            classify_navigation(&allowed, &allowed, &routes),
            NavigationDecision::AllowSameOrigin
        );
        let denied = classify_navigation(&allowed, &allowed, &[]);
        assert!(matches!(denied, NavigationDecision::Deny { .. }));
    }

    #[test]
    fn navigation_external_origin_goes_to_trusted_confirmation_without_fragment() {
        let allowed = origin(app(7), 8080);
        let routes = routes();
        let external = ValidatedOrigin::parse("https://example.com:443").unwrap();
        match classify_navigation(&external, &allowed, &routes) {
            NavigationDecision::TrustedConfirmation(nav) => {
                assert_eq!(nav.target_origin, "https://example.com:443");
                assert!(nav.requires_user_confirmation);
            }
            other @ (NavigationDecision::AllowSameOrigin | NavigationDecision::Deny { .. }) => {
                panic!("expected trusted confirmation, got {other:?}")
            }
        }

        let secret = "https://example.com/steal?q=1#access_token=TOPSECRET";
        match classify_navigation_target(secret, &allowed, &routes) {
            NavigationDecision::TrustedConfirmation(nav) => {
                let rendered = format!("{nav:?}");
                assert!(!rendered.contains("TOPSECRET"));
                assert!(!rendered.contains("access_token"));
                assert!(!rendered.contains("/steal"));
                assert_eq!(nav.target_origin, "https://example.com:443");
            }
            other @ (NavigationDecision::AllowSameOrigin | NavigationDecision::Deny { .. }) => {
                panic!("expected trusted confirmation, got {other:?}")
            }
        }
    }

    #[test]
    fn navigation_target_enforces_origin_and_approved_routes() {
        let allowed = origin(app(7), 8080);
        let routes = routes();
        let ok = format!("{}/index.html#secret=1", allowed.canonical_form());
        assert_eq!(
            classify_navigation_target(&ok, &allowed, &routes),
            NavigationDecision::AllowSameOrigin
        );
        let prefix = format!("{}/assets/app.js?v=1", allowed.canonical_form());
        assert_eq!(
            classify_navigation_target(&prefix, &allowed, &routes),
            NavigationDecision::AllowSameOrigin
        );
        let unapproved = format!("{}/admin", allowed.canonical_form());
        assert!(matches!(
            classify_navigation_target(&unapproved, &allowed, &routes),
            NavigationDecision::Deny { .. }
        ));
        assert!(matches!(
            classify_navigation_target("javascript:alert(1)", &allowed, &routes),
            NavigationDecision::Deny { .. }
        ));
        assert!(matches!(
            classify_navigation_target("file:///etc/passwd", &allowed, &routes),
            NavigationDecision::Deny { .. }
        ));
    }

    #[test]
    fn protocol_handlers_and_downloads_denied_unless_explicitly_allowed() {
        assert_eq!(classify_protocol_handler("http"), ResourceDecision::Allow);
        assert_eq!(classify_protocol_handler("HTTPS"), ResourceDecision::Allow);
        for scheme in [
            "mailto",
            "tel",
            "file",
            "javascript",
            "ms-settings",
            "web+app",
        ] {
            assert_eq!(
                classify_protocol_handler(scheme),
                ResourceDecision::Deny,
                "scheme {scheme}"
            );
        }
        assert_eq!(
            classify_download("application/octet-stream", &[]),
            ResourceDecision::Deny
        );
        assert_eq!(
            classify_download("", &["text/plain".to_string()]),
            ResourceDecision::Deny
        );
        assert_eq!(
            classify_download("application/pdf", &["text/plain".to_string()]),
            ResourceDecision::Deny
        );
        assert_eq!(
            classify_download("Text/Plain", &["text/plain".to_string()]),
            ResourceDecision::Allow
        );
    }

    // --- launch / fail-closed / revocation ---

    #[test]
    fn launch_managed_refuses_when_probe_unavailable_and_creates_no_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path());
        let mut runtime = FakeRuntime::unavailable("namespaces blocked");
        let err = launch_managed(&cfg, request(), &mut runtime).unwrap_err();
        match err {
            LaunchError::SandboxUnavailable(status) => {
                assert!(!status.available);
                assert!(status.reason.unwrap().contains("namespaces blocked"));
            }
            other @ (LaunchError::InvalidRequest(_)
            | LaunchError::Network(_)
            | LaunchError::Profile(_)
            | LaunchError::DangerousBrowserArg(_)
            | LaunchError::UnsupportedBrowserArg(_)
            | LaunchError::NamespaceSetupFailed(_)
            | LaunchError::SpawnFailed(_)) => panic!("expected unavailable, got {other:?}"),
        }
        assert_eq!(runtime.spawn_calls.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn launch_managed_namespace_failure_refuses_and_cleans_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path());
        let mut runtime = FakeRuntime::available();
        runtime.spawn_error = Some(LaunchError::NamespaceSetupFailed("unshare denied".into()));
        let err = launch_managed(&cfg, request(), &mut runtime).unwrap_err();
        assert!(matches!(err, LaunchError::NamespaceSetupFailed(_)));
        assert_eq!(runtime.spawn_calls.load(Ordering::SeqCst), 1);
        // Profile must be removed on spawn failure; only empty app/revision
        // parents may remain.
        let leftovers: Vec<PathBuf> = walk_files(tmp.path());
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
    }

    #[test]
    fn launch_managed_rejects_dangerous_args_before_creating_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path());
        let mut runtime = FakeRuntime::available();
        let mut req = request();
        req.extra_browser_args = vec!["--no-sandbox".to_string()];
        let err = launch_managed(&cfg, req, &mut runtime).unwrap_err();
        assert!(matches!(err, LaunchError::DangerousBrowserArg(_)));
        assert_eq!(runtime.spawn_calls.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn launch_or_refuse_ordinary_never_launches_and_explains() {
        let tmp = tempfile::tempdir().unwrap();
        let mut runtime = FakeRuntime::available();
        let refusal = launch_or_refuse(&ManagedMode::Ordinary, request(), &mut runtime)
            .err()
            .unwrap();
        assert_eq!(refusal.status.mode, ManagedModeKind::Ordinary);
        assert_eq!(runtime.spawn_calls.load(Ordering::SeqCst), 0);
        assert!(!refusal.status.confinement.network_namespace);
        assert!(refusal.message.contains("Ordinary"));
        assert!(refusal.status.reason.is_some());
        // No profile directories created.
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn launch_or_refuse_managed_unavailable_reports_ui_status_without_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path());
        let mut runtime = FakeRuntime::unavailable("missing unshare");
        let refusal = launch_or_refuse(&ManagedMode::Managed(cfg), request(), &mut runtime)
            .err()
            .unwrap();
        assert_eq!(refusal.status.mode, ManagedModeKind::Managed);
        assert!(!refusal.status.available);
        assert!(!refusal.status.confinement.network_namespace);
        assert!(refusal.status.reason.unwrap().contains("missing unshare"));
        assert!(refusal.message.contains("fallback"));
        assert_eq!(runtime.spawn_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn launch_or_refuse_managed_success_exposes_honest_status() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path());
        let mut runtime = FakeRuntime::available();
        let mut launch = launch_or_refuse(&ManagedMode::Managed(cfg), request(), &mut runtime)
            .expect("managed launch");
        let status = launch.security_status();
        assert!(status.available);
        assert_eq!(status.mode, ManagedModeKind::Managed);
        assert_eq!(status.reason, None);
        let profile = status.profile.unwrap();
        assert_eq!(profile.profile_id, "local");
        assert_eq!(profile.app, app(7).encode());
        assert_eq!(profile.revision, BundleDigest::new([1; 32]).to_hex());
        assert!(!profile.reused);
        assert!(status.confinement.network_namespace);
        assert!(status.confinement.loopback_proxy_only);
        assert!(status.confinement.browser_sandbox_enabled);
        assert!(status.confinement.remote_debugging_disabled);
        assert!(status.confinement.fresh_profile);
        assert!(status.confinement.ipc_authenticated);
        assert!(
            status
                .confinement
                .limitation
                .contains("approved contract operations")
        );
        let plan = runtime.last_plan.as_ref().unwrap();
        assert!(plan.proxy_config.contains("binding_revision"));
        let report = launch.revoke();
        assert!(report.profile_removed);
        assert!(launch.is_revoked());
        assert_eq!(launch.revoke(), report, "revoke must be idempotent");
    }

    #[cfg(unix)]
    #[test]
    fn revoke_drop_terminates_process_group_and_removes_profile() {
        use std::os::unix::process::CommandExt;
        let tmp = tempfile::tempdir().unwrap();
        let binding = binding(1);
        let profile =
            prepare_profile(tmp.path(), &binding, RetentionPolicy::DeleteOnDrop, false).unwrap();
        let profile_path = profile.path().to_path_buf();
        let child = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (a, b) = tokens();
        let mut launch = ManagedLaunch {
            binding,
            profile,
            child,
            ipc_fd: 9,
            ipc_token: a,
            session_token: b,
            process_group: true,
            reused_profile: false,
            available_status: SandboxStatus::available(),
            confinement: ConfinementSummary::managed_linux(false),
            revoked: false,
            last_revocation: None,
        };
        assert!(!launch.is_revoked());
        assert!(profile_path.exists());
        let report = launch.revoke();
        assert!(report.terminated);
        assert!(report.profile_removed);
        assert!(!profile_path.exists());
        assert_eq!(
            launch.security_status().reason.as_deref(),
            Some("managed browser context revoked")
        );
    }

    #[cfg(unix)]
    #[test]
    fn drop_without_explicit_revoke_cleans_up() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = config(tmp.path());
        let mut runtime = FakeRuntime::available();
        let launch = launch_managed(&cfg, request(), &mut runtime).unwrap();
        let path = launch.profile_path().to_path_buf();
        assert!(path.exists());
        drop(launch);
        assert!(!path.exists());
    }

    #[test]
    fn status_view_serializes_honest_unavailable_and_available_shapes() {
        for probe in [
            SandboxStatus::unavailable("namespaces blocked <script>"),
            SandboxStatus::available(),
        ] {
            let expected_available = probe.available;
            let view = managed_status_view_from_probe(probe, RetentionPolicy::DeleteOnDrop);
            assert_eq!(view.available, expected_available);
            assert_eq!(view.mode, ManagedModeKind::Ordinary);
            assert!(!view.fallback_to_ordinary_allowed);
            // Node-level view never claims a confined launch is active.
            assert!(!view.confinement.network_namespace);
            assert!(!view.confinement.user_namespace);
            assert!(!view.confinement.loopback_proxy_only);
            assert!(!view.confinement.browser_sandbox_enabled);
            assert!(!view.confinement.remote_debugging_disabled);
            assert!(!view.confinement.fresh_profile);
            assert!(!view.confinement.ipc_authenticated);

            let json = serde_json::to_value(&view).unwrap();
            assert_eq!(json["available"], expected_available);
            assert_eq!(json["mode"], "ordinary");
            assert_eq!(json["profile_retention"], "delete_on_drop");
            assert_eq!(json["fallback_to_ordinary_allowed"], false);
            assert_eq!(json["confinement"]["network_namespace"], false);
            assert_eq!(json["confinement"]["ipc_authenticated"], false);
            assert_eq!(json["reason"].is_string(), !expected_available);
            assert!(
                json["confinement"]["limitation"]
                    .as_str()
                    .unwrap()
                    .contains("no OS-level network confinement")
            );
        }
        let retain =
            managed_status_view_from_probe(SandboxStatus::available(), RetentionPolicy::Retain);
        assert_eq!(
            serde_json::to_value(retain).unwrap()["profile_retention"],
            "retain"
        );
    }

    fn walk_files(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    out.push(path);
                }
            }
        }
        out
    }
}
