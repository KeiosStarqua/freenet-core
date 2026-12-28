# Managed browser mode (Linux pilot)

Source RFC: `/home/keios/Downloads/freenet-contract-origin-security.md` §10.
Status: planning/lifecycle module plus honest status API/UI are implemented;
the privileged supervisor/proxy helper and operator/launcher wiring are **not**
yet implemented. Managed mode is off by default and never enabled silently.

## What managed mode is

Managed browser mode is an optional Linux pilot intended to give an app its own
isolated browser process tree in a dedicated network namespace. Ordinary
(browser-only) mode has **no OS-level network confinement** and must never be
described as if it did.

Managed mode launch plan:

- Outer command: `unshare --user --map-root-user --net --mount-proc -- <supervisor> --proxy-config-stdin ...`.
  User namespaces map the caller to root inside a fresh network namespace whose
  only interface is loopback. Keep browser process sandboxing enabled.
- The trusted supervisor reads the proxy config from **stdin** (never argv or
  environment, so IPC tokens stay out of the browser's view). The config is
  rendered by `render_proxy_config` and explicitly denies by default:
  `allow_other_hosts = false`, `allow_connect = false`,
  `allow_remote_dns = false`, `allow_arbitrary_forwarding = false`,
  `deny_other_ip_traffic = true`, one `allowed_origin`, an explicit
  `approved_routes` allow-list, and an inherited `ipc_fd` authenticated with
  `ipc_token`/`session_token`.
- The in-namespace proxy binds loopback only on the contract-origin port and
  accepts only the assigned contract origin and approved routes. There is no
  DNS, no `CONNECT`, no arbitrary forwarding and no other host in the config;
  any other IP traffic is denied at the OS boundary by the network namespace.
- The browser is bound to the selected profile, app revision and grant epoch.
  The proxy supplies the session binding out of reach of page JavaScript, and
  operation checks stay in force on the node side even on trusted transport.
- The P2P node stays outside this boundary.

## Linux pilot prerequisites

All checks are fail-closed in `probe_availability` (`managed_browser.rs`):

1. Linux (`target_os == "linux"`). Other OSes report unavailable.
2. User namespaces enabled: `/proc/sys/user/max_user_namespaces` is not `0`
   and `kernel.unprivileged_userns_clone` is not `0` (when present).
3. `unshare` is an executable file on `PATH` (or configured path).
4. Configured managed supervisor binary exists and is executable (checked by
   `probe_availability_for`; the system-level probe cannot know configured
   paths and checks system prerequisites only).
5. Configured managed browser binary exists and is executable (same caveat).
6. Dedicated profile base is an absolute path that is not `/`, the user's
   `HOME`, or a shared browser profile directory (`.config/.mozilla/
   google-chrome/chromium/firefox/...`).

## Fail-closed behavior

- If namespace setup, profile creation or spawn fails, managed launch refuses.
  There is no silent fallback to ordinary mode.
- `launch_or_refuse` explicitly rejects `ManagedMode::Ordinary` and rejects a
  managed launch when the sandbox probe is unavailable; the refusal status
  reports `available: false`, `network_namespace: false` and a reason, and no
  profile directory or process is created.
- Revocation terminates the supervisor process group (and browser children),
  drops the IPC channel and cleans the dedicated profile according to the
  retention policy; `revoke()` is idempotent and `Drop` without explicit
  revoke also cleans up.
- `GET /v1/contract-security/managed-status` and the Permission Center
  "Managed browser mode" section always derive from the probe. They report
  `mode: ordinary` and all confinement flags `false` because a node-level
  status view never claims a confined launch is active. No launch control is
  offered; the UI shows a disabled state and explains that launching requires
  trusted local launcher/CLI integration.

## Cleanup and retention

- Profiles are created with `0700` directory and `0600` marker/preferences
  files under a validated base, bound to profile id, app and revision.
- Fresh profile per revision by default (`reuse_profile: false`). Reuse is
  refused unless the directory carries this app/revision managed marker.
- Default retention is `DeleteOnDrop`: revoke/drop removes the profile
  directory. `Retain` leaves it in place intentionally; explicit cleanup is
  idempotent and reports whether it removed anything.

## Navigation, download and protocol policy

- Same-origin navigation is allowed only when matching an approved route;
  unapproved same-origin paths are denied.
- External navigation routes to a trusted confirmation object that exposes
  only the target origin (never path, query or URL fragment/secrets).
- Non-http(s) schemes (`mailto`, `tel`, `file`, `javascript`, custom handlers)
  are denied. Protocol handlers are allowed only for `http`/`https`.
- Downloads are denied unless the MIME type is explicitly approved; empty MIME
  types are denied.
- Device permissions (camera, microphone, geolocation, notifications, USB,
  serial, HID, Bluetooth, clipboard, automatic downloads) are disabled via
  best-effort per-profile preferences and hardened browser flags; remote
  debugging is disabled. These are defense-in-depth and require per-engine
  verification, not the primary isolation boundary.

## What is implemented vs remaining

Implemented in `crates/core/src/server/contract_security/managed_browser.rs`
and `crates/core/src/server/contract_security_routes.rs`:

- Pure injectable availability probe and full probe, status/refusal types,
  `ManagedStatusView` serializable status, IPC token generation/validation
  (redacted in `Debug`), network plan and deny-by-default proxy config
  renderer, launch plan/browser argument validation (rejects `--no-sandbox`,
  remote debugging, proxy overrides, host resolver rules, extensions, shared
  profile paths, unknown args), profile creation/retention guard, navigation/
  download/protocol classifiers, launch/revoke lifecycle with fake-runtime
  tests, and `managed-status` API plus Permission Center section/tests.
- Launch plan targets a supervisor process group; profile cleanup on failure
  and revoke is tested.

Remaining operational gaps (not implemented here):

- The privileged supervisor/proxy helper binary itself (reading stdin config,
  enforcing the single origin/approved routes, authenticating IPC, execing the
  browser with the hardened flags, and binding the session/origin policy).
- Node-side IPC channel creation (inherited socketpair/fd `>= 3`) and wiring
  from `NetworkPlan` to the node's contract request path.
- Launcher/CLI integration (`freenet` command or trusted local UI action) to
  select a profile/revision/grant, request a managed launch, and surface
  refusals. No HTTP route issues/managed launch in this change.
- Wiring managed-mode status/config into node startup configuration; current
  system-level probe uses default paths and `DeleteOnDrop` retention.
- Per-browser preference verification and actual browser resolver check inside
  the namespace (contract hostname resolution must not use remote DNS).
- Independent network observation test M01 (see below) and CI/privileged
  integration tests; process termination tests use a fake/spawned child only.
- Non-Linux sandboxes and broker integration (separate RFC §9 item).

## M01 manual verification (Linux, privileged host/VM)

Goal: independently observe that the managed runtime can reach only approved
transport and that normal app reads still work.

1. Build/install the supervisor/proxy helper and configure trusted browser,
   `unshare`, supervisor and an isolated profile base in a test profile.
2. Launch a test app in managed mode and confirm `unshare` created a fresh
   user+network namespace with only loopback inside.
3. From inside the namespace/browser context, attempt external DNS lookups,
   outbound TCP, UDP, QUIC/WebRTC and unrelated loopback ports; capture
   traffic on the host (e.g. network namespace veth/tcpdump or host packet
   capture). Required observation: no traffic leaves except approved
   loopback-to-supervisor transport and the node's own P2P traffic outside the
   boundary.
4. Attempt navigation to an unapproved same-origin path, external origin
   (must show trusted confirmation with origin only), custom protocol and
   unapproved download MIME; confirm refusal and no fragment leakage.
5. Confirm an approved app read works through the proxy and that the browser
   resolves the contract hostname inside the namespace as intended.
6. Trigger revoke: confirm the browser process group terminates, IPC is closed
   and the dedicated profile is removed (or retained under `Retain`).
7. Force a setup failure (e.g. disable user namespaces or point at a missing
   supervisor): confirm launch refuses with an unavailable reason and no
   ordinary browser is started.

Record traces only after redacting credentials and payloads.

## Security guarantees and limitations

- Strong network confinement exists only when the managed runtime is active
  and its namespace/proxy setup succeeds. **Ordinary browser-only mode never
  provides OS-level network confinement.** Browser CSP and response policy are
  not a network boundary.
- Even managed mode does not prevent information transfer through explicitly
  approved contract operations (P2P reads/writes or future broker calls); a
  permitted operation is a disclosure capability.
- A malicious process controlling the user's browser, clipboard or OS is
  outside the browser-only guarantee; a trusted OS, browser, Freenet binary
  and local user profile are assumed.
- Browser flags and preference files are defense-in-depth only and need
  per-engine verification; the supervisor/proxy must enforce the rendered
  config, and its absence means managed mode must stay unavailable.
- The node-level `managed-status` view reports availability and honest
  unconfined/ordinary state, not a running confined session; no status claim
  should be read as proof that a browser is currently confined.
