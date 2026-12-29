# Contract-origin security model

This document describes the contract-origin security work implemented from
`freenet-contract-origin-security.md` (RFC v1). It covers what is wired and
verified in this tree, and what remains a limitation. Related documents:

- [`contract-origins.md`](contract-origins.md) — host routing and legacy behavior
- [`contract-origin-manifest.md`](contract-origin-manifest.md) — `freenet-manifest.json`
- [`external-fetch-broker.md`](external-fetch-broker.md) — optional external fetch broker
- [`managed-browser.md`](managed-browser.md) — Linux managed-browser pilot
- [`contract-origin-security-progress.md`](contract-origin-security-progress.md) — implementation tracker and test status

Status vocabulary: **implemented** means the code path is wired in the node;
**verified** refers only to tests that have actually run (see the progress
tracker for current CI/test status). This tree has unit tests for most of the
items below, including Playwright specs for strict-mode HTTP/WS behavior, but
the tracker records which suites have not yet been executed on main.

## 1. Trust model and scope

- Local, non-hosted nodes only. Hosted mode does not install the contract-origin
  router (`server.rs` skips `contract_origins::wrap_router_with_expected_port`
  when `hosted_mode` is true). Hosted mode and custom domains continue to use
  the shell/iframe model. All `/v1/contract-security/*` and
  `/permission/contract-origins*` routes also refuse hosted mode.
- Treat every contract (scripts, manifest, icons, updates, browser storage) as
  untrusted. A contract page is confined to its own origin by the browser's
  same-origin policy, by host-based routing, and (when strict mode is enabled)
  by a restrictive CSP/response policy and a node-side capability check.
- Assume a trusted OS, browser, Freenet binary, and local user profile. A local
  program can forge HTTP headers and connect to loopback. A process that
  controls the user's browser, clipboard, or OS is outside the browser-only
  guarantee. A malicious process listening on the node's port while the node is
  offline can impersonate an HTTP origin. Browser-only mode is **not** OS-level
  network confinement; managed browser mode is the intended boundary for that
  (currently a partial Linux pilot, see §9).
- The node never promises anonymity to remote endpoints. A permitted broker
  call (or any P2P write) discloses data to the destination, which sees the
  node's public IP.

## 2. Strict mode flag

`FREENET_STRICT_CONTRACT_ORIGINS=1|true|yes` (case-insensitive, surrounding
whitespace ignored; anything else, including `on`/`2`/empty/unset, is off)
enables strict mode. It is read from the process environment per call
(`strict_contract_origins()` in `server/client_api.rs`); there is no CLI flag,
config file field, or HTTP setting. Set it in the node process environment and
restart the node.

When on, it changes two things for **contract-origin hosts only**:

1. RFC §3 response policy for contract documents/assets returned by the
   contract-origin handlers (see §3).
2. RFC §5 WebSocket bootstrap and operation authorization for contract-origin
   WebSockets (see §4–§6). The ambient `window.__FREENET_AUTH_TOKEN__`
   injection is omitted.

Node-origin connections (the node UI, native clients such as `fdev`, app-grant
connections) are unaffected: `prepare_strict_origin_runtime` returns `None`
when there is no contract-origin host.

With the flag off (default), routing/validation/limits (§7) remain active, but
contract-origin pages and WebSockets use the legacy behavior: the legacy CSP
(inline/eval/blob/data allowed), `window.__FREENET_AUTH_TOKEN__` injection, and
Host-header-bound WebSocket identity.

Turning the flag off does **not** revoke remembered grants or rewrite the
persistent grant file. Restarting the node invalidates in-memory tickets and
sessions; persistent grants remain on disk and are loaded again on startup.
To remove remembered grants before rolling back, revoke them in the Permission
Center (§8) or via `POST /v1/contract-security/revoke` before disabling the
flag. Do not assume a flag flip is a revocation or a migration.

## 3. Strict response policy (RFC §3)

Implemented in `server/client_api.rs` (`apply_strict_contract_origin_policy`)
and applied to contract-origin HTML documents, assets, and error responses
produced by the contract-origin handlers.

Headers emitted:

- `Content-Security-Policy`:
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; media-src 'self'; connect-src 'self' ws://<validated-host>:<validated-port>; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; frame-ancestors 'none'; worker-src 'none'`
  The host/port are rebuilt from the validated contract id and Host (falling
  back to port 80), never copied from an arbitrary header.
- `Permissions-Policy: camera=(), microphone=(), geolocation=(), display-capture=(), usb=(), serial=(), hid=(), bluetooth=(), payment=()`
- `Cross-Origin-Opener-Policy: same-origin`
- `Cross-Origin-Resource-Policy: same-origin`
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cache-Control: no-store`
- Unknown/unsafe content types get `Content-Disposition: attachment`. Existing
  `Set-Cookie`, `Location`, `Content-Disposition`, `CSP-Report-Only`, and
  `Access-Control-*` headers from the response are stripped.

Compatibility consequences (intentional, not bugs): no `'unsafe-inline'`,
`'unsafe-eval'`, `blob:`, `data:`, or `'wasm-unsafe-eval'`; `worker-src 'none'`
blocks workers and service workers. Apps using inline bootstraps/styles,
`eval`/`new Function`, blob/data URLs, workers, or Wasm compilation break until
the bundle moves to external versioned scripts and a Wasm-compatible policy is
designed. No inline-hash allowlist or Wasm profile is implemented.

Limitations: a browser may not support a `Permissions-Policy` directive, and a
document policy cannot reliably stop every navigation, WebRTC connection, or
download. Browser permissions are never granted by the server from a manifest
`browser.microphone` entry — the strict policy always denies microphone/camera.
The route-level middleware rejections (bad Host/port/path, 405/426/429, inert
Fetch-Metadata denial) have their own minimal headers rather than the full
strict policy; the inert denial page is node-authored, script-free HTML with
`default-src 'none'; frame-ancestors 'none'` etc.

## 4. Origin validation, routing, and default-deny

Implementation: `server/contract_origins.rs`, wired in `server.rs` with
`wrap_router_with_expected_port(router, contract_origin_port)` (the actual
bound listener port; omitted Host port means 80).

Request admission before routing/rewrite/backend work:

1. Exactly one `Host` header. Contract hosts must be exactly one lowercase
   52-character RFC 4648 unpadded base32 label + `.localhost` (`<base32>.localhost[:port]`),
   canonical round-trip checked (rejects extra labels, trailing dot, escapes,
   bad padding bits, empty/zero/overflow/non-numeric port, userinfo, whitespace,
   control chars). Case is normalized before checking. If an expected port is
   pinned and differs from the Host effective port, reject 400. A Host ending
   in `.localhost` that is not a valid contract host is rejected 400 rather
   than falling through to the node router.
2. If an absolute-form request target has an authority, it must parse to the
   same contract and port as Host; scheme must be absent or `http`.
3. Loopback TCP peer (`ConnectInfo`) only, and no `Forwarded`, `X-Real-IP`, or
   `X-Forwarded-*` headers; otherwise 403.
4. Path is validated once: origin-form, no `\` or NUL, no malformed percent
   escapes, no encoded NUL/control/`/`/`\`/`.`, no repeated `//`, no `.`/`..`
   segments. Query is kept for the rewrite but never used for authorization.
5. Per-contract and global token-bucket admission (see §7); saturation returns
   429 with `Retry-After: >=1` and `Cache-Control: no-store`.

Routing on a contract host (default deny):

- `GET`/`HEAD` assets and documents are rewritten into
  `/v1/contract/web/<own-key>/...` and served directly by the contract-origin
  handlers. Other methods on those paths return 405 with `Allow: GET, HEAD`.
- `/v1/contract/command` and `/v2/contract/command`: only `GET` with a
  WebSocket upgrade (otherwise 405/426), with pending-upgrade caps. All other
  `/v1/*` and `/v2/*` paths on a contract host return 404 (no redirect to
  admin/dashboard/hosted routes).
- A legacy `/v{1,2}/contract/web/<own-key>/...` path on the contract host is
  rewritten to the clean path, or 308-redirected for top-level document
  navigation (`Sec-Fetch-Dest: document`).
- A `/v{1,2}/contract/web/<other-key>/...` on a contract host: top-level `GET`
  document navigation gets a 302 redirect to the other contract's own origin;
  resource loads (and non-document/non-GET requests) return 404. No cross-origin
  resource redirect is allowed. When the navigation is a user-clicked
  same-origin link (`Sec-Fetch-Site: same-origin`, `Sec-Fetch-User: ?1`), the
  redirect goes through a single-use, 30-second `/__freenet/resolve/<ticket>`
  hop on the target contract's origin that redirects same-origin to the clean
  target (sensitive query params stripped), so the cross-site redirect does not
  land on the inert confirmation page. Non-gesture navigations keep the plain
  redirect and its confirmation page.
- Fetch Metadata defense in depth: `Sec-Fetch-Site` other than `same-origin` or
  `none` is normally refused with the inert node-authored 403 denial page
  (`same-site` included; missing metadata is allowed for non-browser clients but
  confers no privilege). Cross-site top-level `GET`/`HEAD` document navigation
  instead gets an inert node-authored confirmation page whose same-URL link
  reloads as a `same-origin` navigation; no app code runs until the user clicks
  it. This keeps dashboard/legacy links and node-origin redirects working.
- Legacy node-origin links on loopback hosts (`localhost`, `127.0.0.1`,
  `freenet.localhost`, `[::1]`) to `/v{1,2}/contract/web/<key>/...` are
  302-redirected to the contract's own origin only for top-level `GET`
  document navigation; other requests pass through to the node router.
- Reserved `/__freenet/reset` on a contract origin is handled before Fetch
  Metadata and before any bundle rewrite/fetch (§8).

Limitations: strict mode does not add the RFC §2 "unknown contract requires a
trusted open before a network miss" gate. A direct GET/HEAD for an unknown
contract still enters the normal cache/fetch path and can start a cold fetch.
Cold-fetch coalescing/cancellation and the new-cold-key cap
(`RateLimiter::check_new_cold_key`, 10/min) exist in code/tests but are **not**
wired into `path_handlers` fetch admission. The origin limiter tracks up to
4096 contracts (evicts an LRU batch when full); it applies to contract-origin
requests only.

## 5. Capability engine and scopes

Implementation: `server/contract_security/` (`types.rs`, `classification.rs`,
`manifest.rs`, `sessions.rs`, `grants.rs`, `limiter.rs`) and its use in
`client_events/websocket.rs`.

- Every decoded browser `ClientRequest` is classified before dispatch.
  `ContractOp`: `Put` → `Update` (plus `Subscribe` if `subscribe`), `Update` →
  `Update`, `Get` → `Read` (plus `Subscribe` if `subscribe`), `Subscribe`/
  `Unsubscribe` → `Subscribe`. `DelegateOp::ApplicationMessages` →
  `Invoke(delegate, method-hash)`; delegate register/unregister, node queries,
  `Authenticate`, stream chunks (before reassembly), and unknown variants are
  rejected fail-closed. `Disconnect`/`Close` classify to an empty batch.
  `method-hash` is `SHA-256("delegate.invoke\0" || key || messages...)` because
  the current browser wire protocol carries no method name; invocations to the
  same delegate with different payloads hash differently, so a delegate scope
  comparison is per-payload only at permit creation, while session scope checks
  compare only the delegate target (`delegate.invoke` on delegate id).
- A session is bound to a `Principal` (local profile `local`, app contract id,
  verified bundle revision digest, validated origin, grant epoch). Authorization
  prechecks the whole batch before any side effect, checks session state,
  absolute expiry (15 min), idle timeout (5 min), epoch equality, storage
  namespace ownership (server-derived `<profile>/<app>/...` prefix), and that
  the session's scope set contains the exact `(scope, target)` grant.
- Required scope per operation:
  - `Read(target)` → `contract.read` on target contract id
  - `Subscribe(target)` → `contract.subscribe` on target contract id
  - `Update(target)` → `contract.update` on target contract id
  - `Invoke(delegate, _)` → `delegate.invoke` on delegate key bytes (base58)
  - `Storage(verb, ns)` → `storage.read`/`storage.write` on the app's own
    target, plus namespace ownership check
  - `ExternalGet(endpoint)` → `external.get` on
    `SHA-256("external.get\0" || endpoint)`
- Denials returned to a contract are generic (`permission denied`,
  `authentication required`, `rate limited`, `malformed request`); detailed
  reasons stay internal for logs. Denial does not reveal whether a private
  target exists.
- Permits bind session, principal, operation, scope, target, expiry, and grant
  epoch. The WebSocket gate consumes the authorization result before dispatch.
  There is **no** execution-boundary `Permit` check in the runtime/executor
  (`process_client_request` gates all strict-session requests before forwarding
  to the node, but the code comments note that an execution-boundary backup is
  not implemented).

Manifest parsing and effective-scope intersection are documented in
[`contract-origin-manifest.md`](contract-origin-manifest.md). The engine has
`effective_scopes(manifest, node_policy, user_grants, session_scopes)` and
`GrantStore::check_grant`, but the current launcher/ticket path issues session
scopes directly from `manifest.scope_set()`; no node policy list or interactive
user approval is wired into ticket issuance. See §6 and the limitations below.

## 6. WebSocket bootstrap and tickets (strict mode)

Flow (contract-origin host + strict flag on):

1. A trusted local caller requests a ticket from the node's own origin:
   `POST /v1/contract-security/tickets` with
   `Content-Type: application/json` and body `{"app":"<canonical-base58-contract-id>"}`.
   Gates: non-hosted node, loopback TCP peer, loopback `Host`
   (`localhost`, `127.0.0.1`, `[::1]`), no forwarding headers, no `Origin`
   header, no `Sec-Fetch-*` header, body <= 4096 bytes. Requires a verified
   bundle revision and manifest in the shared `RevisionRegistry`:
   missing revision/manifest → 404; `ParsedManifest::Absent` → 403 "public
   rendering only"; malformed → 403 with diagnostic. Success returns
   `{ "ticket": "<base64url>", "expires_in_secs": 30, "app": "<base58>",
   "revision": "<hex digest>" }` with `Cache-Control: no-store`.
   **Current caveat:** this endpoint performs no interactive user confirmation
   and no grant intersection. Any local process that can reach loopback without
   browser headers can obtain a ticket containing the manifest's requested
   scopes. Treat it as the pilot's trusted-launcher primitive, not as a
   complete consent UI. The route is served on local nodes even when strict
   mode is off, but tickets are only consumed by strict-mode sockets.
2. The page opens a WebSocket to `ws://<contract-host>:<port>/v1/contract/command`
   or `/v2/contract/command`. At upgrade, contract-origin requests must carry
   exactly one `Origin` that parses to a valid origin and matches the contract
   host; missing/multiple/invalid/mismatched Origin is refused (403) at the
   middleware/upgrade gate. The ticket binds the exact origin (including port)
   issued from the loopback `Host` port, so a port mismatch also fails ticket
   exchange. Pending-upgrade caps are reserved before upgrade and released if
   auth fails.
3. After upgrade the socket is unauthenticated (AwaitAuth equivalent) and has
   zero runtime permissions. It must send one JSON text auth frame within 5
   seconds. Ping/pong frames are ignored while waiting; any other frame before
   auth is rejected.

   ```json
   {"type":"auth","version":1,"ticket":"<one-time-base64url-value>"}
   ```

   Unknown fields are rejected (`deny_unknown_fields`). Ticket errors:
   oversized frame (>2048 bytes) → close 1009; malformed JSON or version != 1
   → close 1002; non-auth frame/binary/pre-auth command → close 1008; no
   valid frame within 5 s → close 1008 `authentication timeout`. Expired,
   replayed, unknown, wrong-audience, wrong-origin, wrong-revision, stale-epoch
   or wrong-app tickets → close 1008 `authentication failed`. Only one caller
   can consume a ticket (atomic compare/consume). Details are logged at debug
   without the ticket.
4. On success the node sends:

   ```json
   {"type":"ready","expires_in_seconds":899,"scopes":["contract.read:self"]}
   ```

   `scopes` are manifest operation strings with the target suffix stripped
   (e.g. `contract.read`) sorted and deduplicated; `expires_in_seconds` is the
   remaining absolute session lifetime. No reusable bearer credential is
   returned. A reconnect requires a fresh ticket.

Ticket/session constants: ticket 32 random bytes (base64url unpadded), TTL
30 s, only SHA-256 digest stored in memory, max 512 tickets (oldest evicted),
audience `freenet-contract-ws-v1`. Sessions: 15 min absolute lifetime, 5 min
idle timeout (heartbeats and ping/pong do not count as activity; authorized
non-empty command batches do), max 4 active sessions per app / 64 globally,
max 4 pending upgrades per app / 32 globally (10 s pending TTL). All tickets,
sessions, and pending slots are in memory and lost on restart.

While authenticated:

- A command/text frame `{...}` starting with `{` is passed to the external
  fetch broker (§8), never legacy-decoded. Other frames are decoded as the
  existing Flatbuffers/Native `ClientRequest` codecs; `StreamChunk`s are
  reassembled first. Authorization then classifies and prechecks the whole
  request before dispatch. Denied requests get a normal client error frame
  (`permission denied`); session-invalid reasons set close 1008 (sent
  asynchronously by the connection loop as `session invalid`). Command rate
  limit is 30/s with burst 60 per session; excess returns a `rate limited`
  error.
- Subscription events and external fetch responses re-check session validity
  before sending; an expired/idle/revoked session is closed with 1008 and no
  further event is delivered. Revocation removes the session record, so the
  next operation or event check closes the socket.
- On disconnect/error the session is closed and session-only grants are
  cleared.

Limits not wired: the 64 KiB authenticated control-message constant
(`MAX_AUTHENTICATED_CONTROL_MESSAGE_BYTES`) exists but is not enforced here;
the existing WebSocket `max_frame_size`/streaming limits apply. Fresh tickets
must be minted externally for every reconnect; there is no browser pairing UI
or ticket push channel.

### Native and legacy client compatibility

- Node-origin WebSockets (native `fdev`/CLI clients, node UI, app-grant
  connections) are not contract-origin sockets and are not affected by strict
  mode. Their existing auth/grant/Host rules still apply.
- In strict mode there is no fallback to legacy contract-origin auth. A legacy
  contract-origin client that expects Host-header identity or sends a command
  before the auth frame fails (close 1008 or timeout). The browser SDK outside
  this repo still uses `window.__FREENET_AUTH_TOKEN__` for non-strict mode and
  must be updated to speak the auth/ready JSON handshake for strict mode.
- In non-strict mode contract-origin WebSockets keep the legacy behavior:
  identity bound from Host, page token or ephemeral token, and the page gets
  `window.__FREENET_AUTH_TOKEN__`.

### Persistent grants, epochs, and revisions

- Path: `<secrets_dir>/contract_origin_grants.json` (constructed in
  `server.rs` and loaded with `GrantStore::load_or_default`). Format is a
  version-1 JSON document `{version, grants:[...], epochs:[...]}` with
  `deny_unknown_fields`; max 4 MiB; corrupt/oversized/unknown-version/duplicate
  keys/symlink or non-regular file causes the store to load as unavailable
  (warn logged, grant lookups/mutations refuse). Missing file loads an empty
  store bound to the path.
- Writes are atomic: temp file in the same directory created `create_new` with
  mode `0600` (Unix), `write_all`, `fsync`, then `rename`. If a save fails the
  store is marked unavailable so later grant lookups/mutations fail closed.
  Records are sorted deterministically. Session-only grants, tickets and
  sessions are never persisted. Mutations (remember/deny/revoke/bump epoch)
  trigger a best-effort save.
- Restart: in-memory tickets/sessions/pending tickets/session-only grants are
  lost; durable grant records and per-(profile, app) epochs reload. A record is
  keyed by profile, contract, verified bundle digest, operation, and canonical
  resource, with decision, timestamps, optional expiry and generation. Grants
  only apply to the exact matching verified bundle digest.
- Revisions: `RevisionRegistry` (in `revision.rs`, recorded by `path_handlers`
  after unpack/on demand) computes a stable blake3 digest over sorted,
  slash-normalized regular bundle files (symlinks skipped, cache sentinels
  `<contract-id>.hash` skipped) plus the manifest bytes under domain
  `freenet-contract-bundle-v1\0`. `server.rs` wires
  `revision::wire_revision_revocation`: any digest change (update or rollback)
  calls `security.revoke_app(local_profile, contract)`, which removes grant
  records, increments the app epoch, invalidates unused tickets and removes
  sessions. Existing sockets are not force-closed synchronously; their next
  operation or event fails with 1008. Rollback is treated as a new revision and
  never restores old approvals.
- **Current wiring limitation:** durable grants/epochs and revocation work, but
  there is no runtime approval UI/route that creates `Allow` records, and the
  ticket endpoint does not intersect remembered grants or a node policy with
  the manifest (session scopes = manifest scopes). `GrantStore::check_grant` /
  `effective_scopes` implement the intersection for callers/tests, not yet for
  ticket issuance. Consequently the persistent file currently records grants
  only if a caller uses the API directly, and revocation/epochs work through
  Permission Center/revoke/tests. Also, an unavailable grant store does not by
  itself block ticket issuance/session authorization because those paths do not
  query the store; only grant-record operations fail closed.

## 7. Rate limits and admission

- Contract-origin HTTP admission (`contract_origins.rs`, defaults): per
  contract burst 256 tokens, refill 128/s; global burst 2048, refill 1024/s;
  pending WebSocket upgrades 4 per contract / 32 global; 4096 tracked contracts
  with LRU-batch eviction of idle entries; 429 + `Retry-After`.
- Strict WS/session (`limiter.rs`, `sessions.rs`): command bucket 30/s burst
  60 per session (1024 buckets, idle eviction 5 min); sessions 4 per app / 64
  global; pending upgrades 4 per app / 32 global, 10 s TTL; unauth auth frame
  2048 bytes; ticket store 512.
- Defined but **not wired**: per-app concentrated cold-fetch cap (2 per app /
  8 global) and new-cold-key cap 10/min per profile. Existing path cache
  coalescing/limits remain as before.
- Audit/telemetry: no new metrics/audit pipeline was added for HTTP/WS denials;
  broker has its own in-memory audit ring (see broker doc). Logs avoid tickets
  and raw credentials.

## 8. Permission Center, revoke, and browser data reset

Routes are registered in `server/contract_security_routes.rs`, merged into the
node-origin local API router, and all refuse hosted mode (403).

- `GET /permission/contract-origins`: node-authored, script-free HTML (strict
  CSP `default-src 'none'`, no scripts, `form-action 'self'`, `no-store`,
  `X-Frame-Options: DENY`). Requires loopback peer + loopback Host + no
  forwarding headers; if `Origin` is present it must be `http://` + the request
  `Host` exactly. Shows node-wide pending ticket/remembered grant counts, and
  per recorded bundle: short revision digest, manifest state (valid with
  requested scopes/reasons, absent, or malformed diagnostic), active/pending
  session counts, grant epoch, remembered grants (operation/resource/generation),
  plus revoke forms. Escapes all dynamic values and sanitizes manifest display
  strings. Also renders a "Managed browser mode" panel from the fail-closed
  probe (`GET /v1/contract-security/managed-status`, native loopback/no-Origin
  gate) and a link from the home page.
- `POST /permission/contract-origins/revoke` (form-urlencoded, <= 4096 bytes):
  requires exact node `Origin`, CSRF nonce (single-use, 10 min TTL, max 256
  in-memory, minted at page render), and either `app=<base58>` or `all=yes`.
  Revokes grants/epoch (app or profile), invalidates unused tickets and removes
  sessions; reports counts and new epoch. It does not erase browser data and
  cannot recall already-committed/sent operations.
- `POST /permission/contract-origins/clear-data` (form): requires exact node
  `Origin` + CSRF nonce + `app`. Revokes the app first, mints a single-use reset
  token bound to the app, node origin and optional current revision digest, and
  returns a node-authored confirmation page (no scripts, CSP `form-action`
  limited to the exact contract origin) containing an explicit POST form to
  `http://<contract-host>/__freenet/reset`. The page states cleanup is
  pending/manual and nothing has been deleted yet; the node does not auto-submit
  it. This form is the only way the pages initiate a request to a contract
  origin.
- `POST /__freenet/reset` on the contract origin (reserved before Fetch Metadata
  and bundle routing): requires POST, form content type, body <= 2048 bytes,
  exactly one `Origin` equal to the node origin recorded at mint, and a valid
  token for this contract. Token: 32 random bytes base64url, 60 s TTL, only
  SHA-256 digest stored in memory, max 256, single-use (atomic consume). Success
  returns node-authored HTML with
  `Clear-Site-Data: "storage", "cache"` (never a wildcard, never cookies), plus
  strict headers/CSP. Expired/replayed → 410; bad binding/origin/format → 403;
  missing store → 503; body too large → 413. No app code runs for this route.
- `POST /v1/contract-security/revoke` (JSON, native gate as tickets, body
  `{"app":"<base58>"}`): revokes node access for the app; does not touch browser
  data.
- `POST /v1/contract-security/tickets`: see §6.

Caveats and limits:

- Clear-Site-Data is a request to the browser, not proof of deletion. A
  previously installed service worker or open hostile tab can interfere; the
  node cannot confirm deletion. The UI reports pending/manual action and tells
  the user to close tabs and use browser site-data settings if they need
  certainty. Browser-only mode cannot reliably stop an active capture track;
  managed mode would terminate the context (not wired yet).
- A fixed contract hostname shares storage across revisions; data can survive a
  code update/rollback until browser data is cleared or a fresh profile is used.
- The reset route consumes the token with `ResetTokenStore::consume`, which
  checks contract and node Origin but passes no revision; the revision digest
  recorded by `mint_with_revision` is therefore currently not verified at
  consumption. Treat revision binding of reset tokens as reserved/partial.
- There is no quarantine UI/API and no full scope-prompt/Allow flow in the
  Permission Center. Only revoke/revoke-all/clear-data and read-only display are
  implemented. Managed launch controls are not on the page.

## 9. External fetch broker and managed browser (summary)

- **External fetch broker** (`server/contract_security/external_fetch.rs`):
  typed `external.get` over strict authenticated WebSocket JSON text frames,
  registered endpoints only, SSRF/DNS vetting, limits, audit, revocation
  recheck. In `server.rs` it is currently constructed **disabled** with an
  **empty registry** (`ExternalFetchBroker::new(EndpointRegistry::new(), false)`),
  so every request returns `external.error` `unavailable`. There is no env/CLI
  config to register real endpoints yet. See
  [`external-fetch-broker.md`](external-fetch-broker.md).
- **Managed browser** (`server/contract_security/managed_browser.rs`): Linux
  pilot planning/lifecycle layer with fail-closed availability probe, network
  plan/proxy config renderer, hardened browser argv validation, per-app/revision
  profile guard, navigation/download/protocol classifiers, and fake-runtime
  launch/revoke tests. The privileged supervisor/proxy helper binary, node-side
  IPC wiring, and launcher/CLI integration are **not implemented**; no HTTP
  route starts a managed launch. Ordinary browser mode has no OS-level network
  confinement. `GET /v1/contract-security/managed-status` and the Permission
  Center panel report availability only. See
  [`managed-browser.md`](managed-browser.md).

## 10. What is verified vs limitations

Implemented with unit tests in this tree (execution status is tracked in
`contract-origin-security-progress.md`):

- Canonical contract-origin host/authority/port/path validation, default-deny
  routing, legacy redirects, Fetch Metadata inert denial, admission limiter.
- Strict response policy and ambient-token removal behind the env flag.
- Manifest parser (`freenet-manifest.json`), bundle digest/revision registry,
  manifest recording on unpack/serve.
- Ticket store/exchange, session store/lifetimes/caps, capability
  classification/authorization, grants/epochs/persistent atomic store, reset
  token store, revision-change revocation callback.
- Strict WebSocket auth frame/Ready handshake and pre-dispatch authorization
  wiring; external broker module and WS JSON integration; managed browser
  planning/lifecycle module and status route/panel.
- Permission Center routes/forms, ticket/revoke native routes, `/__freenet/reset`.

Known gaps/limitations (also tracked in `contract-origin-security-progress.md`):

- No execution-boundary `Permit` enforcement outside the WebSocket gate; only
  this protocol path is checked.
- No interactive approval/consent UI or ticket approval prompt; ticket endpoint
  mints manifest scopes directly; persistent `Allow` records have no runtime
  creation path and are not intersected at ticket issuance. No browser pairing
  UI; reconnect requires a new ticket from the local endpoint.
- Strict CSP breaks inline/eval/workers/Wasm apps; no inline hash allowlist or
  Wasm profile; unknown-contract strict cold-fetch gate and new-cold-key rate
  limit not wired; 64 KiB authenticated frame cap not wired.
- Reset token revision binding not verified at consumption; Clear-Site-Data
  cannot prove deletion and hostile workers/tabs can interfere.
- Quarantine flow and full revision/rollback UI are not exposed; no external
  broker endpoints/config or real endpoint UI; managed supervisor/proxy and
  launch wiring absent.
- Hosted mode/custom domains remain legacy shell/iframe; SDK outside this repo
  still needs strict-handshake migration; full 18 RFC acceptance tests have not
  all been executed/passed.

## 11. Upgrade, rollback, and troubleshooting

Upgrading to strict mode:

1. Update the browser app/SDK to the auth/ready JSON handshake (no
   `__FREENET_AUTH_TOKEN__`, external scripts/styles, no workers/eval/Wasm
   under the pilot CSP) and provide a `freenet-manifest.json` if privileged
   operations are needed.
2. Set `FREENET_STRICT_CONTRACT_ORIGINS=1` in the node process environment and
   restart. Visit the app so its bundle revision/manifest is recorded; obtain a
   ticket from the trusted launcher and verify read/update/revoke behavior.
3. Test with a scratch profile/browser profile; check the Permission Center and
   browser site-data settings.

Rollback:

1. Optionally revoke apps in `/permission/contract-origins` (or
   `POST /v1/contract-security/revoke`) first; remember the persistent file is
   not cleared automatically.
2. Unset `FREENET_STRICT_CONTRACT_ORIGINS` (or set it to `0`/`false`) and
   restart. This restores the legacy CSP, ambient auth token, and Host-bound
   contract-origin WebSocket behavior. It does not revoke remembered grants,
   erase browser data, or migrate the SDK back. In-memory sessions/tickets are
   lost by the restart itself.

Troubleshooting:

- Page is blank or scripts/styles/workers/Wasm fail under strict: legacy CSP
  allowed inline/eval/blob/data/workers/Wasm; strict does not. Check browser
  console CSP violations; move code to same-origin external assets.
- Contract-origin WebSocket closes 1008 `authentication required` /
  `authentication failed` / `authentication timeout`: strict mode is on; send
  `{"type":"auth","version":1,"ticket":"..."}` within 5 s using a freshly issued
  ticket for the exact contract origin/port (ticket TTL 30 s, single use). Check
  `Origin` matches the contract host and the ticket was minted with the same
  port; check ticket has not been used; check bundle revision did not change
  after minting.
- `POST /v1/contract-security/tickets` returns 403: manifest absent/malformed
  (“public rendering only”) or non-loopback/non-native request (Origin,
  Sec-Fetch-*, forwarding header, hosted node). 404: bundle revision/manifest
  not recorded yet (load the app once so it unpacks) or invalid app id. 503:
  security/revision state missing or ticket store/state unavailable.
- Permission Center returns 403 loopback/host/origin or 500 misconfigured
  HostedMode: access from loopback with a loopback `Host` and exact node
  `Origin`; hosted nodes refuse all these routes.
- Reset returns 403/410: token expired (60 s), already used, wrong
  contract/origin, or form missing Origin; re-run “Erase app browser data”.
  Browser data may persist with open tabs/service workers — close tabs and
  clear site data manually for certainty.
- `external.error` `unavailable`: broker is disabled or no broker is bound
  (current default). `permission_denied`: manifest has no `external.get` scope
  for that endpoint target or session revoked. `invalid_request`: unknown
  endpoint or invalid/missing/extra params.
- Node origin/native client unchanged: strict flag only affects contract-origin
  hosts.
