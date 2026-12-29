# Contract origins (`<id>.localhost`)

Local, non-hosted nodes serve each web contract as a top-level document on its
own browser origin:

```text
http://<base32(contract-instance-id)>.localhost:<node-port>/
```

No DNS or `/etc/hosts` setup is needed (`*.localhost` resolves to loopback by
RFC 6761), and the browser's own same-origin policy isolates contracts:
localStorage, IndexedDB and service workers are per contract, and there is no
sandboxed iframe or shell page in the way.

The hostname label is the 32-byte `ContractInstanceId` encoded as lowercase
RFC 4648 base32 without padding (52 characters), because DNS hostnames are
case-insensitive while the base58 contract key is not.

## What the node does

- `server/contract_origins.rs` recognises the host before route matching and
  rewrites clean paths (`/`, `/page2.html`, `/assets/app.js`, ...) into the
  contract's web space (`/v1/contract/web/<base58-key>/...`). A path that
  still carries `/v{1,2}/contract/web/<own-key>/...` is redirected to the
  clean path (or rewritten for subresources). A top-level navigation to a
  legacy node-origin link (`127.0.0.1`, `localhost`, `freenet.localhost`,
  `[::1]`) at `/v{1,2}/contract/web/<key>/...` is redirected to that
  contract's own origin.
- The HTML document is served directly by
  `path_handlers::serve_contract_origin_document`: no shell, no iframe, no
  WebSocket/navigation/geolocation shims. The page gets
  `window.__FREENET_AUTH_TOKEN__` (a contract-scoped token) and a CSP allowing
  only its own origin (`http` and `ws`) plus inline/eval/blob/data.
- The client API WebSocket stays at `/v1/contract/command` (and `/v2/...`) on
  the contract host. Its identity is bound from the `Host` header, and the
  upgrade is accepted only when the `Origin` header is exactly that same
  contract origin. Other node routes (`/permission/`, dashboard, hosted
  endpoints, other `/v1` paths) are not reachable on a contract host.
- Assets are same-origin: no `Access-Control-Allow-Origin: *` and no `sandbox`
  CSP directive.

## Security constraints

- **Local nodes only, for now.** Contract origins are enabled only when hosted
  mode is off (`server.rs`). Hosted mode still uses the shell + per-user token
  model until per-origin identity is designed for it.
- **Loopback peer only.** A contract-origin request must come from a loopback
  TCP peer with no proxy forwarding headers (`Forwarded`, `X-Real-IP`,
  `X-Forwarded-*`). The hostname itself resolves only to loopback.
- **Exact same-origin WebSocket.** On a contract host, `Origin: null` or a
  loopback origin on another host/port (for example a local dev server) is
  refused; only the contract's own `http://<host>:<port>` origin is accepted.
- Contract-origin pages cannot reach node-wide APIs or another contract:
  paths are confined to the host's contract, and cross-contract
  `/v{1,2}/contract/web/<other>/` navigations are redirected to the target
  contract's own origin (`http://<base32(other)>.localhost:<port>/...`). A
  user-clicked link on another contract host auto-resolves through a
  single-use `/__freenet/resolve/<ticket>` hop, so a stale or foreign host label
  in front of a contract path still lands in the target app without a manual
  confirmation click.
- A cross-site top-level document navigation (for example clicking an app link
  on the node dashboard and following its redirect) first lands on a
  script-free node confirmation page; clicking its link reloads the same URL
  as a same-origin navigation. Cross-site subresources and `same-site` requests
  are refused.

## Strict mode (pilot flag)

`FREENET_STRICT_CONTRACT_ORIGINS=1` (also `true`/`yes`, case-insensitive;
`0`/`false`/unset/anything else off) is read from the node process environment
per call; there is no CLI/config flag. It applies to contract-origin hosts
only, and enables:

- **Strict response policy (RFC §3):** a single strict CSP
  (`default-src 'none'`, `script-src 'self'`, `base-uri 'none'`,
  `form-action 'none'`, `frame-ancestors 'none'`, `worker-src 'none'`, …),
  default-deny `Permissions-Policy`, COOP/CORP, `nosniff`, `X-Frame-Options:
  DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, stripping
  of bundle `Set-Cookie`/`Location`/CORS headers, and `Content-Disposition:
  attachment` for unknown/unsafe content types. The ambient
  `window.__FREENET_AUTH_TOKEN__` injection is omitted. Inline/eval/blob/data/
  workers/Wasm-compilation apps break until updated.
- **WebSocket auth bootstrap and operation authorization (RFC §4–§6):**
  contract-origin WebSockets must send a JSON auth frame with a single-use
  30-second ticket (minted by the loopback-only native endpoint
  `POST /v1/contract-security/tickets` for a verified bundle revision and its
  manifest), then receive a `ready` frame; the session lasts 15 minutes
  absolute / 5 minutes idle, and each decoded browser command is classified and
  checked against the session's scopes before dispatch. Pre-auth commands are
  rejected (close 1008). See [contract-origin-security.md](contract-origin-security.md)
  for the exact protocol, limits, and caveats.

With the flag off (default), contract-origin responses and WebSockets keep the
legacy CSP, ambient auth token, and Host-header-bound identity; routing and
admission limits still apply. Turning the flag off does not revoke remembered
grants (the persistent grant file is still loaded on local nodes); restarting
the node only invalidates in-memory tickets/sessions. Revoke in the Permission
Center before rollback if grants must be dropped.

Other implemented strict-mode components:

- Bundle manifest `freenet-manifest.json` (version 1, 16 KiB/32 entries,
  absent = public rendering only, malformed disables privileged launch):
  see [contract-origin-manifest.md](contract-origin-manifest.md).
- Persistent grants at `<secrets_dir>/contract_origin_grants.json` (versioned
  JSON, atomic 0600 writes, per-app epochs, reloaded on restart, invalidated on
  verified bundle revision change/rollback): see
  [contract-origin-security.md](contract-origin-security.md).
- Node-authored Permission Center at `/permission/contract-origins` on the node
  origin: per-app revision/manifest/session/grant display, revoke app/all
  (`POST /permission/contract-origins/revoke`, CSRF nonce + node Origin), and
  “Erase app browser data” (`POST /permission/contract-origins/clear-data`)
  which revokes first then offers an explicit single-use form to
  `POST /__freenet/reset` on the contract origin returning
  `Clear-Site-Data: "storage", "cache"` (no wildcard/cookies; cleanup is
  pending/manual, a response cannot prove deletion). Native
  `POST /v1/contract-security/revoke` revokes a single app without clearing
  browser data. Managed browser availability is shown on the Permission Center
  and `GET /v1/contract-security/managed-status` (native loopback/no-Origin
  gate).
- Optional external fetch broker is implemented but constructed **disabled with
  an empty endpoint registry** in `server.rs`; no real endpoints/config wiring
  exists yet: see [external-fetch-broker.md](external-fetch-broker.md).
- Managed browser mode is a partial Linux pilot module (availability probe,
  launch plan/profile cleanup, status UI); the privileged supervisor/proxy
  helper and launcher wiring are not implemented, and ordinary browser mode has
  no OS-level network confinement: see [managed-browser.md](managed-browser.md)
  and [`contract-origin-security-progress.md`](contract-origin-security-progress.md)
  for the current implementation/test status.

## Known limitations (follow-ups)

- Permission prompts (delegate `RequestUserInput`) and notification consent
  are still rendered by the shell on the node origin; a contract-origin page
  has no shell overlay yet.
- Hosted mode and custom domains continue to use the shell/iframe path and are
  not covered by strict mode (hosted nodes refuse the contract-security routes
  and do not install the contract-origin router).
- Contract-authored absolute links carrying `/v1/contract/web/<key>/` work on
  their own origin, but aliases and `freenet open` are not yet pointed at
  contract-origin URLs.
- Additional strict-mode gaps: no interactive approval/ticket prompt and
  ticket issuance uses manifest scopes directly (no node-policy/user-grant
  intersection); no execution-boundary permit check outside the WebSocket gate;
  no trusted-open gate before cold fetch for unknown contracts and the
  new-cold-key rate limit is not wired; reset token revision digest is not
  verified at consumption; no quarantine UI; no broker endpoints or managed
  browser supervisor. The external browser SDK still needs migration to the
  strict auth/ready handshake. See [contract-origin-security.md](contract-origin-security.md)
  §10 for the full list.
