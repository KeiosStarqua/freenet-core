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
  refused; only the contract's own `http(s)://<host>:<port>` is accepted.
- Contract-origin pages cannot reach node-wide APIs or another contract:
  paths are confined to the host's contract, and cross-contract
  `/v{1,2}/contract/web/<other>/` navigations are redirected to the target
  contract's own origin (`http://<base32(other)>.localhost:<port>/...`).

## Strict response policy (pilot flag)

`FREENET_STRICT_CONTRACT_ORIGINS=1` (also `true`/`yes`) enables the RFC §3
response policy for contract-origin documents and assets: a single strict CSP
(`default-src 'none'`, `script-src 'self'`, `base-uri 'none'`,
`form-action 'none'`, `frame-ancestors 'none'`, `worker-src 'none'`, …),
default-deny `Permissions-Policy`, COOP/CORP, `nosniff`, `X-Frame-Options:
DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. Unknown
binary content types are served as attachments, and the ambient
`window.__FREENET_AUTH_TOKEN__` injection is omitted. Default (flag off) keeps
the previous CSP and token behavior. See
`freenet-contract-origin-security.md` for the full spec.

`server/contract_security/` holds the PR3 security core (typed operations,
manifest parsing, single-use tickets, sessions, grants/epochs and rate
limiters) with unit tests; it is not yet wired to the WebSocket/launcher flow.

## Known limitations (follow-ups)

- Permission prompts (delegate `RequestUserInput`) and notification consent
  are still rendered by the shell on the node origin; a contract-origin page
  has no shell overlay yet.
- Hosted mode and custom domains continue to use the shell/iframe path.
- Contract-authored absolute links carrying `/v1/contract/web/<key>/` work on
  their own origin, but aliases and `freenet open` are not yet pointed at
  contract-origin URLs.
