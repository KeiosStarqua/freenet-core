# External fetch broker (`external.get`)

Implementation: `crates/core/src/server/contract_security/external_fetch.rs`
with strict WebSocket integration in `crates/core/src/client_events/websocket.rs`
and construction in `crates/core/src/server.rs`.

## Current state (important)

- **Disabled by default and empty registry.** `server.rs` currently builds:

  ```rust
  Arc::new(ExternalFetchBroker::new(
      EndpointRegistry::new(),
      false,
  ))
  ```

  No real endpoints are registered anywhere in the tree. The
  `weather.current` endpoint in `external_fetch.rs` is a `#[cfg(test)]`
  fixture only. There is no environment variable, CLI flag, config file field,
  or HTTP registration route for endpoints yet. With the current server
  construction, every broker request returns
  `{"type":"external.error","error":"unavailable"}`.
- **Operator integration required.** To use the broker an operator/future
  config wiring must construct an `EndpointRegistry`, register `EndpointSpec`
  entries, and pass `ExternalFetchBroker::new(registry, true)` (or
  `with_resolver` with a controlled resolver) into the node in `server.rs`
  instead of the empty disabled instance. The registry's `register` validates
  each spec. Do not invent flags or endpoints that do not exist.
- **Integration surface:** only strict-mode, ticket-authenticated
  contract-origin WebSocket sessions get a broker handle. Non-strict/legacy
  sockets and native node-origin clients do not use this path. Any text frame
  whose trimmed content starts with `{` on a strict browser session is routed
  to the broker and never falls back to legacy `ClientRequest` decoding. Use
  binary Flatbuffers/Native frames for normal contract commands.
- **No SDK in this repo.** Apps talk the raw JSON text protocol below. No UI
  currently shows the destination, fields transmitted, or public-IP disclosure
  before a call; do not represent the broker as anonymity preserving.

## Endpoint registry model

`EndpointSpec`:

- `id: EndpointId` — non-empty, <= 64 bytes, `[A-Za-z0-9._-]`, no `*`/`?`.
- `host: String` — canonical lowercase DNS hostname, <= 253 bytes, at least two
  labels, labels 1..63 `[a-z0-9-]` not starting/ending with `-`, no IP literals
  (v4 or v6), no leading/trailing dot or `..`.
- `path: String` — starts with `/`, <= 256 bytes, no `//` or `.`/`..`
  segments; path segments use `[A-Za-z0-9._~-]`. Fixed path only.
- `params: ParamSchema` (`BTreeMap<String, ParamSpec>`) — at most 16 params;
  names <= 64 bytes `[A-Za-z0-9_-]`. Supported specs:
  - `String { min_len, max_len, pattern, allowed }` with `min_len <= max_len`,
    `max_len <= 4096`; patterns `AsciiAlnum`, `AsciiAlnumSpace`,
    `AsciiAlnumDashUnderscoreDot`, `LowercaseSlug`; optional `allowed` list
    (non-empty, each entry valid under pattern/no control chars).
  - `Integer { min, max }` (`min <= max`).
  - `Number { min, max }` (finite, `min <= max`).
  All declared params are required; unknown/extra params are rejected. Values
  are validated (no control chars; string length is Unicode scalar count) and
  serialized as query pairs on a GET URL; there is no request body.
- `response: ResponseSchema` — max depth 8; object fields <= 64 with valid
  names and exact key set required (no extra/missing fields); array `max_items`
  1..4096; string `max_len` 1..1 MiB; integer/number optional min/max; boolean;
  enum non-empty <= 256 values (no control chars, each <= 256 bytes).

Registry limits: max 64 endpoints, duplicate id rejected, registry full
rejected. The registry is immutable after construction in the current server
wiring.

URL construction: always `https://<host><path>` with validated params appended
as query pairs (`Url` library, then revalidated: scheme `https`, host equals
spec host, effective port 443, no userinfo, no fragment, path exactly spec
path, query keys subset of declared params and count <= declared params). Apps
never supply URLs, hosts, ports, headers, or credentials.

## Typed request and response JSON

Request (text frame, `deny_unknown_fields`):

```json
{
  "op": "external.get",
  "endpoint": "weather.current",
  "params": {"city": "Hanoi", "days": 2}
}
```

`params` defaults to `{}` if omitted (then only endpoints with no params
validate). `op` is only `external.get`. `endpoint` must be a valid endpoint id
and be registered; params are validated against the endpoint's schema.

Success response text frame:

```json
{
  "type": "external.response",
  "endpoint": "weather.current",
  "data": {"temperature_c": 21}
}
```

`data` is the JSON value parsed from the remote response after schema
validation (only typed data; remote headers, cookies, scripts, HTML, and raw
error pages are never forwarded). Envelope size is bounded to
`MAX_DECODED_BYTES + 4096`; exceeding it returns a `denied` error.

Error response text frame:

```json
{"type": "external.error", "error": "<category>"}
```

Categories (generic; no remote details):

| Category | Underlying errors |
|---|---|
| `unavailable` | broker disabled (`Disabled`) or no broker bound |
| `permission_denied` | scope/authorization denied (`PermissionDenied`), revoked (`Revoked`), session invalid |
| `rate_limited` | per-app rate limit (`RateLimited`) or concurrency (`Busy`) |
| `timeout` | total/connect deadline (`Timeout`) |
| `invalid_request` | malformed JSON (`InvalidRequest`), invalid endpoint id (`InvalidEndpoint`), unknown endpoint (`UnknownEndpoint`), invalid/missing/extra params (`InvalidParam`) |
| `denied` | DNS/IP policy, connect/transport failure, redirect, non-200 upstream status, content type, size, encoding/decompression, invalid JSON/depth/schema mismatch |

A missing/expired/revoked/session-invalid check sets close 1008 and may end
the socket without an error frame; other denials return an `external.error`
frame on the same socket. Malformed JSON in
a `{...}` text frame on a strict session is rejected as `invalid_request` and
does not fall through to legacy decoding.

## SSRF / network policy

- HTTPS only, port 443 only, one registry-pinned canonical hostname and fixed
  path. No redirects: `redirect::Policy::none()` and any 3xx is rejected
  (`Redirect`). `https_only(true)`. No proxy (`no_proxy`), no shared/cross-call
  connection reuse (`pool_max_idle_per_host(0)`), reqwest defaults otherwise
  (no client certs/cookies/userinfo/custom Host/inherited app headers).
- Resolver: `HostResolver` trait; production `SystemResolver` uses
  `tokio::net::lookup_host((host, 443))`. All returned IPv4/IPv6 addresses are
  vetted; if any is non-public or the list is empty, the entire answer is
  rejected (`DnsPolicy`) — no mixed public/non-public answers. Vetted addresses
  are pinned to port 443 and passed to reqwest `resolve_to_addrs(host, vetted)`
  so TLS retains the original hostname/SNI and certificate verification; a
  `RejectAllResolver` is also installed so any unplanned additional DNS lookup
  fails. DNS still uses the OS resolver; the guarantee is vetting + pinning +
  refusing later lookups, not a custom DNS transport.
- Public IPv4 check rejects: `0.0.0.0/8`, `10.0.0.0/8`, `127.0.0.0/8`,
  `>=224/4`, `100.64.0.0/10`, `169.254.0.0/16`, `172.16.0.0/12`,
  `192.168.0.0/16`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`,
  `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`.
- Public IPv6 check rejects IPv4-mapped (`::ffff:0:0/96`) and IPv4-compatible
  (`::/96`) forms outright, requires global unicast `2000::/3`, and rejects
  `2001::/32` Teredo, `2001:2::/48`, `2001:db8::/32`, `2001:10::/28` and
  `2001:20::/28` ORCHID, `2002::/16` 6to4, and `3fff::/20` documentation.
- Headers sent: `Accept: application/json`, `Accept-Encoding: gzip, deflate`
  (plus reqwest's standard defaults). Remote status must be exactly 200 and
  `Content-Type` essence must be `application/json` (parameters allowed).
  `Content-Encoding` accepts identity/missing, gzip/x-gzip, deflate only.
- Body limits: compressed bytes <= 256 KiB (also enforced against
  `Content-Length` when present and while streaming); decoded <= 1 MiB;
  decompression ratio <= 32x compressed size (bounded streaming decode for
  gzip/deflate); JSON nesting depth <= 32; parsed value must validate against
  the endpoint response schema.
- Timeouts: connect 3 s, total 10 s (including body read/decode).

## Concurrency, rate, audit, revocation

- Per-app budget (`FetchBudget`): at most 2 concurrent in-flight fetches and a
  token bucket of 10 requests/minute (capacity 10, refill 10/60 per second) per
  app contract id. Budget map capped at 1024 apps with idle eviction (5 min) /
  oldest eviction; idle entries are not centrally swept on a timer.
- Audit: in-memory `VecDeque` capped at 1024 records. Each record is only
  `{category, latency_bucket, bytes}` (latency buckets: <10 ms, <100 ms, <1 s,
  >=1 s; bytes = decoded response length on success, 0 on error). No endpoint
  id, params, URL, headers, body, or token is recorded. `audit_records()` is an
  accessor; records are not persisted, exported, or displayed yet.
- Authorization and revocation:
  - Before fetch: `Operation::ExternalGet(endpoint_id)` is authorized via
    `SecurityCore::authorize` (session alive, grant epoch current, session
    scope contains `external.get` on the endpoint's hashed target). This also
    updates session activity.
  - After receiving/decode: authorization is rechecked twice in
    `complete_fetch` — before parsing the typed response and again after
    parsing before returning it. Any denied/revoked session fails as `Revoked`
    (mapped to `permission_denied` in the WS error frame; if the session is
    invalid the WS layer also sets close 1008).
  - There is no push-based cancellation; an in-flight request is bounded by the
    10 s total timeout, and a revoked result is discarded rather than
    returned. A permitted endpoint still receives approved parameter data and
    sees the node's public IP; P2P writes can also disclose data. Browser CSP
    cannot force arbitrary page code to use only this broker for network I/O.
