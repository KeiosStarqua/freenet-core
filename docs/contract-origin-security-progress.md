# Contract Origin Security RFC — implementation tracker

Source RFC: `/home/keios/Downloads/freenet-contract-origin-security.md`
Baseline: `0993e207d` (wave 1), current HEAD `db373b3ef`.
Last updated: 2026-12-28 (wave 2 start)

Status legend: DONE / PARTIAL / MISSING / VERIFIED (CI evidence).

## Honest current state

- PR1 routing/validation: implemented in `server/contract_origins.rs` + `server.rs` port wiring; unit tests added; compiles/clippy-clean in CI run 52241198729 (clippy all targets/features) and cross-compile x86_64/aarch64 musl (run 52241198781); unit tests NOT executed on main push.
- PR2 strict response policy: implemented behind `FREENET_STRICT_CONTRACT_ORIGINS` in `client_api.rs` / `path_handlers.rs`; Playwright strict tests written, not executed yet.
- PR3 foundation module: `server/contract_security/` added with types, classification, manifest parser, tickets, sessions, grants, limiter + 30 unit tests; **not wired to runtime** at wave 1 end.
- PR4/PR5/PR6: not implemented at wave 1 end.

## RFC requirement matrix

| ID | Requirement | Status | Files | Runtime wired? | Tests | Evidence / remaining |
|---|---|---|---|---|---|---|
| R-PR1-1 | Canonical Host/authority/port/path validation | DONE | `server/contract_origins.rs`, `server.rs` | yes | unit tests | clippy+musl build green; tests not executed on main push |
| R-PR1-2 | Default-deny routing, reserved namespaces, legacy redirects, 405/426 | DONE | `server/contract_origins.rs` | yes | unit tests | same |
| R-PR1-3 | Fetch Metadata document navigation policy, inert denial | DONE | `server/contract_origins.rs` | yes | unit tests | same |
| R-PR1-4 | Bounded admission/rate limits + pending upgrade caps | DONE | `server/contract_origins.rs` | yes | unit tests | same |
| R-PR1-5 | Cold-fetch coalescing/cancellation/new-key cap | PARTIAL | `contract_origins.rs`, `contract_security/limiter.rs` | limiter not wired to cache fetch | unit tests for limiter only | wire `RateLimiter::check_new_cold_key` into path_handlers fetch path |
| R-PR2-1 | Single strict CSP + headers for HTML/assets/errors | DONE | `client_api.rs`, `path_handlers.rs` | yes behind env flag | unit + Playwright (not run) | strict mode breaks inline/eval workers; documented |
| R-PR2-2 | Strip bundle headers/CORS, attachment unknown types | DONE | `client_api.rs` | yes behind flag | unit | — |
| R-PR2-3 | Remove ambient `__FREENET_AUTH_TOKEN__` in strict mode | DONE | `path_handlers.rs`, `client_api.rs` | yes behind flag | unit + Playwright (not run) | SDK outside repo still needs update |
| R-PR3-1 | Capability domain types/classification/manifest/grants/limiter | DONE | `server/contract_security/` | not wired | 30 unit tests (not executed on main) | wire to WS/launcher/runtime |
| R-PR3-2 | WebSocket AwaitAuth, one-time ticket, Origin binding, expiry/revoke | MISSING | `client_events/websocket.rs` | no | — | wave 2 agent |
| R-PR3-3 | Trusted launcher/approval + ticket issuance (no HTTP unauth approval) | MISSING | new route module / CLI | no | — | wave 2 agent |
| R-PR3-4 | Operation authorization before runtime dispatch (all ClientRequest variants) | MISSING | `websocket.rs`, `client_events.rs`, runtime | no | — | wave 2 agent |
| R-PR3-5 | Bundle digest/revision + manifest read from verified bundle | MISSING | `path_handlers.rs`, `contract_security/revision.rs` | no | — | wave 2 agent |
| R-PR3-6 | Persistent grants bound to verified revision/epoch, restart reload | MISSING | `contract_security/grants.rs` + storage | no | — | wave 2/3 |
| R-PR3-7 | Revision invalidation, rollback, quarantine, reset/erase | MISSING | runtime/path_handlers/routes | no | — | wave 2/3 |
| R-PR3-8 | SDK / browser page handshake update, reconnect, no URL creds | MISSING | client assets / external SDK | no | — | wave 2 agent (browser side) |
| R-PR4-1 | Permission Center node-owned UI + list/revoke/session control | PARTIAL existing `/permission/apps` for native grants only | `client_api/app_grants.rs`, `permission_prompts.rs` | n/a | existing tests | wave 3 |
| R-PR4-2 | App identity/revision display, scope prompts, revoke-all, active session kill | MISSING | new routes/UI | no | — | wave 3 |
| R-PR4-3 | Storage clear (`Clear-Site-Data`), cleanup/erase, quarantine UX | MISSING | contract-origin route + UI | no | — | wave 3 |
| R-PR5-1 | External fetch broker (registry, typed ops, SSRF policy, limits) | MISSING | new module | no | — | wave 4 |
| R-PR5-2 | Broker grant/revocation/audit + SDK/tests | MISSING | new module/UI | no | — | wave 4 |
| R-PR6-1 | Managed Linux browser sandbox (netns, profile, IPC, fail-closed) | MISSING | new module/scripts | no | — | wave 5 |
| R-PR6-2 | Managed mode UI/status/docs/tests | MISSING | UI/docs | no | — | wave 5 |
| R-TEST-1 | All 18 RFC acceptance tests executed (R/B/W/U/E/M/C) | MISSING | Playwright/Rust tests | — | partial specs written | run via PR/workflow, not main-push skip |
| R-DOC-1 | Docs: config, strict mode, permissions, broker, managed mode, migration | PARTIAL | `docs/contract-origins.md` | — | — | expand in final wave |

## RFC acceptance test map (R01-R05, B01-B04, W01-W04, U01-U02, E01, M01, C01)

- R01-R03: Rust unit tests in `contract_origins.rs` (written, not yet run in CI).
- R04-R05: partial (Playwright R04 + limiter unit tests).
- B01-B04: Playwright specs in `contract-origin.spec.ts` (written, strict gated, not run).
- W01-W04: not implemented (W01 basics only).
- U01-U02: not implemented.
- E01: not implemented.
- M01: not implemented.
- C01: existing legacy tests plus new strict/legacy checks pending.

## Next actions (wave 2, in flight)

1. Runtime WS auth + operation authorization wiring (agent W2-A).
2. Revision registry + manifest read from verified bundle (agent W2-C).
3. Launcher/ticket + Permission Center routes/UI (agent W2-D).
4. External fetch broker module (agent W4).
5. Managed Linux browser sandbox module (agent W5).
6. Playwright + integration acceptance tests (agent W2-E).
7. Lead integrates `server.rs` extensions, wires revision registry into WS/launcher, pushes to fork main, monitors CI, then updates this tracker.
