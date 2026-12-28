# Contract Origin Security RFC — implementation tracker

Source RFC: `/home/keios/Downloads/freenet-contract-origin-security.md`
Baseline: `0993e207d` (wave 1), main HEAD `627e44d8c` (after wave 5/6/7 integration). Verification branch/PR: `test/security-ci` → PR #1 (runs full CI incl unit/integration + Playwright).
Last updated: 2026-12-28 (wave 5/6/7 integrated; PR #1 full CI running)

Status legend: DONE / PARTIAL / MISSING / VERIFIED (CI evidence).

## Honest current state

- PR1 routing/validation: implemented (`contract_origins.rs` + `server.rs` port wiring); clippy/Fmt green on main push (CI run 52256320999 for `f386b5082`); cross-compile for `823bd7b77` built linux x86_64/aarch64 + windows (mac runners cancelled); unit tests compile via clippy all-targets but are NOT executed on main push.
- PR2 strict response policy: implemented behind `FREENET_STRICT_CONTRACT_ORIGINS`; strict Playwright specs written; tests not yet executed on main push.
- PR3 runtime integration: strict WS AwaitAuth/ticket exchange + operation authorization wired (`websocket.rs`); revision/manifest registry wired (`path_handlers.rs`/`revision.rs`); persistent grants + atomic file + restart semantics (`persistence.rs`/`grants.rs`); revision-change revocation callback wired in `server.rs`; launcher ticket/revoke HTTP routes + Permission Center + `/__freenet/reset` Clear-Site-Data flow implemented (`contract_security_routes.rs`, `reset.rs`, `contract_origins.rs`).
- PR4 Permission Center: node-authored page, revoke-all/app, reset/clear flow, honest pending/manual messaging, homepage link; storage erase is browser-mediated via Clear-Site-Data and cannot prove deletion (documented).
- PR5 external fetch broker: module with SSRF/DNS pinning/limits/audit/revocation checks + WS `external.get` JSON integration; **disabled by default with empty registry** in server.rs; real endpoint registry/operator config still needs wiring.
- PR6 managed browser: Linux pilot planning/launch/cleanup/navigation module implemented with fail-closed probe; supervisor/proxy helper binary and full OS confinement runtime are NOT implemented (documented limitation). Status route/UI/docs in progress (wave 5).
- Verification: main-push CI only runs Fmt/Clippy (green); actual unit/Playwright execution is pending on a PR/test run. All 18 RFC acceptance tests have NOT yet been executed/passed; broad coverage exists but several (U01/U02/E01/M01) still pending.
- Known residual gaps: no execution-boundary permit backup in `process_open_request` (WS gate is the enforcing path); hosted mode remains legacy shell/iframe; SDK outside this repo still reads `__FREENET_AUTH_TOKEN__` for legacy non-strict mode; external broker has no configured real endpoints; managed sandbox supervisor absent; some Playwright strict tests require env/harness wiring.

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
| R-PR3-2 | WebSocket AwaitAuth, one-time ticket, Origin binding, expiry/revoke | DONE (code) | `client_events/websocket.rs`, `server.rs` | yes | unit tests written | clippy green; tests not executed yet |
| R-PR3-3 | Trusted launcher/approval + ticket issuance (no HTTP unauth approval) | DONE native ticket route + Permission Center; approval UI minimal | `contract_security_routes.rs` | yes | route unit tests | loopback/no-Origin/nonce gates; no browser pairing UI yet |
| R-PR3-4 | Operation authorization before runtime dispatch (all ClientRequest variants) | DONE at strict WS gate; execution-boundary backup missing | `websocket.rs`, `contract_security/classification.rs` | WS yes | unit tests | protocol path enforces authorize_request before send |
| R-PR3-5 | Bundle digest/revision + manifest read from verified bundle | DONE | `path_handlers.rs`, `contract_security/revision.rs` | yes | unit tests | manifest `freenet-manifest.json`; registry recorded on unpack/serve |
| R-PR3-6 | Persistent grants bound to verified revision/epoch, restart reload | DONE | `grants.rs`, `persistence.rs`, `server.rs` | yes | unit tests | atomic 0600 JSON under secrets_dir; fail-closed load/save |
| R-PR3-7 | Revision invalidation, rollback, quarantine, reset/erase | DONE invalidate/rollback/reset/erase; quarantine not exposed as UI/API | `revision.rs`, `server.rs`, `reset.rs`, routes | yes | unit tests | revision digest change calls revoke_app; `/__freenet/reset` Clear-Site-Data |
| R-PR3-8 | SDK / browser page handshake update, reconnect, no URL creds | PARTIAL | browser WS flow implemented; no TS SDK in repo | yes (server) | tests written | document SDK migration; external SDK update outside repo |
| R-PR4-1 | Permission Center node-owned UI + list/revoke/session control | DONE `/permission/contract-origins` | `contract_security_routes.rs` | yes | unit + Playwright | nonce CSRF/Origin/loopback gates |
| R-PR4-2 | App identity/revision display, scope prompts, revoke-all, active session kill | PARTIAL | routes/UI | yes | route tests | display/revoke-all/kill-on-next-op; no full browser consent prompt flow |
| R-PR4-3 | Storage clear (`Clear-Site-Data`), cleanup/erase, quarantine UX | DONE reset flow; quarantine UX missing | `reset.rs`, `contract_origins.rs`, routes | yes | unit tests | single-use token + form confirmation, honest pending/manual |
| R-PR5-1 | External fetch broker (registry, typed ops, SSRF policy, limits) | DONE module + WS JSON integration | `external_fetch.rs`, `websocket.rs`, `server.rs` | yes (disabled default, empty registry) | unit tests | endpoint config/registry wiring still operator work |
| R-PR5-2 | Broker grant/revocation/audit + SDK/tests | PARTIAL | `external_fetch.rs`, `websocket.rs` | WS yes | unit tests | no TS SDK; revocation recheck post-fetch only |
| R-PR6-1 | Managed Linux browser sandbox (netns, profile, IPC, fail-closed) | PARTIAL module/launch plan; supervisor/proxy absent | `managed_browser.rs` | not wired to CLI | unit tests | netns plan/fail-closed/profile cleanup; real supervisor binary missing |
| R-PR6-2 | Managed mode UI/status/docs/tests | DONE status route/panel/docs; supervisor/proxy helper still absent | `managed_browser.rs`, `contract_security_routes.rs`, `docs/managed-browser.md` | status only | unit tests | ordinary/no-confinement reported honestly |
| R-TEST-1 | All 18 RFC acceptance tests executed (R/B/W/U/E/M/C) | IN PROGRESS | Playwright/Rust tests | — | U01/U02/W03/W04 added | full execution on PR #1 CI/pending |
| R-DOC-1 | Docs: config, strict mode, permissions, broker, managed mode, migration | DONE | `docs/contract-origin-security.md`, `contract-origin-manifest.md`, `external-fetch-broker.md`, `managed-browser.md`, `contract-origins.md` | — | — | docs written; limitations documented |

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

Wave 5/6/7 status: managed status UI + docs, U01/U02/W03/W04 acceptance tests, effective-scope ticket/grant fail-closed, revision-bound reset tokens, baseline error headers, and safe revision-transition revocation are integrated on main (`627e44d8c`). Fmt+clippy green on run 52261285720. Full test suite is running via PR #1 on branch `test/security-ci` (CI run 52262663680 + Shell Playwright 52262663649); monitor and fix failures next.
