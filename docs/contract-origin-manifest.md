# Contract bundle manifest (`freenet-manifest.json`)

A web contract bundle may include a permission manifest at its bundle root:

```text
freenet-manifest.json
```

The manifest declares what privileged operations the app would like. It is
untrusted bundle input: parsing is fail-closed, values are escaped for display,
and declaring a scope never grants it by itself. Implementation:
`crates/core/src/server/contract_security/manifest.rs` (parser) and
`revision.rs` (reading from the verified bundle and embedding it in the bundle
digest).

## Format — version 1

```json
{
  "version": 1,
  "requests": [
    {"op": "contract.read", "target": "self"},
    {"op": "contract.subscribe", "target": "self"},
    {"op": "contract.update", "target": "self"},
    {"op": "browser.microphone", "reason": "Record a voice message"}
  ]
}
```

Top-level fields are exactly `version` and `requests`; duplicate or unknown
fields are rejected. `version` must be `1`. `requests` is an array of entries,
each with optional `target`, optional `reason`, and required `op`; duplicate or
unknown entry fields are rejected. `reason` is display-only: HTML-significant
characters are escaped, control characters become spaces, and strings are
truncated (120 chars in the entry, 240 chars for diagnostics).

## Limits

- File size: at most 16 KiB (`MAX_MANIFEST_BYTES`). Oversized manifests are a
  read error from the bundle (revision computation treats the bundle as
  unreadable/removes the revision record) rather than a valid manifest.
- Requests: at most 32 entries.
- Symlink/non-regular `freenet-manifest.json` is rejected by the reader.

## Allowed operations (scopes)

| Manifest `op` | Target requirement | Node scope / operation |
|---|---|---|
| `contract.read` | required | `Read` on target contract |
| `contract.subscribe` | required | `Subscribe` on target contract (also covers `Unsubscribe`) |
| `contract.update` | required | `Update` on target contract (`Put` and `Update`) |
| `delegate.invoke` | required | `Invoke` on delegate identity |
| `storage.read` | required | `Storage(Read, namespace)` with app-owned namespace |
| `storage.write` | required | `Storage(Write, namespace)` with app-owned namespace |
| `browser.microphone` | optional (defaults to app id) | manifest-only permission declaration; no runtime effect in current tree |
| `external.get` | required | broker `ExternalGet` on endpoint target |

Unknown scopes/versions fail closed (malformed manifest). Wildcards (`*`, `?`)
in targets are rejected.

## Targets

- `"self"` resolves to the verified app's own `ContractInstanceId` (32 bytes,
  base58 in grants). This is what `contract.read`/`subscribe`/`update` and
  `storage.read`/`write` use for the app itself.
- Otherwise `target` must be the canonical base58 string (no padding/wildcards)
  of a 32-byte identifier, parsed with the same codec as a contract id:
  - `contract.*` / `storage.*`: a contract id (use the app's own base58 or
    `"self"` for app-owned storage).
  - `delegate.invoke`: base58 encoding of the 32-byte delegate key identity
    (`DelegateId`).
  - `external.get`: base58 encoding of
    `SHA-256(b"external.get\0" || endpoint_id)` (32 bytes; e.g. from
    `TargetId::from_endpoint`).
- `"target"` may be omitted only for `browser.microphone`; omitting it resolves
  the target to the app id. Omitted target for any other scope is malformed
  (`MissingTarget`). A `target` that is not `"self"` and not a canonical base58
  id is malformed.

## Absent and malformed manifests

- **Absent**: file not present. The bundle renders publicly; privileged launch
  is disabled. `POST /v1/contract-security/tickets` returns 403
  `app manifest is absent; public rendering only`. `ParsedManifest::Absent`
  still has a bundle digest. In strict mode the page receives no
  `__FREENET_AUTH_TOKEN__`; in non-strict mode legacy behavior is unchanged
  (ambient token still injected regardless of manifest).
- **Malformed**: invalid JSON, duplicate/unknown field, wrong/unknown version,
  oversized entry count, unknown scope, bad/missing/wildcard target. Privileged
  launch is disabled; `POST /v1/contract-security/tickets` returns 403 with a
  sanitized diagnostic; the Permission Center displays "malformed" plus the
  diagnostic. The bundle itself still has a digest and can render publicly.
- **Valid with empty `requests`**: public rendering only, no scopes.

## Effective scope intersection and current runtime wiring

The capability engine defines effective scopes as the intersection of:

```text
manifest requested scopes
  ∩ node policy
  ∩ current user grants (remembered for this exact verified bundle digest)
  ∩ session-approved scopes
```

(`effective_scopes` in `manifest.rs`, `GrantStore::check_grant` in
`grants.rs`). A browser's own permission decision remains separate.

**Current implementation status:** the ticket endpoint issues session scopes
directly from `manifest.scope_set()` (after resolving `self`), without applying
a node policy list or remembered user-grant intersection. There is no
interactive approval UI yet, and no runtime path creates remembered `Allow`
grants. Session authorization checks each classified operation against those
ticket scopes (§ capability engine in
[`contract-origin-security.md`](contract-origin-security.md)). Manifest entries
for `browser.microphone` are recorded/displayed but do not alter the strict
`Permissions-Policy: microphone=()` response; browser permissions are not
granted by the node. `external.get` manifest entries additionally require the
broker to be enabled with that endpoint registered (it is disabled/empty by
default; see [`external-fetch-broker.md`](external-fetch-broker.md)).

## Revision binding

The manifest bytes are part of the bundle revision digest
(`revision.rs`): regular bundle files are hashed in sorted slash-normalized
path order under domain `freenet-contract-bundle-v1\0`, then manifest bytes are
hashed with a distinct marker (`M` + length + bytes). The manifest file itself
is excluded from the file list to avoid double hashing. Cache sentinels
`<contract-id>.hash` and symlinks are skipped.

Consequences:

- Changing code or the manifest changes the digest (a new revision).
- A recorded revision digest is required to issue a launch ticket (missing
  revision → 404).
- Tickets bind the verified revision digest; a ticket issued before a revision
  change fails exchange after the change.
- Any digest change (including rollback) triggers the revision-change callback
  wired in `server.rs`, which revokes the app's remembered grants, increments
  its epoch, invalidates unused tickets, and removes active session records.
  Old grants keyed to the previous bundle digest are never restored
  automatically.
- Persistent grant records are keyed by the bundle digest, so they only match
  the exact revision that produced them.
