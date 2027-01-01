# API contract

Base URL: `http://127.0.0.1:<port>` (default `8787`). Bind address is `127.0.0.1` unless explicitly
overridden for a local UI preview.

Authentication: every `/api/v1` request requires

```
X-UIIICRDE-Token: <64 lowercase hex characters>
```

The token is generated per launch (32 CSPRNG bytes) and printed by `uiiicrde_cli --serve`. It is never
written to disk, never logged and never returned by an endpoint. Missing or wrong tokens receive `401`
before routing.

All responses set `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`. Errors use:

```json
{ "success": false, "error": { "code": "HTTP_423_GOVERNANCE_LOCKED", "message": "…", "http_status": 423 } }
```

## Health

`GET /api/v1/health` → `200`

```json
{
  "success": true,
  "product": "UIIICRDE",
  "version": "4.4.0",
  "codename": "OBSIDIAN",
  "uptime_ms": 1204,
  "hardware_threads": 32,
  "modules_registered": 105,
  "locked_modules": [17, 22, 35, 43, 46],
  "local_only": true,
  "storage_root": "/home/analyst/.local/share/uiiicrde/storage",
  "vault_backend": "chacha20-hmac",
  "sqlite": "3.50.4-amalgamation",
  "dossier_schema": "verumseal/1"
}
```

## Cases

`POST /api/v1/cases` → `201`

```json
{ "title": "Missing person — Barcelona", "summary": "…", "created_by": "analyst", "classification": "RESTRICTED" }
```

`title` is required and limited to 200 characters. Response contains the full case record.

`GET /api/v1/cases` → `200` `{ "success": true, "count": 3, "cases": [ … ] }`

`GET /api/v1/cases/{id}` → `200` or `404 CASE_NOT_FOUND`.

## Evidence

`POST /api/v1/cases/{id}/evidence` → `201`, `400`, `404`, `413`

Two intake forms:

1. Server-side path (desktop/CLI):
   ```json
   { "path": "/home/analyst/case/photo.jpg", "actor": "analyst", "media_type": "image/jpeg", "notes": "seized phone" }
   ```
2. Raw upload from the browser: send the file bytes as the request body with
   `X-UIIICRDE-Filename: photo.jpg`. The UI uses this for drag-and-drop. The body is staged under
   `incoming/`, ingested, then removed.

Above 134,217,728 bytes the response is `413 EVIDENCE_TOO_LARGE` and nothing is stored. A repeat of an
already-ingested digest returns `200` with `"duplicate": true`.

```json
{
  "success": true,
  "duplicate": false,
  "evidence": {
    "id": 1, "original_name": "photo.jpg",
    "sha256": "…", "blake3": "…", "byte_size": 248193,
    "blob_path": "…/blobs/3f/3f7c…", "media_type": "image/jpeg",
    "ingested_utc": "2026-11-28T12:00:00.000Z"
  },
  "has_valid_human_review": false
}
```

Ingesting evidence fires the SQLite trigger that invalidates prior reviews; `has_valid_human_review` therefore
becomes false.

## Custody

`GET /api/v1/cases/{id}/custody` → `200`

```json
{
  "success": true,
  "case_id": "…",
  "chain_valid": true,
  "chain_error": "",
  "evidence": [ … ],
  "events": [
    { "seq": 1, "event_type": "CASE_CREATED", "actor": "analyst", "detail": "case opened: …",
      "payload_sha256": "…", "prev_hash": "0000…", "event_hash": "…", "recorded_utc": "…" }
  ],
  "has_valid_human_review": false,
  "evidence_digest": "…"
}
```

## Human review

`POST /api/v1/cases/{id}/review` → `201`, `400`, `404`, `409`

```json
{ "reviewer": "analyst", "statement": "I reviewed every evidence item and finding." }
```

`409 REVIEW_NO_EVIDENCE` when the case has no evidence. The review binds the current evidence digest; later
ingest invalidates it automatically.

## Findings

`GET /api/v1/cases/{id}/findings` → `200` with `findings[]` carrying `tier`, `module_id`, `module_name`,
`title`, `value`, `confidence`, `source_url`, `source_retrieved_utc`.

## Modules

`GET /api/v1/modules` → `200`

```json
{
  "success": true, "count": 55,
  "status_counts": { "FUNCTIONAL": 29, "PARTIAL": 21, "LOCKED_HTTP_423": 5 },
  "modules": [ { "id": 1, "name": "ChronoFrame", "category": "GEOINT", "status": "FUNCTIONAL",
                 "summary": "…", "algorithm": "…", "requires_network": false } ]
}
```

`POST /api/v1/modules/{id}/run` → `200`, `403`, `404`, `423`

```json
{
  "case_id": "…",
  "params": { "latitude": 41.3874, "longitude": 2.1686, "shadow_ratio": 1.42 },
  "policy": { "allow_external_transmission": false, "authorized_by": "analyst" }
}
```

For ids 17, 22, 35, 43, 46 the response is always:

```json
{ "success": false,
  "result": { "module_id": 17, "module_name": "KeystrokeAcoustics", "status": "LOCKED_HTTP_423",
              "success": false, "http_status": 423, "findings": [],
              "error": { "code": "HTTP_423_GOVERNANCE_LOCKED", "http_status": 423, "message": "…" } },
  "error": { "code": "HTTP_423_GOVERNANCE_LOCKED", "http_status": 423, "message": "…" } }
```

No parameter, signature or `allow_external_transmission` value changes this.

## Orchestrator

`POST /api/v1/orchestrator/run` → `200`, `400`, `403`, `404`

```json
{ "case_id": "…", "prompt": "Analyse EXIF and solar shadow, decode the snowflake, draft a dossier",
  "policy": { "allow_external_transmission": false }, "use_llm": true,
  "llm": { "provider": "ollama", "model": "llama3.1" } }
```

Report fields: `planned_modules`, `module_results`, `direct_observations`, `external_records`,
`hypotheses`, `warnings`, `llm_provider`, `llm_narrative`, `verification_passed`,
`blocked_locked_module_request`.

## Sandbox

`POST /api/v1/sandbox/exec` → `200`, `403`, `404`, `408`

```json
{ "case_id": "…", "argv": ["sha256sum", "artefact.jpg"], "timeout_ms": 10000 }
```

Rejections: `SANDBOX_TOOL_NOT_ALLOWLISTED`, `SANDBOX_METACHARACTER_REJECTED`, `SANDBOX_PATH_ESCAPE`,
`SANDBOX_EMPTY_COMMAND`; timeouts return `SANDBOX_TIMEOUT` with status `408`. Execution is recorded with exit
code, duration, timeout flag and stdout/stderr digests.

## Vault

`POST /api/v1/vault/secrets` → `204` (body `{ "name": "VENICE_API_KEY", "value": "…" }`)
Names must match `[A-Za-z0-9_.-]{1,64}`. Values are sealed immediately and never returned.

`GET /api/v1/vault/secrets` → `200` `{ "success": true, "names": ["HIBP_API_KEY"], "backend": "windows-dpapi" }`

## Dossier

`POST /api/v1/cases/{id}/dossier` → `201`, `400`, `404`

Runs module 55. The finding's `data` contains `dossier_path`, `manifest_path`, `pdf_sha256`, `pdf_blake3`,
`pdf_bytes`, `pages`, `custody_chain_valid`, `valid_human_review`, `evidence_count`, `findings_by_tier`.
A case with no evidence returns `400 MISSING_EVIDENCE`.

## Audit

`GET /api/v1/audit?limit=100` → `200` with the most recent entries (limit clamped to 1–500).

## Static UI

`GET /` and `GET /<asset>` serve the `ui/` tree with correct content types. `..` is rejected, non-`GET`
methods return `405`, and anything outside the UI root returns `403`.

## Connections

`GET /api/v1/providers` → `200`

Returns every declared outside source with `purpose`, `env_vars`, `access`, `wired`
(whether an adapter ships in this build) and `configured` (whether the key is present in
the vault or the environment). It never returns a key value. Example fragment:

```json
{
  "success": true,
  "total": 63,
  "wired": 13,
  "keyed_configured": 1,
  "missing_env_vars": ["WINDY_API_KEY", "OPENEYE_API_KEY"],
  "providers": [
    {
      "id": "windy-webcams",
      "name": "Windy Webcams",
      "category": "Public cameras",
      "purpose": "The largest indexed network of public webcams; search by point and radius.",
      "env_vars": ["WINDY_API_KEY"],
      "access": "free tier",
      "wired": true,
      "modules": [67],
      "configured": false
    }
  ]
}
```

## Laboratory tools

`GET /api/v1/tools` → `200`

The manifest of forensic command-line tools, whether each binary was found on `PATH`, and
its purpose. The execution contract is returned with it:

```json
{
  "success": true,
  "total": 18,
  "available": 3,
  "contract": "argv only, no shell, working directory inside the evidence store, bounded timeout, captured output hashed",
  "tools": [
    { "id": "exiftool", "name": "ExifTool", "binary": "exiftool", "available": false,
      "category": "Metadata", "purpose": "Every tag, group and maker note in a file, as JSON.",
      "input_kind": "any", "network": false }
  ]
}
```

`POST /api/v1/tools/run` → `200` / `400` / `404` / `422`

```json
{ "case_id": "case-…", "tool": "exiftool", "evidence_id": 3, "timeout_ms": 20000 }
```

Runs one tool against one evidence object. `400 LAB_TOOL_REFUSED` covers an unknown tool,
a missing binary and a path that escapes the case workspace. A non-zero exit is `422`
with the captured stderr. Output is truncated for the response but its SHA-256 is always
returned.

`POST /api/v1/cases/{id}/sweep` also accepts an optional `module_ids` array. When present it runs
exactly those module ids (1–80, locked ids still return 423), which is how the file, record and model
modules are invoked one at a time:

```json
{ "module_ids": [72, 73, 75, 76, 77, 80], "policy": { "allow_external_transmission": false } }
```

## Deep review

`POST /api/v1/cases/{id}/deep-review` → `200` / `404`

Runs modules 62, 64, 65, 66, 68, 71, 73 and 80 against every evidence object in the case, persists
the findings through the same deduplicating ledger path as a sweep, and returns them with
a narrative. The request body accepts the same `policy` object as `/sweep`; network
modules are not included in this pass.
