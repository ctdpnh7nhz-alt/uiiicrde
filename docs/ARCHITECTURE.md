# Architecture

## Layers

UIIICRDE separates a headless engine (`uiiicrde_core`) from two presentation shells. Both shells invoke the
same `ApiRouter`, so IPC and HTTP cannot drift apart.

```
┌───────────────────────────── presentation ─────────────────────────────┐
│ ui/ (HTML/CSS/JS)          UIIICRDE_v4.exe (Win32 + WebView2)          │
│ uiiicrde_cli --serve       in-process IPC bridge (no port)             │
└───────────────────────────────┬────────────────────────────────────────┘
                                │ JSON over WebView2 postMessage or HTTP
┌───────────────────────────────▼────────────────────────────────────────┐
│ ApiRouter — auth, routing, policy parsing, static UI, audit            │
└───────────────────────────────┬────────────────────────────────────────┘
┌───────────────────────────────▼────────────────────────────────────────┐
│ GovernanceEnforcer → ModuleRegistry (55) → ModuleBase implementations  │
│ AiOrchestrator · CaseSandbox · EvidenceIngestor · SecretVault          │
└───────────────────────────────┬────────────────────────────────────────┘
┌───────────────────────────────▼────────────────────────────────────────┐
│ ForensicDatabase (SQLite WAL) · blobs/ · workspaces/ · audit JSONL     │
└────────────────────────────────────────────────────────────────────────┘
```

## Request lifecycle

1. **Transport.** WebView2 posts `{requestId, method, path, body}`. The IPC bridge attaches the per-launch
   token and calls `ApiRouter::handle` directly. The CLI server accepts HTTP/1.1 on `127.0.0.1`, requires
   `X-UIIICRDE-Token`, bounds the request at 130 MiB and closes the connection after one response.
2. **Authentication.** `AuthManager::verify` compares the 256-bit token in constant time. Failure is `401`
   with no route information.
3. **Routing.** `/api/v1/...` is segmented and dispatched. Static UI requests are resolved against the UI root
   with traversal rejection; only `GET` is accepted.
4. **Policy.** `policy_from_json` builds an `ExecutionPolicy`. External transmission defaults to false and
   must be set per request; a warrant unlock additionally requires the (unregistered) verifier.
5. **Governance.** `ModuleRegistry::dispatch` asks `GovernanceEnforcer::authorize` first. Locked ids return
   `423`, network modules without opt-in return `403`. Only then is the module's `run()` invoked.
6. **Persistence.** Findings are inserted with their tier and source. Custody events are appended with a hash
   over the previous event. Audit rows record actor, action, destination and payload digest.
7. **Response.** JSON with `success`, the result envelope and, on failure, `error.code` / `error.message` /
   `error.http_status`.

## Evidence pipeline

```
source file ──► size check (>128 MiB → 413)
            ──► stream SHA-256 + BLAKE3 (1 MiB blocks)
            ──► dedupe by SHA-256 within the case
            ──► write blob atomically, mark read-only
            ──► INSERT evidence  ──trigger──► human_reviews.is_valid = 0
            ──► append custody event (prev_hash → event_hash)
```

Blob paths are `blobs/<sha256[0..2]>/<sha256>`, so identical evidence is stored once per installation and
never mutated in place. A dossier re-verifies the chain before sealing and records the PDF's own SHA-256 and
BLAKE3 in a `.seal.json` manifest.

## Governance boundary

`GovernanceEnforcer` is a static class with a compile-time locked id array. `authorize` returns 423 unless a
warrant verifier is registered and both signatures verify for the exact bundle digest. The shipped binaries
never register a verifier. `ModuleRegistry::dispatch` ignores `context.params["bypass"]` entirely, and the
locked module classes themselves return `ModuleResult::locked`.

Consequences:

- `test_governance_locks` asserts 423 at the registry and at the API with external transmission enabled and
  forged signatures present.
- The orchestrator planner filters locked ids and records `blocked_locked_module_request` when a prompt names
  one.
- The UI's 423 modal calls the API so the refusal is demonstrated, not simulated.

## Sandbox

`CaseSandbox` never invokes a shell. It canonicalises the workspace, checks the tool against an allowlist,
rejects shell metacharacters and traversal sequences in every argument, resolves path arguments inside the
workspace, then spawns the process with a bounded timeout. Windows uses a Job Object with kill-on-close;
POSIX uses a new process group and `SIGKILL` on timeout. Captured stdout/stderr are digested and persisted
with exit code and duration.

## Orchestrator

Pass 1 is a deterministic keyword planner (no model required) that selects modules from the prompt and case
evidence. Modules are dispatched under the same governance gate and their findings are stored.

Pass 2 optionally asks an LLM for a narrative. The prompt contains the system charter, the case request, the
verified direct observations, and the evidence bundle wrapped in a nonce-delimited untrusted block. The
narrative is stored as `MODEL_HYPOTHESIS`; the verification pass confirms that every non-hypothesis finding
has a deterministic or sourced origin and that no locked module was invoked.

Local Ollama (`http://127.0.0.1:11434/v1/chat/completions`) is the default. Venice, OpenRouter, 7API and
Gemini are reachable only with `allow_external_transmission = true` and a key in the vault.

## Storage layout

```
<storage root>/
├── forensic.db            SQLite WAL database
├── forensic.db-wal
├── blobs/ab/abcdef…       read-only evidence blobs
├── vault/secrets.vault    encrypted key/value records
├── vault/secrets.vault.key  0600 master key (POSIX)
├── workspaces/<case-id>/  per-case sandbox and dossier output
├── incoming/              transient upload staging (removed after ingest)
├── audit/audit.jsonl      append-only audit log
└── webview2/              WebView2 user data (desktop only)
```

## Threading

`ThreadPool` provides a bounded worker set sized to `std::thread::hardware_concurrency()`. Hashing streams in
constant memory and can be parallelised per artefact. SQLite access is serialised behind a mutex; module
execution does not hold the database lock while computing.

## Failure philosophy

Every subsystem returns a typed `Error` with an HTTP status. There are no silent catches in the core, no
`TODO` bodies and no fake success. When an optional capability is absent (WebView2 SDK, libcurl, an external
key), the code reports the specific limitation instead of degrading quietly.
