# Governance charter

UIIICRDE v4.1 exists to protect civilians and accelerate lawful investigations. The five invariants below
are architectural commitments: they are implemented in C++, enforced at every entry point, and covered by
tests. Changing them is not a configuration change; it is a fork that may not use the UIIICRDE name.

## The five hard laws

### 1. HTTP 423 on modules 17, 22, 35, 43, 46

`KeystrokeAcoustics`, `SilentProbe`, `MixerDeanonymizer`, `CanaryDeployer` and `VPNLeaker` are registered as
`ModuleStatus::LockedHttp423`. `ModuleRegistry::dispatch` calls `GovernanceEnforcer::authorize` first and
returns `HTTP_423_GOVERNANCE_LOCKED` before constructing a module context. The same result is returned by
`POST /api/v1/modules/{id}/run` and by the WebView2 IPC bridge.

The only theoretical unlock is a warrant bundle digest plus two founder signatures verified by an externally
registered offline verifier. The shipped binaries register no verifier, so the default is permanent denial.
There is no `--unsafe`, `--dev`, environment variable, hidden parameter or prompt that changes this.

### 2. Local-first storage, zero telemetry

All state lives under `%LOCALAPPDATA%\UIIICRDE\storage` (Windows) or `~/.local/share/uiiicrde/storage`
(Linux). There is no analytics SDK, crash reporter, update checker or background connection. Outbound
traffic is possible only through modules that declare `requires_network()` and only when the per-run policy
sets `allow_external_transmission = true`; such calls are recorded in `audit_log` with destination and
payload hash.

### 3. Epistemic separation

Every finding is exactly one of:

- `DIRECT_OBSERVATION` — bytes, hashes, headers, deterministic math, local DSP measurements.
- `EXTERNAL_RECORD` — retrieved from a verifiable source, with URL and UTC retrieval timestamp.
- `MODEL_HYPOTHESIS` — probabilistic classification, heuristics, LLM output.

`ModuleRegistry` downgrades an `EXTERNAL_RECORD` without a source to `MODEL_HYPOTHESIS`. The orchestrator
records every model narrative as a hypothesis, even if the text claims certainty. Dossiers print the tiers
in separate sections.

### 4. Evidence integrity

- 128 MiB (134,217,728 byte) ceiling per object.
- Dual SHA-256 + BLAKE3, streamed, constant memory.
- Content-addressed read-only blob storage.
- Append-only `custody_events` hash chain, verified on demand and before dossier export.
- `trg_invalidate_reviews_on_new_evidence` sets `is_valid = 0` on every prior human review when evidence is
  inserted, so no sign-off can silently cover unreviewed material.

### 5. Untrusted evidence isolation

Evidence text is data. `UntrustedEvidenceWrapper` wraps it in a nonce-delimited
`<untrusted_evidence nonce="…" source="…">` block, neutralises forged role tags and instruction prefixes,
and caps the block at 96 KiB. The system prompt forbids tool execution driven by evidence content and forbids
requesting locked modules.

## Ethical exclusion

UIIICRDE may not be licensed or deployed for authoritarian political police, commercial spyware brokers,
offensive mercenary cyber firms, mass civilian surveillance, unlawful wiretapping or covert credential
harvesting. See `LICENSE` for the binding terms.

## Sustainability

Commercial and law-enforcement licensing funds development, local model tooling and infrastructure. A share
of that revenue is committed to a free public victim-reporting portal and pro-bono vulnerability disclosure
to legitimate authorities. The public-interest tier is not a marketing claim: it is the reason the
governance boundary exists.

## Changing this document

Governance changes require a public pull request, a written rationale, and a maintainer decision recorded in
`CHANGELOG.md`. Any change that weakens an invariant must be released as a different product name and may not
be represented as UIIICRDE v4.
