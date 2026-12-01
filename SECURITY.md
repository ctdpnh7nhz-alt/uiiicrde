# Security policy

## Reporting a vulnerability

Do **not** open a public issue for a security defect. Report it privately through GitHub Security
Advisories on this repository (`Security → Advisories → Report a vulnerability`) or to the maintainers
listed in `README.md`. Include the affected version, platform, reproduction steps and impact.

We aim to acknowledge within 72 hours and to ship a fix or mitigation within 30 days for high-severity
issues. We will credit reporters unless they ask otherwise. Good-faith research on your own installation is
authorised; testing against third-party systems is not.

## Threat model

UIIICRDE is a single-user, local-first workstation. The assets it protects are:

1. evidence integrity (bytes, digests, custody order);
2. analyst secrets (provider API keys);
3. the governance boundary (modules 17, 22, 35, 43, 46);
4. the local case database and dossier exports.

Adversaries considered:

| Adversary | Capability | Mitigation |
|-----------|------------|------------|
| Malicious evidence file | Arbitrary bytes, crafted EXIF/PDF/PE, prompt injection text | 128 MiB cap, read-only digest-addressed blobs, nonce-wrapped evidence, forged-tag neutralisation, static-only binary modules |
| Malicious web content in a case | Scraped HTML/JS | UI escapes all data, CSP forbids remote script/style/connect to anything but the loopback origin |
| Local unprivileged process | Can connect to loopback ports | 256-bit per-launch bearer token, `127.0.0.1` bind by default, no CORS, no token on disk |
| Other local user | Can read the profile directory | DPAPI current-user scope on Windows; ChaCha20 + HMAC with a 0600 key file on POSIX |
| Network attacker (opt-in egress) | MITM on external APIs | HTTPS only for external providers (libcurl build), explicit per-run opt-in, audit of destination + payload hash |
| Operator error | Running the wrong tool, deleting evidence | append-only custody chain, SQLite review-invalidation trigger, allowlisted sandbox with no shell |

## Non-goals

- Multi-tenant isolation. One OS user per installation; do not share a profile between analysts.
- Protection against a fully compromised host with kernel or debugger access.
- Covert operation. UIIICRDE never hides its traffic: egress is off by default and always audited.

## Security-relevant invariants

- `GovernanceEnforcer::authorize` is called by `ModuleRegistry::dispatch` before module code runs. Locked
  modules have no executable path in the default build.
- The warrant verifier is a process-wide function pointer that defaults to deny and is never registered by
  the shipped binaries.
- `ForensicDatabase` runs with `journal_mode=WAL`, `foreign_keys=ON`, `synchronous=FULL`, `secure_delete=ON`.
- Evidence blobs are written atomically and marked read-only; the 128 MiB ceiling is enforced before and
  during hashing.
- The UI is served under a strict CSP: `default-src 'self'`, no remote origins, `object-src 'none'`.
- Audit entries record actor, action, destination and payload digest; secret values are never logged.

## Supported versions

| Version | Security support |
|---------|------------------|
| 4.1.x | supported |
| 4.0.x | supported |
| < 4.0 | not supported |
