# Changelog

## [4.4.0 — Obsidian Labs] - 2026-11-30

### Added (25 New Native C++20 Modules: 80 -> 105 Total)
- **Forensic Interchange & Validation (`81`–`84`)**: `CaseUcoExporter` (CASE 1.0 / UCO JSON-LD), `Stix2BundleEmitter` (OASIS STIX 2.1), `NistCfttValidator` (FIPS 180-4 / FIPS 202 / Tor v3 known-answer tests), `SbomAttestor` (CycloneDX 1.5 SBOM).
- **Deep Media, Document & Archive Forensics (`85`–`90`)**: `C2paProvenanceReader`, `ProgressiveJpegScan` (SOF0/SOF2 + DQT), `WarcHarForensics`, `PdfStructureAudit`, `MboxBulkTriage`, `QrPayloadDecoder`.
- **Network, Binary & Artifact Forensics (`91`–`100`, `104`, `105`)**: `PcapFlowTriage`, `ApkManifestAudit`, `LnkShortcutCarver`, `PeImportTriage`, `TlsJa3Fingerprint`, `TorRelayMatcher`, `PgpKeyFingerprinter`, `AisAdsbTrackAudit`, `SanctionsEntityScreen`, `UrlRedirectUnshortener`, `CryptoSeedAudit`, `TimelineFusionEngine`.
- **Agency-Licensed Dark-Web Modules (`101`–`103`, HTTP 423 Hard-Locked)**: `DarkNetCrawler`, `TorHiddenServiceProbe`, `LeakCorpusCorrelator`.
- **Fixed**: `.gitignore` no longer ignores `src/storage/` and `include/uiiicrde/storage/`; GCC 12 `-Werror` clean build; automatic SQLite3 resolution in `CMakeLists.txt`.
- **UI**: Refreshed `ui/css/tokens.css` to crisp emerald + obsidian palette.

---

All notable changes are recorded here. The format follows Keep a Changelog and the project uses semantic
versioning for the engine and dossier schema (`verumseal/1`).

## [4.3.0] — 2026-11-28 — OBSIDIAN

### Added

- **Nine modules (72–80), 80 total.** `VisionDesk` sends a photograph to the Venice vision model and
  files a structured scene inventory as a model hypothesis; `CarveLens` finds embedded objects and
  appended payloads inside a container; `OfficeTrace` reads OOXML/ODF authorship, edit history, comments,
  tracked changes and macro presence; `MailTrace` parses an .eml into its hop chain, authentication
  verdicts, originating IPs and attachment hashes; `GeoTrack` summarises GPX/KML tracks and flags
  impossible legs; `NameGuard` decodes punycode and folds Cyrillic/Greek confusables; `DbLens` inspects a
  SQLite database read-only; `AddressSeal` validates base58check, bech32/bech32m and EIP-55 addresses;
  `StegoTriage` runs an LSB chi-square test and a trailer/comment scan.
- **Venice is the only model provider.** Vision is a content block on the same `chat/completions` call,
  not a second vendor. `UIIICRDE_VENICE_VISION_MODEL` selects the model (`qwen3-vl-235b-a22b` default).
  Eleven alternative AI vendors were removed from the connection catalogue.
- **Keccak-256** alongside SHA3-256, sharing one sponge with a different domain byte, used for EIP-55.
- `docs/COVERAGE.md`: all 149 sections and 1,978 links of the two public OSINT collections mapped to
  built / provider / refused / out-of-scope. `docs/README.md`: documentation index.

### Changed

- Deep review now also runs `CarveLens` and `StegoTriage` (eight passes on a single photo).
- Connection catalogue is 63 entries, 13 with working adapters.
- Version 4.3.0 across binary, API, installer, package script and documentation; 72 tests in 25 suites.

### Fixed

- `GlazingGrid` (65) reported `EVIDENCE_REQUIRED` inside deep review because its success flag was never
  set after a successful decode.
- `POST /api/v1/tools/run` refused every evidence blob: the confinement root was the case workspace, but
  blobs live in the content-addressed store. It now uses the storage root and the tool contract says so.
- Deep-review narrative now reports how many passes completed instead of implying every pass ran.

## [4.2.0] — 2026-11-28 — OBSIDIAN

### Added

- Ten deep-evidence modules, bringing the catalogue to 71 (44 FUNCTIONAL / 22 PARTIAL /
  5 LOCKED): **SceneCensus** (62), **SolarLock** (63), **PaletteWeave** (64), **GlazingGrid** (65),
  **SpliceTrace** (66), **CameraHunt** (67), **LabBench** (68), **OnionSeal** (69), **DorkForge** (70)
  and **ChronoWeave** (71).
- In-tree baseline JPEG decoder (Huffman, DCT, 4:4:4 / 4:2:2 / 4:2:0, restart markers) and a PNG
  decoder on the existing DEFLATE core. Photographs are now measured pixel by pixel instead of being
  read for metadata only; progressive and arithmetic-coded JPEGs are refused with a precise reason.
- SHA3-256 (FIPS 202) and offline .onion v3 validation: base32, checksum, version and typo detection,
  with no Tor client and no crawling.
- Laboratory tool bridge: eighteen forensic CLIs declared with fixed argv, PATH detection, workspace
  confinement, bounded timeout and SHA-256 of captured output. A missing binary is reported as missing.
- Connection catalogue: 70+ sources with purpose, environment variable, access tier and adapter status,
  served at `GET /api/v1/providers`, rendered in Settings, and generated into `docs/PROVIDERS.md` by
  `uiiicrde_catalogue` so the documentation cannot drift.
- `GET /api/v1/tools`, `POST /api/v1/tools/run` and `POST /api/v1/cases/{id}/deep-review` (modules
  62/64/65/66/68/71 in one pass, findings persisted and deduplicated like the standard sweep).
- `docs/CAPABILITIES.md` (plain-language behaviour and refusals), `docs/OSINT_SOURCES.md` (what was
  taken from the public OSINT collections and what was deliberately refused), `docs/PROVIDERS.md` and
  `docs/LAB_TOOLS.md` (generated).
- Settings now shows every connection grouped by category with a connected indicator and the exact key
  names it needs.

### Changed

- NOAA solar position moved into `core/solar` so GEOINT and the imagery modules share one implementation.
- Version, module counts, self-check assertions and documentation moved to 4.2.0 / 71 modules / 62 tests.

### Fixed

- Duplicate 4.1.0 heading in this changelog; the 55-module entry is now correctly labelled 4.0.0.

## [4.1.0] — 2026-11-28 — OBSIDIAN

### Added

- Six working OSINT modules, bringing the catalogue to 61 (35 FUNCTIONAL / 21 PARTIAL / 5 LOCKED):
  **SignalGrep** (56, indicators), **MeshTrace** (57, username footprint), **DomainLens** (58, DNS/RDAP/CT),
  **MapWeave** (59, dated satellite comparison), **DossierParse** (60, PDF text and metadata) and
  **ContactWeave** (61, email/phone pivots). Network access stays behind `allow_external_transmission`.
- In-tree DEFLATE (zlib) decoder and PDF text-layer extractor: uploaded PDFs are read locally, with page
  count, Info dictionary and honest reporting for scanned documents.
- `POST /api/v1/cases/{id}/sweep` for a local two-module pass that works without any gateway credential.
- `osint_lookup` agent tool and PDF text injected into evidence context.
- Geospatial view with ten provider deep links (Google Maps satellite/street, Google Earth historical,
  OpenStreetMap, Esri, Bing, Yandex, Sentinel Hub, NASA Worldview, Copernicus) and two dated frames with
  SHA-256 binding when live retrieval is enabled.
- Write-only credential settings: `GET /api/v1/settings/gateway` exposes only `configured`, plus
  `PUT`/`DELETE` and an explicit `POST /settings/gateway/test`. No key or provider model name reaches the UI.
- Chat-first interface rewritten around five views: workspace, evidence, geospatial, report and settings.
  The module matrix, model selector and raw JSON panels are gone.

### Changed

- Binary evidence upload now preserves the analyst-facing filename and content type; magic detection wins
  over generic browser headers, so PDFs and images are classified correctly.
- Findings are deduplicated at the ledger boundary; repeated sweeps no longer clone rows.
- Indicator values are de-duplicated, and overlapping base58 scans no longer emit a Bitcoin address twice.
- README, MODULES, API, BUILD, GOVERNANCE and release tooling moved to 4.1.0 / 61 modules / 44 tests.

### Fixed

- Staged binary uploads no longer stored a random staging name as `original_name`, which previously hid text
  evidence from the analyser.
- Tier pills no longer stretch across finding and evidence rows; custody events show actor, UTC time and
  detail; timestamps are rendered in UTC.

## [4.0.0] — 2026-11-27 — OBSIDIAN

### Added

- Hermetic C++20 core: JSON, crypto (SHA-256, BLAKE3, MD5, MurmurHash3, HMAC, ChaCha20, base64), streaming
  dual hasher, DSP/FFT, image decoding, EXIF/GPS, dHash, Hough, texture, thread pool.
- `ForensicDatabase`: WAL-mode SQLite 3.50.4 schema, case/evidence/finding/custody/review/audit/sandbox
  tables, append-only hash-chained custody ledger, `trg_invalidate_reviews_on_new_evidence`.
- `EvidenceIngestor`: 128 MiB ceiling, dual digest, dedupe by SHA-256, atomic read-only content-addressed
  blobs.
- 55 intelligence modules across GEOINT, MASINT, SOCMINT, FININT, CYBINT, HARDINT and LEGAL, with exact
  counts 29 FUNCTIONAL / 21 PARTIAL / 5 LOCKED.
- `GovernanceEnforcer` hard lock on modules 17, 22, 35, 43, 46 at registry, IPC and REST layers.
- `SecretVault`: DPAPI (Windows) and ChaCha20 + HMAC-SHA256 with a 0600 key file (POSIX); write-only API.
- `CaseSandbox`: allowlisted forensic tools, path canonicalisation, metacharacter rejection, timeout and
  process-tree termination with Win32 Job Objects / POSIX process groups.
- `AiOrchestrator`: deterministic planner, dual-pass verification, local Ollama default, opt-in external
  providers, untrusted-evidence wrapping and forged-tag neutralisation.
- Deterministic PDF writer and `VerumSeal` dossier with dual-hash seal manifest.
- Authenticated loopback API (13 route groups, 256-bit per-launch token) and headless CLI with
  `--self-check-governance`.
- Win32 + WebView2 desktop shell with dark titlebar, Mica backdrop, virtual local origin and in-process IPC.
- Obsidian Glass UI: five views, Ctrl+1…5, Ctrl+K palette, evidence dropzone, module matrix with 423 modal,
  custody timeline, sandbox terminal, vault and egress kill switch.
- `AgentOrchestrator`: Venice AI function-calling investigator with reasoning effort, web search,
  web scraping, citations, thinking traces and eight tools; locked modules blocked at the tool boundary.
- `VeniceClient` and `CurlCliHttpClient`: HTTPS through the system curl binary with a private config file
  (keys never on argv), verified against the live Venice model catalogue.
- `EphemeralSandbox`: throwaway Docker/Podman container with tmpfs, read-only root, no host mounts and no
  host fallback; returns `EPHEMERAL_SANDBOX_UNAVAILABLE` when no runtime exists.
- One-command installers (`install.sh`, `install.ps1`), tagged release workflow, expanded Ethical Source
  licence v1.1, and UI screenshots in `docs/screenshots`.
- Six GoogleTest suites (37 tests) and a CLI governance self-check registered with CTest.
- Windows and Linux CI workflows, CMake presets, vcpkg manifest, NSIS installer script and release packaging.

### Security

- Locked modules produce no findings and never enter the planner.
- Uncited `EXTERNAL_RECORD` findings are downgraded to `MODEL_HYPOTHESIS`.
- Evidence sanitisation neutralises forged `<system>`, `<assistant>`, `<tool>` tags and instruction prefixes.
- UI enforces a strict CSP with no remote origins.

### Known limits

- PARTIAL modules implement their documented local analysis; regional corpora and ONNX classifiers are the
  v4.x upgrade path.
- HTTPS adapters require the optional libcurl build; local Ollama over HTTP is the default transport.
- The desktop target requires MSVC and the WebView2 SDK and is not built on Linux.
