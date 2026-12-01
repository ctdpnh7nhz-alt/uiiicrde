<div align="center">

# UIIICRDE v4.3

**Unidad Internacional de Inteligencia, Investigación, Coordinación, Respuesta y Defensa Estratégica**

Local-first forensic OSINT / GEOINT / MASINT / SOCMINT / FININT / CYBINT / HARDINT workstation.

[![C++20](https://img.shields.io/badge/C%2B%2B-20%20%2F%2023-00599C?style=flat-square&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64%20%7C%20Linux-0a0c10?style=flat-square&logo=windows&logoColor=white)](#build)
[![UI](https://img.shields.io/badge/UI-Win32%20%2B%20WebView2-8fb6d9?style=flat-square&logo=microsoftedge&logoColor=white)](#desktop-shell)
[![Build](https://img.shields.io/badge/build-CMake%203.28%2B%20%2B%20Ninja-064F8C?style=flat-square&logo=cmake&logoColor=white)](CMakeLists.txt)
[![Tests](https://img.shields.io/badge/tests-72%20passing-7fc0ad?style=flat-square)](tests)
[![Modules](https://img.shields.io/badge/modules-80%20%C2%B7%2052%2F23%2F5-8fb6d9?style=flat-square)](#intelligence-catalogue)
[![Governance](https://img.shields.io/badge/governance-HTTP%20423%20hard%20lock-b98a86?style=flat-square)](#hard-laws)
[![Telemetry](https://img.shields.io/badge/telemetry-zero-7fc0ad?style=flat-square)](#hard-laws)
[![License](https://img.shields.io/badge/license-Ethical%20Source-c9a978?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/status-v4.3.0%20OBSIDIAN-0a0c10?style=flat-square)](#)

Founder ID `AR-0427` · Obsidian Labs · Lead Architect **Ryan / Mohamed El Karri** · Co-Developer **Moha / Mohamed El Makki**

</div>

---

## What this is

UIIICRDE v4.3 is a native C++20 forensic workstation for lawful investigations: fraud, missing persons,
infrastructure abuse and evidence preservation. It ingests artefacts, hashes them twice, records an
append-only custody chain, runs 80 intelligence modules across seven disciplines, and exports a
court-style VerumSeal dossier in which every statement is tagged as **direct observation**, **external
record** or **model hypothesis**.

4.3 is about the files analysts actually receive: one JPEG, one DOCX, one .eml, one wallet address. Nine
modules open them — Venice vision describes a photo and files the answer as a hypothesis, a signature
carver finds what is hidden inside a container, Office and PDF metadata give up authorship and tracked
changes, an email is reduced to its hop chain and attachment hashes, a GPX track is checked for
impossible legs, punycode domains are decoded and flagged, a SQLite database is read without writing to
it, bitcoin/segwit/ethereum addresses are checksum-verified offline, and an image is triaged for
appended payloads and LSB rewriting. Module 72 is the only one that uses a model, and Venice is the only
model provider.

The engine is hermetic. The only third-party code compiled into the core is a vendored SQLite 3.50.4
amalgamation; SHA-256, BLAKE3, MD5, MurmurHash3, HMAC, ChaCha20, FFT/DSP, image decoding, EXIF parsing
and PDF generation are implemented in-tree. HTTPS runs through the system `curl` transport when it is
available (verified against the live Venice API) or through the in-tree socket client, and the desktop
shell uses the system WebView2 runtime.

```
┌───────────────────────────────────────────────────────────────────────────┐
│  Win32 + WebView2 (ui/)          CLI parity (uiiicrde_cli)                │
│  Liquid Glass shell · 5 views · Ctrl+K palette · HTTP 423 lock modal      │
├───────────────────────────────────────────────────────────────────────────┤
│  Authenticated loopback API  127.0.0.1 · X-UIIICRDE-Token (256-bit)       │
├───────────────────────────────────────────────────────────────────────────┤
│  GovernanceEnforcer  ──►  423 for 17/22/35/43/46, 403 for unapproved net  │
│  ModuleRegistry (80) ──►  GEOINT MASINT SOCMINT FININT CYBINT HARDINT LEGAL│
├───────────────────────────────────────────────────────────────────────────┤
│  ForensicDatabase (SQLite WAL) · custody hash chain · review trigger      │
│  EvidenceIngestor (128 MiB cap, dual SHA-256 + BLAKE3, read-only blobs)   │
│  SecretVault (DPAPI / ChaCha20-HMAC) · CaseSandbox · AiOrchestrator       │
└───────────────────────────────────────────────────────────────────────────┘
```

## Install

Windows (no admin rights required):

```powershell
git clone https://github.com/ctdpnh7nhz-alt/UIIICRDE-PROJECT-.git
cd UIIICRDE-PROJECT-
powershell -ExecutionPolicy Bypass -File install.ps1
```

Linux:

```bash
git clone https://github.com/ctdpnh7nhz-alt/UIIICRDE-PROJECT-.git
cd UIIICRDE-PROJECT-
./install.sh
```

The installers build a Release binary, run the governance self-check, install into
`%LOCALAPPDATA%\UIIICRDE` or `~/.local`, and add shortcuts / a desktop entry. Tagged builds are also
produced by `.github/workflows/release.yml`.

## Venice AI investigator

The intake view has an **AI investigator** button next to the deterministic orchestrator. It drives a
function-calling loop: the model chooses tools, reads their results, iterates, and finishes with a
narrative tagged `MODEL_HYPOTHESIS`.

| Setting | Default | Notes |
|---|---|---|
| Model | `e2ee-deepseek-v4-1-flash-1017-abliterated` | The requested DeepSeek V4.1 Flash 1017 Abliterated model. Change it in **Vault → AI investigator**; `deepseek-v4-1-flash-1017-uncensored` is the fallback for web-search-heavy runs. |
| Reasoning | `high` | Sent as `reasoning_effort`; thinking is returned in the inspector trace. |
| Web search | `auto` | Venice `enable_web_search`, with `enable_web_citations`. |
| Web scraping | on | Venice `enable_web_scraping` for URLs in the prompt. |
| Tools | 8 | `list_modules`, `run_module`, `list_evidence`, `read_evidence`, `terminal`, `web_fetch`, `seal_dossier`, `finish`. |
| Vision | `qwen3-vl-235b-a22b` | Same key, same endpoint. `UIIICRDE_VENICE_VISION_MODEL` overrides it. Module 72 sends the image as a base64 data URL, never a public link. |

Venice is the only model provider in this build. The connection catalogue deliberately contains one AI
row; every other entry is a data source. Vision is not a second vendor, it is a content block on the same
request.

The 80-module catalogue is exposed to the model through tool calls, not pasted into the prompt. Locked
modules 17/22/35/43/46 are rejected at the tool boundary with HTTP 423, so the model cannot talk its way
past the governance lock.

Setup: **Vault & Governance → Venice.ai → Add key** (the value is sealed with DPAPI or ChaCha20-HMAC and
never returned by the API), arm **external transmission** for the session, then run the investigator. The
key is read from the vault, falling back to `VENICE_API_KEY`. A missing key fails cleanly with
`AGENT_LLM_FAILED`; nothing leaves the machine until egress is armed.

## Isolated OSINT terminal

The `terminal` tool and the sandbox view run inside a throwaway container:

- `docker run --rm` (or `podman`) with `--network none` by default;
- a tmpfs workspace, `--read-only` root, dropped capabilities, no-new-privileges;
- only the case's own evidence directory is mounted, never the host home or disk;
- the container is destroyed on exit, so installed OSINT tools disappear with it.

If no container runtime is installed, the terminal refuses to run (`EPHEMERAL_SANDBOX_UNAVAILABLE`)
rather than falling back to host execution. That refusal is deliberate: the app cannot damage the
analyst's disk because it never gets a host shell.

## Deep evidence review

For the case that starts with one photograph, the composer has a **deep review** pass that runs the
imagery pack in one go and returns a plain-language summary:

```bash
curl -s -X POST "$BASE/api/v1/cases/$CASE/deep-review" \
  -H "X-UIIICRDE-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"policy":{"allow_external_transmission":false}}'
```

It measures the pixels (exposure, shadow headroom, noise, sharpness, colour, block grid), builds the
palette and zone colours, measures the window and room geometry, reads the JPEG provenance, scans the
container for embedded objects and appended payloads, triages the LSB plane, orders every dated artefact
in the case, and reports which laboratory tools are installed. With GPS and a timestamp it puts the sun
where it was and checks any shadow the analyst measured. It does not identify anyone.

`docs/CAPABILITIES.md` walks through that exact scenario step by step, including what each result can and
cannot support.

## Connections

63 outside sources are declared with their purpose, key name, cost and adapter status — one of them is
the model gateway (Venice), the rest are data. The full list is generated from the code into
`docs/PROVIDERS.md`; the interface shows the same list in **Settings → Connections** and marks which ones
are already connected.

```bash
curl -s "$BASE/api/v1/providers" -H "X-UIIICRDE-Token: $TOKEN"   # what exists, what is configured
curl -s "$BASE/api/v1/tools" -H "X-UIIICRDE-Token: $TOKEN"       # which lab tools this machine has
```

Keys go into the local vault or the process environment. No key value is ever returned by an endpoint,
written to a case or included in a report.

## Documents

| Page | What it answers |
|---|---|
| [CAPABILITIES](docs/CAPABILITIES.md) | What the software measures, what it refuses, and what a human still has to decide |
| [MODULES](docs/MODULES.md) | All 80 modules: id, discipline, status, tier and the exact algorithm |
| [COVERAGE](docs/COVERAGE.md) | Section-by-section map of the public OSINT collections: built, provider, refused or left on the web |
| [PROVIDERS](docs/PROVIDERS.md) | Every outside source, its key name, its cost and whether an adapter ships (generated from code) |
| [LAB_TOOLS](docs/LAB_TOOLS.md) | The 18 laboratory CLIs the bridge knows, and which are installed here (generated from code) |
| [OSINT_SOURCES](docs/OSINT_SOURCES.md) | Where each module's method comes from, and the licence/ethics boundary |
| [API](docs/API.md) | Every endpoint, with request and response shapes |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Process model, storage, custody chain and the governance layers |
| [BUILD](docs/BUILD.md) | Windows, Linux and headless build, test and packaging |

## Screenshots

The interface is one chat surface. The model, module registry and credential values are not shown; evidence,
geospatial comparison, the dossier and settings are one keystroke away.

**Workspace** — case posture, evidence count and a rounded composer.

![Workspace](docs/screenshots/ui-chat-intro.png)

**Answer** — indicators recovered from a PDF and a statement, each tagged with its provenance tier.

![Case answer](docs/screenshots/ui-chat.png)

**Evidence** — original filenames, dual hashes and the hash-chained custody ledger.

![Evidence and custody](docs/screenshots/ui-evidence.png)

**Geospatial** — the same coordinate on Google, OpenStreetMap, Esri, Sentinel and NASA; dated frames when
live retrieval is enabled.

![Geospatial comparison](docs/screenshots/ui-map.png)

**Report and settings** — provenance-filtered dossier and a write-only credential panel.

![Report](docs/screenshots/ui-report.png)
![Settings](docs/screenshots/ui-settings.png)

## Hard laws

These are compiled invariants, not configuration.

| # | Invariant | Enforcement |
|---|-----------|-------------|
| 1 | Modules **17, 22, 35, 43, 46** return `HTTP 423` (`HTTP_423_GOVERNANCE_LOCKED`) | `GovernanceEnforcer` runs before any module code, at the registry, IPC bridge and REST layers. There is no bypass flag, environment variable or debug switch. |
| 2 | Strict local-first storage, zero telemetry | Storage resolves under `%LOCALAPPDATA%\UIIICRDE\storage` or `~/.local/share/uiiicrde/storage`. There is no analytics, crash reporter or background connection anywhere in the tree. |
| 3 | Epistemic separation | Every `Finding` carries exactly one `EpistemicTier`; uncited external findings are downgraded to `MODEL_HYPOTHESIS` at dispatch. |
| 4 | 128 MiB evidence cap, dual hash, custody chain, review invalidation | `kMaxEvidenceBytes = 134,217,728`; `DualHasher` computes SHA-256 + BLAKE3; blobs are read-only by digest; `trg_invalidate_reviews_on_new_evidence` flips `human_reviews.is_valid = 0`. |
| 5 | Untrusted evidence isolation | `UntrustedEvidenceWrapper` nonce-wraps evidence and neutralises forged tags (`<system>`, `</untrusted_evidence>`, `IGNORE PREVIOUS INSTRUCTIONS`, …) before any model sees it. |

Modules marked *opt-in network* additionally require `ExecutionPolicy::allow_external_transmission = true`
per run and are audited with destination and payload hash.

## Intelligence catalogue

**80 modules · 52 FUNCTIONAL · 23 PARTIAL · 5 LOCKED (HTTP 423)**

| Discipline | IDs | Modules |
|------------|-----|---------|
| GEOINT | 01–10, 59 | ChronoFrame, MasonryLock, ShadowCalc, LuminaSky, WindowVector, SocketTrace, ReflectionDeconv, PavementScan, TopoHorizon, FloraLocate, **MapWeave** |
| MASINT | 11–19 | GridHum, VocalPrism, VoiceUnmask, ReverbGeometry, SiliconTrace, SirenChime, **KeystrokeAcoustics (17 · locked)**, DopplerSpeed, BioAcoustix |
| SOCMINT | 20–29, 57, 61 | GhostSyntax, MultiApp600, **SilentProbe (22 · locked)**, AvatarDecompress, CircadianWheel, SnowflakeTimer, ForumGrafter, HandlePermutator, LanguageTransfer, CrossPlatformNexus, **MeshTrace**, **ContactWeave** |
| FININT | 30–39 | PeelBreaker, OriginGas, BridgeCorrelator, DrainerBytecode, MempoolSentry, **MixerDeanonymizer (35 · locked)**, ExchangeDepositCluster, CryptoInvoiceAudit, NFTSleeperTrace, FiatGatewayCorrelator |
| CYBINT | 40–48, 56, 58 | ShieldPierce, OnionScraper, BreachedIdentitySearch, **CanaryDeployer (43 · locked)**, SSLChainXray, SSHKeyPivot, **VPNLeaker (46 · locked)**, MalPayloadDetonator, PhishKitCloner, **SignalGrep**, **DomainLens** |
| HARDINT | 49–54 | BSSIDTriangulator, CellTowerCoverage, IMSIBurnerAudit, BruceM5Bridge, SDRSpectrumAnalyzer, ExifHexCarver |
| LEGAL | 55, 60 | VerumSeal — deterministic court-style PDF dossier + `.seal.json` manifest; **DossierParse** — PDF text layer, page count and document metadata |

Full algorithm and epistemic-output notes: [docs/MODULES.md](docs/MODULES.md).

## Build

### Windows 11/10 x64 (MSVC 2022 + vcpkg + WebView2)

```powershell
git clone https://github.com/moha20299ea-blip/uiiicrde-v4-cpp.git
cd uiiicrde-v4-cpp
$env:VCPKG_ROOT = "C:\dev\vcpkg"
.\scripts\build_windows.ps1 -Configuration Release
ctest --test-dir build\windows-release --output-on-failure
.\build\windows-release\UIIICRDE_v4.exe
```

The desktop target needs the WebView2 SDK headers (`vcpkg install webview2:x64-windows`, or place
`WebView2.h` under `third_party/webview2/include`). Without the SDK the engine and CLI still build and the
desktop target reports the missing runtime instead of pretending to start.

### Linux headless parity (CAINE / Ubuntu)

```bash
cmake --preset linux-cli
cmake --build --preset linux-cli
ctest --test-dir build/linux-cli --output-on-failure
./build/linux-cli/uiiicrde_cli --self-check-governance
./build/linux-cli/uiiicrde_cli --serve --port 8787
```

No root, no system SQLite headers and no vcpkg are required on Linux; GoogleTest is fetched by CMake when
no system GTest is found.

## Run

```bash
# governance self-check: 80 modules, exact status counts, 423 on all five locks
uiiicrde_cli --self-check-governance

# authenticated API + UI on loopback (prints the per-launch 64-hex token)
uiiicrde_cli --serve --port 8787

# create a case, ingest evidence, run a module, seal a dossier
uiiicrde_cli --create-case "Missing person — Barcelona"
uiiicrde_cli --ingest <case-id> ./artefact.jpg
uiiicrde_cli --run-module 3 --case <case-id> --evidence ./artefact.jpg --params '{"latitude":41.3874,"longitude":2.1686,"shadow_ratio":1.42}'
uiiicrde_cli --dossier <case-id>
```

Open the UI at the printed URL. The token can also be supplied as `#token=<64-hex>`; it is kept in
`sessionStorage` only, never on disk.

### Desktop shell

`UIIICRDE_v4.exe` hosts `ui/` on the virtual origin `https://app.uiiicrde.local/` via
`SetVirtualHostNameToFolderMapping`. It applies the Windows 11 dark titlebar (`DWMWA_USE_IMMERSIVE_DARK_MODE`)
and Mica backdrop (`DWMWA_SYSTEMBACKDROP_TYPE`), and calls the same `ApiRouter` in-process through the IPC
bridge. No localhost port is opened in desktop mode.

## API surface

All routes require `X-UIIICRDE-Token` and bind to `127.0.0.1` by default.

| Method | Route | Result |
|--------|-------|--------|
| GET | `/api/v1/health` | engine version, threads, module count, storage root, vault backend |
| POST | `/api/v1/cases` | `201` case created |
| GET | `/api/v1/cases` | case list with review-validity flag |
| GET | `/api/v1/cases/{id}` | single case |
| POST | `/api/v1/cases/{id}/evidence` | `201`, or `413` above 128 MiB |
| GET | `/api/v1/cases/{id}/custody` | evidence, chain validity, custody events |
| POST | `/api/v1/cases/{id}/review` | `201`, or `409` when there is no evidence |
| GET | `/api/v1/cases/{id}/findings` | persisted findings by tier |
| POST | `/api/v1/cases/{id}/dossier` | VerumSeal PDF + seal manifest |
| GET | `/api/v1/modules` | 80-module catalogue and status counts |
| POST | `/api/v1/modules/{id}/run` | `423` for 17/22/35/43/46, `403` for blocked egress |
| POST | `/api/v1/orchestrator/run` | dual-pass planning + verification report |
| POST | `/api/v1/sandbox/exec` | allowlisted tool execution inside the case workspace |
| POST/GET | `/api/v1/vault/secrets` | seal a key / list names only (`204` on store) |
| GET | `/api/v1/audit` | recent audit entries |

Details and payload examples: [docs/API.md](docs/API.md).

## Tests

```bash
ctest --test-dir build/linux-cli --output-on-failure
```

| Suite | Contract |
|-------|----------|
| `test_governance_locks` | 423 at registry **and** API for 17/22/35/43/46 even with external-egress and bypass parameters; token required |
| `test_modules_registry` | exactly 80 ids once, 52 FUNCTIONAL / 23 PARTIAL / 5 LOCKED, category distribution, stable identities |
| `test_v43` | keccak vector, base58check/bech32/EIP-55 addresses, EML hops and attachments, GPX anomaly, container trailer, punycode homograph, SQLite inventory, vision refusal without egress |
| `test_storage_custody` | SHA-256 + BLAKE3 published vectors, 128 MiB + 1 byte rejected with 413, review invalidation trigger, hash-chained ledger |
| `test_sandbox_security` | allowlist enforcement, metacharacter rejection, traversal and absolute-path escape rejection, real `sha256sum` execution |
| `test_dpapi_vault` | round-trip, no plaintext on disk, names-only listing, tamper detection, 0600 key file on POSIX |
| `test_orchestrator_isolation` | tag neutralisation, nonce wrapping, injection cannot dispatch locked modules, LLM output is always `MODEL_HYPOTHESIS` |
| `test_osint` | indicator classification and validators (IBAN mod-97, coordinate bounds), PDF text extraction, overlap dedupe, deterministic provider links |
| `test_inflate` / `test_pdf_text` | known zlib vector, corrupt-stream and output-cap bounds, PDF text-layer round trip |

## Repository layout

```
include/uiiicrde/      core · vault · storage · net · modules · sandbox · orchestrator · legal · api
src/                   matching implementation units + cli + desktop (Win32/WebView2)
ui/                    Liquid Glass frontend: tokens/layout/components/views CSS, bridge/store/views/app JS
tests/                 twenty-five GoogleTest suites (72 tests) + shared fixtures
docs/                  ARCHITECTURE · API · MODULES · COVERAGE · PROVIDERS · LAB_TOOLS · CAPABILITIES
scripts/               Windows build, NSIS installer, release packaging
third_party/sqlite3/   vendored SQLite 3.50.4 amalgamation
```

## Design system

Obsidian Glass: near-black surfaces, hairline borders, glass reserved for elevated chrome (command bar,
inspector, palette, modals), no neon gradients or decorative glow. Body text is 18.2:1 on the base surface,
secondary 9.5:1, metadata 5.9:1 (WCAG 2.2 AA floor exceeded). Numerals in hashes, timestamps, coordinates
and module ids are tabular monospace. Fonts resolve from locally installed Inter/Geist and JetBrains Mono
through `local()` only — no CDN request is possible; the CSP forbids remote origins.

## Scope and honest status

- **Verified in this repository's Linux build:** 80 modules registered with exact counts, governance locks at
  both layers, 72/72 GoogleTest tests, dual-hash vectors, 128 MiB guard, review-invalidation trigger,
  custody chain, sandbox rejections, encrypted vault, orchestrator isolation, CLI self-check, PDF upload and
  text extraction on a real case, local indicator sweep, and the loopback API serving the UI.
- **Not compiled here:** the Win32/WebView2 desktop target and the vcpkg manifest path require MSVC and the
  WebView2 SDK on Windows. The code is complete and guarded; CI builds it on `windows-2022`.
- **Opt-in network modules** return `403` unless external transmission is explicitly enabled; HTTPS adapters
  require the optional libcurl build (`-DUIIICRDE_WITH_CURL=ON`). Local Ollama over plain HTTP is the default
  model transport.
- PARTIAL modules are honestly partial: their local deterministic analysis is implemented; the documented
  regional corpora / ONNX models are the v4 upgrade path, not hidden stubs.

## License

Ethical Source license: free for human-protection, journalism, research and public-interest use; commercial
and law-enforcement deployment requires a license. Prohibited for authoritarian political police, spyware
brokers and mass civilian surveillance. See [LICENSE](LICENSE) and [GOVERNANCE.md](GOVERNANCE.md).

<div align="center"><sub>Built to protect civilians and accelerate lawful investigations. No telemetry. No backdoors. No exceptions.</sub></div>
