<div align="center">

# UIIICRDE

**Unified Local-First Forensic Intelligence & Investigation Workstation**  
*Built by **Obsidian Labs** · In active development since August 2025 · Full release roadmap through 2027*

[![C++20](https://img.shields.io/badge/C%2B%2B-20%20Native-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](CMakeLists.txt)
[![Modules](https://img.shields.io/badge/Modules-105%20Total-10B981?style=for-the-badge)](#105-module-intelligence-engine)
[![Governance](https://img.shields.io/badge/Governance-HTTP%20423%20Locked-EF4444?style=for-the-badge)](GOVERNANCE.md)
[![Telemetry](https://img.shields.io/badge/Telemetry-Zero%20%7C%20Local--First-0F172A?style=for-the-badge)](SECURITY.md)
[![Standards](https://img.shields.io/badge/Interchange-CASE%2FUCO%20%2B%20STIX%202.1-38BDF8?style=for-the-badge)](docs/ARCHITECTURE.md)
[![Version](https://img.shields.io/badge/Version-4.4.0-22C55E?style=for-the-badge)](CHANGELOG.md)

</div>

---

## Who We Are & Our Mission

**UIIICRDE** (*Unidad Internacional de Inteligencia, Investigación, Coordinación, Respuesta y Defensa Estratégica*) is developed by **Obsidian Labs**—an independent white-hat security and forensic engineering team.

We started building UIIICRDE in **August 2025** with a clear long-term engineering roadmap running through **2027**:
- **Cut case triage from months to 90 seconds**: Field investigators, cyber task forces, and defenders shouldn't have to glue together 10 disconnected tools or wait weeks in a central lab queue just to get a verifiable first pass on a photo, email, `.pcap`, `.lnk`, or crypto trail.
- **Protect people with court-defensible math**: Every single finding is cryptographically hashed (`SHA-256` + `BLAKE3`), stored locally in a hash-chained SQLite WAL custody ledger, and strictly separated into **`DIRECT_OBSERVATION`**, **`EXTERNAL_RECORD`**, and **`MODEL_HYPOTHESIS`** so an AI guess can never contaminate factual evidence.
- **Fund public protection through lawful licensing**: Enterprise and law-enforcement licensing funds R&D and sustains a free public victim reporting & defense initiative.
- **Zero-Tolerance Ethical Boundary**: UIIICRDE is strictly prohibited for authoritarian regimes, political police, commercial spyware brokers, or mass civilian surveillance.

---

## Quick Install

### Linux / macOS (Headless CLI + Local Web UI Server)
```bash
git clone https://github.com/ctdpnh7nhz-alt/uiiicrde.git
cd uiiicrde
./install.sh
```

Or build manually with CMake + Ninja:
```bash
cmake -B build -S . -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
./build/uiiicrde_cli --self-check-governance
```

### Windows 10 / 11 x64 (Native Win32 + WebView2 Desktop App)
```powershell
git clone https://github.com/ctdpnh7nhz-alt/uiiicrde.git
cd uiiicrde
.\install.ps1
```

---

## Core Architecture & Guarantees

| Pillar | Guarantee |
| :--- | :--- |
| **Local-First & Zero Telemetry** | All cases, blobs (`<= 128 MiB` per file), SQLite WAL databases, and dossiers stay on your machine. Outbound network/AI calls are blocked unless explicitly enabled per run (`allow_external_transmission = true`). |
| **Epistemic Separation** | Every output is tagged `DIRECT_OBSERVATION` (deterministic local math/bytes), `EXTERNAL_RECORD` (URL + UTC timestamp), or `MODEL_HYPOTHESIS` (AI/heuristic inference). |
| **Tamper-Evident Chain of Custody** | Dual `SHA-256` + `BLAKE3` digests, hash-chained `custody_events`, and an automatic SQLite trigger (`trg_invalidate_reviews_on_new_evidence`) that invalidates prior human sign-offs whenever new evidence arrives. |
| **Hard Governance Boundary (`HTTP 423`)** | 8 restricted modules (`17, 22, 35, 43, 46, 101, 102, 103`) are compiled as `LOCKED_HTTP_423` and refuse execution without a verified warrant bundle + founder dual-signature. |
| **Lab & Threat-Intel Interchange** | Native exports to **CASE 1.0 / UCO JSON-LD** (`81 CaseUcoExporter`), **OASIS STIX 2.1** (`82 Stix2BundleEmitter`), **CycloneDX 1.5 SBOM** (`84 SbomAttestor`), and **VerumSeal PDF** (`55 VerumSeal`). |
| **AI Deep Reasoning (Venice AI)** | Optional Venice AI text & vision orchestration (`72 VisionDesk`) protected by cryptographic-nonce untrusted-evidence wrappers against prompt injection. |

---

## 105-Module Intelligence Engine

UIIICRDE v4.4.0 ships **105 native C++20 modules** (`74 Functional` · `23 Partial` · `8 Locked at HTTP 423`):

| Discipline | Count | Highlights |
| :--- | :---: | :--- |
| **GEOINT** | `20` | `ShadowCalc`, `SolarLock`, `MapWeave`, `GeoTrack`, `C2paProvenanceReader`, `ProgressiveJpegScan`, `QrPayloadDecoder`, `AisAdsbTrackAudit` |
| **MASINT** | `14` | `GridHum` (ENF), `DopplerSpeed`, `SceneCensus`, `PaletteWeave`, `SpliceTrace`, `LabBench`, `VisionDesk` (Venice Vision) |
| **SOCMINT** | `15` | `GhostSyntax`, `AvatarDecompress`, `CircadianWheel`, `SnowflakeTimer`, `MeshTrace`, `ContactWeave`, `MboxBulkTriage`, `PgpKeyFingerprinter` |
| **FININT** | `13` | `PeelBreaker`, `OriginGas`, `DrainerBytecode`, `MempoolSentry`, `AddressSeal`, `SanctionsEntityScreen`, `CryptoSeedAudit` |
| **CYBINT** | `28` | `ShieldPierce`, `DomainLens`, `OnionSeal`, `CarveLens`, `MailTrace`, `NameGuard`, `StegoTriage`, `Stix2BundleEmitter`, `WarcHarForensics`, `PdfStructureAudit`, `PcapFlowTriage`, `ApkManifestAudit`, `PeImportTriage`, `TlsJa3Fingerprint`, `TorRelayMatcher`, `UrlRedirectUnshortener` |
| **HARDINT** | `8` | `IMSI`, `BruceM5Bridge`, `SDRSpectrumAnalyzer`, `ExifHexCarver`, `DbLens`, `LnkShortcutCarver` |
| **LEGAL** | `7` | `VerumSeal` (sealed PDF dossier), `DossierParse`, `OfficeTrace`, `CaseUcoExporter`, `NistCfttValidator`, `SbomAttestor`, `TimelineFusionEngine` |

> **Restricted (`HTTP 423` Locked — Warrant + Dual-Signature Required):**  
> `17 KeystrokeAcoustics` · `22 SilentProbe` · `35 MixerDeanonymizer` · `43 CanaryDeployer` · `46 VPNLeaker` · `101 DarkNetCrawler` · `102 TorHiddenServiceProbe` · `103 LeakCorpusCorrelator`

---

## Roadmap (August 2025 → 2027)

- **Aug 2025 – early 2026**: Core OSINT/forensic research, architecture design, and initial multi-discipline prototype.
- **2026 (`v4.0` → `v4.4.0`, Current)**: Hermetic C++20 engine, SQLite WAL custody ledger, 105 native modules, Venice AI deep-reasoning orchestrator, CASE/UCO + STIX 2.1 interchange, NIST CFTT self-validation, and native Win32/WebView2 desktop UI.
- **2027 (`v5.0` Target)**: Multi-gigabyte streaming evidence ingest, FIPS 140-3 crypto provider wrapper, third-party ISO 17025 / NIST CFTT validation reports, EV code-signed releases, and multi-worker agency intake mode.

---

## Documentation

| Document | Contents |
| :--- | :--- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Layered C++20 architecture, storage engine, and IPC design |
| [docs/MODULES.md](docs/MODULES.md) | Complete module catalogue and technical contracts |
| [docs/API.md](docs/API.md) | Authenticated loopback REST & WebView2 JSON API reference |
| [docs/PROVIDERS.md](docs/PROVIDERS.md) | Optional external OSINT API keys and free/paid tiers |
| [docs/BUILD.md](docs/BUILD.md) | Windows MSVC/WebView2 and Linux GCC/Clang build instructions |
| [GOVERNANCE.md](GOVERNANCE.md) | Non-negotiable white-hat ethics & `HTTP 423` lock policy |
| [SECURITY.md](SECURITY.md) | Responsible vulnerability disclosure |

---

<div align="center">
<sub>Developed with discipline by <strong>Obsidian Labs</strong> · 2025–2027</sub>
</div>
