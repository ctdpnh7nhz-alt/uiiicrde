<div align="center">

<p align="center">
  <img src="assets/uiiicrde-logo.png" alt="UIIICRDE Logo" width="135" />
  &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <img src="assets/obsidian-labs-logo.png" alt="Obsidian Labs Logo" width="172" />
</p>
<p align="center">
  <strong>UIIICRDE</strong> · Global Humanity Cooperation &nbsp;&nbsp;|&nbsp;&nbsp; <strong>Obsidian Labs</strong> · Research · Development · Humanity
</p>

<br/>

[![Version](https://img.shields.io/badge/Release-v4.4.0-22C55E?style=for-the-badge)](CHANGELOG.md)
[![C++20](https://img.shields.io/badge/C%2B%2B-20%20Native-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](CMakeLists.txt)
[![Modules](https://img.shields.io/badge/Intel%20Modules-105%20Total-10B981?style=for-the-badge)](#intelligence-disciplines-105-modules)
[![Tests](https://img.shields.io/badge/GoogleTest-82%2F82%20Passing-16A34A?style=for-the-badge&logo=checkmarx&logoColor=white)](tests/)
[![Governance](https://img.shields.io/badge/Governance-HTTP%20423%20Locked-EF4444?style=for-the-badge&logo=shield&logoColor=white)](GOVERNANCE.md)
[![API Keys](https://img.shields.io/badge/Providers-63%20APIs%20Catalogued-0EA5E9?style=for-the-badge)](docs/API_KEYS.md)

[![Local-First](https://img.shields.io/badge/Privacy-100%25%20Local--First-0F172A?style=flat-square&logo=lock&logoColor=34D399)](SECURITY.md)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero%20Phone--Home-0F172A?style=flat-square)](SECURITY.md)
[![Platform](https://img.shields.io/badge/Platform-Windows%2011%20%7C%20Linux-1E293B?style=flat-square&logo=windows&logoColor=white)](docs/BUILD.md)
[![SQLite WAL](https://img.shields.io/badge/Custody-SQLite%20WAL%20%2B%20Hash%20Chain-0284C7?style=flat-square&logo=sqlite&logoColor=white)](include/uiiicrde/storage/forensic_db.hpp)
[![CASE/UCO](https://img.shields.io/badge/Interchange-CASE%201.0%20%2F%20UCO-38BDF8?style=flat-square)](src/modules/aegis_interchange.cpp)
[![STIX 2.1](https://img.shields.io/badge/Threat%20Intel-OASIS%20STIX%202.1-0EA5E9?style=flat-square)](src/modules/aegis_interchange.cpp)
[![NIST CFTT](https://img.shields.io/badge/Validation-NIST%20CFTT%20Self--Check-14B8A6?style=flat-square)](src/modules/aegis_interchange.cpp)
[![SBOM](https://img.shields.io/badge/Supply%20Chain-CycloneDX%201.5%20SBOM-6366F1?style=flat-square)](src/modules/aegis_interchange.cpp)
[![Venice AI](https://img.shields.io/badge/Deep%20Reasoning-Venice%20AI%20%2B%20Vision-8B5CF6?style=flat-square)](src/net/venice_client.cpp)
[![Timeline](https://img.shields.io/badge/Development-Aug%202025%20%E2%86%92%202027-F59E0B?style=flat-square)](#roadmap-august-2025--2027)

</div>

---

## Our Mission & Goal

**UIIICRDE** (*Unidad Internacional de Inteligencia, Investigación, Coordinación, Respuesta y Defensa Estratégica*) is built by **Obsidian Labs** with one clear mission: **protect innocent people, stop cybercrime, and help lawful investigators solve cases faster.**

Started in **August 2025** and engineered on a disciplined roadmap through **2027**, UIIICRDE replaces slow, fragmented workflows with a single native C++20 workstation:
- **Save Lives & Stop Cybercrime**: Cut first-pass forensic triage on kidnapping, extortion, cyberfraud, and online exploitation evidence from weeks in a lab queue down to **90 seconds on an investigator's laptop**.
- **Court-Defensible Truth**: Every file is dual-hashed (`SHA-256` + `BLAKE3`), logged in a tamper-evident hash-chained SQLite custody ledger, and split into **`DIRECT_OBSERVATION`**, **`EXTERNAL_RECORD`**, and **`MODEL_HYPOTHESIS`** so AI leads never contaminate proven facts.
- **Public Protection First**: Lawful enterprise & agency licensing funds R&D and sustains a free public victim protection initiative.
- **Hard Ethical Line (`HTTP 423`)**: Strictly prohibited for authoritarian regimes, political police, spyware brokers, or mass civilian surveillance. High-sensitivity modules stay compiled as `LOCKED_HTTP_423` unless unlocked by a verified legal warrant + dual signature.

---

## Quick Install

### Linux / macOS
```bash
git clone https://github.com/ctdpnh7nhz-alt/uiiicrde.git
cd uiiicrde
cmake -B build -S . -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
./build/uiiicrde_cli --self-check-governance
./build/tests/uiiicrde_tests
```

### Windows 10 / 11 x64 (Native Win32 + WebView2 Desktop App)
```powershell
git clone https://github.com/ctdpnh7nhz-alt/uiiicrde.git
cd uiiicrde
.\install.ps1
```

---

## Intelligence Disciplines (105 Modules)

UIIICRDE v4.4.0 packs **105 native C++20 modules** (`75 Functional` · `22 Partial` · `8 Locked at HTTP 423`) across 7 specialized disciplines:

| Discipline | Modules | What It Does in an Investigation | Key Modules |
| :--- | :---: | :--- | :--- |
| **GEOINT** *(Geospatial & Visual)* | `20` | Pinpoints **where and when** a photo, video, or track was captured—using solar shadow geometry, weather history, building/horizon cues, GPX/AIS/ADS-B tracks, C2PA AI-provenance checks, and progressive JPEG analysis. | `ShadowCalc`, `SolarLock`, `MapWeave`, `GeoTrack`, `C2paProvenanceReader`, `ProgressiveJpegScan`, `QrPayloadDecoder`, `AisAdsbTrackAudit` |
| **MASINT** *(Acoustic, Signal & Pixel)* | `14` | Extracts **hidden physical measurements** from audio and images—50/60 Hz power-grid hum (ENF), room acoustics, Doppler speed, camera sensor noise, re-save tampering, and opt-in Venice Vision scene descriptions. | `GridHum`, `DopplerSpeed`, `SceneCensus`, `PaletteWeave`, `SpliceTrace`, `LabBench`, `VisionDesk` |
| **SOCMINT** *(Social & Linguistic)* | `15` | Connects **accounts, handles, and communication trails** across platforms—decoding Discord/X/Instagram Snowflake timestamps, 24h timezone activity wheels, writing stylometry, avatar hashes, `.mbox` spools, and PGP keys. | `GhostSyntax`, `AvatarDecompress`, `CircadianWheel`, `SnowflakeTimer`, `MeshTrace`, `ContactWeave`, `MboxBulkTriage`, `PgpKeyFingerprinter` |
| **FININT** *(Financial & Crypto)* | `13` | Follows **illicit money and crypto trails**—validating BTC/ETH/TRON addresses offline, tracing peel chains and gas funders, clustering exchange deposits, screening OFAC/OpenSanctions lists, and flagging exposed BIP-39 seed phrases. | `PeelBreaker`, `OriginGas`, `DrainerBytecode`, `MempoolSentry`, `AddressSeal`, `SanctionsEntityScreen`, `CryptoSeedAudit` |
| **CYBINT** *(Cyber, Malware & Dark Web)* | `28` | Uncovers **attacker infrastructure and digital threats**—analyzing `.eml` mail hops, `.pcap` traffic flows, static PE/APK/PDF/phish-kit artifacts, WARC/HAR captures, SSL/JA3 fingerprints, Tor relays, `.onion` v3 checksums, and STIX 2.1 IOCs. | `ShieldPierce`, `DomainLens`, `OnionSeal`, `CarveLens`, `MailTrace`, `PcapFlowTriage`, `ApkManifestAudit`, `PeImportTriage`, `Stix2BundleEmitter`, `TorRelayMatcher` |
| **HARDINT** *(Hardware, RF & Binary)* | `8` | Inspects **device, radio, and OS artifacts**—analyzing CDR/IMSI burner patterns, M5StickC/ESP32 RF captures, SDR IQ spectrums, raw EXIF/hex trailers, read-only SQLite DBs (with deleted pages), and Windows `.lnk` shortcuts. | `IMSI`, `BruceM5Bridge`, `SDRSpectrumAnalyzer`, `ExifHexCarver`, `DbLens`, `LnkShortcutCarver` |
| **LEGAL** *(Custody, Validation & Export)* | `7` | Turns raw findings into **court-admissible evidence**—sealing PDF dossiers with dual hashes, fusing cross-module UTC super-timelines, running NIST CFTT self-tests, and exporting **CASE/UCO** + **CycloneDX SBOM** for forensic labs. | `VerumSeal`, `DossierParse`, `OfficeTrace`, `CaseUcoExporter`, `NistCfttValidator`, `SbomAttestor`, `TimelineFusionEngine` |

> **Warrant-Gated (`HTTP 423` Hard-Locked):** `17 KeystrokeAcoustics` · `22 SilentProbe` · `35 MixerDeanonymizer` · `43 CanaryDeployer` · `46 VPNLeaker` · `101 DarkNetCrawler` · `102 TorHiddenServiceProbe` · `103 LeakCorpusCorrelator`

---

## Roadmap (August 2025 → 2027)

| Phase | Timeframe | Milestones | Status |
| :--- | :--- | :--- | :---: |
| **Phase 1 — Foundation** | Aug – Dec 2025 | OSINT/GEOINT research, epistemic separation model, white-hat governance charter, initial 55-module prototype | **Completed** |
| **Phase 2 — Native C++20 Core** | Jan – Aug 2026 | Zero-dependency C++20 engine, SQLite WAL custody ledger, dual `SHA-256`+`BLAKE3` hashing, DPAPI vault, case-scoped sandbox, Win32/WebView2 Liquid Glass UI | **Completed** |
| **Phase 3 — 105-Module & Lab Interchange** | Sep – Dec 2026 | Expanded to **105 modules**, Venice AI + Vision orchestration, `CASE 1.0/UCO`, `STIX 2.1`, `CycloneDX SBOM`, `NIST CFTT` self-validator, 82/82 passing GoogleTests (`v4.4.0`) | **Live Now** |
| **Phase 4 — Scale & Hardening** | Q1 – Q2 2027 | Streaming multi-GB evidence ingest (lifting 128 MiB cap), progressive/HEVC video decoding, FIPS 140-3 crypto provider wrapper, EV code-signed installers | **Planned** |
| **Phase 5 — Agency & Public Release** | Q3 – Q4 2027 | Independent ISO 17025 / NIST CFTT validation reports, multi-worker intake clustering for cyber task forces, free public victim reporting portal launch (`v5.0`) | **Target 2027** |

---

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [All Modules](docs/MODULES.md) · [API Reference](docs/API.md) · [OSINT Providers](docs/PROVIDERS.md) · [Build Guide](docs/BUILD.md) · [Governance (`HTTP 423`)](GOVERNANCE.md) · [Security](SECURITY.md)

---

<div align="center">
<sub><strong>Obsidian Labs</strong> · Research · Development · Humanity · 2025–2027</sub>
</div>
