# Intelligence catalogue

105 legacy modules across the original disciplines and later expansion groups. `FUNCTIONAL` modules perform their full local analysis. `PARTIAL` modules
perform the documented deterministic analysis locally and honestly report the missing corpus/model instead of
fabricating output. `LOCKED` modules can never execute.

Legend: **Tier** is the primary epistemic output. Network modules require explicit per-run opt-in.

## GEOINT — 01–10

| ID | Module | Status | Tier | Implementation |
|----|--------|--------|------|----------------|
| 01 | ChronoFrame | FUNCTIONAL | DIRECT | JPEG/PNG timestamp extraction, frame delta histogram over decodable frames, container metadata |
| 02 | MasonryLock | PARTIAL | DIRECT | Canny edges + Hough lines; brick course aspect ratio and mortar spacing statistics |
| 03 | ShadowCalc | FUNCTIONAL | DIRECT | NOAA solar position: Julian day, declination, equation of time, azimuth/elevation from shadow ratio, latitude/longitude and UTC |
| 04 | LuminaSky | PARTIAL | EXTERNAL | Open-Meteo historical archive query (cloud cover, shortwave radiation, precipitation) with URL + UTC retrieval |
| 05 | WindowVector | PARTIAL | DIRECT | Facade contour and morphological grid extraction; frame aspect ratios and shutter geometry |
| 06 | SocketTrace | PARTIAL | HYPOTHESIS | ROI contour analysis of outlet plate proportions with Type C/F/G/A/B heuristics |
| 07 | ReflectionDeconv | PARTIAL | DIRECT | LAB-space CLAHE and unsharp mask on specular ROIs, deterministic enhanced crop |
| 08 | PavementScan | PARTIAL | DIRECT | Gabor/LBP texture descriptors for asphalt, cobblestone, tactile paving, curb profiles |
| 09 | TopoHorizon | PARTIAL | DIRECT | Sky/ground segmentation and normalised horizon ridgeline vectorisation |
| 10 | FloraLocate | PARTIAL | HYPOTHESIS | HSV canopy segmentation, dominant foliage colour and leaf-density descriptors (biome cues) |

## MASINT — 11–19

| ID | Module | Status | Tier | Implementation |
|----|--------|--------|------|----------------|
| 11 | GridHum | PARTIAL | DIRECT | STFT around 50/60 Hz and harmonics; ENF peak tracking per frame |
| 12 | VocalPrism | PARTIAL | DIRECT | Four-band Butterworth/IIR filterbank (sub, formant, presence, air) with WAV stem output |
| 13 | VoiceUnmask | PARTIAL | HYPOTHESIS | Pitch/formant envelope analysis and synthetic pitch-shift anomaly score |
| 14 | ReverbGeometry | PARTIAL | DIRECT | Schroeder backward integration for RT60 and room-volume bounds |
| 15 | SiliconTrace | PARTIAL | DIRECT | Wavelet/median denoising residual and normalised cross-correlation between image pairs |
| 16 | SirenChime | PARTIAL | DIRECT | Tonal peak tracking of fundamental sweeps (Hi-Lo vs Yelp/Wail profiles) |
| 17 | KeystrokeAcoustics | **LOCKED** | — | `HTTP_423_GOVERNANCE_LOCKED`; no execution path |
| 18 | DopplerSpeed | FUNCTIONAL | DIRECT | `v = c·(f_approach − f_recede)/(f_approach + f_recede)` from tracked peaks |
| 19 | BioAcoustix | PARTIAL | DIRECT | Band-energy onset detection and spectrogram peak segmentation (2–10 kHz) |

## SOCMINT — 20–29

| ID | Module | Status | Tier | Implementation |
|----|--------|--------|------|----------------|
| 20 | GhostSyntax | FUNCTIONAL | DIRECT + HYPOTHESIS | Character/word n-grams, punctuation cadence, type-token ratio, sentence length, cosine similarity |
| 21 | MultiApp600 | PARTIAL | EXTERNAL | Async existence checks across ten public developer/social endpoints with backoff |
| 22 | SilentProbe | **LOCKED** | — | `HTTP_423_GOVERNANCE_LOCKED`; covert presence probing disabled |
| 23 | AvatarDecompress | FUNCTIONAL | DIRECT | 9×8 grayscale resize, 64-bit dHash, exact Hamming distance between case avatars |
| 24 | CircadianWheel | FUNCTIONAL | DIRECT + HYPOTHESIS | 24-hour UTC histogram, circular mean/variance, quiet-window trough, UTC offset window |
| 25 | SnowflakeTimer | FUNCTIONAL | DIRECT | Discord `(id>>22)+1420070400000`, X `(id>>22)+1288834974657`, Instagram `(id>>23)+1314220021721` |
| 26 | ForumGrafter | FUNCTIONAL | DIRECT | Offline HTML/JSON thread parsing; author-reply directed graph and quote lineage |
| 27 | HandlePermutator | FUNCTIONAL | DIRECT | Leetspeak, separator swaps, birth-year suffixes, prefix/suffix permutations |
| 28 | LanguageTransfer | PARTIAL | HYPOTHESIS | Unicode script distribution, function-word frequency, punctuation/false-friend cues |
| 29 | CrossPlatformNexus | FUNCTIONAL | HYPOTHESIS | Weighted identity clusters over handles, dHash matches, bio links and stylometry scores |

## FININT — 30–39

| ID | Module | Status | Tier | Implementation |
|----|--------|--------|------|----------------|
| 30 | PeelBreaker | FUNCTIONAL | DIRECT + HYPOTHESIS | UTXO peel-chain detection: change ratio > 0.85 plus round payment output |
| 31 | OriginGas | FUNCTIONAL | DIRECT | First inbound native gas funder trace across imported EVM ledgers |
| 32 | BridgeCorrelator | FUNCTIONAL | HYPOTHESIS | Cross-chain lock/mint matching by time window and amount-minus-fee |
| 33 | DrainerBytecode | FUNCTIONAL | DIRECT | Static selector/opcode scan for `permit`, `setApprovalForAll`, `transferFrom` drain patterns |
| 34 | MempoolSentry | FUNCTIONAL | EXTERNAL | mempool.space adapter: UTXOs, confirmations, fee rates, RBF flags |
| 35 | MixerDeanonymizer | **LOCKED** | — | `HTTP_423_GOVERNANCE_LOCKED` |
| 36 | ExchangeDepositCluster | FUNCTIONAL | HYPOTHESIS | Common-input ownership and sweep-to-hot-wallet clustering over imported ledgers |
| 37 | CryptoInvoiceAudit | FUNCTIONAL | DIRECT | Deterministic reconciliation of amounts, addresses, tx hashes and fiat deltas |
| 38 | NFTSleeperTrace | FUNCTIONAL | EXTERNAL | Blockscout ERC-721 transfer history, dormant holds and wash loops |
| 39 | FiatGatewayCorrelator | FUNCTIONAL | HYPOTHESIS | Timestamp/amount/reference matching between bank CSV and on-chain withdrawals |

## CYBINT — 40–48

| ID | Module | Status | Tier | Implementation |
|----|--------|--------|------|----------------|
| 40 | ShieldPierce | FUNCTIONAL | EXTERNAL + DIRECT | Passive DNS, crt.sh certificate transparency JSON, MurmurHash3 favicon hash |
| 41 | OnionScraper | PARTIAL | DIRECT | Offline .onion HTML snapshot parsing: emails, PGP keys, BTC/XMR addresses, internal links |
| 42 | BreachedIdentitySearch | PARTIAL | EXTERNAL | HIBP v3 breach metadata with vault-held key (names/dates only, never passwords) |
| 43 | CanaryDeployer | **LOCKED** | — | `HTTP_423_GOVERNANCE_LOCKED`; active beacon deployment prohibited |
| 44 | SSLChainXray | FUNCTIONAL | EXTERNAL | TLS handshake with full X.509 chain: SANs, issuer, SHA-256 fingerprint, validity, key algorithm |
| 45 | SSHKeyPivot | FUNCTIONAL | DIRECT | `ssh-ed25519` / `ssh-rsa` parser, MD5 and SHA-256 fingerprints, cross-case reuse graph |
| 46 | VPNLeaker | **LOCKED** | — | `HTTP_423_GOVERNANCE_LOCKED` |
| 47 | MalPayloadDetonator | FUNCTIONAL | DIRECT | Static only: PE/ELF headers, section entropy, ASCII/UTF-16 string carving, IOC regexes |
| 48 | PhishKitCloner | FUNCTIONAL | DIRECT | Static only: exfiltration endpoints, Telegram bot tokens, brand-impersonation assets |

## HARDINT — 49–54

| ID | Module | Status | Tier | Implementation |
|----|--------|--------|------|----------------|
| 49 | BSSIDTriangulator | PARTIAL | HYPOTHESIS | IEEE 802.11 OUI resolver, log-distance path-loss estimation from wardriving CSV |
| 50 | CellTowerCoverage | PARTIAL | DIRECT | MCC/MNC/LAC/CID parsing and sector azimuth geometry from cell logs |
| 51 | IMSIBurnerAudit | FUNCTIONAL | DIRECT | CDR/IMEI/IMSI analysis: short-lived SIM swaps, co-located handset transitions, call bursts |
| 52 | BruceM5Bridge | FUNCTIONAL | DIRECT | M5StickC Plus2 (Bruce) and ESP32 Sub-GHz/Wi-Fi/BLE passive capture import |
| 53 | SDRSpectrumAnalyzer | FUNCTIONAL | DIRECT | complex64 IQ reader, windowed FFT power spectral density, carrier peak detection |
| 54 | ExifHexCarver | FUNCTIONAL | DIRECT | JPEG EXIF/XMP/IPTC, PNG chunks, PDF Info/XMP, magic mismatch, trailing-data carving |

## LEGAL — 55

| ID | Module | Status | Tier | Implementation |
|----|--------|--------|------|----------------|
| 55 | VerumSeal | FUNCTIONAL | DIRECT | Deterministic PDF: case metadata, evidence inventory with dual hashes, custody chain, review stamp, three segregated finding sections, governance attestation; `.seal.json` manifest with PDF SHA-256 + BLAKE3 |

## OSINT expansion — 56–61

Added in 4.1. All six are fully local unless noted; **MapWeave** and **DomainLens** require the per-run
external-transmission opt-in.

| ID | Module | Discipline | Status | Tier | Implementation |
|----|--------|------------|--------|------|----------------|
| 56 | SignalGrep | CYBINT | FUNCTIONAL | DIRECT | Bounded tokenizer with validators: emails, phones, IPv4, URLs, domains, BTC/ETH/XMR, onion services, Telegram tokens, SSH keys, MAC, IBAN (mod-97), JWT, MD5/SHA-1/SHA-256, coordinates; SHA-256-bound evidence |
| 57 | MeshTrace | SOCMINT | FUNCTIONAL | DIRECT | Deterministic profile-URL footprint across 66 platforms; optional bounded HEAD/GET presence probe with soft-404 caveat |
| 58 | DomainLens | CYBINT | FUNCTIONAL | DIRECT/EXTERNAL | DNS over HTTPS, SPF/DMARC, RDAP registration, certificate-transparency subdomains, Wayback history and IP geolocation; every record carries URL + UTC |
| 59 | MapWeave | GEOINT | FUNCTIONAL | EXTERNAL | Ten provider deep links plus two dated NASA GIBS / Esri frames for visual change review, SHA-256 bound |
| 60 | DossierParse | LEGAL | FUNCTIONAL | DIRECT | PDF object walk, in-tree DEFLATE and text-operator decoding; page count, Info metadata, honest scanned-document report |
| 61 | ContactWeave | SOCMINT | FUNCTIONAL | DIRECT | E.164 normalisation with calling-code table, country/region derivation, Gravatar existence, deterministic search pivots |

## Locked modules

| ID | Name | Why locked |
|----|------|-----------|
| 17 | KeystrokeAcoustics | Acoustic keystroke inference is surveillance-grade and requires a warrant |
| 22 | SilentProbe | Covert active presence probing |
| 35 | MixerDeanonymizer | De-anonymisation of financial mixers |
| 43 | CanaryDeployer | Active beacon/canary deployment |
| 46 | VPNLeaker | Covert endpoint attribution |

These five are `ModuleStatus::LockedHttp423`, return `HTTP_423_GOVERNANCE_LOCKED` at every entry point, and are
excluded from orchestration planning. The compile-time set lives in `GovernanceEnforcer::locked_module_ids()`.

## Deep-evidence modules — 62–71

These were added in 4.2 to cover the "one photograph and nothing else" case, plus the
three gaps that every investigation hits: validating an address, turning an indicator
into reproducible queries, and ordering the case in time. Every row below is local and
deterministic unless the row says otherwise.

| ID | Module | Discipline | Status | Primary tier | Implementation |
|----|--------|-----------|--------|--------------|----------------|
| 62 | SceneCensus | MASINT | FUNCTIONAL | DIRECT | Decoded RGB, 256-bin luminance histogram, deep-shadow and clipping shares, noise sigma from the high-pass median, Laplacian variance, colourfulness, 8-pixel block-grid energy |
| 63 | SolarLock | GEOINT | FUNCTIONAL | DIRECT + HYPOTHESIS | NOAA solar position from EXIF GPS/time or parameters; daylight phase; expected shadow ratio; observed shadow azimuth and length compared against the sun; latitude band inversion |
| 64 | PaletteWeave | MASINT | FUNCTIONAL | DIRECT + HYPOTHESIS | Deterministic k-means palette, HSV family naming, top/middle/bottom zone colours, YCbCr skin-tone share, gray-world white balance |
| 65 | GlazingGrid | GEOINT | FUNCTIONAL | DIRECT + HYPOTHESIS | Sobel + Hough line classification, pane pitch and periodicity, sky share in the top third, horizon step detection, left-right symmetry |
| 66 | SpliceTrace | MASINT | FUNCTIONAL | DIRECT + HYPOTHESIS | JPEG marker and quantisation-table parsing with a table fingerprint, thumbnail presence, EXIF-vs-decoded dimension check, Software tag, re-save grid periodicity |
| 67 | CameraHunt | GEOINT | PARTIAL | EXTERNAL + HYPOTHESIS | Windy, OpenWebcamDB and OpenEye adapters for public cameras near a point, with citations; map links and perceptual hash for the manual reverse-image step. Requires live retrieval and a provider key |
| 68 | LabBench | MASINT | FUNCTIONAL | DIRECT | Runs installed forensic CLIs (exiftool, file, strings, tesseract, pdfinfo, ffprobe, …) with argv only, workspace confinement, bounded timeout and SHA-256 of captured output |
| 69 | OnionSeal | CYBINT | FUNCTIONAL | DIRECT | RFC 4648 base32 + SHA3-256 over ".onion checksum" + public key + version; v2 legacy detection; typo detection; no network |
| 70 | DorkForge | SOCMINT | FUNCTIONAL | DIRECT | Indicator extraction and ten fixed query templates across Google, Bing, DuckDuckGo, Yandex, Brave, GitHub code, Wayback, urlscan and paste mirrors |
| 71 | ChronoWeave | GEOINT | FUNCTIONAL | DIRECT + HYPOTHESIS | EXIF DateTimeOriginal/DateTime, PDF CreationDate/ModDate and filename dates normalised to UTC, sorted, with same-file clock conflicts flagged |

## File, record and model modules — 72–80

Added in 4.3. These answer the questions that arrive *after* the photograph: what else is
inside this file, who wrote this document, where did this email really come from, is this
address real, what does the model see. Module 72 is the only module that talks to a model,
and it uses the single provider this project supports: Venice.

| ID | Module | Discipline | Status | Primary tier | Implementation |
|----|--------|-----------|--------|--------------|----------------|
| 72 | VisionDesk | MASINT | PARTIAL | HYPOTHESIS | Venice `chat/completions` with `image_url` base64 data URL and a vision model (`qwen3-vl-235b-a22b` by default); strict JSON scene inventory; identity-blind prompt; raw text retained. Needs a key and the per-run network opt-in |
| 73 | CarveLens | CYBINT | FUNCTIONAL | DIRECT + HYPOTHESIS | Magic-signature scan for JPEG/PNG/PDF/ZIP/GZIP/7z/RAR/SQLite/ELF/OLE2/RIFF; embedded-object offsets; end-marker (EOI/IEND/%%EOF/EOCD) trailer extraction with entropy and SHA-256 |
| 74 | OfficeTrace | LEGAL | FUNCTIONAL | DIRECT + HYPOTHESIS | ZIP central-directory walk, in-tree inflate, `docProps/core.xml`, `docProps/app.xml` and ODF `meta.xml` field extraction; author, last-modified-by, timestamps, revision, company, application; comment and tracked-change counts; `vbaProject.bin` detection |
| 75 | MailTrace | CYBINT | FUNCTIONAL | DIRECT + HYPOTHESIS | RFC 5322 header unfolding, Received-chain walk with IPv4 extraction, Authentication-Results SPF/DKIM/DMARC verdicts, X-Originating-IP, From/Return-Path domain mismatch, MIME attachment decode with SHA-256 |
| 76 | GeoTrack | GEOINT | FUNCTIONAL | DIRECT + HYPOTHESIS | GPX `trkpt`/`wpt` and KML `coordinates` parse; haversine distance, duration, average and peak speed, bounding box; legs faster than 900 km/h flagged |
| 77 | NameGuard | CYBINT | FUNCTIONAL | HYPOTHESIS | RFC 3492 punycode decode, Cyrillic/Greek confusable fold to a Latin skeleton, mixed-script detection, Levenshtein distance to 21 protected brand names |
| 78 | DbLens | HARDINT | FUNCTIONAL | DIRECT | SQLite read-only open, `sqlite_master` inventory, per-table row counts, `page_size`/`page_count`/`freelist_count`, schema SHA-256, `quick_check`; never writes |
| 79 | AddressSeal | FININT | FUNCTIONAL | DIRECT | base58check (double SHA-256) for bitcoin P2PKH/P2SH and tron, bech32/bech32m polymod for segwit, EIP-55 keccak256 case checksum for ethereum; no wallet, no transaction construction |
| 80 | StegoTriage | CYBINT | FUNCTIONAL | DIRECT + HYPOTHESIS | Per-channel LSB chi-square pair test (127 df), end-marker trailer hash, JPEG COM/APPn segment scan, PNG tEXt/iTXt/zTXt chunk scan |

Every one of these is local and deterministic except 72. None of them resolves a person.


## Legacy expansion modules — 81–105

Added in the 4.4 legacy prototype. This public index records the module names and groups for
history and transparency; it does not describe the current private UIIICRDE core.

| Range | Group | Modules |
| --- | --- | --- |
| 81–84 | Forensic interchange and validation | CaseUcoExporter, Stix2BundleEmitter, NistCfttValidator, SbomAttestor |
| 85–90 | Deep media, document, and archive forensics | C2paProvenanceReader, ProgressiveJpegScan, WarcHarForensics, PdfStructureAudit, MboxBulkTriage, QrPayloadDecoder |
| 91–100, 104–105 | Network, binary, and artifact forensics | PcapFlowTriage, ApkManifestAudit, LnkShortcutCarver, PeImportTriage, TlsJa3Fingerprint, TorRelayMatcher, PgpKeyFingerprinter, AisAdsbTrackAudit, SanctionsEntityScreen, UrlRedirectUnshortener, CryptoSeedAudit, TimelineFusionEngine |
| 101–103 | Agency-licensed dark-web modules | DarkNetCrawler, TorHiddenServiceProbe, LeakCorpusCorrelator — hard-locked in the legacy prototype |
