# What was taken from the public OSINT collections, and what was not

Two public collections were used as a checklist:

- `apurvsinghgautam/dark-web-osint-tools` — dark-web search, onion discovery and
  crawling utilities.
- `cipher387/osint_stuff_tool_collection` — a very large catalogue of OSINT sites and
  scripts organised by category.

A catalogue entry is not a feature. Each item below was either implemented as a real,
tested module, declared as a documented connection in `docs/PROVIDERS.md`, or refused
with a reason. Nothing is listed here that the software does not actually do.

## From the dark-web collection

| Source idea | What this build does | Module |
|---|---|---|
| Onion link validation and scanning | Validates every .onion address found in evidence offline: base32, v3 checksum, version, typo detection. No Tor client, no crawling. | 69 OnionSeal |
| Ahmia-style dark-web search | Builds the Ahmia query URL for a validated address and records it as a lead. The analyst performs the lookup in a controlled environment. | 70 DorkForge |
| Onion crawlers (TorBot, OnionSearch, Katana, Darkus) | Not implemented. A crawler that follows hidden-service links is a different product with a different legal basis; the workstation refuses to be one. | — |
| Misconfigured-service scanners (Onionscan, Onioff) | Not implemented. Probing hidden services generates traffic against third parties and would need a warrant bundle the engine cannot verify. | — |

## From the general OSINT collection

| Category in the collection | What this build does | Module |
|---|---|---|
| Maps, geolocation, transport | Dated satellite comparison; solar position; latitude band from shadows; window and facade geometry; map links for Google, OpenStreetMap, Esri, Sentinel, NASA | 59, 63, 65 |
| Worldwide street webcams | Nearest-public-camera lookup through licensed indexes, with dated results and citations | 67 |
| Reverse image search | Perceptual hash plus the exact engines to check, recorded as a manual step so the retrieval can be cited | 67 |
| Image analysis and editing | Full-frame pixel census, palette, compression and re-save forensics, EXIF provenance | 62, 64, 66 |
| Domain / IP / links | DNS, RDAP, certificate transparency, archive snapshots, URL and endpoint extraction | 58, 44, 56 |
| Archives | Wayback availability and snapshot links; archive dates folded into the timeline | 58, 70, 71 |
| Documents and PDFs | Text layer extraction, page count, Info dictionary, producer and dates, creation/modification conflict detection | 60, 71 |
| Email and phone | Header and indicator extraction, MX/SPF/DMARC-style facts from supplied text, contact pivots, query generation | 61, 70 |
| Nicknames and handles | Permutation engine and footprint checks across public developer surfaces | 27, 57 |
| Telephone metadata | Provider-backed carrier and line-type lookup only; no subscriber identity | connection `twilio-lookup` |
| Cryptocurrency | Peel chains, gas origin, bridge matching, drainer bytecode, exchange clustering, invoice audit, NFT holds, fiat reconciliation | 30–39 |
| Sanctions and corporate registries | Declared connections: OpenSanctions, OpenCorporates, Companies House, GLEIF, SEC EDGAR | connections |
| Weather and sun | Historical weather and solar radiation; NOAA solar position computed in-tree | 4, 63 |
| Aviation, maritime, satellites | Declared connections (OpenSky, FlightAware, MarineTraffic, Global Fishing Watch, CelesTrak, N2YO); orbit and track ingestion is on the roadmap, not in this build | connections |
| Audio and video analysis | Spectral, ENF, reverb, Doppler and bioacoustic analysis; media facts through the laboratory bridge | 11–19, 68 |
| Translation | Language cues in-tree; DeepL and self-hosted LibreTranslate declared | 28, connection |
| Dork and query collections | Fixed, reproducible query templates across ten public surfaces | 70 |
| Sock puppets, stickycookie tools, people search, leak dumps | Refused. See *What it refuses* in `CAPABILITIES.md`. | — |

## Roadmap, in the order it would be built

1. **Video frame triage** through the laboratory bridge: keyframe extraction, per-frame
   hashes, and scene-change boundaries, with ffmpeg artefacts kept inside the case.
2. **PDF incremental-update forensics**: count revisions, extract superseded objects,
   and show what changed between saves.
3. **Satellite overpass computation** from a TLE, so an image can be tested against
   "what was above that point at that minute".
4. **AIS and ADS-B track ingestion** with the same tier discipline as the camera module.
5. **Batch OCR with layout**, using the installed Tesseract rather than a hosted API.
6. **Cross-case linkage**: match a perceptual hash or a quantisation fingerprint against
   every other case in the local ledger, with consent and an audit entry.
