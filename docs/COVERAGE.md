# Coverage: what of the public OSINT collections is actually in here

Two public collections were read in full for this release:

* [`cipher387/osint_stuff_tool_collection`](https://github.com/cipher387/osint_stuff_tool_collection) — 149 sections, 1,978 outbound links.
* [`apurvsinghgautam/dark-web-osint-tools`](https://github.com/apurvsinghgautam/dark-web-osint-tools) — dark-web directories, search engines and validation utilities.

They are directories of *websites*. Copying a link list into a repository produces a
bookmark folder, not a workstation, so each section is mapped to one of four outcomes:

| Outcome | Meaning |
|---|---|
| **BUILT** | The capability exists as code in this repository and runs offline or through an explicit adapter |
| **PROVIDER** | The source is catalogued in [PROVIDERS.md](PROVIDERS.md) with its key, cost and adapter status |
| **REFUSED** | Deliberately not implemented; the reason is in [CAPABILITIES.md](CAPABILITIES.md) |
| **OUT** | A website workflow (a directory, a paid dashboard, a manual editing tool). Catalogued where a key exists, otherwise left where it belongs — on the web |

## Imagery, place and movement

| Section(s) in the collection | Outcome | What this repository does |
|---|---|---|
| Satellite/aerial imagery, Street View, worldwide street webcams, AI geolocation | **BUILT** + **PROVIDER** | Modules 63 (sun/shadow consistency), 65 (window geometry), 67 (public cameras near a point), 72 (Venice vision description). Providers: NASA GIBS, Esri, Sentinel Hub, Planet, SkyFi, Mapbox, MapTiler, Google Maps, Windy, OpenWebcamDB, OpenEye |
| Aviation, maritime, railway, routes, military tracking, urban and industrial infrastructure, sport maps | **PROVIDER** | ADSBexchange, FlightAware, MarineTraffic, AIS Hub, OpenRailwayMap, OSM/Overpass. A live track is a data feed, not a measurement we can fake offline |
| Nature, anomalies and "lost places", politics/conflicts/crisis, worldwide events monitoring | **OUT** | Human research with the search and archive providers; no invented feeds |
| Transport | **PROVIDER** | INRIX, state DOT camera indexes |
| Geotagged files (GPX/KML) | **BUILT** | Module 76 GeoTrack: extent, distance, duration, peak speed, impossible legs |

## Image and video analysis

| Section(s) | Outcome | What this repository does |
|---|---|---|
| Image analyze, Exif analyze and editing | **BUILT** | Modules 62 SceneCensus, 64 PaletteWeave, 65 GlazingGrid, 66 SpliceTrace, 80 StegoTriage; EXIF/XMP/IPTC readers; in-tree JPEG and PNG decoders |
| Image search and identification, news image search, video search engines | **PROVIDER** | SerpAPI, Bing Visual Search, Google Lens (manual), TinEye (manual); module 67 builds the reverse-image worklist |
| Face recognition and search | **REFUSED** | No face detection, no face matching, no person identification. Not a configuration option |
| Font identification, image editing tools | **OUT** | Editing is not analysis; fonts are a manual comparison |
| Video editing and analyze | **PROVIDER** + **BUILT** | Module 68 LabBench runs installed `ffprobe`/`ffmpeg` for stream facts; ASR through AssemblyAI or Deepgram |

## Networks, domains and infrastructure

| Section(s) | Outcome | What this repository does |
|---|---|---|
| Domain/IP investigation, subdomains, Cloudflare, databases of domains, website technology, traffic, backlinks, favicon, redirect lookup, cookies, open directories, website files metadata | **BUILT** + **PROVIDER** | Module 58 DomainLens (DoH, SPF/DMARC, RDAP, certificate transparency, Wayback, IP geolocation). Providers: SecurityTrails, urlscan, BuiltWith, SimilarWeb, Shodan, Censys, FOFA, ZoomEye |
| Dorks/pentest/vulnerabilities, searchers/scrapers/parsers, source-code analysis, broken-link checkers, URL unshorteners | **BUILT** + **PROVIDER** | Module 70 DorkForge builds reproducible queries across ten surfaces; module 73 CarveLens inspects APK/ZIP containers; GitHub code search, urlscan and VirusTotal via catalogue |
| Bugbounty search, wordlists generators, passwords | **REFUSED** | Credential and wordlist generation is attack tooling, not investigation |
| IOT (IP search engines), public buckets, filesharing search | **PROVIDER** | Shodan, Censys, GrayhatWarfare, FOFA — key-gated, per-request, logged |

## Documents, records and money

| Section(s) | Outcome | What this repository does |
|---|---|---|
| Documents and newspapers, datasets, science, factchecking | **BUILT** + **PROVIDER** | Module 60 DossierParse (PDF), module 74 OfficeTrace (DOCX/XLSX/PPTX/ODF authorship, comments, tracked changes, macros). Providers: Crossref, OpenAlex, GDELT, Google Fact Check |
| Emails, MBOX files, IDs, phones | **BUILT** | Module 75 MailTrace (headers, hops, SPF/DKIM/DMARC, attachments), module 61 ContactWeave (E.164, country/region, Gravatar) |
| Crypto addresses, sanctions, corporate registries | **BUILT** + **PROVIDER** | Module 79 AddressSeal (base58check, bech32/bech32m, EIP-55); OpenSanctions, Companies House, OpenCorporates, GLEIF |
| Mixer de-anonymisation | **REFUSED** | Module 35 stays locked at HTTP 423 |

## People, social and messaging

| Section(s) | Outcome | What this repository does |
|---|---|---|
| Twitter/X, YouTube, TikTok, Facebook, Instagram, Reddit, LinkedIn, VK, Telegram, Discord, Mastodon, Bluesky, Snapchat, Twitch, Pinterest, Tumblr, Flickr, Spotify, Steam, GitHub, Wikipedia, Patreon, OnlyFans, 4chan, Usenet, Fidonet and the rest | **BUILT** + **PROVIDER** | Module 57 MeshTrace checks a chosen handle across 66 profile URLs; module 70 DorkForge turns an indicator into site-scoped queries; module 77 NameGuard catches look-alike domains. No login, no scraping behind authentication, no bulk enumeration |
| Universal sites (aggregators), Gravatar, Office365/OneDrive, Duolingo, Udemy | **PROVIDER** | Catalogue rows with keys where one exists |
| Breach dumps, sock-puppet accounts, covert presence probing | **REFUSED** | Modules 22 and 46 remain locked at HTTP 423 |

## Dark web

| Section(s) | Outcome | What this repository does |
|---|---|---|
| Darknet/deepweb search tools, hidden-service directories | **BUILT** + **REFUSED** | Module 69 OnionSeal validates v3 addresses offline (base32, SHA3-256 checksum, typo detection) and module 70 builds search URLs. No Tor client, no crawler, no hidden-service scanner |
| Pastebin, archives, WARC/WACZ | **PROVIDER** + **OUT** | Wayback, archive.today, Common Crawl, arquivo.pt are catalogued. WARC parsing is a known gap |

## The honest arithmetic

| Metric | Value |
|---|---|
| Sections reviewed in the two collections | 149 |
| Outbound links reviewed | 1,978 |
| Intelligence modules in this build | 80 |
| Modules added in 4.3 | 9 |
| Connection entries with key names and cost | 63 |
| Adapters that ship working code | 13 |
| Categories deliberately refused | 6 |
| Website workflows left on the web | the remainder |

If a section is marked **OUT**, it means the workstation will not pretend to replace a
website it cannot reproduce offline. If it is marked **PROVIDER**, the key name and the
cost model are in [PROVIDERS.md](PROVIDERS.md) so the decision is yours, once.
