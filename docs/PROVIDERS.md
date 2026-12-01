# Connections and the keys they need

Generated from `src/providers/provider_catalog.cpp` by `uiiicrde_catalogue providers`.
Every row is a source this workstation knows how to use, what it is for, and the
environment variable the key belongs in. `adapter built` means the code ships in this
build; `link only` means the source is documented and the workstation will produce the
request, but the response parser has not been written yet.

No key value ever appears in this file, in a case, in a report or in the interface.

| Category | Source | What it gives you | Key (environment variable) | Access | Adapter |
|---|---|---|---|---|---|
| Imagery & maps | NASA GIBS | Dated satellite imagery for any point on Earth, back to 2000. No key needed. | none (keyless) | keyless | adapter built |
| Imagery & maps | Esri World Imagery | High-resolution satellite and aerial basemaps, used for the before/after comparison. | none (keyless) | keyless | adapter built |
| Imagery & maps | Sentinel Hub | Sentinel-2 optical imagery with cloud masking and a free monthly quota. | `SENTINEL_HUB_CLIENT_ID`, `SENTINEL_HUB_CLIENT_SECRET` | free tier | link only |
| Imagery & maps | Planet | Daily 3 m imagery and archive tasking for a specific address or area. | `PLANET_API_KEY` | paid | link only |
| Imagery & maps | SkyFi | On-demand tasking of commercial satellites when archive imagery is not enough. | `SKYFI_API_KEY` | paid | link only |
| Imagery & maps | Mapbox | Map tiles, static maps and geocoding with a generous free tier. | `MAPBOX_TOKEN` | free tier | link only |
| Imagery & maps | MapTiler | Alternative tile and static-map provider for court-ready map exhibits. | `MAPTILER_KEY` | free tier | link only |
| Imagery & maps | Google Maps Platform | Street View, Places and Geocoding; billed per request after the monthly credit. | `GOOGLE_MAPS_API_KEY` | paid | link only |
| Imagery & maps | OpenStreetMap | Free map data and the Nominatim geocoder; attribution required. | none (keyless) | keyless | adapter built |
| Imagery & maps | what3words | Three-word address resolution, useful when a witness gives a spoken location. | `WHAT3WORDS_API_KEY` | free tier | link only |
| Public cameras | Windy Webcams | The largest indexed network of public webcams; search by point and radius. | `WINDY_API_KEY` | free tier | adapter built |
| Public cameras | OpenWebcamDB | Open webcam directory with bounding-box search; free for non-commercial use. | `OPENWEBCAMDB_API_KEY` | free tier | adapter built |
| Public cameras | OpenEye | Agent-friendly camera index covering official traffic, zoo and ski feeds. | `OPENEYE_API_KEY` | free tier | link only |
| Public cameras | Helios Cameras | Camera index and live frame retrieval for licensed deployments. | `HELIOS_API_KEY` | paid | link only |
| Public cameras | TrafficLand | Licensed traffic-camera frames for major road networks. | `TRAFFICLAND_KEY`, `TRAFFICLAND_SYSTEM` | paid | link only |
| Public cameras | INRIX | Traffic camera and flow data for corridor analysis. | `INRIX_APP_ID`, `INRIX_HASH_TOKEN` | paid | link only |
| Public cameras | State DOT camera feeds | Official transport-department camera indexes published as open data; no key. | none (keyless) | keyless | link only |
| Vision & documents | Analysis model gateway | Runs the investigator's reasoning turns and reads images when a vision model is set. | `VENICE_API_KEY` | usage-based | adapter built |
| Search & archives | Brave Search API | Independent web index for corroborating a claim or a screen name. | `BRAVE_SEARCH_API_KEY` | free tier | link only |
| Search & archives | SerpAPI | Search-engine result pages as JSON, including image reverse matches. | `SERPAPI_KEY` | paid | link only |
| Search & archives | Google Programmable Search | Restricted web search over a configured index. | `GOOGLE_SEARCH_API_KEY`, `GOOGLE_SEARCH_ENGINE_ID` | free tier | link only |
| Search & archives | Bing Web Search | Second independent index; also exposes visual search endpoints. | `BING_SEARCH_KEY` | free tier | link only |
| Search & archives | Exa | Semantic search over the web, useful for finding similar pages from a description. | `EXA_API_KEY` | paid | link only |
| Search & archives | Tavily | Search built for agents, returning extracted page text with citations. | `TAVILY_API_KEY` | free tier | link only |
| Search & archives | Internet Archive Wayback | Historical snapshots of a page: what it said on the day of the incident. | none (keyless) | keyless | adapter built |
| Search & archives | Common Crawl | Petabyte-scale web archive index for pages that are already gone. | none (keyless) | keyless | link only |
| Network & domain | Shodan | Internet-wide service banner index; needs a paid plan for most filters. | `SHODAN_API_KEY` | paid | link only |
| Network & domain | Censys | Certificate and host index with a research tier. | `CENSYS_API_ID`, `CENSYS_API_SECRET` | free tier | link only |
| Network & domain | VirusTotal | File and URL reputation with a free public API quota. | `VIRUSTOTAL_API_KEY` | free tier | link only |
| Network & domain | urlscan.io | Renders a URL and records what it loaded, with a screenshot. | `URLSCAN_API_KEY` | free tier | link only |
| Network & domain | GreyNoise | Separates targeted traffic from internet background noise. | `GREYNOISE_API_KEY` | free tier | link only |
| Network & domain | SecurityTrails | Historical DNS and WHOIS records for a domain. | `SECURITYTRAILS_API_KEY` | paid | link only |
| Network & domain | IPinfo | IP geolocation, ASN and privacy detection. | `IPINFO_TOKEN` | free tier | link only |
| Network & domain | MaxMind GeoIP2 | Offline IP geolocation database, licensed per year. | `MAXMIND_LICENSE_KEY` | paid | link only |
| Network & domain | crt.sh | Certificate-transparency log search: subdomains that were ever issued a certificate. | none (keyless) | keyless | adapter built |
| Network & domain | RDAP | Registration data for domains and IP blocks, the modern WHOIS. | none (keyless) | keyless | adapter built |
| Corporate & sanctions | OpenSanctions | Consolidated sanctions, PEP and wanted lists with a free non-commercial tier. | `OPENSANCTIONS_API_KEY` | free tier | adapter built |
| Corporate & sanctions | OpenCorporates | Company registrations across 140+ jurisdictions. | `OPENCORPORATES_API_KEY` | paid | link only |
| Corporate & sanctions | UK Companies House | Free UK company filings, officers and accounts. | `COMPANIES_HOUSE_API_KEY` | free tier | link only |
| Corporate & sanctions | GLEIF | Legal entity identifiers and ownership relationships. | none (keyless) | keyless | adapter built |
| Corporate & sanctions | SEC EDGAR | US filings, full-text search and exhibits. | none (keyless) | keyless | adapter built |
| Transport | OpenSky Network | Free ADS-B aircraft positions and historical tracks for research use. | none (keyless) | keyless | link only |
| Transport | FlightAware AeroAPI | Flight status and track history with per-query billing. | `FLIGHTAWARE_API_KEY` | paid | link only |
| Transport | MarineTraffic | AIS vessel positions and port calls. | `MARINETRAFFIC_API_KEY` | paid | link only |
| Transport | Global Fishing Watch | AIS-based fishing effort and dark-vessel events. | `GFW_API_TOKEN` | free tier | link only |
| Finance | Etherscan | Ethereum transactions, token transfers and contract source. | `ETHERSCAN_API_KEY` | free tier | link only |
| Finance | Blockchair | Multi-chain explorer with bulk address statistics. | `BLOCKCHAIR_API_KEY` | free tier | link only |
| Finance | CoinGecko | Prices and market data for valuing seized assets. | `COINGECKO_API_KEY` | free tier | link only |
| Finance | Whale Alert | Large-transfer alerts across chains, useful for movement timelines. | `WHALE_ALERT_API_KEY` | paid | link only |
| Weather & space | Open-Meteo | Historical weather and solar radiation for a place and date. No key needed. | none (keyless) | keyless | adapter built |
| Weather & space | NOAA / National Weather Service | Official US observations and warnings. | none (keyless) | keyless | link only |
| Weather & space | Tomorrow.io | Hyper-local forecast and historical weather with a free tier. | `TOMORROW_API_KEY` | free tier | link only |
| Weather & space | Visual Crossing | Long-range historical weather records, useful for old photographs. | `VISUAL_CROSSING_API_KEY` | free tier | link only |
| Weather & space | NASA FIRMS | Satellite fire and thermal-anomaly detections. | `NASA_FIRMS_MAP_KEY` | free tier | link only |
| Weather & space | CelesTrak | Satellite orbits; tells you when a satellite was overhead a location. | none (keyless) | keyless | link only |
| Weather & space | N2YO | Satellite pass predictions for a ground point. | `N2YO_API_KEY` | free tier | link only |
| Audio & video | AssemblyAI | Speaker-labelled transcription with word timestamps. | `ASSEMBLYAI_API_KEY` | paid | link only |
| Audio & video | Deepgram | Fast transcription and keyword spotting, billed per minute. | `DEEPGRAM_API_KEY` | paid | link only |
| Audio & video | ElevenLabs | Voice isolation and clean-up before acoustic analysis. | `ELEVENLABS_API_KEY` | free tier | link only |
| Audio & video | Twelve Labs | Search inside video by description, with frame-level timestamps. | `TWELVE_LABS_API_KEY` | paid | link only |
| Translation | DeepL | High-quality translation for foreign-language evidence. | `DEEPL_API_KEY` | free tier | link only |
| Translation | LibreTranslate | Self-hosted translation so text never leaves the workstation. | `LIBRETRANSLATE_URL` | keyless | link only |
| Telephony | Twilio Lookup | Carrier, line type and validity for a phone number; no subscriber identity. | `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` | paid | link only |
