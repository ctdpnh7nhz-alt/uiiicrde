# UIIICRDE v4.5.0 — Complete API Keys & External Providers Reference

UIIICRDE is **100% local-first by default**. Nothing leaves your machine unless you enable **Live Retrieval** in Settings and provide the relevant key (sealed locally via Windows DPAPI or ChaCha20-HMAC).

## Priority Starter Kit (First 6 Keys to Grab)
| Priority | Provider | Env Variable(s) | Free Tier | Unlocks |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Venice AI** | `VENICE_API_KEY` | API credits | AI Investigator reasoning, vision (`MOD-72`), and autonomous sandbox terminal tool-calling |
| **2** | **Windy Webcams** | `WINDY_API_KEY` | Free tier | Global public open-access webcam search (`MOD-67 CameraHunt`) |
| **3** | **OpenWebcamDB** | `OPENWEBCAMDB_API_KEY` | Free (non-commercial) | Bounding-box public webcam directory (`MOD-67 CameraHunt`) |
| **4** | **VirusTotal** | `VIRUSTOTAL_API_KEY` | Free public quota | File hash, URL, and domain reputation |
| **5** | **OpenSanctions** | `OPENSANCTIONS_API_KEY` | Free (non-commercial) | Consolidated sanctions, PEP, and wanted lists |
| **6** | **Brave Search** or **Tavily** | `BRAVE_SEARCH_API_KEY` / `TAVILY_API_KEY` | Free monthly quota | Independent web citations and agent search |

## Zero-Key Public Sources (13 Work Immediately)
`NASA GIBS`, `Esri World Imagery`, `OpenStreetMap / Nominatim`, `State DOT & National Road Cams (US 511, EU DGT)`, `Internet Archive Wayback`, `Common Crawl`, `crt.sh`, `RDAP`, `GLEIF`, `SEC EDGAR`, `OpenSky Network`, `Open-Meteo`, `NOAA / CelesTrak`.

## Full 63-Provider Environment Variables
- **Imagery & Maps**: `SENTINEL_HUB_CLIENT_ID`, `SENTINEL_HUB_CLIENT_SECRET`, `PLANET_API_KEY`, `SKYFI_API_KEY`, `MAPBOX_TOKEN`, `MAPTILER_KEY`, `GOOGLE_MAPS_API_KEY`, `WHAT3WORDS_API_KEY`
- **Public Cameras**: `WINDY_API_KEY`, `OPENWEBCAMDB_API_KEY`, `OPENEYE_API_KEY`, `HELIOS_API_KEY`, `TRAFFICLAND_KEY`, `TRAFFICLAND_SYSTEM`, `INRIX_APP_ID`, `INRIX_HASH_TOKEN`
- **Search & Archives**: `BRAVE_SEARCH_API_KEY`, `SERPAPI_KEY`, `GOOGLE_SEARCH_API_KEY`, `GOOGLE_SEARCH_ENGINE_ID`, `BING_SEARCH_KEY`, `EXA_API_KEY`, `TAVILY_API_KEY`
- **Network & Domain**: `SHODAN_API_KEY`, `CENSYS_API_ID`, `CENSYS_API_SECRET`, `VIRUSTOTAL_API_KEY`, `URLSCAN_API_KEY`, `GREYNOISE_API_KEY`, `SECURITYTRAILS_API_KEY`, `IPINFO_TOKEN`, `MAXMIND_LICENSE_KEY`
- **Corporate & Sanctions**: `OPENSANCTIONS_API_KEY`, `OPENCORPORATES_API_KEY`, `COMPANIES_HOUSE_API_KEY`
- **Transport**: `FLIGHTAWARE_API_KEY`, `MARINETRAFFIC_API_KEY`, `GFW_API_TOKEN`
- **Finance / Crypto**: `ETHERSCAN_API_KEY`, `BLOCKCHAIR_API_KEY`, `COINGECKO_API_KEY`, `WHALE_ALERT_API_KEY`
- **Weather & Space**: `TOMORROW_API_KEY`, `VISUAL_CROSSING_API_KEY`, `NASA_FIRMS_MAP_KEY`, `N2YO_API_KEY`
- **Audio, Video, Translation & Telephony**: `ASSEMBLYAI_API_KEY`, `DEEPGRAM_API_KEY`, `ELEVENLABS_API_KEY`, `TWELVE_LABS_API_KEY`, `DEEPL_API_KEY`, `LIBRETRANSLATE_URL`, `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`
