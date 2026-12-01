#include "uiiicrde/providers/provider_catalog.hpp"

#include <algorithm>

namespace uiiicrde {
namespace {

using Entry = ProviderSpec;

std::vector<ProviderSpec> build_catalogue() {
  return {
      // ---- Imagery, maps and satellites -----------------------------------
      {"nasa-gibs", "NASA GIBS", "Imagery & maps",
       "Dated satellite imagery for any point on Earth, back to 2000. No key needed.",
       {}, "https://nasa-gibs.github.io/gibs-api-docs/", "keyless", true, {59}},
      {"esri-world-imagery", "Esri World Imagery", "Imagery & maps",
       "High-resolution satellite and aerial basemaps, used for the before/after comparison.",
       {}, "https://www.arcgis.com/home/item.html?id=10df2279f9684e4a9f6a7f08febac2a9",
       "keyless", true, {59}},
      {"sentinel-hub", "Sentinel Hub", "Imagery & maps",
       "Sentinel-2 optical imagery with cloud masking and a free monthly quota.",
       {"SENTINEL_HUB_CLIENT_ID", "SENTINEL_HUB_CLIENT_SECRET"},
       "https://docs.sentinel-hub.com/api/latest/", "free tier", false, {59}},
      {"planet", "Planet", "Imagery & maps",
       "Daily 3 m imagery and archive tasking for a specific address or area.",
       {"PLANET_API_KEY"}, "https://developers.planet.com/docs/apis/", "paid", false, {59}},
      {"skyfi", "SkyFi", "Imagery & maps",
       "On-demand tasking of commercial satellites when archive imagery is not enough.",
       {"SKYFI_API_KEY"}, "https://skyfi.com/api", "paid", false, {59}},
      {"mapbox", "Mapbox", "Imagery & maps",
       "Map tiles, static maps and geocoding with a generous free tier.",
       {"MAPBOX_TOKEN"}, "https://docs.mapbox.com/api/", "free tier", false, {59}},
      {"maptiler", "MapTiler", "Imagery & maps",
       "Alternative tile and static-map provider for court-ready map exhibits.",
       {"MAPTILER_KEY"}, "https://docs.maptiler.com/cloud/", "free tier", false, {59}},
      {"google-maps", "Google Maps Platform", "Imagery & maps",
       "Street View, Places and Geocoding; billed per request after the monthly credit.",
       {"GOOGLE_MAPS_API_KEY"}, "https://developers.google.com/maps/documentation", "paid", false, {59, 5}},
      {"openstreetmap", "OpenStreetMap", "Imagery & maps",
       "Free map data and the Nominatim geocoder; attribution required.",
       {}, "https://nominatim.org/release-docs/latest/api/Overview/", "keyless", true, {59}},
      {"what3words", "what3words", "Imagery & maps",
       "Three-word address resolution, useful when a witness gives a spoken location.",
       {"WHAT3WORDS_API_KEY"}, "https://developer.what3words.com/public-api", "free tier", false, {59}},

      // ---- Public cameras -------------------------------------------------
      {"windy-webcams", "Windy Webcams", "Public cameras",
       "The largest indexed network of public webcams; search by point and radius.",
       {"WINDY_API_KEY"}, "https://api.windy.com/webcams/docs", "free tier", true, {67}},
      {"openwebcamdb", "OpenWebcamDB", "Public cameras",
       "Open webcam directory with bounding-box search; free for non-commercial use.",
       {"OPENWEBCAMDB_API_KEY"}, "https://openwebcamdb.com/api/docs", "free tier", true, {67}},
      {"openeye", "OpenEye", "Public cameras",
       "Agent-friendly camera index covering official traffic, zoo and ski feeds.",
       {"OPENEYE_API_KEY"}, "https://openeye.cam/docs", "free tier", false, {67}},
      {"helios-cameras", "Helios Cameras", "Public cameras",
       "Camera index and live frame retrieval for licensed deployments.",
       {"HELIOS_API_KEY"}, "https://helios.earth/developers/api/cameras", "paid", false, {67}},
      {"trafficland", "TrafficLand", "Public cameras",
       "Licensed traffic-camera frames for major road networks.",
       {"TRAFFICLAND_KEY", "TRAFFICLAND_SYSTEM"}, "https://api.trafficland.com/docs", "paid", false, {67, 6}},
      {"inrix", "INRIX", "Public cameras",
       "Traffic camera and flow data for corridor analysis.",
       {"INRIX_APP_ID", "INRIX_HASH_TOKEN"}, "https://docs.inrix.com/traffic/trafficcameras", "paid", false,
       {6, 67}},
      {"dot-camera-feeds", "State DOT camera feeds", "Public cameras",
       "Official transport-department camera indexes published as open data; no key.",
       {}, "https://www.fhwa.dot.gov/trafficinfo/", "keyless", false, {67}},

      // ---- Vision, documents and models -----------------------------------
      {"venice", "Analysis model gateway", "Vision & documents",
       "Runs the investigator's reasoning turns and reads images when a vision model is set.",
       {"VENICE_API_KEY"}, "https://docs.venice.ai/", "usage-based", true, {}},
      // One AI provider by design: Venice. Every other entry in this file is a
      // data source (registry, camera, map, archive), not a model. Adding a
      // second model vendor would mean a second key, a second data-processing
      // agreement and a second place where evidence leaves the machine.

      // ---- Search and archives --------------------------------------------
      {"brave-search", "Brave Search API", "Search & archives",
       "Independent web index for corroborating a claim or a screen name.",
       {"BRAVE_SEARCH_API_KEY"}, "https://api.search.brave.com/app/documentation", "free tier", false, {}},
      {"serpapi", "SerpAPI", "Search & archives",
       "Search-engine result pages as JSON, including image reverse matches.",
       {"SERPAPI_KEY"}, "https://serpapi.com/docs", "paid", false, {}},
      {"google-custom-search", "Google Programmable Search", "Search & archives",
       "Restricted web search over a configured index.",
       {"GOOGLE_SEARCH_API_KEY", "GOOGLE_SEARCH_ENGINE_ID"},
       "https://developers.google.com/custom-search/v1/overview", "free tier", false, {}},
      {"bing-web-search", "Bing Web Search", "Search & archives",
       "Second independent index; also exposes visual search endpoints.",
       {"BING_SEARCH_KEY"}, "https://learn.microsoft.com/bing/search-apis/", "free tier", false, {}},
      {"exa", "Exa", "Search & archives",
       "Semantic search over the web, useful for finding similar pages from a description.",
       {"EXA_API_KEY"}, "https://docs.exa.ai/", "paid", false, {}},
      {"tavily", "Tavily", "Search & archives",
       "Search built for agents, returning extracted page text with citations.",
       {"TAVILY_API_KEY"}, "https://docs.tavily.com/", "free tier", false, {}},
      {"wayback", "Internet Archive Wayback", "Search & archives",
       "Historical snapshots of a page: what it said on the day of the incident.",
       {}, "https://archive.org/developers/wayback-cdx-server.html", "keyless", true, {58}},
      {"common-crawl", "Common Crawl", "Search & archives",
       "Petabyte-scale web archive index for pages that are already gone.",
       {}, "https://commoncrawl.org/get-started", "keyless", false, {58}},

      // ---- Network and domain ---------------------------------------------
      {"shodan", "Shodan", "Network & domain",
       "Internet-wide service banner index; needs a paid plan for most filters.",
       {"SHODAN_API_KEY"}, "https://developer.shodan.io/api", "paid", false, {40, 44}},
      {"censys", "Censys", "Network & domain",
       "Certificate and host index with a research tier.",
       {"CENSYS_API_ID", "CENSYS_API_SECRET"}, "https://search.censys.io/api", "free tier", false, {44}},
      {"virustotal", "VirusTotal", "Network & domain",
       "File and URL reputation with a free public API quota.",
       {"VIRUSTOTAL_API_KEY"}, "https://docs.virustotal.com/reference/overview", "free tier", false, {47}},
      {"urlscan", "urlscan.io", "Network & domain",
       "Renders a URL and records what it loaded, with a screenshot.",
       {"URLSCAN_API_KEY"}, "https://urlscan.io/docs/api/", "free tier", false, {48}},
      {"greynoise", "GreyNoise", "Network & domain",
       "Separates targeted traffic from internet background noise.",
       {"GREYNOISE_API_KEY"}, "https://docs.greynoise.io/", "free tier", false, {40}},
      {"securitytrails", "SecurityTrails", "Network & domain",
       "Historical DNS and WHOIS records for a domain.",
       {"SECURITYTRAILS_API_KEY"}, "https://docs.securitytrails.com/", "paid", false, {58}},
      {"ipinfo", "IPinfo", "Network & domain",
       "IP geolocation, ASN and privacy detection.",
       {"IPINFO_TOKEN"}, "https://ipinfo.io/developers", "free tier", false, {40}},
      {"maxmind", "MaxMind GeoIP2", "Network & domain",
       "Offline IP geolocation database, licensed per year.",
       {"MAXMIND_LICENSE_KEY"}, "https://dev.maxmind.com/geoip/", "paid", false, {40}},
      {"crt-sh", "crt.sh", "Network & domain",
       "Certificate-transparency log search: subdomains that were ever issued a certificate.",
       {}, "https://crt.sh/", "keyless", true, {44, 58}},
      {"rdap", "RDAP", "Network & domain",
       "Registration data for domains and IP blocks, the modern WHOIS.",
       {}, "https://www.icann.org/rdap", "keyless", true, {58}},

      // ---- Corporate, sanctions and registries ----------------------------
      {"opensanctions", "OpenSanctions", "Corporate & sanctions",
       "Consolidated sanctions, PEP and wanted lists with a free non-commercial tier.",
       {"OPENSANCTIONS_API_KEY"}, "https://www.opensanctions.org/api/", "free tier", true, {}},
      {"opencorporates", "OpenCorporates", "Corporate & sanctions",
       "Company registrations across 140+ jurisdictions.",
       {"OPENCORPORATES_API_KEY"}, "https://api.opencorporates.com/documentation", "paid", false, {}},
      {"companies-house", "UK Companies House", "Corporate & sanctions",
       "Free UK company filings, officers and accounts.",
       {"COMPANIES_HOUSE_API_KEY"}, "https://developer.company-information.service.gov.uk/", "free tier",
       false, {}},
      {"gleif", "GLEIF", "Corporate & sanctions",
       "Legal entity identifiers and ownership relationships.",
       {}, "https://www.gleif.org/en/lei-data/gleif-api", "keyless", true, {}},
      {"sec-edgar", "SEC EDGAR", "Corporate & sanctions",
       "US filings, full-text search and exhibits.",
       {}, "https://www.sec.gov/search-filings/edgar-application-programming-interfaces", "keyless", true,
       {}},

      // ---- Transport -------------------------------------------------------
      {"opensky", "OpenSky Network", "Transport",
       "Free ADS-B aircraft positions and historical tracks for research use.",
       {}, "https://openskynetwork.github.io/opensky-api/", "keyless", false, {}},
      {"flightaware", "FlightAware AeroAPI", "Transport",
       "Flight status and track history with per-query billing.",
       {"FLIGHTAWARE_API_KEY"}, "https://www.flightaware.com/aeroapi/", "paid", false, {}},
      {"marinetraffic", "MarineTraffic", "Transport",
       "AIS vessel positions and port calls.",
       {"MARINETRAFFIC_API_KEY"}, "https://servicedocs.marinetraffic.com/", "paid", false, {}},
      {"global-fishing-watch", "Global Fishing Watch", "Transport",
       "AIS-based fishing effort and dark-vessel events.",
       {"GFW_API_TOKEN"}, "https://globalfishingwatch.org/our-apis/", "free tier", false, {}},

      // ---- Finance ----------------------------------------------------------
      {"etherscan", "Etherscan", "Finance",
       "Ethereum transactions, token transfers and contract source.",
       {"ETHERSCAN_API_KEY"}, "https://docs.etherscan.io/", "free tier", false, {30, 32, 36}},
      {"blockchair", "Blockchair", "Finance",
       "Multi-chain explorer with bulk address statistics.",
       {"BLOCKCHAIR_API_KEY"}, "https://blockchair.com/api/docs", "free tier", false, {30}},
      {"coingecko", "CoinGecko", "Finance",
       "Prices and market data for valuing seized assets.",
       {"COINGECKO_API_KEY"}, "https://docs.coingecko.com/", "free tier", false, {39}},
      {"whale-alert", "Whale Alert", "Finance",
       "Large-transfer alerts across chains, useful for movement timelines.",
       {"WHALE_ALERT_API_KEY"}, "https://docs.whale-alert.io/", "paid", false, {34}},

      // ---- Weather, sun and space ------------------------------------------
      {"open-meteo", "Open-Meteo", "Weather & space",
       "Historical weather and solar radiation for a place and date. No key needed.",
       {}, "https://open-meteo.com/en/docs", "keyless", true, {4, 63}},
      {"noaa-nws", "NOAA / National Weather Service", "Weather & space",
       "Official US observations and warnings.",
       {}, "https://www.weather.gov/documentation/services-web-api", "keyless", false, {4}},
      {"tomorrow-io", "Tomorrow.io", "Weather & space",
       "Hyper-local forecast and historical weather with a free tier.",
       {"TOMORROW_API_KEY"}, "https://docs.tomorrow.io/", "free tier", false, {4}},
      {"visual-crossing", "Visual Crossing", "Weather & space",
       "Long-range historical weather records, useful for old photographs.",
       {"VISUAL_CROSSING_API_KEY"}, "https://www.visualcrossing.com/resources/documentation/", "free tier",
       false, {4}},
      {"nasa-firms", "NASA FIRMS", "Weather & space",
       "Satellite fire and thermal-anomaly detections.",
       {"NASA_FIRMS_MAP_KEY"}, "https://firms.modaps.eosdis.nasa.gov/api/", "free tier", false, {}},
      {"celestrak", "CelesTrak", "Weather & space",
       "Satellite orbits; tells you when a satellite was overhead a location.",
       {}, "https://celestrak.org/NORAD/documentation/gp-data-formats.php", "keyless", false, {}},
      {"n2yo", "N2YO", "Weather & space",
       "Satellite pass predictions for a ground point.",
       {"N2YO_API_KEY"}, "https://www.n2yo.com/api/", "free tier", false, {}},

      // ---- Audio and video --------------------------------------------------
      {"assemblyai", "AssemblyAI", "Audio & video",
       "Speaker-labelled transcription with word timestamps.",
       {"ASSEMBLYAI_API_KEY"}, "https://www.assemblyai.com/docs", "paid", false, {12, 13}},
      {"deepgram", "Deepgram", "Audio & video",
       "Fast transcription and keyword spotting, billed per minute.",
       {"DEEPGRAM_API_KEY"}, "https://developers.deepgram.com/", "paid", false, {12}},
      {"elevenlabs", "ElevenLabs", "Audio & video",
       "Voice isolation and clean-up before acoustic analysis.",
       {"ELEVENLABS_API_KEY"}, "https://elevenlabs.io/docs", "free tier", false, {13}},
      {"twelve-labs", "Twelve Labs", "Audio & video",
       "Search inside video by description, with frame-level timestamps.",
       {"TWELVE_LABS_API_KEY"}, "https://docs.twelvelabs.io/", "paid", false, {}},

      // ---- Translation ------------------------------------------------------
      {"deepl", "DeepL", "Translation",
       "High-quality translation for foreign-language evidence.",
       {"DEEPL_API_KEY"}, "https://developers.deepl.com/docs", "free tier", false, {28}},
      {"libretranslate", "LibreTranslate", "Translation",
       "Self-hosted translation so text never leaves the workstation.",
       {"LIBRETRANSLATE_URL"}, "https://libretranslate.com/docs/", "keyless", false, {28}},

      // ---- Telephony --------------------------------------------------------
      {"twilio-lookup", "Twilio Lookup", "Telephony",
       "Carrier, line type and validity for a phone number; no subscriber identity.",
       {"TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN"}, "https://www.twilio.com/docs/lookup", "paid", false,
       {61}},
  };
}

}  // namespace

const std::vector<ProviderSpec>& provider_specs() {
  static const std::vector<ProviderSpec> catalogue = build_catalogue();
  return catalogue;
}

const ProviderSpec* find_provider(std::string_view id) {
  for (const ProviderSpec& spec : provider_specs()) {
    if (spec.id == id) return &spec;
  }
  return nullptr;
}

Json provider_catalogue_json(const std::function<bool(const std::string&)>& is_configured) {
  Json json = Json::object();
  Json providers = Json::array();
  Json missing = Json::array();
  std::size_t configured_count = 0;
  std::size_t wired_count = 0;
  for (const ProviderSpec& spec : provider_specs()) {
    Json entry = Json::object();
    entry["id"] = spec.id;
    entry["name"] = spec.name;
    entry["category"] = spec.category;
    entry["purpose"] = spec.purpose;
    entry["docs_url"] = spec.docs_url;
    entry["access"] = spec.access;
    entry["wired"] = spec.wired;
    Json variables = Json::array();
    for (const std::string& name : spec.env_vars) variables.push_back(name);
    entry["env_vars"] = variables;
    Json modules = Json::array();
    for (const int module_id : spec.modules) modules.push_back(module_id);
    entry["modules"] = modules;
    const bool configured =
        spec.env_vars.empty()
            ? true
            : std::all_of(spec.env_vars.begin(), spec.env_vars.end(),
                          [&](const std::string& name) { return is_configured(name); });
    entry["configured"] = configured;
    if (!configured) {
      for (const std::string& name : spec.env_vars) {
        missing.push_back(name);
      }
    } else if (!spec.env_vars.empty()) {
      ++configured_count;
    }
    if (spec.wired) ++wired_count;
    providers.push_back(std::move(entry));
  }
  json["providers"] = providers;
  json["total"] = static_cast<std::int64_t>(provider_specs().size());
  json["wired"] = static_cast<std::int64_t>(wired_count);
  json["keyed_configured"] = static_cast<std::int64_t>(configured_count);
  json["missing_env_vars"] = missing;
  json["policy"] =
      "Keys are read from the workstation vault or the process environment. No key "
      "value is ever returned by this endpoint, written to a case, or sent anywhere "
      "except to the provider it belongs to.";
  return json;
}

}  // namespace uiiicrde
