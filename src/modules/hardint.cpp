// UIIICRDE v4.1 — HARDINT modules 49-54.
#include <algorithm>
#include <cmath>
#include <cstring>
#include <map>
#include <set>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/dsp.hpp"
#include "uiiicrde/core/imaging.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

class BssidTriangulator final : public ModuleBase {
 public:
  BssidTriangulator()
      : ModuleBase(49, "BSSIDTriangulator", ModuleCategory::Hardint, ModuleStatus::Partial,
                   "Wi-Fi OUI resolution and path-loss distance rings",
                   "IEEE 802.11 OUI lookup + log-distance path-loss model", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    struct Observation {
      std::string bssid;
      double rssi = 0.0;
      double latitude = 0.0;
      double longitude = 0.0;
    };
    std::vector<Observation> observations;
    for (const EvidenceRef* evidence : evidence_where(context, looks_like_csv)) {
      const CsvTable table = parse_csv(read_text(context, *evidence, 4u << 20));
      if (!table.ok()) continue;
      for (std::size_t row = 0; row < table.rows.size(); ++row) {
        Observation observation;
        observation.bssid = to_lower(table.cell(row, "bssid"));
        if (observation.bssid.empty()) observation.bssid = to_lower(table.cell(row, "mac"));
        const auto rssi = parse_double(table.cell(row, "rssi"));
        if (observation.bssid.empty() || !rssi.has_value()) continue;
        observation.rssi = *rssi;
        observation.latitude = parse_double(table.cell(row, "latitude")).value_or(0.0);
        observation.longitude = parse_double(table.cell(row, "longitude")).value_or(0.0);
        observations.push_back(std::move(observation));
      }
    }
    if (observations.empty()) return no_evidence();
    static const std::map<std::string, std::string> kOui = {
        {"00:1a:11", "Google"},        {"3c:5a:b4", "Google"},
        {"b8:27:eb", "Raspberry Pi"},  {"dc:a6:32", "Raspberry Pi"},
        {"f4:f5:d8", "Apple"},         {"a4:83:e7", "Apple"},
        {"00:1d:7e", "Cisco"},         {"f8:1a:67", "TP-Link"},
        {"50:c7:bf", "TP-Link"},       {"e4:95:6e", "Ubiquiti"},
        {"04:18:d6", "Ubiquiti"},      {"70:4f:57", "Netgear"},
        {"00:14:6c", "Netgear"},       {"00:0c:29", "VMware"},
    };
    const double tx_power = param_double(context, "tx_power_dbm", -45.0);
    const double path_loss_exponent = param_double(context, "path_loss_exponent", 2.7);
    Json rings = Json::array();
    std::set<std::string> vendors;
    for (const Observation& observation : observations) {
      const std::string prefix = observation.bssid.substr(0, std::min<std::size_t>(8, observation.bssid.size()));
      const auto vendor = kOui.find(prefix);
      const std::string vendor_name = vendor == kOui.end() ? "unregistered OUI" : vendor->second;
      vendors.insert(vendor_name);
      const double distance =
          std::pow(10.0, (tx_power - observation.rssi) / (10.0 * path_loss_exponent));
      Json item = Json::object();
      item["bssid"] = observation.bssid;
      item["oui_vendor"] = vendor_name;
      item["rssi_dbm"] = observation.rssi;
      item["estimated_distance_m"] = distance;
      item["latitude"] = observation.latitude;
      item["longitude"] = observation.longitude;
      rings.push_back(item);
    }
    Json data = Json::object();
    data["observations"] = static_cast<std::int64_t>(observations.size());
    data["tx_power_dbm"] = tx_power;
    data["path_loss_exponent"] = path_loss_exponent;
    data["rings"] = rings;
    Json vendor_json = Json::array();
    for (const std::string& vendor : vendors) vendor_json.push_back(vendor);
    data["vendors"] = vendor_json;
    result.findings.push_back(direct(
        "bssid.rings", "RSSI path-loss distance rings",
        std::to_string(observations.size()) + " observations across " +
            std::to_string(vendors.size()) + " vendors",
        data));
    result.findings.push_back(hypothesis(
        "bssid.position", "Position estimate requires multi-AP weighted trilateration",
        "distance rings computed; position not solved", data, 0.3));
    result.success = true;
    return result;
  }
};

class CellTowerCoverage final : public ModuleBase {
 public:
  CellTowerCoverage()
      : ModuleBase(50, "CellTowerCoverage", ModuleCategory::Hardint, ModuleStatus::Partial,
                   "MCC/MNC/LAC/CID parsing and sector geometry",
                   "cell identity parsing + azimuth sector heuristics", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    Json cells = Json::array();
    std::size_t count = 0;
    for (const EvidenceRef* evidence : evidence_where(context, looks_like_csv)) {
      const CsvTable table = parse_csv(read_text(context, *evidence, 4u << 20));
      if (!table.ok()) continue;
      for (std::size_t row = 0; row < table.rows.size(); ++row) {
        const std::string mcc = table.cell(row, "mcc");
        const std::string mnc = table.cell(row, "mnc");
        const std::string lac = table.cell(row, "lac");
        const std::string cid = table.cell(row, "cid");
        if (mcc.empty() && cid.empty()) continue;
        ++count;
        Json cell = Json::object();
        cell["mcc"] = mcc;
        cell["mnc"] = mnc;
        cell["lac"] = lac;
        cell["cid"] = cid;
        cell["latitude"] = parse_double(table.cell(row, "latitude")).value_or(0.0);
        cell["longitude"] = parse_double(table.cell(row, "longitude")).value_or(0.0);
        const auto azimuth = parse_double(table.cell(row, "azimuth"));
        if (azimuth.has_value()) {
          cell["azimuth_deg"] = *azimuth;
          cell["sector"] = static_cast<std::int64_t>(std::fmod(std::fmod(*azimuth, 360.0) + 360.0, 360.0) / 120.0);
        }
        cells.push_back(cell);
      }
    }
    if (count == 0) return no_evidence();
    Json data = Json::object();
    data["cells"] = cells;
    data["cell_count"] = static_cast<std::int64_t>(count);
    result.findings.push_back(direct("cell.identities", "Parsed cell identities",
                                     std::to_string(count) + " cells", data));
    result.findings.push_back(hypothesis(
        "cell.coverage", "Coverage polygon hypothesis",
        "sector azimuths parsed; RF propagation polygons require a calibrated path-loss model",
        data, 0.3));
    result.success = true;
    return result;
  }
};

class ImsiBurnerAudit final : public ModuleBase {
 public:
  ImsiBurnerAudit()
      : ModuleBase(51, "IMSI", ModuleCategory::Hardint, ModuleStatus::Functional,
                   "CDR/IMEI/IMSI anomaly analysis",
                   "SIM-swap detection + burner burst + co-located handset transitions", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    struct Call {
      std::string imsi;
      std::string imei;
      std::string callee;
      std::int64_t timestamp_millis = 0;
    };
    std::vector<Call> calls;
    for (const EvidenceRef* evidence : evidence_where(context, looks_like_csv)) {
      const CsvTable table = parse_csv(read_text(context, *evidence, 4u << 20));
      if (!table.ok()) continue;
      for (std::size_t row = 0; row < table.rows.size(); ++row) {
        Call call;
        call.imsi = table.cell(row, "imsi");
        call.imei = table.cell(row, "imei");
        call.callee = table.cell(row, "callee").empty() ? table.cell(row, "called_number")
                                                       : table.cell(row, "callee");
        const std::string time_text = table.cell(row, "timestamp").empty()
                                          ? table.cell(row, "date_time")
                                          : table.cell(row, "timestamp");
        call.timestamp_millis = parse_iso8601_millis(time_text).value_or(0);
        if (call.timestamp_millis == 0) {
          const auto seconds = parse_int64(time_text);
          if (seconds.has_value()) call.timestamp_millis = *seconds * 1000;
        }
        if (call.imsi.empty() && call.imei.empty()) continue;
        calls.push_back(std::move(call));
      }
    }
    if (calls.empty()) return no_evidence();
    std::map<std::string, std::set<std::string>> handsets_by_sim;
    std::map<std::string, std::vector<const Call*>> calls_by_sim;
    std::map<std::string, std::set<std::string>> sims_by_handset;
    for (const Call& call : calls) {
      if (!call.imsi.empty() && !call.imei.empty()) handsets_by_sim[call.imsi].insert(call.imei);
      if (!call.imsi.empty()) calls_by_sim[call.imsi].push_back(&call);
      if (!call.imsi.empty() && !call.imei.empty()) sims_by_handset[call.imei].insert(call.imsi);
    }
    Json swaps = Json::array();
    for (const auto& entry : handsets_by_sim) {
      if (entry.second.size() < 2) continue;
      Json swap = Json::object();
      swap["imsi"] = entry.first;
      Json imeis = Json::array();
      for (const std::string& imei : entry.second) imeis.push_back(imei);
      swap["imeis"] = imeis;
      swaps.push_back(swap);
    }
    std::size_t burner_bursts = 0;
    Json bursts = Json::array();
    for (const auto& entry : calls_by_sim) {
      const std::vector<const Call*>& sim_calls = entry.second;
      if (sim_calls.size() > 8 || sim_calls.empty()) continue;
      std::int64_t first = sim_calls.front()->timestamp_millis;
      std::int64_t last = sim_calls.front()->timestamp_millis;
      for (const Call* call : sim_calls) {
        if (call->timestamp_millis == 0) continue;
        first = std::min(first, call->timestamp_millis);
        last = std::max(last, call->timestamp_millis);
      }
      if (first == 0 || last == 0) continue;
      const double days = static_cast<double>(last - first) / 86400000.0;
      if (days <= 2.0) {
        ++burner_bursts;
        Json burst = Json::object();
        burst["imsi"] = entry.first;
        burst["calls"] = static_cast<std::int64_t>(sim_calls.size());
        burst["window_days"] = days;
        bursts.push_back(burst);
      }
    }
    std::size_t co_located = 0;
    for (const auto& entry : sims_by_handset) {
      if (entry.second.size() >= 2) ++co_located;
    }
    Json data = Json::object();
    data["calls"] = static_cast<std::int64_t>(calls.size());
    data["sims"] = static_cast<std::int64_t>(calls_by_sim.size());
    data["handsets"] = static_cast<std::int64_t>(sims_by_handset.size());
    data["sim_swaps"] = swaps;
    data["burner_bursts"] = bursts;
    data["co_located_sims"] = static_cast<std::int64_t>(co_located);
    result.findings.push_back(direct(
        "cdr.anomalies", "CDR anomaly inventory",
        std::to_string(swaps.size()) + " SIM swaps / " + std::to_string(burner_bursts) +
            " burner bursts / " + std::to_string(co_located) + " multi-SIM handsets",
        data));
    if (!swaps.empty() || burner_bursts > 0) {
      result.findings.push_back(hypothesis(
          "cdr.burner_pattern", "Burner handset pattern",
          "short-lived SIMs or rapid handset swaps consistent with burner behaviour", data, 0.6));
    }
    result.success = true;
    return result;
  }
};

class BruceM5Bridge final : public ModuleBase {
 public:
  BruceM5Bridge()
      : ModuleBase(52, "BruceM5Bridge", ModuleCategory::Hardint, ModuleStatus::Functional,
                   "M5StickC Plus2 / ESP32 Bruce capture import",
                   "Sub-GHz / Wi-Fi / BLE passive log parsing", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    Json records = Json::array();
    std::size_t count = 0;
    std::map<std::string, std::size_t> protocols;
    for (const EvidenceRef* evidence : evidence_where(context, looks_like_csv)) {
      const CsvTable table = parse_csv(read_text(context, *evidence, 4u << 20));
      if (!table.ok()) continue;
      for (std::size_t row = 0; row < table.rows.size() && count < 50000; ++row) {
        const std::string protocol = to_lower(table.cell(row, "protocol"));
        const std::string frequency = table.cell(row, "frequency_mhz");
        const std::string payload = table.cell(row, "payload");
        if (protocol.empty() && frequency.empty() && payload.empty()) continue;
        ++count;
        if (!protocol.empty()) ++protocols[protocol];
        if (records.size() < 512) {
          Json record = Json::object();
          record["timestamp"] = table.cell(row, "timestamp");
          record["protocol"] = protocol;
          record["frequency_mhz"] = parse_double(frequency).value_or(0.0);
          record["rssi"] = parse_double(table.cell(row, "rssi")).value_or(0.0);
          record["payload_hex"] = payload;
          records.push_back(record);
        }
      }
    }
    if (count == 0) return no_evidence();
    Json protocol_json = Json::object();
    for (const auto& entry : protocols) protocol_json[entry.first] = static_cast<std::int64_t>(entry.second);
    Json data = Json::object();
    data["records"] = static_cast<std::int64_t>(count);
    data["protocols"] = protocol_json;
    data["sample_records"] = records;
    result.findings.push_back(direct("m5.captures", "Imported passive RF captures",
                                     std::to_string(count) + " records", data));
    result.success = true;
    return result;
  }
};

class SdrSpectrumAnalyzer final : public ModuleBase {
 public:
  SdrSpectrumAnalyzer()
      : ModuleBase(53, "SDRSpectrumAnalyzer", ModuleCategory::Hardint, ModuleStatus::Functional,
                   "Complex64 IQ spectrum analysis",
                   "windowed FFT power spectral density + carrier peak detection", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const double sample_rate = param_double(context, "sample_rate_hz", 2048000.0);
    bool any = false;
    for (const EvidenceRef& evidence : context.evidence) {
      const std::string name = to_lower(evidence.name);
      const bool is_iq = name.size() > 3 && (name.rfind(".iq") == name.size() - 3 ||
                                             name.rfind(".cf32") == name.size() - 5);
      if (!is_iq && evidence.media_type != "application/x-complex64") continue;
      const dsp::IqCapture capture = dsp::analyze_iq_file(evidence.blob_path, sample_rate, 4096);
      if (!capture.ok) {
        result.findings.push_back(hypothesis("sdr.unreadable", "IQ capture could not be analysed",
                                             capture.error, Json::object(), 0.1));
        continue;
      }
      any = true;
      Json peaks = Json::array();
      for (const dsp::SpectralPeak& peak : capture.peaks) {
        Json item = Json::object();
        item["frequency_hz"] = peak.frequency_hz;
        item["magnitude"] = peak.magnitude;
        item["prominence"] = peak.prominence;
        peaks.push_back(item);
      }
      Json data = Json::object();
      data["evidence_sha256"] = evidence.sha256;
      data["sample_count"] = static_cast<std::int64_t>(capture.sample_count);
      data["sample_rate_hz"] = capture.sample_rate_hz;
      data["fft_bins"] = static_cast<std::int64_t>(capture.psd_db.size());
      data["peaks"] = peaks;
      result.findings.push_back(direct(
          "sdr.psd", "Power spectral density and carrier peaks",
          std::to_string(capture.peaks.size()) + " peaks across " +
              std::to_string(capture.psd_db.size()) + " bins",
          data));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class ExifHexCarver final : public ModuleBase {
 public:
  ExifHexCarver()
      : ModuleBase(54, "ExifHexCarver", ModuleCategory::Hardint, ModuleStatus::Functional,
                   "Container metadata and trailing-data carving",
                   "JPEG EXIF/XMP, PNG chunk walk, PDF info, magic mismatch, trailer digest", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& evidence : context.evidence) {
      const auto bytes = read_bytes(context, evidence, 128u << 20);
      if (!bytes.has_value()) continue;
      any = true;
      Json data = Json::object();
      data["evidence_sha256"] = evidence.sha256;
      data["byte_size"] = static_cast<std::int64_t>(bytes->size());
      data["entropy"] = shannon_entropy(*bytes);
      std::string detected = "unknown";
      if (bytes->size() >= 3 && (*bytes)[0] == 0xFF && (*bytes)[1] == 0xD8) detected = "jpeg";
      else if (bytes->size() >= 8 && std::memcmp(bytes->data(), "\x89PNG\r\n\x1a\n", 8) == 0) detected = "png";
      else if (bytes->size() >= 4 && std::memcmp(bytes->data(), "%PDF", 4) == 0) detected = "pdf";
      else if (bytes->size() >= 2 && (*bytes)[0] == 'B' && (*bytes)[1] == 'M') detected = "bmp";
      data["detected_format"] = detected;
      const std::string extension = to_lower(evidence.name.substr(evidence.name.find_last_of('.') + 1));
      const bool mismatch = (!extension.empty() && extension != detected &&
                             !(extension == "jpg" && detected == "jpeg") &&
                             !(extension == "jpe" && detected == "jpeg"));
      data["extension"] = extension;
      data["magic_extension_mismatch"] = mismatch;
      const auto info = imaging::inspect_image(evidence.blob_path);
      if (info.ok) data["image"] = info.to_json();

      // Trailing appended data after the container terminator.
      std::size_t trailer_start = bytes->size();
      if (detected == "jpeg") {
        for (std::size_t i = bytes->size(); i > 2; --i) {
          if ((*bytes)[i - 2] == 0xFF && (*bytes)[i - 1] == 0xD9) {
            trailer_start = i;
            break;
          }
        }
      } else if (detected == "png") {
        static const std::uint8_t kIend[8] = {0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82};
        for (std::size_t i = 0; i + 8 <= bytes->size(); ++i) {
          if (std::memcmp(bytes->data() + i, kIend, 8) == 0) trailer_start = i + 8;
        }
      } else if (detected == "pdf") {
        const std::string text(reinterpret_cast<const char*>(bytes->data()), std::min<std::size_t>(bytes->size(), 1u << 20));
        const std::size_t eof = text.rfind("%%EOF");
        if (eof != std::string::npos) trailer_start = eof + 5;
      }
      const bool has_trailer = trailer_start < bytes->size();
      data["trailing_bytes"] = static_cast<std::int64_t>(bytes->size() - trailer_start);
      if (has_trailer && trailer_start < bytes->size()) {
        const std::vector<std::uint8_t> trailer(bytes->begin() + static_cast<std::ptrdiff_t>(trailer_start),
                                                bytes->end());
        data["trailer_sha256"] = crypto::to_hex(crypto::sha256(trailer.data(), trailer.size()));
        data["trailer_blake3"] = crypto::to_hex(crypto::blake3(trailer.data(), trailer.size()));
        data["trailer_preview_hex"] = hex_preview(trailer, 64);
      }
      result.findings.push_back(direct(
          "carver.metadata", "Container metadata and trailer",
          detected + (has_trailer ? " with " + std::to_string(bytes->size() - trailer_start) +
                                        " trailing bytes"
                                  : " clean container"),
          data));
      if (mismatch) {
        result.findings.push_back(hypothesis(
            "carver.magic_mismatch", "Magic/extension mismatch", extension + " vs " + detected,
            data, 0.95));
      }
      if (has_trailer) {
        result.findings.push_back(hypothesis(
            "carver.appended_data", "Appended data after container terminator",
            std::to_string(bytes->size() - trailer_start) + " bytes", data, 0.8));
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

}  // namespace

void register_hardint_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<BssidTriangulator>());
  registry.add(std::make_unique<CellTowerCoverage>());
  registry.add(std::make_unique<ImsiBurnerAudit>());
  registry.add(std::make_unique<BruceM5Bridge>());
  registry.add(std::make_unique<SdrSpectrumAnalyzer>());
  registry.add(std::make_unique<ExifHexCarver>());
}

}  // namespace uiiicrde
