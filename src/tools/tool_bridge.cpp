#include "uiiicrde/tools/tool_bridge.hpp"

#include <algorithm>
#include <cstdlib>
#include <string>
#include <utility>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/process.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace uiiicrde {
namespace {

constexpr std::size_t kStdoutPreviewBytes = 6000;
constexpr std::size_t kStderrPreviewBytes = 2000;

std::string truncate_preview(const std::string& text, std::size_t limit) {
  if (text.size() <= limit) return text;
  std::string preview = text.substr(0, limit);
  preview += "\n[truncated " + std::to_string(text.size() - limit) + " bytes]";
  return preview;
}

}  // namespace

namespace {

std::vector<ToolSpec> make_specs() {
  return {
      {"exiftool", "ExifTool", "exiftool", "Metadata",
       "Every tag, group and maker note in a file, as JSON.",
       "any", {"-j", "-a", "-G1", "-s", "{input}"}},
      {"file", "libmagic file(1)", "file", "Identification",
       "Container and content type from magic bytes, independent of the file name.",
       "any", {"-b", "{input}"}},
      {"strings", "strings(1)", "strings", "Carving",
       "Printable runs of bytes: embedded paths, keys, prompts and error text.",
       "any", {"-n", "8", "{input}"}},
      {"ffprobe", "FFprobe", "ffprobe", "Media",
       "Stream, codec, duration and container facts for audio and video.",
       "any", {"-v", "error", "-print_format", "json", "-show_format", "-show_streams", "{input}"}},
      {"identify", "ImageMagick identify", "identify", "Imaging",
       "Colour space, depth, density, orientation and profile summary.",
       "image", {"-verbose", "{input}"}},
      {"tesseract", "Tesseract OCR", "tesseract", "Text",
       "Optical character recognition on a still frame, printed to stdout.",
       "image", {"{input}", "stdout", "--psm", "3"}},
      {"pdftotext", "pdftotext", "pdftotext", "Documents",
       "Layout-preserving text extraction from a PDF, including scanned layers.",
       "pdf", {"-layout", "{input}", "-"}},
      {"pdfinfo", "pdfinfo", "pdfinfo", "Documents",
       "Page count, producer, creation and modification timestamps.",
       "pdf", {"{input}"}},
      {"pdfimages", "pdfimages", "pdfimages", "Documents",
       "Lists embedded images with their encodings and sizes.",
       "pdf", {"-list", "{input}"}},
      {"mediainfo", "MediaInfo", "mediainfo", "Media",
       "Deep container and track metadata as JSON.",
       "any", {"--Output=JSON", "{input}"}},
      {"soxi", "SoX soxi", "soxi", "Audio",
       "Sample rate, channels, bit depth and duration of an audio file.",
       "audio", {"{input}"}},
      {"sqlite3", "SQLite shell", "sqlite3", "Databases",
       "Table inventory of an extracted application database.",
       "database", {"{input}", ".tables"}},
      {"unzip", "unzip", "unzip", "Archives",
       "Archive inventory without extracting anything.",
       "archive", {"-l", "{input}"}},
      {"sevenzip", "7-Zip", "7z", "Archives",
       "Inventory of 7z, zip, tar and many other containers.",
       "archive", {"l", "{input}"}},
      {"rabin2", "Rabin2 (radare2)", "rabin2", "Binaries",
       "Binary headers, imports, sections and architecture.",
       "any", {"-I", "{input}"}},
      {"fls", "Sleuth Kit fls", "fls", "Disk images",
       "Lists filesystem entries inside a disk image without mounting it.",
       "any", {"-r", "{input}"}},
      {"binwalk", "Binwalk", "binwalk", "Carving",
       "Signatures of embedded files and compressed streams.",
       "any", {"{input}"}},
      {"openssl-x509", "OpenSSL x509", "openssl", "Certificates",
       "Decodes a PEM/DER certificate: subject, issuer, validity, SANs.",
       "any", {"x509", "-in", "{input}", "-noout", "-text"}},
  };
}

}  // namespace

const std::vector<ToolSpec>& lab_tool_specs() {
  static const std::vector<ToolSpec> specs = make_specs();
  return specs;
}

std::optional<ToolSpec> find_lab_tool(std::string_view id) {
  for (const ToolSpec& spec : lab_tool_specs()) {
    if (spec.id == id) return spec;
  }
  return std::nullopt;
}

std::optional<std::string> resolve_binary(const std::string& binary) {
  if (binary.empty()) return std::nullopt;
  const std::filesystem::path candidate(binary);
  if (candidate.has_parent_path()) {
    std::error_code ec;
    if (std::filesystem::exists(candidate, ec) && !ec) return candidate.string();
    return std::nullopt;
  }
  const char* path_variable = std::getenv("PATH");
  if (path_variable == nullptr) return std::nullopt;
#ifdef _WIN32
  constexpr char kSeparator = ';';
  std::vector<std::string> extensions = {".exe", ".cmd", ".bat", ""};
#else
  constexpr char kSeparator = ':';
  std::vector<std::string> extensions = {""};
#endif
  std::string search = path_variable;
  std::size_t start = 0;
  while (start <= search.size()) {
    const std::size_t end = search.find(kSeparator, start);
    const std::string directory =
        search.substr(start, end == std::string::npos ? std::string::npos : end - start);
    if (!directory.empty()) {
      for (const std::string& extension : extensions) {
        const std::filesystem::path candidate_path =
            std::filesystem::path(directory) / (binary + extension);
        std::error_code ec;
#ifdef _WIN32
        if (std::filesystem::is_regular_file(candidate_path, ec) && !ec) {
          return candidate_path.string();
        }
#else
        if (::access(candidate_path.c_str(), X_OK) == 0) return candidate_path.string();
#endif
      }
    }
    if (end == std::string::npos) break;
    start = end + 1;
  }
  return std::nullopt;
}

Json ToolAvailability::to_json() const {
  Json json = Json::object();
  json["id"] = spec.id;
  json["name"] = spec.name;
  json["binary"] = spec.binary;
  json["category"] = spec.category;
  json["purpose"] = spec.purpose;
  json["input_kind"] = spec.input_kind;
  json["network"] = spec.network;
  json["available"] = available;
  if (!path.empty()) json["path"] = path;
  return json;
}

Json ToolRunResult::to_json() const {
  Json json = Json::object();
  json["ok"] = ok;
  json["tool"] = tool_id;
  if (!binary_path.empty()) json["binary"] = binary_path;
  if (!error.empty()) json["error"] = error;
  json["exit_code"] = exit_code;
  json["duration_ms"] = duration_ms;
  json["timed_out"] = timed_out;
  json["stdout_bytes"] = static_cast<std::int64_t>(stdout_bytes);
  json["stderr_bytes"] = static_cast<std::int64_t>(stderr_bytes);
  if (!stdout_sha256.empty()) json["stdout_sha256"] = stdout_sha256;
  if (!stderr_sha256.empty()) json["stderr_sha256"] = stderr_sha256;
  json["stdout_preview"] = stdout_preview;
  json["stderr_preview"] = stderr_preview;
  return json;
}

std::optional<ToolAvailability> detect_lab_tool(std::string_view id) {
  const std::optional<ToolSpec> spec = find_lab_tool(id);
  if (!spec.has_value()) return std::nullopt;
  ToolAvailability availability;
  availability.spec = *spec;
  const std::optional<std::string> path = resolve_binary(spec->binary);
  availability.available = path.has_value();
  if (path.has_value()) availability.path = *path;
  return availability;
}

Json lab_tool_catalogue_json() {
  Json json = Json::object();
  Json tools = Json::array();
  std::size_t available = 0;
  for (const ToolSpec& spec : lab_tool_specs()) {
    ToolAvailability availability;
    availability.spec = spec;
    const std::optional<std::string> path = resolve_binary(spec.binary);
    availability.available = path.has_value();
    if (path.has_value()) {
      availability.path = *path;
      ++available;
    }
    tools.push_back(availability.to_json());
  }
  json["tools"] = tools;
  json["total"] = static_cast<std::int64_t>(lab_tool_specs().size());
  json["available"] = static_cast<std::int64_t>(available);
  json["contract"] =
      "argv only, no shell, evidence confined to the case workspace, bounded timeout, "
      "captured output hashed";
  return json;
}

std::optional<ToolRunResult> run_lab_tool(std::string_view id,
                                          const std::filesystem::path& evidence_path,
                                          const std::filesystem::path& workspace,
                                          int timeout_ms, std::string* error) {
  const auto fail = [&](std::string message) -> std::optional<ToolRunResult> {
    if (error != nullptr) *error = std::move(message);
    return std::nullopt;
  };
  const std::optional<ToolSpec> spec = find_lab_tool(id);
  if (!spec.has_value()) return fail("unknown laboratory tool");
  const std::optional<std::string> binary = resolve_binary(spec->binary);
  if (!binary.has_value()) {
    return fail("tool '" + spec->binary + "' is not installed on this machine");
  }
  std::error_code ec;
  const std::filesystem::path root = std::filesystem::weakly_canonical(workspace, ec);
  if (ec) return fail("case workspace is not resolvable");
  const std::filesystem::path input = std::filesystem::weakly_canonical(evidence_path, ec);
  if (ec) return fail("evidence path is not resolvable");
  const std::string root_text = root.generic_string();
  const std::string input_text = input.generic_string();
  if (input_text.rfind(root_text, 0) != 0) {
    return fail("evidence path escapes the case workspace");
  }

  std::vector<std::string> argv;
  argv.push_back(*binary);
  for (const std::string& token : spec->arguments) {
    if (token == "{input}") {
      argv.push_back(input_text);
    } else if (token == "{stem}") {
      argv.push_back(input.stem().string());
    } else {
      argv.push_back(token);
    }
  }
  const ProcessResult process = run_process(argv, std::max(1000, timeout_ms), root);
  ToolRunResult result;
  result.tool_id = spec->id;
  result.binary_path = *binary;
  result.exit_code = process.exit_code;
  result.duration_ms = process.duration_ms;
  result.timed_out = process.timed_out;
  result.stdout_bytes = process.stdout_text.size();
  result.stderr_bytes = process.stderr_text.size();
  result.stdout_preview = truncate_preview(process.stdout_text, kStdoutPreviewBytes);
  result.stderr_preview = truncate_preview(process.stderr_text, kStderrPreviewBytes);
  if (!process.stdout_text.empty()) {
    result.stdout_sha256 = crypto::to_hex(crypto::sha256(process.stdout_text));
  }
  if (!process.stderr_text.empty()) {
    result.stderr_sha256 = crypto::to_hex(crypto::sha256(process.stderr_text));
  }
  if (!process.started) {
    result.error = process.error.empty() ? "tool did not start" : process.error;
    return result;
  }
  if (process.timed_out) {
    result.error = "tool exceeded its time budget and was terminated";
    return result;
  }
  result.ok = process.exit_code == 0;
  if (!result.ok && result.error.empty()) {
    result.error = "tool exited with code " + std::to_string(process.exit_code);
  }
  return result;
}

}  // namespace uiiicrde
