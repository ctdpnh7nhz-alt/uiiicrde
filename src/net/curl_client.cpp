#include "uiiicrde/net/curl_client.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/process.hpp"

namespace uiiicrde {
namespace {

std::string config_escape(const std::string& value) {
  std::string escaped;
  for (const char c : value) {
    if (c == '\\' || c == '"') escaped.push_back('\\');
    escaped.push_back(c);
  }
  return escaped;
}

std::string read_text(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
}

}  // namespace

std::string CurlCliHttpClient::executable_path() {
  const char* candidates[] = {"/usr/bin/curl", "/usr/local/bin/curl", "/bin/curl",
                              "C:\\Windows\\System32\\curl.exe"};
  for (const char* candidate : candidates) {
    std::error_code ec;
    if (std::filesystem::exists(candidate, ec) && !std::filesystem::is_directory(candidate, ec)) {
      return candidate;
    }
  }
  return {};
}

bool CurlCliHttpClient::available() { return !executable_path().empty(); }

HttpResponse CurlCliHttpClient::send(const HttpRequestSpec& request) {
  HttpResponse response;
  const std::string curl = executable_path();
  if (curl.empty()) {
    response.error = "curl binary not found";
    return response;
  }
  if (request.url.rfind("http://", 0) != 0 && request.url.rfind("https://", 0) != 0) {
    response.error = "only http(s) urls are supported";
    return response;
  }
  const std::filesystem::path work =
      std::filesystem::temp_directory_path() / ("uiiicrde-curl-" + crypto::random_token_hex(8));
  std::error_code ec;
  std::filesystem::create_directories(work, ec);
  const std::filesystem::path body_path = work / "request.bin";
  const std::filesystem::path config_path = work / "curl.cfg";
  const std::filesystem::path output_path = work / "response.bin";
  const std::filesystem::path status_path = work / "status.txt";
  const std::filesystem::path error_path = work / "stderr.txt";

  if (!request.body.empty()) {
    std::ofstream body(body_path, std::ios::binary | std::ios::trunc);
    body.write(request.body.data(), static_cast<std::streamsize>(request.body.size()));
  }

  std::ostringstream config;
  config << "silent\nshow-error\nlocation\nmax-time = " << (request.timeout_ms / 1000 + 1)
         << "\nurl = \"" << config_escape(request.url) << "\"\n";
  if (request.method != "GET") config << "request = \"" << config_escape(request.method) << "\"\n";
  if (!request.body.empty()) {
    config << "data-binary = \"@" << config_escape(body_path.string()) << "\"\n";
  }
  for (const auto& header : request.headers) {
    config << "header = \"" << config_escape(header.first + ": " + header.second) << "\"\n";
  }
  config << "output = \"" << config_escape(output_path.string()) << "\"\n";
  config << "write-out = \"%{http_code}\"\n";
  {
    std::ofstream file(config_path, std::ios::trunc);
    file << config.str();
    if (!file) {
      response.error = "cannot write curl config";
      std::filesystem::remove_all(work, ec);
      return response;
    }
  }

  const std::vector<std::string> argv{curl, "--config", config_path.string()};
  const ProcessResult process = run_process(argv, request.timeout_ms + 5000, work);
  const std::string status_text = process.stdout_text.empty() ? read_text(status_path)
                                                              : process.stdout_text;
  std::string trimmed = status_text;
  while (!trimmed.empty() && (trimmed.back() == '\n' || trimmed.back() == '\r' ||
                              trimmed.back() == ' ')) {
    trimmed.pop_back();
  }
  response.status = std::atoi(trimmed.c_str());
  response.body = read_text(output_path);
  response.final_url = request.url;
  response.ok = process.started && !process.timed_out && response.status >= 200 &&
                response.status < 300;
  if (process.timed_out) response.error = "request timed out";
  else if (!process.started) response.error = process.error.empty() ? "curl failed" : process.error;
  else if (response.status == 0) response.error = read_text(error_path);
  std::filesystem::remove_all(work, ec);
  return response;
}

}  // namespace uiiicrde
