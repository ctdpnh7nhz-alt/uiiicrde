#include "uiiicrde/sandbox/case_sandbox.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <map>
#include <thread>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/paths.hpp"

#if defined(_WIN32)
#include <windows.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;
#endif

namespace uiiicrde {
namespace {

constexpr std::size_t kMaxCapturedBytes = 1u << 20;

}  // namespace

Json SandboxResult::to_json() const {
  Json json = Json::object();
  json["ok"] = ok;
  json["http_status"] = static_cast<int>(http_status);
  if (!error.ok()) json["error"] = error.to_json();
  json["exit_code"] = exit_code;
  json["timed_out"] = timed_out;
  json["duration_ms"] = duration_ms;
  json["stdout"] = stdout_text;
  json["stderr"] = stderr_text;
  json["stdout_sha256"] = stdout_sha256;
  json["stderr_sha256"] = stderr_sha256;
  return json;
}

CaseSandbox::CaseSandbox(std::filesystem::path case_root, std::vector<std::string> allowlist)
    : case_root_(std::move(case_root)), allowlist_(std::move(allowlist)) {
  if (allowlist_.empty()) allowlist_ = default_allowlist();
}

std::vector<std::string> CaseSandbox::default_allowlist() {
  return {"exiftool", "tshark",    "ffmpeg",  "ffprobe", "openssl",  "certutil",
          "nslookup", "whois",     "strings", "sha256sum", "sha1sum", "md5sum",
          "file",     "identify",  "pdfinfo", "unzip",   "sha512sum"};
}

std::string CaseSandbox::canonicalize_tool(const std::string& argv0) {
  std::filesystem::path path(argv0);
  std::string name = path.filename().string();
  std::transform(name.begin(), name.end(), name.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  if (name.size() > 4 && name.rfind(".exe") == name.size() - 4) name.resize(name.size() - 4);
  return name;
}

bool CaseSandbox::is_allowlisted(const std::string& tool,
                                 const std::vector<std::string>& allowlist) {
  const std::string name = canonicalize_tool(tool);
  return std::find(allowlist.begin(), allowlist.end(), name) != allowlist.end();
}

bool CaseSandbox::contains_shell_metacharacters(const std::string& argument) {
  static constexpr char kForbidden[] = "&|;<>`$(){}[]!*?~\n\r\t\"'\\";
  if (argument.find("..") != std::string::npos) return true;
  for (const char c : argument) {
    if (std::strchr(kForbidden, c) != nullptr) return true;
  }
  return false;
}

bool CaseSandbox::validate_argv(const std::vector<std::string>& argv,
                                SandboxResult& result) const {
  if (argv.empty()) {
    result.http_status = HttpStatus::BadRequest;
    result.error = Error::make("SANDBOX_EMPTY_COMMAND", "argv must contain a tool name",
                               HttpStatus::BadRequest);
    return false;
  }
  if (!is_allowlisted(argv.front(), allowlist_)) {
    result.http_status = HttpStatus::Forbidden;
    result.error = Error::make("SANDBOX_TOOL_NOT_ALLOWLISTED",
                               "tool '" + canonicalize_tool(argv.front()) +
                                   "' is not in the case sandbox allowlist",
                               HttpStatus::Forbidden);
    return false;
  }
  for (std::size_t i = 0; i < argv.size(); ++i) {
    if (contains_shell_metacharacters(argv[i])) {
      result.http_status = HttpStatus::Forbidden;
      result.error = Error::make(
          "SANDBOX_METACHARACTER_REJECTED",
          "argument " + std::to_string(i) +
              " contains shell metacharacters, quoting, traversal or escape sequences",
          HttpStatus::Forbidden);
      return false;
    }
  }
  for (std::size_t i = 1; i < argv.size(); ++i) {
    const std::string& argument = argv[i];
    const bool looks_like_path = argument.find('/') != std::string::npos ||
                                 argument.find('\\') != std::string::npos ||
                                 (!argument.empty() && argument[0] == '~');
    if (!looks_like_path) continue;
    const std::filesystem::path candidate =
        std::filesystem::path(argument).is_absolute()
            ? std::filesystem::path(argument)
            : case_root_ / std::filesystem::path(argument);
    if (!paths::is_within(case_root_, candidate)) {
      result.http_status = HttpStatus::Forbidden;
      result.error = Error::make("SANDBOX_PATH_ESCAPE",
                                 "path argument " + argument + " escapes the case workspace",
                                 HttpStatus::Forbidden);
      return false;
    }
  }
  return true;
}

#if defined(_WIN32)
namespace {

std::wstring widen(const std::string& text) {
  if (text.empty()) return {};
  const int size = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), -1, nullptr, 0);
  std::wstring wide(static_cast<std::size_t>(size > 0 ? size : 0), L'\0');
  if (size > 0) MultiByteToWideChar(CP_UTF8, 0, text.c_str(), -1, wide.data(), size);
  if (!wide.empty() && wide.back() == L'\0') wide.pop_back();
  return wide;
}

std::string quote_argument(const std::string& argument) {
  if (argument.find_first_of(" \t") == std::string::npos) return argument;
  return "\"" + argument + "\"";
}

}  // namespace
#endif

SandboxResult CaseSandbox::execute(const std::vector<std::string>& argv, int timeout_ms) const {
  SandboxResult result;
  if (!validate_argv(argv, result)) return result;
  std::error_code ec;
  std::filesystem::create_directories(case_root_, ec);
  if (!std::filesystem::is_directory(case_root_, ec)) {
    result.http_status = HttpStatus::InternalServerError;
    result.error = Error::make("SANDBOX_ROOT_UNAVAILABLE", "case workspace is unavailable",
                               HttpStatus::InternalServerError);
    return result;
  }
  if (timeout_ms <= 0 || timeout_ms > 120000) timeout_ms = 10000;
  const auto started = std::chrono::steady_clock::now();

#if defined(_WIN32)
  SECURITY_ATTRIBUTES attributes{};
  attributes.nLength = sizeof(attributes);
  attributes.bInheritHandle = TRUE;
  HANDLE stdout_read = nullptr;
  HANDLE stdout_write = nullptr;
  HANDLE stderr_read = nullptr;
  HANDLE stderr_write = nullptr;
  if (CreatePipe(&stdout_read, &stdout_write, &attributes, 0) == FALSE ||
      CreatePipe(&stderr_read, &stderr_write, &attributes, 0) == FALSE) {
    result.error = Error::make("SANDBOX_PIPE_FAILED", "cannot create capture pipes",
                               HttpStatus::InternalServerError);
    return result;
  }
  SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(stderr_read, HANDLE_FLAG_INHERIT, 0);

  std::string command_line = quote_argument(canonicalize_tool(argv.front()));
  for (std::size_t i = 1; i < argv.size(); ++i) {
    command_line += ' ' + quote_argument(argv[i]);
  }
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESTDHANDLES;
  startup.hStdOutput = stdout_write;
  startup.hStdError = stderr_write;
  startup.hStdInput = nullptr;
  PROCESS_INFORMATION process{};
  std::wstring mutable_command = widen(command_line);
  const std::wstring cwd = case_root_.wstring();
  if (CreateProcessW(nullptr, mutable_command.data(), nullptr, nullptr, TRUE,
                     CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, cwd.c_str(), &startup,
                     &process) == FALSE) {
    CloseHandle(stdout_read);
    CloseHandle(stdout_write);
    CloseHandle(stderr_read);
    CloseHandle(stderr_write);
    result.http_status = HttpStatus::Forbidden;
    result.error = Error::make("SANDBOX_EXEC_FAILED", "allowlisted tool is not installed or "
                                                      "cannot be launched",
                               HttpStatus::Forbidden);
    return result;
  }
  HANDLE job = CreateJobObjectW(nullptr, nullptr);
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
  limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                                            JOB_OBJECT_LIMIT_PROCESS_MEMORY |
                                            JOB_OBJECT_LIMIT_JOB_MEMORY;
  limits.ProcessMemoryLimit = 512ull * 1024ull * 1024ull;
  limits.JobMemoryLimit = 1024ull * 1024ull * 1024ull;
  SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
  AssignProcessToJobObject(job, process.hProcess);
  ResumeThread(process.hThread);
  CloseHandle(stdout_write);
  CloseHandle(stderr_write);

  const DWORD wait = WaitForSingleObject(process.hProcess, static_cast<DWORD>(timeout_ms));
  if (wait == WAIT_TIMEOUT) {
    result.timed_out = true;
    TerminateJobObject(job, 1);
  }
  WaitForSingleObject(process.hProcess, 5000);
  DWORD exit_code = 1;
  GetExitCodeProcess(process.hProcess, &exit_code);
  result.exit_code = static_cast<int>(exit_code);
  const auto drain = [&](HANDLE handle, std::string& target) {
    char buffer[4096];
    DWORD read = 0;
    while (ReadFile(handle, buffer, sizeof(buffer), &read, nullptr) != FALSE && read > 0) {
      target.append(buffer, read);
      if (target.size() > kMaxCapturedBytes) break;
    }
  };
  drain(stdout_read, result.stdout_text);
  drain(stderr_read, result.stderr_text);
  CloseHandle(stdout_read);
  CloseHandle(stderr_read);
  CloseHandle(job);
  CloseHandle(process.hThread);
  CloseHandle(process.hProcess);
#else
  int stdout_pipe[2] = {-1, -1};
  int stderr_pipe[2] = {-1, -1};
  if (pipe(stdout_pipe) != 0 || pipe(stderr_pipe) != 0) {
    result.error = Error::make("SANDBOX_PIPE_FAILED", "cannot create capture pipes",
                               HttpStatus::InternalServerError);
    return result;
  }
  const pid_t pid = fork();
  if (pid < 0) {
    close(stdout_pipe[0]);
    close(stdout_pipe[1]);
    close(stderr_pipe[0]);
    close(stderr_pipe[1]);
    result.error = Error::make("SANDBOX_FORK_FAILED", "fork failed",
                               HttpStatus::InternalServerError);
    return result;
  }
  if (pid == 0) {
    setpgid(0, 0);
    if (chdir(case_root_.c_str()) != 0) _exit(126);
    dup2(stdout_pipe[1], STDOUT_FILENO);
    dup2(stderr_pipe[1], STDERR_FILENO);
    close(stdout_pipe[0]);
    close(stdout_pipe[1]);
    close(stderr_pipe[0]);
    close(stderr_pipe[1]);
    std::vector<char*> arguments;
    arguments.reserve(argv.size() + 1);
    for (const std::string& argument : argv) {
      arguments.push_back(const_cast<char*>(argument.c_str()));
    }
    arguments.push_back(nullptr);
    execvp(arguments.front(), arguments.data());
    _exit(127);
  }
  close(stdout_pipe[1]);
  close(stderr_pipe[1]);
  setpgid(pid, pid);
  fcntl(stdout_pipe[0], F_SETFL, O_NONBLOCK);
  fcntl(stderr_pipe[0], F_SETFL, O_NONBLOCK);
  const auto deadline = started + std::chrono::milliseconds(timeout_ms);
  bool stdout_open = true;
  bool stderr_open = true;
  while (stdout_open || stderr_open) {
    if (std::chrono::steady_clock::now() > deadline) {
      result.timed_out = true;
      kill(-pid, SIGKILL);
      break;
    }
    pollfd descriptors[2] = {{stdout_pipe[0], POLLIN, 0}, {stderr_pipe[0], POLLIN, 0}};
    const int ready = poll(descriptors, 2, 40);
    if (ready < 0) break;
    if (ready == 0) continue;
    char buffer[4096];
    if (stdout_open && (descriptors[0].revents & (POLLIN | POLLHUP)) != 0) {
      const ssize_t got = read(stdout_pipe[0], buffer, sizeof(buffer));
      if (got > 0) {
        result.stdout_text.append(buffer, static_cast<std::size_t>(got));
        if (result.stdout_text.size() > kMaxCapturedBytes) result.stdout_text.resize(kMaxCapturedBytes);
      } else if (got == 0) {
        stdout_open = false;
      }
    }
    if (stderr_open && (descriptors[1].revents & (POLLIN | POLLHUP)) != 0) {
      const ssize_t got = read(stderr_pipe[0], buffer, sizeof(buffer));
      if (got > 0) {
        result.stderr_text.append(buffer, static_cast<std::size_t>(got));
        if (result.stderr_text.size() > kMaxCapturedBytes) result.stderr_text.resize(kMaxCapturedBytes);
      } else if (got == 0) {
        stderr_open = false;
      }
    }
    int status = 0;
    if (waitpid(pid, &status, WNOHANG) == pid) {
      // Drain remaining output before exiting the loop.
      const auto drain = [&](int descriptor, std::string& target, bool& flag) {
        char buffer[4096];
        while (flag) {
          const ssize_t got = read(descriptor, buffer, sizeof(buffer));
          if (got > 0) {
            target.append(buffer, static_cast<std::size_t>(got));
          } else if (got == 0) {
            flag = false;
          } else {
            break;
          }
        }
      };
      drain(stdout_pipe[0], result.stdout_text, stdout_open);
      drain(stderr_pipe[0], result.stderr_text, stderr_open);
      result.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
      stdout_open = false;
      stderr_open = false;
    }
  }
  int status = 0;
  if (waitpid(pid, &status, 0) == pid && result.exit_code < 0) {
    result.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
  }
  if (result.exit_code == 127) {
    result.http_status = HttpStatus::Forbidden;
    result.error = Error::make("SANDBOX_EXEC_FAILED",
                               "allowlisted tool is not installed in PATH", HttpStatus::Forbidden);
  }
  close(stdout_pipe[0]);
  close(stderr_pipe[0]);
#endif

  result.duration_ms = static_cast<int>(
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() -
                                                            started)
          .count());
  result.stdout_sha256 = crypto::to_hex(crypto::sha256(result.stdout_text));
  result.stderr_sha256 = crypto::to_hex(crypto::sha256(result.stderr_text));
  if (result.timed_out) {
    result.http_status = HttpStatus::GatewayTimeout;
    result.error = Error::make("SANDBOX_TIMEOUT", "command exceeded its time budget",
                               HttpStatus::GatewayTimeout);
    result.ok = false;
    return result;
  }
  if (!result.error.ok()) {
    result.ok = false;
    return result;
  }
  result.ok = result.exit_code == 0;
  result.http_status = HttpStatus::Ok;
  if (!result.ok) {
    result.http_status = HttpStatus::BadRequest;
    result.error = Error::make("SANDBOX_NONZERO_EXIT",
                               "tool exited with status " + std::to_string(result.exit_code),
                               HttpStatus::BadRequest);
  }
  return result;
}

}  // namespace uiiicrde
