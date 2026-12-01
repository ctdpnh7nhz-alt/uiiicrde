#include "uiiicrde/core/process.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <thread>

#if defined(_WIN32)
#include <windows.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace uiiicrde {
namespace {

constexpr std::size_t kMaxCapturedBytes = 1024ull * 1024ull;

void trim_capture(std::string& text) {
  if (text.size() > kMaxCapturedBytes) text.resize(kMaxCapturedBytes);
}

}  // namespace

#if defined(_WIN32)

ProcessResult run_process(const std::vector<std::string>& argv, int timeout_ms,
                          const std::filesystem::path& working_directory) {
  ProcessResult result;
  if (argv.empty()) {
    result.error = "empty argv";
    return result;
  }
  std::string command_line;
  for (const std::string& argument : argv) {
    if (!command_line.empty()) command_line.push_back(' ');
    command_line.push_back('"');
    command_line += argument;
    command_line.push_back('"');
  }
  SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
  HANDLE read_pipe = nullptr;
  HANDLE write_pipe = nullptr;
  if (!CreatePipe(&read_pipe, &write_pipe, &attributes, 0)) {
    result.error = "CreatePipe failed";
    return result;
  }
  SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);
  STARTUPINFOA startup{};
  startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESTDHANDLES;
  startup.hStdOutput = write_pipe;
  startup.hStdError = write_pipe;
  startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
  PROCESS_INFORMATION process{};
  std::vector<char> mutable_line(command_line.begin(), command_line.end());
  mutable_line.push_back('\0');
  const std::string directory = working_directory.empty() ? std::string()
                                                          : working_directory.string();
  const auto started_at = std::chrono::steady_clock::now();
  if (!CreateProcessA(nullptr, mutable_line.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                      nullptr, directory.empty() ? nullptr : directory.c_str(), &startup,
                      &process)) {
    CloseHandle(read_pipe);
    CloseHandle(write_pipe);
    result.error = "CreateProcess failed";
    return result;
  }
  CloseHandle(write_pipe);
  result.started = true;
  const DWORD wait = WaitForSingleObject(process.hProcess, static_cast<DWORD>(std::max(1, timeout_ms)));
  if (wait == WAIT_TIMEOUT) {
    result.timed_out = true;
    TerminateProcess(process.hProcess, 1);
  }
  char buffer[8192];
  DWORD read = 0;
  std::string captured;
  while (ReadFile(read_pipe, buffer, sizeof(buffer), &read, nullptr) && read > 0) {
    captured.append(buffer, read);
    if (captured.size() > kMaxCapturedBytes) break;
  }
  CloseHandle(read_pipe);
  DWORD exit_code = 0;
  GetExitCodeProcess(process.hProcess, &exit_code);
  result.exit_code = static_cast<int>(exit_code);
  result.stdout_text = captured;
  trim_capture(result.stdout_text);
  CloseHandle(process.hThread);
  CloseHandle(process.hProcess);
  result.duration_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                            std::chrono::steady_clock::now() - started_at)
                                            .count());
  return result;
}

#else

ProcessResult run_process(const std::vector<std::string>& argv, int timeout_ms,
                          const std::filesystem::path& working_directory) {
  ProcessResult result;
  if (argv.empty()) {
    result.error = "empty argv";
    return result;
  }
  int out_pipe[2] = {-1, -1};
  int err_pipe[2] = {-1, -1};
  if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
    result.error = "pipe failed";
    return result;
  }
  const auto started_at = std::chrono::steady_clock::now();
  const pid_t pid = fork();
  if (pid < 0) {
    result.error = "fork failed";
    return result;
  }
  if (pid == 0) {
    setpgid(0, 0);
    if (!working_directory.empty()) {
      if (chdir(working_directory.c_str()) != 0) _exit(126);
    }
    dup2(out_pipe[1], STDOUT_FILENO);
    dup2(err_pipe[1], STDERR_FILENO);
    close(out_pipe[0]);
    close(err_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[1]);
    const int null_fd = open("/dev/null", O_RDONLY);
    if (null_fd >= 0) dup2(null_fd, STDIN_FILENO);
    std::vector<char*> arguments;
    arguments.reserve(argv.size() + 1);
    for (const std::string& argument : argv) {
      arguments.push_back(const_cast<char*>(argument.c_str()));
    }
    arguments.push_back(nullptr);
    execvp(arguments[0], arguments.data());
    _exit(127);
  }
  result.started = true;
  close(out_pipe[1]);
  close(err_pipe[1]);
  fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
  fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);
  bool out_open = true;
  bool err_open = true;
  const auto deadline = started_at + std::chrono::milliseconds(std::max(1, timeout_ms));
  bool exited = false;
  int status = 0;
  while (true) {
    pollfd descriptors[2] = {{out_pipe[0], POLLIN, 0}, {err_pipe[0], POLLIN, 0}};
    const int ready = poll(descriptors, 2, 25);
    if (ready > 0) {
      char buffer[8192];
      if (out_open && (descriptors[0].revents & (POLLIN | POLLHUP)) != 0) {
        const ssize_t got = read(out_pipe[0], buffer, sizeof(buffer));
        if (got > 0) result.stdout_text.append(buffer, static_cast<std::size_t>(got));
        else if (got == 0) { close(out_pipe[0]); out_open = false; }
      }
      if (err_open && (descriptors[1].revents & (POLLIN | POLLHUP)) != 0) {
        const ssize_t got = read(err_pipe[0], buffer, sizeof(buffer));
        if (got > 0) result.stderr_text.append(buffer, static_cast<std::size_t>(got));
        else if (got == 0) { close(err_pipe[0]); err_open = false; }
      }
      if (result.stdout_text.size() > kMaxCapturedBytes && result.stderr_text.size() > kMaxCapturedBytes) {
        break;
      }
    }
    const pid_t waited = waitpid(pid, &status, WNOHANG);
    if (waited == pid) {
      exited = true;
      break;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      result.timed_out = true;
      kill(-pid, SIGKILL);
      kill(pid, SIGKILL);
      waitpid(pid, &status, 0);
      exited = true;
      break;
    }
    if (!out_open && !err_open && std::chrono::steady_clock::now() >= deadline) break;
  }
  if (out_open) { close(out_pipe[0]); }
  if (err_open) { close(err_pipe[0]); }
  if (!exited) {
    waitpid(pid, &status, 0);
  }
  if (WIFEXITED(status)) result.exit_code = WEXITSTATUS(status);
  else if (WIFSIGNALED(status)) result.exit_code = 128 + WTERMSIG(status);
  trim_capture(result.stdout_text);
  trim_capture(result.stderr_text);
  result.duration_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                            std::chrono::steady_clock::now() - started_at)
                                            .count());
  return result;
}

#endif

}  // namespace uiiicrde
