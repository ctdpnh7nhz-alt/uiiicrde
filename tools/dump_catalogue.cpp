// UIIICRDE v4.3 — renders the connection and laboratory-tool catalogues as
// Markdown straight from the same tables the server serves. Run it after editing
// the tables so the documentation cannot drift from the code:
//
//   ./uiiicrde_catalogue providers > docs/PROVIDERS.md
//   ./uiiicrde_catalogue tools     > docs/LAB_TOOLS.md
#include <cstdio>
#include <cstring>
#include <string>

#include "uiiicrde/providers/provider_catalog.hpp"
#include "uiiicrde/tools/tool_bridge.hpp"

namespace {

void print_providers() {
  std::printf(
      "# Connections and the keys they need\n\n"
      "Generated from `src/providers/provider_catalog.cpp` by `uiiicrde_catalogue providers`.\n"
      "Every row is a source this workstation knows how to use, what it is for, and the\n"
      "environment variable the key belongs in. `adapter built` means the code ships in this\n"
      "build; `link only` means the source is documented and the workstation will produce the\n"
      "request, but the response parser has not been written yet.\n\n"
      "No key value ever appears in this file, in a case, in a report or in the interface.\n\n"
      "| Category | Source | What it gives you | Key (environment variable) | Access | Adapter |\n"
      "|---|---|---|---|---|---|\n");
  std::string category;
  for (const uiiicrde::ProviderSpec& spec : uiiicrde::provider_specs()) {
    if (spec.category != category) category = spec.category;
    std::string variables;
    for (const std::string& name : spec.env_vars) {
      if (!variables.empty()) variables += ", ";
      variables += "`" + name + "`";
    }
    if (variables.empty()) variables = "none (keyless)";
    std::printf("| %s | %s | %s | %s | %s | %s |\n", category.c_str(), spec.name.c_str(),
                spec.purpose.c_str(), variables.c_str(), spec.access.c_str(),
                spec.wired ? "adapter built" : "link only");
  }
}

void print_tools() {
  std::printf(
      "# Laboratory tools\n\n"
      "Generated from `src/tools/tool_bridge.cpp` by `uiiicrde_catalogue tools`.\n\n"
      "Each tool is run with a fixed argv, with its working directory inside the local\n"
      "evidence store, a bounded timeout and hashed output. A tool that is not installed is\n"
      "reported as missing; nothing is simulated. Install any of them with your package\n"
      "manager to light the row up.\n\n"
      "| Tool | Binary | Category | What it adds | Input | Installed here |\n"
      "|---|---|---|---|---|---|\n");
  for (const uiiicrde::ToolSpec& spec : uiiicrde::lab_tool_specs()) {
    const auto resolved = uiiicrde::resolve_binary(spec.binary);
    std::printf("| %s | `%s` | %s | %s | %s | %s |\n", spec.name.c_str(), spec.binary.c_str(),
                spec.category.c_str(), spec.purpose.c_str(), spec.input_kind.c_str(),
                resolved.has_value() ? "yes" : "no");
  }
}

}  // namespace

int main(int argc, char** argv) {
  const char* mode = argc > 1 ? argv[1] : "providers";
  if (std::strcmp(mode, "tools") == 0) {
    print_tools();
  } else if (std::strcmp(mode, "providers") == 0) {
    print_providers();
  } else {
    std::fprintf(stderr, "usage: uiiicrde_catalogue [providers|tools]\n");
    return 2;
  }
  return 0;
}
