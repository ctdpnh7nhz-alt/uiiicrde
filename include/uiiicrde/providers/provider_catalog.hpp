// UIIICRDE v4.3 — the connection catalogue.
//
// Every external source the workstation can use is declared here exactly once:
// what it is for, in plain words, the environment variable its key belongs in,
// where its documentation lives, roughly what it costs, and whether an adapter
// for it already ships in this build. The interface renders this list, and
// docs/PROVIDERS.md is generated from the same table, so the software can never
// claim a capability the code does not have.
//
// Rule: no people-search / person-dossier brokers are listed. Connections are
// for evidence (imagery, cameras, documents, networks, finance, transport,
// sanctions and corporate registries), not for resolving a private individual.
#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/json.hpp"

namespace uiiicrde {

struct ProviderSpec {
  std::string id;
  std::string name;
  std::string category;
  std::string purpose;
  std::vector<std::string> env_vars;  // empty when the source needs no key
  std::string docs_url;
  std::string access;    // "keyless", "free tier", "paid", "enterprise"
  bool wired = false;    // an adapter for it ships in this build
  std::vector<int> modules;
};

const std::vector<ProviderSpec>& provider_specs();

const ProviderSpec* find_provider(std::string_view id);

// Configured is decided by the caller (vault, environment, or both); the
// catalogue never reads secrets itself and never echoes a value.
Json provider_catalogue_json(const std::function<bool(const std::string&)>& is_configured);

}  // namespace uiiicrde
