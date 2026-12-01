// UIIICRDE v4.1 — FININT modules 30-39.
#include <algorithm>
#include <cmath>
#include <cstring>
#include <map>
#include <numeric>
#include <set>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

struct Transaction {
  std::string txid;
  std::string from;
  std::string to;
  std::string chain;
  double value = 0.0;
  double fiat = 0.0;
  std::int64_t timestamp_millis = 0;
  std::string evidence_sha256;
};

std::vector<Transaction> load_transactions(const ModuleContext& context) {
  std::vector<Transaction> transactions;
  for (const EvidenceRef* evidence : evidence_where(context, looks_like_csv)) {
    const CsvTable table = parse_csv(read_text(context, *evidence, 4u << 20));
    if (!table.ok()) continue;
    for (std::size_t row = 0; row < table.rows.size(); ++row) {
      Transaction tx;
      tx.txid = table.cell(row, "txid");
      if (tx.txid.empty()) tx.txid = table.cell(row, "tx_hash");
      if (tx.txid.empty()) tx.txid = table.cell(row, "hash");
      tx.from = table.cell(row, "from");
      if (tx.from.empty()) tx.from = table.cell(row, "sender");
      tx.to = table.cell(row, "to");
      if (tx.to.empty()) tx.to = table.cell(row, "receiver");
      if (tx.to.empty()) tx.to = table.cell(row, "output");
      tx.chain = table.cell(row, "chain");
      if (tx.chain.empty()) tx.chain = table.cell(row, "network");
      const std::string value_text = table.cell(row, "value").empty()
                                         ? table.cell(row, "amount")
                                         : table.cell(row, "value");
      tx.value = parse_double(value_text).value_or(0.0);
      tx.fiat = parse_double(table.cell(row, "fiat_value").empty()
                                 ? table.cell(row, "usd_value")
                                 : table.cell(row, "fiat_value"))
                    .value_or(0.0);
      const std::string time_text = table.cell(row, "timestamp").empty()
                                        ? table.cell(row, "time")
                                        : table.cell(row, "timestamp");
      tx.timestamp_millis = parse_iso8601_millis(time_text).value_or(
          parse_int64(time_text).value_or(0));
      tx.evidence_sha256 = evidence->sha256;
      if (tx.from.empty() && tx.to.empty()) continue;
      transactions.push_back(std::move(tx));
    }
  }
  return transactions;
}

struct DisjointSet {
  std::map<std::string, std::string> parent;
  std::string find(const std::string& value) {
    auto it = parent.find(value);
    if (it == parent.end()) {
      parent[value] = value;
      return value;
    }
    if (it->second == value) return value;
    return it->second = find(it->second);
  }
  void unite(const std::string& left, const std::string& right) {
    const std::string a = find(left);
    const std::string b = find(right);
    if (a != b) parent[b] = a;
  }
  std::map<std::string, std::vector<std::string>> clusters() {
    std::map<std::string, std::vector<std::string>> grouped;
    for (const auto& entry : parent) grouped[find(entry.first)].push_back(entry.first);
    return grouped;
  }
};

class PeelBreaker final : public ModuleBase {
 public:
  PeelBreaker()
      : ModuleBase(30, "PeelBreaker", ModuleCategory::Finint, ModuleStatus::Functional,
                   "UTXO peel-chain detection",
                   "output ratio analysis (>0.85 continuation) + round payment detection", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::vector<Transaction> transactions = load_transactions(context);
    if (transactions.empty()) return no_evidence();
    std::map<std::string, std::vector<const Transaction*>> by_txid;
    for (const Transaction& tx : transactions) {
      if (tx.txid.empty()) continue;
      by_txid[tx.txid].push_back(&tx);
    }
    Json chains = Json::array();
    std::int64_t flagged = 0;
    for (const auto& entry : by_txid) {
      if (entry.second.size() < 2) continue;
      double total = 0.0;
      for (const Transaction* output : entry.second) total += std::max(0.0, output->value);
      if (total <= 0.0) continue;
      const Transaction* largest = *std::max_element(
          entry.second.begin(), entry.second.end(),
          [](const Transaction* a, const Transaction* b) { return a->value < b->value; });
      const double ratio = largest->value / total;
      bool round_payment = false;
      for (const Transaction* output : entry.second) {
        if (output == largest) continue;
        if (output->value >= 1.0 && std::fabs(output->value - std::round(output->value)) < 0.01) {
          round_payment = true;
        }
      }
      Json chain = Json::object();
      chain["txid"] = entry.first;
      chain["outputs"] = static_cast<std::int64_t>(entry.second.size());
      chain["change_ratio"] = ratio;
      chain["round_payment"] = round_payment;
      chain["flag"] = ratio > 0.85 && round_payment;
      if (chain["flag"].as_bool()) ++flagged;
      chains.push_back(chain);
    }
    Json data = Json::object();
    data["transactions"] = static_cast<std::int64_t>(transactions.size());
    data["multi_output_txids"] = static_cast<std::int64_t>(by_txid.size());
    data["peel_candidates"] = flagged;
    data["chains"] = chains;
    result.findings.push_back(direct("peel.graph", "UTXO output ratio graph",
                                     std::to_string(by_txid.size()) + " multi-output transactions",
                                     data));
    if (flagged > 0) {
      result.findings.push_back(hypothesis(
          "peel.chain", "Peel-chain pattern detected",
          std::to_string(flagged) + " transactions show continuation >0.85 with a round payment",
          data, 0.6));
    }
    result.success = true;
    return result;
  }
};

class OriginGas final : public ModuleBase {
 public:
  OriginGas()
      : ModuleBase(31, "OriginGas", ModuleCategory::Finint, ModuleStatus::Functional,
                   "First inbound gas funder tracing",
                   "earliest inbound native transfer per wallet + common funder detection", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::vector<Transaction> transactions = load_transactions(context);
    if (transactions.empty()) return no_evidence();
    std::map<std::string, const Transaction*> first_inbound;
    std::map<std::string, std::set<std::string>> funders_of;
    for (const Transaction& tx : transactions) {
      if (tx.to.empty() || tx.from.empty()) continue;
      auto it = first_inbound.find(tx.to);
      if (it == first_inbound.end() || tx.timestamp_millis < it->second->timestamp_millis) {
        first_inbound[tx.to] = &tx;
      }
      funders_of[tx.to].insert(tx.from);
    }
    Json edges = Json::array();
    std::map<std::string, std::size_t> funder_counts;
    for (const auto& entry : first_inbound) {
      Json edge = Json::object();
      edge["wallet"] = entry.first;
      edge["funder"] = entry.second->from;
      edge["chain"] = entry.second->chain;
      edge["timestamp_utc"] = entry.second->timestamp_millis == 0
                                  ? ""
                                  : utc_from_unix_millis(entry.second->timestamp_millis);
      edge["value"] = entry.second->value;
      edges.push_back(edge);
      ++funder_counts[entry.second->from];
    }
    std::string common_funder;
    std::size_t common_count = 0;
    for (const auto& entry : funder_counts) {
      if (entry.second > common_count) {
        common_count = entry.second;
        common_funder = entry.first;
      }
    }
    Json data = Json::object();
    data["wallets"] = static_cast<std::int64_t>(first_inbound.size());
    data["funding_edges"] = edges;
    data["common_funder"] = common_funder;
    data["common_funder_wallets"] = static_cast<std::int64_t>(common_count);
    result.findings.push_back(direct("origin.funding_edges", "First inbound funding edges",
                                     std::to_string(first_inbound.size()) + " wallets", data));
    if (common_count >= 2) {
      result.findings.push_back(hypothesis(
          "origin.common_funder", "Common gas funder cluster",
          common_funder + " funded " + std::to_string(common_count) + " wallets", data, 0.65));
    }
    result.success = true;
    return result;
  }
};

class BridgeCorrelator final : public ModuleBase {
 public:
  BridgeCorrelator()
      : ModuleBase(32, "BridgeCorrelator", ModuleCategory::Finint, ModuleStatus::Functional,
                   "Cross-chain bridge amount/time correlation",
                   "temporal + amount-minus-fee matching across chain ledgers", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::vector<Transaction> transactions = load_transactions(context);
    if (transactions.empty()) return no_evidence();
    const double tolerance = param_double(context, "amount_tolerance", 0.02);
    const std::int64_t window_ms = param_int64(context, "window_seconds", 1800) * 1000;
    Json pairs = Json::array();
    std::size_t matched = 0;
    for (std::size_t i = 0; i < transactions.size(); ++i) {
      for (std::size_t j = i + 1; j < transactions.size(); ++j) {
        const Transaction& left = transactions[i];
        const Transaction& right = transactions[j];
        if (left.chain == right.chain) continue;
        if (left.timestamp_millis == 0 || right.timestamp_millis == 0) continue;
        if (std::llabs(left.timestamp_millis - right.timestamp_millis) > window_ms) continue;
        const double difference = std::fabs(left.value - right.value);
        const double relative = difference / std::max({1.0, left.value, right.value});
        if (relative > tolerance) continue;
        Json pair = Json::object();
        pair["left_txid"] = left.txid;
        pair["right_txid"] = right.txid;
        pair["left_chain"] = left.chain;
        pair["right_chain"] = right.chain;
        pair["amount_difference"] = difference;
        pair["time_delta_seconds"] =
            static_cast<double>(std::llabs(left.timestamp_millis - right.timestamp_millis)) / 1000.0;
        pairs.push_back(pair);
        ++matched;
      }
    }
    Json data = Json::object();
    data["candidate_pairs"] = static_cast<std::int64_t>(matched);
    data["pairs"] = pairs;
    data["amount_tolerance"] = tolerance;
    data["window_seconds"] = window_ms / 1000;
    result.findings.push_back(direct("bridge.matches", "Bridge amount/time matches",
                                     std::to_string(matched) + " candidate pairs", data));
    if (matched > 0) {
      result.findings.push_back(hypothesis("bridge.transfer", "Cross-chain transfer hypothesis",
                                           std::to_string(matched) + " matched lock/mint edges", data,
                                           0.55));
    }
    result.success = true;
    return result;
  }
};

class DrainerBytecode final : public ModuleBase {
 public:
  DrainerBytecode()
      : ModuleBase(33, "DrainerBytecode", ModuleCategory::Finint, ModuleStatus::Functional,
                   "EVM drainer selector scan (static only)",
                   "4-byte selector scanning + byte entropy over local bytecode", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    struct Selector {
      const char* hex;
      const char* name;
      const char* risk;
    };
    static constexpr Selector kSelectors[] = {
        {"095ea7b3", "approve(address,uint256)", "approval drain vector"},
        {"a22cb465", "setApprovalForAll(address,bool)", "blanket NFT approval"},
        {"23b872dd", "transferFrom(address,address,uint256)", "token pull"},
        {"42842e0e", "safeTransferFrom(address,address,uint256)", "NFT pull"},
        {"d505accf", "permit(...)", "signature approval"},
        {"70a08231", "balanceOf(address)", "balance probe"},
        {"f2fde38b", "transferOwnership(address)", "ownership transfer"},
    };
    for (const EvidenceRef& evidence : context.evidence) {
      const auto bytes = read_bytes(context, evidence, 8u << 20);
      if (!bytes.has_value()) continue;
      any = true;
      std::vector<std::pair<std::string, std::uint32_t>> hits;
      for (const Selector& selector : kSelectors) {
        const auto needle = crypto::from_hex(selector.hex);
        std::uint32_t count = 0;
        if (needle.size() == 4 && bytes->size() >= 4) {
          for (std::size_t i = 0; i + 4 <= bytes->size(); ++i) {
            if (std::memcmp(bytes->data() + i, needle.data(), 4) == 0) ++count;
          }
        }
        if (count > 0) hits.emplace_back(selector.name, count);
      }
      Json data = Json::object();
      data["evidence_sha256"] = evidence.sha256;
      data["byte_size"] = static_cast<std::int64_t>(bytes->size());
      data["entropy"] = shannon_entropy(*bytes);
      Json selectors_json = Json::array();
      for (const auto& hit : hits) {
        Json item = Json::object();
        item["selector"] = hit.first;
        item["occurrences"] = static_cast<std::int64_t>(hit.second);
        selectors_json.push_back(item);
      }
      data["selectors"] = selectors_json;
      result.findings.push_back(direct("drainer.selectors", "Matched EVM selectors",
                                       std::to_string(hits.size()) + " selector families", data));
      if (!hits.empty()) {
        result.findings.push_back(hypothesis(
            "drainer.risk", "Drainer bytecode risk",
            hits.size() >= 3 ? "high: multiple approval/pull selectors present"
                             : "moderate: review approval surface",
            data, std::min(0.9, 0.3 + 0.15 * static_cast<double>(hits.size()))));
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class MempoolSentry final : public ModuleBase {
 public:
  MempoolSentry()
      : ModuleBase(34, "MempoolSentry", ModuleCategory::Finint, ModuleStatus::Functional,
                   "Bitcoin mempool and address state",
                   "mempool.space REST adapter (opt-in network)", true) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string address = param_string(context, "address", "");
    if (address.empty()) return bad_parameters("address is required");
    HttpClient* client = default_http_client();
    if (client == nullptr) return network_unavailable();
    const std::string url = "https://mempool.space/api/address/" + address;
    HttpRequestSpec request;
    request.url = url;
    const HttpResponse response = client->send(request);
    if (!response.ok) {
      return fail(HttpStatus::InternalServerError, "EXTERNAL_FETCH_FAILED",
                  response.error.empty() ? "mempool.space request failed" : response.error);
    }
    Json data = Json::object();
    data["address"] = address;
    if (const auto parsed = Json::parse(response.body)) {
      data["chain_stats"] = parsed->at("chain_stats");
      data["mempool_stats"] = parsed->at("mempool_stats");
      const Json funded = parsed->at("chain_stats").at("funded_txo_sum");
      const Json spent = parsed->at("chain_stats").at("spent_txo_sum");
      if (funded.is_number() && spent.is_number()) {
        data["balance_sats"] = funded.as_double() - spent.as_double();
      }
    } else {
      data["raw_body_sha256"] = crypto::to_hex(crypto::sha256(response.body));
    }
    result.findings.push_back(external("mempool.address", "Bitcoin address chain state",
                                       address, url, utc_now_iso8601(), data));
    result.success = true;
    return result;
  }
};

class MixerDeanonymizer final : public ModuleBase {
 public:
  MixerDeanonymizer()
      : ModuleBase(35, "MixerDeanonymizer", ModuleCategory::Finint, ModuleStatus::LockedHttp423,
                   "Mixer de-anonymization (restricted)", "HARD-LOCKED AT GOVERNANCE BOUNDARY",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    (void)context;
    return ModuleResult::locked(id(), std::string(name()));
  }
};

class ExchangeDepositCluster final : public ModuleBase {
 public:
  ExchangeDepositCluster()
      : ModuleBase(36, "ExchangeDepositCluster", ModuleCategory::Finint, ModuleStatus::Functional,
                   "Common-input-ownership deposit clustering",
                   "union-find over co-spent inputs from imported ledgers", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::vector<Transaction> transactions = load_transactions(context);
    if (transactions.empty()) return no_evidence();
    DisjointSet sets;
    for (const Transaction& tx : transactions) {
      sets.find(tx.from);
      sets.find(tx.to);
    }
    std::map<std::string, std::set<std::string>> inputs_by_txid;
    for (const Transaction& tx : transactions) {
      if (!tx.txid.empty() && !tx.from.empty()) inputs_by_txid[tx.txid].insert(tx.from);
    }
    for (const auto& entry : inputs_by_txid) {
      const auto& inputs = entry.second;
      if (inputs.size() < 2) continue;
      const std::string first = *inputs.begin();
      for (const std::string& input : inputs) sets.unite(first, input);
    }
    const auto clusters = sets.clusters();
    Json cluster_json = Json::array();
    std::size_t multi = 0;
    for (const auto& entry : clusters) {
      if (entry.second.size() < 2) continue;
      ++multi;
      Json cluster = Json::object();
      Json members = Json::array();
      for (const std::string& member : entry.second) members.push_back(member);
      cluster["members"] = members;
      cluster["size"] = static_cast<std::int64_t>(entry.second.size());
      cluster_json.push_back(cluster);
    }
    Json data = Json::object();
    data["addresses"] = static_cast<std::int64_t>(sets.parent.size());
    data["clusters"] = cluster_json;
    data["clusters_with_multiple_members"] = static_cast<std::int64_t>(multi);
    result.findings.push_back(direct("deposit.clusters", "Common-input ownership clusters",
                                     std::to_string(multi) + " multi-member clusters", data));
    if (multi > 0) {
      result.findings.push_back(hypothesis(
          "deposit.ownership", "Shared wallet ownership hypothesis",
          std::to_string(multi) + " clusters share co-spent inputs", data, 0.6));
    }
    result.success = true;
    return result;
  }
};

class CryptoInvoiceAudit final : public ModuleBase {
 public:
  CryptoInvoiceAudit()
      : ModuleBase(37, "CryptoInvoiceAudit", ModuleCategory::Finint, ModuleStatus::Functional,
                   "Deterministic crypto invoice reconciliation",
                   "invoice vs payment ledger reconciliation with variance reporting", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const double invoice_amount = param_double(context, "invoice_amount", -1.0);
    const std::string invoice_address = param_string(context, "invoice_address", "");
    if (invoice_amount <= 0.0) return bad_parameters("invoice_amount is required");
    std::vector<Transaction> payments = load_transactions(context);
    const Json payments_param = param(context, "payments");
    for (const Json& item : payments_param.items()) {
      Transaction tx;
      tx.txid = item.at("txid").as_string();
      tx.to = item.at("address").as_string();
      tx.value = item.at("amount").as_double();
      tx.timestamp_millis = parse_iso8601_millis(item.at("timestamp").as_string()).value_or(0);
      payments.push_back(std::move(tx));
    }
    if (payments.empty()) return no_evidence();
    double total = 0.0;
    std::size_t matching_address = 0;
    Json ledger = Json::array();
    for (const Transaction& payment : payments) {
      total += payment.value;
      const bool address_match =
          invoice_address.empty() ? true : (payment.to == invoice_address);
      if (address_match) ++matching_address;
      Json row = Json::object();
      row["txid"] = payment.txid;
      row["address"] = payment.to;
      row["amount"] = payment.value;
      row["address_matches_invoice"] = address_match;
      ledger.push_back(row);
    }
    const double variance = total - invoice_amount;
    Json data = Json::object();
    data["invoice_amount"] = invoice_amount;
    data["invoice_address"] = invoice_address;
    data["payments_total"] = total;
    data["variance"] = variance;
    data["payments"] = static_cast<std::int64_t>(payments.size());
    data["payments_to_invoice_address"] = static_cast<std::int64_t>(matching_address);
    data["ledger"] = ledger;
    result.findings.push_back(direct("invoice.reconciliation", "Invoice reconciliation ledger",
                                     "paid " + std::to_string(total) + " vs invoiced " +
                                         std::to_string(invoice_amount),
                                     data));
    result.findings.push_back(hypothesis(
        "invoice.status", "Invoice settlement hypothesis",
        std::fabs(variance) < 1e-9 ? "settled exactly"
                                   : (variance < 0.0 ? "underpaid" : "overpaid"),
        data, 0.9));
    result.success = true;
    return result;
  }
};

class NFTSleeperTrace final : public ModuleBase {
 public:
  NFTSleeperTrace()
      : ModuleBase(38, "NFTSleeperTrace", ModuleCategory::Finint, ModuleStatus::Functional,
                   "Dormant NFT transfer and wash-loop tracing",
                   "Blockscout token-transfer adapter + loop detection (opt-in network)", true) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string address = param_string(context, "address", "");
    if (address.empty()) return bad_parameters("address is required");
    HttpClient* client = default_http_client();
    if (client == nullptr) return network_unavailable();
    const std::string url =
        "https://eth.blockscout.com/api/v2/addresses/" + address + "/token-transfers";
    HttpRequestSpec request;
    request.url = url;
    const HttpResponse response = client->send(request);
    if (!response.ok) {
      return fail(HttpStatus::InternalServerError, "EXTERNAL_FETCH_FAILED",
                  response.error.empty() ? "Blockscout request failed" : response.error);
    }
    Json data = Json::object();
    data["address"] = address;
    std::size_t transfers = 0;
    std::size_t loops = 0;
    std::map<std::string, std::size_t> token_counter;
    if (const auto parsed = Json::parse(response.body)) {
      for (const Json& item : parsed->at("items").items()) {
        ++transfers;
        const std::string token = item.at("token").at("address").as_string();
        if (!token.empty()) ++token_counter[token];
        const std::string from = item.at("from").at("hash").as_string();
        const std::string to = item.at("to").at("hash").as_string();
        if (!from.empty() && from == to) ++loops;
      }
    }
    data["transfers"] = static_cast<std::int64_t>(transfers);
    data["self_transfers"] = static_cast<std::int64_t>(loops);
    Json tokens = Json::object();
    for (const auto& entry : token_counter) {
      tokens[entry.first] = static_cast<std::int64_t>(entry.second);
    }
    data["tokens"] = tokens;
    result.findings.push_back(external("nft.transfers", "ERC-721 transfer history", address, url,
                                       utc_now_iso8601(), data));
    result.success = true;
    return result;
  }
};

class FiatGatewayCorrelator final : public ModuleBase {
 public:
  FiatGatewayCorrelator()
      : ModuleBase(39, "FiatGatewayCorrelator", ModuleCategory::Finint, ModuleStatus::Functional,
                   "Fiat-to-crypto ledger correlation",
                   "timestamp + amount + reference matching across bank and chain ledgers", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    struct FiatRow {
      std::string reference;
      double amount = 0.0;
      std::int64_t timestamp_millis = 0;
    };
    std::vector<FiatRow> fiat_rows;
    std::vector<Transaction> chain_rows;
    for (const EvidenceRef* evidence : evidence_where(context, looks_like_csv)) {
      const CsvTable table = parse_csv(read_text(context, *evidence, 4u << 20));
      if (!table.ok()) continue;
      const bool has_reference = table.column("reference").has_value() ||
                                 table.column("reference_id").has_value();
      for (std::size_t row = 0; row < table.rows.size(); ++row) {
        const std::string amount_text = table.cell(row, "amount");
        const double amount = parse_double(amount_text).value_or(0.0);
        const std::string time_text = table.cell(row, "timestamp").empty()
                                          ? table.cell(row, "date")
                                          : table.cell(row, "timestamp");
        const std::int64_t millis = parse_iso8601_millis(time_text).value_or(0);
        if (has_reference) {
          FiatRow fiat;
          fiat.reference = table.cell(row, "reference").empty()
                               ? table.cell(row, "reference_id")
                               : table.cell(row, "reference");
          fiat.amount = amount;
          fiat.timestamp_millis = millis;
          if (!fiat.reference.empty()) fiat_rows.push_back(std::move(fiat));
        } else {
          Transaction tx;
          tx.txid = table.cell(row, "txid").empty() ? table.cell(row, "tx_hash")
                                                    : table.cell(row, "txid");
          tx.to = table.cell(row, "to");
          tx.value = amount;
          tx.timestamp_millis = millis;
          if (!tx.txid.empty()) chain_rows.push_back(std::move(tx));
        }
      }
    }
    if (fiat_rows.empty() || chain_rows.empty()) return no_evidence();
    const std::int64_t window_ms = param_int64(context, "window_seconds", 86400) * 1000;
    const double tolerance = param_double(context, "amount_tolerance", 0.01);
    Json pairs = Json::array();
    std::size_t matched = 0;
    for (const FiatRow& fiat : fiat_rows) {
      for (const Transaction& chain : chain_rows) {
        if (fiat.timestamp_millis == 0 || chain.timestamp_millis == 0) continue;
        if (std::llabs(fiat.timestamp_millis - chain.timestamp_millis) > window_ms) continue;
        const double relative =
            std::fabs(fiat.amount - chain.value) / std::max({1.0, fiat.amount, chain.value});
        if (relative > tolerance) continue;
        Json pair = Json::object();
        pair["reference"] = fiat.reference;
        pair["txid"] = chain.txid;
        pair["amount"] = fiat.amount;
        pair["time_delta_seconds"] =
            static_cast<double>(std::llabs(fiat.timestamp_millis - chain.timestamp_millis)) / 1000.0;
        pairs.push_back(pair);
        ++matched;
      }
    }
    Json data = Json::object();
    data["fiat_rows"] = static_cast<std::int64_t>(fiat_rows.size());
    data["chain_rows"] = static_cast<std::int64_t>(chain_rows.size());
    data["matches"] = static_cast<std::int64_t>(matched);
    data["pairs"] = pairs;
    result.findings.push_back(direct("fiat.match_count", "Fiat/chain match count",
                                     std::to_string(matched) + " pairs", data));
    if (matched > 0) {
      result.findings.push_back(hypothesis("fiat.correlation", "Fiat-to-crypto correlation",
                                           std::to_string(matched) + " matched settlements", data,
                                           0.5));
    }
    result.success = true;
    return result;
  }
};

}  // namespace

void register_finint_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<PeelBreaker>());
  registry.add(std::make_unique<OriginGas>());
  registry.add(std::make_unique<BridgeCorrelator>());
  registry.add(std::make_unique<DrainerBytecode>());
  registry.add(std::make_unique<MempoolSentry>());
  registry.add(std::make_unique<MixerDeanonymizer>());
  registry.add(std::make_unique<ExchangeDepositCluster>());
  registry.add(std::make_unique<CryptoInvoiceAudit>());
  registry.add(std::make_unique<NFTSleeperTrace>());
  registry.add(std::make_unique<FiatGatewayCorrelator>());
}

}  // namespace uiiicrde
