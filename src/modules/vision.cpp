// UIIICRDE v4.3 — module 72: VisionDesk.
//
// One provider only: Venice AI. Venice is OpenAI-compatible and its vision
// models take the same chat/completions call with image_url content blocks, so
// a photograph can be described without adding a second vendor, a second key or
// a second billing relationship.
//
// The module is deliberately bounded:
//   * it runs only when the execution policy allows external transmission;
//   * the image goes out as a base64 data URL, never as a public link;
//   * the prompt forbids identifying people — the answer describes clothing,
//     furniture, glazing, light and text, and every finding is filed as a model
//     hypothesis, never as a measurement;
//   * the raw model text is stored alongside the parsed inventory so a human can
//     see exactly what was claimed.
#include <algorithm>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/image_codec.hpp"
#include "uiiicrde/core/imaging.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"
#include "uiiicrde/net/http_client.hpp"
#include "uiiicrde/net/venice_client.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

constexpr std::size_t kMaxImageBytes = 12u << 20;  // Venice accepts 25 MB; we stay well below.
constexpr int kMaxImages = 3;
constexpr int kPromptVersion = 1;

const char* const kPrompt =
    "You are a forensic image analyst assistant. Describe only what is visibly present in the "
    "photograph. Do not identify, name, guess the identity of, or estimate the age of any person. "
    "Describe people only as clothing, posture and what they are doing, if present. "
    "Return ONE JSON object and nothing else, with exactly these keys:\n"
    "{\n"
    "  \"scene_summary\": \"one or two sentences\",\n"
    "  \"room_type\": \"bedroom|kitchen|office|bathroom|corridor|vehicle|outdoor|unknown\",\n"
    "  \"objects\": [{\"name\": \"\", \"position\": \"left|centre|right|foreground|background\", "
    "\"confidence\": 0.0}],\n"
    "  \"clothing\": [{\"garment\": \"\", \"colour\": \"\", \"material_guess\": \"\", "
    "\"confidence\": 0.0}],\n"
    "  \"fixtures\": [\"\"],\n"
    "  \"window\": {\"present\": true, \"frame\": \"\", \"glazing\": \"single|double|unknown\", "
    "\"covering\": \"\", \"bars\": false},\n"
    "  \"outside_view\": {\"visible\": true, \"description\": \"\", "
    "\"clues\": [\"\"]},\n"
    "  \"light\": {\"sources\": [\"\"], \"direction\": \"\", \"quality\": \"hard|soft|mixed\", "
    "\"time_of_day_guess\": \"\"},\n"
    "  \"brands_or_text\": [\"\"],\n"
    "  \"ocr_text\": [\"\"],\n"
    "  \"safety_flags\": [\"\"],\n"
    "  \"uncertain\": [\"\"]\n"
    "}\n"
    "Use empty arrays when something is absent. Put anything you are not sure about in "
    "\"uncertain\" instead of inventing detail. Never output prose outside the JSON.";

std::string strip_code_fences(std::string text) {
  const std::size_t first = text.find("```");
  if (first != std::string::npos) {
    const std::size_t line_end = text.find('\n', first);
    if (line_end != std::string::npos) text = text.substr(line_end + 1);
    const std::size_t closing = text.rfind("```");
    if (closing != std::string::npos) text = text.substr(0, closing);
  }
  const std::size_t start = text.find('{');
  const std::size_t end = text.rfind('}');
  if (start != std::string::npos && end != std::string::npos && end > start) {
    text = text.substr(start, end - start + 1);
  }
  return trim(text);
}

std::string list_of_names(const Json& array) {
  std::vector<std::string> names;
  for (const Json& item : array.items()) {
    if (item.is_string()) {
      names.push_back(item.as_string());
    } else {
      const std::string name = item.at("name").as_string_or(item.at("garment").as_string_or(""));
      if (!name.empty()) names.push_back(name);
    }
    if (names.size() >= 12) break;
  }
  return join(names, ", ");
}

std::string describe_window(const Json& window) {
  if (!window.is_object()) return {};
  std::vector<std::string> parts;
  const std::string frame = window.at("frame").as_string_or("");
  if (!frame.empty()) parts.push_back("frame: " + frame);
  const std::string glazing = window.at("glazing").as_string_or("");
  if (!glazing.empty() && glazing != "unknown") parts.push_back("glazing: " + glazing);
  const std::string covering = window.at("covering").as_string_or("");
  if (!covering.empty()) parts.push_back("covering: " + covering);
  if (window.at("bars").as_bool(false)) parts.push_back("bars present");
  return join(parts, "; ");
}

std::string describe_light(const Json& light) {
  if (!light.is_object()) return {};
  std::vector<std::string> parts;
  const std::string direction = light.at("direction").as_string_or("");
  if (!direction.empty()) parts.push_back("direction: " + direction);
  const std::string quality = light.at("quality").as_string_or("");
  if (!quality.empty()) parts.push_back("quality: " + quality);
  const std::string time_of_day = light.at("time_of_day_guess").as_string_or("");
  if (!time_of_day.empty()) parts.push_back("time of day guess: " + time_of_day);
  const std::string sources = list_of_names(light.at("sources"));
  if (!sources.empty()) parts.push_back("sources: " + sources);
  return join(parts, "; ");
}

std::string env_key() {
  const char* value = std::getenv("VENICE_API_KEY");
  return value == nullptr ? std::string() : std::string(value);
}

class VisionDesk final : public ModuleBase {
 public:
  VisionDesk()
      : ModuleBase(72, "VisionDesk", ModuleCategory::Masint, ModuleStatus::Partial,
                   "Describes a photo with the Venice vision model and files the answer as a hypothesis",
                   "Venice chat/completions, image_url base64 data URL, qwen3-vl, strict JSON inventory, "
                   "identity-blind prompt",
                   true) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    if (!context.policy.allow_external_transmission) return network_unavailable();

    std::string key;
    if (context.secret_lookup) {
      const auto stored = context.secret_lookup("VENICE_API_KEY");
      if (stored.has_value() && !stored->empty()) key = *stored;
    }
    if (key.empty()) key = env_key();
    if (key.empty()) {
      return fail(HttpStatus::BadRequest, "VISION_KEY_MISSING",
                  "No Venice key is configured. Add VENICE_API_KEY under Settings → Gateway "
                  "(encrypted vault) or export it. Vision uses the same key as the chat gateway; "
                  "no second AI vendor is needed.");
    }
    HttpClient* http = default_http_client();
    if (http == nullptr) return network_unavailable();

    const std::string model = param_string(context, "model", VeniceClient::vision_model());
    const int requested =
        static_cast<int>(std::clamp<std::int64_t>(param_int64(context, "max_images", 2), 1,
                                                 kMaxImages));

    int analysed = 0;
    std::size_t pixels_total = 0;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      if (analysed >= requested) break;
      const auto info = inspect(context, *evidence);
      if (!info.has_value() || info->width <= 0 || info->height <= 0) continue;
      if (info->width < 64 || info->height < 64) continue;
      const auto bytes = read_bytes(context, *evidence, kMaxImageBytes);
      if (!bytes.has_value() || bytes->empty()) continue;

      Json body = Json::object();
      body["model"] = model;
      body["temperature"] = 0.1;
      body["max_tokens"] = 1600;
      Json message = Json::object();
      message["role"] = "user";
      Json text_part = Json::object();
      text_part["type"] = "text";
      text_part["text"] = std::string(kPrompt);
      Json image_part = Json::object();
      image_part["type"] = "image_url";
      image_part["image_url"]["url"] =
          "data:" + (evidence->media_type.empty() ? std::string("image/jpeg") : evidence->media_type) +
          ";base64," + crypto::base64_encode(bytes->data(), bytes->size());
      message["content"] = Json::array();
      message["content"].push_back(text_part);
      message["content"].push_back(image_part);
      body["messages"] = Json::array();
      body["messages"].push_back(message);
      Json venice = Json::object();
      venice["enable_web_search"] = "off";
      venice["enable_web_scraping"] = false;
      venice["include_venice_system_prompt"] = false;
      body["venice_parameters"] = venice;

      HttpRequestSpec request;
      request.url = VeniceClient::endpoint();
      request.method = "POST";
      request.timeout_ms = 90000;
      request.headers = {{"Authorization", "Bearer " + key},
                         {"Content-Type", "application/json"},
                         {"Accept", "application/json"}};
      request.body = body.dump();
      const HttpResponse response = http->send(request);
      if (!response.ok) {
        return fail(response.status == 401 || response.status == 403 ? HttpStatus::Forbidden
                                                                    : HttpStatus::BadRequest,
                    "VISION_REQUEST_FAILED",
                    "Venice returned HTTP " + std::to_string(response.status) + ": " +
                        response.body.substr(0, 240));
      }
      const auto parsed_body = Json::parse(response.body);
      if (!parsed_body.has_value()) {
        return fail(HttpStatus::BadRequest, "VISION_RESPONSE_NOT_JSON",
                    "Venice answered with something that is not JSON.");
      }
      const Json& choices = parsed_body->at("choices");
      if (!choices.is_array() || choices.items().empty()) {
        return fail(HttpStatus::BadRequest, "VISION_EMPTY_CHOICES",
                    "Venice returned no completion choices.");
      }
      const std::string content = choices.items().front().at("message").at("content").as_string_or("");
      if (content.empty()) {
        return fail(HttpStatus::BadRequest, "VISION_EMPTY_CONTENT",
                    "Venice returned an empty completion.");
      }
      ++analysed;
      pixels_total += static_cast<std::size_t>(info->width) * static_cast<std::size_t>(info->height);

      Json data = Json::object();
      data["evidence_sha256"] = evidence->sha256;
      data["evidence_name"] = evidence->name;
      data["model"] = model;
      data["provider"] = "venice.ai";
      data["prompt_version"] = kPromptVersion;
      data["image_width"] = info->width;
      data["image_height"] = info->height;
      data["raw_chars"] = static_cast<std::int64_t>(content.size());

      const auto inventory = Json::parse(strip_code_fences(content));
      if (!inventory.has_value() || !inventory->is_object()) {
        data["parse_failed"] = true;
        Json raw_data = data;
        raw_data["text"] = content.substr(0, 2000);
        result.findings.push_back(hypothesis(
            "vision.raw." + evidence->sha256.substr(0, 8), "Vision model notes (unparsed)",
            content.substr(0, 600), raw_data, 0.45));
        continue;
      }

      const Json& scene = *inventory;
      data["inventory"] = scene;

      const std::string summary = scene.at("scene_summary").as_string_or("");
      if (!summary.empty()) {
        result.findings.push_back(hypothesis(
            "vision.scene." + evidence->sha256.substr(0, 8), "Vision scene description", summary,
            data, 0.55));
      }
      const std::string room = scene.at("room_type").as_string_or("");
      if (!room.empty() && room != "unknown") {
        Json room_data = data;
        room_data["room_type"] = room;
        result.findings.push_back(hypothesis(
            "vision.room." + evidence->sha256.substr(0, 8), "Room type (model guess)", room,
            room_data, 0.5));
      }
      const std::string objects = list_of_names(scene.at("objects"));
      if (!objects.empty()) {
        Json object_data = data;
        object_data["objects"] = scene.at("objects");
        result.findings.push_back(hypothesis(
            "vision.objects." + evidence->sha256.substr(0, 8), "Objects named by the model",
            objects, object_data, 0.5));
      }
      const std::string clothing = list_of_names(scene.at("clothing"));
      if (!clothing.empty()) {
        Json clothing_data = data;
        clothing_data["clothing"] = scene.at("clothing");
        result.findings.push_back(hypothesis(
            "vision.clothing." + evidence->sha256.substr(0, 8),
            "Clothing described (no identity inferred)", clothing, clothing_data, 0.5));
      }
      const std::string window = describe_window(scene.at("window"));
      if (!window.empty()) {
        Json window_data = data;
        window_data["window"] = scene.at("window");
        result.findings.push_back(hypothesis(
            "vision.window." + evidence->sha256.substr(0, 8), "Window construction (model guess)",
            window, window_data, 0.45));
      }
      const Json& outside = scene.at("outside_view");
      const std::string outside_text = outside.at("description").as_string_or("");
      if (!outside_text.empty()) {
        Json outside_data = data;
        outside_data["outside_view"] = outside;
        result.findings.push_back(hypothesis(
            "vision.outside." + evidence->sha256.substr(0, 8), "View through the opening",
            outside_text + (list_of_names(outside.at("clues")).empty()
                                ? std::string()
                                : " — clues: " + list_of_names(outside.at("clues"))),
            outside_data, 0.45));
      }
      const std::string light = describe_light(scene.at("light"));
      if (!light.empty()) {
        Json light_data = data;
        light_data["light"] = scene.at("light");
        result.findings.push_back(hypothesis(
            "vision.light." + evidence->sha256.substr(0, 8), "Lighting conditions (model guess)",
            light, light_data, 0.45));
      }
      const std::string brands = list_of_names(scene.at("brands_or_text"));
      if (!brands.empty()) {
        Json brand_data = data;
        brand_data["brands_or_text"] = scene.at("brands_or_text");
        result.findings.push_back(hypothesis(
            "vision.brands." + evidence->sha256.substr(0, 8), "Brands and labels read", brands,
            brand_data, 0.4));
      }
      const std::string ocr = list_of_names(scene.at("ocr_text"));
      if (!ocr.empty()) {
        Json ocr_data = data;
        ocr_data["ocr_text"] = scene.at("ocr_text");
        result.findings.push_back(hypothesis(
            "vision.text." + evidence->sha256.substr(0, 8), "Text read from the frame", ocr,
            ocr_data, 0.4));
      }
      const std::string safety = list_of_names(scene.at("safety_flags"));
      if (!safety.empty()) {
        Json safety_data = data;
        safety_data["safety_flags"] = scene.at("safety_flags");
        result.findings.push_back(hypothesis(
            "vision.safety." + evidence->sha256.substr(0, 8), "Safety or distress indicators",
            safety, safety_data, 0.5));
      }
      const std::string uncertain = list_of_names(scene.at("uncertain"));
      if (!uncertain.empty()) {
        Json uncertain_data = data;
        uncertain_data["uncertain"] = scene.at("uncertain");
        result.findings.push_back(hypothesis(
            "vision.uncertain." + evidence->sha256.substr(0, 8), "What the model could not tell",
            uncertain, uncertain_data, 0.3));
      }
    }

    if (analysed == 0) return no_evidence();
    result.success = true;
    result.meta["model"] = model;
    result.meta["images_analysed"] = analysed;
    result.meta["pixels"] = static_cast<std::int64_t>(pixels_total);
    result.meta["tier"] = "model hypothesis";
    return result;
  }
};

}  // namespace

void register_vision_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<VisionDesk>());
}

}  // namespace uiiicrde
