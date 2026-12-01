// UIIICRDE v4.1 — deterministic court-style PDF writer (no external PDF library).
#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace uiiicrde::legal {

class PdfWriter {
 public:
  struct Options {
    std::string title;
    std::string author = "UIIICRDE v4.1";
    std::string subject = "Forensic dossier";
    std::string creator = "UIIICRDE / VerumSeal";
    int page_width = 595;   // A4 at 72 dpi
    int page_height = 842;
    int margin = 56;
    double body_size = 9.5;
    double heading_size = 15.0;
    double mono_size = 8.0;
  };

  PdfWriter();
  explicit PdfWriter(Options options);

  void heading(const std::string& text);
  void subheading(const std::string& text);
  void paragraph(const std::string& text);
  void monospace(const std::string& text);
  void key_value(const std::string& key, const std::string& value);
  void spacer(double points = 6.0);
  void rule();
  void page_break();

  // Writes the complete PDF byte stream.
  std::string render() const;
  std::size_t page_count() const { return pages_.size(); }

  static std::vector<std::string> wrap_text(const std::string& text, std::size_t max_chars);

 private:
  struct Line {
    std::string text;
    double size = 9.5;
    double leading = 12.0;
    bool bold = false;
    bool mono = false;
  };
  struct Page {
    std::vector<Line> lines;
  };

  void add_line(Line line);
  static std::string escape(const std::string& text);

  Options options_;
  std::vector<Page> pages_;
  double cursor_y_ = 0.0;
};

}  // namespace uiiicrde::legal
