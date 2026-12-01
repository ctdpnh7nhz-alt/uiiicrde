#include "uiiicrde/legal/pdf_writer.hpp"

#include <algorithm>
#include <cstdio>
#include <sstream>

namespace uiiicrde::legal {
namespace {

constexpr double kPageBottom = 56.0;

}  // namespace

PdfWriter::PdfWriter() : PdfWriter(Options{}) {}

PdfWriter::PdfWriter(Options options) : options_(std::move(options)) {
  pages_.emplace_back();
  cursor_y_ = static_cast<double>(options_.page_height) - static_cast<double>(options_.margin);
}

void PdfWriter::add_line(Line line) {
  if (pages_.empty()) pages_.emplace_back();
  if (cursor_y_ - line.leading < kPageBottom) {
    pages_.emplace_back();
    cursor_y_ = static_cast<double>(options_.page_height) - static_cast<double>(options_.margin);
  }
  cursor_y_ -= line.leading;
  pages_.back().lines.push_back(std::move(line));
}

std::string PdfWriter::escape(const std::string& text) {
  std::string out;
  out.reserve(text.size());
  for (const char raw : text) {
    const auto c = static_cast<unsigned char>(raw);
    switch (raw) {
      case '(':
        out += "\\(";
        break;
      case ')':
        out += "\\)";
        break;
      case '\\':
        out += "\\\\";
        break;
      default:
        if (c < 0x20 || c > 0x7e) {
          out.push_back(raw < 0 ? '?' : raw);
        } else {
          out.push_back(raw);
        }
    }
  }
  return out;
}

std::vector<std::string> PdfWriter::wrap_text(const std::string& text, std::size_t max_chars) {
  std::vector<std::string> lines;
  if (max_chars == 0) max_chars = 1;
  std::string current;
  std::size_t index = 0;
  while (index < text.size()) {
    if (text[index] == '\n') {
      lines.push_back(current);
      current.clear();
      ++index;
      continue;
    }
    const std::size_t space = text.find(' ', index);
    const std::size_t word_end = space == std::string::npos ? text.size() : space;
    const std::string word = text.substr(index, word_end - index);
    if (!current.empty() && current.size() + 1 + word.size() > max_chars) {
      lines.push_back(current);
      current.clear();
    }
    if (!current.empty()) current.push_back(' ');
    current += word;
    index = word_end == text.size() ? text.size() : word_end + 1;
  }
  if (!current.empty()) lines.push_back(current);
  if (lines.empty()) lines.emplace_back();
  return lines;
}

void PdfWriter::heading(const std::string& text) {
  add_line(Line{text, options_.heading_size, options_.heading_size + 8.0, true, false});
}

void PdfWriter::subheading(const std::string& text) {
  add_line(Line{text, options_.body_size + 2.5, options_.body_size + 11.0, true, false});
}

void PdfWriter::paragraph(const std::string& text) {
  const std::size_t max_chars = static_cast<std::size_t>(
      (options_.page_width - 2 * options_.margin) / (options_.body_size * 0.52));
  for (const std::string& line : wrap_text(text, max_chars)) {
    add_line(Line{line, options_.body_size, options_.body_size + 4.0, false, false});
  }
}

void PdfWriter::monospace(const std::string& text) {
  const std::size_t max_chars = static_cast<std::size_t>(
      (options_.page_width - 2 * options_.margin) / (options_.mono_size * 0.6));
  for (const std::string& line : wrap_text(text, max_chars)) {
    add_line(Line{line, options_.mono_size, options_.mono_size + 3.0, false, true});
  }
}

void PdfWriter::key_value(const std::string& key, const std::string& value) {
  paragraph(key + ": " + value);
}

void PdfWriter::spacer(double points) { cursor_y_ -= points; }

void PdfWriter::rule() {
  add_line(Line{"----------------------------------------------------------------", options_.mono_size,
                options_.mono_size + 3.0, false, true});
}

void PdfWriter::page_break() {
  pages_.emplace_back();
  cursor_y_ = static_cast<double>(options_.page_height) - static_cast<double>(options_.margin);
}

std::string PdfWriter::render() const {
  std::vector<std::string> dynamic_objects;
  std::string kids;
  for (const Page& page : pages_) {
    std::ostringstream body;
    body << "BT\n";
    double y = static_cast<double>(options_.page_height) - static_cast<double>(options_.margin);
    for (const Line& line : page.lines) {
      y -= line.leading;
      const char* font = line.mono ? "F3" : (line.bold ? "F2" : "F1");
      body << "/" << font << ' ' << line.size << " Tf\n";
      body << "1 0 0 1 " << options_.margin << ' ' << y << " Tm\n";
      body << "(" << escape(line.text) << ") Tj\n";
    }
    body << "ET\n";
    const std::string stream = body.str();

    std::ostringstream stream_object;
    stream_object << "<< /Length " << stream.size() << " >>\nstream\n" << stream << "endstream";
    const std::size_t content_number = 6 + dynamic_objects.size();
    dynamic_objects.push_back(stream_object.str());

    std::ostringstream page_object;
    page_object << "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 " << options_.page_width << ' '
                << options_.page_height
                << "] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents "
                << content_number << " 0 R >>";
    const std::size_t page_number = 6 + dynamic_objects.size();
    dynamic_objects.push_back(page_object.str());
    kids += std::to_string(page_number) + " 0 R ";
  }

  std::vector<std::string> objects;
  objects.emplace_back("<< /Type /Catalog /Pages 2 0 R >>");
  objects.emplace_back("<< /Type /Pages /Count " + std::to_string(pages_.size()) + " /Kids [" +
                       kids + "] >>");
  objects.emplace_back("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  objects.emplace_back("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>");
  objects.emplace_back("<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>");
  objects.insert(objects.end(), dynamic_objects.begin(), dynamic_objects.end());
  const std::size_t info_object = objects.size() + 1;
  objects.push_back("<< /Title (" + escape(options_.title) + ") /Author (" +
                    escape(options_.author) + ") /Subject (" + escape(options_.subject) +
                    ") /Creator (" + escape(options_.creator) + ") /Producer (UIIICRDE VerumSeal) >>");

  std::string pdf;
  pdf.reserve(4096);
  pdf += "%PDF-1.7\n%\xE2\xE3\xCF\xD3\n";
  std::vector<std::size_t> offsets;
  offsets.reserve(objects.size());
  for (std::size_t i = 0; i < objects.size(); ++i) {
    offsets.push_back(pdf.size());
    pdf += std::to_string(i + 1) + " 0 obj\n" + objects[i] + "\nendobj\n";
  }
  const std::size_t xref_offset = pdf.size();
  pdf += "xref\n0 " + std::to_string(objects.size() + 1) + "\n";
  pdf += "0000000000 65535 f \n";
  for (const std::size_t offset : offsets) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%010zu 00000 n \n", offset);
    pdf += buffer;
  }
  pdf += "trailer\n<< /Size " + std::to_string(objects.size() + 1) + " /Root 1 0 R /Info " +
         std::to_string(info_object) + " 0 R >>\nstartxref\n" + std::to_string(xref_offset) +
         "\n%%EOF\n";
  return pdf;
}

}  // namespace uiiicrde::legal
