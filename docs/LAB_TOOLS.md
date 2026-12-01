# Laboratory tools

Generated from `src/tools/tool_bridge.cpp` by `uiiicrde_catalogue tools`.

Each tool is run with a fixed argv, with its working directory inside the local
evidence store, a bounded timeout and hashed output. A tool that is not installed is
reported as missing; nothing is simulated. Install any of them with your package
manager to light the row up.

| Tool | Binary | Category | What it adds | Input | Installed here |
|---|---|---|---|---|---|
| ExifTool | `exiftool` | Metadata | Every tag, group and maker note in a file, as JSON. | any | no |
| libmagic file(1) | `file` | Identification | Container and content type from magic bytes, independent of the file name. | any | yes |
| strings(1) | `strings` | Carving | Printable runs of bytes: embedded paths, keys, prompts and error text. | any | yes |
| FFprobe | `ffprobe` | Media | Stream, codec, duration and container facts for audio and video. | any | no |
| ImageMagick identify | `identify` | Imaging | Colour space, depth, density, orientation and profile summary. | image | no |
| Tesseract OCR | `tesseract` | Text | Optical character recognition on a still frame, printed to stdout. | image | no |
| pdftotext | `pdftotext` | Documents | Layout-preserving text extraction from a PDF, including scanned layers. | pdf | no |
| pdfinfo | `pdfinfo` | Documents | Page count, producer, creation and modification timestamps. | pdf | no |
| pdfimages | `pdfimages` | Documents | Lists embedded images with their encodings and sizes. | pdf | no |
| MediaInfo | `mediainfo` | Media | Deep container and track metadata as JSON. | any | no |
| SoX soxi | `soxi` | Audio | Sample rate, channels, bit depth and duration of an audio file. | audio | no |
| SQLite shell | `sqlite3` | Databases | Table inventory of an extracted application database. | database | no |
| unzip | `unzip` | Archives | Archive inventory without extracting anything. | archive | yes |
| 7-Zip | `7z` | Archives | Inventory of 7z, zip, tar and many other containers. | archive | no |
| Rabin2 (radare2) | `rabin2` | Binaries | Binary headers, imports, sections and architecture. | any | no |
| Sleuth Kit fls | `fls` | Disk images | Lists filesystem entries inside a disk image without mounting it. | any | no |
| Binwalk | `binwalk` | Carving | Signatures of embedded files and compressed streams. | any | no |
| OpenSSL x509 | `openssl` | Certificates | Decodes a PEM/DER certificate: subject, issuer, validity, SANs. | any | yes |
