# Documentation index

Read in this order the first time; jump straight to the table afterwards.

1. [CAPABILITIES](CAPABILITIES.md) — what the workstation does, in plain words, including what it refuses.
2. [COVERAGE](COVERAGE.md) — the public OSINT collections mapped section by section: built, provider, refused, or left on the web.
3. [PROVIDERS](PROVIDERS.md) — every outside source with its key name and cost (generated from the code).
4. [MODULES](MODULES.md) — all 105 legacy modules and the algorithm behind each one.

| Page | Audience | Generated? |
|---|---|---|
| [ARCHITECTURE](ARCHITECTURE.md) | engineers | no |
| [API](API.md) | integrators | no |
| [BUILD](BUILD.md) | anyone compiling | no |
| [CAPABILITIES](CAPABILITIES.md) | analysts, reviewers, legal | no |
| [COVERAGE](COVERAGE.md) | analysts deciding whether a source is covered | no |
| [LAB_TOOLS](LAB_TOOLS.md) | analysts with exiftool/ffmpeg/tesseract installed | yes — `uiiicrde_catalogue tools` |
| [MODULES](MODULES.md) | analysts and auditors | no |
| [OSINT_SOURCES](OSINT_SOURCES.md) | auditors checking method provenance | no |
| [PROVIDERS](PROVIDERS.md) | whoever holds the budget | yes — `uiiicrde_catalogue providers` |

## Regenerating the generated pages

```bash
cmake --build build/linux-cli --target uiiicrde_catalogue
./build/linux-cli/uiiicrde_catalogue providers > docs/PROVIDERS.md
./build/linux-cli/uiiicrde_catalogue tools     > docs/LAB_TOOLS.md
```

The catalogue is compiled from the same table the running engine uses, so the documentation
cannot describe a capability the binary does not have.
