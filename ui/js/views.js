/* UIIICRDE v4.1 — view layer. Renders panels from Store; actions live in App. */
(function (global) {
  "use strict";

  const Store = global.UIIICRDE.Store;

  const TIERS = {
    DIRECT_OBSERVATION: { key: "direct", label: "Direct" },
    EXTERNAL_RECORD: { key: "external", label: "External" },
    MODEL_HYPOTHESIS: { key: "hypothesis", label: "Hypothesis" }
  };

  const TOOL_LABELS = {
    list_modules: "Reviewed workbench",
    run_module: "Ran analysis",
    list_evidence: "Read case index",
    read_evidence: "Read evidence",
    terminal: "Isolated terminal",
    web_fetch: "Retrieved a public page",
    osint_lookup: "Public-source pivot",
    seal_dossier: "Sealed dossier",
    finish: "Completed"
  };

  function esc(value) {
    return String(value === undefined || value === null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(bytes) {
    const value = Number(bytes) || 0;
    if (value >= 1048576) return (value / 1048576).toFixed(value >= 10485760 ? 0 : 1) + " MiB";
    if (value >= 1024) return (value / 1024).toFixed(1) + " KiB";
    return value + " B";
  }

  function timeOf(at) {
    if (!at) return "";
    try { return new Date(at).toISOString().slice(11, 16) + " UTC"; }
    catch (_) { return ""; }
  }

  function shortHash(hash) {
    if (!hash) return "—";
    return hash.slice(0, 10) + "…" + hash.slice(-4);
  }

  function hostOf(url) {
    if (!url) return "";
    try { return new URL(url).host.replace(/^www\./, ""); }
    catch (_) { return String(url).slice(0, 60); }
  }

  function tierOf(finding) {
    return TIERS[finding.tier] || TIERS.MODEL_HYPOTHESIS;
  }

  function fileKind(record) {
    const name = (record.original_name || record.name || "").toLowerCase();
    const media = record.media_type || "";
    if (name.endsWith(".pdf") || media === "application/pdf") return "PDF";
    if (media.startsWith("image/") || /\.(png|jpe?g|webp|gif|bmp)$/.test(name)) return "IMG";
    if (media.startsWith("audio/")) return "AUD";
    if (name.endsWith(".eml")) return "EML";
    if (name.endsWith(".csv")) return "CSV";
    if (media.startsWith("text/") || /\.(txt|md|log|json)$/.test(name)) return "TXT";
    return "BIN";
  }

  function findingInner(finding) {
    const tier = tierOf(finding);
    const source = finding.source && finding.source.url ? finding.source.url : "";
    return '<div class="finding-head"><span class="pill tier tier-' + tier.key + '">' + tier.label +
      '</span><span class="finding-title">' + esc(finding.title || "Finding") + "</span></div>" +
      '<div class="finding-value">' + esc(finding.value || "") + "</div>" +
      (source ? '<div class="finding-src"><a href="' + esc(source) + '" target="_blank" rel="noopener noreferrer">' +
        esc(hostOf(source)) + "</a></div>" : "");
  }

  function findingHtml(finding) {
    return '<div class="finding">' + findingInner(finding) + "</div>";
  }

  function findingsHtml(findings) {
    if (!findings || !findings.length) return "";
    const visible = findings.slice(0, 5).map(findingHtml).join("");
    const hidden = findings.slice(5).map((finding) =>
      '<div class="finding" data-extra hidden>' + findingInner(finding) + "</div>").join("");
    const more = findings.length > 5
      ? '<button type="button" class="findings-more" data-more>' + (findings.length - 5) + " more findings</button>"
      : "";
    return '<div class="findings"><div class="findings-head"><span>' + findings.length +
      " findings</span><span>provenance preserved</span></div>" + visible + hidden + more + "</div>";
  }

  function traceHtml(steps) {
    if (!steps || !steps.length) return "";
    const rows = steps.map((step) => {
      const ok = step.ok !== false;
      const label = TOOL_LABELS[step.tool] || "Analysis step";
      return '<div class="trace-step"><span class="trace-dot" data-ok="' + ok + '"></span>' +
        '<span class="trace-tool">' + esc(label) + "</span>" +
        '<span class="trace-ms">' + esc(step.duration_ms || 0) + " ms</span>" +
        '<span class="trace-note">' + esc(step.summary || "") + "</span></div>";
    }).join("");
    return '<details class="trace"><summary>How this was produced · ' + steps.length +
      ' steps</summary><div class="trace-steps">' + rows + "</div></details>";
  }

  function messageHtml(message) {
    if (message.role === "user") {
      const attachments = (message.attachments || []).map((file) =>
        '<span class="attachment"><span>' + esc(file.name) + "</span><em>" +
        esc(file.size ? formatBytes(file.size) : "") + "</em></span>").join("");
      return '<div class="message message-user"><div class="user-bubble">' + esc(message.text) +
        (attachments ? '<div class="user-attachments">' + attachments + "</div>" : "") +
        "</div></div>";
    }

    const pending = message.pending;
    const error = message.error
      ? '<div class="notice notice-danger" style="margin-top:12px">' + esc(message.error) +
        '<button class="btn btn-sm" data-action="open-settings" style="margin-left:auto">Settings</button></div>'
      : "";
    const body = pending
      ? '<div class="typing" aria-label="Working"><span></span><span></span><span></span></div>'
      : (message.text || "").split(/\n{2,}/).filter(Boolean)
          .map((paragraph) => "<p>" + esc(paragraph) + "</p>").join("");

    const meta = message.meta || {};
    const footBits = [];
    if (!pending && message.text) footBits.push("Narrative kept as hypothesis");
    if (meta.evidence !== undefined) footBits.push(meta.evidence + " evidence reviewed");
    if (meta.steps) footBits.push(meta.steps + " steps");
    if (meta.ms) footBits.push((meta.ms / 1000).toFixed(1) + " s");
    if (meta.warnings && meta.warnings.length) footBits.push(meta.warnings.length + " notice" + (meta.warnings.length === 1 ? "" : "s"));

    return '<div class="message message-assistant"><div class="answer-mark">U</div><div class="answer">' +
      '<div class="answer-head"><strong>Investigator</strong><time>' + esc(timeOf(message.at)) + "</time></div>" +
      '<div class="answer-body">' + body + "</div>" +
      findingsHtml(message.findings || []) +
      traceHtml(message.steps || []) +
      error +
      (footBits.length ? '<div class="answer-foot"><span>' + esc(footBits.join(" · ")) + "</span></div>" : "") +
      "</div></div>";
  }

  function introHtml() {
    const record = Store.activeCase;
    const evidence = Store.state.evidence.length;
    const findings = Store.state.findings.length;
    const mods = Store.state.modules || [];
    const totalMods = mods.length || 105;
    const funcMods = (Store.state.moduleCounts && Store.state.moduleCounts.functional) || 74;
    const lockedMods = (Store.state.moduleCounts && Store.state.moduleCounts.locked) || 8;
    const eyebrow = record
      ? esc(record.classification || "UNCLASSIFIED") + " · " + esc(record.id) + " · " +
        (Store.state.chainValid ? "CUSTODY CHAIN VALID" : "LEDGER READY")
      : "OBSIDIAN LABS · UIIICRDE v4.4.0";
    const title = record ? esc(record.title) : "Forensic Intelligence Command";
    const sub = record
      ? esc(record.summary || "Drop evidence, trigger any of the 105 native C++20 modules, or issue an investigative query. Every finding is provenance-tagged locally.")
      : "Open a case to seal evidence with dual SHA-256 + BLAKE3 hashing and run deterministic local intelligence modules.";
    const phases = [
      ["reasoning", "Reasoning"],
      ["searching", "Searching"],
      ["researching", "Researching"],
      ["correlating", "Correlating"],
      ["solving", "Solving"],
      ["resolving", "Resolving"],
      ["thinking", "Thinking"],
      ["done", "Standby"]
    ];
    return '<div class="cmd-home">' +
      '<div class="cmd-hero">' +
        '<div class="cmd-hero-left">' +
          '<div>' +
            '<span class="cmd-eyebrow"><span class="dot"></span>' + eyebrow + '</span>' +
            '<h1 style="margin-top:8px">' + title + '</h1>' +
            '<p style="margin-top:8px">' + sub + '</p>' +
          '</div>' +
          '<div class="cmd-phase-bar">' +
            '<div id="cmd-thinking-pill"></div>' +
            '<div class="phase-chip-group">' +
              phases.map(([key, label]) =>
                '<button type="button" class="phase-chip" data-phase="' + key + '"' +
                (key === "reasoning" ? ' data-active="true"' : "") + '>' + label + '</button>'
              ).join("") +
            '</div>' +
          '</div>' +
        '</div>' +
        '<div class="cmd-hero-right">' +
          '<canvas id="cmd-ascii-canvas" aria-hidden="true"></canvas>' +
          '<div class="cmd-ascii-caption"><strong>ASCII TELEMETRY</strong><span>C++20 · ' + totalMods + ' MODULES</span></div>' +
        '</div>' +
      '</div>' +
      '<div class="bento-stats">' +
        '<div class="stat-card"><div class="stat-ico"><svg viewBox="0 0 24 24"><rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><rect x="14" y="14" width="6" height="6" rx="1"/></svg></div>' +
          '<div class="stat-body"><span>Native Modules</span><strong>' + totalMods + ' · ' + funcMods + ' Live</strong></div></div>' +
        '<div class="stat-card"><div class="stat-ico"><svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/></svg></div>' +
          '<div class="stat-body"><span>Evidence Sealed</span><strong>' + evidence + ' Objects</strong></div></div>' +
        '<div class="stat-card"><div class="stat-ico warn"><svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><polyline points="14 2 14 8 20 8"/></svg></div>' +
          '<div class="stat-body"><span>Verified Findings</span><strong>' + findings + ' Records</strong></div></div>' +
        '<div class="stat-card"><div class="stat-ico lock"><svg viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg></div>' +
          '<div class="stat-body"><span>Governance Lock</span><strong>' + lockedMods + ' · HTTP 423</strong></div></div>' +
      '</div>' +
      '<div class="quick-ops">' +
        '<button type="button" class="op-btn" data-run-mod="81"><div class="op-btn-top"><svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><polyline points="14 2 14 8 20 8"/></svg><code>MOD-81</code></div><strong>CASE/UCO Export</strong><span>Serialize active case to JSON-LD ontology</span></button>' +
        '<button type="button" class="op-btn" data-run-mod="83"><div class="op-btn-top"><svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/></svg><code>MOD-83</code></div><strong>NIST CFTT Self-Check</strong><span>Validate crypto & decoder test vectors</span></button>' +
        '<button type="button" class="op-btn" data-view="modules"><div class="op-btn-top"><svg viewBox="0 0 24 24"><rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><rect x="14" y="14" width="6" height="6" rx="1"/></svg><code>105 MODS</code></div><strong>Module Command Center</strong><span>Search, filter, and run all 105 C++20 modules</span></button>' +
        '<button type="button" class="op-btn" data-view="map"><div class="op-btn-top"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/></svg><code>GEOOSINT</code></div><strong>3D Geospatial Plotter</strong><span>Cross-reference coordinates across 10 archives</span></button>' +
      '</div>' +
    '</div>';
  }

  function localProviders(latitude, longitude) {
    const lat = Number(latitude).toFixed(5);
    const lon = Number(longitude).toFixed(5);
    return [
      { name: "Google Maps · satellite", kind: "satellite", url: "https://www.google.com/maps/@" + lat + "," + lon + ",18z/data=!3m1!1e3" },
      { name: "Google Maps · street view", kind: "street", url: "https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=" + lat + "," + lon },
      { name: "Google Earth · historical", kind: "history", url: "https://earth.google.com/web/@" + lat + "," + lon + ",0a,1200d,35y,0h,0t,0r" },
      { name: "OpenStreetMap", kind: "map", url: "https://www.openstreetmap.org/#map=18/" + lat + "/" + lon },
      { name: "Esri World Imagery", kind: "satellite", url: "https://www.arcgis.com/home/webmap/viewer.html?center=" + lon + "," + lat + "&level=17" },
      { name: "Bing · aerial", kind: "satellite", url: "https://www.bing.com/maps?cp=" + lat + "~" + lon + "&lvl=18&style=a" },
      { name: "Yandex · satellite", kind: "satellite", url: "https://yandex.com/maps/?ll=" + lon + "%2C" + lat + "&z=18&l=sat" },
      { name: "Sentinel Hub EO Browser", kind: "satellite", url: "https://apps.sentinel-hub.com/eo-browser/?lat=" + lat + "&lng=" + lon + "&zoom=16" },
      { name: "NASA Worldview", kind: "satellite", url: "https://worldview.earthdata.nasa.gov/?v=" + lon + "," + lat },
      { name: "Copernicus Browser", kind: "satellite", url: "https://browser.dataspace.copernicus.eu/?zoom=16&lat=" + lat + "&lng=" + lon }
    ];
  }

  function caseCoordinate() {
    for (const finding of Store.state.findings || []) {
      const data = finding.data || finding;
      if (typeof data.latitude === "number" && typeof data.longitude === "number") {
        return Number(data.latitude).toFixed(5) + ", " + Number(data.longitude).toFixed(5);
      }
    }
    return "";
  }

  const Views = {
    workspace: {
      render() {
        const record = Store.activeCase;
        const thread = Store.loadThread(Store.state.activeCaseId);
        const configured = Store.state.gateway && Store.state.gateway.configured;
        const note = Store.state.allowExternal
          ? (configured ? "Live retrieval is on · public sources are cited" : "Retrieval is on but no gateway credential is configured")
          : "Local analysis · nothing leaves this machine";
        return '<section class="chat' + (thread.length ? "" : " chat-empty") + '">' +
          '<div class="chat-scroll" id="chat-scroll"><div class="chat-inner">' +
            (thread.length ? "" : introHtml()) +
            '<div class="messages" id="messages">' + thread.map(messageHtml).join("") + "</div>" +
          "</div></div>" +
          '<div class="composer-wrap">' +
            '<form class="composer" id="composer">' +
              '<div class="attachments" id="attachments" hidden></div>' +
              '<textarea id="composer-input" class="composer-input" rows="1" aria-label="Message" ' +
                'placeholder="' + (record ? "Ask about this case, paste text, or drop a PDF…" : "Describe the case, or drop the first file…") + '"></textarea>' +
              '<div class="composer-row">' +
                '<button type="button" class="attach-btn" id="attach" title="Attach evidence" aria-label="Attach evidence">' +
                  '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg></button>' +
                '<span class="composer-hint" id="composer-hint">' +
                  (record ? Store.state.evidence.length + " evidence · files hashed on ingest" : "A case opens with your first message") +
                "</span>" +
                '<button type="submit" class="send-btn" id="send" aria-label="Send">' +
                  '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 19V5M6 11l6-6 6 6"/></svg></button>' +
              "</div>" +
            "</form>" +
            '<p class="composer-note">' + esc(note) + ' · <button type="button" data-view="settings">Settings</button></p>' +
          "</div></section>";
      },

      bind(host) {
        const App = global.UIIICRDE.App;
        const form = host.querySelector("#composer");
        const input = host.querySelector("#composer-input");
        if (form && input) {
          form.addEventListener("submit", (event) => {
            event.preventDefault();
            App.sendComposer();
          });
          input.addEventListener("input", () => App.resizeComposer());
          input.addEventListener("keydown", (event) => {
            if (event.key === "Enter" && !event.shiftKey) {
              event.preventDefault();
              App.sendComposer();
            }
          });
        }
        host.querySelector("#attach")?.addEventListener("click", () => App.pickFiles());
        host.querySelectorAll(".suggestion").forEach((button) => {
          button.addEventListener("click", () => App.sendPrompt(button.dataset.prompt || ""));
        });
        host.querySelectorAll("[data-view]").forEach((button) => {
          button.addEventListener("click", () => App.setView(button.dataset.view));
        });
        const scroll = host.querySelector("#chat-scroll");
        ["dragenter", "dragover"].forEach((type) => scroll.addEventListener(type, (event) => {
          event.preventDefault();
          scroll.dataset.dragging = "true";
        }));
        ["dragleave", "drop"].forEach((type) => scroll.addEventListener(type, (event) => {
          event.preventDefault();
          scroll.dataset.dragging = "false";
        }));
        scroll.addEventListener("drop", (event) => {
          if (event.dataTransfer && event.dataTransfer.files.length) {
            App.queueFiles(Array.from(event.dataTransfer.files));
          }
        });
        host.querySelectorAll("[data-more]").forEach((button) => {
          button.addEventListener("click", () => {
            host.querySelectorAll(".finding[data-extra][hidden]").forEach((node) => { node.hidden = false; });
            button.remove();
          });
        });
        host.querySelectorAll('[data-action="open-settings"]').forEach((button) => {
          button.addEventListener("click", () => App.setView("settings"));
        });
        const pillEl = host.querySelector("#cmd-thinking-pill");
        if (pillEl && global.UIIICRDE.ThinkingPill) {
          const pill = global.UIIICRDE.ThinkingPill.mount(pillEl, { width: 174, height: 48, phase: "reasoning" });
          host.querySelectorAll(".phase-chip").forEach((chip) => {
            chip.addEventListener("click", () => {
              host.querySelectorAll(".phase-chip").forEach((c) => c.removeAttribute("data-active"));
              chip.dataset.active = "true";
              const ph = chip.dataset.phase || "reasoning";
              if (pill) pill.setPhase(ph);
              if (App.setThinkingPhase) App.setThinkingPhase(ph);
            });
          });
        }
        const asciiEl = host.querySelector("#cmd-ascii-canvas");
        if (asciiEl && global.UIIICRDE.AsciiEngine) {
          global.UIIICRDE.AsciiEngine.mount(asciiEl, { cols: 46, rows: 16, fontSize: 9, speed: 1.05 });
        }
        host.querySelectorAll("[data-run-mod]").forEach((btn) => {
          btn.addEventListener("click", () => App.runQuickModule(Number(btn.dataset.runMod)));
        });
        App.renderAttachments();
        App.resizeComposer();
        App.scrollChat(false);
      }
    },

    modules: {
      render() {
        const mods = Store.state.modules || [];
        const counts = Store.state.moduleCounts || { functional: 74, partial: 23, locked: 8 };
        const cards = mods.map((m) => {
          const status = m.status || "FUNCTIONAL";
          const isLocked = status === "LOCKED_GOVERNANCE" || m.locked;
          const pillClass = isLocked ? "pill pill-lock" : (status === "FUNCTIONAL" ? "pill pill-ok" : "pill pill-warn");
          const pillLabel = isLocked ? "HTTP 423 Locked" : (status === "FUNCTIONAL" ? "Functional" : "Partial");
          const cat = m.category || m.discipline || "Intelligence";
          return '<div class="mod-card" data-status="' + esc(status) + '" data-search="' +
            esc((m.id + " " + (m.name || "") + " " + cat + " " + (m.summary || m.description || "")).toLowerCase()) + '">' +
            '<div>' +
              '<div class="mod-head"><span class="mod-id">MOD-' + String(m.id).padStart(2, "0") + '</span>' +
                '<span class="' + pillClass + '">' + pillLabel + '</span></div>' +
              '<h4>' + esc(m.name || ("Module " + m.id)) + '</h4>' +
              '<p class="mod-desc">' + esc(m.summary || m.description || m.purpose || (cat + " · native C++20 deterministic analyzer.")) + '</p>' +
            '</div>' +
            '<div class="mod-foot"><span class="mod-cat">' + esc(cat) + '</span>' +
              (isLocked
                ? '<button type="button" class="btn btn-sm" disabled>Locked · 423</button>'
                : '<button type="button" class="btn btn-sm btn-primary" data-exec-mod="' + m.id + '">Run module</button>') +
            '</div></div>';
        }).join("");
        return panelHead("Module Command Center",
            "All " + (mods.length || 105) + " native C++20 intelligence modules — deterministic local execution with HTTP 423 governance enforcement.",
            '<span class="pill pill-ok">' + (counts.functional || 74) + ' Functional</span>' +
            '<span class="pill pill-warn">' + (counts.partial || 23) + ' Partial</span>' +
            '<span class="pill pill-lock">' + (counts.locked || 8) + ' Locked · 423</span>') +
          '<div class="mod-toolbar">' +
            '<div class="mod-search">' +
              '<svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6.5"/><path d="m16 16 4 4"/></svg>' +
              '<input id="mod-search-input" type="text" placeholder="Filter by module ID, name, or discipline (e.g. GeoOSINT, EXIF, STIX, 83)..." />' +
            '</div>' +
            '<div class="segmented" id="mod-filter">' +
              '<button type="button" class="seg-btn" data-mfilter="all" data-active="true">All (' + (mods.length || 105) + ')</button>' +
              '<button type="button" class="seg-btn" data-mfilter="FUNCTIONAL">Functional</button>' +
              '<button type="button" class="seg-btn" data-mfilter="PARTIAL">Partial</button>' +
              '<button type="button" class="seg-btn" data-mfilter="LOCKED_GOVERNANCE">Locked 423</button>' +
            '</div>' +
          '</div>' +
          '<div class="mod-grid" id="mod-grid">' + (cards || '<div class="empty"><p>No modules loaded.</p></div>') + '</div></section>';
      },

      bind(host) {
        const App = global.UIIICRDE.App;
        let activeFilter = "all";
        const searchInput = host.querySelector("#mod-search-input");
        const applyFilter = () => {
          const q = (searchInput && searchInput.value || "").trim().toLowerCase();
          host.querySelectorAll(".mod-card").forEach((card) => {
            const matchStatus = activeFilter === "all" || card.dataset.status === activeFilter;
            const matchText = !q || (card.dataset.search || "").includes(q);
            card.hidden = !(matchStatus && matchText);
          });
        };
        searchInput?.addEventListener("input", applyFilter);
        host.querySelectorAll("[data-mfilter]").forEach((btn) => {
          btn.addEventListener("click", () => {
            host.querySelectorAll("[data-mfilter]").forEach((b) => b.removeAttribute("data-active"));
            btn.dataset.active = "true";
            activeFilter = btn.dataset.mfilter;
            applyFilter();
          });
        });
        host.querySelectorAll("[data-exec-mod]").forEach((btn) => {
          btn.addEventListener("click", () => App.runQuickModule(Number(btn.dataset.execMod)));
        });
      }
    },

    evidence: {
      render() {
        const record = Store.activeCase;
        const evidence = Store.state.evidence || [];
        const custody = Store.state.custody || [];
        if (!record) return panelHead("Evidence", "Open a case to attach evidence.") +
          '<div class="empty"><div class="empty-mark">◇</div><p>No active case.</p>' +
          '<button class="btn btn-primary btn-sm" data-action="new-case">Open a case</button></div></section>';

        const rows = evidence.length ? evidence.map((item) =>
          '<button type="button" class="evidence-row" data-evidence="' + esc(item.id) + '">' +
            '<span class="evidence-icon">' + fileKind(item) + "</span>" +
            '<span class="evidence-name">' + esc(item.original_name || item.name) + "</span>" +
            '<span class="evidence-meta">' + formatBytes(item.byte_size) + " · sha256 " + shortHash(item.sha256) + "</span>" +
            '<span class="pill ' + (item.duplicate ? "pill-warn" : "pill-ok") + '">' + (item.duplicate ? "duplicate" : "chained") + "</span>" +
          "</button>").join("") : "";

        const events = custody.length ? custody.map((event) => {
          const detail = String(event.detail || event.note || event.notes || "");
          const when = event.recorded_utc || event.occurred_utc || event.created_utc || "";
          const shaMatch = detail.match(/sha256=([0-9a-f]+)/i);
          const blakeMatch = detail.match(/blake3=([0-9a-f]+)/i);
          const cleanDetail = detail
            .replace(/sha256=[0-9a-f]+/gi, "")
            .replace(/blake3=[0-9a-f]+/gi, "")
            .replace(/\s+/g, " ")
            .trim();
          const chips = [];
          if (shaMatch) chips.push('<span class="hash-chip" title="' + esc(shaMatch[1]) + '"><b>SHA-256</b><code>' + esc(shortHash(shaMatch[1])) + '</code></span>');
          if (blakeMatch) chips.push('<span class="hash-chip" title="' + esc(blakeMatch[1]) + '"><b>BLAKE3</b><code>' + esc(shortHash(blakeMatch[1])) + '</code></span>');
          return '<div class="timeline-item"><span class="timeline-dot" data-ok="true"></span>' +
            '<div class="timeline-title">' + esc(event.event_type || event.action || "Event") + "</div>" +
            '<div class="timeline-meta">' + esc(event.actor || "system") + " · " + esc(when) + "</div>" +
            (cleanDetail ? '<div class="timeline-meta">' + esc(cleanDetail) + "</div>" : "") +
            (chips.length ? '<div class="hash-chips">' + chips.join("") + "</div>" : "") +
            "</div>";
        }).join("") : "";

        return panelHead("Evidence",
            "Every object is hashed with SHA-256 and BLAKE3, then chained into local custody.",
            '<button class="btn btn-primary" data-action="pick-files">Add evidence</button>') +
          '<div class="dropzone" id="evidence-drop"><strong>Drop case files here</strong>' +
            "<span>PDF · images · text · CSV · EML — up to 128 MiB per object</span></div>" +
          '<div class="split" style="margin-top:16px">' +
            '<div class="card"><div class="card-head"><h3>Case objects · ' + evidence.length + "</h3>" +
              '<span class="pill">' + (Store.state.chainValid ? "chain valid" : "chain unchecked") + "</span></div>" +
              '<div class="card-body">' + (rows
                ? '<div class="evidence-list">' + rows + "</div>"
                : '<div class="empty"><div class="empty-mark">◇</div><p>No evidence yet. Add the first object.</p></div>') +
              "</div></div>" +
            '<div class="card"><div class="card-head"><h3>Custody chain</h3>' +
              '<span class="pill ' + (Store.state.hasValidReview ? "pill-ok" : "pill-warn") + '">' +
              (Store.state.hasValidReview ? "signed off" : "review open") + "</span></div>" +
              '<div class="card-body">' + (events
                ? '<div class="timeline">' + events + "</div>"
                : '<div class="empty"><div class="empty-mark">↳</div><p>Custody events appear as the case progresses.</p></div>') +
              "</div></div>" +
          "</div></section>";
      },

      bind(host) {
        const App = global.UIIICRDE.App;
        host.querySelector('[data-action="pick-files"]')?.addEventListener("click", () => App.pickFiles());
        host.querySelector('[data-action="new-case"]')?.addEventListener("click", () => App.newCaseModal());
        const drop = host.querySelector("#evidence-drop");
        if (drop) {
          drop.addEventListener("click", () => App.pickFiles());
          ["dragenter", "dragover"].forEach((type) => drop.addEventListener(type, (event) => {
            event.preventDefault();
            drop.dataset.active = "true";
          }));
          ["dragleave", "drop"].forEach((type) => drop.addEventListener(type, (event) => {
            event.preventDefault();
            drop.dataset.active = "false";
          }));
          drop.addEventListener("drop", (event) => {
            if (event.dataTransfer && event.dataTransfer.files.length) {
              App.uploadFiles(Array.from(event.dataTransfer.files));
            }
          });
        }
        host.querySelectorAll("[data-evidence]").forEach((row) => {
          row.addEventListener("click", () => {
            const id = Number(row.dataset.evidence);
            App.inspectEvidence(id);
          });
        });
      }
    },

    map: {
      render() {
        const coordinate = caseCoordinate() || "48.85837, 2.29448";
        const activeCoord = Store.state.geoQuery || coordinate;
        const providers = Store.state.geoProviders.length
          ? Store.state.geoProviders
          : (activeCoord ? localProviders(...activeCoord.split(",").map(Number)) : []);
        const frames = Store.state.geoFrames || [];
        const providerCards = providers.map((provider) =>
          '<a class="provider" href="' + esc(provider.url) + '" target="_blank" rel="noopener noreferrer">' +
            "<strong>" + esc(provider.name) + "</strong><span>" + esc(provider.kind || "") + "</span></a>").join("");
        const frameCards = frames.length ? frames.map((frame) =>
          '<figure class="frame"><img alt="Satellite frame ' + esc(frame.provider) + " " + esc(frame.date) +
            '" src="data:' + (String(frame.image_base64).startsWith("iVBOR") ? "image/png" : "image/jpeg") +
            ";base64," + frame.image_base64 + '" />' +
            "<figcaption>" + esc(frame.provider) + "<span>" + esc(frame.date) + " · sha256 " +
            shortHash(frame.sha256) + "</span></figcaption></figure>").join("")
          : (Store.state.allowExternal
            ? '<div class="frame-tip">No dated frames were returned for this point. Provider links above open the same coordinate in each archive.</div>'
            : '<div class="frame-tip">Live retrieval is off, so dated satellite frames were not fetched. Enable it in Settings, or open a provider above to compare the point in your browser.</div>');

        return panelHead("Geospatial",
            "Compare the same point across Google, OpenStreetMap, Esri, Sentinel and NASA — including dated imagery.",
            '<span class="pill ' + (Store.state.allowExternal ? "pill-warn" : "pill-ok") + '">' +
              (Store.state.allowExternal ? "retrieval on" : "provider links only") + "</span>") +
          '<div class="geo-hero">' +
            '<div class="geo-globe-box">' +
              '<canvas id="geo-globe" aria-label="Interactive 3D Obsidian Globe"></canvas>' +
              '<span class="geo-globe-hint">Drag globe to inspect · Active pin locked</span>' +
            '</div>' +
            '<div class="geo-controls">' +
              '<form class="geo-form" id="geo-form" style="margin:0">' +
                '<input id="geo-input" value="' + esc(activeCoord) +
                  '" placeholder="latitude, longitude — e.g. 48.85837, 2.29448" aria-label="Coordinates" />' +
                '<button class="btn btn-primary" type="submit">Cross-reference</button>' +
              '</form>' +
              '<div class="geo-presets">' +
                '<button type="button" class="geo-preset" data-coord="51.92250, 4.47917">Port of Rotterdam</button>' +
                '<button type="button" class="geo-preset" data-coord="1.26440, 103.82200">Singapore Strait</button>' +
                '<button type="button" class="geo-preset" data-coord="48.85837, 2.29448">Paris · Reference</button>' +
                '<button type="button" class="geo-preset" data-coord="50.11092, 8.68213">Frankfurt Hub</button>' +
              '</div>' +
              '<p class="tiny muted">Cross-references 10 public satellite, street-level, and historical Earth observation archives with zero telemetry.</p>' +
            '</div>' +
          '</div>' +
          (Store.state.geoNotice ? '<div class="notice notice-warn" style="margin-bottom:16px">' +
            esc(Store.state.geoNotice) + "</div>" : "") +
          '<div class="settings-section" style="padding-top:0"><div class="section-title">Imagery and maps</div>' +
            (providerCards ? '<div class="provider-grid">' + providerCards + "</div>"
              : '<div class="empty"><div class="empty-mark">◎</div><p>Enter a coordinate or extract one from the case to build the provider set.</p></div>') +
          "</div>" +
          '<div class="settings-section"><div class="section-title">Dated satellite comparison</div>' +
            '<div class="frame-grid">' + frameCards + "</div>" +
            '<p class="tiny muted" style="margin-top:12px">Frames are public, dated satellite products — not live surveillance. Cloud cover and revisit gaps can differ between dates without ground change.</p>' +
          "</div></section>";
      },

      bind(host) {
        const App = global.UIIICRDE.App;
        const input = host.querySelector("#geo-input");
        const parts = (input && input.value || "48.85837, 2.29448").split(",").map(Number);
        const globeEl = host.querySelector("#geo-globe");
        let globe = null;
        if (globeEl && global.UIIICRDE.GlobeCanvas) {
          globe = global.UIIICRDE.GlobeCanvas.mount(globeEl, {
            lat: Number.isFinite(parts[0]) ? parts[0] : 48.85837,
            lon: Number.isFinite(parts[1]) ? parts[1] : 2.29448
          });
        }
        host.querySelector("#geo-form")?.addEventListener("submit", (event) => {
          event.preventDefault();
          App.runGeo(input.value);
        });
        host.querySelectorAll(".geo-preset").forEach((btn) => {
          btn.addEventListener("click", () => {
            const c = btn.dataset.coord || "";
            if (input) input.value = c;
            const [la, lo] = c.split(",").map(Number);
            if (globe && Number.isFinite(la) && Number.isFinite(lo)) globe.focus(la, lo);
            App.runGeo(c);
          });
        });
      }
    },

    report: {
      render() {
        const seen = new Set();
        const findings = (Store.state.findings || []).filter((finding) => {
          const key = (finding.title || finding.key || "") + "|" + (finding.value || "");
          if (seen.has(key)) return false;
          seen.add(key);
          return true;
        });
        const record = Store.activeCase;
        if (!record) return panelHead("Report", "Open a case to build a report.") +
          '<div class="empty"><div class="empty-mark">◇</div><p>No active case.</p></div></section>';

        const rows = findings.map((finding) => {
          const tier = tierOf(finding);
          const source = finding.source_url || (finding.source && finding.source.url) || "";
          return '<div class="report-row" data-tier="' + tier.key + '">' +
            '<div class="report-head"><span class="pill tier tier-' + tier.key + '">' + tier.label +
            '</span><strong>' + esc(finding.title || finding.key || "Finding") + "</strong></div>" +
            "<p>" + esc(finding.value || "") + "</p>" +
            (source ? '<a href="' + esc(source) + '" target="_blank" rel="noopener noreferrer">' +
              esc(hostOf(source)) + "</a>" : "") +
            "</div>";
        }).join("");

        return panelHead("Report",
            "Provenance-tagged findings for this case, ready to seal as a court-style dossier.",
            '<button class="btn" data-action="sign-review">Sign review</button>' +
            '<button class="btn btn-primary" data-action="dossier">Seal dossier</button>') +
          '<div class="card card-pad" style="display:flex;gap:28px;flex-wrap:wrap;align-items:center;justify-content:space-between">' +
            '<div><span class="section-title" style="margin:0">Case posture</span>' +
              '<div class="small" style="margin-top:4px">' + esc(record.title) + "</div></div>" +
            '<div class="kv" style="grid-template-columns:auto auto;gap:4px 14px">' +
              "<dt>Evidence</dt><dd>" + Store.state.evidence.length + "</dd>" +
              "<dt>Custody</dt><dd>" + (Store.state.chainValid ? "chain valid" : "unchecked") + "</dd>" +
              "<dt>Review</dt><dd>" + (Store.state.hasValidReview ? "signed off" : "open") + "</dd>" +
              "<dt>Findings</dt><dd>" + findings.length + "</dd></div>" +
          "</div>" +
          '<div style="display:flex;align-items:center;justify-content:space-between;margin:22px 0 12px">' +
            '<span class="section-title" style="margin:0">Findings</span>' +
            '<div class="segmented" id="report-filter">' +
              '<button type="button" class="seg-btn" data-filter="all" data-active="true">All</button>' +
              '<button type="button" class="seg-btn" data-filter="direct">Direct</button>' +
              '<button type="button" class="seg-btn" data-filter="external">External</button>' +
              '<button type="button" class="seg-btn" data-filter="hypothesis">Hypothesis</button>' +
            "</div></div>" +
          (rows ? '<div class="report-list">' + rows + "</div>"
            : '<div class="empty"><div class="empty-mark">◇</div><p>No findings yet. Ask the investigator to review the evidence.</p></div>') +
          '<p class="tiny muted" style="margin-top:18px">Model narratives are hypotheses. Direct observations come from deterministic local analysis; external records carry a source URL and retrieval time.</p></section>';
      },

      bind(host) {
        const App = global.UIIICRDE.App;
        host.querySelector('[data-action="dossier"]')?.addEventListener("click", () => App.exportDossier());
        host.querySelector('[data-action="sign-review"]')?.addEventListener("click", () => App.reviewModal());
        host.querySelectorAll("[data-filter]").forEach((button) => {
          button.addEventListener("click", () => {
            host.querySelectorAll("[data-filter]").forEach((other) => other.removeAttribute("data-active"));
            button.dataset.active = "true";
            const filter = button.dataset.filter;
            host.querySelectorAll(".report-row").forEach((row) => {
              row.hidden = filter !== "all" && row.dataset.tier !== filter;
            });
          });
        });
      }
    },

    settings: {
      render() {
        const gateway = Store.state.gateway || {};
        const health = Store.state.health || {};
        const configured = Boolean(gateway.configured);
        return '<section class="settings">' +
          '<div class="view-head"><div><h1>Settings</h1>' +
            "<p>Connection, retrieval and workspace posture. Credentials are sealed in the local vault and never shown again.</p></div></div>" +

          '<div class="settings-section"><div class="section-title">Analysis gateway</div>' +
            '<div class="settings-row"><div class="settings-row-text"><strong>Credential</strong>' +
              "<p>Stored with " + esc(gateway.credential_storage || "local encryption") +
              ". The value is never returned to this interface.</p></div>" +
              '<div class="settings-row-control"><span class="credential-state" data-configured="' + configured + '">' +
                '<span class="dot"></span>' + (configured ? "Connected" : "Not configured") + "</span>" +
                '<button class="btn btn-sm" data-action="credential">' + (configured ? "Replace" : "Add credential") + "</button>" +
                (configured ? '<button class="btn btn-sm btn-ghost" data-action="remove-credential">Remove</button>' : "") +
              "</div></div>" +
            '<div class="settings-row"><div class="settings-row-text"><strong>Endpoint</strong>' +
              "<p>Encrypted HTTPS transport · certificate validated before every request.</p></div>" +
              '<div class="settings-row-control"><button class="btn btn-sm" data-action="test-gateway"' +
                (configured ? "" : " disabled") + ">Test connection</button></div></div>" +
          "</div>" +

          '<div class="settings-section"><div class="section-title">Retrieval</div>' +
            '<div class="settings-row"><div class="settings-row-text"><strong>Live retrieval</strong>' +
              "<p>Allow the investigator to reach public sources — maps, registries, archives and search. Off by default; every external record is cited.</p></div>" +
              '<div class="settings-row-control"><label class="switch"><input type="checkbox" id="toggle-external"' +
                (Store.state.allowExternal ? " checked" : "") + ' /><span class="switch-track"></span></label></div></div>' +
            '<div class="settings-row"><div class="settings-row-text"><strong>Extended reasoning</strong>' +
              "<p>Spend more time correlating weak signals before answering. Slower, usually better on ambiguous cases.</p></div>" +
              '<div class="settings-row-control"><label class="switch"><input type="checkbox" id="toggle-reasoning"' +
                (Store.state.prefs.reasoning ? " checked" : "") + ' /><span class="switch-track"></span></label></div></div>' +
            '<div class="settings-row"><div class="settings-row-text"><strong>Source citations</strong>' +
              "<p>Attach the retrieval URL and UTC timestamp to every external finding.</p></div>" +
              '<div class="settings-row-control"><label class="switch"><input type="checkbox" id="toggle-citations"' +
                (Store.state.prefs.citations ? " checked" : "") + ' /><span class="switch-track"></span></label></div></div>' +
          "</div>" +

          '<div class="settings-section"><div class="section-title">Connections</div>' +
            '<div class="settings-row"><div class="settings-row-text"><strong>Evidence sources</strong>' +
              "<p>Every outside source this workstation can use, what it is for, and the key name it needs. Nothing is contacted until a key is present and live retrieval is on.</p></div>" +
              '<div class="settings-row-control"><button class="btn btn-sm" data-action="load-providers">Check connections</button></div></div>' +
            '<div id="connections-list" class="connections"><p class="tiny muted">Checking connections…</p></div>' +
          "</div>" +

          '<div class="settings-section"><div class="section-title">Workspace</div>' +
            '<div class="settings-row"><div class="settings-row-text"><strong>Evidence integrity</strong>' +
              "<p>SHA-256 + BLAKE3 on ingest, 128 MiB per object, local SQLite ledger with review invalidation.</p></div>" +
              '<div class="settings-row-control"><span class="pill">dual hash</span></div></div>' +
            '<div class="settings-row"><div class="settings-row-text"><strong>Analysis terminal</strong>' +
              "<p>Commands run in a throwaway container with a tmpfs scratch layer and no host disk mount. If no container runtime exists, execution is refused rather than touching this machine.</p></div>" +
              '<div class="settings-row-control"><span class="pill pill-ok">isolated</span></div></div>' +
            '<div class="settings-row"><div class="settings-row-text"><strong>Storage</strong>' +
              "<p>" + esc(health.storage_root || "local workspace") + "</p></div>" +
              '<div class="settings-row-control"><span class="pill pill-mono">' + esc(health.version || "4.4.0") + "</span></div></div>" +
          "</div>" +

          '<div class="settings-section"><div class="section-title">Governance</div>' +
            '<div class="settings-row"><div class="settings-row-text"><strong>Hard-locked capabilities</strong>' +
              "<p>Eight restricted capabilities (modules 17, 22, 35, 43, 46, 101, 102, 103) are compiled as locked and answer HTTP 423 at the request boundary. No flag, prompt, parameter or debug switch unlocks them.</p></div>" +
              '<div class="settings-row-control"><span class="pill pill-mono">HTTP 423</span></div></div>' +
            '<div class="settings-row"><div class="settings-row-text"><strong>Telemetry</strong>' +
              "<p>None. No account, no cloud sync, no usage reporting. Case data stays on this device.</p></div>" +
              '<div class="settings-row-control"><span class="pill pill-ok">off</span></div></div>' +
          "</div>" +

          '<p class="tiny muted" style="margin-top:20px">UIIICRDE ' + esc(health.version || "4.4.0") +
            " · local-first forensic workstation</p>" +
        "</section>";
      },

      bind(host) {
        const App = global.UIIICRDE.App;
        host.querySelector("#toggle-external")?.addEventListener("change", (event) => {
          App.setExternal(event.target.checked);
        });
        host.querySelector("#toggle-reasoning")?.addEventListener("change", (event) => {
          Store.setPref("reasoning", event.target.checked);
        });
        host.querySelector("#toggle-citations")?.addEventListener("change", (event) => {
          Store.setPref("citations", event.target.checked);
        });
        const Bridge = global.UIIICRDE.Bridge;
        const loadProviders = async () => {
          const list = host.querySelector("#connections-list");
          if (!list || !Bridge) return;
          try {
            const payload = await Bridge.providers();
            const providers = (payload && payload.providers) || [];
            if (!providers.length) {
              list.innerHTML = '<p class="tiny muted">No sources are described by this build.</p>';
              return;
            }
            const groups = new Map();
            providers.forEach((provider) => {
              if (!groups.has(provider.category)) groups.set(provider.category, []);
              groups.get(provider.category).push(provider);
            });
            let markup = '<p class="tiny muted">' + providers.filter((item) => item.configured).length +
              " connected · " + providers.length + " described · adapter built for " +
              providers.filter((item) => item.wired).length + "</p>";
            groups.forEach((items, category) => {
              markup += '<div class="connection-group"><div class="connection-category">' + esc(category) +
                "</div>" + items.map((provider) =>
                  '<div class="connection-row">' +
                    '<span class="connection-dot" data-on="' + Boolean(provider.configured) + '"></span>' +
                    '<div class="connection-body"><strong>' + esc(provider.name) + "</strong>" +
                      "<p>" + esc(provider.purpose) + "</p>" +
                      (provider.env_vars && provider.env_vars.length
                        ? '<code>' + provider.env_vars.map(esc).join(", ") + "</code>"
                        : '<span class="tiny muted">no key needed</span>') +
                    "</div>" +
                    '<span class="pill' + (provider.wired ? " pill-ok" : "") + '">' +
                      (provider.wired ? "adapter built" : "link only") + "</span>" +
                  "</div>").join("") + "</div>";
            });
            list.innerHTML = markup;
          } catch (error) {
            list.innerHTML = '<p class="tiny muted">' + esc(error.message || "could not read connections") + "</p>";
          }
        };
        host.querySelector('[data-action="load-providers"]')?.addEventListener("click", loadProviders);
        loadProviders();
        host.querySelector('[data-action="credential"]')?.addEventListener("click", () => App.credentialModal());
        host.querySelector('[data-action="remove-credential"]')?.addEventListener("click", () => App.removeCredentialModal());
        host.querySelector('[data-action="test-gateway"]')?.addEventListener("click", (event) => {
          App.testGateway(event.currentTarget);
        });
      }
    }
  };

  function panelHead(title, subtitle, actions) {
    return '<section class="panel-view"><div class="view-head"><div><h1>' + esc(title) +
      "</h1><p>" + esc(subtitle) + "</p></div>" +
      (actions ? '<div class="view-head-actions">' + actions + "</div>" : "") +
      "</div>";
  }

  global.UIIICRDE = global.UIIICRDE || {};
  global.UIIICRDE.Views = Views;
  global.UIIICRDE.messageHtml = messageHtml;
  global.UIIICRDE.escapeHtml = esc;
  global.UIIICRDE.formatBytes = formatBytes;
  global.UIIICRDE.localProviders = localProviders;
})(window);
