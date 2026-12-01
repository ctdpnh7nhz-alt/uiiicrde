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
    if (message.role === "user") return '<div class="msg"><div class="msg-user">' + esc(message.text || "") + "</div></div>";
    const thinking = message.pending
      ? '<div class="msg-thinking-slot"><div class="inline-thinking-pill" data-phase="' + esc(message.phase || "reasoning") + '" data-label="' + esc(message.phaseLabel || "Reasoning") + '"></div></div>' : "";
    const trace = (message.steps && message.steps.length) ? traceHtml(message.steps) : "";
    const findings = (message.findings && message.findings.length) ? findingsHtml(message.findings) : "";
    const body = message.text ? '<div class="msg-body">' + esc(message.text) + "</div>" : "";
    const pdfCard = message.pdfReady
      ? '<div class="pdf-card"><div class="pdf-card-left"><div class="pdf-card-ico"><svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg></div>' +
        '<div class="pdf-card-info"><strong>' + esc(message.pdfName || "Investigation Dossier.pdf") + '</strong><span>VerumSeal · SHA-256 verified · ready to export</span></div></div>' +
        '<button type="button" class="btn btn-primary btn-sm" data-download-pdf="' + esc(Store.state.activeCaseId) + '">Download PDF</button></div>' : "";
    const err = message.error ? '<div class="notice notice-warn">' + esc(message.error) + "</div>" : "";
    return '<div class="msg"><div class="msg-assistant">' + thinking + trace + body + findings + pdfCard + err + "</div></div>";
  }

  function introHtml() {
    const record = Store.activeCase;
    const evidence = Store.state.evidence.length;
    const title = record ? esc(record.title) : "New investigation";
    const meta = record ? evidence + (evidence === 1 ? " object" : " objects") + " · " + (Store.state.chainValid ? "custody valid" : "custody ready") : "Local-first forensic workstation";
    const chips = [["Verify evidence hashes", "prompt"], ["Scan public cameras near 48.85837, 2.29448", "prompt"], ["Run NIST CFTT self-check", "mod83"], ["Seal dossier PDF", "pdf"]];
    return '<div class="chat-empty-state"><img class="chat-empty-mark" src="/assets/uiiicrde-logo.png" alt="UIIICRDE" /><h1>' + title + '</h1><div class="chat-empty-meta">' + meta + '</div>' +
      '<div class="chat-quick-row">' + chips.map(([label, kind]) => '<button type="button" class="chat-quick-chip" data-quick="' + kind + '" data-prompt="' + esc(label) + '">' + esc(label) + '</button>').join("") + '</div></div>';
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
        return '<section class="chat' + (thread.length ? "" : " chat-empty") + '"><div class="chat-scroll" id="chat-scroll"><div class="chat-inner">' +
          (thread.length ? "" : introHtml()) + '<div class="messages" id="messages">' + thread.map(messageHtml).join("") + '</div></div></div>' +
          '<div class="composer-wrap"><form class="composer" id="composer"><div class="attachments" id="attachments" hidden></div>' +
          '<textarea id="composer-input" class="composer-input" rows="1" aria-label="Message" placeholder="' + (record ? "Ask about this case, run a module, or drop evidence..." : "Describe the case or drop the first file...") + '"></textarea>' +
          '<div class="composer-row"><div class="composer-tools">' +
            '<button type="button" class="c-tool-btn" id="attach" title="Attach evidence"><svg viewBox="0 0 24 24"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg><span>Attach</span></button>' +
            '<button type="button" class="c-tool-btn" id="toggle-chat-reasoning" data-on="' + Boolean(Store.state.prefs.reasoning) + '"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 8v4l3 2"/></svg><span>Reasoning</span></button>' +
            '<button type="button" class="c-tool-btn" id="toggle-chat-web" data-on="' + Boolean(Store.state.allowExternal) + '"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/></svg><span>Web</span></button>' +
            '<button type="button" class="c-tool-btn" id="chat-seal-pdf" title="Seal and download investigation PDF"><svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg><span>Seal PDF</span></button>' +
          '</div><button type="submit" class="send-btn" id="send" aria-label="Send"><svg viewBox="0 0 24 24"><path d="M12 19V5M6 11l6-6 6 6"/></svg></button></div></form></div></section>';
      },
      bind(host) {
        const App = global.UIIICRDE.App, form = host.querySelector("#composer"), input = host.querySelector("#composer-input");
        if (form && input) {
          form.addEventListener("submit", (e) => { e.preventDefault(); App.sendComposer(); });
          input.addEventListener("input", () => App.resizeComposer());
          input.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); App.sendComposer(); } });
        }
        host.querySelector("#attach")?.addEventListener("click", () => App.pickFiles());
        host.querySelector("#toggle-chat-reasoning")?.addEventListener("click", (e) => { const n = !Store.state.prefs.reasoning; Store.setPref("reasoning", n); e.currentTarget.dataset.on = String(n); });
        host.querySelector("#toggle-chat-web")?.addEventListener("click", (e) => { const n = !Store.state.allowExternal; App.setExternal(n); e.currentTarget.dataset.on = String(n); });
        host.querySelector("#chat-seal-pdf")?.addEventListener("click", () => App.sealAndDownloadPdf());
        host.querySelectorAll(".chat-quick-chip").forEach((btn) => btn.addEventListener("click", () => {
          if (btn.dataset.quick === "pdf") App.sealAndDownloadPdf();
          else if (btn.dataset.quick === "mod83") App.runQuickModule(83);
          else App.sendPrompt(btn.dataset.prompt || "");
        }));
        host.querySelectorAll("[data-download-pdf]").forEach((btn) => btn.addEventListener("click", () => App.downloadPdf(btn.dataset.downloadPdf)));
        host.querySelectorAll(".inline-thinking-pill").forEach((el) => {
          if (global.UIIICRDE.ThinkingPill) global.UIIICRDE.ThinkingPill.mount(el, { width: 172, height: 46, phase: el.dataset.phase || "reasoning", label: el.dataset.label || "Reasoning" });
        });
        App.renderAttachments(); App.resizeComposer(); App.scrollChat(false);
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
            '<span class="pill pill-ok">' + (counts.functional || 75) + ' Functional</span>' +
            '<span class="pill pill-warn">' + (counts.partial || 22) + ' Partial</span>' +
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
          '<div class="settings-section"><div class="section-title">Public open-feed cameras</div><div class="provider-grid">' +
      '<a class="provider" href="https://www.windy.com/-Webcams/webcams?' + esc(activeCoord.replace(/\s+/g,"")) + ',12" target="_blank" rel="noopener noreferrer"><strong>Windy Webcams Map</strong><span>global public feeds</span></a>' +
      '<a class="provider" href="https://openwebcamdb.com/map" target="_blank" rel="noopener noreferrer"><strong>OpenWebcamDB</strong><span>open directory</span></a>' +
      '<a class="provider" href="https://www.skylinewebcams.com/en/webcam.html" target="_blank" rel="noopener noreferrer"><strong>SkylineWebcams</strong><span>city & harbor</span></a>' +
      '<a class="provider" href="https://www.earthcam.com/mapsearch/" target="_blank" rel="noopener noreferrer"><strong>EarthCam</strong><span>public landmarks</span></a>' +
      '<a class="provider" href="https://www.fhwa.dot.gov/trafficinfo/" target="_blank" rel="noopener noreferrer"><strong>US 511 / DOT Cams</strong><span>official road feeds</span></a>' +
      '<a class="provider" href="https://infocar.dgt.es/etraffic/" target="_blank" rel="noopener noreferrer"><strong>Spain DGT Cams</strong><span>official highway feeds</span></a>' +
      '</div></div><div class="settings-section"><div class="section-title">Dated satellite comparison</div>' +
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

    terminal: {
      render() {
        const lines = Store.state.termLog || [
          { kind: "sys", text: "UIIICRDE v4.5.0 isolated sandbox terminal · Venice AI tool-calling ready" },
          { kind: "sys", text: "Commands run in a disposable container with zero host-disk access. Prefix with 'ai:' to run via Venice AI." }
        ];
        const out = lines.map((l) => '<div class="' + (l.kind === "cmd" ? "term-line-cmd" : (l.kind === "err" ? "term-line-err" : "")) + '">' + esc(l.text) + '</div>').join("");
        return panelHead("Terminal", "Isolated sandbox shell connected to Venice AI tool-calling. Host filesystem is never mounted.", '<button class="btn btn-sm" id="term-clear">Clear</button>') +
          '<div class="term-shell"><div class="term-bar"><span>sandbox://ephemeral-work</span><span>' + (Store.state.gateway && Store.state.gateway.configured ? "Venice AI connected" : "Local sandbox mode") + '</span></div>' +
          '<div class="term-out" id="term-out">' + out + '</div><form class="term-form" id="term-form"><span class="term-prompt">$</span>' +
          '<input id="term-input" type="text" autocomplete="off" spellcheck="false" placeholder="e.g. exiftool /work/evidence.jpg  or  ai: inspect case evidence and run module 83" />' +
          '<button class="btn btn-primary btn-sm" type="submit">Run</button></form></div></section>';
      },
      bind(host) {
        const App = global.UIIICRDE.App;
        host.querySelector("#term-clear")?.addEventListener("click", () => { Store.state.termLog = []; App.renderCurrentView(); });
        host.querySelector("#term-form")?.addEventListener("submit", async (e) => {
          e.preventDefault(); const input = host.querySelector("#term-input"); const cmd = (input && input.value || "").trim();
          if (!cmd) return; input.value = ""; await App.runTerminalCommand(cmd);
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
