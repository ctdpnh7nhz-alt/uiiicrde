/* UIIICRDE v4.1 — application shell. */
(function (global) {
  "use strict";

  const Bridge = global.UIIICRDE.Bridge;
  const Store = global.UIIICRDE.Store;
  const Views = global.UIIICRDE.Views;
  const esc = global.UIIICRDE.escapeHtml;
  const formatBytes = global.UIIICRDE.formatBytes;
  const messageHtml = global.UIIICRDE.messageHtml;

  const VIEWS = ["workspace", "modules", "evidence", "map", "terminal", "report", "settings"];
  const VIEW_LABELS = { workspace: "Investigate", modules: "Modules", evidence: "Evidence", map: "GeoOSINT", terminal: "Terminal", report: "Dossier", settings: "Settings" };
  const VIEW_TITLES = {
    workspace: "Workspace",
    evidence: "Evidence",
    map: "Geospatial",
    report: "Report",
    settings: "Settings"
  };

  let messageSequence = 0;

  function nextMessageId() {
    messageSequence += 1;
    return "m" + Date.now().toString(36) + messageSequence.toString(36);
  }

  const App = {
    view: "workspace",
    pendingFiles: [],
    paletteItems: [],
    paletteIndex: 0,
    busy: false,

    boot() {
      Store.initialize();
      const unlocked = Bridge.initialize();
      this.bindChrome();
      const boot = document.getElementById("boot");
      if (boot) boot.hidden = true;
      if (!unlocked) {
        this.showAuthGate();
        return;
      }
      this.showShell();
      this.start();
    },

    showShell() {
      const gate = document.getElementById("auth-gate");
      const shell = document.getElementById("shell");
      if (gate) gate.hidden = true;
      if (shell) shell.hidden = false;
    },

    showAuthGate() {
      const gate = document.getElementById("auth-gate");
      const shell = document.getElementById("shell");
      if (gate) gate.hidden = false;
      if (shell) shell.hidden = true;
      const form = document.getElementById("auth-form");
      const input = document.getElementById("auth-token");
      const error = document.getElementById("auth-error");
      if (!form || !input) return;
      input.focus();
      form.onsubmit = async (event) => {
        event.preventDefault();
        error.textContent = "";
        const token = input.value.trim();
        if (!/^[0-9a-fA-F]{64}$/.test(token)) {
          error.textContent = "The token is 64 hexadecimal characters.";
          return;
        }
        Bridge.setToken(token);
        try {
          await Bridge.health();
          this.showShell();
          await this.start();
        } catch (failure) {
          Bridge.clearToken();
          error.textContent = failure.status === 401
            ? "The engine rejected this token. Copy the token printed by the CLI."
            : (failure.message || "The engine is unreachable.");
        }
      };
    },

    async start() {
      try {
        await Store.loadHealth();
        await Store.loadModules();
        await Store.loadCases();
        const mc = document.getElementById("rail-mod-count");
        if (mc && Store.state.modules.length) mc.textContent = String(Store.state.modules.length);
        await Store.loadGateway().catch(() => ({}));
        if (Store.state.activeCaseId) {
          Store.loadThread(Store.state.activeCaseId);
          await Store.loadCaseDetail(Store.state.activeCaseId);
        }
        this.renderChrome();
        this.setView(this.view);
      } catch (failure) {
        this.toast(failure.message || "Startup failed", "error");
        if (failure.status === 401) {
          Bridge.clearToken();
          this.showAuthGate();
        }
      }
    },

    async downloadPdf(caseId) {
      const id = caseId || Store.state.activeCaseId; if (!id) return;
      try { await Bridge.downloadDossierPdf(id); this.toast("Dossier PDF downloaded", "ok"); } catch (err) { this.toast(friendly(err), "error"); }
    },
    async sealAndDownloadPdf() {
      const id = Store.state.activeCaseId; if (!id) { this.toast("Open a case first", "warn"); return; }
      try {
        await Bridge.dossier(id);
        Store.pushMessage(id, { id: nextMessageId(), role: "assistant", text: "Investigation dossier sealed with VerumSeal cryptographic verification and ready for court-style export.", pdfReady: true, pdfName: id + "-dossier.pdf", at: new Date().toISOString() });
        this.renderCurrentView(); this.toast("VerumSeal PDF dossier ready", "ok");
      } catch (err) { this.toast(friendly(err), "error"); }
    },
    async runTerminalCommand(cmd) {
      Store.state.termLog = Store.state.termLog || []; Store.state.termLog.push({ kind: "cmd", text: "$ " + cmd }); this.renderCurrentView();
      const id = Store.state.activeCaseId;
      if (!id) { Store.state.termLog.push({ kind: "err", text: "error: open a case first so the sandbox can mount case evidence" }); this.renderCurrentView(); return; }
      try {
        if (cmd.toLowerCase().startsWith("ai:")) {
          const res = await Bridge.agent({ case_id: id, prompt: cmd.slice(3).trim(), allow_external: Store.state.allowExternal });
          Store.state.termLog.push({ kind: "out", text: (res && (res.reply || res.summary)) || JSON.stringify(res) });
        } else {
          const res = await Bridge.sandbox(id, cmd.split(/\s+/).filter(Boolean), 15000);
          if (res && res.stdout) Store.state.termLog.push({ kind: "out", text: res.stdout });
          if (res && res.stderr) Store.state.termLog.push({ kind: "err", text: res.stderr });
          if (!res || (!res.stdout && !res.stderr)) Store.state.termLog.push({ kind: "out", text: "exit " + (res ? res.exit_code : 0) });
        }
      } catch (err) { Store.state.termLog.push({ kind: "err", text: friendly(err) }); }
      this.renderCurrentView();
    },

    setThinkingPhase(phase, label) {
      if (this.topbarPill) this.topbarPill.setPhase(phase, label);
    },

    async runQuickModule(moduleId) {
      if (!Store.state.activeCaseId) {
        this.toast("Open or create a case first", "warn");
        return;
      }
      this.setThinkingPhase("correlating", "Running MOD-" + moduleId);
      try {
        const ev = (Store.state.evidence && Store.state.evidence[0]) || null;
        const payload = { case_id: Store.state.activeCaseId };
        if (ev) {
          payload.evidence_id = ev.id;
          if (ev.blob_path) payload.path = ev.blob_path;
        }
        await Bridge.runModule(moduleId, payload);
        this.setThinkingPhase("resolving", "Sealing");
        await Store.loadCaseDetail(Store.state.activeCaseId);
        this.renderCurrentView();
        this.toast("MOD-" + moduleId + " completed and chained to custody", "ok");
      } catch (err) {
        this.toast(friendly(err), "error");
      } finally {
        setTimeout(() => this.setThinkingPhase("done", "Standby"), 700);
      }
    },

    bindChrome() {
      const bootCanvas = document.getElementById("boot-ascii");
      if (bootCanvas && global.UIIICRDE.AsciiEngine) {
        global.UIIICRDE.AsciiEngine.mount(bootCanvas, { cols: 60, rows: 20, fontSize: 10, speed: 1.1 });
      }
      const bootPill = document.getElementById("boot-thinking-pill");
      if (bootPill && global.UIIICRDE.ThinkingPill) {
        global.UIIICRDE.ThinkingPill.mount(bootPill, { width: 170, height: 46, phase: "reasoning", label: "Booting" });
      }

      document.getElementById("rail-nav")?.addEventListener("click", (event) => {
        const button = event.target.closest("[data-view]");
        if (button) this.setView(button.dataset.view);
      });
      document.querySelectorAll(".nav-row, .rail-btn").forEach((button) => {
        button.addEventListener("click", () => this.setView(button.dataset.view));
      });
      document.getElementById("case-chip")?.addEventListener("click", (event) => {
        event.stopPropagation();
        this.toggleCaseMenu();
      });
      document.getElementById("case-menu-close")?.addEventListener("click", () => this.closeCaseMenu());
      document.getElementById("case-menu-new")?.addEventListener("click", () => {
        this.closeCaseMenu();
        this.newCaseModal();
      });
      document.getElementById("new-case")?.addEventListener("click", () => this.newCaseModal());
      document.getElementById("palette-open")?.addEventListener("click", () => this.openPalette());
      document.getElementById("mode-pill")?.addEventListener("click", () => this.setView("settings"));
      document.getElementById("file-input")?.addEventListener("change", (event) => {
        this.queueFiles(Array.from(event.target.files || []));
        event.target.value = "";
      });

      const palette = document.getElementById("palette");
      palette?.addEventListener("click", (event) => {
        if (event.target === palette) this.closePalette();
      });
      const paletteInput = document.getElementById("palette-input");
      paletteInput?.addEventListener("input", () => this.renderPalette(paletteInput.value));
      paletteInput?.addEventListener("keydown", (event) => {
        if (event.key === "ArrowDown") { event.preventDefault(); this.movePalette(1); }
        if (event.key === "ArrowUp") { event.preventDefault(); this.movePalette(-1); }
        if (event.key === "Enter") { event.preventDefault(); this.activatePalette(); }
      });

      document.getElementById("modal")?.addEventListener("click", (event) => {
        if (event.target.id === "modal") this.closeModal();
      });

      document.addEventListener("click", (event) => {
        const menu = document.getElementById("case-menu");
        if (menu && !menu.hidden && !event.target.closest("#case-menu") &&
            !event.target.closest("#case-chip")) {
          this.closeCaseMenu();
        }
      });

      document.addEventListener("keydown", (event) => {
        const modifier = event.ctrlKey || event.metaKey;
        if (modifier && event.key >= "1" && event.key <= "7") {
          event.preventDefault();
          this.setView(VIEWS[Number(event.key) - 1]);
          return;
        }
        if (modifier && event.key.toLowerCase() === "k") {
          event.preventDefault();
          this.openPalette();
          return;
        }
        if (event.key === "Escape") {
          this.closePalette();
          this.closeModal();
          this.closeCaseMenu();
        }
      });
    },

    setView(view) {
      if (!VIEWS.includes(view)) return;
      this.view = view;
      document.querySelectorAll(".nav-row, .rail-btn").forEach((button) => {
        if (button.dataset.view === view) button.setAttribute("aria-current", "page");
        else button.removeAttribute("aria-current");
      });
      this.closeCaseMenu();
      const crumb = document.getElementById("topbar-crumb");
      if (crumb) crumb.textContent = VIEW_LABELS[view] || view;
      this.renderCurrentView();
      const host = document.getElementById("view-host");
      if (host) host.scrollTop = 0;
    },

    renderCurrentView() {
      const host = document.getElementById("view-host");
      const definition = Views[this.view];
      if (!host || !definition) return;
      host.innerHTML = definition.render();
      definition.bind(host);
      this.renderChrome();
    },

    renderChrome() {
      const record = Store.activeCase;
      const name = document.getElementById("case-name");
      if (name) name.textContent = record ? record.title : "No case yet";
      const count = document.getElementById("case-count");
      if (count) count.textContent = record ? String(Store.state.evidence.length) : "0";
      const label = document.getElementById("mode-label");
      if (label) {
        const configured = Store.state.gateway && Store.state.gateway.configured;
        label.textContent = Store.state.allowExternal
          ? (configured ? "Live retrieval" : "Retrieval on")
          : "Local analysis";
      }
      const pill = document.getElementById("mode-pill");
      if (pill) pill.dataset.layer = Store.state.allowExternal ? "retrieval" : "local";
      const state = document.getElementById("rail-state");
      if (state) {
        state.dataset.offline = Store.state.health ? "false" : "true";
        state.title = Store.state.health ? "Workstation online" : "Workstation offline";
      }
    },

    renderThread() {
      const host = document.getElementById("messages");
      if (!host) return;
      const thread = Store.loadThread(Store.state.activeCaseId);
      host.innerHTML = thread.map(messageHtml).join("");
      host.querySelectorAll("[data-more]").forEach((button) => {
        button.addEventListener("click", () => {
          host.querySelectorAll(".finding[data-extra][hidden]").forEach((node) => { node.hidden = false; });
          button.remove();
        });
      });
      host.querySelectorAll('[data-action="open-settings"]').forEach((button) => {
        button.addEventListener("click", () => this.setView("settings"));
      });
    },

    scrollChat(smooth) {
      const host = document.getElementById("chat-scroll");
      if (!host) return;
      requestAnimationFrame(() => {
        host.scrollTo({ top: host.scrollHeight, behavior: smooth ? "smooth" : "auto" });
      });
    },

    resizeComposer() {
      const input = document.getElementById("composer-input");
      if (!input) return;
      input.style.height = "auto";
      input.style.height = Math.min(180, input.scrollHeight) + "px";
      const send = document.getElementById("send");
      if (send) send.disabled = !input.value.trim() && !this.pendingFiles.length;
    },

    renderAttachments() {
      const host = document.getElementById("attachments");
      if (!host) return;
      host.innerHTML = this.pendingFiles.map((file, index) =>
        '<span class="attachment"><span>' + esc(file.name) + "</span><em>" + formatBytes(file.size) +
        '</em><button type="button" class="icon-btn" data-remove="' + index + '" aria-label="Remove">×</button></span>').join("");
      host.hidden = this.pendingFiles.length === 0;
      host.querySelectorAll("[data-remove]").forEach((button) => {
        button.addEventListener("click", () => {
          this.pendingFiles.splice(Number(button.dataset.remove), 1);
          this.renderAttachments();
          this.resizeComposer();
        });
      });
    },

    pickFiles() {
      document.getElementById("file-input")?.click();
    },

    queueFiles(files) {
      if (!files.length) return;
      const accepted = files.filter((file) => file.size <= global.UIIICRDE.MAX_EVIDENCE_BYTES);
      for (const file of files) {
        if (file.size > global.UIIICRDE.MAX_EVIDENCE_BYTES) {
          this.toast(file.name + " exceeds the 128 MiB evidence cap", "error");
        }
      }
      this.pendingFiles = this.pendingFiles.concat(accepted);
      if (this.view !== "workspace") this.setView("workspace");
      this.renderAttachments();
      this.resizeComposer();
    },

    async ensureCase(seed) {
      if (Store.state.activeCaseId) return Store.state.activeCaseId;
      const clean = String(seed || "Untitled case").replace(/\s+/g, " ").trim();
      const title = (clean || "Untitled case").slice(0, 90);
      const payload = await Bridge.createCase({
        title,
        summary: clean.slice(0, 600),
        created_by: "analyst",
        classification: "UNCLASSIFIED"
      });
      await Store.loadCases();
      Store.setActiveCase(payload.case.id);
      await Store.loadCaseDetail(payload.case.id);
      return payload.case.id;
    },

    async sendPrompt(prompt) {
      const input = document.getElementById("composer-input");
      if (!input) return;
      input.value = prompt;
      this.resizeComposer();
      input.focus();
      await this.sendComposer();
    },

    async sendComposer() {
      if (this.busy) return;
      const input = document.getElementById("composer-input");
      if (!input) return;
      const text = input.value.trim();
      const files = this.pendingFiles.slice();
      if (!text && !files.length) return;

      this.busy = true;
      const send = document.getElementById("send");
      if (send) send.disabled = true;
      input.value = "";
      this.pendingFiles = [];
      this.renderAttachments();
      this.resizeComposer();

      let caseId = "";
      try {
        caseId = await this.ensureCase(text || (files[0] && files[0].name) || "Untitled case");
        const attachments = files.length ? await this.attachFiles(files, caseId) : [];
        Store.pushMessage(caseId, {
          id: nextMessageId(),
          role: "user",
          text: text || "Attached " + attachments.length + " file" + (attachments.length === 1 ? "" : "s") + ".",
          at: Date.now(),
          attachments
        });
        const assistantId = nextMessageId();
        Store.pushMessage(caseId, {
          id: assistantId,
          role: "assistant",
          text: "",
          at: Date.now(),
          pending: true
        });
        Store.setActiveCase(caseId);
        this.view = "workspace";
        this.renderCurrentView();
        this.scrollChat(true);

        await Store.loadCaseDetail(caseId);
        this.renderChrome();

        const configured = Store.state.gateway && Store.state.gateway.configured;
        const useAgent = configured && Store.state.allowExternal;
        const started = Date.now();
        if (useAgent) {
          const payload = await Bridge.agent({
            case_id: caseId,
            prompt: text || "Review the attached evidence and report what matters.",
            policy: { allow_external_transmission: true, authorized_by: "analyst" },
            options: {
              reasoning_effort: Store.state.prefs.reasoning ? "high" : "medium",
              web_search: "auto",
              web_scraping: true,
              citations: Boolean(Store.state.prefs.citations),
              thinking: true,
              max_steps: 14,
              temperature: 0.2
            }
          });
          this.completeAssistant(caseId, assistantId, payload.report || {}, started, payload);
        } else {
          const payload = await Bridge.sweep(caseId, {
            policy: {
              allow_external_transmission: Boolean(Store.state.allowExternal),
              authorized_by: "analyst"
            }
          });
          const steps = (payload.modules || []).map((module) => ({
            tool: "run_module",
            ok: Boolean(module.ok),
            summary: module.ok ? module.findings + " findings" : (module.error || "skipped"),
            duration_ms: module.duration_ms || 0
          }));
          const message = Store.loadThread(caseId).find((item) => item.id === assistantId);
          void message;
          Store.patchMessage(caseId, assistantId, {
            pending: false,
            text: payload.narrative || "The local sweep finished.",
            findings: payload.findings || [],
            steps,
            meta: {
              evidence: payload.evidence_count || Store.state.evidence.length,
              steps: steps.length,
              ms: Date.now() - started,
              warnings: []
            }
          });
        }
        this.renderThread();
        this.scrollChat(true);
        await Store.loadCaseDetail(caseId);
        this.renderChrome();
        this.refreshChromeOptions();
      } catch (failure) {
        if (!caseId) {
          this.toast(friendly(failure), "error");
        } else {
          const assistant = Store.loadThread(caseId).slice(-1)[0];
          if (assistant && assistant.pending) {
            Store.patchMessage(caseId, assistant.id, {
              pending: false,
              text: "",
              error: friendly(failure)
            });
          }
          this.renderThread();
          this.scrollChat(true);
        }
      } finally {
        this.busy = false;
        this.resizeComposer();
      }
    },

    completeAssistant(caseId, assistantId, report, started, payload) {
      const findings = report.findings || (payload && payload.findings) || [];
      const steps = report.steps || [];
      const warnings = report.warnings || [];
      let text = report.narrative || "";
      const failed = report.error && report.error.code;
      if (!text && !failed) {
        text = findings.length
          ? "I reviewed the case and produced " + findings.length + " provenance-tagged findings."
          : "The review finished without new findings.";
      }
      Store.patchMessage(caseId, assistantId, {
        pending: false,
        text: failed ? "" : text,
        findings,
        steps,
        error: failed ? friendly({ code: report.error.code, message: report.error.message }) : "",
        meta: {
          evidence: Store.state.evidence.length,
          steps: steps.length,
          ms: Date.now() - started,
          tokens: report.usage || {},
          warnings
        }
      });
    },

    async attachFiles(files, caseId) {
      const attached = [];
      for (const file of files) {
        try {
          const payload = await Bridge.uploadEvidence(caseId, file);
          const record = payload.evidence || {};
          attached.push({
            name: record.original_name || file.name,
            size: record.byte_size || file.size,
            sha256: record.sha256 || "",
            duplicate: Boolean(payload.duplicate)
          });
        } catch (failure) {
          this.toast(file.name + ": " + friendly(failure), "error");
        }
      }
      return attached;
    },

    async uploadFiles(files) {
      if (!files.length) return;
      let caseId = Store.state.activeCaseId;
      try {
        caseId = caseId || await this.ensureCase(files[0].name);
        for (const file of files) {
          try {
            const payload = await Bridge.uploadEvidence(caseId, file);
            const record = payload.evidence || {};
            this.toast(
              (record.original_name || file.name) + (payload.duplicate ? " was already in the case" : " chained to custody"),
              payload.duplicate ? "warn" : "ok"
            );
          } catch (failure) {
            this.toast(file.name + ": " + friendly(failure), "error");
          }
        }
        await Store.loadCases();
        Store.setActiveCase(caseId);
        await Store.loadCaseDetail(caseId);
        this.renderChrome();
        this.renderCurrentView();
      } catch (failure) {
        this.toast(friendly(failure), "error");
      }
    },

    setExternal(value) {
      Store.setAllowExternal(value);
      this.renderChrome();
      this.toast(value
        ? "Live retrieval is on — external findings will carry a source and timestamp"
        : "Live retrieval is off — analysis stays on this machine", "ok");
    },

    async testGateway(button) {
      const original = button.textContent;
      button.disabled = true;
      button.textContent = "Testing…";
      try {
        const payload = await Bridge.testGateway();
        this.toast("Gateway reachable · HTTP " + payload.status + " in " + payload.latency_ms + " ms", "ok");
      } catch (failure) {
        this.toast("Gateway test failed · " + friendly(failure), "error");
      } finally {
        button.disabled = false;
        button.textContent = original;
      }
    },

    credentialModal() {
      const configured = Store.state.gateway && Store.state.gateway.configured;
      this.openModal(
        '<div class="modal-head"><div><span class="eyebrow">Analysis gateway</span><h2>' +
        (configured ? "Replace access credential" : "Add access credential") + "</h2></div>" +
        '<button class="icon-btn" data-close type="button" aria-label="Close">×</button></div>' +
        '<form id="credential-form">' +
          '<label class="field"><span>Access credential</span>' +
            '<input id="credential-value" type="password" spellcheck="false" autocomplete="off" ' +
              'placeholder="Paste the gateway credential" />' +
          "</label>" +
          '<p class="hint small muted">Sealed with the local vault. It is never displayed again and never written to the interface, logs or thread.</p>' +
          '<p class="auth-error" id="credential-error" role="alert"></p>' +
        "</form>" +
        '<div class="modal-foot"><button class="btn" data-close type="button">Cancel</button>' +
        '<button class="btn btn-primary" id="credential-save" type="button">Save credential</button></div>'
      );
      const save = document.getElementById("credential-save");
      const value = document.getElementById("credential-value");
      const error = document.getElementById("credential-error");
      const submit = async () => {
        const credential = value.value.trim();
        if (credential.length < 16) {
          error.textContent = "That credential is too short.";
          return;
        }
        save.disabled = true;
        save.textContent = "Saving…";
        try {
          await Bridge.saveCredential(credential);
          await Store.loadGateway();
          this.closeModal();
          this.renderCurrentView();
          this.toast("Credential sealed in the local vault", "ok");
        } catch (failure) {
          error.textContent = friendly(failure);
          save.disabled = false;
          save.textContent = "Save credential";
        }
      };
      save?.addEventListener("click", submit);
      value?.addEventListener("keydown", (event) => {
        if (event.key === "Enter") { event.preventDefault(); submit(); }
      });
    },

    removeCredentialModal() {
      this.openModal(
        '<div class="modal-head"><div><span class="eyebrow">Analysis gateway</span><h2>Remove credential</h2></div>' +
        '<button class="icon-btn" data-close type="button" aria-label="Close">×</button></div>' +
        "<p class=\"small\">The sealed credential will be deleted from this workstation. Local analysis keeps working; live retrieval stops until a new credential is added.</p>" +
        '<div class="modal-foot"><button class="btn" data-close type="button">Keep it</button>' +
        '<button class="btn btn-danger" id="credential-remove" type="button">Remove credential</button></div>'
      );
      document.getElementById("credential-remove")?.addEventListener("click", async (event) => {
        const button = event.currentTarget;
        button.disabled = true;
        button.textContent = "Removing…";
        try {
          await Bridge.removeCredential();
          await Store.loadGateway();
          this.closeModal();
          this.renderCurrentView();
          this.toast("Credential removed", "ok");
        } catch (failure) {
          this.toast(friendly(failure), "error");
          button.disabled = false;
          button.textContent = "Remove credential";
        }
      });
    },

    async runGeo(raw) {
      const match = String(raw || "").match(/(-?\d+(?:\.\d+)?)\s*[,;]\s*(-?\d+(?:\.\d+)?)/);
      if (!match) {
        this.toast("Enter coordinates as latitude, longitude", "error");
        return;
      }
      const latitude = Number(match[1]);
      const longitude = Number(match[2]);
      if (Math.abs(latitude) > 90 || Math.abs(longitude) > 180) {
        this.toast("Those coordinates are outside WGS84 bounds", "error");
        return;
      }
      Store.state.geoQuery = latitude.toFixed(5) + ", " + longitude.toFixed(5);
      Store.state.geoProviders = global.UIIICRDE.localProviders(latitude, longitude);
      Store.state.geoFrames = [];
      Store.state.geoNotice = "";
      this.renderCurrentView();

      if (!Store.state.activeCaseId) {
        Store.state.geoNotice = "Provider links are ready. Open a case and enable live retrieval to pull dated satellite frames.";
        this.renderCurrentView();
        return;
      }
      if (!Store.state.allowExternal) {
        Store.state.geoNotice = "Provider links open in your browser. Enable live retrieval in Settings to fetch dated satellite frames through the workstation.";
        this.renderCurrentView();
        return;
      }

      try {
        const payload = await Bridge.runModule(59, {
          case_id: Store.state.activeCaseId,
          params: {
            latitude,
            longitude,
            collect_frames: true
          },
          policy: { allow_external_transmission: true, authorized_by: "analyst" }
        });
        const findings = (payload.result && payload.result.findings) || [];
        const providers = [];
        const frames = [];
        for (const finding of findings) {
          if (finding.key === "geo.providers" && finding.data && finding.data.providers) {
            providers.push(...finding.data.providers);
          }
          if (finding.key === "geo.frame" && finding.data && finding.data.image_base64) {
            frames.push(finding.data);
          }
        }
        if (providers.length) Store.state.geoProviders = providers;
        Store.state.geoFrames = frames;
        Store.state.geoNotice = frames.length ? "" :
          "The gateway answered but no dated frame was returned. Try again, or open a provider directly.";
        this.renderCurrentView();
        this.toast(frames.length + " dated frame" + (frames.length === 1 ? "" : "s") + " retrieved", "ok");
      } catch (failure) {
        Store.state.geoNotice = friendly(failure);
        this.renderCurrentView();
        this.toast(friendly(failure), "error");
      }
    },

    inspectEvidence(evidenceId) {
      const evidence = (Store.state.evidence || []).find((item) => Number(item.id) === Number(evidenceId));
      if (!evidence) return;
      this.openModal(
        '<div class="modal-head"><div><span class="eyebrow">Evidence</span><h2>' +
        esc(evidence.original_name || evidence.name) + "</h2></div>" +
        '<button class="icon-btn" data-close type="button" aria-label="Close">×</button></div>' +
        '<dl class="kv">' +
          "<dt>Media type</dt><dd>" + esc(evidence.media_type || "unknown") + "</dd>" +
          "<dt>Size</dt><dd>" + formatBytes(evidence.byte_size) + "</dd>" +
          "<dt>Ingested</dt><dd>" + esc(evidence.ingested_utc || "—") + "</dd>" +
          "<dt>SHA-256</dt><dd class=\"mono tiny\">" + esc(evidence.sha256 || "—") + "</dd>" +
          "<dt>BLAKE3</dt><dd class=\"mono tiny\">" + esc(evidence.blake3 || "—") + "</dd>" +
        "</dl>" +
        '<div class="modal-foot">' +
          '<button class="btn" data-copy="' + esc(evidence.sha256 || "") + '" type="button">Copy SHA-256</button>' +
          '<button class="btn btn-primary" data-close type="button">Close</button>' +
        "</div>"
      );
      document.querySelectorAll("[data-copy]").forEach((button) => {
        button.addEventListener("click", () => {
          navigator.clipboard?.writeText(button.dataset.copy || "").then(
            () => this.toast("Digest copied", "ok"),
            () => this.toast("Clipboard unavailable", "error")
          );
        });
      });
    },

    newCaseModal() {
      this.openModal(
        '<div class="modal-head"><div><span class="eyebrow">New investigation</span><h2>Open a case</h2></div>' +
        '<button class="icon-btn" data-close type="button" aria-label="Close">×</button></div>' +
        '<form id="case-form">' +
          '<label class="field"><span>Case title</span><input id="case-title" maxlength="200" ' +
            'placeholder="e.g. Harbour ledger — missing consignment" /></label>' +
          '<label class="field"><span>What do you have?</span>' +
            '<textarea id="case-summary" placeholder="Scope, requester, known artefacts, legal basis."></textarea></label>' +
          '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">' +
            '<label class="field"><span>Analyst</span><input id="case-author" value="analyst" /></label>' +
            '<label class="field"><span>Classification</span><select id="case-classification">' +
              "<option>UNCLASSIFIED</option><option>RESTRICTED</option><option>CONFIDENTIAL</option>" +
            "</select></label>" +
          "</div>" +
          '<p class="tiny muted">Case data is written to the local SQLite ledger only.</p>' +
        "</form>" +
        '<div class="modal-foot"><button class="btn" data-close type="button">Cancel</button>' +
        '<button class="btn btn-primary" id="case-create" type="button">Open case</button></div>'
      );
      const create = async () => {
        const title = document.getElementById("case-title").value.trim();
        if (!title) {
          this.toast("A case title is required", "error");
          return;
        }
        const button = document.getElementById("case-create");
        button.disabled = true;
        button.textContent = "Opening…";
        try {
          const payload = await Bridge.createCase({
            title,
            summary: document.getElementById("case-summary").value,
            created_by: document.getElementById("case-author").value || "analyst",
            classification: document.getElementById("case-classification").value
          });
          this.closeModal();
          await Store.loadCases();
          Store.setActiveCase(payload.case.id);
          await Store.loadCaseDetail(payload.case.id);
          Store.loadThread(payload.case.id);
          this.renderChrome();
          this.setView("workspace");
          this.toast("Case opened · " + payload.case.id.slice(0, 8), "ok");
        } catch (failure) {
          this.toast(friendly(failure), "error");
          button.disabled = false;
          button.textContent = "Open case";
        }
      };
      document.getElementById("case-create")?.addEventListener("click", create);
      document.getElementById("case-title")?.addEventListener("keydown", (event) => {
        if (event.key === "Enter") { event.preventDefault(); create(); }
      });
    },

    reviewModal() {
      if (!Store.state.activeCaseId) {
        this.toast("Open a case first", "warn");
        return;
      }
      this.openModal(
        '<div class="modal-head"><div><span class="eyebrow">Human review</span><h2>Record sign-off</h2></div>' +
        '<button class="icon-btn" data-close type="button" aria-label="Close">×</button></div>' +
        "<p class=\"small muted\">Signing binds your statement to the current evidence digest. Adding evidence later invalidates this review automatically.</p>" +
        '<label class="field" style="margin-top:14px"><span>Reviewer</span><input id="review-reviewer" value="analyst" /></label>' +
        '<label class="field"><span>Statement</span><textarea id="review-statement" ' +
          'placeholder="I have reviewed every evidence object and the findings tagged above."></textarea></label>' +
        '<div class="modal-foot"><button class="btn" data-close type="button">Cancel</button>' +
        '<button class="btn btn-primary" id="review-submit" type="button">Sign review</button></div>'
      );
      document.getElementById("review-submit")?.addEventListener("click", async (event) => {
        const button = event.currentTarget;
        button.disabled = true;
        button.textContent = "Signing…";
        try {
          await Bridge.review(Store.state.activeCaseId, {
            reviewer: document.getElementById("review-reviewer").value || "analyst",
            statement: document.getElementById("review-statement").value || "Reviewed."
          });
          this.closeModal();
          await Store.loadCaseDetail(Store.state.activeCaseId);
          await Store.loadCases();
          this.renderChrome();
          this.renderCurrentView();
          this.toast("Review recorded against the current evidence digest", "ok");
        } catch (failure) {
          this.toast(friendly(failure), "error");
          button.disabled = false;
          button.textContent = "Sign review";
        }
      });
    },

    async exportDossier() {
      if (!Store.state.activeCaseId) {
        this.toast("Open a case first", "warn");
        return;
      }
      try {
        const payload = await Bridge.dossier(Store.state.activeCaseId);
        const result = payload.result || {};
        const data = (result.findings && result.findings[0] && result.findings[0].data) || {};
        this.openModal(
          '<div class="modal-head"><div><span class="eyebrow">VerumSeal</span><h2>Dossier sealed</h2></div>' +
          '<button class="icon-btn" data-close type="button" aria-label="Close">×</button></div>' +
          '<dl class="kv">' +
            "<dt>Storage</dt><dd class=\"mono tiny\">" + esc(data.dossier_path || "case workspace") + "</dd>" +
            "<dt>PDF bytes</dt><dd>" + esc(data.pdf_bytes || "—") + "</dd>" +
            "<dt>SHA-256</dt><dd class=\"mono tiny\">" + esc(data.pdf_sha256 || "—") + "</dd>" +
            "<dt>BLAKE3</dt><dd class=\"mono tiny\">" + esc(data.pdf_blake3 || "—") + "</dd>" +
            "<dt>Schema</dt><dd class=\"mono tiny\">verumseal/1</dd>" +
          "</dl>" +
          '<p class="tiny muted" style="margin-top:12px">The PDF and its .seal.json manifest are written inside the case workspace with dual digests.</p>' +
          '<div class="modal-foot"><button class="btn btn-primary" data-close type="button">Done</button></div>'
        );
        this.toast("Dossier sealed", "ok");
      } catch (failure) {
        this.toast(friendly(failure), "error");
      }
    },

    toggleCaseMenu() {
      const menu = document.getElementById("case-menu");
      if (!menu) return;
      if (!menu.hidden) {
        this.closeCaseMenu();
        return;
      }
      this.renderCaseMenu();
      menu.hidden = false;
    },

    closeCaseMenu() {
      const menu = document.getElementById("case-menu");
      if (menu) menu.hidden = true;
    },

    renderCaseMenu() {
      const host = document.getElementById("case-menu-list");
      if (!host) return;
      if (!Store.state.cases.length) {
        host.innerHTML = '<div class="empty" style="padding:22px 12px"><p>No cases yet.</p></div>';
        return;
      }
      host.innerHTML = Store.state.cases.map((record) =>
        '<button type="button" class="menu-case" data-case="' + esc(record.id) + '" data-active="' +
          (record.id === Store.state.activeCaseId) + '">' +
          "<strong>" + esc(record.title) + "</strong>" +
          '<span class="menu-case-tag">' + esc(record.status || "") + "</span>" +
          "<span>" + esc(record.classification || "UNCLASSIFIED") + " · " +
            esc((record.created_utc || "").slice(0, 10)) + "</span>" +
        "</button>").join("");
      host.querySelectorAll("[data-case]").forEach((button) => {
        button.addEventListener("click", () => this.selectCase(button.dataset.case));
      });
    },

    async selectCase(caseId) {
      Store.setActiveCase(caseId);
      Store.loadThread(caseId);
      this.closeCaseMenu();
      try {
        await Store.loadCaseDetail(caseId);
        this.renderChrome();
        this.setView("workspace");
      } catch (failure) {
        this.toast(friendly(failure), "error");
      }
    },

    refreshChromeOptions() {
      this.renderCaseMenu();
      this.renderChrome();
    },

    buildPalette() {
      const items = VIEWS.map((view) => ({
        label: VIEW_TITLES[view],
        hint: "Ctrl+" + (VIEWS.indexOf(view) + 1),
        action: () => this.setView(view)
      }));
      for (const record of Store.state.cases) {
        items.push({
          label: record.title,
          hint: "case",
          action: () => this.selectCase(record.id)
        });
      }
      for (const evidence of Store.state.evidence || []) {
        items.push({
          label: evidence.original_name || evidence.name,
          hint: "evidence",
          action: () => this.inspectEvidence(evidence.id)
        });
      }
      items.push({ label: "Open a new case", hint: "action", action: () => this.newCaseModal() });
      items.push({ label: "Add evidence", hint: "action", action: () => this.pickFiles() });
      items.push({ label: "Seal dossier", hint: "action", action: () => this.exportDossier() });
      items.push({ label: "Gateway credential", hint: "settings", action: () => { this.setView("settings"); this.credentialModal(); } });
      return items;
    },

    openPalette() {
      this.paletteItems = this.buildPalette();
      this.paletteIndex = 0;
      const palette = document.getElementById("palette");
      if (!palette) return;
      palette.hidden = false;
      const input = document.getElementById("palette-input");
      input.value = "";
      this.renderPalette("");
      input.focus();
    },

    closePalette() {
      const palette = document.getElementById("palette");
      if (palette) palette.hidden = true;
    },

    renderPalette(query) {
      const needle = String(query || "").trim().toLowerCase();
      const matches = this.paletteItems
        .filter((item) => !needle || (item.label + " " + item.hint).toLowerCase().includes(needle))
        .slice(0, 40);
      this.paletteMatches = matches;
      this.paletteIndex = Math.min(this.paletteIndex, Math.max(0, matches.length - 1));
      const host = document.getElementById("palette-results");
      if (!host) return;
      if (!matches.length) {
        host.innerHTML = '<div class="palette-empty">Nothing matches “' + esc(query) + "”.</div>";
        return;
      }
      host.innerHTML = matches.map((item, index) =>
        '<button type="button" class="palette-item" data-index="' + index + '" data-active="' +
          (index === this.paletteIndex) + '"><span>' + esc(item.label) + "</span><small>" +
          esc(item.hint) + "</small></button>").join("");
      host.querySelectorAll("[data-index]").forEach((button) => {
        button.addEventListener("click", () => {
          this.paletteIndex = Number(button.dataset.index);
          this.activatePalette();
        });
      });
    },

    movePalette(delta) {
      const count = (this.paletteMatches || []).length;
      if (!count) return;
      this.paletteIndex = (this.paletteIndex + delta + count) % count;
      this.renderPalette(document.getElementById("palette-input").value);
      document.querySelector('.palette-item[data-active="true"]')?.scrollIntoView({ block: "nearest" });
    },

    activatePalette() {
      const item = (this.paletteMatches || [])[this.paletteIndex];
      if (!item) return;
      this.closePalette();
      item.action();
    },

    openModal(html, options) {
      const modal = document.getElementById("modal");
      const panel = document.getElementById("modal-panel");
      if (!modal || !panel) return;
      panel.className = "modal-panel" + (options && options.wide ? " modal-wide" : "");
      panel.innerHTML = html;
      modal.hidden = false;
      panel.querySelectorAll("[data-close]").forEach((button) => {
        button.addEventListener("click", () => this.closeModal());
      });
      const field = panel.querySelector("input, textarea, select");
      if (field) field.focus();
    },

    closeModal() {
      const modal = document.getElementById("modal");
      const panel = document.getElementById("modal-panel");
      if (modal) modal.hidden = true;
      if (panel) panel.innerHTML = "";
    },

    toast(message, kind) {
      const host = document.getElementById("toasts");
      if (!host) return;
      const node = document.createElement("div");
      node.className = "toast";
      node.dataset.kind = kind || "ok";
      node.innerHTML = "<strong>" + (kind === "error" ? "Error" : kind === "warn" ? "Notice" : "Done") +
        "</strong>" + esc(message);
      host.appendChild(node);
      setTimeout(() => node.remove(), 6000);
    }
  };

  function friendly(failure) {
    const code = (failure && failure.code) ||
      (failure && failure.payload && failure.payload.error && failure.payload.error.code) || "";
    const table = {
      EXTERNAL_TRANSMISSION_BLOCKED: "Live retrieval is off. Turn it on in Settings, then try again.",
      AGENT_LLM_FAILED: "The analysis gateway did not answer. Check the credential under Settings.",
      GATEWAY_NOT_CONFIGURED: "No gateway credential is configured yet. Add one under Settings.",
      EXTERNAL_LOOKUP_FAILED: "No public source answered. Try a different identifier or retry shortly.",
      EPHEMERAL_SANDBOX_UNAVAILABLE: "No container runtime is available, so execution was refused rather than touching this machine.",
      EVIDENCE_TOO_LARGE: "That object exceeds the 128 MiB evidence cap.",
      CASE_TITLE_INVALID: "A case title is required.",
      UNAUTHORIZED: "The session token is missing or expired."
    };
    if (table[code]) return table[code];
    const message = failure && failure.message ? String(failure.message) : "That request could not be completed.";
    return message.replace(/^VENICE_API_KEY is not set.*$/i, table.GATEWAY_NOT_CONFIGURED);
  }

  global.UIIICRDE = global.UIIICRDE || {};
  global.UIIICRDE.App = App;

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => App.boot());
  } else {
    App.boot();
  }
})(window);
