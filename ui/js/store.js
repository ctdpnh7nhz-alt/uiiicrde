/* UIIICRDE v4.1 — client state. Case threads and preferences stay on this device. */
(function (global) {
  "use strict";

  const LAST_CASE_KEY = "uiiicrde.active.case";
  const PREFS_KEY = "uiiicrde.prefs";
  const THREAD_PREFIX = "uiiicrde.thread.";
  const MAX_THREAD_MESSAGES = 30;

  const Store = {
    state: {
      health: null,
      modules: [],
      moduleCounts: { functional: 74, partial: 23, locked: 8 },
      cases: [],
      activeCaseId: "",
      evidence: [],
      custody: [],
      findings: [],
      chainValid: null,
      hasValidReview: false,
      gateway: { configured: false, transport: "", credential_storage: "" },
      allowExternal: false,
      prefs: { reasoning: true, citations: true },
      threads: {},
      geoProviders: [],
      geoFrames: [],
      geoNotice: "",
      busy: false
    },

    initialize() {
      try { this.state.activeCaseId = sessionStorage.getItem(LAST_CASE_KEY) || ""; } catch (_) { /* ignore */ }
      try {
        const saved = JSON.parse(localStorage.getItem(PREFS_KEY) || "null");
        if (saved && typeof saved === "object") {
          this.state.allowExternal = Boolean(saved.allowExternal);
          this.state.prefs = Object.assign({}, this.state.prefs, saved.prefs || {});
        }
      } catch (_) { /* ignore */ }
    },

    get activeCase() {
      return this.state.cases.find((item) => item.id === this.state.activeCaseId) || null;
    },

    savePrefs() {
      try {
        localStorage.setItem(PREFS_KEY, JSON.stringify({
          allowExternal: this.state.allowExternal,
          prefs: this.state.prefs
        }));
      } catch (_) { /* storage unavailable */ }
    },

    setAllowExternal(value) {
      this.state.allowExternal = Boolean(value);
      this.savePrefs();
    },

    setPref(key, value) {
      this.state.prefs[key] = value;
      this.savePrefs();
    },

    setActiveCase(caseId) {
      this.state.activeCaseId = caseId;
      try {
        if (caseId) sessionStorage.setItem(LAST_CASE_KEY, caseId);
        else sessionStorage.removeItem(LAST_CASE_KEY);
      } catch (_) { /* ignore */ }
    },

    thread(caseId) {
      const id = caseId || this.state.activeCaseId;
      if (!id) return [];
      return this.state.threads[id] || [];
    },

    loadThread(caseId) {
      if (!caseId) return [];
      if (this.state.threads[caseId]) return this.state.threads[caseId];
      let thread = [];
      try {
        const raw = localStorage.getItem(THREAD_PREFIX + caseId);
        if (raw) thread = JSON.parse(raw) || [];
      } catch (_) { thread = []; }
      this.state.threads[caseId] = Array.isArray(thread) ? thread : [];
      return this.state.threads[caseId];
    },

    persistThread(caseId) {
      const thread = this.state.threads[caseId] || [];
      const compact = thread.slice(-MAX_THREAD_MESSAGES).map((message) => ({
        id: message.id,
        role: message.role,
        text: message.text,
        at: message.at,
        attachments: message.attachments || [],
        steps: message.steps || [],
        meta: message.meta || {},
        error: message.error || "",
        findings: (message.findings || []).slice(0, 40).map((finding) => {
          const data = Object.assign({}, finding.data || {});
          delete data.image_base64;
          delete data.values;
          return Object.assign({}, finding, { data });
        })
      }));
      try { localStorage.setItem(THREAD_PREFIX + caseId, JSON.stringify(compact)); } catch (_) { /* quota */ }
    },

    pushMessage(caseId, message) {
      if (!caseId) return message;
      const thread = this.loadThread(caseId);
      thread.push(message);
      this.state.threads[caseId] = thread;
      this.persistThread(caseId);
      return message;
    },

    patchMessage(caseId, messageId, patch) {
      const thread = this.loadThread(caseId);
      const target = thread.find((message) => message.id === messageId);
      if (!target) return;
      Object.assign(target, patch);
      this.persistThread(caseId);
    },

    async loadHealth() {
      this.state.health = await global.UIIICRDE.Bridge.health();
      return this.state.health;
    },

    async loadModules() {
      try {
        const payload = await global.UIIICRDE.Bridge.listModules();
        this.state.modules = (payload && payload.modules) || [];
        if (payload && payload.status_counts) this.state.moduleCounts = payload.status_counts;
      } catch (_) {
        this.state.modules = [];
      }
      return this.state.modules;
    },

    async loadCases() {
      const payload = await global.UIIICRDE.Bridge.listCases();
      this.state.cases = payload.cases || [];
      if (this.state.activeCaseId &&
          !this.state.cases.some((record) => record.id === this.state.activeCaseId)) {
        this.state.activeCaseId = "";
      }
      if (!this.state.activeCaseId && this.state.cases.length) {
        this.state.activeCaseId = this.state.cases[0].id;
      }
      return this.state.cases;
    },

    async loadCaseDetail(caseId) {
      const id = caseId || this.state.activeCaseId;
      if (!id) {
        this.state.evidence = [];
        this.state.custody = [];
        this.state.findings = [];
        this.state.chainValid = null;
        this.state.hasValidReview = false;
        return;
      }
      const [custody, findings] = await Promise.all([
        global.UIIICRDE.Bridge.custody(id),
        global.UIIICRDE.Bridge.findings(id)
      ]);
      this.state.evidence = custody.evidence || [];
      this.state.custody = custody.events || [];
      this.state.chainValid = Boolean(custody.chain_valid);
      this.state.hasValidReview = Boolean(custody.has_valid_human_review);
      this.state.findings = findings.findings || [];
    },

    async loadGateway() {
      this.state.gateway = await global.UIIICRDE.Bridge.gateway();
      return this.state.gateway;
    }
  };

  global.UIIICRDE = global.UIIICRDE || {};
  global.UIIICRDE.Store = Store;
})(window);
