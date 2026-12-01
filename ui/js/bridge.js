/* UIIICRDE v4.1 — transport bridge.
   Two transports share one JSON contract:
   1. window.chrome.webview.postMessage (desktop host, in-process router, no port)
   2. fetch() against the authenticated loopback server (headless preview / CLI)
   The per-launch token is never persisted to disk and never logged. */
(function (global) {
  "use strict";

  const TOKEN_KEY = "uiiicrde.session.token";
  const MAX_EVIDENCE_BYTES = 134217728;

  class ApiError extends Error {
    constructor(status, code, message, payload) {
      super(message || code || "request failed");
      this.name = "ApiError";
      this.status = status || 0;
      this.code = code || "REQUEST_FAILED";
      this.payload = payload || null;
    }
    get locked() { return this.status === 423 || this.code === "HTTP_423_GOVERNANCE_LOCKED"; }
  }

  const Bridge = {
    token: "",
    mode: "http",
    baseUrl: "",
    pending: new Map(),
    sequence: 0,

    initialize() {
      const injected = global.__UIIICRDE_TOKEN__;
      const fromHash = new URLSearchParams((global.location.hash || "").replace(/^#/, "")).get("token");
      const stored = safeSessionGet(TOKEN_KEY);
      this.token = String(injected || fromHash || stored || "").trim();
      if (fromHash) {
        history.replaceState(null, "", global.location.pathname + global.location.search);
      }
      if (this.token) safeSessionSet(TOKEN_KEY, this.token);
      this.mode = global.chrome && global.chrome.webview ? "ipc" : "http";
      this.baseUrl = global.location.origin;
      if (this.mode === "ipc" && global.chrome.webview.addEventListener) {
        global.chrome.webview.addEventListener("message", (event) => this.onIpcMessage(event.data));
      }
      return Boolean(this.token);
    },

    setToken(token) {
      this.token = String(token || "").trim();
      if (this.token) safeSessionSet(TOKEN_KEY, this.token);
      return Boolean(this.token);
    },

    clearToken() {
      this.token = "";
      try { sessionStorage.removeItem(TOKEN_KEY); } catch (_) { /* storage unavailable */ }
    },

    onIpcMessage(data) {
      let message = data;
      if (typeof message === "string") {
        try { message = JSON.parse(message); } catch (_) { return; }
      }
      if (!message || !message.requestId) return;
      const pending = this.pending.get(message.requestId);
      if (!pending) return;
      this.pending.delete(message.requestId);
      if (message.status >= 200 && message.status < 300) {
        pending.resolve(message.body);
      } else {
        const error = (message.body && message.body.error) || {};
        pending.reject(new ApiError(message.status, error.code, error.message, message.body));
      }
    },

    async request(method, path, body, options) {
      const settings = options || {};
      if (!this.token) throw new ApiError(401, "UNAUTHORIZED", "no session token");
      const timeout = settings.timeout || 30000;
      if (this.mode === "ipc") {
        const requestId = "r" + (++this.sequence).toString(36) + Date.now().toString(36);
        return new Promise((resolve, reject) => {
          this.pending.set(requestId, { resolve, reject });
          global.chrome.webview.postMessage({
            requestId,
            method,
            path,
            query: settings.query || "",
            body: body === undefined ? null : body
          });
          setTimeout(() => {
            if (this.pending.has(requestId)) {
              this.pending.delete(requestId);
              reject(new ApiError(0, "IPC_TIMEOUT", "desktop bridge did not respond"));
            }
          }, timeout);
        });
      }

      const query = settings.query ? "?" + settings.query : "";
      let response;
      try {
        response = await fetch(this.baseUrl + path + query, {
          method,
          headers: {
            "X-UIIICRDE-Token": this.token,
            "Content-Type": "application/json"
          },
          body: body === undefined ? undefined : JSON.stringify(body),
          cache: "no-store"
        });
      } catch (cause) {
        throw new ApiError(0, "NETWORK_UNREACHABLE", "loopback engine unreachable: " + cause.message);
      }
      let payload = null;
      const text = await response.text();
      if (text) { try { payload = JSON.parse(text); } catch (_) { payload = { raw: text }; } }
      if (!response.ok) {
        const error = (payload && payload.error) || {};
        throw new ApiError(response.status, error.code, error.message, payload);
      }
      return payload;
    },

    uploadEvidence(caseId, file, onProgress) {
      return new Promise((resolve, reject) => {
        if (file.size > MAX_EVIDENCE_BYTES) {
          reject(new ApiError(413, "EVIDENCE_TOO_LARGE",
            file.name + " is " + file.size + " bytes; the forensic evidence cap is 134,217,728 bytes"));
          return;
        }
        const xhr = new XMLHttpRequest();
        xhr.open("POST", this.baseUrl + "/api/v1/cases/" + encodeURIComponent(caseId) + "/evidence");
        xhr.setRequestHeader("X-UIIICRDE-Token", this.token);
        xhr.setRequestHeader("X-UIIICRDE-Filename", file.name);
        xhr.setRequestHeader("Content-Type", file.type || "application/octet-stream");
        xhr.upload.onprogress = (event) => {
          if (onProgress && event.lengthComputable) onProgress(event.loaded / event.total);
        };
        xhr.onload = () => {
          let payload = null;
          try { payload = JSON.parse(xhr.responseText); } catch (_) { payload = null; }
          if (xhr.status >= 200 && xhr.status < 300) resolve(payload);
          else {
            const error = (payload && payload.error) || {};
            reject(new ApiError(xhr.status, error.code, error.message, payload));
          }
        };
        xhr.onerror = () => reject(new ApiError(0, "NETWORK_UNREACHABLE", "evidence upload failed"));
        xhr.send(file);
      });
    },

    health() { return this.request("GET", "/api/v1/health"); },
    listModules() { return this.request("GET", "/api/v1/modules"); },
    listCases() { return this.request("GET", "/api/v1/cases"); },
    createCase(payload) { return this.request("POST", "/api/v1/cases", payload); },
    getCase(caseId) { return this.request("GET", "/api/v1/cases/" + encodeURIComponent(caseId)); },
    custody(caseId) { return this.request("GET", "/api/v1/cases/" + encodeURIComponent(caseId) + "/custody"); },
    findings(caseId) { return this.request("GET", "/api/v1/cases/" + encodeURIComponent(caseId) + "/findings"); },
    review(caseId, payload) { return this.request("POST", "/api/v1/cases/" + encodeURIComponent(caseId) + "/review", payload); },
    runModule(moduleId, payload) { return this.request("POST", "/api/v1/modules/" + moduleId + "/run", payload); },
    agent(payload) { return this.request("POST", "/api/v1/agent/run", payload, { timeout: 300000 }); },
    sweep(caseId, payload) { return this.request("POST", "/api/v1/cases/" + encodeURIComponent(caseId) + "/sweep", payload, { timeout: 180000 }); },
    sandbox(caseId, argv, timeoutMs) {
      return this.request("POST", "/api/v1/sandbox/exec", { case_id: caseId, argv, timeout_ms: timeoutMs || 10000 });
    },
    providers() { return this.request("GET", "/api/v1/providers"); },
    labTools() { return this.request("GET", "/api/v1/tools"); },
    runLabTool(payload) { return this.request("POST", "/api/v1/tools/run", payload, { timeout: 60000 }); },
    deepReview(caseId, payload) {
      return this.request("POST", "/api/v1/cases/" + encodeURIComponent(caseId) + "/deep-review",
        payload || {}, { timeout: 180000 });
    },
    gateway() { return this.request("GET", "/api/v1/settings/gateway"); },
    saveCredential(credential) {
      return this.request("PUT", "/api/v1/settings/gateway", { credential });
    },
    removeCredential() { return this.request("DELETE", "/api/v1/settings/gateway"); },
    testGateway() { return this.request("POST", "/api/v1/settings/gateway/test", {}, { timeout: 40000 }); },
    dossier(caseId) { return this.request("POST", "/api/v1/cases/" + encodeURIComponent(caseId) + "/dossier", {}); },
    async downloadDossierPdf(caseId) {
      const url = this.baseUrl + "/api/v1/cases/" + encodeURIComponent(caseId) + "/dossier/pdf";
      const resp = await fetch(url, { headers: { "X-UIIICRDE-Token": this.token } });
      if (!resp.ok) throw new ApiError(resp.status, "PDF_FAILED", "Could not download dossier PDF");
      const blob = await resp.blob();
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objUrl; a.download = caseId + "-dossier.pdf";
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(objUrl), 5000);
      return true;
    },
    audit(limit) { return this.request("GET", "/api/v1/audit", undefined, { query: "limit=" + (limit || 100) }); }
  };

  function safeSessionGet(key) {
    try { return sessionStorage.getItem(key) || ""; } catch (_) { return ""; }
  }
  function safeSessionSet(key, value) {
    try { sessionStorage.setItem(key, value); } catch (_) { /* storage unavailable */ }
  }

  global.UIIICRDE = global.UIIICRDE || {};
  global.UIIICRDE.Bridge = Bridge;
  global.UIIICRDE.ApiError = ApiError;
  global.UIIICRDE.MAX_EVIDENCE_BYTES = MAX_EVIDENCE_BYTES;
})(window);
