/* UIIICRDE v4.4.0 — Liquid-Aurora ThinkingPill (WebGL + CSS fallback). */
(function (global) {
  "use strict";
  const LOOP = 12, STOPS = 10, FONT = 0.34, TAU = Math.PI * 2;
  const PRESETS = {
    thinking: { label: "Thinking", speed: 1.0, active: true, dots: true, shimmer: true, colors: ["#b4501a", "#b07a0c", "#86a032", "#52b06a", "#19a7b5", "#075a8c", "#4a5cb0", "#9a35ad", "#8a06a2", "#560a9e"] },
    searching: { label: "Searching", speed: 1.6, active: true, dots: true, shimmer: true, colors: ["#0b5f8a", "#139fb8", "#2f7cf2", "#5a4cf0", "#3b1fa8"] },
    reasoning: { label: "Reasoning", speed: 1.15, active: true, dots: true, shimmer: true, colors: ["#064e3b", "#059669", "#10b981", "#34d399", "#0ea5e9", "#1d4ed8", "#312e81"] },
    researching: { label: "Researching", speed: 1.35, active: true, dots: true, shimmer: true, colors: ["#0f766e", "#14b8a6", "#06b6d4", "#3b82f6", "#6366f1", "#4338ca"] },
    correlating: { label: "Correlating", speed: 1.25, active: true, dots: true, shimmer: true, colors: ["#b8401a", "#d9792a", "#e0a640", "#d2507a", "#8a1f6e"] },
    solving: { label: "Solving", speed: 1.45, active: true, dots: true, shimmer: true, colors: ["#047857", "#10b981", "#34d399", "#2dd4bf", "#38bdf8", "#0284c7"] },
    resolving: { label: "Resolving", speed: 1.3, active: true, dots: true, shimmer: true, colors: ["#15803d", "#22c55e", "#34d399", "#14b8a6", "#0ea5e9"] },
    done: { label: "Standby", speed: 0.6, active: false, dots: false, shimmer: false, colors: ["#064e3b", "#10b981", "#0ea5e9", "#312e81"] }
  };
  const VERT = "attribute vec2 aPos; void main() { gl_Position = vec4(aPos, 0.0, 1.0); }";
  const FRAG = `precision highp float;
uniform vec2 uRes; uniform float uPx; uniform float uPh; uniform float uOn; uniform vec3 uCol[${STOPS}];
const float TAU = 6.2831853;
vec3 palette(float x) {
  x = clamp(x, 0.0, 1.0) * ${STOPS - 1}.0; vec3 c = uCol[0];
  for (int i = 1; i < ${STOPS}; i++) { float f = clamp(x - float(i - 1), 0.0, 1.0); c = mix(c, uCol[i], f * f * (3.0 - 2.0 * f)); }
  return c;
}
float crest(float u, float ph) {
  float e = 0.4873 + 0.1265 * sin(TAU * 0.6 * u - 2.6533) + 0.2222 * sin(TAU * 1.1 * u - 0.4660) + 0.1004 * sin(TAU * 1.7 * u + 0.2938) + 0.0232 * sin(TAU * 2.4 * u - 2.7535) + 0.040 * exp(-pow((u - 0.14) / 0.075, 2.0)) + 0.015 * exp(-pow((u - 0.8) / 0.1, 2.0));
  float r = 0.060 * (sin(TAU * 1.15 * u - 3.0 * ph + 0.7) - sin(TAU * 1.15 * u + 0.7)) + 0.040 * (sin(TAU * 1.9 * u + 4.0 * ph + 1.9) - sin(TAU * 1.9 * u + 1.9)) + 0.018 * (sin(TAU * 3.1 * u - 6.0 * ph + 2.5) - sin(TAU * 3.1 * u + 2.5)) + 0.020 * (sin(ph + 0.4) - sin(0.4));
  return e + r;
}
float hash(vec2 p) { return fract(sin(dot(p, vec2(12.9898, 78.233))) * 43758.5453); }
void main() {
  vec2 fc = vec2(gl_FragCoord.x, uRes.y - gl_FragCoord.y); float H = uRes.y; float u = fc.x / uRes.x; float y = fc.y / H; float ph = uPh;
  float R = 0.5 * H; vec2 q = abs(fc - 0.5 * uRes) - vec2(0.5 * uRes.x - R, 0.0); float sd = length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - R; float din = max(-sd, 0.0) / H;
  float e = crest(u, ph); float d = y - e; float mid = exp(-pow((u - 0.5) / 0.15, 2.0));
  float hx = u + mid * (0.04 - 0.17 * smoothstep(0.0, 0.22, d)) + 0.070 * (sin(TAU * 0.8 * u - ph + 1.0) - sin(TAU * 0.8 * u + 1.0)) + 0.035 * (sin(TAU * 1.7 * u + 2.0 * ph + 0.3) - sin(TAU * 1.7 * u + 0.3)) + 0.030 * (sin(TAU * 1.15 * u - 3.0 * ph + 0.7) - sin(TAU * 1.15 * u + 0.7));
  vec3 c = palette(hx);
  c *= 1.0 + 0.15 * (sin(TAU * 1.4 * u - 3.0 * ph) - sin(TAU * 1.4 * u)) + 0.07 * (sin(TAU * 2.3 * u + 4.0 * ph + 1.2) - sin(TAU * 2.3 * u + 1.2));
  vec3 ink = vec3(0.035, 0.045, 0.075); vec3 col = ink;
  float haze = exp(-pow((u - 0.52) / 0.09, 2.0)); float up = max(-d, 0.0) / (1.0 + 1.6 * haze);
  col += uOn * pow(c, vec3(2.6)) * 1.0 * exp(-up / 0.03); col += uOn * c * (0.06 + 0.05 * haze) * exp(-up / 0.07);
  float body = smoothstep(0.004 - 0.034 * haze, 0.045 + 0.04 * haze, d);
  float frost = 1.0 - (1.0 - smoothstep(0.03, 0.4, d)) * (1.0 - 0.85 * smoothstep(0.6, 0.76, y));
  float lum = mix(0.53, 0.60, smoothstep(0.65, 0.9, y)) + 0.03 * sin(ph * 2.0 + 0.5) * smoothstep(0.4, 0.9, y);
  vec3 chroma = c / max(dot(c, vec3(0.3333)), 0.06); float stain = mix(0.24, 0.06, smoothstep(0.72, 0.97, y)) * (1.0 + 0.9 * smoothstep(0.6, 0.95, u));
  vec3 milk = lum * mix(vec3(1.0), chroma, stain); vec3 band = mix(c, milk, frost);
  float rib = d - 0.11 - 0.035 * sin(TAU * 1.6 * u + 3.0 * ph + 0.8) - 0.02 * sin(TAU * 2.7 * u - 5.0 * ph);
  band += c * 0.11 * exp(-rib * rib / 0.0025) * (0.6 + 0.4 * sin(TAU * 0.9 * u - 2.0 * ph + 2.0));
  col = mix(col, band, body * uOn);
  vec3 rest = mix(ink, vec3(0.14, 0.18, 0.22), smoothstep(0.35, 1.0, y) * 0.55); col = mix(rest, col, uOn);
  float low = smoothstep(0.4, 0.95, y); vec3 rimTint = mix(vec3(0.38, 0.46, 0.50), vec3(0.95), low);
  float inner = exp(-din / mix(0.035, 0.065, low)) * mix(0.42, 0.75, low); col = mix(col, rimTint, clamp(inner, 0.0, 1.0));
  float line = exp(-max(-sd, 0.0) / (1.0 * uPx)); col = mix(col, mix(vec3(0.30, 0.36, 0.42), vec3(0.92), low), line * 0.8);
  col += (hash(fc) - 0.5) * (2.5 / 255.0); col = clamp(col, 0.0, 1.0); float a = clamp(0.5 - sd, 0.0, 1.0);
  gl_FragColor = vec4(col * a, a);
}`;
  function parseHex(hex) {
    const m = String(hex || "").trim().match(/^#([0-9a-f]{3}|[0-9a-f]{6})$/i);
    if (!m) return [0.2, 0.8, 0.6];
    const h = m[1].length === 3 ? m[1].replace(/./g, "$&$&") : m[1];
    return [parseInt(h.slice(0, 2), 16) / 255, parseInt(h.slice(2, 4), 16) / 255, parseInt(h.slice(4, 6), 16) / 255];
  }
  function resample(colors) {
    const src = (colors && colors.length ? colors : PRESETS.thinking.colors).map(parseHex);
    if (src.length === 1) src.push(src[0]);
    const out = new Float32Array(STOPS * 3);
    for (let i = 0; i < STOPS; i++) {
      const x = (i / (STOPS - 1)) * (src.length - 1), a = Math.floor(x), b = Math.min(a + 1, src.length - 1), f = x - a;
      for (let k = 0; k < 3; k++) out[i * 3 + k] = src[a][k] * (1 - f) + src[b][k] * f;
    }
    return out;
  }
  function compileShader(gl, type, src) {
    const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s);
    return gl.getShaderParameter(s, gl.COMPILE_STATUS) ? s : null;
  }
  function mount(container, options) {
    if (!container) return null;
    const opts = Object.assign({ width: 176, height: 50, phase: "reasoning" }, options || {});
    let preset = PRESETS[opts.phase] || PRESETS.reasoning;
    let state = { label: opts.label || preset.label, speed: opts.speed ?? preset.speed, active: opts.active ?? preset.active, dots: opts.dots ?? preset.dots, shimmer: opts.shimmer ?? preset.shimmer, colors: opts.colors || preset.colors };
    const w = opts.width, h = opts.height || Math.round(w * 0.3), radius = h / 2;
    container.innerHTML = ""; container.classList.add("tp-root"); container.style.width = w + "px"; container.style.height = h + "px"; container.style.borderRadius = radius + "px"; container.setAttribute("role", "status"); container.setAttribute("aria-live", "polite");
    const fallbackEl = document.createElement("div"); fallbackEl.className = "tp-fallback"; fallbackEl.style.borderRadius = radius + "px";
    const sweepEl = document.createElement("div"); sweepEl.className = "tp-sweep"; fallbackEl.appendChild(sweepEl);
    const maskTop = document.createElement("div"); maskTop.className = "tp-mask-top"; fallbackEl.appendChild(maskTop);
    const maskBot = document.createElement("div"); maskBot.className = "tp-mask-bot"; fallbackEl.appendChild(maskBot);
    const rimEl = document.createElement("div"); rimEl.className = "tp-rim"; rimEl.style.borderRadius = radius + "px"; fallbackEl.appendChild(rimEl);
    container.appendChild(fallbackEl);
    const canvas = document.createElement("canvas"); canvas.className = "tp-canvas"; canvas.setAttribute("aria-hidden", "true"); container.appendChild(canvas);
    const textWrap = document.createElement("div"); textWrap.className = "tp-text"; textWrap.style.fontSize = Math.max(11, Math.round(h * FONT)) + "px";
    const textInner = document.createElement("span"); textInner.className = "tp-text-inner";
    const labelSpan = document.createElement("span"); labelSpan.className = "tp-label";
    const labelBase = document.createElement("span"); const shimmerSpan = document.createElement("span"); shimmerSpan.className = "tp-shimmer"; shimmerSpan.setAttribute("aria-hidden", "true");
    labelSpan.appendChild(labelBase); labelSpan.appendChild(shimmerSpan);
    const dotsWrap = document.createElement("span"); dotsWrap.className = "tp-dots"; dotsWrap.setAttribute("aria-hidden", "true");
    const dotEls = [0, 1, 2].map(() => { const d = document.createElement("span"); d.textContent = "."; dotsWrap.appendChild(d); return d; });
    textInner.appendChild(labelSpan); textInner.appendChild(dotsWrap); textWrap.appendChild(textInner); container.appendChild(textWrap);
    const gl = canvas.getContext("webgl", { premultipliedAlpha: true, alpha: true, antialias: false });
    const dpr = Math.min(window.devicePixelRatio || 1, 2), pw = Math.round(w * dpr), phh = Math.round(h * dpr);
    let prog = null, uRes = null, uPx = null, uPh = null, uOn = null, uCol = null, useWebGL = false;
    if (gl) {
      const vs = compileShader(gl, gl.VERTEX_SHADER, VERT), fs = compileShader(gl, gl.FRAGMENT_SHADER, FRAG);
      if (vs && fs) {
        prog = gl.createProgram(); gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
        if (gl.getProgramParameter(prog, gl.LINK_STATUS)) {
          gl.useProgram(prog); const buf = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, buf);
          gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
          const loc = gl.getAttribLocation(prog, "aPos"); gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
          uRes = gl.getUniformLocation(prog, "uRes"); uPx = gl.getUniformLocation(prog, "uPx"); uPh = gl.getUniformLocation(prog, "uPh"); uOn = gl.getUniformLocation(prog, "uOn"); uCol = gl.getUniformLocation(prog, "uCol");
          canvas.width = pw; canvas.height = phh; gl.viewport(0, 0, pw, phh); gl.clearColor(0, 0, 0, 0); useWebGL = true;
        }
      }
    }
    fallbackEl.hidden = useWebGL; canvas.hidden = !useWebGL;
    let raf = 0, destroyed = false, on = state.active ? 1 : 0, last = performance.now(); const start = last;
    function syncVisuals() {
      labelBase.textContent = state.label; shimmerSpan.textContent = state.label; shimmerSpan.hidden = !state.shimmer; dotsWrap.hidden = !state.dots;
      if (useWebGL && uCol) { gl.useProgram(prog); gl.uniform3fv(uCol, resample(state.colors)); }
      else { sweepEl.style.backgroundImage = "linear-gradient(90deg, " + state.colors.join(", ") + ", " + state.colors[0] + ")"; sweepEl.style.opacity = state.active ? "1" : "0"; maskBot.style.opacity = state.active ? "1" : "0"; textInner.style.opacity = state.active ? "1" : "0.68"; }
    }
    function frame(now) {
      if (destroyed) return; raf = 0;
      const t = ((now - start) / 1000) * Math.max(state.speed, 0), ph = (TAU * (((t % LOOP) + LOOP) % LOOP)) / LOOP;
      const target = state.active ? 1 : 0, dt = Math.min((now - last) / 1000, 0.1); last = now;
      on = on + (target - on) * (1 - Math.exp(-dt * 6)); if (Math.abs(target - on) < 0.002) on = target;
      if (useWebGL && prog) { gl.clear(gl.COLOR_BUFFER_BIT); gl.uniform2f(uRes, pw, phh); gl.uniform1f(uPx, dpr); gl.uniform1f(uPh, ph); gl.uniform1f(uOn, on); gl.drawArrays(gl.TRIANGLES, 0, 3); }
      const live = state.active;
      dotEls.forEach((el, i) => { const wave = live ? 0.5 + 0.5 * Math.cos(ph * 8 + 0.95 - i * 0.95) : 1; el.style.opacity = String(0.4 + 0.6 * wave); el.style.transform = live ? "translateY(" + (-0.04 * wave * wave).toFixed(4) + "em)" : ""; });
      if (state.shimmer) { const g = live ? ((ph / TAU) * 2) % 1 : 0; shimmerSpan.style.backgroundPosition = (100 - Math.min(g * 1.6, 1) * 100).toFixed(2) + "% 0"; }
      textInner.style.opacity = String(0.65 + 0.35 * on);
      if (container.isConnected && (live || on !== target)) raf = requestAnimationFrame(frame);
    }
    syncVisuals(); raf = requestAnimationFrame(frame);
    return {
      setPhase(phaseName, customLabel) {
        const next = PRESETS[phaseName] || PRESETS.thinking;
        state = { label: customLabel || next.label, speed: next.speed, active: next.active, dots: next.dots, shimmer: next.shimmer, colors: next.colors };
        syncVisuals(); if (!raf && !destroyed) { last = performance.now(); raf = requestAnimationFrame(frame); }
      },
      destroy() { destroyed = true; if (raf) cancelAnimationFrame(raf); }
    };
  }
  global.UIIICRDE = global.UIIICRDE || {}; global.UIIICRDE.ThinkingPill = { mount, PRESETS };
})(window);
