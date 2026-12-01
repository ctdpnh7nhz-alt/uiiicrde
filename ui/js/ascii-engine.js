/* UIIICRDE v4.4.0 — Animated ASCII Art Shader Canvas (21st.dev inspired). */
(function (global) {
  "use strict";
  const RAMP = " .'`^\",:;Il!i><~+_-?][}{1)(|/tfjrxnuvczXYUJCLQ0OZmwqpdbkhao*#MW&8%B@$";
  function mount(canvas, options) {
    if (!canvas) return null;
    const opts = Object.assign({ cols: 68, rows: 28, fontSize: 10, bg: "#05070a", speed: 1.0 }, options || {});
    const ctx = canvas.getContext("2d"); if (!ctx) return null;
    const cellW = Math.round(opts.fontSize * 0.64), cellH = Math.round(opts.fontSize * 1.12), dpr = Math.min(window.devicePixelRatio || 1, 2);
    const cssW = opts.cols * cellW, cssH = opts.rows * cellH;
    canvas.width = cssW * dpr; canvas.height = cssH * dpr; canvas.style.width = cssW + "px"; canvas.style.height = cssH + "px";
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.font = opts.fontSize + 'px "UIIICRDE Mono", Consolas, monospace'; ctx.textBaseline = "top";
    let raf = 0, destroyed = false; const t0 = performance.now();
    function draw(now) {
      if (destroyed || !canvas.isConnected) return;
      const t = ((now - t0) / 1000) * opts.speed;
      ctx.fillStyle = opts.bg; ctx.fillRect(0, 0, cssW, cssH);
      const cx = opts.cols * 0.5, cy = opts.rows * 0.5, radius = Math.min(opts.cols * 0.34, opts.rows * 0.44);
      for (let r = 0; r < opts.rows; r++) {
        for (let c = 0; c < opts.cols; c++) {
          const nx = (c - cx) / (radius * 1.75), ny = (r - cy) / radius, dist2 = nx * nx + ny * ny;
          let lum = 0, isBlade = false;
          if (Math.sin(c * 0.22 + t * 2.1) * Math.cos(r * 0.35 - t * 1.4) > 0.72) lum = 0.14;
          if (dist2 <= 1.0) {
            const nz = Math.sqrt(Math.max(0, 1.0 - dist2)), lon = Math.atan2(nx, nz) + t * 0.85, lat = Math.asin(Math.max(-1, Math.min(1, ny)));
            const meridians = Math.pow(Math.abs(Math.cos(lon * 6.0)), 14), parallels = Math.pow(Math.abs(Math.cos(lat * 5.0)), 14);
            const continent = Math.sin(lon * 2.4 + Math.cos(lat * 3.1)) * Math.cos(lat * 2.2 - lon * 1.3);
            const rim = Math.pow(1.0 - nz, 2.2) * 0.65, light = Math.max(0.08, nx * -0.35 + ny * -0.35 + nz * 0.88);
            lum = Math.max(lum, (0.18 + (continent > 0.15 ? 0.38 : 0.06) + meridians * 0.42 + parallels * 0.32) * light + rim);
          }
          if (Math.abs(c - cx) < 1.15 && Math.abs(r - cy) < opts.rows * 0.46) { lum = Math.max(lum, 0.72 + 0.28 * Math.sin(r * 0.55 - t * 5.5)); isBlade = true; }
          if (lum > 0.08) {
            const ch = RAMP[Math.min(RAMP.length - 1, Math.max(1, Math.floor(lum * (RAMP.length - 1))))];
            ctx.fillStyle = isBlade ? "rgba(110, 231, 183, " + Math.min(1, lum + 0.15).toFixed(2) + ")"
              : (dist2 <= 1.0 ? (lum > 0.58 ? "rgba(52, 211, 153, " + Math.min(0.95, lum).toFixed(2) + ")" : "rgba(148, 197, 224, " + Math.min(0.75, lum * 0.95).toFixed(2) + ")") : "rgba(52, 211, 153, 0.16)");
            ctx.fillText(ch, c * cellW, r * cellH);
          }
        }
      }
      const scanY = (t * 48) % cssH, grad = ctx.createLinearGradient(0, scanY - 14, 0, scanY + 14);
      grad.addColorStop(0, "rgba(52, 211, 153, 0)"); grad.addColorStop(0.5, "rgba(52, 211, 153, 0.08)"); grad.addColorStop(1, "rgba(52, 211, 153, 0)");
      ctx.fillStyle = grad; ctx.fillRect(0, scanY - 14, cssW, 28);
      raf = requestAnimationFrame(draw);
    }
    raf = requestAnimationFrame(draw);
    return { destroy() { destroyed = true; if (raf) cancelAnimationFrame(raf); } };
  }
  global.UIIICRDE = global.UIIICRDE || {}; global.UIIICRDE.AsciiEngine = { mount };
})(window);
