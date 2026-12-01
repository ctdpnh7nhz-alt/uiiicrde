/* UIIICRDE v4.4.0 — Interactive 3D Dotted Obsidian Globe (21st.dev inspired). */
(function (global) {
  "use strict";
  function mount(canvas, options) {
    if (!canvas) return null;
    const opts = Object.assign({ lat: 48.85837, lon: 2.29448 }, options || {});
    const ctx = canvas.getContext("2d"); if (!ctx) return null;
    const dpr = Math.min(window.devicePixelRatio || 1, 2), size = 280;
    canvas.width = size * dpr; canvas.height = size * dpr; canvas.style.width = size + "px"; canvas.style.height = size + "px";
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const dots = [], N = 420, golden = Math.PI * (3 - Math.sqrt(5));
    for (let i = 0; i < N; i++) {
      const y = 1 - (i / (N - 1)) * 2, r = Math.sqrt(1 - y * y), theta = golden * i, x = Math.cos(theta) * r, z = Math.sin(theta) * r;
      const lat = Math.asin(y), lon = Math.atan2(z, x);
      dots.push({ x, y, z, land: Math.sin(lon * 2.3 + Math.cos(lat * 3.2)) * Math.cos(lat * 2.1 - lon * 1.4) > 0.08 });
    }
    let rotY = -(opts.lon * Math.PI) / 180, rotX = (opts.lat * Math.PI) / 180 * 0.55, dragging = false, lastX = 0, lastY = 0, targetLat = opts.lat, targetLon = opts.lon, raf = 0, destroyed = false;
    const t0 = performance.now();
    function project(latDeg, lonDeg) {
      const la = (latDeg * Math.PI) / 180, lo = (lonDeg * Math.PI) / 180;
      const x0 = Math.cos(la) * Math.sin(lo), y0 = -Math.sin(la), z0 = Math.cos(la) * Math.cos(lo);
      const cy = Math.cos(rotY), sy = Math.sin(rotY), x1 = x0 * cy + z0 * sy, z1 = -x0 * sy + z0 * cy;
      const cx = Math.cos(rotX), sx = Math.sin(rotX);
      return { x: x1, y: y0 * cx - z1 * sx, z: y0 * sx + z1 * cx };
    }
    function draw(now) {
      if (destroyed || !canvas.isConnected) return;
      const t = (now - t0) / 1000; if (!dragging) rotY += 0.0032;
      ctx.clearRect(0, 0, size, size);
      const cx = size / 2, cy = size / 2, R = size * 0.41;
      const halo = ctx.createRadialGradient(cx, cy, R * 0.4, cx, cy, R * 1.18);
      halo.addColorStop(0, "rgba(52, 211, 153, 0.08)"); halo.addColorStop(0.7, "rgba(14, 165, 233, 0.04)"); halo.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(cx, cy, R * 1.18, 0, Math.PI * 2); ctx.fill();
      ctx.fillStyle = "rgba(10, 14, 20, 0.92)"; ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.fill();
      ctx.strokeStyle = "rgba(52, 211, 153, 0.28)"; ctx.lineWidth = 1; ctx.stroke();
      const cosy = Math.cos(rotY), siny = Math.sin(rotY), cosx = Math.cos(rotX), sinx = Math.sin(rotX);
      for (let i = 0; i < dots.length; i++) {
        const d = dots[i], x1 = d.x * cosy + d.z * siny, z1 = -d.x * siny + d.z * cosy, y2 = d.y * cosx - z1 * sinx, z2 = d.y * sinx + z1 * cosx;
        if (z2 < -0.05) continue;
        const alpha = Math.max(0.1, (z2 + 0.15) * (d.land ? 0.82 : 0.24));
        ctx.fillStyle = d.land ? "rgba(52, 211, 153, " + alpha.toFixed(2) + ")" : "rgba(148, 163, 184, " + alpha.toFixed(2) + ")";
        ctx.beginPath(); ctx.arc(cx + x1 * R, cy + y2 * R, d.land ? 1.55 : 0.95, 0, Math.PI * 2); ctx.fill();
      }
      const p = project(targetLat, targetLon);
      if (p.z > -0.1) {
        const px = cx + p.x * R, py = cy + p.y * R, pulse = 5 + 6 * ((t * 1.2) % 1);
        ctx.strokeStyle = "rgba(52, 211, 153, " + (1 - ((t * 1.2) % 1)).toFixed(2) + ")"; ctx.lineWidth = 1.4;
        ctx.beginPath(); ctx.arc(px, py, pulse, 0, Math.PI * 2); ctx.stroke();
        ctx.fillStyle = "#6ee7b7"; ctx.beginPath(); ctx.arc(px, py, 3.6, 0, Math.PI * 2); ctx.fill();
      }
      raf = requestAnimationFrame(draw);
    }
    canvas.addEventListener("pointerdown", (e) => { dragging = true; lastX = e.clientX; lastY = e.clientY; canvas.setPointerCapture(e.pointerId); });
    canvas.addEventListener("pointermove", (e) => { if (!dragging) return; rotY += (e.clientX - lastX) * 0.008; rotX = Math.max(-1.2, Math.min(1.2, rotX + (e.clientY - lastY) * 0.008)); lastX = e.clientX; lastY = e.clientY; });
    canvas.addEventListener("pointerup", () => { dragging = false; });
    raf = requestAnimationFrame(draw);
    return { focus(lat, lon) { targetLat = lat; targetLon = lon; rotY = -(lon * Math.PI) / 180; rotX = (lat * Math.PI) / 180 * 0.55; }, destroy() { destroyed = true; if (raf) cancelAnimationFrame(raf); } };
  }
  global.UIIICRDE = global.UIIICRDE || {}; global.UIIICRDE.GlobeCanvas = { mount };
})(window);
