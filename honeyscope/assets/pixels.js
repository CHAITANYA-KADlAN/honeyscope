/* PixelField: a grain of tiny pixels fills the page background. Pixels near the cursor light up in an amber-orange-yellow gradient
   and fade out behind it as a trail. Plain 2D canvas (cheap), respects reduced motion, and follows the dark/light theme. */
function PixelField(win, container, opts) {
  var doc = win.document;
  var o = Object.assign({pitch: 7, size: 2, radius: 190, decay: 0.42, twinkle: 4}, opts);
  var base = doc.createElement('canvas'), lit = doc.createElement('canvas');
  base.className = lit.className = 'hs-canvas';
  container.appendChild(base);
  container.appendChild(lit);
  var bctx = base.getContext('2d'), lctx = lit.getContext('2d');
  var st = {w: 0, h: 0, dpr: 1, cols: 0, rows: 0, b: new Float32Array(0), rnd: new Float32Array(0), jx: new Float32Array(0), jy: new Float32Array(0),
    mx: -1e4, my: -1e4, has: false, last: 0, raf: 0, light: false, lut: [], mode: 'lighter'};
  var reduced = function () { return !!(win.matchMedia && win.matchMedia('(prefers-reduced-motion: reduce)').matches); };
  var STOPS = {dark: [[0, [165, 52, 8]], [0.45, [245, 150, 30]], [0.78, [250, 192, 62]], [1, [255, 238, 182]]], light: [[0, [190, 70, 5]], [0.5, [225, 125, 10]], [1, [245, 172, 30]]]};
  function buildLut() {
    var stops = STOPS[st.light ? 'light' : 'dark'];
    st.lut = [];
    for (var i = 0; i < 24; i++) {
      var v = i / 23, a = 0, b = 1;
      while (b < stops.length - 1 && stops[b][0] < v) b++;
      a = b - 1;
      var span = stops[b][0] - stops[a][0] || 1, t = Math.min(1, Math.max(0, (v - stops[a][0]) / span)), c = [0, 1, 2].map(function (k) { return Math.round(stops[a][1][k] + (stops[b][1][k] - stops[a][1][k]) * t); });
      st.lut.push('rgba(' + c[0] + ',' + c[1] + ',' + c[2] + ',' + Math.min(1, (st.light ? 0.08 : 0.06) + v * 1.1).toFixed(2) + ')');
    }
    st.mode = st.light ? 'source-over' : 'lighter';
  }
  function drawBase() {
    bctx.setTransform(st.dpr, 0, 0, st.dpr, 0, 0);
    bctx.clearRect(0, 0, st.w, st.h);
    var rgb = st.light ? '110,80,30' : '255,205,130', buckets = 6, p = o.pitch;
    for (var k = 0; k < buckets; k++) {
      bctx.fillStyle = 'rgba(' + rgb + ',' + ((st.light ? 0.05 : 0.035) + k * (st.light ? 0.022 : 0.018)).toFixed(3) + ')';
      for (var i = 0; i < st.rnd.length; i++) {
        if (Math.min(buckets - 1, (st.rnd[i] * buckets) | 0) !== k) continue;
        bctx.fillRect((i % st.cols) * p + st.jx[i], ((i / st.cols) | 0) * p + st.jy[i], o.size, o.size);
      }
    }
  }
  function measure() {
    st.dpr = Math.min(win.devicePixelRatio || 1, 2);
    st.w = container.clientWidth || win.innerWidth;
    st.h = container.clientHeight || win.innerHeight;
    [base, lit].forEach(function (c) { c.width = Math.round(st.w * st.dpr); c.height = Math.round(st.h * st.dpr); });
    st.cols = Math.ceil(st.w / o.pitch) + 1;
    st.rows = Math.ceil(st.h / o.pitch) + 1;
    var n = st.cols * st.rows;
    st.b = new Float32Array(n); st.rnd = new Float32Array(n); st.jx = new Float32Array(n); st.jy = new Float32Array(n);
    for (var i = 0; i < n; i++) {
      var h1 = Math.sin(i * 12.9898) * 43758.5453, h2 = Math.sin(i * 78.233) * 12345.678, h3 = Math.sin(i * 39.346) * 24634.6345;
      st.rnd[i] = h1 - Math.floor(h1); st.jx[i] = (h2 - Math.floor(h2)) * (o.pitch - o.size); st.jy[i] = (h3 - Math.floor(h3)) * (o.pitch - o.size);
    }
    drawBase(); wake();
  }
  function tick(now) {
    st.raf = 0;
    if (doc.hidden) return;
    var dt = st.last ? Math.min((now - st.last) / 1000, 0.05) : 0.016, k = Math.exp(-dt / o.decay), b = st.b, n = b.length, p = o.pitch, R = o.radius, cols = st.cols, any = false;
    st.last = now;
    if (st.has) {
      var c0 = Math.max(0, ((st.mx - R) / p) | 0), c1 = Math.min(cols - 1, ((st.mx + R) / p) | 0), r0 = Math.max(0, ((st.my - R) / p) | 0), r1 = Math.min(st.rows - 1, ((st.my + R) / p) | 0);
      for (var r = r0; r <= r1; r++) {
        for (var c = c0; c <= c1; c++) {
          var i = r * cols + c, dx = c * p + p / 2 - st.mx, dy = r * p + p / 2 - st.my, d = Math.sqrt(dx * dx + dy * dy);
          if (d >= R) continue;
          var f = 1 - d / R;
          if (st.rnd[i] > 0.22 + 0.78 * f) continue;  // sparse sparkle at the edge, solid glow near the cursor
          var v = f * f * (3 - 2 * f) * (0.62 + 0.38 * (1 - st.rnd[i]));
          if (v > b[i]) b[i] = v;
        }
      }
    }
    if (!reduced()) for (var t = 0; t < o.twinkle; t++) { var j = (Math.random() * n) | 0; b[j] = Math.max(b[j], 0.3 + 0.3 * Math.random()); }
    lctx.setTransform(st.dpr, 0, 0, st.dpr, 0, 0);
    lctx.clearRect(0, 0, st.w, st.h);
    lctx.globalCompositeOperation = st.mode;
    var last = -1;
    for (var q = 0; q < n; q++) {
      var val = b[q];
      if (val < 0.02) { b[q] = 0; continue; }
      b[q] = val *= k;
      any = true;
      var li = (val * 23) | 0;
      if (li !== last) { lctx.fillStyle = st.lut[li]; last = li; }
      var s = val > 0.8 ? o.size + 1 : o.size;
      lctx.fillRect((q % cols) * p + st.jx[q] - (s - o.size) / 2, ((q / cols) | 0) * p + st.jy[q] - (s - o.size) / 2, s, s);
    }
    if (any || st.has || !reduced()) st.raf = win.requestAnimationFrame(tick);
  }
  function wake() { if (!st.raf && !doc.hidden) { st.last = 0; st.raf = win.requestAnimationFrame(tick); } }
  function onMove(e) { st.mx = e.clientX; st.my = e.clientY; st.has = true; wake(); }
  function onLeave() { st.has = false; }
  buildLut();
  var ro = new win.ResizeObserver(measure);
  ro.observe(container);
  measure();
  doc.addEventListener('visibilitychange', wake);
  win.addEventListener('pointermove', onMove, {passive: true});
  doc.documentElement.addEventListener('pointerleave', onLeave);
  return {
    setTheme: function (mode) { var light = mode === 'light'; if (light === st.light) return; st.light = light; buildLut(); drawBase(); wake(); },
    destroy: function () {
      win.cancelAnimationFrame(st.raf); ro.disconnect(); doc.removeEventListener('visibilitychange', wake);
      win.removeEventListener('pointermove', onMove); doc.documentElement.removeEventListener('pointerleave', onLeave); base.remove(); lit.remove();
    }
  };
}
