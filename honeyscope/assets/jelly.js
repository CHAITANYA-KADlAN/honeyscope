/* JellyRadio: vanilla-JS port of the React Bits <JellyRadio /> component (reactbits.dev). The `motion` library's springs are
   replaced by a small damped-spring integrator with the same parameters (swell, barge, shrink, jelly, bounce, stagger, stiffness). */
function JellyRadio(win, root, o) {
  var doc = win.document;
  var c = Object.assign({items: [], size: 'md', gap: 8, radius: 18, swell: 0.2, barge: 6, shrink: 0.05, jelly: 1, bounce: 0.25, stagger: 22, stiffness: 580,
    chipColor: '#27272a', activeColor: '#f5f5f5', textColor: '#f5f5f5', activeTextColor: '#18181b', ariaLabel: 'Options', onChange: null}, o);
  var list = c.items.map(function (it) { return typeof it === 'string' ? {value: it, label: it} : it; });
  var sz = {sm: [28, 12, 12], md: [36, 13, 16], lg: [44, 14, 20]}[c.size] || [36, 13, 16];
  var at = Math.max(0, list.findIndex(function (it) { return it.value === c.value; })), applied = at, widths = [], raf = 0, last = 0;
  var reduced = function () { return !!(win.matchMedia && win.matchMedia('(prefers-reduced-motion: reduce)').matches); };
  root.className = 'jelly-radio'; root.setAttribute('role', 'radiogroup'); root.setAttribute('aria-label', c.ariaLabel);
  var vars = {'--jr-chip': c.chipColor, '--jr-active': c.activeColor, '--jr-text': c.textColor, '--jr-active-text': c.activeTextColor, '--jr-gap': c.gap + 'px',
    '--jr-radius': c.radius + 'px', '--jr-h': sz[0] + 'px', '--jr-font': sz[1] + 'px', '--jr-px': sz[2] + 'px'};
  Object.keys(vars).forEach(function (k) { root.style.setProperty(k, vars[k]); });
  var val = function (v) { return {v: v, t: v, vel: 0, k: 580, m: 0.9, c: 30, at: 0}; };
  var spring = function (k, m, b) { return {k: k, m: m, c: 2 * Math.sqrt(k * m) * (1 - b)}; };
  var jump = function (a, x) { a.v = a.t = x; a.vel = 0; a.at = 0; };
  var go = function (a, x, s, delay, now) { a.t = x; a.k = s.k; a.m = s.m; a.c = s.c; a.at = now + delay; };
  var chips = list.map(function (it, i) {
    var el = doc.createElement('button');
    el.type = 'button'; el.className = 'jelly-radio__chip'; el.setAttribute('role', 'radio'); el.disabled = !!it.disabled;
    var skin = doc.createElement('span'); skin.className = 'jelly-radio__skin';
    var lab = doc.createElement('span'); lab.className = 'jelly-radio__label'; lab.textContent = it.label;
    skin.appendChild(lab); el.appendChild(skin); root.appendChild(el);
    el.addEventListener('click', function (e) { commit(i, e.detail === 0); });
    el.addEventListener('keydown', function (e) { keys(e, i); });
    return {el: el, x: val(0), sx: val(1), sy: val(1)};
  });
  var paint = function () { chips.forEach(function (ch) { ch.el.style.transform = 'translateX(' + ch.x.v + 'px) scale(' + ch.sx.v + ',' + ch.sy.v + ')'; }); };
  var attrs = function () {
    chips.forEach(function (ch, i) { ch.el.setAttribute('aria-checked', i === at ? 'true' : 'false'); ch.el.tabIndex = i === at ? 0 : -1; ch.el.setAttribute('data-on', i === at ? 'true' : 'false'); });
  };
  var frame = function (now) {
    raf = 0;
    var dt = last ? Math.min(0.05, (now - last) / 1000) : 0.016, busy = false;
    last = now;
    chips.forEach(function (ch) {
      [ch.x, ch.sx, ch.sy].forEach(function (a) {
        if (now < a.at) { busy = true; return; }
        if (a.v === a.t && !a.vel) return;
        for (var rem = dt; rem > 0;) { var h = Math.min(rem, 0.004); a.vel += ((-a.k * (a.v - a.t) - a.c * a.vel) / a.m) * h; a.v += a.vel * h; rem -= h; }
        if (Math.abs(a.v - a.t) < 0.0005 && Math.abs(a.vel) < 0.005) { a.v = a.t; a.vel = 0; } else busy = true;
      });
    });
    paint();
    if (busy) raf = win.requestAnimationFrame(frame);
  };
  var kick = function () { if (!raf) { last = 0; raf = win.requestAnimationFrame(frame); } };
  var apply = function (sel, instant) {
    var rtl = win.getComputedStyle(root).direction === 'rtl', push = ((widths[sel] || 0) * c.swell) / 2 + c.barge, now = win.performance.now(), j = c.jelly;
    chips.forEach(function (ch, i) {
      var on = i === sel, far = Math.abs(i - sel), x = Math.sign(i - sel) * (rtl ? -1 : 1) * push, s = on ? 1 + c.swell : 1 - c.shrink;
      if (instant || reduced()) { jump(ch.x, x); jump(ch.sx, s); jump(ch.sy, s); return; }
      var k = c.stiffness * (1 - 0.12 * Math.min(far, 3)), flying = [ch.x, ch.sx, ch.sy].some(function (a) { return a.v !== a.t || a.vel !== 0 || now < a.at; });
      var delay = flying ? 0 : far * c.stagger;
      go(ch.x, x, spring(k, 0.9, c.bounce), delay, now);
      go(ch.sx, s, spring(k * (1 + 0.24 * j), 0.9 - 0.1 * j, Math.min(0.85, c.bounce + 0.3 * j)), delay, now);
      go(ch.sy, s, spring(k * (1 - 0.14 * j), 0.9 + 0.05 * j, c.bounce), delay + 50 * j, now);
    });
    paint(); kick();
  };
  var measure = function () {
    widths = chips.map(function (ch) { return ch.el.offsetWidth || 0; });
    var chipH = chips[0] ? chips[0].el.offsetHeight : 0, maxW = Math.max.apply(null, [0].concat(widths));
    root.style.setProperty('--jr-pad-x', Math.ceil((maxW * c.swell * 1.3) / 2 + c.barge) + 2 + 'px');
    root.style.setProperty('--jr-pad-y', Math.ceil((chipH * c.swell) / 2) + 2 + 'px');
  };
  var settle = function () { measure(); apply(applied, true); };
  var commit = function (i, instant) {
    if (i === at || !list[i] || list[i].disabled) return;
    at = applied = i; attrs(); apply(i, instant);
    if (c.onChange) c.onChange(list[i].value, i);
  };
  var step = function (i, dir) {
    for (var j = i, n = 0; n < list.length; n++) { j = (j + dir + list.length) % list.length; if (!list[j].disabled) return j; }
    return i;
  };
  var keys = function (e, i) {
    var next = null;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = step(i, 1);
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = step(i, -1);
    else if (e.key === 'Home') next = step(-1, 1);
    else if (e.key === 'End') next = step(list.length, -1);
    else if (e.key === ' ' || e.key === 'Enter') next = i;
    if (next === null) return;
    e.preventDefault(); commit(next, true); chips[next].el.focus();
  };
  attrs(); settle();
  var ro = new win.ResizeObserver(settle);
  ro.observe(root);
  if (doc.fonts && doc.fonts.ready) doc.fonts.ready.then(settle);
  return {
    set: function (value) { var i = list.findIndex(function (it) { return it.value === value; }); if (i < 0 || i === at) return; at = applied = i; attrs(); apply(i, true); },
    destroy: function () { ro.disconnect(); win.cancelAnimationFrame(raf); root.innerHTML = ''; }
  };
}
