/* GradientWaves: vanilla-JS port of the React Bits <GradientWaves /> component (reactbits.dev) so it can run inside Streamlit.
   Same WebGL2 shader and physics; the React wrapper is replaced by a plain function. */
function GradientWaves(win, container, opts) {
  var doc = win.document;
  var MAX_SWELLS = 4, SWELL_SECONDS = 3.2, SWELL_GAIN = 2.8, SWELL_WIDTH = 8, INTRO_SECONDS = 2.6, CAMERA_HEIGHT = 30;
  var QUALITY = {low: 56, medium: 84, high: 120};
  var VERTEX = `#version 300 es
in vec2 aPosition;
void main() {
  gl_Position = vec4(aPosition, 0.0, 1.0);
}`;
  var FRAGMENT = `#version 300 es
precision highp float;
uniform vec2 uResolution;
uniform float uTime;
uniform float uClock;
uniform float uAmplitude;
uniform float uWaveScale;
uniform float uWaveRatio;
uniform float uSwell;
uniform float uTurbulence;
uniform float uHeight;
uniform float uTilt;
uniform float uZoom;
uniform vec2 uLook;
uniform float uFogDepth;
uniform float uBrightness;
uniform float uOpacity;
uniform float uGrain;
uniform vec3 uHorizon;
uniform vec3 uWave;
uniform vec3 uCrest;
uniform vec3 uBackground;
uniform float uOpaque;
uniform float uLight;
uniform vec3 uSun;
uniform float uRelief;
uniform float uSheen;
uniform float uSteps;
uniform float uStride;
uniform vec3 uIntro;
uniform vec3 uSwells[${MAX_SWELLS}];
uniform float uSwellWidth;
out vec4 outColor;

const float FAR = 4000.0;

float hash(vec2 p) {
  vec3 p3 = fract(vec3(p.xyx) * 0.1031);
  p3 += dot(p3, p3.yzx + 33.33);
  return fract((p3.x + p3.y) * p3.z);
}

vec3 surface(vec2 xy) {
  vec2 freq = vec2(uWaveScale / 7.0, (uWaveScale * uWaveRatio) / 3.0);
  vec4 tc = vec4(uTime / 0.130, uTime / 0.810, uTime / 0.200, uTime / 0.710);
  float a = xy.x + tc.x;
  float swellPhase = (xy.y + a) / 20.0 + tc.y;
  float bend = uSwell * cos(swellPhase) / 20.0;
  float mx = a + uSwell * sin(swellPhase);
  float crossPhase = xy.x / 23.0 + tc.w;
  float my = xy.y - tc.z + uTurbulence * cos(crossPhase);
  float twist = -uTurbulence * sin(crossPhase) / 23.0;
  float cx = cos(mx * freq.x);
  float cy = cos(my * freq.y);
  float rise = 1.0;
  if (uIntro.z > 0.0) rise = mix(1.0, smoothstep(uIntro.y * 0.45, uIntro.y * 1.6, xy.x), uIntro.z);
  float amp = uAmplitude * rise;
  float h = (sin(mx * freq.x) + sin(my * freq.y)) * amp + uHeight;
  float dx = amp * (freq.x * cx * (1.0 + bend) + freq.y * cy * twist);
  float dy = amp * (freq.x * cx * bend + freq.y * cy);
  for (int k = 0; k < ${MAX_SWELLS}; k++) {
    vec3 sw = uSwells[k];
    if (sw.z <= 0.0) continue;
    float u = (xy.x - sw.x) / uSwellWidth;
    float v = (xy.y - sw.y) / (uSwellWidth * 3.5);
    float bump = sw.z * exp(-u * u - v * v);
    h += bump;
    dx += bump * (-2.0 * u / uSwellWidth);
    dy += bump * (-2.0 * v / (uSwellWidth * 3.5));
  }
  return vec3(h, dx, dy);
}

float march(vec3 origin, vec3 dir) {
  float dist = 0.0;
  for (int i = 0; i < 128; i++) {
    if (float(i) >= uSteps) break;
    float gap = origin.z + dist * dir.z - surface(origin.xy + dist * dir.xy).x;
    if (abs(gap) < 0.002 * dist + 0.01) break;
    dist += uStride * gap;
    if (!(abs(dist) < FAR)) return FAR;
  }
  return dist;
}

void main() {
  float c;
  float s;
  float vfov = (3.14159 / 2.3) / max(uZoom, 0.05);
  vec3 cam = vec3(0.0, 0.0, ${CAMERA_HEIGHT.toFixed(1)});
  vec2 uv = gl_FragCoord.xy / uResolution - 0.5;
  uv.x *= uResolution.x / uResolution.y;
  uv.y *= -1.0;

  vec3 dir = vec3(0.0, 0.0, -1.0);
  float ulen = length(uv);
  float xrot = vfov * ulen;
  c = cos(xrot);
  s = sin(xrot);
  dir = mat3(1.0, 0.0, 0.0, 0.0, c, -s, 0.0, s, c) * dir;
  vec2 nuv = ulen > 1e-5 ? uv / ulen : vec2(1.0, 0.0);
  dir = mat3(nuv.x, -nuv.y, 0.0, nuv.y, nuv.x, 0.0, 0.0, 0.0, 1.0) * dir;
  c = cos(uTilt + uLook.y);
  s = sin(uTilt + uLook.y);
  dir = mat3(c, 0.0, s, 0.0, 1.0, 0.0, -s, 0.0, c) * dir;
  c = cos(uLook.x);
  s = sin(uLook.x);
  dir = mat3(c, s, 0.0, -s, c, 0.0, 0.0, 0.0, 1.0) * dir;

  float dist = march(cam, dir);
  vec3 pos = cam + dist * dir;
  vec3 field = surface(pos.xy);
  vec3 view = -dir;

  float crest = clamp((field.x - uHeight) / max(2.0 * uAmplitude, 0.001) * 0.5 + 0.5, 0.0, 1.0);
  vec3 body = mix(uWave, uCrest, smoothstep(0.45, 1.0, crest) * 0.5);
  vec3 normal = normalize(vec3(-field.yz * (1.0 + 1.5 * uRelief), 1.0));
  float diffuse = clamp(dot(normal, uSun) * 0.5 + 0.5, 0.0, 1.0);
  float lightness = mix(1.0, diffuse * diffuse * (3.0 - 2.0 * diffuse), uRelief);
  float sheen = pow(clamp(dot(normal, normalize(uSun + view)), 0.0, 1.0), 14.0) * uSheen * (0.4 + 0.6 * uRelief);
  float rim = pow(1.0 - clamp(dot(normal, view), 0.0, 1.0), 3.0);

  vec3 col;
  float alpha;
  float haze = 1.0 - exp(-dist / (uFogDepth * 5.0));
  float fade = 1.0 - smoothstep(0.35, 1.0, haze);
  if (uLight < 0.5) {
    vec3 lit = mix(uHorizon * 0.18, body, lightness) + uCrest * sheen;
    lit = mix(lit, uHorizon, rim * 0.15 * uRelief);
    col = mix(lit, uHorizon, smoothstep(0.0, 1.0, haze)) * 0.85 * uBrightness;
    alpha = fade;
  } else {
    vec3 hue = mix(uHorizon, body, 0.35 + 0.65 * lightness);
    float density = mix(0.16, 0.9, 1.0 - lightness);
    density *= 1.0 - clamp(sheen, 0.0, 1.0) * 0.85;
    density *= 1.0 - 0.5 * smoothstep(0.0, 1.0, haze);
    col = hue;
    alpha = fade * clamp(density * uBrightness, 0.0, 1.0);
  }

  float reveal = uIntro.x;
  col = clamp(col, 0.0, 1.0);
  float grain = (hash(gl_FragCoord.xy + fract(uClock) * 64.0) - 0.5) * uGrain;
  alpha = clamp(alpha * (1.0 + grain), 0.0, 1.0) * reveal * uOpacity;
  if (uOpaque > 0.5) {
    outColor = vec4(mix(uBackground, col, alpha), 1.0);
  } else {
    outColor = vec4(col * alpha, alpha);
  }
}`;
  var clamp = function (v, lo, hi) { return Math.min(hi, Math.max(lo, v)); };
  var easeInOut = function (t) { return t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2; };
  var probe = doc.createElement('canvas').getContext('2d');
  var parseColor = function (value, fallback) {
    if (value === 'transparent') return null;
    probe.fillStyle = '#000000';
    probe.fillStyle = value;
    var text = probe.fillStyle;
    if (text.charAt(0) === '#') { var hex = parseInt(text.slice(1), 16); return [((hex >> 16) & 255) / 255, ((hex >> 8) & 255) / 255, (hex & 255) / 255]; }
    var m = /rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?/.exec(text);
    return m ? [Number(m[1]) / 255, Number(m[2]) / 255, Number(m[3]) / 255] : fallback;
  };
  var reduced = function () { return !!(win.matchMedia && win.matchMedia('(prefers-reduced-motion: reduce)').matches); };
  var o = Object.assign({horizonColor: '#5227FF', waveColor: '#FF9FFC', crestColor: '#FFFFFF', backgroundColor: 'transparent', lightMode: false, speed: 0.4, amplitude: 2.5,
    waveScale: 0.6, waveRatio: 0.9, swell: 35, turbulence: 20, tilt: 64, zoom: 1, height: 5.5, fogDepth: 15, relief: 1, lightAngle: 120, sheen: 0, brightness: 1, opacity: 1,
    grain: 0.2, quality: 'medium', intro: true, mouseInteraction: true, parallaxStrength: 0.5, mouseStrength: 0.6, swellOnClick: true, paused: false, dpr: 2}, opts);
  var norm = function () {
    return {horizon: parseColor(o.horizonColor, [0.32, 0.15, 1]) || [0.32, 0.15, 1], wave: parseColor(o.waveColor, [1, 0.62, 0.99]) || [1, 0.62, 0.99],
      crest: parseColor(o.crestColor, [1, 1, 1]) || [1, 1, 1], paper: parseColor(o.backgroundColor, null), lightMode: o.lightMode, speed: o.speed,
      amplitude: Math.max(0, o.amplitude), waveScale: Math.max(0.01, o.waveScale), waveRatio: Math.max(0.01, o.waveRatio), swell: o.swell, turbulence: o.turbulence,
      tilt: clamp(o.tilt, 10, 85) * Math.PI / 180, zoom: Math.max(0.05, o.zoom), height: o.height, fogDepth: Math.max(0.5, o.fogDepth), relief: clamp(o.relief, 0, 1),
      lightAngle: o.lightAngle * Math.PI / 180, sheen: Math.max(0, o.sheen), brightness: Math.max(0, o.brightness), opacity: clamp(o.opacity, 0, 1), grain: Math.max(0, o.grain),
      steps: QUALITY[o.quality] || QUALITY.medium, intro: o.intro, mouseInteraction: o.mouseInteraction, parallaxStrength: Math.max(0, o.parallaxStrength),
      mouseStrength: clamp(o.mouseStrength, 0, 1), swellOnClick: o.swellOnClick, paused: o.paused, dpr: Math.max(0.5, o.dpr)};
  };
  var S = norm();
  var canvas = doc.createElement('canvas');
  canvas.className = 'gradient-waves-canvas';
  container.appendChild(canvas);
  var gl = canvas.getContext('webgl2', {alpha: true, antialias: false, depth: false, stencil: false, premultipliedAlpha: true, powerPreference: 'high-performance'});
  var none = {update: function () {}, enable: function () {}, destroy: function () {}};
  if (!gl) { canvas.remove(); return none; }
  var compile = function (type, src) {
    var sh = gl.createShader(type);
    gl.shaderSource(sh, src); gl.compileShader(sh);
    if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) { console.error(gl.getShaderInfoLog(sh)); gl.deleteShader(sh); return null; }
    return sh;
  };
  var vs = compile(gl.VERTEX_SHADER, VERTEX), fs = compile(gl.FRAGMENT_SHADER, FRAGMENT), program = gl.createProgram();
  if (!vs || !fs) { canvas.remove(); return none; }
  gl.attachShader(program, vs); gl.attachShader(program, fs); gl.bindAttribLocation(program, 0, 'aPosition'); gl.linkProgram(program);
  gl.deleteShader(vs); gl.deleteShader(fs);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) { gl.deleteProgram(program); canvas.remove(); return none; }
  var u = {};
  ['uResolution', 'uTime', 'uClock', 'uAmplitude', 'uWaveScale', 'uWaveRatio', 'uSwell', 'uTurbulence', 'uHeight', 'uTilt', 'uZoom', 'uLook', 'uFogDepth', 'uBrightness', 'uOpacity',
    'uGrain', 'uHorizon', 'uWave', 'uCrest', 'uBackground', 'uOpaque', 'uLight', 'uSun', 'uRelief', 'uSheen', 'uSteps', 'uStride', 'uIntro', 'uSwells', 'uSwellWidth']
    .forEach(function (n) { u[n] = gl.getUniformLocation(program, n); });
  var vao = gl.createVertexArray(); gl.bindVertexArray(vao);
  var buffer = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0); gl.useProgram(program);
  var swellData = new Float32Array(MAX_SWELLS * 3);
  var st = {width: 1, height: 1, cssWidth: 0, cssHeight: 0, time: 0, clock: 0, last: 0, raf: 0, visible: false, introAt: -1, pointer: [0.5, 0.5], inside: false,
    look: [0, 0], steer: [0, 0], swells: [], quiet: 0, seen: null, on: true};

  var rayAt = function (pt, aspect, look) {
    var uvx = (pt[0] - 0.5) * aspect, uvy = pt[1] - 0.5, vfov = Math.PI / 2.3 / Math.max(S.zoom, 0.05), len = Math.hypot(uvx, uvy), turn = vfov * len;
    var d = [0, -Math.sin(turn), -Math.cos(turn)], nx = len > 1e-5 ? uvx / len : 1, ny = len > 1e-5 ? uvy / len : 0;
    d = [nx * d[0] + ny * d[1], -ny * d[0] + nx * d[1], d[2]];
    var cp = Math.cos(S.tilt + look[1]), sp = Math.sin(S.tilt + look[1]);
    d = [cp * d[0] - sp * d[2], d[1], sp * d[0] + cp * d[2]];
    var cy = Math.cos(look[0]), sy = Math.sin(look[0]);
    return [cy * d[0] - sy * d[1], sy * d[0] + cy * d[1], d[2]];
  };
  var groundAt = function (pt, aspect, look) {
    var d = rayAt(pt, aspect, look);
    if (d[2] > -0.02) return null;
    var travel = (CAMERA_HEIGHT - S.height) / -d[2];
    return [d[0] * travel, d[1] * travel];
  };
  var fit = function () {
    var ratio = Math.min(win.devicePixelRatio || 1, S.dpr), w = Math.max(1, Math.round(st.cssWidth * ratio)), h = Math.max(1, Math.round(st.cssHeight * ratio));
    if (w === st.width && h === st.height) return;
    st.quiet = 0; st.width = w; st.height = h; canvas.width = w; canvas.height = h;
  };
  var introProgress = function (rd) { return !S.intro || rd || st.introAt < 0 ? 1 : clamp((st.clock - st.introAt) / INTRO_SECONDS, 0, 1); };
  var render = function (rd) {
    gl.viewport(0, 0, st.width, st.height);
    gl.uniform2f(u.uResolution, st.width, st.height); gl.uniform1f(u.uTime, st.time); gl.uniform1f(u.uClock, st.clock);
    gl.uniform1f(u.uAmplitude, S.amplitude); gl.uniform1f(u.uWaveScale, S.waveScale); gl.uniform1f(u.uWaveRatio, S.waveRatio);
    gl.uniform1f(u.uSwell, S.swell); gl.uniform1f(u.uTurbulence, S.turbulence); gl.uniform1f(u.uHeight, S.height); gl.uniform1f(u.uTilt, S.tilt);
    gl.uniform1f(u.uZoom, S.zoom); gl.uniform2f(u.uLook, st.look[0], st.look[1]); gl.uniform1f(u.uFogDepth, S.fogDepth);
    gl.uniform1f(u.uBrightness, S.brightness); gl.uniform1f(u.uOpacity, S.opacity); gl.uniform1f(u.uGrain, S.grain);
    gl.uniform3fv(u.uHorizon, S.horizon); gl.uniform3fv(u.uWave, S.wave); gl.uniform3fv(u.uCrest, S.crest);
    var pc = S.paper || [0, 0, 0];
    gl.uniform3f(u.uBackground, pc[0], pc[1], pc[2]); gl.uniform1f(u.uOpaque, S.paper ? 1 : 0); gl.uniform1f(u.uLight, S.lightMode ? 1 : 0);
    var ang = S.lightAngle + st.steer[0] * S.mouseStrength * 2, alt = 0.52 - st.steer[1] * S.mouseStrength * 0.7;
    gl.uniform3f(u.uSun, Math.cos(alt) * Math.cos(ang), Math.cos(alt) * Math.sin(ang), Math.sin(alt));
    gl.uniform1f(u.uRelief, S.relief); gl.uniform1f(u.uSheen, S.sheen); gl.uniform1f(u.uSteps, S.steps);
    var slope = S.amplitude * ((S.waveScale / 7) * (1 + Math.abs(S.swell) / 20) + ((S.waveScale * S.waveRatio) / 3) * (1 + Math.abs(S.turbulence) / 23));
    var progress = introProgress(rd), shown = Math.min(1, progress / 0.22);
    var crest = 160 * Math.pow(3 / 160, easeInOut(Math.max(0, (progress - 0.1) / 0.9))), settle = clamp((progress - 0.75) / 0.25, 0, 1);
    gl.uniform3f(u.uIntro, shown * shown * (3 - 2 * shown), crest, 1 - settle * settle * (3 - 2 * settle));
    swellData.fill(0);
    var peak = 0;
    st.swells.forEach(function (sw, i) {
      var age = st.clock - sw.at, life = age / SWELL_SECONDS, env = (1 - Math.exp(-age / 0.25)) * Math.pow(1 - life, 1.6), lift = S.amplitude * SWELL_GAIN * env;
      swellData.set([sw.x - age * 12, sw.y, lift], i * 3);
      peak = Math.max(peak, lift);
    });
    gl.uniform3fv(u.uSwells, swellData); gl.uniform1f(u.uSwellWidth, SWELL_WIDTH);
    gl.uniform1f(u.uStride, 0.9 / Math.max(1, (slope + (peak * 0.86) / SWELL_WIDTH) / 1.5));
    gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT); gl.drawArrays(gl.TRIANGLES, 0, 3);
  };
  var tick = function (now) {
    st.raf = 0;
    if (!st.visible || !st.on || doc.hidden) return;
    var dt = st.last ? Math.min((now - st.last) / 1000, 0.1) : 0, rd = reduced();
    st.last = now; st.clock += dt;
    if (st.introAt < 0) st.introAt = st.clock;
    if (!S.paused && !rd) st.time += dt * S.speed;
    var steering = S.mouseInteraction && st.inside && !rd, target = steering ? st.pointer : [0.5, 0.5], ease = 1 - Math.exp(-dt / 0.45);
    var gx = (target[0] - 0.5) * S.parallaxStrength * 0.35, gy = (target[1] - 0.5) * S.parallaxStrength * 0.18;
    st.look[0] += (gx - st.look[0]) * ease; st.look[1] += (gy - st.look[1]) * ease;
    var moving = Math.abs(gx - st.look[0]) + Math.abs(gy - st.look[1]) > 0.0002, se = 1 - Math.exp(-dt / 0.6);
    var sx = steering ? st.pointer[0] - 0.5 : 0, sy = steering ? 0.5 - st.pointer[1] : 0;
    st.steer[0] += (sx - st.steer[0]) * se; st.steer[1] += (sy - st.steer[1]) * se;
    var turning = Math.abs(sx - st.steer[0]) + Math.abs(sy - st.steer[1]) > 0.0005;
    st.swells = st.swells.filter(function (sw) { return st.clock - sw.at < SWELL_SECONDS; });
    var still = S.paused || rd, transient = moving || turning || st.swells.length > 0 || introProgress(rd) < 1;
    if (st.seen !== S || transient || !still) st.quiet = 0; else st.quiet += 1;
    st.seen = S;
    if (st.quiet > 3) return;
    st.raf = win.requestAnimationFrame(tick);
    fit(); render(rd);
  };
  var wake = function () { if (st.raf || !st.visible || !st.on || doc.hidden) return; st.last = 0; st.raf = win.requestAnimationFrame(tick); };
  var local = function (e) {
    var r = container.getBoundingClientRect();
    return {x: (e.clientX - r.left) / Math.max(r.width, 1), y: (e.clientY - r.top) / Math.max(r.height, 1), inside: e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom};
  };
  var onMove = function (e) { var p = local(e), was = st.inside; st.inside = p.inside; if (p.inside) st.pointer = [p.x, p.y]; if ((p.inside || was) && S.mouseInteraction) wake(); };
  var onLeave = function () { st.inside = false; wake(); };
  var onDown = function (e) {
    if (!S.swellOnClick || e.button !== 0 || reduced() || !st.on) return;
    if (e.target instanceof win.Element && e.target.closest('a, button, input, textarea, select, label, [role="button"], [data-testid="stDataFrame"], [data-baseweb]')) return;
    var p = local(e);
    if (!p.inside) return;
    var g = groundAt([p.x, p.y], st.width / Math.max(st.height, 1), st.look);
    if (!g) return;
    st.swells.push({x: g[0], y: g[1], at: st.clock});
    if (st.swells.length > MAX_SWELLS) st.swells.shift();
    wake();
  };
  var io = new win.IntersectionObserver(function (es) { st.visible = es.some(function (en) { return en.isIntersecting; }); wake(); });
  io.observe(container);
  var measure = function () { st.cssWidth = container.clientWidth; st.cssHeight = container.clientHeight; st.quiet = 0; wake(); };
  var ro = new win.ResizeObserver(measure);
  ro.observe(container); measure();
  var onVis = function () { wake(); };
  doc.addEventListener('visibilitychange', onVis);
  win.addEventListener('pointermove', onMove, {passive: true});
  win.addEventListener('pointerdown', onDown);
  doc.documentElement.addEventListener('pointerleave', onLeave);
  st.raf = win.requestAnimationFrame(tick);
  return {
    update: function (patch) { Object.assign(o, patch); S = norm(); st.quiet = 0; wake(); },
    enable: function (on) { st.on = !!on; container.style.display = on ? 'block' : 'none'; if (on) { measure(); } },
    destroy: function () {
      win.cancelAnimationFrame(st.raf); doc.removeEventListener('visibilitychange', onVis); io.disconnect(); ro.disconnect();
      win.removeEventListener('pointermove', onMove); win.removeEventListener('pointerdown', onDown); doc.documentElement.removeEventListener('pointerleave', onLeave);
      gl.deleteProgram(program); gl.deleteBuffer(buffer); gl.deleteVertexArray(vao); canvas.remove();
    }
  };
}
