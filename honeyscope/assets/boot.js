/* Honeyscope page bootstrap: animated wave background + jelly page navigation, injected once into the parent Streamlit page. */
(function () {
  var P = window.parent, D = P.document;
  if (P.__hs) return;
  P.__hs = 1;
  var wv = D.createElement('div');
  wv.id = 'hs-waves';
  D.body.insertBefore(wv, D.body.firstChild);
  var waves = GradientWaves(P, wv, {horizonColor: '#2B1500', waveColor: '#F5A524', crestColor: '#FFE7B3', speed: 0.3, amplitude: 2.2, quality: 'low', dpr: 1,
    opacity: 0.6, brightness: 0.85, grain: 0.15, intro: true, mouseInteraction: true, swellOnClick: true});
  var nav = D.createElement('div'), host = D.createElement('div');
  nav.id = 'hs-nav';
  nav.innerHTML = '<span class="hs-brand">HONEYSCOPE</span>';
  nav.appendChild(host);
  D.body.appendChild(nav);
  var jr = JellyRadio(P, host, {items: ['Home', 'Results', 'Campaigns', 'Payloads', 'Tests', 'Settings'], value: 'Home', size: P.innerWidth < 900 ? 'sm' : 'md',
    chipColor: '#1B2027', activeColor: '#F5A524', textColor: '#C9CED6', activeTextColor: '#0B0D10', gap: 6, radius: 18, ariaLabel: 'Pages',
    onChange: function (v) { var b = D.querySelector('.st-key-nav_' + v.toLowerCase() + ' button'); if (b) b.click(); }});
  function sync() {
    var s = D.getElementById('hs-state');
    if (!s) return;
    jr.set(s.getAttribute('data-page'));
    waves.enable(s.getAttribute('data-waves') === 'on');
  }
  new P.MutationObserver(sync).observe(D.body, {childList: true, subtree: true});
  sync();
})();
