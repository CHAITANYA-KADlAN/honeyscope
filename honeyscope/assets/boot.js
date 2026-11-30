/* Honeyscope page bootstrap: cursor-reactive pixel background + jelly page navigation, injected once into the parent Streamlit page. */
(function () {
  var P = window.parent, D = P.document;
  if (P.__hs) return;
  P.__hs = 1;
  var bg = D.createElement('div');
  bg.id = 'hs-bg';
  D.body.insertBefore(bg, D.body.firstChild);
  var field = PixelField(P, bg, {});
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
    var light = s.getAttribute('data-theme') === 'light';
    D.documentElement.classList.toggle('hs-light', light);
    field.setTheme(light ? 'light' : 'dark');
  }
  new P.MutationObserver(sync).observe(D.body, {childList: true, subtree: true});
  sync();
})();
