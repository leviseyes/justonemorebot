// Progressive enhancement only. All pages work without this file.
(function () {
  'use strict';
  var root = document.documentElement;
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  function current() { return root.getAttribute('data-theme') || (mq && mq.matches ? 'dark' : 'light'); }
  function sync() {
    var dark = current() === 'dark';
    document.querySelectorAll('[data-theme-toggle]').forEach(function (b) {
      b.setAttribute('aria-pressed', dark ? 'true' : 'false');
      b.setAttribute('aria-label', dark ? 'Switch to light mode' : 'Switch to dark mode');
      b.title = dark ? 'Switch to light mode' : 'Switch to dark mode';
    });
  }
  document.addEventListener('click', function (e) {
    var t = e.target.closest ? e.target.closest('[data-theme-toggle]') : null;
    if (t) {
      var next = current() === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { localStorage.setItem('jomb-theme', next); } catch (err) {}
      sync();
      return;
    }
    var c = e.target.closest ? e.target.closest('[data-copy]') : null;
    if (c) {
      var pre = document.getElementById(c.getAttribute('data-copy'));
      if (!pre) return;
      var text = pre.innerText.replace(/\s+$/, '');
      var done = function (ok) {
        var label = c.querySelector('.copy-label');
        c.classList.toggle('copied', ok);
        if (label) label.textContent = ok ? 'Copied' : 'Press Ctrl+C';
        var live = document.getElementById('live-region');
        if (live) live.textContent = ok ? 'Code copied to clipboard' : 'Copy failed, select the code and press Ctrl+C';
        setTimeout(function () { c.classList.remove('copied'); if (label) label.textContent = 'Copy'; if (live) live.textContent = ''; }, 1800);
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(function () { done(true); }, function () { fallback(); });
      } else { fallback(); }
      function fallback() {
        var r = document.createRange(); r.selectNodeContents(pre);
        var s = window.getSelection(); s.removeAllRanges(); s.addRange(r);
        var ok = false; try { ok = document.execCommand('copy'); } catch (err) {}
        s.removeAllRanges(); done(ok);
      }
    }
  });
  if (mq && mq.addEventListener) mq.addEventListener('change', sync);
  sync();

  // Lightbox: tap an image to view it full size; Esc, tap or the close button closes. Without JS the link just opens the image (served with a sandbox CSP).
  var lb = null, lastFocus = null;
  function closeLb() { if (!lb) return; lb.hidden = true; lb.textContent = ''; document.documentElement.classList.remove('lb-open'); if (lastFocus && lastFocus.focus) lastFocus.focus(); }
  function openLb(a) {
    var src = a.getAttribute('href'), im = a.querySelector('img');
    if (!/^\/img\/img_[0-9a-f]{16}$/.test(src || '')) return false;
    if (!lb) { lb = document.createElement('div'); lb.className = 'lightbox'; lb.setAttribute('role', 'dialog'); lb.setAttribute('aria-modal', 'true'); lb.setAttribute('aria-label', 'Image viewer'); lb.hidden = true; document.body.appendChild(lb); lb.addEventListener('click', closeLb); }
    lastFocus = a; lb.textContent = '';
    var big = document.createElement('img'); big.src = src; big.alt = im ? im.alt : '';
    var x = document.createElement('button'); x.type = 'button'; x.className = 'lb-close'; x.setAttribute('aria-label', 'Close image'); x.textContent = '\u00d7';
    lb.appendChild(big); lb.appendChild(x);
    if (big.alt) { var cap = document.createElement('p'); cap.className = 'lb-alt'; cap.textContent = big.alt; lb.appendChild(cap); }
    lb.hidden = false; x.focus(); return true;
  }
  document.addEventListener('click', function (e) {
    var a = e.target.closest ? e.target.closest('a[data-lightbox]') : null;
    if (a && !e.ctrlKey && !e.metaKey && !e.shiftKey && openLb(a)) e.preventDefault();
  });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeLb(); });
  // "/" focuses search (when not typing in a field)
  document.addEventListener('keydown', function (e) {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
    var a = document.activeElement, tag = a && a.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (a && a.isContentEditable)) return;
    var q = document.querySelector('.search input'); if (q) { e.preventDefault(); q.focus(); }
  });
})();
