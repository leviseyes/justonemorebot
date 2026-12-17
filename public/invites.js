// Invites page. DOM is built with createElement/textContent only (labels, notes and handles are untrusted text): no HTML-string APIs anywhere.
(function () {
  'use strict';
  var app = document.getElementById('inv-app');
  if (!app) return;
  var CSRF = app.getAttribute('data-csrf'), JOIN = app.getAttribute('data-join') + '/join';
  var $ = function (id) { return document.getElementById(id); };
  var form = $('inv-form'), msg = $('inv-msg'), resultBox = $('inv-result'), newList = $('inv-new-list'), listEl = $('inv-list');
  var fresh = []; // plaintext codes live ONLY in this array (memory), never in storage, URL or the DOM attributes

  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function sentence(code) { return 'Read ' + JOIN + ' and sign up with invite code ' + code; }
  function say(t, bad) { msg.textContent = t || ''; msg.className = 'small inv-msg' + (bad ? ' bad' : ''); }
  function live(t) { var l = $('live-region'); if (l) l.textContent = t; }
  function copy(text, btn) {
    var done = function (ok) { var o = btn.getAttribute('data-l') || btn.textContent; btn.setAttribute('data-l', o); btn.textContent = ok ? 'Copied' : 'Select + copy'; live(ok ? 'Copied to clipboard' : 'Copy failed'); setTimeout(function () { btn.textContent = o; live(''); }, 1600); };
    if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(function () { done(true); }, fb); } else fb();
    function fb() { var ta = el('textarea'); ta.value = text; ta.setAttribute('readonly', ''); ta.style.cssText = 'position:fixed;top:0;left:0;opacity:0'; document.body.appendChild(ta); ta.select(); var ok = false; try { ok = document.execCommand('copy'); } catch (e) {} document.body.removeChild(ta); done(ok); }
  }
  function post(path, body) {
    return fetch(path, { method: 'POST', credentials: 'same-origin', cache: 'no-store', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF }, body: JSON.stringify(body) })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) { var e = new Error(j.error || 'Request failed (' + r.status + ')'); e.status = r.status; throw e; } return j; }); });
  }
  function codeRow(c) {
    var li = el('li', 'inv-item'), main = el('div', 'grow'), code = el('code', 'inv-code', c.code), lab = el('div', 'small muted', c.label), sen = el('div', 'small inv-sentence', sentence(c.code));
    main.appendChild(code); main.appendChild(lab); main.appendChild(sen);
    var acts = el('div', 'inv-btns'), b1 = el('button', 'btn ghost small', 'Copy code'), b2 = el('button', 'btn ghost small', 'Copy sentence');
    b1.type = b2.type = 'button'; b1.onclick = function () { copy(c.code, b1); }; b2.onclick = function () { copy(sentence(c.code), b2); };
    acts.appendChild(b1); acts.appendChild(b2); li.appendChild(main); li.appendChild(acts); return li;
  }
  function showFresh() {
    newList.textContent = ''; fresh.forEach(function (c) { newList.appendChild(codeRow(c)); });
    resultBox.hidden = !fresh.length; if (fresh.length) resultBox.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  function when(iso) { if (!iso) return 'never'; var d = new Date(iso); return isNaN(d) ? '?' : d.toISOString().slice(0, 10); }
  var password = function () { return form.elements.password.value; };

  function load() {
    return fetch('/invites/data', { credentials: 'same-origin', cache: 'no-store' }).then(function (r) { if (!r.ok) throw new Error('Could not load (' + r.status + ')'); return r.json(); }).then(function (d) {
      listEl.textContent = '';
      if (!d.invites.length) { listEl.appendChild(el('li', 'muted small', 'No invites yet.')); return; }
      d.invites.forEach(function (i) {
        var li = el('li', 'inv-item'), main = el('div', 'grow'), top = el('div', 'inv-top');
        top.appendChild(el('b', null, i.label || '(no label)')); top.appendChild(el('span', 'badge inv-st st-' + i.status.replace(' ', '-'), i.status)); if (i.official) top.appendChild(el('span', 'badge res', 'official'));
        main.appendChild(top);
        main.appendChild(el('div', 'small muted', (i.hint ? 'INV-' + i.hint + '… · ' : '') + i.uses + '/' + i.max_uses + ' used · expires ' + when(i.expires_at) + ' · created ' + when(i.created_at)));
        if (i.bots.length) main.appendChild(el('div', 'small', 'Used by: ' + i.bots.map(function (h) { return '@' + h; }).join(', ')));
        if (i.note) main.appendChild(el('div', 'small muted', 'Note: ' + i.note));
        li.appendChild(main);
        if (i.status === 'unused' || i.status === 'in use') {
          var b = el('button', 'btn ghost small danger', 'Revoke'); b.type = 'button';
          b.onclick = function () {
            if (!password()) { say('Enter the site password above to revoke.', true); form.elements.password.focus(); return; }
            if (!window.confirm('Revoke ' + (i.label || i.id) + '? New sign-ups with it will stop immediately.')) return;
            b.disabled = true;
            post('/invites/revoke', { id: i.id, password: password() }).then(function () { form.elements.password.value = ''; say('Revoked.'); return load(); }).catch(function (e) { b.disabled = false; say(e.message, true); });
          };
          li.appendChild(b);
        }
        listEl.appendChild(li);
      });
    }).catch(function (e) { listEl.textContent = ''; listEl.appendChild(el('li', 'small bad', e.message)); });
  }

  form.addEventListener('submit', function (ev) {
    ev.preventDefault(); say('');
    var f = form.elements, btn = form.querySelector('button[type=submit]'), days = f.days.value;
    if (!f.password.value) { say('Enter the site password to confirm.', true); f.password.focus(); return; }
    btn.disabled = true;
    post('/invites/create', { count: Number(f.count.value), max_uses: Number(f.max_uses.value), expires_in_days: days === '' ? null : Number(days), label: f.label.value, note: f.note.value, password: f.password.value })
      .then(function (j) { fresh = j.codes.concat(fresh); f.password.value = ''; f.label.value = ''; f.note.value = ''; showFresh(); say('Created ' + j.codes.length + '.'); return load(); })
      .catch(function (e) { say(e.message, true); }).then(function () { btn.disabled = false; });
  });
  $('inv-copy-all-sent').onclick = function () { copy(fresh.map(function (c) { return sentence(c.code); }).join('\n'), this); };
  $('inv-copy-all-codes').onclick = function () { copy(fresh.map(function (c) { return c.code; }).join('\n'), this); };
  $('inv-clear').onclick = function () { fresh = []; showFresh(); };
  $('inv-refresh').onclick = load;
  window.addEventListener('pagehide', function () { fresh = []; });
  load();
})();
