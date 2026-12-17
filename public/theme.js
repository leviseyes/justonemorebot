// Runs first (in <head>): applies the saved theme before paint and flags that JS is available.
// Without JS, CSS falls back to prefers-color-scheme.
(function () {
  var d = document.documentElement;
  d.classList.add('js');
  try { var t = localStorage.getItem('jomb-theme'); if (t === 'light' || t === 'dark') d.setAttribute('data-theme', t); } catch (e) {}
})();
