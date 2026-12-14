/* Shared prototype workbench helpers (theme toggle, spec notes toggle, toast, Keyfold brand SVG) */
(function () {
  const THEME_KEY = 'keyfold_proto_theme';
  const saved = localStorage.getItem(THEME_KEY);
  if (saved === 'dark' || (!saved && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches)) {
    document.documentElement.setAttribute('data-theme', 'dark');
  }

  window.kfToggleTheme = function () {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    const next = isDark ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem(THEME_KEY, next);
    const btn = document.getElementById('themeToggleBtn');
    if (btn) btn.textContent = next === 'dark' ? '☀️ 浅色模式' : '🌙 深色模式';
  };

  window.kfToggleSpecs = function () {
    const panel = document.getElementById('specPanel');
    const btn = document.getElementById('specToggleBtn');
    if (!panel) return;
    panel.classList.toggle('hidden');
    const visible = !panel.classList.contains('hidden');
    if (btn) btn.classList.toggle('active', visible);
  };

  let toastTimer = null;
  window.kfToast = function (msg) {
    let el = document.getElementById('protoToast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'protoToast';
      el.className = 'proto-toast';
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 2800);
  };

  window.addEventListener('DOMContentLoaded', () => {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    const btn = document.getElementById('themeToggleBtn');
    if (btn) btn.textContent = isDark ? '☀️ 浅色模式' : '🌙 深色模式';
  });
})();
