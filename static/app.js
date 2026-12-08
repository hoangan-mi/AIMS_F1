document.addEventListener('DOMContentLoaded', () => {
  const sidebar = document.querySelector('.sidebar');
  if (!sidebar) return;

  const STORAGE_KEY = 'aims_sidebar_collapsed';
  const brand = sidebar.querySelector('.brand');

  // Split leading icon and text label in each sidebar link for clean collapse mode
  sidebar.querySelectorAll('a').forEach((link) => {
    const raw = (link.textContent || '').trim();
    if (!raw) return;
    const match = raw.match(/^(\S+)\s+(.+)$/);
    if (match) {
      link.textContent = '';
      const ico = document.createElement('span');
      ico.className = 'nav-ico';
      ico.textContent = match[1];
      const lbl = document.createElement('span');
      lbl.className = 'nav-lbl';
      lbl.textContent = match[2];
      link.appendChild(ico);
      link.appendChild(lbl);
      if (!link.title) link.title = match[2];
    }
  });

  if (!brand) return;

  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'sidebar-toggle';
  brand.appendChild(btn);

  const syncState = (collapsed) => {
    document.body.classList.toggle('sidebar-collapsed', collapsed);
    btn.textContent = collapsed ? '›' : '‹';
    btn.setAttribute('aria-label', collapsed ? 'Mở rộng thanh bên' : 'Thu gọn thanh bên');
    btn.title = collapsed ? 'Mở rộng thanh bên' : 'Thu gọn thanh bên';
  };

  const saved = localStorage.getItem(STORAGE_KEY) === '1';
  syncState(saved && window.innerWidth > 760);

  btn.addEventListener('click', () => {
    const next = !document.body.classList.contains('sidebar-collapsed');
    syncState(next);
    localStorage.setItem(STORAGE_KEY, next ? '1' : '0');
  });
});
