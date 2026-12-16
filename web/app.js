// Copy buttons, and a quiet reload when something new is waiting
// (only while no field is being edited).
document.addEventListener('click', (e) => {
  const b = e.target.closest('button.copy');
  if (!b) return;
  const el = document.getElementById(b.dataset.copy);
  if (!el) return;
  navigator.clipboard.writeText(el.textContent.trim()).then(() => {
    const t = b.textContent;
    b.textContent = 'Copied';
    setTimeout(() => { b.textContent = t; }, 1400);
  });
});

(() => {
  if (!document.querySelector("header nav form") || document.getElementById("nsec")) return;
  let seen = null;
  const busy = () => {
    const a = document.activeElement;
    return a && (a.tagName === 'INPUT' || a.tagName === 'SELECT' || a.tagName === 'TEXTAREA');
  };
  setInterval(async () => {
    try {
      const r = await fetch('/api/version', { credentials: 'same-origin' });
      if (!r.ok) return;
      const v = await r.text();
      if (seen !== null && v !== seen && !busy()) location.replace('/');
      seen = v;
    } catch (_) {}
  }, 3000);
})();
