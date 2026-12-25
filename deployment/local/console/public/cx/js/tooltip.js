import { h, uid } from './dom.js';

/** Tooltip untuk [data-tip] dan item side navigation saat rail. Hanya mengulang atau menambah info, bukan info wajib. */
export function tooltips(root = document) {
  const tip = h('div', { class: 'cx-tip', role: 'tooltip', id: uid('cx-tip'), hidden: true });
  document.body.append(tip);
  let owner = null;
  let timer;
  const find = (node) => node.closest?.('[data-tip], .cx-shell[data-side="rail"] .cx-side__item');
  const textOf = (el) => el.dataset.tip ?? el.textContent.trim().replace(/\s+/g, ' ');
  const hide = () => { clearTimeout(timer); if (owner?.getAttribute('aria-describedby') === tip.id) owner.removeAttribute('aria-describedby'); owner = null; tip.hidden = true; };
  const show = (el) => {
    hide();
    if (el.getAttribute('aria-expanded') === 'true') return;
    owner = el;
    const text = textOf(el);
    if (!text) return;
    tip.textContent = text;
    // Hindari pengumuman ganda bila tooltip sama dengan accessible name.
    if (el.dataset.tip && el.getAttribute('aria-label') !== text) el.setAttribute('aria-describedby', tip.id);
    tip.hidden = false;
    const [a, b] = [el.getBoundingClientRect(), tip.getBoundingClientRect()];
    const beside = el.matches('.cx-side__item') ? 'right' : el.closest('.cx-rail') ? 'left' : 'bottom';
    const mid = a.top + a.height / 2 - b.height / 2;
    let [x, y] = beside === 'right' ? [a.right + 8, mid] : beside === 'left' ? [a.left - b.width - 8, mid] : [a.left + a.width / 2 - b.width / 2, a.bottom + 8];
    if (beside === 'bottom' && y + b.height > innerHeight - 4) y = a.top - b.height - 8;
    tip.style.setProperty('left', `${Math.max(4, Math.min(x, innerWidth - b.width - 4))}px`);
    tip.style.setProperty('top', `${Math.max(4, Math.min(y, innerHeight - b.height - 4))}px`);
  };
  root.addEventListener('pointerover', (event) => {
    if (event.pointerType === 'touch') return;
    const el = find(event.target);
    if (el === owner) return;
    clearTimeout(timer);
    if (el) timer = setTimeout(() => show(el), 300); else hide();
  });
  root.addEventListener('focusin', (event) => { const el = find(event.target); if (el?.matches(':focus-visible')) show(el); else hide(); });
  root.addEventListener('focusout', hide);
  root.addEventListener('pointerdown', hide);
  root.addEventListener('keydown', (event) => { if (event.key === 'Escape') hide(); });
}
