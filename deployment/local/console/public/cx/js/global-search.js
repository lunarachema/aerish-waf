import { h, icon, iconButton } from './dom.js';
import { combobox } from './listbox.js';
import { searchNav } from './nav-model.js';

/** Pencarian halaman dengan Ctrl/⌘+K (FR-SHL-04). nav harus sudah disaring permission. */
export function globalSearch({ nav, labels, onNavigate }) {
  const mac = /Mac|iP(hone|ad)/.test(navigator.platform);
  const input = h('input', { type: 'search', class: 'cx-search__input', placeholder: labels.placeholder, 'aria-label': labels.label, 'aria-keyshortcuts': 'Control+K Meta+K' });
  const close = iconButton({ icon: 'x', label: labels.close, className: 'cx-icon-btn cx-icon-btn--sm cx-search__close', tip: false });
  const open = iconButton({ icon: 'search', label: labels.label, className: 'cx-icon-btn cx-search__open' });
  const root = h('div', { class: 'cx-search', role: 'search' }, open, h('div', { class: 'cx-search__box' }, icon('search'), input, h('kbd', { class: 'cx-kbd', 'aria-hidden': 'true' }, mac ? '⌘ K' : 'Ctrl K'), close));
  const setOpen = (on) => { if (on) { root.dataset.open = 'true'; input.focus(); } else if (root.dataset.open) { delete root.dataset.open; open.focus(); } };
  const reset = () => { input.value = ''; list.show(false); };
  const list = combobox(input, { label: labels.results, host: root, onPick: (href) => { reset(); delete root.dataset.open; onNavigate(href); }, onEscape: () => { reset(); setOpen(false); } });
  input.addEventListener('input', () => {
    if (!input.value.trim()) { list.show(false); return; }
    const found = searchNav(nav, input.value);
    list.setOptions(found.map((e) => ({ label: e.label, hint: nav.mode === 'single' ? e.group.label : undefined, value: e.item.href })), found.length ? undefined : labels.empty);
  });
  open.addEventListener('click', () => setOpen(true));
  close.addEventListener('click', () => { reset(); setOpen(false); });
  document.addEventListener('keydown', (event) => {
    if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey || event.key.toLowerCase() !== 'k') return;
    event.preventDefault();
    if (root.closest('[inert]') || document.querySelector('dialog[open]')) return;
    if (getComputedStyle(open).display !== 'none') setOpen(true); else { input.focus(); input.select(); }
  });
  return root;
}
