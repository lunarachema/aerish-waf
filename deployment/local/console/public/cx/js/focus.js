import { h } from './dom.js';

const SELECTOR = 'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])';
export const focusables = (root) => [...root.querySelectorAll(SELECTOR)].filter((el) => el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden');

/**
 * Jadikan elemen modal: scrim, sisanya inert, Tab berputar, Esc menutup, fokus kembali ke pemicu.
 * Mengembalikan fungsi pelepas. restore:false dipakai saat panel hanya berganti state.
 */
export function modal(el, { onClose, trigger = document.activeElement, scrim = true, initial } = {}) {
  const shell = el.parentElement;
  const cover = scrim ? h('div', { class: 'cx-scrim', on: { click: () => onClose() } }) : null;
  const others = [...shell.children].filter((c) => c !== el && !c.inert && c.tagName !== 'SCRIPT');
  if (cover) shell.append(cover);
  others.forEach((c) => { c.inert = true; });
  const onKey = (event) => {
    if (event.key === 'Escape' && !event.defaultPrevented) { event.preventDefault(); event.stopPropagation(); onClose(); return; }
    if (event.key !== 'Tab') return;
    const list = focusables(el);
    if (!list.length) return;
    const [first, last] = [list[0], list.at(-1)];
    const inside = el.contains(document.activeElement);
    if (event.shiftKey ? !inside || document.activeElement === first || document.activeElement === el : !inside || document.activeElement === last) {
      event.preventDefault();
      (event.shiftKey ? last : first).focus();
    }
  };
  document.addEventListener('keydown', onKey);
  if (!el.contains(document.activeElement)) (initial?.() ?? focusables(el)[0] ?? el).focus({ preventScroll: true });
  return ({ restore = true } = {}) => {
    document.removeEventListener('keydown', onKey);
    others.forEach((c) => { c.inert = false; });
    cover?.remove();
    if (restore && trigger?.isConnected) trigger.focus({ preventScroll: true });
  };
}
