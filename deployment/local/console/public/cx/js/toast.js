import { h, iconButton } from './dom.js';

/** Sukses hilang setelah 5 detik; peringatan dan error tetap sampai ditutup (CMP-12c). */
export function createToaster({ labels }) {
  const host = document.body.appendChild(h('div', { class: 'cx-toasts' }));
  return function toast({ tone = 'ok', message, action }) {
    const sticky = tone === 'danger' || tone === 'warn';
    const remove = () => { clearTimeout(timer); el.remove(); };
    const el = h('div', { class: 'cx-toast', role: sticky ? 'alert' : 'status' },
      h('span', { class: 'cx-status', data: { tone } }, h('span', {}, message)),
      action && h('button', { type: 'button', class: 'cx-link', on: { click: () => { action.onSelect(); remove(); } } }, action.label),
      iconButton({ icon: 'x', label: labels.close, className: 'cx-icon-btn cx-icon-btn--sm', on: { click: remove } }));
    let timer;
    const start = () => { if (!sticky) timer = setTimeout(remove, 5000); };
    const pause = () => clearTimeout(timer);
    for (const [type, fn] of [['pointerenter', pause], ['focusin', pause], ['pointerleave', start], ['focusout', start]]) el.addEventListener(type, fn);
    host.append(el);
    start();
    return remove;
  };
}
