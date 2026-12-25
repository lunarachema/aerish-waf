import { h, uid } from './dom.js';

/**
 * Combobox ARIA: input + daftar pilihan. Fokus tetap di input, pilihan aktif lewat aria-activedescendant.
 * setOptions([{ label, hint, value, heading }]) mengganti isi; heading hanya judul kelompok.
 */
export function combobox(input, { label, onPick, onEnter, onEscape, host = input.parentElement.parentElement }) {
  const id = uid('cx-list');
  const list = h('div', { class: 'cx-pop', role: 'listbox', id, 'aria-label': label, hidden: true });
  host.append(list);
  for (const [k, v] of Object.entries({ role: 'combobox', 'aria-autocomplete': 'list', 'aria-expanded': 'false', 'aria-controls': id, autocomplete: 'off' })) input.setAttribute(k, v);
  let options = [];
  let active = -1;

  const mark = (index) => {
    active = index;
    options.forEach((o, i) => o.el.setAttribute('aria-selected', String(i === index)));
    if (index >= 0) { input.setAttribute('aria-activedescendant', options[index].el.id); options[index].el.scrollIntoView({ block: 'nearest' }); } else input.removeAttribute('aria-activedescendant');
  };
  const show = (open) => { list.hidden = !open; input.setAttribute('aria-expanded', String(open)); if (!open) mark(-1); };
  const pick = (option) => onPick(option.value, option);

  input.addEventListener('keydown', (event) => {
    const open = !list.hidden && options.length;
    if ((event.key === 'ArrowDown' || event.key === 'ArrowUp') && options.length) {
      event.preventDefault();
      if (!open) show(true);
      const step = event.key === 'ArrowDown' ? 1 : -1;
      mark(active < 0 ? (step > 0 ? 0 : options.length - 1) : (active + step + options.length) % options.length);
    } else if (event.key === 'Enter' && !event.isComposing) {
      if (open && active >= 0) { event.preventDefault(); pick(options[active]); } else onEnter?.(event);
    } else if (event.key === 'Escape') {
      if (!list.hidden) { event.preventDefault(); show(false); } else onEscape?.(event);
    }
  });
  list.addEventListener('pointerdown', (event) => event.preventDefault());
  document.addEventListener('pointerdown', (event) => { if (!host.contains(event.target)) show(false); });
  host.addEventListener('focusout', (event) => { if (event.relatedTarget && !host.contains(event.relatedTarget)) show(false); });

  return {
    list,
    show,
    get open() { return !list.hidden; },
    setOptions(items, note) {
      options = [];
      const nodes = items.map((item) => {
        if (item.heading) return h('div', { class: 'cx-pop__note', role: 'presentation' }, item.heading);
        const el = h('div', { class: 'cx-option', role: 'option', id: uid('cx-opt'), 'aria-selected': 'false' }, h('span', {}, item.label), item.hint && h('span', { class: 'cx-meta' }, item.hint));
        const option = { ...item, el };
        el.addEventListener('click', () => pick(option));
        options.push(option);
        return el;
      });
      list.replaceChildren(...nodes, ...(note ? [h('div', { class: 'cx-pop__note', role: 'presentation' }, note)] : []));
      mark(-1);
      show(Boolean(nodes.length || note));
    },
  };
}
