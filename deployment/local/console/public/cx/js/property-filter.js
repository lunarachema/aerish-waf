// Property filter (CMP-08). Komponen tidak menyimpan hasil: onChange menerima filter dan kata kunci baru.
import { announce, fill, h, icon, iconButton } from './dom.js';
import { combobox } from './listbox.js';
import { describeToken, operatorsOf } from './query-model.js';

export function propertyFilter({ properties, labels, onChange }) {
  let filters = [];
  let keyword;
  let pending = null;
  let timer;
  let live = false; // kata kunci terakhir berasal dari ketikan yang belum di-Enter
  const chips = h('span', { class: 'cx-row' });
  const input = h('input', { type: 'text', class: 'cx-filter__input', 'aria-label': labels.label, placeholder: labels.placeholder });
  const clear = h('button', { type: 'button', class: 'cx-btn cx-btn--text', hidden: true, on: { click: () => { reset(); emit([], undefined); input.focus(); } } }, labels.clearAll);
  const box = h('div', { class: 'cx-filter__box', on: { click: (event) => { if (event.target === box) input.focus(); } } }, icon('search'), chips, input, clear);
  const root = h('div', { class: 'cx-filter' }, box);

  const reset = () => { pending = null; input.value = ''; };
  const emit = (nextFilters, nextKeyword) => { clearTimeout(timer); live = false; set({ filters: nextFilters, keyword: nextKeyword }); onChange({ filters: nextFilters, keyword: nextKeyword }); };
  const chip = (text, remove, label) => h('span', { class: 'cx-filter__token' }, h('span', {}, text), h('button', { type: 'button', class: 'cx-filter__remove', 'aria-label': fill(labels.remove, { name: label }), on: { click: () => { remove(); input.focus(); } } }, icon('x')));

  function draw() {
    const nodes = filters.map((f, i) => { const text = describeToken(f, properties, labels); return chip(text, () => emit(filters.filter((_, n) => n !== i), keyword), text); });
    if (keyword && !(live && keyword === input.value.trim())) nodes.push(chip(`"${keyword}"`, () => emit(filters, undefined), keyword));
    if (pending) nodes.push(h('span', { class: 'cx-filter__token' }, h('span', {}, `${pending.property.label}:${{ gte: ' ≥', lte: ' ≤' }[pending.operator] ?? ''}`)));
    chips.replaceChildren(...nodes);
    chips.hidden = !nodes.length;
    clear.hidden = filters.length + (keyword ? 1 : 0) < 2;
    input.placeholder = pending ? { date: 'YYYY-MM-DD' }[pending.property.type] ?? labels.value : nodes.length ? '' : labels.placeholder;
  }
  function suggest() {
    const typed = input.value.trim().toLowerCase();
    const match = (o) => !typed || o.label.toLowerCase().includes(typed);
    if (!pending) {
      const list = properties.map((p) => ({ label: p.label, value: { property: p } })).filter(match);
      box_.setOptions(list.length ? [{ heading: labels.properties }, ...list] : [], typed ? fill(labels.keywordHint, { value: input.value.trim() }) : undefined);
    } else if (!pending.operator) {
      box_.setOptions(operatorsOf(pending.property).map((op) => ({ label: labels.operators[op], value: { operator: op } })).filter(match));
    } else if (['enum', 'boolean'].includes(pending.property.type)) {
      const options = pending.property.options ?? Object.entries(labels.booleans).map(([value, label]) => ({ value, label }));
      const used = filters.filter((f) => f.key === pending.property.key).map((f) => f.value);
      box_.setOptions(options.filter((o) => !used.includes(o.value)).map((o) => ({ label: o.label, value: { value: o.value } })).filter(match), labels.pickValue);
    } else box_.setOptions([], pending.operator === 'between' ? labels.between : labels.typeValue);
  }
  const commit = (value) => {
    const token = { key: pending.property.key, operator: pending.operator, value };
    reset();
    emit([...filters.filter((f) => !(f.key === token.key && f.operator === token.operator && f.value === value)), token], keyword);
    box_.show(false);
  };
  const box_ = combobox(input, {
    label: labels.label, host: root,
    onPick(choice) {
      input.value = '';
      if (choice.property) {
        const ops = operatorsOf(choice.property);
        pending = { property: choice.property, operator: ['number', 'date'].includes(choice.property.type) && ops.length > 1 ? null : ops[0] };
      } else if (choice.operator) pending.operator = choice.operator;
      else { commit(choice.value); return; }
      draw();
      suggest();
    },
    onEnter(event) {
      const value = input.value.trim();
      event.preventDefault();
      if (!value) return;
      if (!pending) { reset(); emit(filters, value); box_.show(false); return; }
      if (!pending.operator || ['enum', 'boolean'].includes(pending.property.type)) return;
      const range = value.split(/\s*(?:\.\.|–|-(?=\s))\s*/);
      const parts = pending.operator === 'between' ? range : [value];
      const good = (p) => ({ number: p !== '' && Number.isFinite(Number(p)), date: /^\d{4}-\d{2}-\d{2}$/.test(p) && !Number.isNaN(Date.parse(p)) }[pending.property.type] ?? true);
      if ((pending.operator === 'between' && parts.length !== 2) || !parts.every(good)) { announce(labels.invalid); box_.setOptions([], labels.invalid); return; }
      commit(parts.join('..'));
    },
    onEscape() { if (pending || input.value) { reset(); draw(); } },
  });
  input.addEventListener('focus', suggest);
  input.addEventListener('click', () => { if (!box_.open) suggest(); });
  input.addEventListener('input', () => {
    suggest();
    clearTimeout(timer);
    // Kata kunci juga diterapkan setelah 300 ms tanpa ketikan, tanpa memindahkan teks dari input.
    if (!pending) timer = setTimeout(() => {
      const value = input.value.trim();
      if (value.length > 1) { live = true; onChange({ filters, keyword: value }); } else if (!value && live) { live = false; onChange({ filters, keyword: undefined }); }
    }, 300);
  });
  input.addEventListener('keydown', (event) => {
    if (event.key !== 'Backspace' || input.value) return;
    if (pending) { pending = null; draw(); suggest(); } else if (keyword) emit(filters, undefined);
    else if (filters.length) emit(filters.slice(0, -1), keyword);
  });
  /** Selaraskan tampilan dengan query dari URL. */
  function set(query) { filters = query.filters; keyword = query.keyword; draw(); }
  draw();
  return { root, set, reset: () => { reset(); draw(); } };
}
