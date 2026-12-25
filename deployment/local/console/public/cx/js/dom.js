// Pembuat elemen. Teks selalu lewat textContent, tidak ada innerHTML di seluruh paket.
let iconUrl = '/icons/icons.svg';
export const setIconUrl = (url) => { iconUrl = url; };

export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'on') for (const [type, fn] of Object.entries(value)) el.addEventListener(type, fn);
    else if (key === 'data') for (const [k, v] of Object.entries(value)) { if (v !== undefined && v !== null) el.dataset[k] = v; }
    else if (key === 'value') el.value = value;
    else el.setAttribute(key, value === true ? '' : value);
  }
  el.append(...children.flat(Infinity).filter((c) => c !== undefined && c !== null && c !== false));
  return el;
}

export function icon(name, className = 'cx-icon') {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('class', className);
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const use = document.createElementNS(ns, 'use');
  use.setAttribute('href', `${iconUrl}#${name}`);
  svg.append(use);
  return svg;
}

export function iconButton({ icon: name, label, className = 'cx-icon-btn', tip = true, ...props }) {
  return h('button', { type: 'button', class: className, 'aria-label': label, ...props, data: { ...(tip && { tip: label }), ...props.data } }, icon(name));
}

let counter = 0;
export const uid = (prefix = 'cx') => `${prefix}-${(counter += 1)}`;

/** Isi {nama} pada label dari katalog. */
export const fill = (template, values) => template.replace(/\{(\w+)\}/g, (all, key) => values[key] ?? all);

let region;
/** Umumkan perubahan lewat live region (NFR-A11Y-04). */
export function announce(message) {
  region ??= document.body.appendChild(h('div', { class: 'cx-vh', role: 'status', 'aria-live': 'polite' }));
  region.textContent = '';
  setTimeout(() => { region.textContent = message; }, 50);
}
