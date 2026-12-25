import { fill, h, iconButton, uid } from './dom.js';

/** Confirm dialog (CMP-11). typeToConfirm mengunci tombol sampai nama resource diketik persis. */
export function confirmDialog({ title, message, confirmLabel, danger = false, typeToConfirm, onConfirm, labels }) {
  return new Promise((resolve) => {
    const trigger = document.activeElement;
    const [titleId, bodyId, inputId] = [uid('cx-dlg'), uid('cx-dlg'), uid('cx-dlg')];
    const cancel = h('button', { type: 'button', class: 'cx-btn' }, labels.cancel);
    const ok = h('button', { type: 'submit', class: `cx-btn ${danger ? 'cx-btn--danger' : 'cx-btn--primary'}`, disabled: Boolean(typeToConfirm) }, confirmLabel);
    const input = typeToConfirm && h('input', { id: inputId, class: 'cx-input', autocomplete: 'off', spellcheck: 'false', on: { input: () => { ok.disabled = input.value.trim() !== typeToConfirm; } } });
    const error = h('p', { class: 'cx-error', role: 'alert', hidden: true });
    let result = false;
    const form = h('form', { on: { submit: async (event) => {
      event.preventDefault();
      if (ok.disabled || ok.getAttribute('aria-busy') === 'true') return;
      ok.setAttribute('aria-busy', 'true');
      error.hidden = true;
      try { await onConfirm?.(); result = true; dialog.close(); } catch (reason) { error.textContent = reason.message; error.hidden = false; } finally { ok.removeAttribute('aria-busy'); }
    } } },
    h('div', { class: 'cx-dialog__head' }, h('h2', { id: titleId }, title), iconButton({ icon: 'x', label: labels.close, className: 'cx-icon-btn cx-icon-btn--sm', tip: false, on: { click: () => dialog.close() } })),
    h('div', { class: 'cx-dialog__body' }, h('p', { id: bodyId }, message), input && h('div', { class: 'cx-field' }, h('label', { class: 'cx-label', for: inputId }, fill(labels.typeToConfirm, { name: typeToConfirm })), input), error),
    h('div', { class: 'cx-dialog__foot' }, cancel, ok));
    const dialog = h('dialog', { class: 'cx-dialog', 'aria-labelledby': titleId, 'aria-describedby': bodyId }, form);
    cancel.addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => { dialog.remove(); if (trigger?.isConnected) trigger.focus(); resolve(result); });
    document.body.append(dialog);
    dialog.showModal();
    cancel.focus();
  });
}
