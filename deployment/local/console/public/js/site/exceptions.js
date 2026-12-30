// One exception: what was stopped by mistake, and for which part of the site it stays
// quiet. People tick them in a list in plain words. A rule that is not on the list can be
// found by typing its number.
import { h, t, tServer, tx } from '../ui.js';
import { choices, field, FormProblem, input, multiSelect, select } from '../forms.js';
import { kindOf, kinds, placeText } from './fields.js';

const METHODS = ['', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
const DAYS = 864e5;
export const localTime = (iso) => { if (!iso) return ''; const d = new Date(iso); return new Date(d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 16); };
export const isoTime = (v) => (v ? new Date(v).toISOString() : null);

// ---- What was stopped by mistake? ----------------------------------------------------
// Several kinds can be ticked: one harmless text often sets off more than one of them.
function rulePicker(ids) {
  const options = kinds.map((k) => {
    // An exception made from an event covers only the rules of that event.
    const own = k.rule_ids.filter((id) => ids.includes(id)); const part = own.length > 0 && own.length < k.rule_ids.length;
    return { value: (part ? own : k.rule_ids).join(' '), label: tServer(k.title) + (part ? ' (' + t('as in the event') + ')' : ''), sub: tServer(k.normal || k.text), words: k.rule_ids.join(' ') + ' ' + tServer(k.text),
      group: k.recent ? t('Seen on this site in the last 7 days') : tServer(k.group), note: k.recent ? t('{n} times', { n: k.recent }) : '', recent: k.recent };
  }).sort((a, b) => b.recent - a.recent);
  const unknown = ids.filter((id) => !kindOf(id)).map(String);
  const el = multiSelect({ label: t('What was stopped by mistake?'), options, values: options.filter((o) => ids.includes(Number(o.value.split(' ')[0]))).map((o) => o.value).concat(unknown),
    help: t('Not sure? Open the event that was stopped by mistake and press "This was a mistake".'),
    custom: (v) => (/^\d{5,8}$/.test(v) ? { value: v, label: t('Rule {id}', { id: v }) } : null) });
  return { el, read() {
    const list = el.values().flatMap((v) => v.split(' ').map(Number));
    if (!list.length) throw new FormProblem(el.button, t('Choose what was stopped by mistake.'));
    return list;
  } };
}

// ---- Which part of the page? ----------------------------------------------------------
const PLACES = [['', tx('The whole page')], ['ARGS', tx('One form field')], ['REQUEST_COOKIES', tx('One cookie')], ['REQUEST_HEADERS', tx('One header')]];
function placePicker(param) {
  const [, kind = '', name = ''] = /^([A-Z_]+)(?::(.+))?$/.exec(param) || [];
  const known = PLACES.some(([k]) => k === kind) && (!kind || name);
  const where = select(PLACES.map(([k, l]) => [k, t(l)]).concat(known ? [] : [[param, placeText(param)]]), { value: known ? kind : param });
  const which = input({ value: known ? name : '', class: 'mono', placeholder: 'q' });
  const set = () => { which.disabled = !PLACES.some(([k]) => k && k === where.value); };
  where.addEventListener('change', () => { set(); which.focus(); }); set();
  return {
    el: h('div.fields', field({ label: t('Part of the page'), control: where }), field({ label: t('Its name'), control: which, help: t('For example q for a search field. The name is shown in the event.') })),
    read() {
      if (which.disabled) return where.value;
      const v = which.value.trim();
      if (!v) throw new FormProblem(which, t('Enter the name, for example q.'));
      return where.value + ':' + v;
    },
  };
}

// ---- Until when? ------------------------------------------------------------------------
function endPicker(value) {
  const when = select([['', t('Without an end')], ['7', t('7 days')], ['30', t('30 days')], ['90', t('90 days')], ['own', t('Until a date of your choice')]], { value: value ? 'own' : '' });
  const date = input({ type: 'datetime-local', value: localTime(value), 'aria-label': t('End date'), disabled: !value });
  when.addEventListener('change', () => {
    date.disabled = when.value !== 'own';
    date.value = Number(when.value) ? localTime(new Date(Date.now() + when.value * DAYS).toISOString()) : when.value ? date.value : '';
  });
  return {
    el: h('div.fields', field({ label: t('How long?'), control: when, help: t('After this moment the rule works again by itself.') }), field({ label: t('End date'), control: date })),
    read() {
      if (when.value === 'own' && !date.value) throw new FormProblem(date, t('Choose a date.'));
      return isoTime(date.value);
    },
  };
}

export function exceptionForm(x) {
  const rule = rulePicker(x.rule_ids);
  let everywhere = !x.scoped;
  const path = input({ value: x.path || '', class: 'mono', placeholder: '/search' });
  const match = select([['exact', t('Only this address')], ['prefix', t('This address and below')]], { value: x.path_match || 'prefix' });
  const place = placePicker(x.param || '');
  const method = select([...new Set([...METHODS, x.method || ''])].map((m) => [m, m || t('Every method')]), { value: x.method || '' }); // also one that came through the API
  const source = input({ value: x.source_ip || '', class: 'mono', placeholder: '203.0.113.7' });
  const end = endPicker(x.expires_at);
  const reason = input({ value: x.reason || '', maxlength: 500 });
  const scope = h('div.form', { hidden: everywhere },
    h('div.fields', field({ label: t('Page address'), control: path }), field({ label: t('Applies to'), control: match })),
    place.el,
    h('details', { open: !!(x.method || x.source_ip) }, h('summary.small', { style: 'cursor:pointer' }, t('More precise')),
      h('div.fields', { style: 'margin-top:12px' }, field({ label: t('Method'), control: method }), field({ label: t('Visitor address (IP)'), control: source, optional: true }))));
  return {
    body: [rule.el,
      choices({ legend: t('Where should it stay quiet?'), value: everywhere ? 'all' : 'part', onchange: (v) => { everywhere = v === 'all'; scope.hidden = everywhere; },
        options: [{ value: 'part', title: t('Only for one page or field'), text: t('Recommended. The rule keeps working everywhere else.') }, { value: 'all', title: t('For the whole site'), text: t('This attack is no longer recognised anywhere on this site.') }] }),
      scope, end.el,
      field({ label: t('Reason'), control: reason, optional: true, help: t('For your colleagues and for an audit.') })],
    read() {
      const ids = rule.read();
      const p = path.value.trim(); const part = everywhere ? '' : place.read();
      if (!everywhere && !p && !part && !source.value.trim()) throw new FormProblem(path, t('Enter a page address, a field or a visitor address, or choose the whole site.'));
      if (!everywhere && p && !p.startsWith('/')) throw new FormProblem(path, t('A page address starts with /'));
      const out = { ...x, rule_ids: ids, scoped: !everywhere, enabled: x.enabled !== false };
      for (const k of ['path', 'path_match', 'param', 'method', 'source_ip', 'expires_at', 'reason']) delete out[k];
      if (!everywhere) Object.assign(out, p ? { path: p, path_match: match.value } : {}, part ? { param: part } : {}, method.value ? { method: method.value } : {}, source.value.trim() ? { source_ip: source.value.trim() } : {});
      const until = end.read();
      if (until) out.expires_at = until;
      if (reason.value.trim()) out.reason = reason.value.trim();
      return out;
    },
  };
}
