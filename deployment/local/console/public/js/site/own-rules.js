// The own rules of a site: one or more conditions, and what happens when all of them fit.
// The form always shows conditions. Stored are two shapes (lib/custom-rules.js): the oldest,
// { field, op, value }, for what every engine does in the same way, and { when: [...] } for
// everything else, because an older engine leaves such a rule out instead of blocking with it.
import { $, h, icon, t, tx } from '../ui.js';
import { chips, choices, field, FormProblem, input, ipProblem, isIp, listEditor, multiSelect, select } from '../forms.js';
import { METHODS } from './access.js';
import { COUNTRY_CODES } from './countries.js';
import { conditionsOf, countryName, CUSTOM_FIELD, CUSTOM_OP, customRuleText, valuesOf } from './fields.js';

const MOST = 8;
const NAME = { header: [tx('Name of the header'), 'X-Api-Key'], cookie: [tx('Name of the cookie'), 'session'], arg: [tx('Name of the parameter'), 'id'] };
const TEXT_OPS = ['equals', 'prefix', 'contains', 'in', 'regex', 'regex_i']; const NAMED_OPS = [...TEXT_OPS, 'missing'];
const OPS = { path: ['prefix', 'equals', 'contains', 'in', 'regex', 'regex_i'], uri: ['contains', 'prefix', 'equals', 'in', 'regex', 'regex_i'], arg: NAMED_OPS, header: NAMED_OPS, cookie: NAMED_OPS, host: ['equals', 'in', 'prefix', 'contains'], method: ['in'], country: ['in', 'missing'], ip: ['in'] };
const HINT = {
  path: [tx('For example /wp-admin. The part after a question mark does not belong to it, and upper and lower case count as the same.'), '/wp-admin'],
  uri: [tx('The address with everything after the question mark, for example /search?q=shoes. Upper and lower case differ.'), 'debug=1'], host: [tx('For a site with several names, for example api.example.com.'), 'api.example.com'],
};

// "is missing" is a comparison of its own on the page, and an empty text for the engine.
const shownOp = (c) => (['equals', 'in'].includes(c.op || 'equals') && (c.value === '' || (Array.isArray(c.value) && c.value.length === 1 && c.value[0] === '')) ? 'missing' : c.op || 'equals');

// One condition. read() returns it or throws a FormProblem.
function conditionBox(c, remove) {
  const box = h('div.stack-s'); let read = () => '';
  const ops = (k) => OPS[k] || []; // a part that only a newer Console knows can still be looked at
  const what = select(Object.keys(OPS).map((k) => [k, t(CUSTOM_FIELD[k])]).concat(!c.field || OPS[c.field] ? [] : [[c.field, c.field]]), { value: c.field || 'path', onchange: () => { op = ops(what.value)[0] || 'equals'; value = ''; draw(); } });
  const name = input({ value: c.name || '', class: 'mono' });
  let op = c.field ? shownOp(c) : 'prefix'; let value = c.value ?? '';
  const known = c.field ? shownOp(c) : ''; // a comparison that somebody set through the API stays possible

  function valueField() {
    const kind = what.value; const many = op === 'in';
    const wrap = (el, reader) => { read = reader; return el; };
    if (op === 'missing') return wrap(null, () => '');
    const need = (el, list) => { if (!list.length) throw new FormProblem($('button.multi', el) || $('input', el), t('Enter a value.')); return list; };
    if (kind === 'country' && many) {
      const el = multiSelect({ label: t('Countries'), values: valuesOf(value).filter(Boolean), placeholder: t('Choose countries'), options: COUNTRY_CODES.map((cc) => ({ value: cc, label: countryName(cc), sub: cc })) });
      const unknown = valuesOf(value).includes(''); return wrap(el, () => need(el, el.values()).concat(unknown ? [''] : []));
    }
    if (kind === 'method' && many) {
      const el = multiSelect({ label: t('Request methods'), values: valuesOf(value), placeholder: t('Choose methods'), options: METHODS.map((m) => ({ value: m, label: m })), custom: (v) => (/^[a-z]{3,20}$/i.test(v) ? { value: v.toUpperCase(), label: v.toUpperCase() } : null) });
      return wrap(el, () => need(el, el.values()));
    }
    if (many) {
      const list = valuesOf(value).filter(Boolean); const empty = valuesOf(value).includes('') && Array.isArray(value);
      // Chips part a text at spaces, and in these three a value often has some.
      if (['arg', 'header', 'cookie'].includes(kind) || (kind !== 'ip' && list.some((v) => /[\s,;]/.test(v)))) {
        const el = h('textarea', { class: 'mono', rows: 4, spellcheck: 'false' }); el.value = list.join('\n');
        return wrap(field({ label: t('One of these values, one on each line'), control: el }), () => { const v = el.value.split('\n').map((x) => x.trim()).filter(Boolean); if (!v.length) throw new FormProblem(el, t('Enter a value.')); return v.concat(empty ? [''] : []); });
      }
      const el = chips({ label: t('One of these values'), values: list, placeholder: kind === 'ip' ? '203.0.113.0/24' : (HINT[kind] || [])[1] || '', check: kind === 'ip' ? ipProblem : kind === 'path' ? pathProblem : undefined });
      return wrap(el, () => { const left = $('input', el).value.trim(); if (left) throw new FormProblem($('input', el), t('Press Enter to add this value, or remove it.')); return need(el, el.values()).concat(empty ? [''] : []); });
    }
    const el = input({ value: Array.isArray(value) ? value.join(',') : value, class: 'mono', maxlength: 1000, placeholder: /^regex/.test(op) ? '' : kind === 'ip' ? '203.0.113.7' : (HINT[kind] || [])[1] || '' });
    const help = /^regex/.test(op) ? t('A regular expression, for example ^/old-api/ for everything that begins with /old-api/.') : HINT[kind] ? t(HINT[kind][0]) : '';
    return wrap(field({ label: /^regex/.test(op) ? t('Pattern') : t('Value'), control: el, help }), () => {
      const v = el.value.trim();
      if (!v) throw new FormProblem(el, t('Enter a value.'));
      if (/^regex/.test(op)) { try { RegExp(v); } catch (_) { throw new FormProblem(el, t('This pattern is not valid.')); } return v; }
      const problem = kind === 'ip' && !(isIp(v) && !v.includes('/')) ? ipProblem(v) || t('Enter one IP address. For several addresses or ranges choose "is one of".') : kind === 'path' ? pathProblem(op === 'contains' ? '/' + v : v) : '';
      if (problem) throw new FormProblem(el, problem);
      return v;
    });
  }
  function draw() {
    const all = ops(what.value).concat(what.value === c.field && known && !ops(what.value).includes(known) ? [known] : []);
    const how = select(all.map((k) => [k, t(k === 'missing' ? (what.value === 'country' ? tx('is not known') : tx('is missing or empty')) : what.value === 'path' && k === 'prefix' ? tx('is this page or below it') : CUSTOM_OP[k] || k)]), { value: op, onchange: () => { try { value = read(); } catch (_) { /* starts empty */ } op = how.value; draw(); } });
    const had = box.contains(document.activeElement) ? document.activeElement : null;
    box.replaceChildren(h('div.fields', field({ label: t('Part of the request'), control: what }), NAME[what.value] ? field({ label: t(NAME[what.value][0]), control: name }) : null, field({ label: t('Condition'), control: how })), valueField() || '');
    name.placeholder = (NAME[what.value] || [])[1] || '';
    if (had) (had === what ? what : how).focus(); // drawing again takes the focus away
  }
  draw();
  const title = h('b'); const drop = h('button.icon-btn', { type: 'button', title: t('Remove'), onclick: remove }, icon('trash'));
  const el = h('div.rule', { role: 'group' }, h('div.rule-head', { style: 'cursor:default' }, h('div.rule-title', title), drop), h('div.rule-body', box));
  return {
    el, focus: () => what.focus(),
    place(n, count) {
      title.textContent = n === 1 ? t('If') : t('and if'); drop.hidden = count === 1;
      el.setAttribute('aria-label', t('Condition {n}', { n })); drop.setAttribute('aria-label', t('Remove condition {n}', { n }));
    },
    read() {
      const { field: _, op: __, value: ___, name: ____, ...rest } = c; const out = { ...rest, field: what.value };
      if (NAME[what.value]) {
        out.name = name.value.trim();
        if (!out.name) throw new FormProblem(name, t('Enter the name.'));
        if (what.value === 'arg' && out.name.indexOf('[') > 0) throw new FormProblem(name, t('Parameters such as id[] and id[x] count as id. Enter {name}.', { name: out.name.split('[')[0] }));
      }
      return { ...out, op: op === 'missing' ? 'equals' : op, value: read() };
    },
  };
}
const pathProblem = (v) => (/^\/[^\s?#]*$/.test(v) ? '' : t('Write the path as it is in the address, starting with / and without the part after a question mark.'));

// ---- Stored shapes ---------------------------------------------------------------------
const FIRST = { field: ['uri', 'arg', 'header', 'cookie', 'method', 'ip'], op: ['equals', 'regex', 'regex_i'] };
export function storedRule(rule, conditions, { action, enabled }) {
  const { field: _, op: __, value: ___, name: ____, when: _____, action: ______, enabled: _______, ...rest } = rule; const [c] = conditions;
  if (conditions.length === 1 && action === 'block' && enabled && FIRST.field.includes(c.field) && FIRST.op.includes(c.op) && typeof c.value === 'string' && c.value) return { ...rest, ...c };
  return { ...rest, when: conditions, ...(action === 'block' ? {} : { action }), ...(enabled ? {} : { enabled: false }) };
}

function ruleForm(r) {
  const boxes = []; const root = h('div.stack-s'); let action = r.action || 'block';
  const note = input({ value: r.description || '', maxlength: 200 });
  const more = h('button.btn.btn-s', { type: 'button', onclick: () => { put({}).focus(); } }, icon('plus'), t('Add a condition'));
  const count = () => { boxes.forEach((b, i) => b.place(i + 1, boxes.length)); more.disabled = boxes.length >= MOST; };
  function put(c) {
    const b = conditionBox(c, () => { boxes.splice(boxes.indexOf(b), 1); b.el.remove(); count(); more.focus(); });
    boxes.push(b); root.append(b.el); count();
    return b;
  }
  conditionsOf(r).forEach(put);
  return {
    body: [h('p.muted', t('The rule fits a request when all of its conditions are true.')), root, h('div', more),
      choices({ legend: t('What happens then?'), value: action, onchange: (v) => { action = v; }, options: [
        { value: 'block', title: t('Refuse'), text: t('The visitor sees the block page.') },
        { value: 'log', title: t('Only record'), text: t('Nothing changes for visitors. The events show whom the rule would hit. Start here when you are not sure.') },
        { value: 'challenge', title: t('Check the browser'), text: t('The visitor waits about a second while the browser solves a small puzzle. Programs such as mobile apps cannot pass it.') }] }),
      field({ label: t('Description'), control: note, optional: true, help: t('Shown in the events, for example: Close the hole in plugin X until the update.') })],
    read() {
      const { description: _, ...rest } = r; const text = note.value.trim();
      return storedRule({ ...rest, ...(text ? { description: text } : {}) }, boxes.map((b) => b.read()), { action, enabled: r.enabled !== false });
    },
  };
}

export const ruleTitle = (r) => r.description || customRuleText(r, false);
const ACTION = { log: tx('Only recorded'), challenge: tx('Browser check') };
export function ownRules({ draft: d, changed, readonly }) {
  d.custom_rules = d.custom_rules || [];
  return listEditor({
    items: d.custom_rules, name: 'custom_rules', disabled: readonly, max: 100, wide: true, sortable: true, onchange: changed, form: ruleForm, blank: () => ({}),
    title: ruleTitle, sub: (r) => [r.description ? customRuleText(r, false) : '', ACTION[r.action] ? t(ACTION[r.action]) : ''].filter(Boolean).join(' · '),
    off: (r) => r.enabled === false, onoff: (r, on) => storedRule(r, conditionsOf(r), { action: r.action || 'block', enabled: on }),
    add: t('Add a rule'), emptyText: t('There are none. Useful to close a known hole in your application until it is repaired.'), dialogTitle: (isNew) => (isNew ? t('Add a rule') : t('Change the rule')),
  });
}
export const ORDER = tx('Rules are read from top to bottom. The first one that fits and refuses or checks the browser ends the search, so put rules that refuse above those that check the browser.');

export function ownRuleRisks(a, b) {
  const on = (site, action) => (site.custom_rules || []).filter((r) => r.enabled !== false && (r.action || 'block') === action); 
  // The same rule in another shape: an old one is written anew as soon as somebody opens it.
  const same = (r) => JSON.stringify(conditionsOf(r).map((c) => [c.field, c.op || 'equals', c.name || '', c.op === 'in' ? valuesOf(c.value).slice().sort() : c.value]));
  const fresh = (action) => { const had = new Set(on(a, action).map(same)); return on(b, action).filter((r) => !had.has(same(r))).map(ruleTitle); };
  const [refused, checked] = [fresh('block'), fresh('challenge')];
  return [refused.length ? t('Requests that fit these rules are refused from now on: {list}. If you are not sure whom that hits, let them only record first.', { list: refused.join('; ') }) : '',
    checked.length ? t('Visitors that fit these rules have to pass the browser check from now on: {list}. Mobile apps and other programs cannot.', { list: checked.join('; ') }) : ''].filter(Boolean);
}
