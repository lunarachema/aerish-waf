// Topic "Your own rules": refuse something special, or leave a page uninspected.
import { fmtDateTime, h, t, tx, titled } from '../ui.js';
import { chips, field, FormProblem, input, ipProblem, listEditor, select } from '../forms.js';
import { checkPath, MATCH } from './access.js';
import { customRuleText, pathText } from './fields.js';
import { isoTime, localTime } from './exceptions.js';

const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));
const NAME_LABEL = { header: tx('Name of the header'), cookie: tx('Name of the cookie'), arg: tx('Name of the field') };

function customForm(r) {
  const what = select([['uri', t('Page address')], ['arg', t('Form field or address parameter')], ['header', t('Request header')], ['cookie', t('Cookie')], ['method', t('Request method')], ['ip', t('Visitor address (IP)')]], { value: r.field || 'uri', onchange: () => draw() });
  const name = input({ value: r.name || '', class: 'mono' }); const nameBox = h('div');
  const op = select([['equals', t('is exactly')], ['regex', t('matches the pattern')], ['regex_i', t('matches the pattern, ignoring case')]], { value: r.op || 'regex_i' });
  const value = input({ value: r.value || '', class: 'mono', maxlength: 500 });
  const note = input({ value: r.description || '', maxlength: 160 });
  const draw = () => nameBox.replaceChildren(NAME_LABEL[what.value] ? field({ label: t(NAME_LABEL[what.value]), control: name }) : ''); draw();
  return {
    body: [h('p.muted', t('A request is refused when this is true:')), field({ label: t('Part of the request'), control: what }), nameBox, field({ label: t('Condition'), control: op }), field({ label: t('Value or pattern'), control: value, help: t('Example for an address: ^/old-api/') }),
      field({ label: t('Description'), control: note, optional: true, help: t('Shown in the events, for example: Close the hole in plugin X until the update.') })],
    read() {
      const named = !!NAME_LABEL[what.value];
      if (named && !name.value.trim()) throw new FormProblem(name, t('Enter the name.'));
      if (!value.value) throw new FormProblem(value, t('Enter a value.'));
      if (op.value !== 'equals') { try { RegExp(value.value); } catch (_) { throw new FormProblem(value, t('This pattern is not valid.')); } }
      const out = { ...r, field: what.value, op: op.value, value: value.value };
      if (named) out.name = name.value.trim(); else delete out.name;
      if (note.value.trim()) out.description = note.value.trim(); else delete out.description;
      return out;
    },
  };
}
function bypassForm(r) {
  const path = input({ value: r.path || '', class: 'mono', placeholder: '/api/webhook' });
  const match = select(MATCH(), { value: r.match || 'exact' });
  const from = chips({ label: t('Only for these visitor addresses'), values: (r.source_ips || []).slice(), check: ipProblem, optional: true, placeholder: '203.0.113.7', help: t('Strongly recommended, for example the addresses of your payment provider.') });
  const until = input({ type: 'datetime-local', value: localTime(r.expires_at) }); const reason = input({ value: r.reason || '', maxlength: 160 });
  return {
    body: [field({ label: t('Page address'), control: path }), field({ label: t('Applies to'), control: match }), from, field({ label: t('Until'), control: until, optional: true }), field({ label: t('Reason'), control: reason, optional: true, help: t('For your colleagues and for an audit.') })],
    read: () => ({ ...r, path: checkPath(path, match.value), match: match.value, source_ips: from.values(), expires_at: isoTime(until.value), reason: reason.value.trim() }),
  };
}
const over = (r) => !!r.expires_at && new Date(r.expires_at) < new Date();

export default {
  id: 'rules', icon: 'sliders', title: tx('Your own rules'), fields: ['custom_rules', 'bypass_rules'],
  risks(a, b) {
    const old = new Set((a.bypass_rules || []).map((x) => [x.path, x.match, (x.source_ips || []).join()].join('|')));
    return (b.bypass_rules || []).filter((x) => !over(x) && !old.has([x.path, x.match, (x.source_ips || []).join()].join('|')))
      .map((x) => ((x.source_ips || []).length ? t('Requests to {path} from the listed addresses are no longer checked for attacks.', { path: x.path }) : t('Nobody is checked for attacks on {path} any more. An exception for a single rule is safer.', { path: x.path })));
  },
  render({ draft: d, changed, readonly }) {
    const own = listEditor({ items: d.custom_rules, disabled: readonly, max: 50, onchange: changed, form: customForm, blank: () => ({}), title: (r) => r.description || customRuleText(r), sub: (r) => (r.description ? customRuleText(r) : ''), add: t('Add a rule'), emptyText: t('There are none. Useful to close a known hole in your application until it is repaired.'), dialogTitle: (isNew) => (isNew ? t('Add a rule') : t('Change the rule')) });
    const skip = listEditor({ items: d.bypass_rules, disabled: readonly, onchange: changed, form: bypassForm, blank: () => ({}), off: over, title: (r) => pathText(r), sub: (r) => [(r.source_ips || []).length ? r.source_ips.join(', ') : t('for everybody'), r.expires_at ? t('until {date}', { date: fmtDateTime(r.expires_at) }) : '', r.reason].filter(Boolean).join(' · '), add: t('Add a page'), emptyText: t('Every page is inspected. That is the safest choice.'), dialogTitle: (isNew) => (isNew ? t('Do not inspect a page') : t('Change the page')) });
    return h('div.cards', card(t('Refuse something special'), t('Each rule looks at one part of the request and refuses it when it matches. They work in every mode, also when protection only watches.'), h('div', { 'data-field': 'custom_rules' }, own.el)),
      card(t('Pages that are not inspected'), t('Last resort for a page where the attack rules get in the way, such as a webhook. Lists and limits still apply.'), h('div', { 'data-field': 'bypass_rules' }, skip.el)));
  },
};
