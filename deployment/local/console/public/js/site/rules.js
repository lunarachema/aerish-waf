// Topic "Your own rules": conditions of your own, and pages that are not inspected.
import { fmtDateTime, h, t, tx, titled } from '../ui.js';
import { chips, field, input, ipProblem, listEditor, select } from '../forms.js';
import { checkPath, MATCH } from './access.js';
import { pathText } from './fields.js';
import { isoTime, localTime } from './exceptions.js';
import { ORDER, ownRuleRisks, ownRules } from './own-rules.js';

const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));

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
    return ownRuleRisks(a, b).concat((b.bypass_rules || []).filter((x) => !over(x) && !old.has([x.path, x.match, (x.source_ips || []).join()].join('|')))
      .map((x) => ((x.source_ips || []).length ? t('Requests to {path} from the listed addresses are no longer checked for attacks.', { path: x.path }) : t('Nobody is checked for attacks on {path} any more. An exception for a single rule is safer.', { path: x.path }))));
  },
  render(ctx) {
    const { draft: d, changed, readonly } = ctx; const own = ownRules(ctx);
    const skip = listEditor({ items: d.bypass_rules, disabled: readonly, onchange: changed, form: bypassForm, blank: () => ({}), off: over, title: (r) => pathText(r), sub: (r) => [(r.source_ips || []).length ? r.source_ips.join(', ') : t('for everybody'), r.expires_at ? t('until {date}', { date: fmtDateTime(r.expires_at) }) : '', r.reason].filter(Boolean).join(' · '), add: t('Add a page'), emptyText: t('Every page is inspected. That is the safest choice.'), dialogTitle: (isNew) => (isNew ? t('Do not inspect a page') : t('Change the page')) });
    return h('div.cards', card(t('Rules for special requests'), t('Each rule looks at one or more parts of a request. When all of them fit, the request is refused, checked or only recorded. They work in every mode, also when protection only watches.'),
      h('div.stack-s', { 'data-field': 'custom_rules' }, own.el, h('p.help', t(ORDER)))),
      card(t('Pages that are not inspected'), t('Last resort for a page where the attack rules get in the way, such as a webhook. Lists and limits still apply.'), h('div', { 'data-field': 'bypass_rules' }, skip.el)));
  },
};
