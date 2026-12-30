// Topic "Limits and bots": how much one visitor may do, and automatic visitors.
import { fmtNum, h, sides, t, toggle, tx, titled } from '../ui.js';
import { choices, field, FormProblem, input, listEditor, number, select, setting } from '../forms.js';
import { checkPath, methodBoxes, readMethods } from './access.js';
import { RATE_KEYS, rateRuleText, sizeToMb } from './fields.js';

const card = (title, text, ...body) => h('section.card', h('div.card-head', titled('h2', title, text)), h('div.card-body', body));
const NEEDS_NAME = ['header', 'cookie', 'arg'];
const keyOptions = (now) => Object.entries(RATE_KEYS).filter(([k]) => k !== 'jwt_sub' || now === k).map(([k, l]) => [k, t(l)]);
const NAME_LABEL = { header: tx('Name of the header'), cookie: tx('Name of the cookie'), arg: tx('Name of the field') };
const NAME_HINT = { header: 'X-Api-Key', cookie: 'session', arg: 'username' };

// What people usually want to limit; fills the form in one click.
const TEMPLATES = [
  ['login', tx('Sign-in page'), { name: tx('Sign-in attempts'), path: '/login', path_match: 'prefix', methods: ['POST'], key: 'ip', requests: 10, period: 60 }],
  ['otp', tx('One-time code (OTP)'), { name: tx('One-time code requests'), path: '/otp', path_match: 'prefix', methods: ['POST'], key: 'ip', requests: 5, period: 300 }],
  ['reset', tx('Forgotten password'), { name: tx('Password reset requests'), path: '/forgot-password', path_match: 'prefix', methods: ['POST'], key: 'ip', requests: 5, period: 600 }],
  ['api', tx('API'), { name: tx('API calls'), path: '/api/', path_match: 'prefix', methods: [], key: 'ip', requests: 300, period: 60 }],
];

function rateForm(r, isNew) {
  const name = input({ value: r.name || '', maxlength: 80 });
  const path = input({ value: r.path || '', class: 'mono', placeholder: '/login' });
  const match = select([['prefix', t('This address and below')], ['exact', t('Only this address')]], { value: r.path_match || 'prefix' });
  const requests = number({ value: r.requests || 10, min: 1, max: 100000 });
  const period = select([[1, t('1 second')], [10, t('10 seconds')], [60, t('1 minute')], [300, t('5 minutes')], [600, t('10 minutes')], [3600, t('1 hour')]].concat([1, 10, 60, 300, 600, 3600, undefined].includes(r.period) ? [] : [[r.period, t('{n} seconds', { n: r.period })]]), { value: r.period || 60 });
  const key = select(keyOptions(r.key), { value: r.key || 'ip', onchange: () => drawKey() });
  const keyName = input({ value: r.key_name || '', class: 'mono' });
  const nameField = h('div');
  const drawKey = () => nameField.replaceChildren(NEEDS_NAME.includes(key.value) ? field({ label: t(NAME_LABEL[key.value]), control: keyName }) : ''); drawKey();
  const methods = h('div'); const setMethods = (m) => methods.replaceChildren(methodBoxes(m)); setMethods(r.methods);
  let action = r.action || 'block';
  const templates = isNew ? h('fieldset', h('legend', t('Start from an example')), h('div.row', TEMPLATES.map(([, label, x]) => h('button.btn.btn-s', { type: 'button', onclick: () => { name.value = t(x.name); path.value = x.path; match.value = x.path_match; requests.value = x.requests; period.value = x.period; key.value = x.key; drawKey(); setMethods(x.methods); } }, t(label))))) : null;
  return {
    body: [templates, field({ label: t('Name'), control: name, optional: true }), field({ label: t('Page address'), control: path }), field({ label: t('Applies to'), control: match }),
      h('div.fields', field({ label: t('At most this many requests'), control: requests }), field({ label: t('Within'), control: period })),
      field({ label: t('Counted per'), control: key, help: t('With a form field such as the user name, an attack on one account is noticed even when it comes from many addresses.') }), nameField,
      h('fieldset', h('legend', t('Only for these request methods'), h('span.opt', ' (' + t('optional') + ')')), methods),
      choices({ legend: t('When the limit is reached'), value: action, onchange: (v) => { action = v; }, options: [{ value: 'block', title: t('Refuse'), text: t('The visitor is asked to wait.') }, { value: 'monitor', title: t('Only record'), text: t('To find a good number first.') }] })],
    read() {
      const p = checkPath(path, match.value); const n = Number(requests.value);
      if (!Number.isInteger(n) || n < 1) throw new FormProblem(requests, t('Enter a whole number of at least 1.'));
      if (NEEDS_NAME.includes(key.value) && !keyName.value.trim()) throw new FormProblem(keyName, t('Enter the name.'));
      const out = { ...r, id: r.id || 'r' + Math.random().toString(36).slice(2, 10), name: name.value.trim(), enabled: r.enabled !== false, path: p, path_match: match.value, methods: readMethods(methods), key: key.value, requests: n, period: Number(period.value), action };
      if (NEEDS_NAME.includes(key.value)) out.key_name = keyName.value.trim(); else delete out.key_name;
      return out;
    },
  };
}

// Also without "refuse known bad bots": these crawlers are not bad, only unwanted by some.
export function aiTrainingSetting({ draft: d, changed, readonly }) {
  const bot = d.bot_block = d.bot_block || {};
  return setting({ title: t('Refuse crawlers for AI training'), help: t('Programs that collect pages to train AI models and say so, such as GPTBot, ClaudeBot and CCBot. Search engines and assistants that open a page for a person are not refused. Programs that hide their name are not found this way.'),
    control: toggle(!!bot.ai_training, t('Refuse crawlers for AI training'), (v) => { if (v) bot.ai_training = true; else delete bot.ai_training; changed(); }, readonly) });
}
export const aiTrainingRisks = (a, b) => (b.bot_block && b.bot_block.ai_training && !(a.bot_block && a.bot_block.ai_training)
  ? [t('Crawlers for AI training are refused from now on. AI services may know less about this site later.')] : []);

export default {
  id: 'limits', icon: 'gauge', title: tx('Limits and bots'),
  fields: ['rate_limit', 'rate_rules', 'conn_limit', 'body_limit', 'bot_block', 'challenge'],
  risks(a, b) {
    const out = [];
    if (b.challenge && b.challenge.enabled && !(a.challenge && a.challenge.enabled)) out.push(t('Every visitor sees a short check first. Programs that call this site, such as mobile apps and partners, cannot pass it.'));
    if (b.rate_limit && b.rate_limit.enabled && b.rate_limit.key === 'ip' && b.rate_limit.rate < 5 && !(a.rate_limit && a.rate_limit.enabled && a.rate_limit.rate <= b.rate_limit.rate)) out.push(t('{n} requests per second is very little: one ordinary page often needs 20 or more.', { n: b.rate_limit.rate }));
    return out.concat(aiTrainingRisks(a, b));
  },
  render(ctx) {
    const { draft: d, changed, redraw, readonly } = ctx;
    const { rate_limit: rl, bot_block: bot, challenge: ch } = d;
    const num = (obj, k, attrs) => { const el = number({ value: obj[k] || '', disabled: readonly, ...attrs, oninput: () => { obj[k] = Number(el.value) || 0; changed(); } }); return el; };
    const keySel = select(keyOptions(rl.key), { value: rl.key || 'ip', disabled: readonly, onchange: () => { rl.key = keySel.value; if (!NEEDS_NAME.includes(rl.key)) rl.name = ''; changed(); redraw(); } });
    const keyName = input({ value: rl.name || '', class: 'mono', placeholder: NAME_HINT[rl.key] || '', disabled: readonly, oninput: () => { rl.name = keyName.value.trim(); changed(); } });
    const rules = listEditor({ items: d.rate_rules, disabled: readonly, max: 50, onchange: changed, form: (r) => rateForm(r, !r.id), blank: () => ({}), off: (r) => r.enabled === false, title: (r) => r.name || r.path, sub: (r) => rateRuleText(r) + ((r.methods || []).length ? ' · ' + r.methods.join(', ') : '') + (r.action === 'monitor' ? ' · ' + t('Recorded only') : ''), add: t('Limit a page'), emptyText: t('No page has its own limit. Start with the sign-in page: it stops programs that guess passwords.'), dialogTitle: (isNew) => (isNew ? t('Limit a page') : t('Change the limit')) });
    const size = number({ value: sizeToMb(d.body_limit.max_body_size) ?? '', min: 0, step: 'any', placeholder: '50', disabled: readonly, oninput: () => { const mb = Number(size.value); if (size.value === '') delete d.body_limit.max_body_size; else d.body_limit.max_body_size = Number.isInteger(mb) ? mb + 'm' : Math.round(mb * 1024) + 'k'; changed(); } });
    return h('div.cards',
      card(t('Limits for single pages'), t('Protects sign-in, one-time codes and payment pages against programs that keep trying.'), h('div', { 'data-field': 'rate_rules' }, rules.el)),
      sides([
      card(t('Limits for the whole site'), null,
        setting({ title: t('Request limit'), help: t('Stops one visitor from flooding the site. Count generously: one page often loads 20 to 50 files.'), control: toggle(rl.enabled, t('Request limit'), (v) => { rl.enabled = v; if (v && !rl.rate) { rl.rate = 50; rl.burst = 100; rl.key = rl.key || 'ip'; } changed(); redraw(); }, readonly),
          body: rl.enabled ? h('div.form', h('div.fields', field({ label: t('Requests per second'), name: 'rate_limit.rate', control: num(rl, 'rate', { min: 1, max: 10000 }) }), field({ label: t('Short peak allowed'), name: 'rate_limit.burst', control: num(rl, 'burst', { min: 0, max: 100000 }), help: t('Extra requests that are still accepted when a page opens.') })),
            field({ label: t('Counted per'), name: 'rate_limit.key', control: keySel }), NEEDS_NAME.includes(rl.key) ? field({ label: t(NAME_LABEL[rl.key]), name: 'rate_limit.name', control: keyName }) : null) : null }),
        h('div.fields', { style: 'padding-top:16px;border-top:1px solid var(--line)' },
          field({ label: t('Open connections per address'), name: 'conn_limit', optional: true, control: num(d, 'conn_limit', { min: 0, max: 10000, placeholder: t('No limit') }), help: t('An office or school often shares one address, so choose a high number.') }),
          field({ label: t('Largest upload (MB)'), name: 'body_limit.max_body_size', optional: true, control: size, help: t('Larger uploads are refused. Leave empty for the standard ({n} MB).', { n: fmtNum(50) }) })))], [
      card(t('Bots'), null,
        setting({ title: t('Refuse known bad bots'), help: t('Attack tools and scanners that identify themselves. Search engines are not affected.'), control: toggle(bot.enabled, t('Refuse known bad bots'), (v) => { bot.enabled = v; changed(); redraw(); }, readonly), body: bot.enabled ? h('label.check', h('input', { type: 'checkbox', checked: !!bot.block_empty_ua, disabled: readonly, onchange: (e) => { bot.block_empty_ua = e.target.checked; changed(); } }), h('span', t('Also refuse programs that do not say who they are'), h('span.help', t('Some home-made scripts and monitoring tools are among them.')))) : null }),
        h('div', { 'data-field': 'bot_block.ai_training' }, aiTrainingSetting(ctx)),
        setting({ title: t('Check the browser first'), help: t('Every new visitor waits about a second while the browser solves a small puzzle. Turn it on during an attack by many computers; most of the time it is not needed.'), control: toggle(ch.enabled, t('Check the browser first'), (v) => { ch.enabled = v; changed(); }, readonly) }))]));
  },
};
