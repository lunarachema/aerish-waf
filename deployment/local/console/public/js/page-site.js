// ---------------------------------------------------------------------------
// One site, everything about it. This file is the frame: it loads the site, keeps a
// draft, and saves only what changed. The topics live in site/*.js and all work on the
// same draft, so a person can change several topics and save once.
//
// A topic: export default { id, icon, title, fields: [top-level site fields it edits],
//   render(ctx) -> Node, risks(before, after) -> [text] }
// ctx: { site (as stored), draft (change this), changed() (call after changing the draft),
//   redraw() (draw the topic again), reload() (fetch the site again), readonly }
// ---------------------------------------------------------------------------
import { $, api, ApiError, badge, can, confirmDialog, failed, fill, guardUnsaved, h, icon, markTab, menuButton, notice, openDialog, page, t, toast, tServer } from './ui.js';
import { canon, changeList, saveBar, showErrors } from './forms.js';
import { MODE, MODE_TONE, modeNow } from './labels.js';
import { FIELD_KEYS, fieldName, fieldText, loadKinds, serversOf } from './site/fields.js';
import summary from './site/summary.js';
import servers from './site/servers.js';
import paths from './site/paths.js';
import speed from './site/speed.js';
import protection from './site/protection.js';
import access from './site/access.js';
import limits from './site/limits.js';
import data from './site/data.js';
import apiRules from './site/api.js';
import https from './site/https.js';
import rules from './site/rules.js';
import history from './site/history.js';
import { merge, openStandards } from './site/standards.js';

const TOPICS = [summary, servers, paths, speed, protection, access, limits, data, apiRules, https, rules, history];
const root = $('#site');
const url = '/api/sites/' + encodeURIComponent(page.siteId);
const dirty = guardUnsaved();
const readonly = !can('operator');
const clone = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
const same = (a, b) => JSON.stringify(canon(a)) === JSON.stringify(canon(b));
// A sign-in without people closes a page, no sign-in opens it: here "empty" says something.
const sorted = (v) => JSON.stringify(v, (_, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x));
const unchanged = (f) => (f === 'routes' ? sorted(site[f]) === sorted(draft[f]) : same(site[f], draft[f]));
const DEFAULTS = {
  aliases: [], origins: [], origin_options: {}, health_check: {}, protection: {}, semantic: { enabled: true }, rule_exceptions: [],
  access_rules: { allow_ips: [], block_ips: [], trusted_ips: [] }, geo_block: { mode: 'off', countries: [] }, vpn_block: { enabled: false, level: 'standard', extra_cidrs: [] }, path_rules: [], bypass_rules: [], custom_rules: [],
  rate_limit: { enabled: false }, rate_rules: [], conn_limit: 0, body_limit: {}, bot_block: { enabled: false, block_empty_ua: false }, challenge: { enabled: false }, dynamic_protection: { enabled: false },
  upload_check: { mode: 'off' }, dlp: { enabled: false, mode: 'monitor', detectors: {} }, security_headers: {}, api_security: {}, crs_allowed_methods: [], mtls: { enabled: false, mode: 'require', ca_pem: '' }, tls_min: '1.2', redirect: false,
  sticky: {}, maintenance: { enabled: false }, compression: { enabled: false }, cache: { enabled: false, paths: [] }, websocket: {}, routes: [],
};
function complete(s) {
  for (const [k, v] of Object.entries(DEFAULTS)) {
    if (s[k] == null) s[k] = clone(v);
    else if (v && typeof v === 'object' && !Array.isArray(v)) for (const [n, x] of Object.entries(v)) if (s[k][n] == null) s[k][n] = clone(x);
  }
  s.rule_exceptions = s.rule_exceptions.map((x) => (x && typeof x === 'object' ? x : { rule_id: x })); // oldest form: only the number
  return s;
}

let site = null; let draft = null; let bar = null;
const changedFields = () => FIELD_KEYS.filter((f) => !unchanged(f)).concat(draft.cert_pem ? ['cert_pem', 'key_pem'] : []);
const topicOf = (field) => TOPICS.find((x) => (x.fields || []).includes(field));
const current = () => TOPICS.find((x) => x.id === location.hash.slice(1).split('/')[0]) || TOPICS[0];

const ctx = {
  get site() { return site; }, get draft() { return draft; }, readonly,
  changed() {
    const fields = changedFields();
    dirty.set(fields.length > 0);
    const topics = [...new Set(fields.map(topicOf).filter(Boolean))];
    const names = topics.map((x) => t(x.title));
    bar.show(fields.length > 0, t('Not saved yet: {list}', { list: names.join(', ') }));
    TOPICS.forEach((x) => { const s = $('#tab-' + x.id + ' .state'); if (s) s.hidden = !topics.includes(x); });
  },
  redraw() { drawTopic(); },
  async reload() { await load(); },
};

function header() {
  const open = (site.tls === 'off' ? 'http://' : 'https://') + site.domain + '/'; const mode = modeNow(site);
  return h('div.page-head', h('div', h('h1.break', site.domain), h('div.row', { style: 'margin-top:8px' },
    badge(MODE[mode] || mode, MODE_TONE[mode] || '', mode === 'block' ? 'shield-check' : 'shield'),
    h('span.muted.small.break', serversOf(site).join(', ')))),
  h('div.page-actions', h('button.btn', { type: 'button', onclick: standards }, icon('shield-check'), t('Security standards')), h('a.btn', { href: open, target: '_blank', rel: 'noopener noreferrer' }, icon('external'), t('Open the site')),
    readonly ? null : menuButton(t('More'), [
      { label: t('Copy these settings to other sites'), icon: 'copy', onclick: copySettings },
      { label: t('Delete this site'), icon: 'trash', danger: true, onclick: remove },
    ])));
}
function drawTopic() {
  const topic = current();
  TOPICS.forEach((x) => { const a = $('#tab-' + x.id); if (a) markTab(a, x === topic); });
  const box = $('#topic');
  fill(box, topic.render(ctx));
  document.title = t(topic.title) + ' - ' + site.domain + ' - Aerish WAF';
}
function draw() {
  bar = saveBar({ onsave: () => save(), ondiscard: discard });
  const crumb = $('#crumb-title'); if (crumb) crumb.textContent = site.domain;
  fill(root, header(), h('div', { id: 'site-notes' }), h('div.with-tabs',
    h('nav.tabs', { 'aria-label': t('Topics') }, TOPICS.map((x) => h('a', { id: 'tab-' + x.id, href: '#' + x.id }, icon(x.icon), h('span', t(x.title)), h('span.state', { hidden: true }, h('span.sr-only', t('Not saved yet')))))),
    h('div.stack', { id: 'topic', tabindex: '-1' })), bar.el);
  root.removeAttribute('aria-busy');
  drawTopic();
}
async function load() {
  const r = await api(url);
  await loadKinds(r.site.domain);
  site = complete(r.site); draft = clone(site);
  dirty.set(false);
  draw();
}
const notes = (...items) => fill($('#site-notes'), items.length ? h('div.stack', { style: 'margin-bottom:20px' }, items) : null);

async function discard() {
  if (!await confirmDialog({ title: t('Discard your changes?'), text: t('The settings go back to how they were saved.'), confirm: t('Discard') })) return;
  draft = clone(site); ctx.changed(); drawTopic();
}

// ---- Saving ------------------------------------------------------------------
// Harmless changes are saved at once. A change that can lock visitors out or weaken the
// protection is spelled out first.
async function save({ force = false, confirmed = false } = {}) {
  const fields = changedFields();
  if (!fields.length) return;
  const risks = TOPICS.flatMap((x) => (x.risks ? x.risks(site, draft) : []));
  if (risks.length && !confirmed) {
    const list = changeList(fields.filter((f) => !/_pem$/.test(f)).map((f) => ({ field: f, before: site[f], after: draft[f] })), Object.fromEntries(FIELD_KEYS.map((f) => [f, fieldName(f)])), fieldText);
    const ok = await confirmDialog({ title: t('Check before you save'), confirm: t('Save and apply'), detail: h('div.stack', risks.map((x) => notice(x, 'warn')), list) });
    if (!ok) return;
  }
  const body = Object.fromEntries(fields.map((f) => [f, draft[f]]));
  if (!force && site.updated_at) body.if_updated_at = site.updated_at;
  let r;
  try { r = await api(url, { method: 'PATCH', body }); } catch (e) { return saveFailed(e, risks.length > 0); }
  if (r.pending) {
    draft = clone(site); ctx.changed(); drawTopic();
    notes(notice(t('Your change waits for a second administrator. Until then the old settings stay in use.'), 'warn', h('a.btn.btn-s', { href: '/sites#changes' }, t('See waiting changes'))));
    return;
  }
  site = complete(r.site); draft = clone(site); dirty.set(false);
  const top = scrollY; draw(); scrollTo(0, top);
  const e = r.engine || {};
  toast(e.checked === false ? t('Saved, but the WAF cannot be reached. It loads the settings as soon as it runs again.')
    : e.in_sync ? t('Saved. The WAF uses the new settings now.') : t('Saved. The WAF is loading the new settings.'), { danger: e.checked === false });
  if (e.warnings && e.warnings.length) notes(...e.warnings.map((w) => notice(tServer(w), 'warn')));
}
function saveFailed(e, confirmed) {
  if (!(e instanceof ApiError)) throw e;
  if (e.status === 409 && e.body.code === 'stale') return stale(confirmed);
  if (e.status === 422) {
    notes(notice([h('b', t('The WAF did not accept these settings. Nothing was changed.')), h('div.break', e.message)], 'danger'));
    scrollTo({ top: 0, behavior: 'smooth' });
    return undefined;
  }
  // The field may sit in another topic: go there first.
  const first = (Array.isArray(e.body.errors) && e.body.errors[0] && e.body.errors[0].field) || e.body.field || '';
  const topic = topicOf(first.split(/[.[]/)[0]);
  if (topic && topic !== current()) { location.replace('#' + topic.id); drawTopic(); }
  showErrors($('#topic'), e, { reveal: (el) => { for (let d = el.closest('details'); d; d = d.parentElement.closest('details')) d.open = true; } });
  return undefined;
}
function stale(confirmed) {
  const dlg = openDialog({
    title: t('Someone else changed this site'),
    body: h('p', t('It was saved again after you opened this page. Look at the new version first, or save yours over it. Settings you did not touch stay as they are.')),
    actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Keep editing')),
      h('button.btn', { type: 'button', onclick: async () => { dlg.close(); await load(); } }, t('Load the new version')),
      h('button.btn.btn-primary', { type: 'button', onclick: async () => { dlg.close(); await save({ force: true, confirmed }); } }, t('Save mine'))],
  });
}

// ---- Whole-site actions --------------------------------------------------------
async function remove() {
  const ok = await confirmDialog({ title: t('Delete {domain}?', { domain: site.domain }), danger: true, type: site.domain, confirm: t('Delete site'),
    text: t('Visitors can no longer reach this site through the WAF. Its settings, history and stored certificate are deleted too.') });
  if (!ok) return;
  try {
    const r = await api(url, { method: 'DELETE' });
    if (r.pending) { notes(notice(t('Your change waits for a second administrator. Until then the old settings stay in use.'), 'warn')); return; }
    dirty.set(false); location.href = '/sites?deleted=' + encodeURIComponent(site.domain);
  } catch (e) { toast(e.message, { danger: true }); }
}
function standards() {
  // The list describes the saved settings, so a half-finished change has to be settled first.
  if (changedFields().length) { toast(t('Save or discard your changes first.'), { danger: true }); return; }
  openStandards({ site, readonly, apply: (settings) => { merge(draft, settings); ctx.changed(); drawTopic(); return save(); } });
}
async function copySettings() {
  let all = [];
  try { all = (await api('/api/sites')).sites.filter((s) => s.id !== site.id); } catch (e) { toast(e.message, { danger: true }); return; }
  if (!all.length) { toast(t('There is no other site yet.')); return; }
  const boxes = all.map((s) => h('label.check', h('input', { type: 'checkbox', value: s.id }), h('span.break', s.domain, h('span.help', MODE[s.mode] || s.mode))));
  const go = h('button.btn.btn-primary', { type: 'button', onclick: async () => {
    const ids = boxes.map((b) => $('input', b)).filter((i) => i.checked).map((i) => i.value);
    if (!ids.length) { toast(t('Choose at least one site.'), { danger: true }); return; }
    try {
      const r = await api('/api/sites/bulk', { method: 'POST', body: { ids, change: { copy_policy_from: site.id } } });
      dlg.close();
      const bad = (r.results || []).filter((x) => !x.ok);
      toast(bad.length ? t('Not copied to: {list}', { list: bad.map((x) => x.domain).join(', ') }) : t('Copied to {n} sites.', { n: ids.length }), { danger: bad.length > 0 });
    } catch (e) { toast(e.message, { danger: true }); }
  } }, t('Copy settings'));
  const dlg = openDialog({ title: t('Copy these settings to other sites'), body: h('div.stack', h('p', t('Protection, access rules and limits are copied. The other sites keep their own domain, servers, paths with a sign-in, certificate, maintenance page and speed settings, and they go on blocking or only recording attacks as before.')), h('div.stack-s', boxes)),
    actions: [h('button.btn', { type: 'button', onclick: () => dlg.close() }, t('Cancel')), go] });
}

addEventListener('hashchange', () => { if (site) { drawTopic(); scrollTo(0, 0); $('#topic').focus({ preventScroll: true }); } });
load().catch((e) => fill(root, h('section.card', e.status === 404
  ? failed(new Error(t('This site does not exist or was deleted.')), null) : failed(e, () => location.reload()))));
