// What a setting of a site is called in the Console, and where a person changes it. For lists
// that name settings outside of the page of the site.
import { t } from './ui.js';
import { fieldName } from './site/fields.js';

// The topics of page-site.js that hold settings; each file knows its fields.
const TOPICS = ['servers', 'paths', 'speed', 'protection', 'access', 'limits', 'data', 'api', 'https', 'rules'];
let places = null;
const load = () => (places ||= Promise.all(TOPICS.map((n) => import('./site/' + n + '.js').then((m) => m.default, () => null))).then((all) => new Map(all.filter(Boolean).flatMap((x) => (x.fields || []).map((f) => [f, x.id])))));

// "custom_rules[2].when[0].op" -> the setting custom_rules, its third entry
const top = (field) => String(field || '').split(/[.[]/)[0];
export function settingName(field) {
  const name = fieldName(top(field)); const n = /^\w+\[(\d+)\]/.exec(field || '');
  return n ? t('{name}, number {n}', { name, n: Number(n[1]) + 1 }) : name;
}
// The address of the topic with this setting; without a known topic the page of the site.
export async function settingHref(siteId, field) {
  const topic = (await load()).get(top(field));
  return '/sites/' + encodeURIComponent(siteId) + (topic ? '#' + topic : '');
}
