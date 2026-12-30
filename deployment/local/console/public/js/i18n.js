// Browser half of lib/i18n.js: the English sentence is the key.
export const lang = document.documentElement.lang === 'en' ? 'en' : 'id';

let dict = {};
try { dict = (await import('/assets/i18n/' + lang + '.js')).default; } catch (_) { /* English fallback */ }

const fill = (text, params) => (params
  ? text.replace(/\{(\w+)\}/g, (m, k) => (params[k] === undefined ? m : String(params[k])))
  : text);

// Marks a sentence that is translated later with t(variable), for example in a table of
// names, so that test/ui-text.test.js can check its translation.
export const tx = (key) => key;

export function t(key, params) {
  return fill(dict[key] || key, params);
}

// Server messages arrive in English. Exact sentences are looked up directly;
// sentences with values use dictionary keys such as "Rule {id} was not found".
// Very short keys ("{n} of {total}") would match almost anything and are left out; the
// key with the most fixed text wins.
const fixed = (k) => k.replace(/\{\w+\}/g, '').replace(/[^A-Za-z]/g, '').length;
const patterns = Object.keys(dict).filter((k) => /\{\w+\}/.test(k) && fixed(k) >= 8).sort((a, b) => fixed(b) - fixed(a)).map((k) => {
  const names = [];
  const src = k.replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/\{(\w+)\}/g, (_, n) => { names.push(n); return '(.+?)'; });
  return { re: new RegExp('^' + src + '$'), names, key: k };
});
// A value can be a sentence of ours again: "The copy failed: The bucket is full."
const value = (v) => (typeof v === 'string' && v.includes(' ') ? tServer(v) : v);
function known(text) {
  if (dict[text]) return dict[text];
  for (const p of patterns) {
    const m = text.match(p.re);
    if (m) return t(p.key, Object.fromEntries(p.names.map((n, i) => [n, value(m[i + 1])])));
  }
  return null;
}
// Takes the text, or an object with the text and, when it contains values, key + params.
export function tServer(message) {
  if (message && typeof message === 'object') {
    // In English there is no dictionary: the key itself is the sentence, and its values belong in it.
    if (message.key && (dict[message.key] || !(message.error || message.message))) return t(message.key, message.params && Object.fromEntries(Object.entries(message.params).map(([k, v]) => [k, value(v)])));
    return tServer(message.error || message.message);
  }
  const text = String(message || '');
  if (dict[text]) return dict[text];
  // The WAF puts its warnings together from several sentences. Each of them has a translation, and
  // one that is newer than this Console stays in English instead of taking the others with it.
  const parts = text.split(/(?<=[.?!]) (?=[A-Z])/); const said = parts.length > 1 ? parts.map(known) : [];
  if (said.length && said.every((s) => s !== null)) return said.join(' ');
  return known(text) ?? (said.some((s) => s !== null) ? parts.map((p, i) => said[i] ?? p).join(' ') : text);
}
