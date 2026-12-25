'use strict';
// ---------------------------------------------------------------------------
// Console language support (zero dependency).
//
// The English sentence itself is the key, so code and views stay readable and a
// missing translation simply shows English. Indonesian lives in i18n/id/*.json
// (one flat { "English": "Indonesia" } file per page; merged at start-up).
//
//   views:   {{Protected sites}}        escaped text
//            {{{Read <b>this</b>}}}     trusted markup shipped with the product
//   server:  i18n.t(lang, 'Saved {name}', { name })
//   browser: import { t } from './i18n.js'  (same dictionary, served as a module)
//
// Language order: aerish_lang cookie (the ID/EN switch) > CONSOLE_LANG > Indonesian.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DIR = path.join(__dirname, '..', 'i18n');
const LANGS = ['id', 'en'];
const DEFAULT_LANG = LANGS.includes(String(process.env.CONSOLE_LANG || '').toLowerCase())
  ? String(process.env.CONSOLE_LANG).toLowerCase() : 'id';

function loadLang(lang) {
  const out = Object.create(null);
  let files = [];
  try { files = fs.readdirSync(path.join(DIR, lang)).filter((f) => f.endsWith('.json')).sort(); } catch (_) { return out; }
  for (const f of files) {
    try { Object.assign(out, JSON.parse(fs.readFileSync(path.join(DIR, lang, f), 'utf8'))); }
    catch (e) { console.warn('[aerish-console] i18n: skipped ' + lang + '/' + f + ': ' + e.message); }
  }
  return out;
}
const DICT = { id: loadLang('id'), en: loadLang('en') };

function fill(text, params) {
  return params ? text.replace(/\{(\w+)\}/g, (m, k) => (params[k] === undefined ? m : String(params[k]))) : text;
}
function t(lang, key, params) {
  const hit = DICT[lang] && DICT[lang][key];
  return fill(hit === undefined || hit === '' ? String(key) : hit, params);
}

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function renderTokens(html, lang) {
  return html
    .replace(/\{\{\{([\s\S]+?)\}\}\}/g, (_, k) => t(lang, k.trim().replace(/\s+/g, ' ')))
    .replace(/\{\{([\s\S]+?)\}\}/g, (_, k) => esc(t(lang, k.trim().replace(/\s+/g, ' '))));
}

function langOf(req) {
  const m = String((req && req.headers && req.headers.cookie) || '').match(/(?:^|;\s*)aerish_lang=(id|en)(?:;|$)/);
  return m ? m[1] : DEFAULT_LANG;
}

// The browser gets the same dictionary as an ES module, with a content hash as ETag.
const MODULES = {};
for (const lang of LANGS) {
  const body = 'export default ' + JSON.stringify(DICT[lang]).replace(/\u2028|\u2029/g, ' ') + ';\n';
  MODULES[lang] = { body, etag: '"' + crypto.createHash('sha256').update(body).digest('hex').slice(0, 20) + '"' };
}

module.exports = { LANGS, DEFAULT_LANG, DICT, MODULES, t, fill, esc, renderTokens, langOf };
