'use strict';
// Every sentence a person can see has an Indonesian translation, and pages follow the
// rules that keep the Console safe (no inline script, no HTML from data).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { DICT } = require('../lib/i18n');
const { NAV, PAGES } = require('../lib/pages');

const ROOT = path.join(__dirname, '..');
const files = (dir, ext) => fs.readdirSync(path.join(ROOT, dir)).filter((f) => f.endsWith(ext)).map((f) => path.join(dir, f));
const deep = (dir, ext) => fs.readdirSync(path.join(ROOT, dir), { recursive: true }).filter((f) => f.endsWith(ext)).map((f) => path.join(dir, f));
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');
const unquote = (lit) => Function('return ' + lit)(); // literals from our own source files
const LIT = "('(?:[^'\\\\\\n]|\\\\.)*'|\"(?:[^\"\\\\\\n]|\\\\.)*\")";

function sentences() {
  const found = new Map(); // sentence -> first place
  const add = (s, where) => { if (/[A-Za-z]{2}/.test(s) && !found.has(s)) found.set(s, where); };
  for (const f of files('views', '.html')) for (const m of read(f).matchAll(/\{\{\{?([\s\S]+?)\}?\}\}/g)) add(m[1].trim().replace(/\s+/g, ' '), f);
  for (const f of deep('public/js', '.js')) for (const m of read(f).matchAll(new RegExp('\\b(?:t|tx)\\(\\s*' + LIT, 'g'))) add(unquote(m[1]), f);
  for (const p of PAGES) { add(p.title, 'lib/pages.js'); for (const [label] of p.crumbs || []) add(label, 'lib/pages.js'); }
  for (const [group, items] of NAV) { add(group, 'lib/pages.js'); for (const i of items) add(i[2], 'lib/pages.js'); }
  return found;
}
const id = DICT.id;

test('every sentence on the pages is translated', () => {
  const missing = [...sentences()].filter(([s]) => !id[s]).map(([s, f]) => f + ': ' + s);
  assert.equal(missing.length, 0, missing.length + ' missing in i18n/id/:\n' + missing.join('\n'));
});

// Any literal in lib/ that reads like a sentence can reach a page, whichever helper sends
// it (fail, bad, message:, hints). Text for the log or for programmers is left out.
function serverSentences() {
  const found = new Map();
  const walk = (dir) => fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(dir, e.name)) : e.name.endsWith('.js') ? [path.join(dir, e.name)] : []));
  // boot.js writes to the log, server-reset.js to the terminal, nginx-conf.js builds the English page of the other engine.
  for (const f of walk('lib').filter((x) => !/boot|nginx-conf|server-reset|vendor/.test(x))) {
    for (const line of read(f).split('\n')) {
      if (/^\s*(\/\/|\*)|console\.(log|warn|error)|log-only/.test(line)) continue;
      for (const m of line.matchAll(new RegExp(LIT + '(\\s*\\+)?', 'g'))) {
        const s = unquote(m[1]);
        if (!m[2] && /^["A-Z{][^\n]*\s\S+\s[^\n]*[.?]$/.test(s) && !/[<>\\]|\$\{/.test(s) && !found.has(s)) found.set(s, f);
      }
    }
  }
  return found;
}

test('every error the server can answer with is translated', () => {
  const missing = [...serverSentences()].filter(([s]) => !id[s]).map(([s, f]) => f + ': ' + s);
  for (const f of files('lib', '.js').concat(files('.', '.js'))) {
    for (const m of read(f).matchAll(new RegExp('(?:new HttpError|fail)\\(\\s*\\d+,\\s*' + LIT + '(\\s*\\+)?', 'g'))) {
      const s = unquote(m[1]);
      if (m[2]) missing.push(f + ': write the whole sentence with {placeholders}: ' + s); else if (!id[s]) missing.push(f + ': ' + s);
    }
  }
  assert.equal(missing.length, 0, new Set(missing).size + ' missing in i18n/id/:\n' + [...new Set(missing)].join('\n'));
});

test('translations keep their placeholders, use no em dash and address people as "Anda"', () => {
  const bad = [];
  for (const [k, v] of Object.entries(id)) {
    const names = (s) => (s.match(/\{\w+\}/g) || []).sort().join();
    if (names(k) !== names(v)) bad.push('placeholders differ: ' + k);
    if (/[—–]/.test(k + v)) bad.push('dash: ' + k);
    if (/\b(kamu|kalian|lo|gue)\b/i.test(v)) bad.push('address: ' + v);
  }
  assert.equal(bad.length, 0, bad.join('\n'));
});

test('pages exist and contain no inline script, handler or HTML from data', () => {
  const bad = [];
  for (const p of PAGES) for (const f of ['views/' + p.id + '.html', 'public/js/page-' + p.id + '.js']) if (!fs.existsSync(path.join(ROOT, f))) bad.push('missing ' + f);
  for (const f of files('views', '.html')) if (/<script(?![^>]*\bsrc=)|\son\w+\s*=|javascript:/i.test(read(f))) bad.push('inline code in ' + f);
  for (const f of files('public/js', '.js')) if (/\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write/.test(read(f))) bad.push('HTML from a string in ' + f);
  assert.equal(bad.length, 0, bad.join('\n'));
});
