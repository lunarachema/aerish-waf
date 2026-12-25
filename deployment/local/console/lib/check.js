'use strict';
// ---------------------------------------------------------------------------
// Building blocks to check input. A value is accepted and kept as it is, or refused with
// the name of the field and a sentence that says how to fix it. Nothing is shortened or
// dropped. All problems are collected, so a form can mark every field at once.
//
//   check = (value, field, c, old) => value to store          c = new Problems()
//   c.bad(field, sentence, params)
//
// `old` is what is stored now. A part that did not change is kept without a new check:
// a rule that became stricter must not stop people from saving something else.
// ---------------------------------------------------------------------------
const { isDeepStrictEqual } = require('util');
const { fill } = require('./i18n');
const { normalizeIpOrCidr } = require('./net');

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const CONTROL = /[\u0000-\u001f\u007f]/;

class Problems {
  constructor() { this.errors = []; this.warnings = []; }
  bad(field, sentence, params) { this.errors.push({ field, error: fill(sentence, params), ...(params ? { key: sentence, params } : {}) }); return undefined; }
  warn(field, sentence, params) { this.warnings.push({ field, message: fill(sentence, params), ...(params ? { key: sentence, params } : {}) }); }
}
const run = (check, v, field, c, old) => (old !== undefined && isDeepStrictEqual(v, old) ? v : check(v, field, c, old));

const bool = (v, field, c) => (v === true || v === 'true' ? true : v === false || v === 'false' ? false : c.bad(field, 'Choose on or off.'));
const whole = (min, max) => (v, field, c) => {
  const n = typeof v === 'string' && /^\s*\d{1,12}\s*$/.test(v) ? Number(v) : v;
  return Number.isInteger(n) && n >= min && n <= max ? n : c.bad(field, 'Enter a whole number from {min} to {max}.', { min, max });
};
const oneOf = (...choices) => (v, field, c) => {
  const s = typeof v === 'string' ? v.trim() : v;
  return choices.includes(s) ? s : c.bad(field, 'Choose one of these: {list}.', { list: choices.filter(Boolean).join(', ') });
};
const text = (max, more) => (v, field, c) => {
  if (typeof v !== 'string') return c.bad(field, 'Enter a text.');
  const s = v.trim();
  if (CONTROL.test(s)) return c.bad(field, 'Remove line breaks and other control characters.');
  if (s.length > max) return c.bad(field, 'Keep this under {max} characters.', { max });
  return s && more ? more(s, field, c) : s;
};
// split: a text with commas, spaces or lines is accepted instead of a list.
const list = (item, max, { split = false, unique = false } = {}) => (v, field, c, old) => {
  const all = split && typeof v === 'string' ? v.split(/[\s,]+/).filter(Boolean) : v;
  if (!Array.isArray(all)) return c.bad(field, 'Send a list here.');
  if (all.length > max) return c.bad(field, 'This list can have at most {max} entries. You sent {count}.', { max, count: all.length });
  const known = Array.isArray(old) ? old : [];
  // Looking up every entry in a long stored list would take minutes; addresses are cheap to check.
  const kept = known.length <= 500 ? (x) => known.some((y) => isDeepStrictEqual(x, y)) : () => false;
  const out = all.map((x, i) => (kept(x) ? x : item(x, field + '[' + i + ']', c)));
  return unique ? [...new Set(out)] : out;
};
// shape: { name: [check, default] }. Without a default a missing field stays away.
// after(out, field, c) checks what depends on several fields; it may return a new value.
const object = (shape, after) => (v, field, c, old) => {
  if (!isObject(v)) return c.bad(field, 'Send a group of settings here.');
  const was = isObject(old) ? old : {}; const out = {}; const before = c.errors.length;
  for (const [k, [check, fallback]] of Object.entries(shape)) {
    if (v[k] !== undefined && v[k] !== null) out[k] = run(check, v[k], field + '.' + k, c, was[k]);
    else if (fallback !== undefined) out[k] = typeof fallback === 'function' ? fallback() : fallback;
  }
  for (const k of Object.keys(v)) {
    if (has(shape, k)) continue;
    if (has(was, k) && isDeepStrictEqual(was[k], v[k])) out[k] = v[k]; else c.bad(field + '.' + k, 'This setting does not exist.');
  }
  return (after && c.errors.length === before && after(out, field, c)) || out;
};

const ip = (v, field, c) => {
  const s = typeof v === 'string' ? normalizeIpOrCidr(v) : '';
  return s || c.bad(field, '"{value}" is not an IP address or a range such as 203.0.113.0/24.', { value: String(v).slice(0, 60) });
};
const ips = (max = 10000) => list(ip, max, { split: true, unique: true });
const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:\d{2})$/;
const moment = (v, field, c) => {
  if (v === '') return null;
  const t = typeof v === 'string' && DATE_TIME.test(v.trim()) ? Date.parse(v) : NaN;
  return Number.isFinite(t) ? new Date(t).toISOString() : c.bad(field, 'Enter a date and time with a time zone, for example 2026-12-31T17:00:00+07:00.');
};

module.exports = { Problems, bool, has, ips, isObject, list, moment, object, oneOf, run, text, whole };
