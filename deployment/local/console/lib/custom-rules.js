'use strict';
// ---------------------------------------------------------------------------
// The own rules of a site. One rule has two shapes, and the engine reads both
// (customrules.go there):
//
//   { field, op, value, name }                      one condition, the oldest shape
//   { when: [{ field, op, value, name }, ...] }     up to 8 conditions, all of them must fit
//   both: action block | log | challenge (missing = block), enabled (missing = true), description
//
// Stored is the shape that was sent. An engine from before `when` leaves such a rule out, but
// it blocks for a rule of the first shape whatever `action` and `enabled` say. That is why the
// page uses the first shape only for what an older engine does in the same way.
//
// The engine reports a rule that can fit nothing or everything by mistake, and leaves it out.
// Here it is refused, with the reason beside the field.
// ---------------------------------------------------------------------------
const net = require('net');
const { bool, ips, isObject, list, object, oneOf, text } = require('./check');
const { WAF_ENGINE } = require('./config');

const MOST_CONDITIONS = 8; const MOST_VALUES = 500; const LONGEST = 1000;
const FIRST = { field: ['uri', 'arg', 'header', 'cookie', 'method', 'ip'], op: ['equals', 'regex', 'regex_i'] };
const FIELD = [...FIRST.field, 'path', 'host', 'country']; const OP = [...FIRST.op, 'prefix', 'contains', 'in'];
// Something that is missing in a request counts as an empty text, so "is missing" can be a rule.
const MAY_BE_EMPTY = ['arg', 'header', 'cookie', 'host', 'country'];
const NEEDS_CORAZA = 'This kind of rule needs the Coraza engine. This installation runs nginx.';
const NO_VALUE = 'Enter the text or expression the rule looks for.';

// An address as the engine writes it: IPv6 short, IPv4 without the frame of IPv6.
function plainIp(v) {
  if (net.isIP(v) !== 6 || v.includes('%')) return net.isIP(v) === 4 ? v : '';
  const short = new URL('http://[' + v + ']').hostname.slice(1, -1); const four = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(short);
  return four ? four.slice(1).flatMap((x) => [parseInt(x, 16) >> 8, parseInt(x, 16) & 255]).join('.') : short;
}

// "a, b" or ["a", "b"], as the engine reads a list that is written as one text.
function listIn(v) {
  if (v.trim().startsWith('[')) { try { return JSON.parse(v); } catch (_) { return []; } }
  return v.split(',').map((x) => x.trim()).filter(Boolean);
}

// checks: { country, expression, method, needName, partName, path } from site-fields.js.
function customRules(checks) {
  // One text that is compared as a whole or as a part.
  function plainText(o, v, field, c) {
    const whole = o.op === 'equals' || o.op === 'in';
    if (v === '') return MAY_BE_EMPTY.includes(o.field) && whole ? v : c.bad(field, NO_VALUE);
    if (o.field === 'method' && whole) return checks.method(v, field, c);
    if (o.field === 'country' && whole) return checks.country(v, field, c);
    if (o.field === 'ip' && o.op === 'equals') return plainIp(v) || c.bad(field, WAF_ENGINE === 'coraza' ? 'Enter one IP address. For several addresses or ranges choose "is one of".' : 'Enter one IP address. For ranges use the blocked addresses of the site.');
    if (o.field === 'host') return /[\s/*@?#]/.test(v) || /^:\d*$/.test(v) ? c.bad(field, 'Enter only the name, such as www.example.com, without https:// and without a path.') : v;
    if (o.field === 'path') return o.op === 'contains' ? (/[?#]/.test(v) ? c.bad(field, 'A path ends before the question mark. Choose "Whole address" to look at what comes after it.') : v) : checks.path(v, field, c);
    return v;
  }
  // Engines of both kinds compare the oldest shape as it is written, so the value is stored in that form.
  function condition(o, field, c, first) {
    if (!o.field) return void c.bad(field + '.field', 'Choose what the rule looks at.');
    if (WAF_ENGINE !== 'coraza' && !(FIRST.field.includes(o.field) && FIRST.op.includes(o.op))) return void c.bad(field + '.' + (FIRST.field.includes(o.field) ? 'op' : 'field'), NEEDS_CORAZA);
    if (['arg', 'header', 'cookie'].includes(o.field)) {
      const name = checks.needName(o.field, o.name, field + '.name', c); const bracket = String(name || '').indexOf('[');
      if (o.field === 'arg' && bracket > 0 && WAF_ENGINE === 'coraza') c.bad(field + '.name', 'Parameters such as id[] and id[x] count as id. Enter {name}.', { name: name.slice(0, bracket) });
    }
    const at = field + '.value';
    if (o.op === 'in') {
      const sent = o.value; const all = (o.field === 'ip' ? ips(MOST_VALUES) : list(text(LONGEST), MOST_VALUES, { unique: true }))(typeof sent === 'string' ? listIn(sent) : sent, at, c);
      if (all && !all.length) return void c.bad(at, 'Enter at least one value.');
      const plain = all && all.map((x, i) => (x === undefined || o.field === 'ip' ? x : plainText(o, x, at + '[' + i + ']', c)));
      if (typeof sent !== 'string') o.value = plain; // a text stays one: an older engine cannot read a site with a list here
      return;
    }
    if (typeof o.value !== 'string') return void c.bad(at, 'Enter a text.');
    if (/^regex/.test(o.op)) { if (o.value) checks.expression(LONGEST, o.op === 'regex_i')(o.value, at, c); else c.bad(at, NO_VALUE); return; }
    if (first && !o.value) return void c.bad(at, NO_VALUE);
    const value = plainText(o, o.value, at, c);
    if (value !== undefined) o.value = value;
  }

  // A list is only possible with "in"; text() keeps everything else as it was.
  const value = (v, field, c) => (Array.isArray(v) ? v : text(LONGEST)(v, field, c));
  const parts = () => ({ field: [oneOf(...FIELD)], op: [oneOf(...OP), 'equals'], value: [value, ''], name: [checks.partName] });
  const also = { action: [oneOf('block', 'log', 'challenge')], enabled: [bool], description: [text(200)] };
  const extras = (o, field, c) => {
    if (WAF_ENGINE === 'coraza') return;
    if (o.action && o.action !== 'block') c.bad(field + '.action', NEEDS_CORAZA);
    if (o.enabled === false) c.bad(field + '.enabled', NEEDS_CORAZA);
  };
  const single = object({ ...parts(), ...also }, (o, field, c) => { condition(o, field, c, FIRST.field.includes(o.field) && FIRST.op.includes(o.op)); extras(o, field, c); });
  const several = object({ when: [list(object(parts(), (o, field, c) => condition(o, field, c, false)), MOST_CONDITIONS)], ...also }, (o, field, c) => {
    if (WAF_ENGINE !== 'coraza') c.bad(field + '.when', NEEDS_CORAZA);
    if (!o.when.length) c.bad(field + '.when', 'Add at least one condition.');
    extras(o, field, c);
  });
  const rule = (v, field, c) => {
    if (!isObject(v) || v.when === undefined || v.when === null) return single(v, field, c);
    const { field: f, op, value: x, name, ...rest } = v;
    if (f || (x !== undefined && x !== '') || name) return c.bad(field + '.when', 'This rule has a condition of its own and a list of conditions. Move it into the list.');
    return several(rest, field, c);
  };
  return list(rule, 100);
}

module.exports = { FIRST, customRules, listIn };
