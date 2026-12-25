'use strict';
// ---------------------------------------------------------------------------
// Rule exceptions of a site: "this rule may not look at this place".
//
// scoped: true    the engine applies path, param, method and source_ip.
// without scoped  the rule is off for the whole site, whatever else the entry says
//                 (how every entry worked before scopes were enforced).
// Expired or disabled entries have no effect; they stay visible until removed.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const { fail } = require('./fail');
const { normalizeIpOrCidr } = require('./net');

const DAY = 24 * 60 * 60 * 1000;
const DEFAULT_DAYS = 90;
const MAX_PER_REQUEST = 50;
const MAX_PER_SITE = 500;
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

// What makes two entries the same exception.
function keyOf(e) {
  const o = e && typeof e === 'object' ? e : { rule_id: e };
  const scope = [Number(o.rule_id), o.path || '', o.path ? o.path_match || 'exact' : '', o.param || '', o.method || '', o.source_ip || '', o.scoped === true];
  return 'x' + crypto.createHash('sha256').update(JSON.stringify(scope)).digest('hex').slice(0, 12);
}
const isActive = (e, now = Date.now()) => !(e && e.enabled === false) && !(e && e.expires_at && !(Date.parse(e.expires_at) > now));

// Detection rules of the Core Rule Set, and our own. The rules that add up the score or
// prepare the inspection are refused: without them nothing would be blocked any more.
function checkRuleId(value) {
  const id = /^\d{5,8}$/.test(String(value).trim()) ? Number(value) : 0;
  const own = (id >= 10000 && id <= 10999) || (id >= 10000000 && id <= 10999999);
  if (!own && !(id >= 910000 && id <= 979999)) throw fail(400, 'There is no rule {rule_id}. Use the number shown with the event.', { rule_id: String(value).slice(0, 20) }, { field: 'rules' });
  if ([949, 959].includes(Math.floor(id / 1000))) throw fail(400, 'Rule {rule_id} adds up the results of all other rules. Without it nothing would be blocked. Choose the rule that found something instead.', { rule_id: id }, { field: 'rules' });
  return id;
}

// These texts end up inside a rule of the engine, so characters with a meaning there are refused.
const text = (v) => (v === undefined || v === null ? '' : String(v).trim());
function checkPath(value) {
  const path = text(value);
  if (path && (!path.startsWith('/') || path.length > 512 || /[?#\s"'\\\x00-\x1f\x7f]/.test(path))) {
    throw fail(400, 'Write the path as it is in the address, starting with / and without the part after a question mark.', null, { field: 'path' });
  }
  return path;
}
function checkParam(value) {
  const param = text(value);
  if (param && !/^[A-Z][A-Z_]{1,40}(:[^\s"'\\|,&!\x00-\x1f\x7f]{1,128})?$/.test(param)) {
    throw fail(400, 'Write the parameter as it is shown with the event, for example ARGS:q.', null, { field: 'param' });
  }
  return param;
}
function checkExpiry(value, now) {
  if (value === undefined) return new Date(now + DEFAULT_DAYS * DAY).toISOString();
  if (value === null) return null;
  const at = typeof value === 'string' ? Date.parse(value) : NaN;
  if (!(at > now)) throw fail(400, 'Choose an end date in the future, or no end date.', null, { field: 'expires_at' });
  return new Date(at).toISOString();
}

// The body of POST /api/sites/:id/exceptions -> new entries.
function fromRequest(body, user, now = Date.now()) {
  if (!Array.isArray(body.rules) || !body.rules.length) throw fail(400, 'Choose at least one rule.', null, { field: 'rules' });
  if (body.rules.length > MAX_PER_REQUEST) throw fail(400, 'Choose at most {max} rules at a time.', { max: MAX_PER_REQUEST }, { field: 'rules' });
  const path = checkPath(body.path);
  if (body.path_match !== undefined && !['exact', 'prefix'].includes(body.path_match)) throw fail(400, 'Choose whether the path must match exactly or only begin this way.', null, { field: 'path_match' });
  const method = text(body.method).toUpperCase();
  if (method && !METHODS.has(method)) throw fail(400, 'This is not an HTTP method.', null, { field: 'method' });
  const source = text(body.source_ip) && normalizeIpOrCidr(text(body.source_ip));
  if (text(body.source_ip) && !source) throw fail(400, 'This is not an IP address or range.', null, { field: 'source_ip' });
  const reason = text(body.reason).replace(/\s+/g, ' ');
  if (reason.length > 500) throw fail(400, 'Keep the reason under {max} characters.', { max: 500 }, { field: 'reason' });
  const expires_at = checkExpiry(body.expires_at, now);
  const scoped = body.scoped !== false;
  return body.rules.map((r) => {
    const rule = r && typeof r === 'object' ? r : { rule_id: r };
    const rule_id = checkRuleId(rule.rule_id);
    const param = checkParam(rule.param === undefined ? body.param : rule.param);
    if (scoped && !path && !param && !method && !source) {
      throw fail(400, 'Choose a path or a parameter for rule {rule_id}. To switch it off for the whole site, choose that explicitly.', { rule_id }, { field: 'path', code: 'scope_needed' });
    }
    if (!scoped && (path || param || method || source)) throw fail(400, 'An exception for the whole site cannot have a path, parameter, method or address.', null, { field: 'scoped' });
    return {
      rule_id, ...(path ? { path, path_match: body.path_match || 'exact' } : {}), ...(param ? { param } : {}), ...(method ? { method } : {}), ...(source ? { source_ip: source } : {}),
      scoped, enabled: true, expires_at, reason, created_at: new Date(now).toISOString(), created_by: user,
    };
  });
}

// Put entries into site.rule_exceptions. The same exception again renews the first one.
function add(site, entries) {
  const list = Array.isArray(site.rule_exceptions) ? site.rule_exceptions.slice() : [];
  const count = { added: 0, updated: 0 };
  for (const e of entries) {
    const i = list.findIndex((x) => keyOf(x) === keyOf(e));
    if (i === -1) { list.push(e); count.added += 1; continue; }
    list[i] = { ...list[i], enabled: true, expires_at: e.expires_at, ...(e.reason ? { reason: e.reason } : {}) };
    count.updated += 1;
  }
  if (list.length > MAX_PER_SITE) throw fail(400, 'A site can have at most {max} exceptions. Remove those you no longer need first.', { max: MAX_PER_SITE }, { field: 'rules' });
  site.rule_exceptions = list;
  return count;
}

// ref: the key shown by the API, or the position in the list. Returns the removed entry.
function remove(site, ref) {
  const list = Array.isArray(site.rule_exceptions) ? site.rule_exceptions : [];
  const i = /^\d{1,4}$/.test(ref) ? Number(ref) : list.findIndex((e) => keyOf(e) === ref);
  if (!list[i]) throw fail(404, 'This exception no longer exists.', null, { code: 'not_found' });
  site.rule_exceptions = list.filter((_, n) => n !== i);
  return list[i];
}

module.exports = { add, checkParam, checkPath, checkRuleId, fromRequest, isActive, keyOf, remove };
