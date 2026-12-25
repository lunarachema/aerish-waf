'use strict';
// ---------------------------------------------------------------------------
// Second-person approval (settings.approval.required). A change that weakens the
// protection of a site is kept here until another administrator approves it. The request
// itself is stored, not its result: approving runs it again with a fresh check, and only
// if the sites it concerns have not changed since.
//
//   changes.json: [{ id, state, created_at, requested_by, op, base, domains, reasons, diff,
//                    decided_by, decided_at, reason, error }]
//     state   pending | working | approved | rejected | stale | expired
//   onChangeRequest(fn)   fn(event, change), event: 'waiting' | 'approved' | 'rejected'
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const path = require('path');
const { STORE } = require('./config');
const { fail } = require('./fail');
const { jsonStore } = require('./json-store');
const { getSettings } = require('./settings');
const { isActive, keyOf } = require('./site-exceptions');
const { sameValue } = require('./store');

const KEEP = 300;
const EXPIRES_MS = 14 * 24 * 60 * 60 * 1000;
const store = jsonStore(path.join(path.dirname(STORE), 'changes.json'), [], { secret: true, check: Array.isArray });
const list = (v) => (Array.isArray(v) ? v : []);

const listeners = [];
const onChangeRequest = (fn) => { listeners.push(fn); };
function tell(event, change) { for (const fn of listeners) { try { Promise.resolve(fn(event, view(change))).catch(() => {}); } catch (_) { /* a notice, not part of the change */ } } }

const required = () => !!getSettings().approval.required;

// Why a change needs a second person: [{ site_id, domain, kind }].
//   mode       protection to monitor or off          bypass     new or changed bypass rule
//   exception  new, wider or longer rule exception   delete     the name is no longer served
function weakens(before, after) {
  const out = [];
  const now = new Map(after.map((s) => [s.id, s]));
  const rank = { off: 0, monitor: 1, block: 2 };
  for (const a of before) {
    const b = now.get(a.id);
    const add = (kind) => out.push({ site_id: a.id, domain: a.domain, kind });
    if (!b || b.domain !== a.domain) { add('delete'); if (!b) continue; }
    if ((rank[b.mode] || 0) < (rank[a.mode] || 0)) add('mode');
    const known = list(a.bypass_rules);
    if (list(b.bypass_rules).some((r) => isActive(r) && !known.some((k) => sameValue(k, r)))) add('bypass');
    const had = new Map(list(a.rule_exceptions).filter((e) => isActive(e)).map((e) => [keyOf(e), Date.parse(e.expires_at) || Infinity]));
    if (list(b.rule_exceptions).some((e) => isActive(e) && !(had.get(keyOf(e)) >= (Date.parse(e.expires_at) || Infinity)))) add('exception');
  }
  return out;
}

// Keep a change for later. Returns the stored request.
async function hold(op, { ctx, before, changes, reasons }) {
  const ids = [...new Set(changes.map((c) => c.site_id).concat(reasons.map((r) => r.site_id)))];
  const touched = before.filter((s) => ids.includes(s.id));
  const change = {
    id: crypto.randomUUID(), state: 'pending', created_at: new Date().toISOString(), requested_by: ctx.user, op,
    base: Object.fromEntries(touched.map((s) => [s.id, s.updated_at || null])), domains: touched.map((s) => s.domain), reasons,
    diff: changes.map(({ site_id, domain, diff }) => ({ site_id, domain, diff: diff.map(({ field, before: b, after: a }) => ({ field, before: b, after: a })) })),
    decided_by: null, decided_at: null, reason: null, error: null,
  };
  await store.update((all) => {
    if (all.filter((c) => stateOf(c) === 'pending').length >= 200) throw fail(409, 'Too many changes are waiting for approval. Decide on those first.', null, { code: 'too_many' });
    all.push(change);
    const done = all.filter((c) => stateOf(c) !== 'pending');
    for (const c of done.slice(0, Math.max(0, done.length - KEEP))) all.splice(all.indexOf(c), 1);
  });
  tell('waiting', change);
  return change;
}

const stateOf = (c) => (c.state === 'pending' && Date.now() - Date.parse(c.created_at) > EXPIRES_MS ? 'expired' : c.state);
const view = ({ op, base, ...c }) => ({ ...c, state: stateOf(c), action: op.type });
const listChanges = () => store.read().map(view).reverse();

// Take a pending request out of the queue so that nobody else decides on it meanwhile.
const claim = (id, ctx) => store.update((all) => {
  const c = all.find((x) => x.id === id);
  if (!c) throw fail(404, 'This change request does not exist.', null, { code: 'not_found' });
  if (ctx.token) throw fail(403, 'A person has to decide this. API tokens cannot approve changes.', null, { code: 'person_needed' });
  if (c.requested_by === ctx.user) throw fail(403, 'You asked for this change yourself. Another administrator has to decide.', null, { code: 'own_change' });
  if (stateOf(c) !== 'pending') throw fail(409, 'This change request is already closed.', null, { code: 'closed' });
  c.state = 'working';
  return { ...c };
});
const settle = (id, patch) => store.update((all) => { const c = all.find((x) => x.id === id); Object.assign(c, patch); return { ...c }; });

async function reject(id, ctx, reason) {
  await claim(id, ctx);
  const c = await settle(id, { state: 'rejected', decided_by: ctx.user, decided_at: new Date().toISOString(), reason: reason || null });
  tell('rejected', c);
  return view(c);
}

// run(op, change) makes the change and throws when it cannot.
async function approve(id, ctx, reason, run) {
  const c = await claim(id, ctx);
  try {
    const result = await run(c.op, c);
    const done = await settle(id, { state: 'approved', decided_by: ctx.user, decided_at: new Date().toISOString(), reason: reason || null, error: null });
    tell('approved', done);
    return { change: view(done), result };
  } catch (e) {
    // Out of date for good; anything else (the engine is away, a refused setting) may be tried again.
    await settle(id, e.extra && e.extra.code === 'stale' ? { state: 'stale', error: e.message } : { state: 'pending', error: e.message });
    throw e;
  }
}
// A Console that stopped in the middle of an approval leaves it undecided.
async function recover() {
  if (store.read().some((c) => c.state === 'working')) await store.update((all) => { for (const c of all) if (c.state === 'working') c.state = 'pending'; });
}

module.exports = { approve, hold, listChanges, onChangeRequest, recover, reject, required, weakens };
