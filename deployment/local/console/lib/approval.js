'use strict';
// ---------------------------------------------------------------------------
// Second-person approval (settings.approval.required). A change that weakens the
// protection of a site is kept here until another administrator approves it. The request
// itself is stored, not its result: approving runs it again with a fresh check, and only
// if the sites it concerns have not changed since.
//
//   changes.json: [{ id, state, created_at, requested_by, behind, op, base, domains, reasons, diff,
//                    decided_by, decided_at, reason, error }]
//     state   pending | working | approved | rejected | stale | expired
//   onChangeRequest(fn)   fn(event, change), event: 'waiting' | 'approved' | 'rejected'
//   onSwitchedOff(fn)     fn({ by, at }): from now on one person can weaken a site alone
//   onAdministratorGiven(fn)   fn({ user, by, at }): `by` could sign in as the administrator `user`;
//                    fn({ source, address, by, at }): as everybody from the office sign-in `source`
//
// Which changes weaken: lib/weaker.js. Who asked cannot approve. One administrator could still
// agree with himself through somebody else, so these cannot approve either:
//   - who became an administrator, or got a new sign-in from somebody, after the request;
//   - who made the token, or gave the password, with which the request was made;
//   - whose own password comes from the person who asked;
//   - who comes from the office sign-in, when the person who asked has set what decides who gets in
//     there, or anybody did so after the request. Another administrator who saves these settings
//     again answers for them from then on.
// A password counts until the person has chosen one of their own, an office account until the person
// has set up the second step. A token from a backup counts for whoever made it and for whoever
// brought the file, which can be written by hand. Whoever chooses even a password in the
// name of somebody locks that person out, and the alert about it has gone to all channels.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const path = require('path');
const accounts = require('./accounts');
const { hidden } = require('./address-keys');
const { STORE } = require('./config');
const { fail } = require('./fail');
const { jsonStore } = require('./json-store');
const { shownDiff } = require('./routes');
const { getSettings } = require('./settings');
const sso = require('./sso-config');

const KEEP = 300;
const EXPIRES_MS = 14 * 24 * 60 * 60 * 1000;
const store = jsonStore(path.join(path.dirname(STORE), 'changes.json'), [], { secret: true, check: Array.isArray });

const listeners = [];
const onChangeRequest = (fn) => { listeners.push(fn); };
function tell(event, change) { for (const fn of listeners) { try { Promise.resolve(fn(event, view(change))).catch(() => {}); } catch (_) { /* a notice, not part of the change */ } } }

const givenListeners = [];
const onAdministratorGiven = (fn) => { givenListeners.push(fn); };
function given(what, by) { if (required()) for (const fn of givenListeners) { try { fn({ ...what, by, at: new Date().toISOString() }); } catch (e) { console.error('[aerish-console] ' + e.message); } } }
const administratorGiven = (user, by) => given({ user }, by);
const officeSignInGiven = (source, address, by) => given({ source, address }, by);

const offListeners = [];
const onSwitchedOff = (fn) => { offListeners.push(fn); };
function switchedOff(by) { for (const fn of offListeners) { try { fn({ by, at: new Date().toISOString() }); } catch (e) { console.error('[aerish-console] ' + e.message); } } }

const required = () => !!getSettings().approval.required;

// The person who acts, also when it is through a token. A list for a token that came with a backup (lib/tokens.js).
const personOf = (ctx) => (ctx.token && ctx.by) || ctx.user;
const signInOf = (name) => { const { by, at } = (accounts.getUser(name) || {}).sign_in_given || {}; return { by: [].concat(by || []), at }; };
const officeOf = (name) => { const { source } = accounts.getUser(name) || {}; return source ? sso.givenOf(source) : { by: [], at: null }; };
// Everybody from whom this request can come.
const behind = (ctx) => [...new Set([ctx.user].concat([].concat(personOf(ctx)).flatMap((n) => [n, ...signInOf(n).by, ...officeOf(n).by])).filter(Boolean))];

// Keep a change for later. Returns the stored request.
async function hold(op, { ctx, before, changes, reasons }) {
  const ids = [...new Set(changes.map((c) => c.site_id).concat(reasons.map((r) => r.site_id)))];
  const touched = before.filter((s) => ids.includes(s.id)); const added = changes.filter((c) => !before.some((s) => s.id === c.site_id));
  const change = {
    id: crypto.randomUUID(), state: 'pending', created_at: new Date().toISOString(), requested_by: ctx.user, behind: behind(ctx), op,
    base: Object.fromEntries(touched.map((s) => [s.id, s.updated_at || null])), domains: added.concat(touched).map((s) => s.domain), reasons,
    diff: changes.map(({ site_id, domain, diff }) => ({ site_id, domain, diff: shownDiff(diff.map(({ field, before: b, after: a }) => ({ field, before: b, after: a }))) })),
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
const view = ({ op, base, behind: _, ...c }) => ({ ...c, state: stateOf(c), action: op.type });
// can_decide: may this person approve it? why_not: the reason when an administrator may not.
const listChanges = (ctx) => store.read().map((c) => {
  const no = stateOf(c) === 'pending' && ctx.role === 'admin' && !ctx.token ? whyNot(c, ctx) : ['', ''];
  const seen = view(c); if (ctx.role === 'viewer') seen.diff = hidden(seen.diff);
  return { ...seen, can_decide: !no, ...(no && no[0] ? { why_not: no[0] } : {}) };
}).reverse();

// Why this person cannot approve this request: [sentence, code], or null.
function whyNot(c, ctx) {
  if (c.requested_by === ctx.user) return ['You asked for this change yourself. Another administrator has to decide.', 'own_change'];
  const from = c.behind || [c.requested_by]; const mine = signInOf(ctx.user); const office = officeOf(ctx.user);
  if (from.includes(ctx.user)) return ['The token, the password or the office sign-in with which this change was asked for comes from you, so it counts as your own. Another administrator has to decide.', 'own_change'];
  if (accounts.adminSince(ctx.user) > Date.parse(c.created_at)) return ['You became an administrator after this change was asked for. Somebody who was one before has to approve it, or the change has to be asked for again.', 'new_admin'];
  if (Date.parse(mine.at) > Date.parse(c.created_at)) return ['Somebody else set your password or your second sign-in step after this change was asked for. Another administrator has to approve it, or the change has to be asked for again.', 'new_sign_in'];
  if (mine.by.some((n) => from.includes(n))) {
    if ((accounts.getUser(ctx.user) || {}).source) return ['Your account here comes from the person who asked for this change, or that person removed your second sign-in step. Set the second step up yourself under Account security, then you can decide.', 'given_password'];
    return ['Your password comes from the person who asked for this change. Choose one of your own under Account security, then you can decide.', 'given_password'];
  }
  if (Date.parse(office.at) > Date.parse(c.created_at)) return ['The settings of the office sign-in were changed after this change was asked for. An administrator with a password of this Console has to approve it, or the change has to be asked for again.', 'new_sign_in'];
  if (office.by.some((n) => from.includes(n))) return ['You come from the office sign-in, and its settings were changed by the person who asked for this change. An administrator with a password of this Console has to decide.', 'given_sign_in'];
  return null;
}

// Take a pending request out of the queue so that nobody else decides on it meanwhile.
// Saying no is open to every administrator, also to the one who asked.
const claim = (id, ctx, approving) => store.update((all) => {
  const c = all.find((x) => x.id === id);
  if (!c) throw fail(404, 'This change request does not exist.', null, { code: 'not_found' });
  if (ctx.token) throw fail(403, 'A person has to decide this. API tokens cannot approve changes.', null, { code: 'person_needed' });
  const no = approving && whyNot(c, ctx);
  if (no) throw fail(403, no[0], null, { code: no[1] });
  if (stateOf(c) !== 'pending') throw fail(409, 'This change request is already closed.', null, { code: 'closed' });
  c.state = 'working';
  return { ...c };
});
const settle = (id, patch) => store.update((all) => { const c = all.find((x) => x.id === id); Object.assign(c, patch); return { ...c }; });

async function reject(id, ctx, reason) {
  await claim(id, ctx, false);
  const c = await settle(id, { state: 'rejected', decided_by: ctx.user, decided_at: new Date().toISOString(), reason: reason || null });
  tell('rejected', c);
  return view(c);
}

// run(op, change) makes the change and throws when it cannot.
async function approve(id, ctx, reason, run) {
  const c = await claim(id, ctx, true);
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

module.exports = { administratorGiven, approve, behind, hold, listChanges, officeSignInGiven, onAdministratorGiven, onChangeRequest, onSwitchedOff, personOf, recover, reject, required, switchedOff, whyNot };
