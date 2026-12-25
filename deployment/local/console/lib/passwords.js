'use strict';
// ---------------------------------------------------------------------------
// Passwords: the rules they must meet and how they are stored.
//
// Stored form: scrypt with a random salt. The cost is part of the record, so it can be
// raised later; records made with an older cost are renewed at the next sign-in.
// Hashing runs outside the main thread, two at a time, because each run needs 32 MB
// and the edge profile gives the Console 384 MB.
// ---------------------------------------------------------------------------
const crypto = require('crypto');
const path = require('path');
const { STORE } = require('./config');
const { isCommonPassword } = require('./common-passwords');
const { HttpError, safeEq } = require('./http');
const { jsonStore } = require('./json-store');

const COST = { N: 32768, r: 8, p: 3 };
const OLD_COST = { N: 16384, r: 8, p: 1 }; // records without pass_cost
const KEY_LENGTH = 64;
const MAX_LENGTH = 256;
const MAX_WAITING = 64;

let running = 0;
const waiting = [];
// A finished run hands its place to the next in line.
function release() { const go = waiting.shift(); if (go) go(); else running -= 1; }
async function scrypt(password, salt, length, cost) {
  if (running >= 2) {
    if (waiting.length >= MAX_WAITING) throw new HttpError(503, 'Too many people are signing in at once. Try again in a moment.', { code: 'busy' });
    await new Promise((resolve) => { waiting.push(resolve); });
  } else running += 1;
  try {
    return await new Promise((resolve, reject) => crypto.scrypt(password, salt, length, options(cost), (e, key) => (e ? reject(e) : resolve(key))));
  } finally { release(); }
}
const options = (c) => ({ N: c.N, r: c.r, p: c.p, maxmem: 256 * c.N * c.r });
const record = (salt, key) => ({ pass_algo: 'scrypt', pass_cost: { ...COST }, pass_salt: salt.toString('hex'), pass_hash: key.toString('hex') });

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  return record(salt, await scrypt(String(password), salt, KEY_LENGTH, COST));
}
// Only for start-up and the command line, where nobody is waiting for an answer.
function hashPasswordSync(password) {
  const salt = crypto.randomBytes(16);
  return record(salt, crypto.scryptSync(String(password), salt, KEY_LENGTH, options(COST)));
}

function costOf(user) {
  const c = user.pass_cost;
  const sane = c && Number.isInteger(c.N) && c.N >= 1024 && c.N <= 1 << 20 && c.r >= 1 && c.r <= 32 && c.p >= 1 && c.p <= 16;
  return sane ? c : OLD_COST;
}
// user: account record or null. plain: the password from the environment, for the first
// administrator before a password was stored. An unknown name costs as much time as a
// known one, so the answer time does not reveal which names exist.
async function verifyPassword(user, password, plain) {
  const text = String(password || '');
  if (!user || !user.pass_hash || !user.pass_salt) {
    await scrypt(text, Buffer.alloc(16), KEY_LENGTH, COST);
    return !!plain && text !== '' && safeEq(text, plain);
  }
  const expected = Buffer.from(user.pass_hash, 'hex');
  if (expected.length < 32) return false;
  const got = await scrypt(text, Buffer.from(user.pass_salt, 'hex'), expected.length, costOf(user));
  return crypto.timingSafeEqual(got, expected);
}
function needsRehash(user) {
  const c = user.pass_cost;
  return !!user.pass_hash && (!c || c.N !== COST.N || c.r !== COST.r || c.p !== COST.p);
}

// ---- Rules ------------------------------------------------------------------
const flag = (name) => /^(1|true|yes|on)$/i.test(process.env[name] || '');
const FLAGS = ['require_upper', 'require_lower', 'require_digit', 'require_symbol'];
function defaultPolicy() {
  const min = parseInt(process.env.PASSWORD_MIN_LENGTH || '', 10);
  return {
    min_length: Math.min(128, Math.max(8, min || 8)),
    require_upper: flag('PASSWORD_REQUIRE_UPPER'), require_lower: flag('PASSWORD_REQUIRE_LOWER'),
    require_digit: flag('PASSWORD_REQUIRE_DIGIT'), require_symbol: flag('PASSWORD_REQUIRE_SYMBOL'),
  };
}
const store = jsonStore(path.join(path.dirname(STORE), 'password-policy.json'), {}, { check: (v) => !!v && typeof v === 'object' && !Array.isArray(v) });
function getPolicy() {
  const out = defaultPolicy();
  let saved = {};
  try { saved = store.read(); } catch (e) { console.error('[aerish-console] ' + e.message); }
  if (Number.isInteger(saved.min_length)) out.min_length = Math.min(128, Math.max(8, saved.min_length));
  for (const f of FLAGS) if (typeof saved[f] === 'boolean') out[f] = saved[f];
  return out;
}
// Fields that are not sent keep their value. Anything not understood is refused.
function savePolicy(patch) {
  const next = getPolicy();
  const keys = Object.keys(patch);
  if (!keys.length) throw new HttpError(400, 'Send at least one password rule to change.', { field: 'min_length' });
  for (const k of keys) {
    if (k === 'min_length') {
      const n = typeof patch[k] === 'string' && /^\d+$/.test(patch[k]) ? Number(patch[k]) : patch[k];
      if (!Number.isInteger(n) || n < 8 || n > 128) throw new HttpError(400, 'The minimum length must be a whole number from 8 to 128.', { field: k });
      next.min_length = n;
    } else if (FLAGS.includes(k)) {
      if (typeof patch[k] !== 'boolean') throw new HttpError(400, 'This rule must be on or off (true or false).', { field: k });
      next[k] = patch[k];
    } else throw new HttpError(400, 'This setting does not exist.', { field: k });
  }
  store.write({ ...next, updated_at: new Date().toISOString() });
  return next;
}

// Every way to choose a password goes through here. Throws a 400 with the field.
function checkNewPassword(password, { username = '', field = 'password' } = {}) {
  const p = getPolicy();
  const no = (text) => { throw new HttpError(400, text, { field, code: 'weak_password' }); };
  if (typeof password !== 'string') no('Enter a password.');
  if (password.length < p.min_length) no('The password must have at least ' + p.min_length + ' characters.');
  if (password.length > MAX_LENGTH) no('The password must have at most ' + MAX_LENGTH + ' characters.');
  if (p.require_upper && !/\p{Lu}/u.test(password)) no('The password needs at least one capital letter.');
  if (p.require_lower && !/\p{Ll}/u.test(password)) no('The password needs at least one small letter.');
  if (p.require_digit && !/\d/.test(password)) no('The password needs at least one digit.');
  if (p.require_symbol && !/[^\p{L}\d\s]/u.test(password)) no('The password needs at least one sign such as ! or -.');
  const name = String(username).toLowerCase();
  if (name.length >= 3 && password.toLowerCase().includes(name)) no('The password must not contain the username.');
  if (isCommonPassword(password)) no('This password is easy to guess. Choose one with several unrelated words.');
}

// A random password a person can type: 20 characters without look-alikes (about 99 bits).
const LETTERS = 'abcdefghjkmnpqrstuvwxyz23456789';
function randomCode(groups, size) {
  return Array.from({ length: groups }, () => Array.from({ length: size }, () => LETTERS[crypto.randomInt(LETTERS.length)]).join('')).join('-');
}
const randomPassword = () => randomCode(4, 5);

module.exports = { checkNewPassword, getPolicy, hashPassword, hashPasswordSync, needsRehash, randomCode, randomPassword, savePolicy, verifyPassword };
