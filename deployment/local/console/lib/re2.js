'use strict';
// ---------------------------------------------------------------------------
// The regular expressions the Coraza engine can run (Go's RE2), checked and executed
// here, so that a rule which would never work is refused before it is saved.
//
//   problem(pattern)            null, or { text, params }: a sentence that says what is wrong
//   matches(pattern, sample, o) does the expression occur in the sample? o.ci: ignore case,
//                               o.steps: give up earlier (PatternError)
//   possible(pattern, start)    can it occur in any text that begins with `start`?
//
// RE2 has no look-around and no back references, and always runs in linear time. The
// matcher below works the same way (it follows all possibilities at once), so an
// expression typed by an operator can never hang the Console as RegExp could.
// test/re2-cases.json holds answers of the real Go library; a Go test and a Node test
// both read it, so the two sides cannot drift apart.
// ---------------------------------------------------------------------------
const MAX_REPEAT = 1000; // Go's own limit, also for nested repeats multiplied
const MAX_SIZE = 10000;  // ours: larger programs cost memory and time on every request
const MAX_STEPS = 2e7;   // "try it" gives up rather than keep the Console busy

class PatternError extends Error {
  constructor(text, params) { super(text); this.text = text; this.params = params || {}; }
}
const fail = (text, params) => { throw new PatternError(text, params); };

const range = (a, b) => [a.codePointAt(0), b.codePointAt(0)];
const DIGIT = [range('0', '9')];
const SPACE = [[9, 10], [12, 13], [32, 32]]; // no vertical tab, unlike JavaScript
const WORD = [range('0', '9'), range('A', 'Z'), range('_', '_'), range('a', 'z')];
const PERL = { d: DIGIT, s: SPACE, w: WORD };
const POSIX = {
  alnum: [range('0', '9'), range('A', 'Z'), range('a', 'z')], alpha: [range('A', 'Z'), range('a', 'z')], ascii: [[0, 127]],
  blank: [[9, 9], [32, 32]], cntrl: [[0, 31], [127, 127]], digit: DIGIT, graph: [[33, 126]], lower: [range('a', 'z')], print: [[32, 126]],
  punct: [[33, 47], [58, 64], [91, 96], [123, 126]], space: [[9, 13], [32, 32]], upper: [range('A', 'Z')], word: WORD,
  xdigit: [range('0', '9'), range('A', 'F'), range('a', 'f')],
};
const SIMPLE_ESCAPES = { a: 7, f: 12, n: 10, r: 13, t: 9, v: 11 };
const inRanges = (list) => (c) => list.some(([a, b]) => c >= a && c <= b);
const isOctal = (c) => c >= '0' && c <= '7';

// Letters that count as equal when case is ignored: k, K and the Kelvin sign.
let folds = null;
function orbit(c) {
  if (!folds) {
    folds = new Map();
    const one = (s, was) => (s.length === String.fromCodePoint(was).length ? s.codePointAt(0) : was);
    for (let i = 0; i < 0x1E944; i += 1) {
      if (i === 0xD800) i = 0xE000;
      if (i === 0x131) continue; // the Turkish dotless i has no partner in RE2
      const ch = String.fromCodePoint(i); const up = one(ch.toUpperCase(), i); const key = one(String.fromCodePoint(up).toLowerCase(), up);
      if (key === i && up === i) continue;
      if (!folds.has(key)) folds.set(key, new Set([key]));
      folds.get(key).add(i);
    }
    for (const set of [...folds.values()]) { const all = [...set]; for (const x of all) folds.set(x, all); }
  }
  return folds.get(c) || [c];
}

function unicodeClass(name) {
  let ok = null;
  if (name === 'Any') return () => true;
  // Names both Go and JavaScript know; Go has neither LC nor Cn.
  if (/^[A-Z][a-z]?$/.test(name) && name !== 'Cn') ok = '\\p{gc=' + name + '}';
  else if (/^[A-Z][A-Za-z_]+$/.test(name)) ok = '\\p{sc=' + name + '}';
  try { const re = ok && new RegExp('^' + ok + '$', 'u'); if (re) return (c) => re.test(String.fromCodePoint(c)); } catch (_) { /* unknown name */ }
  return null;
}

// pattern -> tree. Nodes: { op: 'char', test, ci } 'empty' 'cat' 'alt' 'repeat' 'assert'.
class Parser {
  constructor(pattern) { this.p = Array.from(pattern); this.i = 0; this.names = new Set(); this.flags = { i: false, m: false, s: false }; }
  look(s) { for (let k = 0; k < s.length; k += 1) if (this.p[this.i + k] !== s[k]) return false; return true; }
  rest(n) { return this.p.slice(this.i, this.i + n).join(''); }

  parse() {
    const tree = this.alternatives();
    if (this.i < this.p.length) fail('The expression has a ")" without a matching "(". Write "\\)" to match the character itself.');
    if (size(tree) > MAX_SIZE) fail('The expression is too large for the WAF. Use smaller numbers in "{...}" or split it into several rules.');
    repeatsFit(tree, MAX_REPEAT);
    return tree;
  }
  alternatives() {
    const all = [this.sequence()];
    while (this.look('|')) { this.i += 1; all.push(this.sequence()); }
    return all.length === 1 ? all[0] : { op: 'alt', all };
  }
  sequence() {
    const all = []; let justRepeated = false;
    while (this.i < this.p.length && !this.look('|') && !this.look(')')) {
      const at = this.i;
      const rep = this.repetition();
      if (rep) {
        if (justRepeated) fail('The expression repeats a repetition near "{part}". The WAF does not support this; use brackets, for example "(a+)*".', { part: this.p.slice(Math.max(0, at - 1), this.i).join('') });
        if (!all.length) fail('There is nothing to repeat before "{part}". Write "\\{part}" to match the character itself.', { part: this.p[at] });
        all.push({ op: 'repeat', sub: all.pop(), min: rep.min, max: rep.max });
        justRepeated = true;
        continue;
      }
      justRepeated = false;
      this.atom(all);
    }
    return all.length === 1 ? all[0] : { op: 'cat', all };
  }
  repetition() {
    const c = this.p[this.i]; let out = null;
    if (c === '*' || c === '+' || c === '?') { this.i += 1; out = { min: c === '+' ? 1 : 0, max: c === '?' ? 1 : Infinity }; } else if (c === '{') {
      const m = /^\{(0|[1-9]\d*)(?:(,)(0|[1-9]\d*)?)?\}/.exec(this.rest(40));
      if (!m) return null; // Go reads it as ordinary text
      const min = Number(m[1]); const max = m[3] !== undefined ? Number(m[3]) : (m[2] ? Infinity : min);
      if (min > MAX_REPEAT || (max !== Infinity && max > MAX_REPEAT) || min > max) fail('The repetition "{part}" is not possible. The WAF accepts at most 1000, and the first number must not be larger than the second.', { part: m[0] });
      this.i += m[0].length; out = { min, max };
    }
    if (out && this.look('?')) this.i += 1; // "as few as possible" does not change whether it matches
    return out;
  }
  char(test) { return { op: 'char', test, ci: this.flags.i }; }
  literal(cp) { return this.char((c) => c === cp); }

  atom(all) {
    const c = this.p[this.i];
    if (c === '(') return this.group(all);
    if (c === '[') { all.push(this.set()); return undefined; }
    if (c === '\\') return this.escape(all);
    this.i += 1;
    if (c === '.') { const any = this.flags.s; all.push({ op: 'char', test: (x) => any || x !== 10, ci: false }); } else if (c === '^') all.push({ op: 'assert', kind: this.flags.m ? 'lineStart' : 'start' }); else if (c === '$') all.push({ op: 'assert', kind: this.flags.m ? 'lineEnd' : 'end' }); else all.push(this.literal(c.codePointAt(0)));
    return undefined;
  }
  group(all) {
    const before = { ...this.flags };
    if (!this.look('(?')) this.i += 1;
    else {
      const head = this.rest(80);
      const look = /^\(\?<?[=!]/.exec(head);
      if (look) fail('The expression uses "{part}" (look ahead or look behind), which the WAF cannot run. Describe only what must match, or use a second rule.', { part: look[0] });
      const named = /^\(\?P?<([A-Za-z0-9_]+)>/.exec(head); const flags = /^\(\?([imsU]*)(?:-([imsU]+))?([:)])/.exec(head);
      if (named) {
        if (this.names.has(named[1])) fail('The group name "{part}" is used twice. Give each group its own name.', { part: named[1] });
        this.names.add(named[1]); this.i += named[0].length;
      } else if (flags) {
        for (const f of flags[1]) if (f !== 'U') this.flags[f] = true;
        for (const f of flags[2] || '') if (f !== 'U') this.flags[f] = false;
        this.i += flags[0].length;
        if (flags[3] === ')') return; // applies to the rest of the enclosing group
      } else fail('The expression uses "{part}", which the WAF does not support. Use a plain group "(...)" instead.', { part: this.rest(3) });
    }
    const tree = this.alternatives();
    if (!this.look(')')) fail('The expression has a "(" that is never closed. Add ")", or write "\\(" to match the character itself.');
    this.i += 1; this.flags = before;
    all.push(tree);
  }
  escape(all) {
    const c = this.p[this.i + 1];
    const assert = { A: 'start', z: 'end', b: 'word', B: 'notWord' }[c];
    if (assert) { this.i += 2; all.push({ op: 'assert', kind: assert }); return; }
    if (c === 'Q') {
      this.i += 2;
      while (this.i < this.p.length && !this.look('\\E')) { all.push(this.literal(this.p[this.i].codePointAt(0))); this.i += 1; }
      if (this.look('\\E')) this.i += 2;
      return;
    }
    const cls = this.classEscape();
    all.push(cls ? { op: 'char', test: cls, ci: false } : this.literal(this.charEscape()));
  }
  // \d \S \pL \p{Greek}: a test function; null when it is something else. Ignoring case is
  // applied before the negation, as Go does.
  classEscape() {
    const c = this.p[this.i + 1]; if (c === undefined) return null;
    const ci = this.flags.i; const wrap = (test, not) => (x) => (ci ? orbit(x).some(test) : test(x)) !== not;
    const perl = PERL[c.toLowerCase()];
    if (perl) { this.i += 2; return wrap(inRanges(perl), c !== c.toLowerCase()); }
    if (c !== 'p' && c !== 'P') return null;
    const m = /^\\[pP](?:\{(\^?)([^}]*)\}|([\s\S]))/.exec(this.rest(60));
    const test = m && unicodeClass(m[3] || m[2]);
    if (!test) fail('"{part}" is not a character group the WAF knows. Examples: \\pL for letters, \\p{Greek}.', { part: m ? m[0] : '\\' + c });
    this.i += Array.from(m[0]).length;
    return wrap(test, (c === 'P') !== (m[1] === '^'));
  }
  charEscape() {
    const c = this.p[this.i + 1];
    if (c === undefined) fail('The expression ends with a single "\\". Write "\\\\" to match a backslash.');
    if (c >= '1' && c <= '9' && !(isOctal(c) && isOctal(this.p[this.i + 2] || ''))) fail('The expression uses "{part}" (repeat what an earlier group matched), which the WAF cannot run.', { part: '\\' + c });
    if (isOctal(c)) { const m = /^\\([0-7]{1,3})/.exec(this.rest(4)); this.i += m[0].length; return parseInt(m[1], 8); }
    if (c === 'x') {
      const m = /^\\x(?:([0-9A-Fa-f]{2})|\{([0-9A-Fa-f]+)\})/.exec(this.rest(24)); const v = m ? parseInt(m[1] || m[2], 16) : NaN;
      if (!(v <= 0x10FFFF)) fail('"{part}" is not a valid character code. Write \\x and two hexadecimal digits, for example \\x2F.', { part: this.rest(4) });
      this.i += m[0].length; return v;
    }
    if (Object.hasOwn(SIMPLE_ESCAPES, c)) { this.i += 2; return SIMPLE_ESCAPES[c]; }
    if (c.codePointAt(0) < 128 && !/[A-Za-z0-9]/.test(c)) { this.i += 2; return c.codePointAt(0); }
    return fail('The WAF does not know "{part}" in an expression. To match the letter itself, leave out the backslash.', { part: '\\' + c });
  }
  set() {
    this.i += 1; const ci = this.flags.i;
    const not = this.look('^'); if (not) this.i += 1;
    const tests = [];
    for (let first = true; first || !this.look(']'); first = false) {
      if (this.i >= this.p.length) fail('The expression has a "[" that is never closed. Add "]", or write "\\[" to match the character itself.');
      if (this.look('[:')) {
        const text = this.rest(this.p.length); const end = text.indexOf(':]', 2);
        if (end > 0) {
          const m = /^\[:(\^?)(\w+):\]$/.exec(text.slice(0, end + 2)); const list = m && Object.hasOwn(POSIX, m[2]) && POSIX[m[2]];
          if (!list) fail('"{part}" is not a character group the WAF knows. Examples: [:alpha:], [:digit:].', { part: text.slice(0, end + 2) });
          const test = inRanges(list); const neg = m[1] === '^';
          tests.push((x) => (ci ? orbit(x).some(test) : test(x)) !== neg); this.i += end + 2; continue;
        }
      }
      const cls = this.look('\\') ? this.classEscape() : null;
      if (cls) { tests.push(cls); continue; }
      const at = this.i; const lo = this.setChar(); let hi = lo;
      if (this.look('-') && this.i + 1 < this.p.length && this.p[this.i + 1] !== ']') { this.i += 1; hi = this.setChar(); }
      if (hi < lo) fail('The range "{part}" is the wrong way round. Write the smaller character first.', { part: this.p.slice(at, this.i).join('') });
      tests.push(ci ? (x) => orbit(x).some((y) => y >= lo && y <= hi) : (x) => x >= lo && x <= hi);
    }
    if (this.i >= this.p.length) fail('The expression has a "[" that is never closed. Add "]", or write "\\[" to match the character itself.');
    this.i += 1;
    return { op: 'char', test: (x) => tests.some((t) => t(x)) !== not, ci: false };
  }
  setChar() {
    if (this.i >= this.p.length) fail('The expression has a "[" that is never closed. Add "]", or write "\\[" to match the character itself.');
    if (this.look('\\')) return this.charEscape();
    this.i += 1; return this.p[this.i - 1].codePointAt(0);
  }
}

function size(n) {
  if (n.op === 'cat' || n.op === 'alt') return n.all.reduce((a, x) => a + size(x) + 1, 1);
  if (n.op !== 'repeat') return 1;
  return 2 + (size(n.sub) + 1) * Math.max(1, n.max === Infinity ? n.min : n.max);
}
// a{100}{100} written as (a{100}){100}: Go multiplies nested repeats and refuses above 1000.
function repeatsFit(n, left) {
  if (n.op === 'cat' || n.op === 'alt') { for (const x of n.all) repeatsFit(x, left); return; }
  if (n.op !== 'repeat') return;
  const times = n.max === Infinity ? n.min : n.max;
  if (times > left) fail('The expression repeats something more than 1000 times in total, which the WAF does not accept. Use smaller numbers in "{...}".');
  repeatsFit(n.sub, times > 1 ? Math.floor(left / times) : left);
}

// tree -> list of steps for the matcher. Each step: a test, a fork, an assertion or the end.
function compile(tree) {
  const prog = []; const add = (s) => prog.push(s) - 1;
  const emit = (n) => {
    if (n.op === 'char') add({ test: n.test, ci: n.ci });
    else if (n.op === 'assert') add({ assert: n.kind });
    else if (n.op === 'cat') n.all.forEach(emit);
    else if (n.op === 'alt') {
      const ends = [];
      n.all.forEach((x, k) => {
        const last = k === n.all.length - 1; const fork = last ? -1 : add({ fork: [] });
        emit(x);
        if (!last) { ends.push(add({ fork: [] })); prog[fork].fork = [fork + 1, prog.length]; }
      });
      for (const e of ends) prog[e].fork = [prog.length];
    } else if (n.op === 'repeat') {
      for (let k = 0; k < n.min; k += 1) emit(n.sub);
      if (n.max === Infinity) { const f = add({ fork: [] }); emit(n.sub); add({ fork: [f] }); prog[f].fork = [f + 1, prog.length]; } else {
        const forks = [];
        for (let k = n.min; k < n.max; k += 1) { forks.push(add({ fork: [] })); emit(n.sub); }
        for (const f of forks) prog[f].fork = [f + 1, prog.length];
      }
    }
  };
  emit(tree); add({ end: true });
  return prog;
}

const isWord = inRanges(WORD);
function holds(kind, text, i) {
  if (kind === 'start') return i === 0;
  if (kind === 'end') return i === text.length;
  if (kind === 'lineStart') return i === 0 || text[i - 1] === 10;
  if (kind === 'lineEnd') return i === text.length || text[i] === 10;
  const edge = (i > 0 && isWord(text[i - 1])) !== (i < text.length && isWord(text[i]));
  return kind === 'word' ? edge : !edge;
}

function parse(pattern) { return new Parser(String(pattern)).parse(); }
function problem(pattern) {
  try { parse(pattern); return null; } catch (e) { if (e instanceof PatternError) return { text: e.text, params: e.params }; throw e; }
}

function matches(pattern, sample, { ci = false, steps: most = MAX_STEPS } = {}) {
  const prog = compile(parse((ci ? '(?i)' : '') + pattern));
  const text = Array.from(String(sample), (c) => c.codePointAt(0));
  let now = []; let steps = 0; const seen = new Int32Array(prog.length).fill(-1);
  for (let i = 0; i <= text.length; i += 1) {
    const next = []; const queue = now; queue.push(0); // a match may start at every position
    while (queue.length) {
      const at = queue.pop(); if (seen[at] === i) continue;
      seen[at] = i; steps += 1; const s = prog[at];
      if (s.end) return true;
      if (s.fork) queue.push(...s.fork);
      else if (s.assert) { if (holds(s.assert, text, i)) queue.push(at + 1); } else if (i < text.length && (s.ci ? orbit(text[i]).some(s.test) : s.test(text[i]))) next.push(at + 1);
    }
    if (steps > most) fail('The sample is too long to try this expression here. Use a shorter one.');
    now = next;
  }
  return false;
}

// "^admin" fits no path, because every path begins with "/".
function possible(pattern, start) {
  const prog = compile(parse(pattern)); const text = Array.from(start, (c) => c.codePointAt(0)); const seen = new Int32Array(prog.length).fill(-1); let now = [];
  for (let i = 0; i <= text.length; i += 1) {
    const next = []; const queue = now; const open = i === text.length; queue.push(0); // open: anything may follow
    while (queue.length) {
      const at = queue.pop(); if (seen[at] === i) continue;
      seen[at] = i; const s = prog[at];
      if (s.end || (open && s.test)) return true;
      if (s.fork) queue.push(...s.fork);
      else if (s.assert) { if ((open && !/^(start|lineStart)$/.test(s.assert)) || holds(s.assert, text, i)) queue.push(at + 1); } else if (s.ci ? orbit(text[i]).some(s.test) : s.test(text[i])) next.push(at + 1);
    }
    now = next;
  }
  return false;
}

module.exports = { MAX_SIZE, PatternError, matches, possible, problem };
