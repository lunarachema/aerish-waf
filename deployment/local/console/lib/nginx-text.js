'use strict';
// ---------------------------------------------------------------------------
// Values from people inside nginx and ModSecurity files. Settings are stored exactly as
// typed, so every value has to pass through one of these on its way into a file.
//
//   q(v)              "..." for nginx where variables are not looked at (paths, expressions)
//   q(v, dollar)      "..." where nginx replaces variables: a "$" becomes ${dollar}, a
//                     variable that holds one (dollarLine)
//   secRx(pattern)    an expression inside a double-quoted ModSecurity argument
//   secText(v)        a label inside '...' in a list of actions
//   comment(v)        after "#": must stay on one line
// ---------------------------------------------------------------------------
const oneLine = (v) => String(v === undefined || v === null ? '' : v).replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029]+/g, ' ');

function q(v, dollar) {
  const s = oneLine(v).replace(/[\\"]/g, '\\$&');
  return '"' + (dollar ? s.replace(/\$/g, () => '${' + dollar + '}') : s) + '"';
}
const dollarLine = (name) => 'geo $' + name + ' { default "$"; }';
// ModSecurity ends the argument at the first quote, so a quote is written as \x22. Pairs
// that start with a backslash stay together: \" is a quote too, \\ is not half of one.
const secRx = (pattern) => oneLine(pattern).replace(/\\([\s\S])|"/g, (m, next) => (m === '"' || next === '"' ? '\\x22' : m));
const secText = (v) => oneLine(v).replace(/['"\\,]/g, ' ').replace(/ +/g, ' ').trim().slice(0, 120);
const comment = (v) => oneLine(v).slice(0, 300);

module.exports = { comment, dollarLine, q, secRx, secText };
