'use strict';
// Timers for background jobs. They never keep the process alive by themselves.
const HOUR = 60 * 60 * 1000;
const unref = (t) => { if (t && t.unref) t.unref(); return t; };
module.exports = {
  HOUR, unref,
  log: (m) => console.log('[aerish-console] ' + m),
  later: (fn, ms) => unref(setTimeout(fn, ms)),
  every: (fn, ms) => unref(setInterval(fn, ms)),
  envNumber: (name, fallback, min) => Math.max(min, Number(process.env[name]) || fallback),
};
