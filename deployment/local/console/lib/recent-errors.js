'use strict';
// The last warnings and errors this Console wrote to its log, for the support file.
const KEEP = 200;
const lines = [];

function start() {
  for (const level of ['warn', 'error']) {
    const write = console[level].bind(console);
    console[level] = (...args) => {
      write(...args);
      lines.push({ ts: new Date().toISOString(), level, text: args.map((a) => (a && a.stack) || String(a)).join(' ').slice(0, 1000) });
      if (lines.length > KEEP) lines.shift();
    };
  }
}

module.exports = { recentErrors: () => lines.slice(), start };
