'use strict';
const { TICK_MS, tick } = require('../forwarding');
const { every } = require('./util');

const run = () => { tick().catch((e) => console.warn('[aerish-console] forwarding: ' + e.message)); };
// The first run at once: it notes where forwarding begins.
function start() { run(); every(run, TICK_MS); }

module.exports = { start };
