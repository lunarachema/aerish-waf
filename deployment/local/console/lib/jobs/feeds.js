'use strict';
// Address lists from the internet (Tor, hosting providers, known attackers) and the end
// of bans and blocked addresses.
const { listBans, pruneBans } = require('../bans');
const { removeExpired } = require('../blocklist');
const { regenerate } = require('../change-sites');
const { WAF_ENGINE } = require('../config');
const { refreshVpnFeeds } = require('../feeds');
const { refreshFeeds } = require('../threat-feeds');
const { HOUR, envNumber, every, later, log } = require('./util');

const caught = (what, fn) => async () => { try { await fn(); } catch (e) { console.warn('[aerish-console] ' + what + ': ' + e.message); } };

function start() {
  const vpn = caught('address lists not refreshed', async () => {
    for (const [name, f] of Object.entries(await refreshVpnFeeds())) log('address list ' + name + ': ' + f.count + ' networks' + (f.error ? ', not refreshed: ' + f.error : ''));
  });
  const threat = caught('lists of attackers not refreshed', async () => {
    const r = await refreshFeeds();
    if (WAF_ENGINE !== 'coraza') await regenerate();
    log('lists of attackers: ' + r.count + ' networks' + (r.error ? ', not refreshed: ' + r.error : ''));
  });
  const ends = caught('ended bans not removed', async () => {
    const changed = await pruneBans();
    if (changed && WAF_ENGINE !== 'coraza') await regenerate();
    if (changed) log('bans: ' + listBans().length + ' left');
    await removeExpired();
  });
  later(vpn, 4000); every(vpn, 6 * HOUR);
  later(threat, 8000); every(threat, envNumber('THREAT_INTEL_REFRESH_HOURS', 12, 1) * HOUR);
  every(ends, envNumber('BLOCK_END_CHECK_MS', 30000, 200));
}

module.exports = { start };
