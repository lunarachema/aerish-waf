'use strict';
// nginx/ModSecurity only: per-site exclusions list CRS rule ids, read from the live
// rule files. The WAF starts after the Console, so retry with a growing pause. The
// Coraza engine maps protections itself and its image has no shell to ask.
const { CATEGORY_KEYS, WAF_ENGINE } = require('../config');
const { writeExclusions } = require('../nginx-conf');
const { loadStore } = require('../store');
const waf = require('../waf');
const { later, log } = require('./util');

function start() {
  if (WAF_ENGINE === 'coraza') return;
  let wait = 3000;
  const attempt = () => {
    waf.loadCategoryIdsSync();
    waf.loadSemanticIdsSync();
    if (waf.CATEGORY_ID_SOURCE !== 'crs-live-enumeration') {
      wait = Math.min(wait * 2, 5 * 60 * 1000);
      later(attempt, wait);
      return;
    }
    log('CRS rule ids read from the WAF: ' + CATEGORY_KEYS.map((k) => k + '=' + waf.CATEGORY_IDS[k].length).join(' '));
    try { writeExclusions(loadStore()); } catch (e) { console.warn('[aerish-console] exclusions not rebuilt: ' + e.message); }
  };
  attempt();
}

module.exports = { start };
