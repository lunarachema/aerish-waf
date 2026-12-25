'use strict';
// ---------------------------------------------------------------------------
// Sensitive data in answers, for the nginx engine: writes <MODSEC_DIR>/dlp.conf.
//
// ModSecurity can look at an answer and refuse it, but not change it. So "block" replaces
// the whole answer with an error, "monitor" only records, and hiding (redact) exists in the
// Coraza engine alone. It needs SecResponseBodyAccess On in the global configuration.
//
// All sites share one file. The rules of a site stand between a rule that jumps to the end
// marker when the host is another one, and that marker. Rule numbers come from
// DLP_RULE_ID_BASE to DLP_RULE_ID_MAX, a range nothing else uses.
// ---------------------------------------------------------------------------
const fs = require('fs');
const path = require('path');
const { MODSEC_DIR } = require('./config');
const { comment, secRx, secText } = require('./nginx-text');

const FILE = path.join(MODSEC_DIR, 'dlp.conf');
const number = (v, fallback, min, max) => { const n = parseInt(v, 10); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback; };
const FIRST_ID = number(process.env.DLP_RULE_ID_BASE, 10200, 1, 2147483000);
const LAST_ID = number(process.env.DLP_RULE_ID_MAX, 10299, FIRST_ID, 2147483000);
const BLOCK_STATUS = number(process.env.DLP_BLOCK_STATUS, 502, 400, 599);

// PCRE. Card numbers are recognised by their first digits; ModSecurity cannot calculate
// the check digit, so a hit is a strong hint and no proof.
const DETECTORS = {
  credit_card: {
    label: 'Credit card number',
    rx: '(?<!\\d)(?:4[0-9]{3}|5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720|6011|65[0-9]{2}|64[4-9][0-9]|35[0-9]{2})(?:[ -]?[0-9]{4}){3}(?!\\d)|(?<!\\d)3[47][0-9]{2}[ -]?[0-9]{6}[ -]?[0-9]{5}(?!\\d)',
  },
  nik: {
    label: 'Indonesian NIK (KTP, 16-digit)',
    rx: '(?<!\\d)\\d{16}(?!\\d)',
  },
  email: {
    label: 'Email address',
    rx: '[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}',
  },
  phone_id: {
    label: 'Indonesian phone number',
    rx: '(?<!\\d)(?:\\+62|62|0)8[1-9][0-9]{6,11}(?!\\d)',
  },
};

function detectorsOf(site) {
  const d = site.dlp && site.dlp.enabled === true && site.dlp.detectors;
  if (!d) return [];
  const own = (Array.isArray(d.custom) ? d.custom : []).map((c) => ({ label: 'Custom: ' + c.name, rx: secRx(c.pattern), ci: !!c.ci }));
  return Object.keys(DETECTORS).filter((k) => d[k] === true).map((k) => DETECTORS[k]).concat(own);
}
function siteRules(site, detectors, firstId) {
  const block = site.dlp.mode === 'block';
  const marker = 'END-AERISH-DLP-' + site.domain.replace(/[^a-z0-9]/gi, '_');
  const action = block ? 'deny,status:' + BLOCK_STATUS + ',log' : 'pass,log';
  return [
    '# ' + comment(site.domain) + (block ? ' (block)' : ' (monitor)'),
    'SecRule REQUEST_HEADERS:Host "!@streq ' + secRx(site.domain) + '" "id:' + firstId + ',phase:4,pass,nolog,t:none,t:lowercase,skipAfter:' + marker + '"',
    ...detectors.map((d, i) => 'SecRule RESPONSE_BODY "@rx ' + (d.ci ? '(?i)' : '') + d.rx + '" "id:' + (firstId + 1 + i) + ',phase:4,' + action + ',t:none,' +
      "msg:'Aerish DLP: " + secText(d.label) + (block ? ' in an answer (blocked)' : ' in an answer (recorded only)') + "'," +
      "severity:'" + (block ? 'WARNING' : 'NOTICE') + "',tag:'aerish-dlp',tag:'data-leakage'\""),
    'SecMarker ' + marker, '',
  ];
}

// The file always exists, also without rules: ModSecurity stops when an include is missing.
function writeDlpRules(sites) {
  const lines = ['# Aerish WAF: sensitive data in answers. Written by the Console, changes are lost.', ''];
  let id = FIRST_ID;
  for (const s of sites) {
    const detectors = detectorsOf(s);
    if (!detectors.length) continue;
    if (id + detectors.length > LAST_ID) {
      console.warn('[aerish-console] No rule numbers left for the sensitive data check of ' + s.domain + '. Raise DLP_RULE_ID_MAX.');
      lines.push('# ' + comment(s.domain) + ': no rule numbers left, not checked. Raise DLP_RULE_ID_MAX.', '');
      continue;
    }
    lines.push(...siteRules(s, detectors, id));
    id += detectors.length + 1;
  }
  fs.mkdirSync(MODSEC_DIR, { recursive: true });
  fs.writeFileSync(FILE + '.tmp', lines.join('\n') + '\n');
  fs.renameSync(FILE + '.tmp', FILE);
}
const ensureDlpFile = () => { if (!fs.existsSync(FILE)) writeDlpRules([]); };

module.exports = { ensureDlpFile, writeDlpRules };
