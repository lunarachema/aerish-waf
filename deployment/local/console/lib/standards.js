'use strict';
// ---------------------------------------------------------------------------
// GET /api/sites/:id/standards: what PCI DSS, ISO 27001 and the Indonesian law on
// personal data (UU PDP) ask of one site, and which of it this WAF can switch on.
// Nothing is changed here. The page shows the list first and saves the chosen settings
// like any other change, so the engine check, history and second-person approval apply.
//
// A step: { id, title, text, refs, state, set, risk, where }
//   done     switched on already
//   set      `set` switches it on; no visitor notices
//   careful  `set` switches it on, but it can turn visitors away: `risk` says how, and the
//            page never ticks it by itself
//   todo     only a person can do it; `where` is the topic of the site page
// Steps only ever add protection: what is already stricter stays as it is.
// A WAF covers a part of these standards. Whether somebody complies is up to the auditor.
// ---------------------------------------------------------------------------
const { verifyAudit } = require('./audit');
const { certInfo } = require('./certs');
const { PROTECTION_KEYS, WAF_ENGINE } = require('./config');
const { pick } = require('./events/source');
const { controls } = require('./report-controls');

const STANDARDS = [
  { id: 'pci_dss', name: 'PCI DSS 4.0', prefix: 'PCI DSS 4.0 ', text: 'For sites that receive card payments.' },
  { id: 'iso_27001', name: 'ISO 27001', prefix: 'ISO 27001:2022 ', text: 'For organisations with an information security management system.' },
  { id: 'uu_pdp', name: 'UU PDP', prefix: 'UU PDP ', text: 'For every site that stores personal data of people in Indonesia.' },
];

const DETECTORS = { pci_dss: ['credit_card'], iso_27001: ['credit_card', 'nik'], uu_pdp: ['credit_card', 'nik', 'phone_id'] };
const RISKS = {
  block: 'Look at the recorded events first: a normal visitor may be among them.',
  checks: 'This site blocks already, so more requests can be refused.',
  https: 'The domain must already lead to this WAF, otherwise there is no trusted certificate.',
  redirect: 'Visitors see a security warning as long as this site has no trusted certificate.',
  tls: 'Very old devices can no longer open the site.',
  hsts: 'This cannot be taken back at once: browsers insist on HTTPS for 30 days.',
  leaks: 'This site does more than record found data, so pages can change or be refused.',
};

const TEXTS = {
  watch: ['Requests are checked for attacks', 'Attacks are recognised and recorded.'],
  block: ['Attacks are blocked', 'Recording alone is only enough if somebody acts on every alert at once.'],
  checks: ['Every type of attack is checked', 'At least standard strictness, with all attack types and the deeper analysis switched on.'],
  https: ['Connections are encrypted', 'Visitors can open this site with https://'],
  certificate: ['The certificate is trusted', 'Issued by a known authority, for this domain, and not expired.'],
  redirect: ['Visitors always arrive on HTTPS', 'http:// is sent on to https://'],
  tls: ['Outdated encryption is refused', 'TLS 1.2 or newer.'],
  hsts: ['Browsers remember to use only HTTPS', 'For 30 days after the last visit (HSTS).'],
  leaks: ['Card numbers and personal data in pages are noticed', 'Found data is only recorded. Pages stay as they are.'],
  uploads: ['Uploaded files are checked', 'A file whose content does not fit its name is recorded, not refused.'],
  login: ['Password guessing is slowed down', 'Set a limit for the sign-in page of this site. Your application should also lock an account after too many attempts.'],
  scripts: ['Only known scripts run on the payment page', 'Your developer lists the allowed scripts in a Content-Security-Policy. The standard also asks for a written list with reasons.'],
};
const REFS = {
  watch: { pci_dss: '6.4.2', iso_27001: 'A.8.26', uu_pdp: 'Pasal 35' },
  block: { pci_dss: '6.4.2', iso_27001: 'A.8.26', uu_pdp: 'Pasal 35' },
  checks: { pci_dss: '6.4.2', iso_27001: 'A.8.26', uu_pdp: 'Pasal 35' },
  https: { pci_dss: '4.2.1', iso_27001: 'A.8.24', uu_pdp: 'Pasal 35' },
  certificate: { pci_dss: '4.2.1', iso_27001: 'A.8.24', uu_pdp: 'Pasal 35' },
  redirect: { pci_dss: '4.2.1', iso_27001: 'A.8.24', uu_pdp: 'Pasal 35' },
  tls: { pci_dss: '4.2.1', iso_27001: 'A.8.24', uu_pdp: 'Pasal 35' },
  hsts: { pci_dss: '4.2.1', iso_27001: 'A.8.24' },
  leaks: { pci_dss: '3.4.1', iso_27001: 'A.8.12', uu_pdp: 'Pasal 39' },
  uploads: { iso_27001: 'A.8.7', uu_pdp: 'Pasal 35' },
  login: { pci_dss: '8.3.4', iso_27001: 'A.8.5', uu_pdp: 'Pasal 39' },
  scripts: { pci_dss: '6.4.3' },
};

// What is true now, and what would make it true. `cert` is certInfo(site).
function facts(site, standard, cert) {
  const https = site.tls !== 'off'; const p = site.protection || {}; const wanted = DETECTORS[standard];
  const trusted = https && !!cert.trusted && cert.covers_domain !== false && !(cert.days_left < 0);
  const dlp = site.dlp || {}; const headers = site.security_headers || {}; const semantic = site.semantic || {};
  const needsHttps = https ? null : { state: 'todo', where: 'https' };
  return {
    watch: { done: site.mode !== 'off', set: { mode: 'monitor' } },
    block: { done: site.mode === 'block', set: { mode: 'block' }, risk: RISKS.block },
    checks: {
      done: site.policy !== 'basic' && PROTECTION_KEYS.every((k) => p[k] !== false) && semantic.enabled !== false,
      set: { ...(site.policy === 'basic' ? { policy: 'standard' } : {}), protection: Object.fromEntries(PROTECTION_KEYS.map((k) => [k, true])), semantic: { enabled: true } },
      ...(site.mode === 'block' ? { risk: RISKS.checks } : {}),
    },
    https: { done: https, set: { tls: 'automatic' }, risk: RISKS.https },
    certificate: { done: trusted, state: 'todo', where: 'https' },
    redirect: { done: https && !!site.redirect, set: { redirect: true }, ...(trusted ? {} : { risk: RISKS.redirect }), ...needsHttps },
    tls: { done: https && site.tls_min !== '1.1', set: { tls_min: '1.2' }, risk: RISKS.tls, ...needsHttps },
    // Without a trusted certificate this would lock visitors out, with no way past the warning.
    hsts: { done: https && !!(headers.hsts && headers.hsts.enabled), set: { security_headers: { hsts: { enabled: true, max_age: 2592000 } } }, risk: RISKS.hsts, ...(trusted ? {} : { state: 'todo', where: 'https' }) },
    leaks: { done: !!dlp.enabled && wanted.every((k) => (dlp.detectors || {})[k]), set: { dlp: { enabled: true, detectors: Object.fromEntries(wanted.map((k) => [k, true])) } }, ...(dlp.mode && dlp.mode !== 'monitor' ? { risk: RISKS.leaks } : {}) },
    uploads: { done: !!site.upload_check && ['monitor', 'block'].includes(site.upload_check.mode), set: { upload_check: { mode: 'monitor' } } },
    login: { done: (site.rate_rules || []).some((r) => r.enabled !== false && (r.methods || []).includes('POST')), state: 'todo', where: 'limits' },
    scripts: { done: !!headers.csp, state: 'todo', where: 'data' },
  };
}

function stepsOf(site, standard, cert) {
  const all = facts(site, standard, cert);
  return Object.keys(TEXTS).filter((id) => REFS[id][standard] && (id !== 'uploads' || WAF_ENGINE === 'coraza')).map((id) => {
    const f = all[id]; const [title, text] = TEXTS[id];
    const state = f.done ? 'done' : f.state || (f.risk ? 'careful' : 'set');
    const more = state === 'done' ? {} : state === 'todo' ? { where: f.where } : { set: f.set, ...(f.risk ? { risk: f.risk } : {}) };
    return { id, title, text, refs: [REFS[id][standard]], state, ...more };
  });
}

// What the standard asks outside the settings of one site, with the page to open.
const PAGES = { logging: '/system', alerting: '/alerts', intrusion: '/blocklist', sign_in: '/users', changes: '/audit', approval: '/system', backup: '/backup' };

async function standardsFor(site) {
  const [{ source }, audit] = await Promise.all([pick(), verifyAudit()]);
  const days = parseInt(process.env.SECURITY_LOG_RETENTION_DAYS || '30', 10) || 30;
  const system = controls({ coverage: [], audit, logs: { available: !!source, days } }).filter((c) => PAGES[c.id]);
  const cert = site.tls === 'off' ? {} : certInfo(site) || {};
  return STANDARDS.map(({ id, name, prefix, text }) => ({
    id, name, text, steps: stepsOf(site, id, cert),
    system: system.filter((c) => c.standards.some((s) => s.startsWith(prefix)))
      .map((c) => ({ ...c, standards: undefined, refs: c.standards.filter((s) => s.startsWith(prefix)).map((s) => s.slice(prefix.length)), href: PAGES[c.id] })),
  }));
}

const NOTE = 'This helps with the technical part of the standard. Whether you comply is decided by your auditor, and most of the standard lies outside a WAF.';
const SENTENCES = [...Object.values(TEXTS).flat(), ...Object.values(RISKS), ...STANDARDS.map((x) => x.text), NOTE];

module.exports = { NOTE, SENTENCES, STANDARDS, standardsFor, stepsOf };
