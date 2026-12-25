'use strict';
// ---------------------------------------------------------------------------
// Security controls that this WAF can give evidence for, with the paragraphs they belong
// to. Each says what is really switched on now: { id, title, standards, state, evidence,
// key, params }, state = met | partial | todo, evidence = fill(key, params).
// This is material for an audit. It is not a certificate, and most standards ask for more
// than a WAF can do; where that is so, the best state here is "partial".
// ---------------------------------------------------------------------------
const { listUsers } = require('./accounts');
const { channelsOn } = require('./alerts/config');
const backups = require('./backups');
const { getConfig: getForwarding } = require('./forwarding-config');
const { fill } = require('./i18n');
const { isOn } = require('./mfa');
const { getSettings } = require('./settings');
const { THREAT_INTEL_ENFORCE } = require('./config');

const TITLES = {
  protection: ['Attacks on web applications are stopped', ['ISO 27001:2022 A.8.26', 'PCI DSS 4.0 6.4.2', 'UU PDP Pasal 35', 'POJK 11/2022']],
  encryption: ['Connections are encrypted with a trusted certificate', ['ISO 27001:2022 A.8.24', 'PCI DSS 4.0 4.2.1', 'UU PDP Pasal 35']],
  logging: ['Security events are recorded and kept', ['ISO 27001:2022 A.8.15', 'PCI DSS 4.0 10.2', 'PCI DSS 4.0 10.5.1', 'POJK 11/2022']],
  alerting: ['Somebody is told when attacks happen', ['ISO 27001:2022 A.8.16', 'PCI DSS 4.0 10.4', 'POJK 11/2022']],
  intrusion: ['Known attackers are recognised', ['ISO 27001:2022 A.5.7', 'PCI DSS 4.0 11.5.1']],
  data_leak: ['Personal data in answers is recognised', ['ISO 27001:2022 A.8.12', 'UU PDP Pasal 39']],
  sign_in: ['Administrators sign in with a second step', ['ISO 27001:2022 A.8.5', 'PCI DSS 4.0 8.4']],
  changes: ['Changes are recorded and cannot be altered unnoticed', ['ISO 27001:2022 A.8.32', 'PCI DSS 4.0 10.3']],
  approval: ['A second person approves changes that weaken protection', ['ISO 27001:2022 A.5.3']],
  backup: ['Settings can be restored after a failure', ['ISO 27001:2022 A.8.13']],
};
function control(id, state, key, params = {}) {
  const [title, standards] = TITLES[id];
  return { id, title, standards, state, evidence: fill(key, params), key, params };
}
const grade = (done, all) => (all > 0 && done === all ? 'met' : done > 0 ? 'partial' : 'todo');

// coverage: the rows of the report; audit: verifyAudit(); logs: { available, days }
function controls({ coverage, audit, logs }) {
  const all = coverage.length; const count = (f) => coverage.filter(f).length;
  const blocking = count((c) => c.mode === 'block'); const secure = count((c) => c.tls && c.cert_trusted && c.cert_days_left >= 0 && c.tls_min !== '1.1');
  const leaks = count((c) => c.data_protection);
  const admins = listUsers().filter((u) => u.role === 'admin' && !u.disabled); const second = admins.filter((u) => isOn(u) || u.source !== 'local').length;
  const settings = getSettings(); const forwarded = getForwarding().enabled; const channels = channelsOn();
  const feeds = settings.threat.enforce_feeds === null || settings.threat.enforce_feeds === undefined ? THREAT_INTEL_ENFORCE : settings.threat.enforce_feeds;
  const copies = backups.list().length;
  return [
    control('protection', grade(blocking, all), '{done} of {all} sites stop attacks.', { done: blocking, all }),
    control('encryption', grade(secure, all), '{done} of {all} sites use HTTPS with a trusted, valid certificate and TLS 1.2 or newer.', { done: secure, all }),
    !logs.available ? control('logging', 'todo', 'The Console cannot read the events of the WAF.')
      : forwarded ? control('logging', 'met', 'Events are kept here for {days} days and are also sent to a log collector. How long they are kept there is decided there.', { days: logs.days })
        : control('logging', logs.days >= 365 ? 'met' : 'partial', 'Events are kept for {days} days. PCI DSS asks for 12 months: keep them longer, or send them to a log collector.', { days: logs.days }),
    control('alerting', channels ? 'met' : 'todo', channels ? '{n} notification channels are switched on.' : 'No notification channel is switched on.', { n: channels }),
    control('intrusion', feeds ? 'partial' : 'todo', feeds ? 'Addresses on public lists of attackers are refused. This covers web traffic only, not the rest of the network.' : 'Public lists of attackers are not used to refuse visitors.'),
    control('data_leak', grade(leaks, all), 'On {done} of {all} sites, answers are checked for personal data.', { done: leaks, all }),
    control('sign_in', grade(second, admins.length), '{done} of {all} administrators use a second step or sign in through the office account.', { done: second, all: admins.length }),
    audit.ok ? control('changes', 'met', 'The audit log has {n} entries and is complete.', { n: audit.verified }) : control('changes', 'partial', 'Changes are recorded, but the check of the audit log found a gap. Open the page Audit log.'),
    control('approval', settings.approval.required ? 'met' : 'todo', settings.approval.required ? 'Changes that weaken protection wait for a second administrator.' : 'One person alone can switch off protection.'),
    control('backup', copies ? 'met' : 'todo', copies ? '{n} automatic copies of the settings are stored.' : 'There is no automatic copy of the settings yet.', { n: copies }),
  ];
}

module.exports = { TITLES, controls };
