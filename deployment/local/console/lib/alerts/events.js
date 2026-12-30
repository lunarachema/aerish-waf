'use strict';
// ---------------------------------------------------------------------------
// Every notification the Console can send: importance, texts, page to open.
//
//   kind      problem = stays open until solved(); notice = said once
//   severity  critical goes out at any hour, warning and info respect quiet hours
//   key(p)    what the problem is about; the same key is one problem, not many
//   stage(p)  optional: a number that must fall before the same problem is told again
//             (days left); null = not a problem yet
//   title/text/facts/done return [English sentence, params]; lib/i18n.js translates.
// ---------------------------------------------------------------------------
const { THREATS } = require('../events/rule-texts');

const STAGES = [30, 14, 7, 3, 1];
// Lowest passed limit: 10 days left with a first warning at 30 gives 14.
function dayStage(days, first) {
  if (!Number.isFinite(days)) return null;
  if (days < 0) return 0;
  const passed = [first, ...STAGES.filter((s) => s < first)].filter((s) => days <= s);
  return passed.length ? Math.min(...passed) : null;
}
const site = (p) => p.site || p.domain || '';
const lines = (...items) => items.filter((i) => i && i[1] !== undefined && i[1] !== null && i[1] !== '');
const enc = encodeURIComponent;
const count = (n) => Number(n) || 0;
const threatName = (key) => (Object.hasOwn(THREATS, key || '') ? THREATS[key][0] : key);

const EVENTS = {
  node_down: {
    kind: 'problem', severity: (p) => (p.blind || count(p.running) > 0 ? 'warning' : 'critical'), key: () => 'engine', on: true, link: () => '/system',
    title: (p) => {
      if (p.blind) return ['The Console cannot check the WAF'];
      return count(p.running) > 0 ? ['{down} of {expected} WAF engines do not answer', p] : ['The WAF does not answer'];
    },
    text: (p) => {
      if (p.blind) return ['The WAF may be working normally, but the Console cannot see it. Check the Docker connection of the Console.'];
      return count(p.running) > 0
        ? ['The other engines keep your websites online. Check the server where the engine stopped.']
        : ['Your websites may be offline. Check the server and start the WAF again.'];
    },
    facts: (p) => lines(['Reason', p.reason], ['Since', p.since]),
    done: () => ['The WAF answers again'],
  },
  engine_outdated: {
    kind: 'problem', severity: () => 'warning', key: () => 'engine', on: true, link: () => '/system',
    title: () => ['The WAF is not using the latest settings'],
    text: () => ['The last change you saved is not active yet. Open the System page to see why.'],
    facts: (p) => lines(['Engines', p.nodes], ['Since', p.since]),
    done: () => ['The WAF uses the latest settings again'],
  },
  engine_rejected: {
    kind: 'problem', severity: () => 'warning', key: (p) => site(p) || 'all', on: true, link: (p) => (site(p) ? '/sites' : '/system'),
    title: (p) => (site(p) ? ['The WAF refused the settings of {site}', { site: site(p) }] : ['The WAF refused the settings']),
    text: (p) => (p.serving === 'none' ? ['This site is not being served. Open its settings and correct them.'] : ['The last good settings stay active. Open the settings and correct them.']),
    facts: (p) => lines(['Reason', p.error]),
    done: (p) => (site(p) ? ['The settings of {site} are active', { site: site(p) }] : ['The WAF accepts the settings again']),
  },
  origin_down: {
    kind: 'problem', severity: (p) => (p.partly ? 'warning' : 'critical'), key: site, on: true, link: () => '/sites',
    title: (p) => (p.partly ? ['A server of {site} does not answer', { site: site(p) }] : ['The website {site} does not answer', { site: site(p) }]),
    text: (p) => (p.partly
      ? ['The other servers of this website take over. Pages that only this server answers show an error. Check the server listed here.']
      : ['The WAF works, but the server behind it does not answer. Visitors see an error page.']),
    facts: (p) => lines(['Server', p.origins], ['Reason', p.reason], ['Since', p.since]),
    done: (p) => ['The website {site} answers again', { site: site(p) }],
  },
  cert_expiring: {
    kind: 'problem', severity: (p) => (count(p.days_remaining) <= 3 ? 'critical' : 'warning'), key: site, on: true, link: () => '/certificates',
    stage: (p, cfg) => dayStage(Number(p.days_remaining), cfg.thresholds.cert_expiry_days),
    title: (p) => (Number(p.days_remaining) < 0
      ? ['The certificate of {site} has expired', { site: site(p) }]
      : ['The certificate of {site} expires in {days} days', { site: site(p), days: p.days_remaining }]),
    text: (p) => (p.automatic
      ? ['Automatic renewal has not worked yet. Open the Certificates page to see why.']
      : ['Upload a new certificate before this date, or visitors see a security warning.']),
    facts: (p) => lines(['Valid until', p.expires_at], ['Issued by', p.issuer]),
    done: (p) => ['The certificate of {site} was renewed', { site: site(p) }],
  },
  cert_failed: {
    kind: 'problem', severity: () => 'warning', key: site, on: true, link: () => '/certificates',
    title: (p) => ['The certificate of {site} could not be renewed', { site: site(p) }],
    text: () => ['The current certificate stays active until it expires. The Console tries again by itself.'],
    facts: (p) => lines(['Reason', p.error], ['Valid until', p.expires_at]),
    done: (p) => ['The certificate of {site} was renewed', { site: site(p) }],
  },
  attack_spike: {
    kind: 'problem', severity: () => 'warning', key: site, on: true, link: (p) => '/events?range=24h&site=' + enc(site(p)),
    title: (p) => ['Many attacks on {site}', { site: site(p) }],
    text: (p) => (count(p.detected) > 0
      ? ['{count} attacks in one minute: {blocked} were blocked, {detected} were only recorded and reached the website.', p]
      : ['{count} attacks in one minute. All of them were blocked.', p]),
    facts: (p) => lines(['Most common attack', threatName(p.top_threat)], ['Most common rule', p.top_rule], ['Most active address', p.top_ip], ['Limit per minute', p.threshold]),
    done: (p) => ['The attacks on {site} have calmed down', { site: site(p) }],
  },
  block_threshold: {
    kind: 'problem', severity: () => 'warning', key: site, on: false, link: (p) => '/events?range=24h&site=' + enc(site(p)),
    title: (p) => ['Many blocked requests on {site}', { site: site(p) }],
    text: (p) => ['{count} requests were blocked in one minute. If these are ordinary visitors, check the rule named here.', p],
    facts: (p) => lines(['Most common reason', threatName(p.top_threat)], ['Most common rule', p.top_rule], ['Most active address', p.top_ip], ['Limit per minute', p.threshold]),
    done: (p) => ['The number of blocked requests on {site} is normal again', { site: site(p) }],
  },
  login_failures: {
    kind: 'notice', severity: () => 'warning', key: (p) => p.address || 'console', on: true, again: 60, link: () => '/audit',
    title: () => ['Many failed sign-ins to the Console'],
    text: () => ['Somebody may be guessing passwords. If it was not one of your colleagues, block the address and check who can reach the Console.'],
    facts: (p) => lines(['Failed sign-ins', p.count], ['Address', p.address], ['User names', p.users]),
  },
  disk_full: {
    kind: 'problem', severity: (p) => (count(p.percent) >= 97 ? 'critical' : 'warning'), key: (p) => p.folder || 'disk', on: true, link: () => '/system',
    title: (p) => ['The disk of the WAF is {percent}% full', p],
    text: () => ['When the disk is full, logs and changes can no longer be saved. Free some space or make the disk larger.'],
    facts: (p) => lines(['Folder', p.folder], ['Free space', p.free]),
    done: () => ['The disk of the WAF has enough space again'],
  },
  backup_failed: {
    kind: 'problem', severity: () => 'warning', key: (p) => (p.away ? 'backup-target' : 'backup'), on: true, link: () => '/backup',
    title: (p) => (p.away ? ['The backup could not be sent to the storage outside this server'] : ['The automatic backup failed']),
    text: (p) => (p.away ? ['The copy on this server was made. The Console tries again every hour. Open the Backup page to see the reason.'] : ['Your older backups are still there. Open the Backup page and try again.']),
    facts: (p) => lines(['Reason', p.error]),
    done: (p) => (p.away ? ['The backup reaches the storage outside this server again'] : ['The automatic backup works again']),
  },
  license_expiring: {
    kind: 'problem', severity: () => 'info', key: () => 'license', on: true, link: () => '/system',
    stage: (p) => dayStage(Number(p.days_remaining), 30),
    title: (p) => (Number(p.days_remaining) < 0 ? ['The licence has expired'] : ['The licence expires in {days} days', { days: p.days_remaining }]),
    text: () => ['Protection continues without interruption. Contact your supplier to renew the licence.'],
    facts: (p) => lines(['Valid until', p.expires_at], ['Customer', p.customer]),
    done: () => ['The licence was renewed'],
  },
  change_pending: {
    kind: 'notice', severity: () => 'warning', key: (p) => p.id || '', on: true, link: () => '/sites',
    title: () => ['A change waits for your approval'],
    text: () => ['Nothing changes until a second administrator approves it.'],
    facts: (p) => lines(['What would change', p.change], ['Site', site(p)], ['Requested by', p.requested_by]),
  },
  // At any hour: whoever did this can weaken a site alone from this moment on.
  approval_off: {
    kind: 'notice', severity: () => 'critical', key: (p) => p.at || '', on: true, link: () => '/system',
    title: () => ['Changes no longer need a second administrator'],
    text: () => ['Somebody switched the approval off. From now on one person alone can lower the protection of a site. If this was not agreed, switch it on again and look at the audit log.'],
    facts: (p) => lines(['Switched off by', p.by]),
  },
  admin_given: {
    kind: 'notice', severity: () => 'critical', key: (p) => (p.user || p.source) + ' ' + p.at, on: true, link: () => '/users',
    title: (p) => (p.source ? ['The office sign-in was changed'] : ['Somebody gave an administrator a new sign-in']),
    text: (p) => (p.source ? ['It now decides differently who gets in, and as whom. Whoever did this could sign in as an administrator from there and approve their own changes. If this was not agreed, look at the audit log.'] : ['An administrator was added, or got a password from somebody else, or lost the second sign-in step. Whoever did this could sign in as that person and approve their own changes. If this was not agreed, look at the audit log.']),
    facts: (p) => lines(['Account', p.user], ['Office sign-in', p.source && p.source.toUpperCase()], ['Address', p.address], ['Done by', p.by]),
  },
};
const TEST = {
  kind: 'notice', severity: () => 'info', key: () => 'test', link: () => '/alerts',
  title: () => ['Test message'], text: () => ['This channel works. You will receive the alerts of this WAF here.'], facts: () => [],
};

module.exports = { EVENTS, EVENT_KEYS: Object.keys(EVENTS), TEST };
