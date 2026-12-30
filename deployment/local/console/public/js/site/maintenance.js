// A site that is closed for a while: visitors see a page that says so. Used by the topic
// "Address and server" and by the page Kubernetes.
import { fmtDateTime, h, notice, t, titled, toggle } from '../ui.js';
import { chips, field, input, ipProblem, setting } from '../forms.js';
import { isoTime, localTime } from './exceptions.js';

const over = (m) => !!m.until && new Date(m.until) <= new Date();
// Do visitors get the page right now? After its end the site opens by itself.
export const isClosed = (site) => { const m = (site && site.maintenance) || {}; return !!m.enabled && !over(m); };

export function maintenanceRisks(a, b) {
  const m = b.maintenance || {}; const access = b.access_rules || {};
  if (!isClosed(b) || isClosed(a)) return [];
  const nobody = !(m.allow_ips || []).length && !(access.trusted_ips || []).length;
  return [(m.until ? t('Visitors see a maintenance page instead of this site until {date}.', { date: fmtDateTime(m.until) }) : t('Visitors see a maintenance page instead of this site until you switch it off here.'))
    + (nobody ? ' ' + t('You see it too, because no address is excepted.') : '')];
}

export function maintenanceCard({ draft: d, changed, redraw, readonly }) {
  const m = d.maintenance = d.maintenance || { enabled: false };
  const put = (k, v) => { if (v) m[k] = v; else delete m[k]; changed(); };
  const until = input({ type: 'datetime-local', value: localTime(m.until), disabled: readonly, onchange: () => { put('until', isoTime(until.value)); redraw(); } });
  const message = input({ value: m.message || '', maxlength: 300, disabled: readonly, oninput: () => put('message', message.value.trim()) });
  return h('section.card', h('div.card-head', titled('h2', t('Maintenance'), t('For the time in which you update or move your application.'))), h('div.card-body', setting({
    title: t('Show a maintenance page'), help: t('Visitors see a short page instead of your site. Search engines are told that it is only for a while. The certificate is still renewed.'),
    control: toggle(m.enabled, t('Show a maintenance page'), (v) => { m.enabled = v; if (v && over(m)) delete m.until; changed(); redraw(); }, readonly),
    body: m.enabled ? h('div.form',
      over(m) ? notice(t('The end of this maintenance has passed, so the site is open again. Switch it off, or choose a new end.'), 'warn') : null,
      field({ label: t('Until'), name: 'maintenance.until', optional: true, control: until, help: t('After this time the site opens by itself. Leave it empty to open it by hand.') }),
      field({ label: t('Text for your visitors'), name: 'maintenance.message', optional: true, control: message, help: t('One or two sentences, for example why the site is closed and when it is back. Without it the page has a general text.') }),
      chips({ label: t('These addresses still see the site'), name: 'maintenance.allow_ips', optional: true, disabled: readonly, values: (m.allow_ips || []).slice(), check: ipProblem, placeholder: '203.0.113.7', onchange: (list) => put('allow_ips', list.length ? list.slice() : null),
        help: t('Your own address, so that you can test your work. Trusted addresses of this site see it as well. Their requests are still checked for attacks.') })) : null,
  })));
}
