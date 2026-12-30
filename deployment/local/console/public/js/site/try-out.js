// How to open a new site through the WAF while its domain still points somewhere else.
import { copyable, h, notice, t } from '../ui.js';

const isIp = (a) => /^[\d.]+$/.test(a) || a.includes(':');
// site: { domain, aliases, tls }; addresses: where the domain has to point, IP addresses or a name.
// -> { command, hosts }; hosts is empty when only a name is known, because the file needs an IP.
export function tryOut(site, addresses) {
  const address = addresses.find(isIp) || addresses[0] || t('WAF-ADDRESS'); const real = !addresses.length || isIp(address);
  const name = (d) => d.replace(/^\*\./, 'www.'); const domain = name(site.domain); const https = site.tls !== 'off'; const port = https ? 443 : 80;
  const at = address.includes(':') ? '[' + address + ']' : address;
  return {
    command: 'curl -i ' + (https ? '-k ' : '') + (real ? '--resolve ' + domain + ':' + port + ':' + at : '--connect-to ' + domain + ':' + port + ':' + at + ':' + port) + ' ' + (https ? 'https://' : 'http://') + domain + '/',
    hosts: real ? address + ' ' + [...new Set([site.domain, ...(site.aliases || [])].map(name))].join(' ') : '',
  };
}

export function tryOutPart(site, addresses) {
  const { command, hosts } = tryOut(site, addresses); const url = '/sites/' + encodeURIComponent(site.id);
  const step = (title, text, code) => h('div.stack-s', h('b', title), h('p.small.muted', text), copyable(code, title));
  return h('details', { open: true }, h('summary', { style: 'cursor:pointer;font-weight:600' }, t('Try it before you move the domain')), h('div.stack', { style: 'margin-top:12px' },
    h('p', t('Your visitors still go to the old address. You alone can already open the site through the WAF, in one of two ways:')),
    step(t('In a terminal'), t('Your page should appear below the lines that begin with HTTP.'), command),
    hosts ? step(t('In your browser'), t('Add this line to the hosts file of your own computer: /etc/hosts on macOS and Linux, C:\\Windows\\System32\\drivers\\etc\\hosts on Windows. Remove it after the test.'), hosts) : null,
    site.tls === 'off' ? null : notice(site.tls === 'custom' ? t('Until you upload your certificate the WAF uses a temporary one, so the browser warns you. That is normal for this test, and -k skips the warning in the command.')
      : t('Until the domain points here the WAF uses a temporary certificate, so the browser warns you. That is normal for this test, and -k skips the warning in the command. Your visitors get the real one after the move.')),
    h('p.small', t('Does something not work? Check on the page of the site whether your server answers, and whether attacks are recognised:')),
    h('div.row', { style: 'flex-wrap:wrap' }, h('a.btn.btn-s', { href: url + '#servers' }, t('Test the server')), h('a.btn.btn-s', { href: url + '#summary' }, t('Security test')))));
}
