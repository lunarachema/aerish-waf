'use strict';
// Certificates that run out and requests that fail, from listCertificates(). Independent of
// any renewal: an uploaded certificate nobody renews needs the warning most. The alert
// itself is repeated only at the next stage (lib/alerts/events.js).
const RENEWS_ITSELF = 14; // days: before that nothing is wrong with an automatic one
// The Console makes its own self-signed ones again by itself; one that was uploaded stays.
const looksAfterItself = (c) => c.source === 'self_signed' && !(c.renewal && c.renewal.state === 'manual');

// deps: { notify, solved, forget, openOf }
function checkCertificates(certificates, firstDays, { notify, solved, forget, openOf }, now = Date.now()) {
  const used = new Map(certificates.filter((c) => c.in_use && c.days_left !== null && !looksAfterItself(c)).map((c) => [c.domain, c]));
  for (const c of used.values()) {
    const auto = !!(c.renewal && c.renewal.auto); const about = { site: c.domain, expires_at: c.not_after };
    if (auto && c.renewal.state === 'failed') notify('cert_failed', { ...about, error: c.renewal.hint || c.renewal.last_error }, { now });
    if (c.days_left <= (auto ? Math.min(firstDays, RENEWS_ITSELF) : firstDays)) notify('cert_expiring', { ...about, days_remaining: c.days_left, issuer: c.issuer, automatic: auto }, { now });
  }
  for (const { key } of openOf('cert_expiring')) {
    const c = used.get(key);
    if (!c) forget('cert_expiring', key); else if (c.days_left > firstDays) solved('cert_expiring', { site: key }, { now });
  }
  for (const { key } of openOf('cert_failed')) {
    const c = used.get(key);
    if (!c || !c.renewal || !c.renewal.auto) forget('cert_failed', key); else if (c.renewal.state === 'ok') solved('cert_failed', { site: key }, { now });
  }
}
module.exports = { checkCertificates };
