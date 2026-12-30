'use strict';
// ---------------------------------------------------------------------------
// Turns a stored security-test result into something to download: a JSON object for
// machines, and one self-contained HTML page for people to read or print. The HTML is
// a downloaded file, never served as a Console page, so it carries its own style; every
// value from the test (attack payloads included) is escaped, so opening the file cannot
// run anything.
// ---------------------------------------------------------------------------
const i18n = require('./i18n');

const esc = i18n.esc;
const SEV = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', none: '-' };
const RESULT = { blocked: 'Blocked', detected: 'Recorded only', allowed: 'Let through', no_answer: 'No answer' };

// The exact request a probe sent, as plain text (for the report only).
function rawRequest(req) {
  if (!req) return '';
  const lines = [(req.method || 'GET') + ' ' + (req.path || '/')];
  for (const [k, v] of Object.entries(req.headers || {})) lines.push(k + ': ' + v);
  if (req.type) lines.push('Content-Type: ' + req.type);
  if (req.body != null) lines.push('', String(req.body));
  return lines.join('\n');
}

// A plain object ready for sendJson: the whole report plus which site and organisation.
function reportJson(org, site, result) {
  return { organisation: org || '', site: site.domain, mode: result.mode, policy: result.policy, ran_at: result.ran_at, summary: result.summary, results: result.results };
}

const STYLE = 'body{font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif;color:#17202e;margin:32px;max-width:960px}'
  + 'h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px;border-bottom:1px solid #e2e6ee;padding-bottom:4px}'
  + '.meta{color:#5b6472;font-size:13px}table{border-collapse:collapse;width:100%;margin:8px 0;font-size:13px}'
  + 'th,td{border:1px solid #e2e6ee;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f5f7fa}'
  + 'pre{background:#f5f7fa;border:1px solid #e2e6ee;border-radius:6px;padding:8px;white-space:pre-wrap;word-break:break-all;margin:0;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace}'
  + '.tiles{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}.tile{border:1px solid #e2e6ee;border-radius:8px;padding:10px 14px;min-width:120px}'
  + '.tile b{display:block;font-size:24px}.leak{color:#b42318}.ok{color:#067647}'
  + '.sev-critical{color:#b42318;font-weight:600}.sev-high{color:#c4320a;font-weight:600}.sev-medium{color:#b54708}.sev-low{color:#5b6472}';

function tile(label, value, cls) { return '<div class="tile"><b class="' + (cls || '') + '">' + esc(value) + '</b>' + esc(label) + '</div>'; }

function reportHtml(lang, org, site, result) {
  const s = result.summary || { attacks: 0, caught: 0, leaked: 0, false_positives: 0, score: 0, by_category: [], leaks_by_severity: {} };
  const t = (k, p) => i18n.t(lang, k, p);
  const leaks = (result.results || []).filter((r) => r.leaked).sort((a, b) => (({ critical: 4, high: 3, medium: 2, low: 1, none: 0 }[b.severity]) - ({ critical: 4, high: 3, medium: 2, low: 1, none: 0 }[a.severity])));
  const row = (cells) => '<tr>' + cells.map((c) => '<td>' + c + '</td>').join('') + '</tr>';
  const head = (cells) => '<tr>' + cells.map((c) => '<th>' + esc(t(c)) + '</th>').join('') + '</tr>';

  const noLeaks = s.no_answer ? ['leak', t('{n} attacks got no answer, so the test is not complete', { n: s.no_answer })]
    : ['ok', t(result.mode === 'monitor' ? 'All {n} attacks were recorded' : 'All {n} attacks were blocked', { n: s.attacks })];
  const recorded = s.leaked_recorded ? '<p>' + esc(t('{n} of them were noticed and recorded, but not stopped.', { n: s.leaked_recorded })) + '</p>' : '';
  const leaksTable = leaks.length
    ? recorded + '<table><thead>' + head(['Severity', 'Category', 'Technique', 'Where', 'Result', 'Raw request', 'Recommendation']) + '</thead><tbody>'
      + leaks.map((r) => row([
        '<span class="sev-' + esc(r.severity) + '">' + esc(t(SEV[r.severity] || r.severity)) + '</span>',
        esc(t(r.title)), esc(r.technique), esc(r.placement), esc(t(RESULT[r.actual] || r.actual)), '<pre>' + esc(rawRequest(r.request)) + '</pre>', esc(t(r.fix)),
      ])).join('') + '</tbody></table>'
    : '<p class="' + noLeaks[0] + '">' + esc(noLeaks[1]) + '</p>';

  const catTable = '<table><thead>' + head(['Category', 'Severity', 'Caught', 'Got through']) + '</thead><tbody>'
    + s.by_category.map((c) => row([esc(t(c.title)), '<span class="sev-' + esc(c.severity) + '">' + esc(t(SEV[c.severity] || c.severity)) + '</span>', esc(c.caught + ' / ' + c.total), (c.leaked ? '<span class="leak">' + esc(c.leaked) + '</span>' : '0')])).join('') + '</tbody></table>';

  const allTable = '<table><thead>' + head(['Category', 'Technique', 'Where', 'Kind', 'Result', 'Rule']) + '</thead><tbody>'
    + (result.results || []).map((r) => row([
      esc(t(r.title)), esc(r.technique), esc(r.placement), esc(t(r.kind === 'attack' ? 'Attack' : 'Ordinary visit')),
      (r.leaked ? '<span class="leak">' : (r.kind === 'normal' && r.actual !== 'allowed') ? '<span class="leak">' : '<span>') + esc(t(RESULT[r.actual] || r.actual)) + '</span>', esc(r.rule_id || '-'),
    ])).join('') + '</tbody></table>';

  return '<!doctype html><html lang="' + esc(lang) + '"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width,initial-scale=1">'
    + '<title>' + esc(t('Security test report')) + ' - ' + esc(site.domain) + '</title><style>' + STYLE + '</style></head><body>'
    + '<h1>' + esc(t('Security test report')) + '</h1>'
    + '<div class="meta">' + (org ? esc(org) + ' &middot; ' : '') + esc(site.domain)
    + ' &middot; ' + esc(t('Mode')) + ': ' + esc(result.mode) + ' &middot; ' + esc(t('Strictness')) + ': ' + esc(result.policy)
    + ' &middot; ' + esc(t('When')) + ': ' + esc(result.ran_at) + '</div>'
    + '<div class="tiles">'
    + tile(t('Attacks'), s.attacks)
    + tile(t('Caught'), s.caught, 'ok')
    + tile(t('Got through'), s.leaked, s.leaked ? 'leak' : 'ok')
    + tile(t('Blocked by mistake'), s.false_positives, s.false_positives ? 'leak' : 'ok')
    + tile(t('Score'), s.score + '%')
    + '</div>'
    + '<h2>' + esc(t('Attacks that got through')) + '</h2>' + leaksTable
    + '<h2>' + esc(t('By attack type')) + '</h2>' + catTable
    + '<h2>' + esc(t('All tests')) + '</h2>' + allTable
    + '</body></html>';
}

module.exports = { rawRequest, reportJson, reportHtml };
