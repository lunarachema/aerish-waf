// Resolusi dan pencarian dokumen bantuan (FR-DOC-02, FR-DOC-09).
import { fold } from './nav-model.js';

const segments = (path) => path.split(/[?#]/)[0].split('/').filter(Boolean);
/** Skor pola: segmen lebih banyak menang, segmen tetap mengalahkan parameter. -1 bila tidak cocok. */
export function matchRoute(pattern, path) {
  const [p, s] = [segments(pattern), segments(path)];
  if (p.length > s.length || (p.length === 0 && s.length > 0)) return -1;
  let score = p.length * 100;
  for (let i = 0; i < p.length; i += 1) {
    if (p[i].startsWith(':')) continue;
    if (p[i] !== s[i]) return -1;
    score += 1;
  }
  return p.length === s.length ? score + 50 : score;
}

export const canRead = (doc, roles) => !doc.roles.length || doc.roles.some((r) => roles.includes(r));

/** helpId item → pola route terpanjang → dokumen layanan → dokumen beranda. */
export function resolveHelp({ index, path, helpId, serviceHelpId, homeId, roles = [] }) {
  const open = index.filter((d) => canRead(d, roles));
  const byId = (id) => id && open.find((d) => d.id === id);
  const direct = byId(helpId);
  if (direct) return { doc: direct, via: 'item' };
  let best = null;
  for (const doc of open) for (const route of doc.routes) {
    // Pola beranda hanya berlaku persis; selain itu ia akan menelan semua route.
    const score = doc.id === homeId && segments(route).length !== segments(path).length ? -1 : matchRoute(route, path);
    if (score >= 0 && score > (best?.score ?? -1)) best = { doc, score };
  }
  if (best) return { doc: best.doc, via: 'route' };
  const service = byId(serviceHelpId);
  if (service) return { doc: service, via: 'service' };
  const home = byId(homeId);
  return home ? { doc: home, via: 'home' } : null;
}

export function searchHelp(index, query, roles = [], limit = 12) {
  const q = fold(query);
  if (!q) return [];
  const results = [];
  for (const doc of index.filter((d) => canRead(d, roles))) {
    if (fold(doc.title).includes(q)) results.push({ rank: 0, doc, text: doc.title });
    for (const head of doc.headings) if (fold(head.text).includes(q)) results.push({ rank: 1, doc, tab: head.tab, anchor: head.id, text: head.text });
    if (doc.keywords.some((k) => fold(k).includes(q)) && !results.some((r) => r.doc === doc)) results.push({ rank: 2, doc, text: doc.title });
  }
  return results.sort((a, b) => a.rank - b.rank).slice(0, limit);
}
