// Fungsi murni untuk ConsoleNav (9.2). Dipakai adapter vanilla dan React.
export const fold = (s) => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
const clean = (path) => path.split(/[?#]/)[0].replace(/(.)\/+$/, '$1');

export const entries = (nav) => nav.services.flatMap((service) => service.groups.flatMap((group) => group.items.map((item) => ({ service, group, item }))));
export const findById = (nav, id) => entries(nav).find((e) => e.item.id === id);

/** FR-NAV-01, 07: saring sekali di sini; grup dan layanan kosong ikut hilang. */
export function filterNav(nav, can) {
  const services = nav.services
    .map((service) => ({ ...service, groups: service.groups.map((g) => ({ ...g, items: g.items.filter((item) => can(item, service)) })).filter((g) => g.items.length) }))
    .filter((service) => service.groups.length)
    .map((service) => ({ ...service, href: service.groups[0].items.find((i) => !i.external)?.href ?? service.groups[0].items[0].href }));
  return { ...nav, services };
}

/** FR-NAV-04: prefix terpanjang menang; beranda hanya cocok persis. */
export function findActive(nav, path) {
  const here = clean(path);
  const home = clean(nav.home.href);
  let best = null;
  for (const entry of entries(nav)) {
    if (entry.item.external) continue;
    for (const prefix of [entry.item.href, ...(entry.item.match ?? [])].map(clean)) {
      const hit = here === prefix || (prefix !== home && here.startsWith(`${prefix}/`));
      if (hit && prefix.length > (best?.length ?? -1)) best = { ...entry, length: prefix.length };
    }
  }
  return best && { service: best.service, group: best.group, item: best.item };
}

export const entryLabel = (nav, { service, item }) => (nav.mode === 'multi' ? `${service.label} › ${item.label}` : item.label);

/** FR-NAV-10. Urutan: awal label, isi label, kata kunci, nama layanan. */
export function searchNav(nav, query, limit = 12) {
  const q = fold(query);
  if (!q) return [];
  return entries(nav)
    .map((entry, order) => {
      const label = fold(entry.item.label);
      const rank = label.startsWith(q) ? 0 : label.includes(q) ? 1 : (entry.item.keywords ?? []).some((k) => fold(k).includes(q)) ? 2 : nav.mode === 'multi' && fold(entry.service.label).includes(q) ? 3 : -1;
      return { ...entry, rank, order, label: entryLabel(nav, entry) };
    })
    .filter((e) => e.rank >= 0)
    .sort((a, b) => a.rank - b.rank || a.order - b.order)
    .slice(0, limit);
}

/** FR-NAV-11: hanya id yang disimpan, dan id yang tidak lagi boleh diakses tidak pernah dirender. */
export const MAX_FAVORITES = 12;
export const MAX_RECENTS = 6;
export const known = (nav, ids) => (Array.isArray(ids) ? ids : []).map((id) => findById(nav, id)).filter(Boolean);
export const pushRecent = (ids, id) => [id, ...ids.filter((i) => i !== id)].slice(0, MAX_RECENTS);
export function toggleFavorite(ids, id) {
  if (ids.includes(id)) return { ids: ids.filter((i) => i !== id), added: false, full: false };
  if (ids.length >= MAX_FAVORITES) return { ids, added: false, full: true };
  return { ids: [...ids, id], added: true, full: false };
}
export const isNew = (item, today = new Date()) => Boolean(item.newUntil) && today.toISOString().slice(0, 10) <= item.newUntil;
