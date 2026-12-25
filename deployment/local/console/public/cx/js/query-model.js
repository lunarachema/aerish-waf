// Kontrak URL daftar (FR-STA-01, 02, 04): ?q=&f=<key>:<op>:<value>&sort=-<key>&page=2&size=20
export const PAGE_SIZES = [10, 20, 50, 100];
const OPERATORS = { text: ['contains', 'eq'], enum: ['eq'], boolean: ['eq'], number: ['eq', 'gte', 'lte', 'between'], date: ['eq', 'gte', 'lte', 'between'] };
export const operatorsOf = (property) => property.operators ?? OPERATORS[property.type];

function validValue(property, operator, value) {
  if (!value) return false;
  if (property.type === 'enum') return property.options.some((o) => o.value === value);
  if (property.type === 'boolean') return ['true', 'false'].includes(value);
  const parts = operator === 'between' ? value.split('..') : [value];
  if (operator === 'between' && parts.length !== 2) return false;
  if (property.type === 'number') return parts.every((p) => p !== '' && Number.isFinite(Number(p)));
  if (property.type === 'date') return parts.every((p) => /^\d{4}-\d{2}-\d{2}$/.test(p) && !Number.isNaN(Date.parse(p)));
  return true;
}

/** Parameter tidak valid diabaikan tanpa error. */
export function parseQuery(search, { properties = [], sortable = [], pageSize = 10 } = {}) {
  const params = new URLSearchParams(search);
  const filters = [];
  for (const raw of params.getAll('f')) {
    const parts = raw.split(':');
    if (parts.length < 3) continue;
    let decoded;
    try { decoded = [parts[0], parts[1], parts.slice(2).join(':')].map(decodeURIComponent); } catch { continue; }
    const [key, operator, value] = decoded;
    const property = properties.find((p) => p.key === key);
    if (property && operatorsOf(property).includes(operator) && validValue(property, operator, value)) filters.push({ key, operator, value });
  }
  const sortRaw = params.get('sort') ?? '';
  const sortKey = sortRaw.replace(/^-/, '');
  const page = Number(params.get('page'));
  const size = Number(params.get('size'));
  return {
    page: Number.isInteger(page) && page > 0 ? page : 1,
    pageSize: PAGE_SIZES.includes(size) ? size : pageSize,
    sort: sortable.includes(sortKey) ? { key: sortKey, direction: sortRaw.startsWith('-') ? 'desc' : 'asc' } : undefined,
    filters: dedupe(filters),
    keyword: params.get('q')?.trim() || undefined,
  };
}

export function serializeQuery(query, { pageSize = 10 } = {}) {
  const params = new URLSearchParams();
  if (query.keyword) params.set('q', query.keyword);
  for (const f of query.filters) params.append('f', [f.key, f.operator, f.value].map(encodeURIComponent).join(':'));
  if (query.sort) params.set('sort', `${query.sort.direction === 'desc' ? '-' : ''}${query.sort.key}`);
  if (query.page > 1) params.set('page', String(query.page));
  if (query.pageSize !== pageSize) params.set('size', String(query.pageSize));
  const text = params.toString();
  return text ? `?${text}` : '';
}

const same = (a, b) => a.key === b.key && a.operator === b.operator && a.value === b.value;
const dedupe = (filters) => filters.filter((f, i) => filters.findIndex((o) => same(o, f)) === i);

/** Perubahan filter, kata kunci, sort, atau ukuran halaman selalu kembali ke page 1. */
export const changeQuery = (query, patch) => ({ ...query, ...patch, ...(patch.filters && { filters: dedupe(patch.filters) }), page: patch.page ?? 1 });

/** Properti sama digabung OR, properti berbeda digabung AND. */
export function groupFilters(filters) {
  const groups = new Map();
  for (const f of filters) groups.set(f.key, [...(groups.get(f.key) ?? []), f]);
  return [...groups.values()];
}

export function describeToken(token, properties, labels) {
  const property = properties.find((p) => p.key === token.key);
  const value = property?.type === 'boolean' ? labels.booleans[token.value] : property?.options?.find((o) => o.value === token.value)?.label ?? token.value.replace('..', ' – ');
  const operator = { gte: ' ≥', lte: ' ≤', contains: '', eq: '', between: '' }[token.operator];
  return `${property?.label ?? token.key}:${operator} ${value}`;
}
