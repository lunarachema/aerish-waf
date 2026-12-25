// PreferenceStore (13.4). Aplikasi yang memutuskan storage dan nama kuncinya; modul lain hanya memakai get/set.
const PERSONAL = /^(favorites|recents|table:)/;

/**
 * @param storage  objek mirip Storage milik aplikasi (boleh null bila diblokir)
 * @param keys     peta PreferenceKey → nama kunci lama aplikasi
 * @param scope    penanda pengguna + organisasi; dipakai untuk favorit, riwayat, dan kolom tabel (FR-NAV-12)
 */
export function createPreferenceStore({ storage = null, prefix = 'cx', keys = {}, scope = 'anon' } = {}) {
  const memory = new Map();
  const listeners = new Set();
  const name = (key) => keys[key] ?? (PERSONAL.test(key) ? `${prefix}:${encodeURIComponent(scope)}:${key}` : `${prefix}:${key}`);
  return {
    get(key, fallback) {
      const id = name(key);
      if (memory.has(id)) return memory.get(id);
      try {
        const raw = storage?.getItem(id);
        return raw === null || raw === undefined ? fallback : JSON.parse(raw);
      } catch { return fallback; }
    },
    set(key, value) {
      const id = name(key);
      memory.set(id, value);
      try { storage?.setItem(id, JSON.stringify(value)); } catch { /* storage diblokir: nilai tetap di memori */ }
      listeners.forEach((fn) => fn(key, value));
    },
    subscribe(fn) { listeners.add(fn); return () => listeners.delete(fn); },
    /** Dipanggil saat logout. */
    clearPersonalHistory() { this.set('recents', []); },
  };
}
