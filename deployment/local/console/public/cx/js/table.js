/** Aktifkan scroll horizontal hanya saat tabel meluap, supaya header tetap sticky terhadap halaman. */
export function tableOverflow(wrap, { label }) {
  const table = wrap.querySelector('.cx-table');
  const update = () => {
    const over = table.scrollWidth > wrap.clientWidth + 1;
    if (over === (wrap.dataset.overflow === 'x')) return;
    if (over) { wrap.dataset.overflow = 'x'; wrap.tabIndex = 0; wrap.setAttribute('role', 'region'); wrap.setAttribute('aria-label', label); } else { delete wrap.dataset.overflow; for (const a of ['tabindex', 'role', 'aria-label']) wrap.removeAttribute(a); }
  };
  const observer = new ResizeObserver(update);
  observer.observe(wrap);
  observer.observe(table);
  return () => observer.disconnect();
}

/** Request terakhir yang menang (AC-27). run(signal) → data; hasil basi dibuang. */
export function latest() {
  let controller;
  return async (run) => {
    controller?.abort();
    const mine = (controller = new AbortController());
    try {
      const value = await run(mine.signal);
      return mine === controller ? { value } : { stale: true };
    } catch (error) {
      return mine === controller ? { error } : { stale: true };
    }
  };
}
