// ---------------------------------------------------------------------------
// Small SVG charts drawn at their real width. Same data is always available as a
// table (chart.table()), every column has a tooltip, and columns can be walked with
// the arrow keys. Colours come from the CSS variables, so themes switch live.
// ---------------------------------------------------------------------------
import { fmtNum, h, t } from './ui.js';

const NS = 'http://www.w3.org/2000/svg';
const s = (tag, attrs, ...kids) => {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  el.append(...kids);
  return el;
};
export function niceMax(v) {
  if (v <= 4) return 4;
  const p = 10 ** Math.floor(Math.log10(v));
  return (p >= 100 ? [1, 1.5, 2, 3, 4, 5, 6, 8, 10] : p >= 10 ? [1, 2, 3, 4, 5, 6, 8, 10] : [1, 2, 4, 6, 8, 10]).map((m) => m * p).find((m) => m >= v) || 10 * p;
}
const top = (x, y, w, hgt, r) => { const q = Math.min(r, w / 2, hgt); return `M${x} ${y + hgt}V${y + q}Q${x} ${y} ${x + q} ${y}H${x + w - q}Q${x + w} ${y} ${x + w} ${y + q}V${y + hgt}Z`; };

// columns(el, { series: [{ key, label, color }], points: [{ label, title, ... }], height, name })
export function columns(el, { series, points, height = 220, name, text = 12.5 }) {
  const wrap = h('div.chart', { role: 'group', 'aria-label': name });
  const tip = h('div.chart-tip', { hidden: true });
  el.replaceChildren(wrap);
  const total = (p) => series.reduce((a, x) => a + (p[x.key] || 0), 0);
  const max = niceMax(Math.max(1, ...points.map(total)));

  function showTip(p, x, width) {
    tip.replaceChildren(h('span.muted', p.title), ...series.map((x2) => h('div', h('i', { style: 'background:var(' + x2.color + ')' }), h('b', fmtNum(p[x2.key] || 0)), x2.label)));
    tip.hidden = false;
    const w = tip.offsetWidth;
    tip.style.left = Math.max(0, Math.min(width - w, x - w / 2)) + 'px';
    tip.style.top = '0px';
  }
  function draw() {
    const width = Math.max(260, wrap.clientWidth);
    const L = 8 + fmtNum(max).length * text * 0.62; const B = text * 2; const T = text * 0.65;
    const ih = height - B - T; const iw = width - L;
    const slot = iw / points.length;
    const bw = Math.max(3, Math.min(24, slot * 0.62));
    const svg = s('svg', { viewBox: `0 0 ${width} ${height}`, height, 'aria-hidden': 'false', style: 'font-size:' + text + 'px' });
    for (let i = 0; i <= 4; i += 1) {
      const y = T + ih - (ih * i) / 4;
      svg.append(s('line', { x1: L, x2: width, y1: y, y2: y, class: i ? 'grid-line' : 'base-line' }));
      if (i % 2 === 0) { const tx = s('text', { x: L - 8, y: y + text * 0.33, 'text-anchor': 'end' }); tx.textContent = fmtNum((max * i) / 4); svg.append(tx); }
    }
    const every = Math.ceil(points.length / Math.max(2, Math.floor(iw / (text * 6.2))));
    points.forEach((p, i) => {
      const cx = L + slot * i + slot / 2;
      const g = s('g', { class: 'slot', tabindex: i === 0 ? '0' : '-1', role: 'img', 'aria-label': p.title + ': ' + series.map((x) => x.label + ' ' + fmtNum(p[x.key] || 0)).join(', ') });
      g.append(s('rect', { class: 'hit', x: L + slot * i, y: T, width: slot, height: ih, rx: 4 }));
      let y = T + ih;
      const live = series.filter((x) => p[x.key] > 0);
      live.forEach((x, j) => {
        const hh = Math.max(2, (ih * p[x.key]) / max);
        const gap = j ? 2 : 0;
        y -= hh;
        const d = j === live.length - 1 ? top(cx - bw / 2, y, bw, Math.max(1, hh - gap), 4) : `M${cx - bw / 2} ${y}h${bw}v${Math.max(1, hh - gap)}h${-bw}Z`;
        const path = s('path', { d }); path.style.fill = `var(${x.color})`; g.append(path);
      });
      const on = () => showTip(p, cx, width);
      g.addEventListener('pointerenter', on); g.addEventListener('focus', on);
      g.addEventListener('pointerleave', () => { tip.hidden = true; }); g.addEventListener('blur', () => { tip.hidden = true; });
      g.addEventListener('keydown', (e) => {
        const to = e.key === 'ArrowRight' ? g.nextElementSibling : e.key === 'ArrowLeft' ? g.previousElementSibling : null;
        if (to && to.classList.contains('slot')) { e.preventDefault(); g.setAttribute('tabindex', '-1'); to.setAttribute('tabindex', '0'); to.focus(); }
      });
      svg.append(g);
    });
    const labels = s('g', {});
    points.forEach((p, i) => { if (i % every === 0) { const tx = s('text', { x: L + slot * i + slot / 2, y: height - 6, 'text-anchor': i === 0 && slot < 40 ? 'start' : 'middle' }); tx.textContent = p.label; labels.append(tx); } });
    svg.append(labels);
    wrap.replaceChildren(svg, tip);
  }
  const ro = new ResizeObserver(() => draw());
  ro.observe(wrap);
  draw();
  return {
    legend: () => h('div.chart-legend', series.map((x) => h('span', h('i', { style: 'background:var(' + x.color + ')' }), x.label))),
    table: () => h('div.tbl-wrap', h('table.tbl', h('thead', h('tr', h('th', t('Time')), series.map((x) => h('th.right', x.label)))),
      h('tbody', points.map((p) => h('tr', h('td', p.title), series.map((x) => h('td.right.num', fmtNum(p[x.key] || 0)))))))),
  };
}

// bars([{ name, value, href, tone }]) -> ranked horizontal bars
export function bars(rows, { onclick } = {}) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return h('ul.bars', rows.map((r) => h('li',
    r.href ? h('a.name', { href: r.href, title: r.name }, r.name) : onclick ? h('button.link-btn.name', { type: 'button', style: 'padding:0;text-align:left', onclick: () => onclick(r) }, r.name) : h('span.name', { title: r.name }, r.name),
    h('span.val', fmtNum(r.value)),
    h('span.bar', h('i', { class: r.tone || '', style: 'width:' + Math.max(2, (r.value / max) * 100) + '%' })))));
}
