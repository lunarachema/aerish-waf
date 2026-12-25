'use strict';
// Counts per combination of a few text values ("hour, action, site, threat, rule, address
// -> 12"). Values are stored once and rows are numbers, so a day fits in little memory and
// can be added up quickly.
class Table {
  constructor(width) {
    this.width = width;
    this.dict = Array.from({ length: width }, () => []);
    this.cols = Array.from({ length: width }, () => []);
    this.n = [];
    this.ids = null; this.index = null; // only while rows are being added
  }
  get size() { return this.n.length; }

  prepare() {
    this.ids = this.dict.map((d) => new Map(d.map((v, i) => [v, i])));
    this.index = new Map();
    for (let r = 0; r < this.n.length; r += 1) this.index.set(this.cols.map((c) => c[r]).join(), r);
  }
  add(values, count) {
    if (!this.index) this.prepare();
    let key = '';
    const row = new Array(this.width);
    for (let i = 0; i < this.width; i += 1) {
      let id = this.ids[i].get(values[i]);
      if (id === undefined) { id = this.dict[i].length; this.dict[i].push(values[i]); this.ids[i].set(values[i], id); }
      row[i] = id; key += (i ? ',' : '') + id;
    }
    const r = this.index.get(key);
    if (r !== undefined) { this.n[r] += count; return; }
    this.index.set(key, this.n.length);
    for (let i = 0; i < this.width; i += 1) this.cols[i].push(row[i]);
    this.n.push(count);
  }
  // Keep at most `max` rows: the smallest ones lose the value in column `col` ("" = the
  // others together). Totals stay exact, and whoever sends much stays visible by name.
  shrink(col, max) {
    const most = this.n.reduce((a, b) => (b > a ? b : a), 0);
    for (let limit = 1; this.size > max && limit <= 2 * most; limit *= 2) this.merge(col, limit);
    return this;
  }
  // Rows with at most `limit` lose the value in column `col`.
  merge(col, limit) {
    const { dict, cols, n } = this;
    Object.assign(this, new Table(this.width));
    for (let r = 0; r < n.length; r += 1) this.add(cols.map((c, i) => (i === col && n[r] <= limit ? '' : dict[i][c[r]])), n[r]);
    return this;
  }
  finish() { this.ids = null; this.index = null; return this; }
  toJSON() { return { dict: this.dict, cols: this.cols, n: this.n }; }
  static from(o, width) {
    const t = new Table(width);
    if (!o || !Array.isArray(o.n) || o.dict.length !== width || o.cols.some((c) => c.length !== o.n.length)) throw new Error('unexpected table');
    t.dict = o.dict; t.cols = o.cols; t.n = o.n;
    return t;
  }
}
module.exports = { Table };
