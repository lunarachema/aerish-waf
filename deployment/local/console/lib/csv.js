'use strict';
// CSV that opens correctly in Excel: UTF-8 mark, quoted cells, and no cell that a
// spreadsheet would run as a formula (visitors choose paths, names and reasons).
const cell = (v) => {
  const s = v === null || v === undefined ? '' : String(v);
  return '"' + (/^[\s]*[=+\-@\t\r]/.test(s) && typeof v !== 'number' ? "'" + s : s).replace(/"/g, '""') + '"';
};
const row = (cells) => cells.map(cell).join(',') + '\r\n';
const BOM = '\ufeff';
module.exports = { BOM, row };
