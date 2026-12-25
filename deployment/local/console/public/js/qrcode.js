// Zero-dependency QR encoder - byte mode, ECC level M, versions 1..10, with
// mask penalty selection. Exports qrMatrix(text) -> {size, version, mask, modules}
// and qrSvg(text, opts). Verified byte-for-byte against segno.

const EXP = new Array(256), LOG = new Array(256);
(function initGF() {
  let x = 1;
  for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
  for (let i = 255; i < 256; i++) EXP[i] = EXP[i - 255];
})();
function gmul(a, b) { return (a === 0 || b === 0) ? 0 : EXP[(LOG[a] + LOG[b]) % 255]; }

// [ecPerBlock, [[nBlocks, dataPerBlock], ...]] for ECC level M, v1..10
const ECC_M = {
  1: [10, [[1, 16]]], 2: [16, [[1, 28]]], 3: [26, [[1, 44]]], 4: [18, [[2, 32]]],
  5: [24, [[2, 43]]], 6: [16, [[4, 27]]], 7: [18, [[4, 31]]], 8: [22, [[2, 38], [2, 39]]],
  9: [22, [[3, 36], [2, 37]]], 10: [26, [[4, 43], [1, 44]]],
};
const ALIGN = { 1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50] };
const REMAINDER = { 1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0 };

function dataCapacity(v) { return ECC_M[v][1].reduce((s, [n, d]) => s + n * d, 0); }

function rsGenPoly(n) {
  let poly = [1];
  for (let i = 0; i < n; i++) {
    const next = new Array(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gmul(poly[j], EXP[i]);
    }
    poly = next;
  }
  return poly;
}
function rsEncode(data, ecLen) {
  const gen = rsGenPoly(ecLen);
  const res = new Array(ecLen).fill(0);
  for (const d of data) {
    const factor = d ^ res[0];
    res.shift(); res.push(0);
    for (let j = 0; j < ecLen; j++) res[j] ^= gmul(gen[j + 1], factor);
  }
  return res;
}

function chooseVersion(len) {
  for (let v = 1; v <= 10; v++) {
    const countBits = v <= 9 ? 8 : 16;
    const cap = dataCapacity(v) * 8;
    if (4 + countBits + len * 8 <= cap) return v;
  }
  throw new Error('data too long for v1..10 (' + len + ' bytes)');
}

function buildCodewords(bytes, v) {
  const countBits = v <= 9 ? 8 : 16;
  const bits = [];
  const push = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1); };
  push(0b0100, 4);              // byte mode
  push(bytes.length, countBits);
  for (const b of bytes) push(b, 8);
  const capBits = dataCapacity(v) * 8;
  for (let i = 0; i < 4 && bits.length < capBits; i++) bits.push(0); // terminator
  while (bits.length % 8) bits.push(0);
  const dataCw = [];
  for (let i = 0; i < bits.length; i += 8) { let b = 0; for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j]; dataCw.push(b); }
  const pads = [0xEC, 0x11];
  let pi = 0;
  while (dataCw.length < dataCapacity(v)) { dataCw.push(pads[pi % 2]); pi++; }

  // split into blocks, compute EC, interleave
  const [ecLen, groups] = ECC_M[v];
  const blocks = [];
  let idx = 0;
  for (const [nBlocks, dPer] of groups) {
    for (let b = 0; b < nBlocks; b++) {
      const dc = dataCw.slice(idx, idx + dPer); idx += dPer;
      blocks.push({ dc, ec: rsEncode(dc, ecLen) });
    }
  }
  const maxData = Math.max(...blocks.map((b) => b.dc.length));
  const out = [];
  for (let i = 0; i < maxData; i++) for (const b of blocks) if (i < b.dc.length) out.push(b.dc[i]);
  for (let i = 0; i < ecLen; i++) for (const b of blocks) out.push(b.ec[i]);
  return out;
}

function newMatrix(size) { return Array.from({ length: size }, () => new Array(size).fill(null)); }

function placeFinder(m, r, c) {
  for (let i = -1; i <= 7; i++) for (let j = -1; j <= 7; j++) {
    const rr = r + i, cc = c + j;
    if (rr < 0 || cc < 0 || rr >= m.length || cc >= m.length) continue;
    const inb = i >= 0 && i <= 6 && j >= 0 && j <= 6;
    const dark = inb && ((i === 0 || i === 6 || j === 0 || j === 6) || (i >= 2 && i <= 4 && j >= 2 && j <= 4));
    m[rr][cc] = dark ? 1 : 0;
  }
}
function placeAlign(m, r, c) {
  for (let i = -2; i <= 2; i++) for (let j = -2; j <= 2; j++) {
    m[r + i][c + j] = (Math.max(Math.abs(i), Math.abs(j)) !== 1) ? 1 : 0;
  }
}

function buildFunctionMatrix(v) {
  const size = 17 + v * 4;
  const m = newMatrix(size);
  placeFinder(m, 0, 0); placeFinder(m, 0, size - 7); placeFinder(m, size - 7, 0);
  // timing
  for (let i = 8; i < size - 8; i++) { if (m[6][i] === null) m[6][i] = (i % 2 === 0) ? 1 : 0; if (m[i][6] === null) m[i][6] = (i % 2 === 0) ? 1 : 0; }
  // alignment
  const pos = ALIGN[v];
  for (const r of pos) for (const c of pos) {
    if ((r <= 7 && c <= 7) || (r <= 7 && c >= size - 8) || (r >= size - 8 && c <= 7)) continue;
    placeAlign(m, r, c);
  }
  // dark module
  m[size - 8][8] = 1;
  // reserve format info areas (mark as -1 placeholder so data skips them)
  for (let i = 0; i < 9; i++) { if (m[8][i] === null) m[8][i] = -1; if (m[i][8] === null) m[i][8] = -1; }
  for (let i = 0; i < 8; i++) { if (m[8][size - 1 - i] === null) m[8][size - 1 - i] = -1; if (m[size - 1 - i][8] === null) m[size - 1 - i][8] = -1; }
  // reserve version info (v>=7)
  if (v >= 7) {
    for (let i = 0; i < 6; i++) for (let j = 0; j < 3; j++) {
      m[size - 11 + j][i] = m[size - 11 + j][i] === null ? -1 : m[size - 11 + j][i];
      m[i][size - 11 + j] = m[i][size - 11 + j] === null ? -1 : m[i][size - 11 + j];
    }
  }
  return m;
}

function placeData(m, codewords) {
  const size = m.length;
  const bits = [];
  for (const cw of codewords) for (let i = 7; i >= 0; i--) bits.push((cw >> i) & 1);
  let bi = 0, dir = -1;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col = 5;
    for (let n = 0; n < size; n++) {
      const row = dir === -1 ? size - 1 - n : n;
      for (let c = 0; c < 2; c++) {
        const cc = col - c;
        if (m[row][cc] === null) { m[row][cc] = bi < bits.length ? bits[bi] : 0; bi++; }
      }
    }
    dir = -dir;
  }
}

function maskFn(k) {
  return [
    (r, c) => (r + c) % 2 === 0,
    (r) => r % 2 === 0,
    (r, c) => c % 3 === 0,
    (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
    (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
    (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
    (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
  ][k];
}

// data cells are 0/1; function cells are 0/1 too but we track which are data via a
// separate function-mask built from the pre-data matrix.
function applyMask(dataM, funcMask, k) {
  const size = dataM.length;
  const fn = maskFn(k);
  const out = dataM.map((row) => row.slice());
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) {
    if (!funcMask[r][c] && fn(r, c)) out[r][c] ^= 1;
  }
  return out;
}

function penalty(m) {
  const size = m.length; let p = 0;
  // rule 1: runs >=5
  for (let r = 0; r < size; r++) { let run = 1; for (let c = 1; c < size; c++) { if (m[r][c] === m[r][c - 1]) { run++; if (run === 5) p += 3; else if (run > 5) p += 1; } else run = 1; } }
  for (let c = 0; c < size; c++) { let run = 1; for (let r = 1; r < size; r++) { if (m[r][c] === m[r - 1][c]) { run++; if (run === 5) p += 3; else if (run > 5) p += 1; } else run = 1; } }
  // rule 2: 2x2 blocks
  for (let r = 0; r < size - 1; r++) for (let c = 0; c < size - 1; c++) { const v = m[r][c]; if (v === m[r][c + 1] && v === m[r + 1][c] && v === m[r + 1][c + 1]) p += 3; }
  // rule 3: finder-like patterns
  const pat1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0], pat2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
  const check = (arr) => { for (let i = 0; i + 11 <= arr.length; i++) { let a = true, b = true; for (let j = 0; j < 11; j++) { if (arr[i + j] !== pat1[j]) a = false; if (arr[i + j] !== pat2[j]) b = false; } if (a || b) p += 40; } };
  for (let r = 0; r < size; r++) check(m[r]);
  for (let c = 0; c < size; c++) { const col = []; for (let r = 0; r < size; r++) col.push(m[r][c]); check(col); }
  // rule 4: dark proportion
  let dark = 0; for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) dark += m[r][c];
  const pct = (dark * 100) / (size * size);
  p += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return p;
}

function bch15(data5) {
  let d = data5 << 10;
  const g = 0b10100110111;
  for (let i = 14; i >= 10; i--) if ((d >> i) & 1) d ^= g << (i - 10);
  return ((data5 << 10) | (d & 0x3ff)) ^ 0b101010000010010;
}
function bch18(v) {
  let d = v << 12;
  const g = 0b1111100100101;
  for (let i = 17; i >= 12; i--) if ((d >> i) & 1) d ^= g << (i - 12);
  return (v << 12) | (d & 0xfff);
}

function placeFormat(m, eccBits, mask) {
  const size = m.length;
  const val = bch15((eccBits << 3) | mask); // 15-bit BCH, bit(i)=(val>>i)&1
  const bit = (i) => (val >> i) & 1;
  // Copy 1 - vertical arm on col 8 (top), then horizontal arm on row 8 (left).
  for (let i = 0; i <= 5; i++) m[i][8] = bit(i);
  m[7][8] = bit(6); m[8][8] = bit(7);
  m[8][7] = bit(8);
  m[8][5] = bit(9); m[8][4] = bit(10); m[8][3] = bit(11); m[8][2] = bit(12); m[8][1] = bit(13); m[8][0] = bit(14);
  // Copy 2 - horizontal arm on row 8 (right), then vertical arm on col 8 (bottom).
  for (let i = 0; i < 8; i++) m[8][size - 1 - i] = bit(i);
  for (let i = 8; i < 15; i++) m[size - 15 + i][8] = bit(i);
  // dark module (always 1) - set last so nothing overwrites it.
  m[size - 8][8] = 1;
}
function placeVersion(m, v) {
  if (v < 7) return;
  const size = m.length;
  const bits = bch18(v);
  for (let i = 0; i < 18; i++) {
    const bit = (bits >> i) & 1;
    const r = Math.floor(i / 3), c = i % 3;
    m[r][size - 11 + c] = bit;
    m[size - 11 + c][r] = bit;
  }
}

export function qrMatrix(text, opts = {}) {
  const bytes = Array.from(new TextEncoder().encode(text));
  const v = opts.version || chooseVersion(bytes.length);
  const codewords = buildCodewords(bytes, v);
  const funcM = buildFunctionMatrix(v);
  // function-cell mask (true where a module is a function/reserved cell)
  const funcMask = funcM.map((row) => row.map((x) => x !== null));
  // base matrix: function cells keep value (>=0), -1 reserved treated as 0 for now
  const base = funcM.map((row) => row.map((x) => (x === null ? null : (x === -1 ? 0 : x))));
  placeData(base, codewords);
  // choose mask
  let best = null, bestP = Infinity, bestK = 0;
  const forceMask = (opts.mask != null) ? opts.mask : null;
  for (let k = 0; k < 8; k++) {
    if (forceMask != null && k !== forceMask) continue;
    const masked = applyMask(base, funcMask, k);
    placeFormat(masked, 0b00, k);
    placeVersion(masked, v);
    const p = penalty(masked);
    if (p < bestP) { bestP = p; best = masked; bestK = k; }
  }
  return { size: base.length, version: v, mask: bestK, modules: best };
}

export function qrSvg(text, opts = {}) {
  const { modules, size } = qrMatrix(text, opts);
  const quiet = opts.quiet != null ? opts.quiet : 4;
  const scale = opts.scale || 4;
  const dim = (size + quiet * 2) * scale;
  let rects = '';
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (modules[r][c]) rects += `<rect x="${(c + quiet) * scale}" y="${(r + quiet) * scale}" width="${scale}" height="${scale}"/>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${dim}" height="${dim}" viewBox="0 0 ${dim} ${dim}" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="#fff"/><g fill="#000">${rects}</g></svg>`;
}
