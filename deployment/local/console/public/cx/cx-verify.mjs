// Dijalankan di repo target: node <folder-salinan>/cx-verify.mjs
// Gagal bila ada berkas salinan yang berubah, hilang, atau ditambah di luar proses sync.
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const lock = JSON.parse(readFileSync(join(root, 'cx.lock.json'), 'utf8'));
const problems = [];
for (const [file, hash] of Object.entries(lock.files)) {
  const path = join(root, file);
  if (!existsSync(path)) problems.push(`${file}: hilang`);
  else if (createHash('sha256').update(readFileSync(path)).digest('hex') !== hash) problems.push(`${file}: diubah manual`);
}
const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [relative(root, join(dir, e.name)).split(sep).join('/')]));
for (const file of walk(root)) if (!(file in lock.files) && file !== 'cx.lock.json' && !file.endsWith('.DS_Store')) problems.push(`${file}: bukan bagian dari base theme`);
if (problems.length) {
  console.error(`base theme v${lock.version} tidak utuh. Ubah di paket sumber lalu jalankan sync.\n  ${problems.join('\n  ')}`);
  process.exit(1);
}
console.log(`base theme v${lock.version} utuh, ${Object.keys(lock.files).length} berkas`);
