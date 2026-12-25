'use strict';
// Words that make a password guessable, in English and Indonesian. A password counts
// as common when nothing but digits and signs is left after removing one of these
// words, so "Rahasia123!", "p@ssw0rd" and "Indonesia-2026" are all found.
const WORDS = `
abc abcdef abcd aerish aerishadmin aerishwaf admin administrator adminadmin alhamdulillah allahuakbar anjing asdf asdfgh asdfghjkl asdfqwer
bandung bangsat bank baseball batman bismillah bola bintang bogor buddy cantik changeme charlie chelsea cinta cintaku computer console
dashboard default demo dragon facebook firewall football freedom ganteng garuda ginger google guest hello hunter
iloveyou indonesia indonesiaraya jakarta jakartabarat jakartaselatan jesus jordan juventus kantor katasandi keluarga kesayangan
klinik kucing letmein liverpool login lovely malang manchester manchesterunited master matahari merdeka michael monkey mustang
nusantara operator pancasila pass password passwd pejabat persib persija princess qazwsx qwer qwert qwerty qwertyuiop
rahasia rahasiaku root sandi sayang sayangku secret security sekolah selamat selamatdatang semangat server shadow soccer
starwars sukses sunshine superman support surabaya sysadmin system telkom telkomsel temporary test testing tester trustno
user vmware waf warga website welcome whatever yogyakarta zaq zxcvbn zxcvbnm
`.trim().split(/\s+/);
const COMMON = new Set(WORDS);
const LEET = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', 8: 'b', '@': 'a', $: 's', '!': 'i' };

const onlyLetters = (s) => s.replace(/[^a-z]/g, '');
// "admin123" -> "admin", "p@ssw0rd!" -> "password", "123456789" -> "".
function cores(password) {
  const s = String(password).toLowerCase();
  const trimmed = s.replace(/^[^a-z]+|[^a-z]+$/g, '');
  const plain = (v) => onlyLetters([...v].map((c) => LEET[c] || c).join(''));
  return [onlyLetters(s), plain(trimmed), plain(s)];
}
function isCommonPassword(password) {
  const s = String(password);
  if (new Set(s.toLowerCase()).size < 4) return true; // "aaaaaaaa", "12121212"
  if (/^\d+$/.test(s) && s.length <= 10) return true; // dates, phone numbers, 1234567890
  return cores(s).some((c) => COMMON.has(c) || (c.length % 2 === 0 && c.slice(0, c.length / 2) === c.slice(c.length / 2) && COMMON.has(c.slice(0, c.length / 2))));
}

module.exports = { isCommonPassword };
