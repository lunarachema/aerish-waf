<p align="center"><a href="https://lunarachema.github.io/aerish-waf/"><img src="https://lunarachema.github.io/aerish-waf/img/favicon.svg" width="72" alt="Logo Aerish WAF"></a></p>
<h1 align="center">Aerish WAF</h1>
<p align="center">Penjaga situs web yang dipasang di server Anda sendiri, dengan panel berbahasa Indonesia dan Inggris.</p>
<p align="center"><b><a href="https://lunarachema.github.io/aerish-waf/">Kunjungi situs Aerish WAF →</a></b></p>
<p align="center"><a href="README.en.md">English</a> · <a href="docs/kebutuhan.md">Yang perlu disiapkan</a> · <a href="docs/perbandingan.md">Perbandingan</a> · <a href="deployment/server/README.md">Panduan lengkap</a></p>

[![Halaman Ringkasan dengan data contoh](https://lunarachema.github.io/aerish-waf/img/ringkasan.webp)](https://lunarachema.github.io/aerish-waf/)

Aerish WAF berdiri di depan situs Anda. Setiap permintaan diperiksa dulu: serangan seperti injeksi SQL, XSS,
dan pencurian berkas dihentikan, sisanya diteruskan ke aplikasi. Aplikasi Anda tidak perlu diubah.

Mesinnya dibuat dengan [OWASP Coraza](https://coraza.io) dan [OWASP CRS](https://coreruleset.org), ditambah
deteksi struktur SQL dan skrip (libinjection) serta aturan Aerish sendiri. Proyek ini tidak berafiliasi dengan OWASP.

## Pasang

Perlu satu server Linux 64-bit dengan Docker dan Compose v2, RAM 2 GB, disk kosong 10 GB, serta port 80 dan 443
yang belum dipakai. Daftar lengkapnya, termasuk DNS dan sertifikat, ada di
[Yang perlu disiapkan](docs/kebutuhan.md).

```bash
git clone https://github.com/lunarachema/aerish-waf.git
cd aerish-waf/deployment/server
./aerish install
```

Perintah terakhir memeriksa server, membuat kunci rahasia, membangun program, lalu menampilkan alamat Console dan
kata sandi sekali pakai. Console hanya terbuka dari server itu sendiri. Dari komputer Anda:

```bash
ssh -L 4000:127.0.0.1:4000 pengguna@ALAMAT-SERVER
```

Lalu buka <http://127.0.0.1:4000>, tambahkan situs, dan arahkan DNS-nya. Situs baru mulai dalam mode **Pantau**:
serangan dicatat tanpa diblokir. Ganti ke **Blokir** setelah beberapa hari catatannya terlihat wajar.

## Isinya

| Bagian | Yang bisa dilakukan |
| --- | --- |
| Serangan | Injeksi SQL, XSS, perintah, path traversal, SSRF, XXE, pemindai celah. Tiga tingkat ketatnya per situs |
| Batas dan bot | Batas permintaan per situs dan per halaman, blokir sementara otomatis, pemeriksaan browser (proof of work) |
| Akses | Daftar IP, negara, VPN dan Tor, daftar penyerang publik, sertifikat klien (mTLS) |
| API | Daftar metode, wajib JSON, dan permintaan yang cocok dengan berkas OpenAPI: alamat, metode, parameter, dan isi JSON |
| Data pribadi | NIK, kartu kredit, nomor telepon, dan email di jawaban situs: catat, samarkan, atau blokir |
| Unggahan | Program atau skrip yang menyamar sebagai foto atau PDF dicatat atau ditolak, juga di dalam JSON. Mati sampai dinyalakan per situs. Bukan antivirus |
| HTTPS | Let's Encrypt otomatis atau sertifikat sendiri |
| Beberapa server tujuan | Dibagi bergiliran, dengan pemeriksaan kesehatan |
| Salah blokir | Pengecualian per aturan, halaman, dan parameter, dengan tanggal berakhir |
| Tim | Tiga peran, verifikasi 2 langkah, OIDC, LDAP/AD, persetujuan orang kedua, jejak audit berantai hash |
| Pemberitahuan | Email, Telegram, Slack, Discord, Teams, webhook |
| Kubernetes | Ingress controller dengan Gateway API, gRPC, dan canary. Image dibangun sendiri: [panduan](deployment/kubernetes/README.md) |
| Integrasi | API, metrik Prometheus, penerusan log ke SIEM (syslog, CEF, JSON) |

Selama masa pengembangan semua fitur gratis, tanpa batas jumlah situs dan tanpa kunci lisensi.

![Halaman Kejadian dengan data contoh](https://lunarachema.github.io/aerish-waf/img/kejadian.png)

## Seberapa baik

Diuji 25 Desember 2026 dengan skrip di [`tests/`](tests), tingkat Standar, mode Blokir:

| Uji | Serangan diblokir | Permintaan wajar diloloskan |
| --- | --- | --- |
| `tests/engine/run.sh`, mesin langsung | 26 dari 26 | 17 dari 17 |
| `tests/waf/effectiveness.sh`, pemasangan Docker | 39 dari 39 | 16 dari 16 |
| [Di depan OWASP Juice Shop](docs/uji-juice-shop.md), tiga koleksi lewat internet | 74 dari 74 | 39 dari 39 |

Kolom kata sandi diperiksa jauh lebih longgar dari kolom lain, tetapi kata sandi berupa potongan serangan utuh, seperti
`' OR 1=1--` dan `;--<script>`, tetap ditolak.

Ini uji buatan kami sendiri dengan serangan yang umum, bukan jaminan. WAF mengurangi risiko; celah di aplikasi
tetap harus ditambal.

## Batasnya

- **Bukan penahan DDoS besar.** Banjir lalu lintas yang memenuhi jalur internet server perlu ditahan sebelum sampai ke server.
- **Satu server, satu titik.** Kalau server WAF mati, situs di belakangnya tidak terjangkau. Pembaruan membuat jeda beberapa detik.
- Kunjungan lewat IPv6 mati sampai dinyalakan dengan `./aerish enable ipv6` (perlu Docker 27). Pasang DNS `AAAA` sesudah itu, bukan sebelumnya. Baru diuji di jaringan tiruan.
- Pemasangan sudah diuji di server bersih: Ubuntu 22.04, 24.04, dan 26.04, Debian 12 dan 13, dan Rocky Linux 9 (x86_64), serta Ubuntu 24.04 (ARM64). Distribusi lain belum dicoba.
- Kubernetes sudah diuji di k3s ARM64 dan di cluster kind x86_64 empat node. Cluster dari penyedia cloud belum dicoba.
- Slack, Discord, dan Teams belum diuji dengan layanan aslinya. Telegram sudah.
- Jawaban yang dikompres dengan br atau zstd, PDF, dan berkas biner tidak diperiksa untuk data pribadi.
- `./aerish enable whatsapp` belum bisa dipakai di versi community, karena programnya tidak ikut di repo ini.
- Cara menangani salah blokir: [docs/17](docs/17-waf-false-positive-tuning.md).

## Dukungan dan layanan terkelola

Aerish WAF bebas Anda pasang dan kelola sendiri. Kalau lebih suka dibantu, tersedia layanan berbayar:

- **Dukungan:** bantuan memasang, menyetel salah blokir, memperbarui, dan menangani gangguan.
- **Layanan terkelola:** kami yang memasang, memantau, dan memperbarui WAF di server Anda.

Buka Issue dengan templat [Tanya layanan](https://github.com/lunarachema/aerish-waf/issues/new?template=layanan.yml).
Issues bisa dibaca semua orang, jadi jangan tulis nama domain, alamat server, atau kontak pribadi di sana.

## Ikut membantu

Laporan salah blokir dan serangan yang lolos paling berguna. Baca [CONTRIBUTING.md](CONTRIBUTING.md).
Celah keamanan jangan ditulis di Issues, ikuti [SECURITY.md](SECURITY.md).

## Lisensi

Hak cipta © 2026 Lunar Achema. Dirilis dengan [GNU AGPL versi 3](LICENSE) (`AGPL-3.0-only`), tanpa jaminan apa pun.

Bebas dipakai, juga untuk usaha. Kalau Anda mengubah programnya lalu menyediakannya bagi orang
lain lewat jaringan, kode perubahannya harus tersedia bagi mereka. Komponen pihak lain: [THIRD_PARTY.md](THIRD_PARTY.md).
