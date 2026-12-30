<p align="center"><a href="https://lunarachema.github.io/aerish-waf/"><img src="https://lunarachema.github.io/aerish-waf/img/favicon.svg" width="72" alt="Logo Aerish WAF"></a></p>
<h1 align="center">Aerish WAF</h1>
<p align="center">Penjaga situs web yang dipasang di server Anda sendiri, dengan panel berbahasa Indonesia dan Inggris.</p>
<p align="center"><b><a href="https://lunarachema.github.io/aerish-waf/">Kunjungi situs Aerish WAF →</a></b></p>
<p align="center"><a href="README.en.md">English</a> · <a href="docs/kebutuhan.md">Yang perlu disiapkan</a> · <a href="docs/fitur.md">Semua fitur</a> · <a href="docs/bukti.md">Bukti uji</a> · <a href="docs/perbandingan.md">Perbandingan</a></p>

Aerish WAF berdiri di depan situs Anda, memeriksa setiap permintaan, dan menghentikan serangan seperti injeksi SQL, XSS, dan
pencurian berkas sebelum sampai ke aplikasi. Aplikasi Anda tidak perlu diubah, dan semuanya diatur dari halaman web.

[![Halaman Ringkasan dengan data contoh](https://lunarachema.github.io/aerish-waf/img/ringkasan.webp)](https://lunarachema.github.io/aerish-waf/)

## Pasang

Perlu satu server Linux 64-bit dengan Docker, Compose v2, dan Buildx, RAM 2 GB, disk kosong 10 GB, serta port 80 dan 443
yang belum dipakai. Daftar lengkapnya: [Yang perlu disiapkan](docs/kebutuhan.md). Jalankan sebagai root (`sudo -i`):

```bash
git clone https://github.com/lunarachema/aerish-waf.git /opt/aerish-waf
cd /opt/aerish-waf/deployment/server
./aerish install
```

Perintah terakhir memeriksa server, membuat kunci rahasia, membangun programnya (di uji kami satu sampai dua menit), lalu
menampilkan alamat Console dan kata sandi sekali pakai. Console hanya terbuka dari server itu sendiri. Dari komputer Anda:

```bash
ssh -L 4000:127.0.0.1:4000 pengguna@ALAMAT-SERVER
```

Lalu buka <http://127.0.0.1:4000>, tambahkan situs, dan arahkan DNS-nya. Situs baru mulai dalam mode **Pantau**: serangan dicatat
tanpa diblokir. Ganti ke **Blokir** setelah beberapa hari catatannya terlihat wajar.

Langkah lengkapnya, juga dengan paket jadi: [satu server](deployment/server/README.md) atau [Kubernetes](deployment/kubernetes/README.md).

## Yang bisa dilakukan

| Anda perlu | Yang tersedia |
| --- | --- |
| Menghentikan serangan | Injeksi SQL, XSS, perintah server, path traversal, SSRF, XXE, dan pemindai celah, dengan tiga tingkat ketatnya per situs. Celah baru yang ramai diserang ditutup dengan tambalan virtual |
| Meluruskan salah blokir | Tombol "Ini keliru" di kejadiannya: loloskan satu isian di satu halaman, dengan tanggal berakhir. Setelan siap pakai untuk [WordPress](docs/aplikasi/wordpress.md), [Nextcloud](docs/aplikasi/nextcloud.md), [Laravel](docs/aplikasi/laravel.md), dan [Next.js](docs/aplikasi/nextjs.md) |
| Menahan bot dan penebak sandi | Batas permintaan per halaman, blokir sementara otomatis, pemeriksaan browser, serta aturan negara, VPN, Tor, dan perayap AI |
| Melindungi API | Pemeriksaan dengan berkas OpenAPI, token JWT, batas GraphQL, dan pesan WebSocket |
| Mencegah data pribadi bocor | NIK, kartu kredit, nomor telepon, dan email di jawaban situs: catat, samarkan, atau blokir |
| Menyaring unggahan | Program atau skrip yang menyamar sebagai foto atau PDF. Bukan antivirus |
| Menutup sebagian situs | Login atau daftar alamat IP untuk satu path, misalnya `/admin`, dan sertifikat klien (mTLS) |
| Tetap melayani saat aplikasi bermasalah | Beberapa server tujuan dengan pemeriksaan kesehatan, jawaban dari memori, dan halaman pemeliharaan |
| HTTPS | Let's Encrypt otomatis, juga lewat DNS untuk `*.contoh.id`, atau sertifikat sendiri |
| Bekerja bersama tim | Tiga peran, verifikasi 2 langkah, OIDC, LDAP, persetujuan orang kedua, dan jejak audit |
| Tahu kalau ada masalah | Email, Telegram, Slack, Discord, Teams, webhook, log ke SIEM, serta [Prometheus dan Grafana](docs/pemantauan.md) |
| Cadangan di luar server | Setiap hari, terenkripsi, ke penyimpanan S3 |
| Kubernetes | Ingress controller dengan Gateway API, gRPC, canary, dan beberapa pod sekaligus |

Fungsi tambahan mati sampai Anda menyalakannya. Daftar lengkap dengan letaknya di Console: [Semua fitur](docs/fitur.md).

Selama masa pengembangan semua fitur gratis, tanpa batas jumlah situs dan tanpa kunci lisensi.

## Yang tidak dilakukan

- **Tidak menahan DDoS besar** yang memenuhi jalur internet server. Itu harus ditahan sebelum sampai ke server.
- **Tidak menggantikan perbaikan aplikasi.** WAF mengurangi risiko; celahnya tetap harus ditambal.
- **Satu server, satu titik.** Kalau server WAF mati, situs di belakangnya tidak terjangkau, dan pembaruan membuat jeda beberapa
  detik. Untuk ketersediaan tinggi, jalankan [beberapa pod di Kubernetes](deployment/kubernetes/README.md).
- Jawaban yang dikompres dengan br atau zstd, PDF, dan berkas biner tidak diperiksa untuk data pribadi.
- `./aerish enable whatsapp` belum bisa dipakai di versi community, karena programnya tidak ikut di repo ini.
- **Belum dicoba dengan layanan aslinya:** Slack, Discord, Teams, Active Directory, penyimpanan S3, sertifikat lewat DNS, CrowdSec,
  serta login lewat oauth2-proxy, Authelia, dan Authentik. IPv6 baru dicoba di jaringan tiruan, dan Kubernetes belum di penyedia cloud.

## Seberapa baik

Diuji 30 Desember 2026 pada kode 0.1.0-rc.2, tingkat Standar, mode Blokir:

| Uji | Serangan ditolak | Permintaan lain diloloskan |
| --- | --- | --- |
| Tiga koleksi kami di [`tests/waf`](tests/waf) | 75 dari 75 | 39 dari 39 |
| Tes resmi OWASP CRS, lewat Aerish WAF | 2.845 dari 3.183 | 666 dari 798 (*) |
| Tes yang sama, CRS tanpa perubahan | 3.126 dari 3.183 | 561 dari 798 (*) |
| Permintaan WordPress, Nextcloud, Laravel, dan Next.js, tanpa pengecualian | - | 213 dari 227 |

(*) Permintaan yang tidak boleh memicu satu aturan tertentu. Sebagian berisi serangan jenis lain, jadi tidak semuanya harus lolos.

CRS asli menolak lebih banyak contoh serangan. Aerish WAF sengaja melonggarkan sebagian aturannya supaya permintaan wajar tidak ikut
ditolak; setiap perbedaan tercatat dengan alasannya. Ini uji kami sendiri, bukan jaminan. Rincian, cara mengulangnya, dan hasil
pemasangan serta ketersediaan tinggi ada di [Bukti uji](docs/bukti.md).

## Dokumen

| Untuk | Baca |
| --- | --- |
| Memasang dan merawat | [Satu server](deployment/server/README.md), [Kubernetes](deployment/kubernetes/README.md), [naik versi](docs/naik-versi.md), [pemantauan](docs/pemantauan.md) |
| Mengatasi salah blokir | [Salah blokir](docs/salah-blokir.md) |
| Beralih dari yang lain | [Pindah dari ModSecurity](docs/pindah-dari-modsecurity.md), [perbandingan](docs/perbandingan.md) |
| Membuat skrip atau mengubah kode | [API Console](docs/19-console-api.md), [ARCHITECTURE.md](ARCHITECTURE.md), [CHANGELOG.md](CHANGELOG.md) |

## Dukungan dan layanan terkelola

Aerish WAF bebas Anda pasang dan kelola sendiri. Kalau lebih suka dibantu, tersedia layanan berbayar: bantuan memasang, menyetel,
dan memperbarui, atau kami yang mengelola WAF di server Anda. Buka Issue dengan templat
[Tanya layanan](https://github.com/lunarachema/aerish-waf/issues/new?template=layanan.yml). Issues bisa dibaca semua orang, jadi
jangan tulis nama domain, alamat server, atau kontak pribadi di sana.

## Ikut membantu

Laporan salah blokir dan serangan yang lolos paling berguna. Baca [CONTRIBUTING.md](CONTRIBUTING.md).
Celah keamanan jangan ditulis di Issues, ikuti [SECURITY.md](SECURITY.md).

## Lisensi

Hak cipta © 2026 Lunar Achema. Dirilis dengan [GNU AGPL versi 3](LICENSE) (`AGPL-3.0-only`), tanpa jaminan apa pun. Bebas dipakai,
juga untuk usaha. Kalau Anda mengubah programnya lalu menyediakannya bagi orang lain lewat jaringan, kode perubahannya harus
tersedia bagi mereka.

Mesinnya dibuat dengan [OWASP Coraza](https://coraza.io) dan [OWASP CRS](https://coreruleset.org); proyek ini tidak berafiliasi
dengan OWASP. Komponen pihak lain: [THIRD_PARTY.md](THIRD_PARTY.md).
