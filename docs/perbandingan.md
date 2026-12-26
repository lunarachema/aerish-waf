# Aerish WAF dan WAF gratis lain

Diperiksa 24 Desember 2026 dari situs, dokumentasi, dan repo resmi tiap proyek. Yang dibandingkan adalah versi
**gratisnya**. "Tidak ditemukan" berarti halaman resmi yang kami baca tidak menjelaskannya, bukan berarti tidak ada.
Kami pembuat Aerish WAF, jadi periksa lagi hal yang penting bagi Anda. Ada yang keliru atau sudah berubah? Tulis di Issues.

## Ringkasnya

- **Aerish WAF:** panel Indonesia, tanpa batas situs, pemeriksaan NIK, dan fitur tim. Semua gratis selama masa pengembangan. Baru dibuka untuk umum.
- **SafeLine Personal:** paling banyak bintangnya di antara lima ini, dengan mesin semantik buatan sendiri. Gratis sampai 10 aplikasi, tidak untuk ARM.
- **BunkerWeb:** sangat lengkap dan berbasis NGINX, tetapi butuh server lebih besar.
- **open-appsec:** deteksi dengan machine learning, dipasang di NGINX, Kong, atau Envoy yang sudah ada.
- **CrowdSec:** menempel ke web server yang sudah ada dan berbagi daftar penyerang antar pengguna.

## Tabel

### Proyek

| | Aerish WAF | SafeLine Personal | BunkerWeb | open-appsec Community | CrowdSec |
| --- | --- | --- | --- | --- | --- |
| Lisensi | AGPL-3.0 | GPL-3.0. Kode mesin deteksinya tidak ditemukan di repo | AGPL-3.0, fitur PRO terpisah | Apache-2.0 | MIT |
| Bintang GitHub | Baru dibuka | 23.712 | 11.442 | 1.782 | 16.305 |
| Rilis terakhir | Belum ada, kodenya versi 0.1.0-rc.1 | 9.4.7, 23 Nov 2026 | 1.6.20, 10 Des 2026 | 1.1.38, 7 Des 2026 | 1.8.3, 7 Des 2026 |
| Edisi berbayar | Belum ada, semua masih gratis | Lite 10 dolar, Pro 100 dolar per bulan | PRO, menurut jumlah layanan | Check Point WAF | Console Premium, per mesin |

### Perlindungan

| | Aerish WAF | SafeLine Personal | BunkerWeb | open-appsec Community | CrowdSec |
| --- | --- | --- | --- | --- | --- |
| Cara mendeteksi | OWASP CRS, libinjection, aturan sendiri | Analisis semantik | ModSecurity dan OWASP CRS | Machine learning, dua model | Aturan sendiri, OWASP CRS bisa ditambahkan |
| Memantau dulu tanpa memblokir | Ya, bawaan untuk situs baru | Tidak ditemukan | Ya | Ya | Ya |
| Batas permintaan | Ya | Ya | Ya | Satu aturan | Ya |
| Pemeriksaan browser atau bot | Ya | Ada, edisinya tidak disebut | Ya | Berbayar | Ya |
| Blokir negara | Ya, IPv4 dan IPv6 | Berbayar (Lite) | Ya | Lewat aturan pengecualian di panel SaaS | Ya, lewat aturan yang ditulis sendiri |
| Pembatasan dengan OpenAPI | Ya, sampai parameter dan isi JSON | Tidak ditemukan | Berbayar (PRO) | Berbayar | Ya, sampai parameter dan isi |
| Data pribadi di jawaban situs | NIK, kartu, telepon, email | Tidak ditemukan | Tidak ditemukan | Pola regex buatan sendiri | Tidak ditemukan |

### Pemasangan

| | Aerish WAF | SafeLine Personal | BunkerWeb | open-appsec Community | CrowdSec |
| --- | --- | --- | --- | --- | --- |
| Bentuk | Reverse proxy | Reverse proxy | Reverse proxy | Tambahan untuk NGINX, Envoy, Kong, dan lainnya | Mesin terpisah dan penghubung di web server |
| Kebutuhan server | RAM 2 GB, disk 10 GB | 1 CPU, RAM 1 GB, disk 5 GB | Disarankan minimal 2 vCPU, RAM 8 GB | Tidak ditemukan | 1 CPU, RAM bebas 100 MB, disk 1 GB, di luar web server |
| Batas jumlah situs | Tidak ada | 10 aplikasi | Tidak ditemukan | Tidak ditemukan | Tidak ditemukan |
| Server ARM64 | Ya, sudah diuji | Perlu lisensi Pro | Ya | Tidak ditemukan. Image terbarunya hanya amd64 | Ya |
| Server x86_64 | Ya, sudah diuji | Ya | Ya | Ya | Ya |
| Kubernetes | Ya, image dibangun sendiri | Plugin untuk Ingress-NGINX | Ya | Ya | Ya |
| Beberapa server tujuan | Ya | Berbayar (Pro) | Berbayar (PRO) | Diatur di web server | Diatur di web server |

### Panel dan tim

| | Aerish WAF | SafeLine Personal | BunkerWeb | open-appsec Community | CrowdSec |
| --- | --- | --- | --- | --- | --- |
| Panel web | Di server sendiri | Di server sendiri | Di server sendiri | Layanan SaaS, atau berkas konfigurasi | Layanan CrowdSec, gratis 500 peringatan per bulan |
| Bahasa panel | Indonesia dan Inggris | Tidak ditemukan | 17 bahasa, belum ada Indonesia | Tidak ditemukan | Tidak ditemukan |
| Verifikasi 2 langkah | Ya | Ya | Ya | Berbayar | Tidak ditemukan |
| Masuk dengan OIDC atau LDAP | Ya | Tidak ditemukan | Berbayar (PRO) | Tidak ditemukan | Tidak ditemukan |
| Metrik Prometheus | Ya | Tidak ditemukan | Berbayar (PRO) | Beta, perlu panel SaaS | Ya |

## Kapan sebaiknya memilih yang mana

- **Aerish WAF:** tim bekerja dalam bahasa Indonesia, situsnya banyak, perlu menyamarkan NIK, atau perlu OIDC dan LDAP yang saat ini gratis.
- **SafeLine:** mau produk yang sudah banyak dipakai, servernya kecil, dan situsnya tidak lebih dari 10.
- **BunkerWeb:** perlu pilihan pengaturan yang sangat lengkap, dan servernya cukup besar.
- **open-appsec:** sudah memakai NGINX, Kong, atau Envoy, dan mau deteksi yang belajar dari lalu lintas situs sendiri.
- **CrowdSec:** tidak mau mengganti web server, dan mau memakai daftar penyerang yang dikumpulkan bersama.
- **Perlu menahan DDoS besar:** tidak satu pun dari semua ini. Pakai layanan di depan server, misalnya Cloudflare.
  Aerish WAF bisa dipasang di belakangnya.

## Kekurangan Aerish WAF sekarang

- Baru dibuka 25 Desember 2026, jadi belum ada komunitas dan pengalaman pemakai lain.
- Pemasangan sudah diuji di server bersih: Ubuntu 22.04, 24.04, dan 26.04, Debian 12 dan 13, dan Rocky Linux 9 (x86_64), serta Ubuntu 24.04 (ARM64). Distribusi lain belum dicoba.
- Aturan OWASP CRS-nya versi 4.25.3 LTS, bukan yang terbaru (4.32.0). Jalur LTS dipilih karena mendapat perbaikan keamanan lebih lama.
- Kubernetes sudah diuji di k3s ARM64 dan di cluster kind x86_64 empat node. Cluster dari penyedia cloud belum dicoba, dan belum ada image siap pakai.
- Kunjungan lewat IPv6 mati sampai dinyalakan, perlu Docker 27, dan baru diuji di jaringan tiruan.
- Slack, Discord, dan Teams belum diuji dengan layanan aslinya. Telegram sudah.
- Satu server, satu titik. Kalau server WAF mati, situs di belakangnya tidak terjangkau.

## Bukan pembanding langsung

[Coraza](https://github.com/corazawaf/coraza) dan [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) adalah
mesin, dan [OWASP CRS](https://github.com/coreruleset/coreruleset) adalah kumpulan aturan. Aerish WAF dibangun di atas
Coraza dan CRS, lalu menambahkan panel, pengaturan per situs, catatan, dan pemasangan. Kalau Anda sudah terbiasa mengatur
NGINX lewat berkas dan tidak perlu panel, ModSecurity dengan CRS langsung di NGINX bisa cukup.

## Belum dibandingkan

Kami **tidak** mengadu tingkat deteksi produk-produk ini. Angka uji di [README](../README.md) hanya untuk Aerish WAF.
SafeLine menerbitkan hasil uji sendiri di repo mereka, dengan contoh yang berbeda, jadi angkanya tidak bisa disandingkan.

## Sumber

Semuanya dicek 24 Desember 2026. Bintang dan rilis terakhir diambil dari API GitHub.

- SafeLine: [harga dan edisi](https://waf.chaitin.com/price), [pemasangan](https://docs.waf.chaitin.com/en/GetStarted/Deploy), [tanya jawab](https://docs.waf.chaitin.com/en/faq/home), [repo dan lisensi](https://github.com/chaitin/SafeLine)
- BunkerWeb: [fitur, termasuk tanda PRO](https://docs.bunkerweb.io/1.6.20/features/), [kebutuhan server](https://docs.bunkerweb.io/1.6.20/quickstart-guide/), [pemasangan](https://docs.bunkerweb.io/1.6.20/integrations/), [panel](https://docs.bunkerweb.io/1.6.20/web-ui/), [repo dan lisensi](https://github.com/bunkerity/bunkerweb)
- open-appsec: [ringkasan edisi](https://docs.openappsec.io/what-is-open-appsec), [batas permintaan](https://docs.openappsec.io/additional-security-engines/rate-limit), [anti-bot](https://docs.openappsec.io/additional-security-engines/anti-bot), [OpenAPI](https://docs.openappsec.io/additional-security-engines/api-schema-enforcement), [data pribadi](https://docs.openappsec.io/additional-security-engines/data-loss-prevention-dlp-rules), [catatan rilis](https://docs.openappsec.io/release-notes), [verifikasi 2 langkah](https://docs.openappsec.io/setup-instructions/setup-multi-factor-authentication), [Prometheus](https://docs.openappsec.io/prometheus), [repo dan lisensi](https://github.com/openappsec/openappsec)
- CrowdSec: [WAF](https://docs.crowdsec.net/docs/appsec/intro/), [OWASP CRS](https://docs.crowdsec.net/docs/appsec/crs/intro/), [pemeriksaan bot](https://docs.crowdsec.net/docs/appsec/bot_detection/intro/), [batas permintaan](https://docs.crowdsec.net/docs/appsec/rate_limiting/), [OpenAPI](https://docs.crowdsec.net/docs/appsec/api_validation/), [blokir negara](https://docs.crowdsec.net/docs/appsec/rules_examples/), [Prometheus](https://docs.crowdsec.net/docs/observability/prometheus/), [kebutuhan server](https://docs.crowdsec.net/u/getting_started/intro), [batas Console gratis](https://docs.crowdsec.net/u/console/premium_upgrade/features_overview/), [repo dan lisensi](https://github.com/crowdsecurity/crowdsec)

Nama dan merek di atas milik pemiliknya masing-masing.
