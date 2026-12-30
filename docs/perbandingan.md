# Aerish WAF dan WAF lain

[English](en/comparison.md)

Diperiksa 30 Desember 2026 dari dokumentasi, daftar harga, dan repo resmi tiap proyek. "Tidak ditemukan" berarti halaman resmi yang
kami baca tidak menjelaskannya, bukan berarti tidak ada. Kami pembuat Aerish WAF, jadi periksa lagi hal yang penting bagi Anda. Ada yang
keliru atau sudah berubah? Tulis di [Issues](https://github.com/lunarachema/aerish-waf/issues).

## Ringkasnya

- **Aerish WAF:** panel Indonesia dan Inggris, tanpa batas situs, pemeriksaan NIK, API, dan fitur tim. Semua gratis selama masa pengembangan. Baru dibuka untuk umum.
- **SafeLine Personal:** paling banyak bintangnya di sini, dengan mesin semantik buatan sendiri. Gratis sampai 10 aplikasi, tidak untuk ARM.
- **BunkerWeb:** sangat lengkap dan berbasis NGINX, aturan CRS-nya lebih baru, tetapi butuh server lebih besar.
- **open-appsec:** deteksi dengan machine learning, dipasang di NGINX, Kong, atau Envoy yang sudah ada.
- **CrowdSec:** menempel ke web server yang sudah ada dan berbagi daftar penyerang antar pengguna.
- **ModSecurity atau Coraza dengan OWASP CRS:** tanpa panel, semuanya lewat berkas. Aturan CRS-nya utuh dan lebih baru, jadi lebih banyak contoh serangan CRS yang ditolak, dan lebih banyak salah blokir yang harus Anda urus sendiri.
- **Cloudflare:** satu-satunya di sini yang menahan DDoS besar. **F5 WAF for NGINX:** produk berlangganan dengan dukungan pabrik.

## WAF gratis dengan panel

Yang dibandingkan adalah versi **gratisnya**.

| | Aerish WAF | SafeLine Personal | BunkerWeb | open-appsec Community | CrowdSec |
| --- | --- | --- | --- | --- | --- |
| Lisensi | AGPL-3.0 | GPL-3.0. Kode mesin deteksinya tidak ditemukan di repo | AGPL-3.0, fitur PRO terpisah | Apache-2.0 | MIT |
| Bintang GitHub | Baru dibuka | 23.758 | 11.556 | 1.788 | 16.412 |
| Rilis terakhir | Kode 0.1.0-rc.2, versi percobaan | 9.4.7, 23 Nov 2026. Versi beta 9.5.0, 28 Des 2026 | 1.6.20, 10 Des 2026 | 1.1.38, 7 Des 2026 | 1.8.3, 7 Des 2026 |
| Edisi berbayar | Belum ada, semua masih gratis | Lite 10 dolar, Pro 100 dolar per bulan, dan lebih tinggi | PRO, mulai 49 euro per bulan | Check Point WAF | Console Premium |
| **Perlindungan** | | | | | |
| Cara mendeteksi | OWASP CRS 4.25.3, libinjection, aturan sendiri | Analisis semantik | ModSecurity dan OWASP CRS 4.30.0 | Machine learning, dua model | Aturan sendiri, OWASP CRS bisa ditambahkan |
| Memantau dulu tanpa memblokir | Ya, bawaan untuk situs baru | Ya, mode Audit | Ya | Ya | Ya |
| Batas permintaan | Ya | Ya | Ya | Satu aturan | Ya |
| Pemeriksaan browser atau bot | Ya | Ya | Ya | Berbayar | Ya |
| Blokir negara | Ya | Berbayar (Lite) | Ya | Lewat aturan pengecualian | Ya, lewat aturan yang ditulis sendiri |
| Pemeriksaan dengan OpenAPI | Ya, sampai parameter dan isi JSON | Tidak ditemukan | Berbayar (PRO) | Berbayar | Ya, sampai parameter dan isi |
| Data pribadi di jawaban situs | NIK, kartu, telepon, email | Tidak ditemukan | Tidak ditemukan | Pola regex buatan sendiri | Tidak ditemukan |
| **Pemasangan** | | | | | |
| Bentuk | Reverse proxy | Reverse proxy | Reverse proxy | Tambahan untuk NGINX, Envoy, Kong, dan lainnya | Mesin terpisah dan penghubung di web server |
| Kebutuhan server | RAM 2 GB, disk 10 GB | 1 CPU, RAM 1 GB, disk 5 GB | Disarankan minimal 2 vCPU dan RAM 8 GB | Tidak ditemukan | 1 CPU, RAM bebas 100 MB, disk 1 GB, di luar web server |
| Batas jumlah situs | Tidak ada | 10 aplikasi | Tidak ditemukan | Tidak ditemukan | Tidak ditemukan |
| Server ARM64 | Ya, sudah diuji | Perlu lisensi Pro | Ya | Image terbarunya hanya amd64 | Ya |
| Kubernetes | Ya, juga Gateway API | Plugin untuk Ingress-NGINX | Ya, juga Gateway API | Ya | Ya |
| Beberapa server tujuan | Ya | Berbayar (Pro) | Berbayar (PRO) | Diatur di web server | Diatur di web server |
| **Panel dan tim** | | | | | |
| Panel web | Di server sendiri | Di server sendiri | Di server sendiri | Layanan SaaS, atau berkas konfigurasi | Layanan CrowdSec: gratis untuk satu pengguna dan 500 peringatan per bulan |
| Bahasa panel | Indonesia dan Inggris | Tidak ditemukan | 20 bahasa. Indonesia diterjemahkan orang, 13 lainnya oleh mesin | Tidak ditemukan | Tidak ditemukan |
| Verifikasi 2 langkah | Ya | Ya | Ya | Berbayar | Tidak ditemukan |
| Masuk ke panel dengan OIDC atau LDAP | Ya | Berbayar (Business, masih beta) | Tidak ditemukan | Tidak ditemukan | Tidak ditemukan |
| Login di depan situs | Ya: nama dan kata sandi, atau layanan login Anda (belum dicoba dengan layanan aslinya) | Ya, juga OIDC. LDAP berbayar (Pro) | Ya: nama dan kata sandi. OIDC dan LDAP berbayar (PRO) | Tidak ditemukan | Tidak ditemukan |
| Metrik Prometheus | Ya | Tidak ditemukan | Berbayar (PRO) | Ya, masih beta | Ya |

## Mesin tanpa panel, layanan cloud, dan produk berlangganan

| | ModSecurity + OWASP CRS | Coraza + CRS di Caddy | Cloudflare (Free) | F5 WAF for NGINX (dulu NGINX App Protect) |
| --- | --- | --- | --- | --- |
| Bentuk | Modul NGINX atau Apache | Modul Caddy, Caddy dibangun sendiri dengan `xcaddy` | Layanan di depan server, lalu lintas lewat jaringan Cloudflare | Modul NGINX, Docker, atau Kubernetes |
| Lisensi atau harga | Apache-2.0 | Apache-2.0 | 0 dolar. Pro 20 dolar per bulan kalau bayar tahunan | Perlu langganan F5 WAF for NGINX |
| Rilis terakhir | 3.0.19 dan 2.9.17, 21 Des 2026. CRS 4.32.0, 22 Des 2026 | coraza-caddy 2.7.1, 19 Des 2026. Coraza 3.9.0, 21 Des 2026 | - | 5.16.4, 9 Des 2026 |
| Bintang GitHub | 9.935, CRS 3.433 | 723, Coraza 4.157 | - | - |
| Aturan serangan | OWASP CRS lengkap | OWASP CRS, sudah di dalam program | Free Managed Ruleset. Aturan lengkap dan OWASP mulai Pro | Signature F5 yang diperbarui terpisah |
| Panel dan catatan yang mudah dibaca | Tidak ada, berkas dan log | Tidak ada, berkas dan log | Ya | Kebijakan berupa berkas JSON |
| Memantau dulu | Ya, `DetectionOnly` | Ya, `DetectionOnly` | Tindakan Log hanya di Enterprise | Ya, mode transparent |
| Batas permintaan | Diatur di web server | Modul Caddy lain | Satu aturan, dihitung per 10 detik | Diatur di NGINX |
| Blokir negara | Ya, dengan database MaxMind | Plugin tambahan | Ya, dalam lima aturan sendiri | Ya |
| Pemeriksaan dengan OpenAPI | Tidak ditemukan | Tidak ditemukan | Ya, isi sampai 1 KiB | Ya |
| Data pribadi di jawaban | Tidak ditemukan | Tidak ditemukan | Hanya Enterprise | Ya: kartu, SSN Amerika, pola sendiri. Disamarkan atau diblokir |
| DDoS besar | Tidak | Tidak | **Ya, tanpa batas volume, di semua paket** | Tidak ditemukan |

Aerish WAF sendiri dibangun di atas Coraza dan CRS, lalu menambahkan panel, pengaturan per situs, catatan, dan pemasangan.

## Kapan sebaiknya memilih yang mana

- **Aerish WAF:** tim bekerja dalam bahasa Indonesia, situsnya banyak, perlu menyamarkan NIK, atau perlu OIDC dan LDAP yang saat ini gratis.
- **SafeLine:** mau produk yang sudah banyak dipakai, servernya kecil, dan situsnya tidak lebih dari 10.
- **BunkerWeb:** perlu pilihan pengaturan yang sangat lengkap atau panel dalam bahasa lain, dan servernya cukup besar. Panelnya juga ada dalam bahasa Indonesia.
- **open-appsec:** sudah memakai NGINX, Kong, atau Envoy, dan mau deteksi yang belajar dari lalu lintas situs sendiri.
- **CrowdSec:** tidak mau mengganti web server, dan mau memakai daftar penyerang yang dikumpulkan bersama. Bisa juga dipakai bersama
  Aerish WAF: [penghubungnya](../deployment/integrations/crowdsec/README.md) ada di repo ini.
- **ModSecurity atau Coraza langsung:** Anda terbiasa mengatur web server lewat berkas dan tidak perlu panel. Mau panel? Lihat
  [Pindah dari ModSecurity](pindah-dari-modsecurity.md).
- **Perlu menahan DDoS besar:** layanan di depan server, misalnya Cloudflare. Aerish WAF bisa dipasang di belakangnya.
- **Perlu dukungan resmi dari pabrik besar:** F5 atau Check Point.

## Kekurangan Aerish WAF sekarang

- Baru dibuka 25 Desember 2026, jadi belum ada komunitas dan pengalaman pemakai lain. Yang tersedia masih versi percobaan.
- Aturan OWASP CRS-nya versi 4.25.3 dari jalur LTS, bukan yang terbaru (4.32.0).
  Beberapa aturan dilonggarkan supaya permintaan wajar tidak ditolak, jadi lebih sedikit contoh serangan CRS yang berhenti:
  [angkanya](bukti.md#deteksi).
- Satu server, satu titik. Kalau server WAF mati, situs di belakangnya tidak terjangkau. Untuk ketersediaan tinggi jalankan beberapa
  pod di [Kubernetes](../deployment/kubernetes/README.md).
- Pemasangan sudah diuji di server bersih: Ubuntu 22.04, 24.04, dan 26.04, Debian 12 dan 13, dan Rocky Linux 9 (x86_64), serta Ubuntu 24.04 (ARM64). Distribusi lain belum dicoba.
- Kubernetes sudah diuji di k3s ARM64 dan di cluster kind x86_64 empat node. Cluster dari penyedia cloud belum dicoba.
- Kunjungan lewat IPv6 mati sampai dinyalakan, perlu Docker 27, dan baru diuji di jaringan tiruan.
- Slack, Discord, Teams, dan Active Directory belum diuji dengan layanan aslinya. Telegram dan OpenLDAP sudah.

## Belum dibandingkan

Kami **tidak** mengadu tingkat deteksi atau kecepatan produk-produk ini. Angka di [Bukti uji](bukti.md) hanya untuk Aerish WAF dan
CRS tanpa perubahan. SafeLine menerbitkan hasil uji sendiri di repo mereka, dengan contoh yang berbeda, jadi angkanya tidak bisa
disandingkan.

## Sumber

Semuanya dibuka 30 Desember 2026. Bintang dan rilis terakhir diambil dari API GitHub.

- SafeLine: [harga dan edisi](https://cyberserval.tech/landing/safeline), [pemasangan](https://docs.waf.chaitin.com/en/GetStarted/Deploy), [tanya jawab](https://docs.waf.chaitin.com/en/faq/home), [catatan rilis](https://github.com/chaitin/SafeLine/releases) (mode Audit 9.4.1, OIDC 8.6.0, LDAP 8.7.0, SSO edisi Business 9.5.0-beta.2), [repo dan lisensi](https://github.com/chaitin/SafeLine)
- BunkerWeb: [fitur, termasuk tanda PRO dan versi CRS](https://docs.bunkerweb.io/1.6.20/features/), [kebutuhan server](https://docs.bunkerweb.io/1.6.20/quickstart-guide/), [pemasangan](https://docs.bunkerweb.io/1.6.20/integrations/), [panel](https://docs.bunkerweb.io/1.6.20/web-ui/), [bahasa panel](https://github.com/bunkerity/bunkerweb/tree/v1.6.20/src/ui/app/static/locales), [OIDC dan LDAP](https://docs.bunkerweb.io/1.6.20/advanced/), [harga PRO](https://panel.bunkerweb.io/store/bunkerweb-pro), [repo dan lisensi](https://github.com/bunkerity/bunkerweb)
- open-appsec: [ringkasan edisi](https://docs.openappsec.io/what-is-open-appsec), [batas permintaan](https://docs.openappsec.io/additional-security-engines/rate-limit), [anti-bot](https://docs.openappsec.io/additional-security-engines/anti-bot), [OpenAPI](https://docs.openappsec.io/additional-security-engines/api-schema-enforcement), [data pribadi](https://docs.openappsec.io/additional-security-engines/data-loss-prevention-dlp-rules), [aturan negara](https://docs.openappsec.io/setup-instructions/setup-custom-rules-and-exceptions), [verifikasi 2 langkah](https://docs.openappsec.io/setup-instructions/setup-multi-factor-authentication), [Prometheus](https://docs.openappsec.io/prometheus), [repo dan lisensi](https://github.com/openappsec/openappsec)
- CrowdSec: [WAF](https://docs.crowdsec.net/docs/appsec/intro/), [OWASP CRS](https://docs.crowdsec.net/docs/appsec/crs/intro/), [pemeriksaan bot](https://docs.crowdsec.net/docs/appsec/bot_detection/intro/), [batas permintaan](https://docs.crowdsec.net/docs/appsec/rate_limiting/), [OpenAPI](https://docs.crowdsec.net/docs/appsec/api_validation/), [blokir negara](https://docs.crowdsec.net/docs/appsec/rules_examples/), [Prometheus](https://docs.crowdsec.net/docs/observability/prometheus/), [kebutuhan server](https://docs.crowdsec.net/u/getting_started/intro/), [batas Console gratis](https://docs.crowdsec.net/u/console/premium_upgrade/features_overview/), [repo dan lisensi](https://github.com/crowdsecurity/crowdsec)
- ModSecurity dan CRS: [repo](https://github.com/owasp-modsecurity/ModSecurity), [penghubung NGINX](https://github.com/owasp-modsecurity/ModSecurity-nginx), [acuan perintah](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v3.x)), [OWASP CRS](https://github.com/coreruleset/coreruleset)
- Coraza dan Caddy: [modul Caddy](https://github.com/corazawaf/coraza-caddy), [Coraza](https://github.com/corazawaf/coraza), [acuan perintah](https://coraza.io/docs/seclang/directives/), [batas permintaan untuk Caddy](https://github.com/mholt/caddy-ratelimit)
- Cloudflare: [WAF per paket](https://developers.cloudflare.com/waf/), [aturan terkelola](https://developers.cloudflare.com/waf/managed-rules/), [aturan sendiri](https://developers.cloudflare.com/waf/custom-rules/), [batas permintaan](https://developers.cloudflare.com/waf/rate-limiting-rules/), [OpenAPI](https://developers.cloudflare.com/api-shield/security/schema-validation/), [DDoS](https://developers.cloudflare.com/ddos-protection/), [harga](https://www.cloudflare.com/plans/)
- F5 WAF for NGINX: [fitur dan sistem](https://docs.f5.com/waf/fundamentals/technical-specifications/), [pemasangan dan langganan](https://docs.f5.com/waf/install/virtual-environment/), [mode](https://docs.f5.com/waf/policies/configuration/), [OpenAPI](https://docs.f5.com/waf/policies/external-references/), [data di jawaban](https://docs.f5.com/waf/policies/data-guard/), [rilis](https://docs.f5.com/waf/changelog/)

Nama dan merek di atas milik pemiliknya masing-masing.
