# 19 - Naik Versi, Pengaturan, dan API Console

Dokumen ini punya tiga bagian: [yang harus diperiksa sebelum naik versi](#1-sebelum-naik-versi),
[pengaturan lewat variabel lingkungan](#2-variabel-lingkungan), dan [API Console](#3-api-console).

## 1. Sebelum naik versi

### Periksa dulu, atau Console tidak mau menyala

| Periksa | Kenapa |
|---|---|
| `CONSOLE_SECRET` minimal 32 karakter dan bukan nilai contoh | Rahasia contoh dan yang terlalu pendek ditolak. Buat baru: `openssl rand -hex 32` |
| `CONSOLE_PASSWORD` bukan kata sandi contoh | Sama. Jika dikosongkan, kata sandi sekali pakai dicetak satu kali di log Console |
| `HTTP_TRUSTED_PROXIES=cloudflare` jika situs lewat Cloudflare (awan oranye) | Tanpa itu semua pengunjung tampak beralamat Cloudflare, sehingga batas dan blokir mengenai semua orang. Untuk `prod` dan `single-vm-edge` ini sudah nilai bawaan |
| `CONSOLE_TRUSTED_PROXIES` jika Console dibuka lewat proxy | `X-Forwarded-For` hanya dipercaya dari alamat yang ada di sini |
| Folder `MODSEC_DIR` sama untuk WAF dan Console | Lewat folder ini daftar blokir sementara dan daftar penyerang sampai ke WAF |
| Folder log keamanan terpasang di Console (hanya baca) | Kejadian, laporan, dan notifikasi dibaca dari sana |

Berkas compose di repo ini sudah memuat semuanya. Periksa hanya jika Anda memakai berkas sendiri.
Unduh dulu cadangan di Console, halaman **Cadangan**, sebelum mengganti versi.

### Yang langsung terasa sesudahnya

- Semua orang harus masuk ulang satu kali.
- **Aturan negara yang dulu tersimpan mulai bekerja.** Pada `single-vm-edge` versi lama tidak punya data negara, jadi
  aturannya diam-diam tidak berlaku. Lihat dulu halaman tiap situs, topik **Akses**.
- **Perlindungan data pribadi dengan pilihan "Blokir" benar-benar memblokir.** Dulu tidak. Pilih "Catat" dulu bila ragu.
- "Hanya alamat ini yang boleh membuka situs" menutup situs untuk alamat lain, sama seperti dulu. Untuk kantor atau rekan
  yang tidak boleh terkena batas, pakai daftar baru **Alamat tepercaya**: tidak terkena batas, negara, VPN, dan
  pemeriksaan browser, tetapi serangan dari sana tetap dihentikan.
- Batas kecepatan menurut header, cookie, atau parameter yang disimpan versi lama perlu diisi ulang, karena nama aslinya
  berubah (`x_api_key`, seharusnya `X-Api-Key`). Ekspresi buatan sendiri juga, karena garis miringnya hilang.
- Server email dengan sertifikat buatan sendiri tidak menerima notifikasi sampai sertifikat CA-nya diisi, atau
  pemeriksaannya dimatikan di saluran itu.
- Permintaan wajar jauh lebih jarang ditolak pada tingkat "Standar".
- Situs baru mulai dalam mode pantau. Situs yang sudah ada tidak berubah mode.
- Nama jenis kejadian berubah: `geo` jadi `geo_block`, `vpn` jadi `vpn_block` atau `tor`, `reputation` jadi
  `threat_feed`, `auto_ban` jadi `temp_ban`. Sesuaikan skrip dan aturan SIEM Anda.
- Skrip yang mengirim nama pengaturan yang salah eja sekarang mendapat galat 400, tidak lagi diabaikan.

### Kembali ke versi lama

`./aerish upgrade` pada pemasangan satu server kembali sendiri bila versi baru tidak sehat. Pada yang lain, pasang kembali
image lama. Mesin lama tetap bisa membaca `sites.json` yang baru dan mengabaikan pengaturan yang tidak dikenalnya (sudah
dicoba); cadangan dari sebelum naik versi tetap pegangan utama untuk Console.

### Terkunci dari Console

```bash
docker exec -it <container console> node server.js --reset-password <nama pengguna> --reset-mfa
```

Perintah ini mencetak kata sandi sekali pakai. Tanpa `--reset-mfa`, langkah kedua tetap diminta.

## 2. Variabel lingkungan

Yang wajib hanya `CONSOLE_SECRET`. Pengaturan mesin WAF ada di [README mesin](../deployment/dev/coraza/README.md).

| Variabel | Bawaan | Guna |
|---|---|---|
| `CONSOLE_SECRET` | wajib | Menandatangani sesi dan mengunci data rahasia. Mengganti nilainya mengeluarkan semua orang |
| `CONSOLE_USER`, `CONSOLE_PASSWORD` | `admin`, sekali pakai | Akun pertama |
| `CONSOLE_TRUSTED_PROXIES` | kosong | Alamat proxy di depan Console |
| `CONSOLE_IP_ALLOWLIST` | kosong | Alamat yang boleh membuka Console. Bisa diatur juga di halaman Pengguna |
| `COOKIE_SECURE` | otomatis | `true` bila Console hanya dibuka lewat HTTPS |
| `SESSION_TTL_HOURS` | 12 (pemasangan satu server 8, `single-vm-edge` 1) | Lama sesi |
| `LOGIN_MAX_FAILS`, `LOGIN_LOCKOUT_MINUTES`, `LOGIN_FAIL_WINDOW_MINUTES` | lihat `.env.example` | Jeda setelah salah kata sandi |
| `API_TOKEN_TTL_DAYS`, `API_TOKEN_MAX_TTL_DAYS` | 90, 3650 | Masa berlaku kunci API |
| `AERISH_CLI` | kosong | Perintah pengelola pemasangan, misalnya `./aerish`. Diisi oleh pemasangan satu server, supaya petunjuk di panel hanya menyebut perintah yang memang ada |
| `AUDIT_RETENTION_DAYS` | 365 | Lama jejak audit disimpan, 0 = selamanya |
| `SECURITY_LOG_DIR` | kosong | Folder log keamanan WAF, hanya baca |
| `SECURITY_LOG_RETENTION_DAYS` | 30 | Sama dengan nilai WAF; hanya untuk ditampilkan |
| `WAF_CONTROL_URL` | `http://waf:18081` | Port kontrol WAF. Jangan pernah dibuka ke internet |
| `WAF_DATA_URL` | port 8080 di alamat yang sama | Dipakai uji mandiri |
| `WAF_REPLICAS` | terhitung sendiri | Jumlah WAF yang seharusnya menyala |
| `WAF_CONTROL_KEY` | dibuat sendiri | Kunci antara Console dan WAF (48 angka heksa), bila keduanya mendapatkannya dari luar |
| `GATEWAY_FILES`, `GATEWAY_LOGS` | `false` | `true`: WAF tidak berbagi folder dengan Console. Berkas diambil WAF lewat `/internal/gateway/files`, log diambil Console dari setiap WAF |
| `KUBERNETES_UI` | kosong | `read` atau `write`: halaman Kubernetes. Diisi oleh Helm |
| `KUBERNETES_CLASS`, `KUBERNETES_NAMESPACES`, `WAF_CONTROLLER_PORT` | `aerish`, semua, 18082 | Kelas Ingress, namespace yang boleh dilihat, port controller |
| `HTTP_TRUSTED_PROXIES`, `TRUSTED_PROXIES` | seperti WAF | Harus sama dengan nilai WAF |
| `THREAT_INTEL_ENFORCE` | `false` | Tolak alamat dari daftar penyerang. Bisa diatur di Console |
| `ALLOW_PRIVATE_ORIGINS`, `ALLOWED_PRIVATE_ORIGINS`, `ORIGIN_HOST_ALLOWLIST` | jaringan pribadi boleh | Server tujuan yang boleh dipakai walau biasanya ditolak |
| `WAF_PUBLIC_IP`, `WAF_PUBLIC_HOSTNAME` | kosong | Ditampilkan sebagai tujuan DNS dan dipakai memeriksa DNS |
| `ACME_ENABLED`, `ACME_EMAIL`, `ACME_DIRECTORY` | `false` | Sertifikat otomatis |
| `CERT_RENEW_DOMAINS` | kosong | Batasi perpanjangan ke nama ini bila foldernya dipakai bersama lingkungan lain |
| `CERT_GID` | 65532 | Grup yang boleh membaca kunci privat (WAF) |
| `BACKUP_MAX_MB` | 200 | Ruang untuk salinan otomatis |
| `AERISH_LICENSE_PUBKEY` | kosong | Kunci publik lisensi. Kosong = tanpa lisensi |
| `ALLOW_DEFAULT_SECRET` | `false` | Hanya untuk demo di komputer sendiri |

## 3. API Console

### Masuk

Buat kunci di Console, halaman **Pengguna**, bagian kunci API. Kirim di setiap permintaan:

```bash
curl -H "Authorization: Bearer $AERISH_TOKEN" https://console.contoh.id/api/status
```

Kunci punya peran `viewer`, `operator`, atau `admin`. Alamat `/api/account/*` dan `/api/mfa/*` hanya untuk orang yang masuk
lewat halaman, tidak untuk kunci API.

### Jawaban

Semua jawaban JSON. Yang gagal memuat `error` (kalimat bahasa Inggris) dan, bila ada, `code`, `field`, dan `errors[]`:

| Kode | Arti |
|---|---|
| 400 | Isian salah. `field` menunjuk tempatnya, misalnya `custom_rules[2].value` |
| 401, 403 | Belum masuk; peran tidak cukup (`forbidden`), atau `must_password` / `must_mfa` |
| 404 | Tidak ada |
| 409 | `stale`: orang lain sudah menyimpan. `confirm_needed`: berbahaya, kirim ulang dengan `confirm: true` |
| 202 | Diterima, menunggu persetujuan administrator kedua (`pending.id`) atau dikerjakan di latar belakang |
| 502 | Pihak lain (server email, pengumpul log) tidak menjawab dengan benar |

Isian rahasia tidak pernah dikirim balik: nilainya `""` dengan `<nama>_set: true`. Kirim `""` untuk mempertahankan yang tersimpan.

### Alamat

Kolom peran: untuk membaca / untuk mengubah.

| Alamat | Peran | Isi |
|---|---|---|
| `GET /api/status` | viewer | Keadaan WAF dan jumlah hal yang perlu perhatian |
| `GET /api/overview?range=24h\|7d\|30d` | viewer | Angka, grafik, dan daftar perhatian di Ringkasan |
| `GET /api/system` | viewer | Versi, penyimpanan, umur daftar, pemeriksaan |
| `GET /api/events` | viewer | Saringan: `range` atau `from`+`to`, `site`, `action`, `threat` (boleh beberapa, dipisah koma), `rule`, `ip`, `country`, `method`, `q`, `limit` (maksimal 200), `cursor` |
| `GET /api/events/<id>` | viewer | Penjelasan, kejadian terkait, dan pengecualian yang sudah terisi |
| `GET /api/events/export` | viewer | CSV, maksimal 50.000 baris |
| `GET /api/events/kinds` | viewer | Jenis pemeriksaan dengan nama yang mudah dibaca dan nomor aturannya; dengan `?range=7d&site=` juga berapa kali terjadi di situs itu |
| `GET /api/reports/summary?from&to&site` | viewer | Laporan |
| `GET\|POST /api/sites` | viewer / operator | Daftar; tambah |
| `GET\|PUT\|PATCH\|DELETE /api/sites/<id>` | viewer / operator | `PATCH` hanya mengubah yang dikirim; sertakan `if_updated_at` agar tidak menimpa orang lain |
| `GET /api/sites/<id>/revisions`, `POST …/rollback {version}` | viewer / operator | Riwayat dan kembali |
| `POST /api/sites/<id>/exceptions`, `DELETE …/exceptions/<nomor>` | operator | Pengecualian aturan |
| `GET\|POST /api/sites/<id>/selftest` | viewer / operator | Uji mandiri: 18 permintaan percobaan |
| `POST /api/sites/<id>/issue-cert`, `POST …/verify-dns` | operator | Minta sertifikat; periksa DNS |
| `POST /api/sites/bulk {ids, change}` | operator | `change`: salah satu dari `mode`, `add_trusted_ips`, `add_block_ips`, `copy_policy_from` |
| `GET /api/sites/presets` | viewer | Pilihan awal untuk situs baru |
| `GET /api/sites/{id}/standards` | viewer | Yang diminta PCI DSS, ISO 27001, dan UU PDP dari situs ini, dan mana yang sudah menyala |
| `POST /api/tools/test-origin`, `POST /api/tools/check-domain` | operator | Uji server tujuan; periksa nama |
| `GET /api/changes`, `POST …/<id>/approve\|reject` | viewer / admin | Persetujuan orang kedua |
| `GET /api/certificates` | viewer | Semua sertifikat |
| `GET\|POST\|DELETE /api/blocklist` | viewer / operator | Alamat yang diblokir untuk semua situs, dengan catatan dan tanggal akhir |
| `GET\|POST\|DELETE /api/threat/bans`, `GET\|PUT /api/threat/settings` | viewer / operator | Blokir sementara dan daftar penyerang |
| `GET /api/kubernetes`, `GET /api/kubernetes/choices` | viewer | Ingress, `routes` (HTTPRoute, GRPCRoute) dan `gateways` dengan perlindungan dan masalahnya; `gateway_api`: `ok`, `missing`, `forbidden`, `failed`. Namespace dan Service untuk pilihan |
| `POST /api/kubernetes/ingresses`, `PUT\|DELETE …/<namespace>/<nama>` | operator | Publikasikan, ubah, hapus. Boleh juga `protocol`, `canary`, `auth`, `cors`. `409 conflict`: orang lain sudah mengubahnya; `nginx_annotation`: diatur lewat anotasi ingress-nginx |
| `PUT /api/kubernetes/<jenis>/<namespace>/<nama>/protection` | operator | `{settings, auth, cors}`, disimpan sebagai WafPolicy. Jenis: `ingresses`, `httproutes`, `grpcroutes`, `gateways`. Tanpa sebuah kunci: tidak berubah; `null`: dihapus. `409`: `shared_policy`, `old_gateway`, `old_crd`; `503 no_gateway` |
| `GET /api/audit`, `GET /api/audit/verify` | viewer | Jejak audit; `format=csv\|jsonl` untuk mengunduh |
| `GET\|PUT /api/settings`, `/api/license` | viewer / admin | Organisasi, halaman blokir, prinsip empat mata; lisensi |
| `/api/users`, `/api/tokens`, `/api/sso/config`, `/api/password-policy`, `/api/console-access`, `/api/tv-links` | admin | Akun dan akses |
| `/api/alerts/config`, `POST /api/alerts/test` | admin | Notifikasi |
| `/api/forwarding`, `POST /api/forwarding/test` | admin | Penerusan log ke SIEM |
| `/api/backup/export`, `/api/backup/import`, `/api/backup/snapshots` | admin | Cadangan. `dry_run: true` hanya memperlihatkan apa yang akan berubah |
| `GET /api/support/bundle?mask=1` | admin | Berkas bantuan tanpa rahasia |

### Pengaturan situs

Semua boleh dikosongkan kecuali `domain` dan `origins`.

| Nama | Isi |
|---|---|
| `domain`, `aliases[]` | Nama situs dan nama lain; `*.contoh.id` = tepat satu tingkat |
| `origins[]` | `{scheme, host, port, weight, is_backup}` |
| `origin_options` | `{host_header: site\|origin, response_timeout, connect_timeout, tls_verify, ca_pem, server_name}` |
| `health_check` | `{path, interval}` |
| `mode` | `block` menghentikan serangan, `monitor` mencatat, `off` tidak memeriksa. Aturan buatan sendiri (alamat, negara, batas) berlaku di semua mode |
| `policy` | `basic`, `standard`, `strict` |
| `tls`, `tls_min`, `redirect` | HTTPS |
| `access_rules` | `{allow_ips: hanya ini yang boleh masuk, block_ips, trusted_ips: tidak terkena batas tetapi tetap diperiksa}` |
| `geo_block` | `{mode: off\|block\|allow, countries[], unknown: allow\|block}` |
| `vpn_block`, `bot_block`, `challenge` | VPN dan pusat data; program; pemeriksaan browser |
| `rate_limit` | `{enabled, rate, burst, key: ip\|header\|cookie\|arg\|auth, name}` |
| `rate_rules[]` | Batas per halaman: `{path, path_match, methods[], key, key_name, requests, period, action}` |
| `conn_limit`, `body_limit` | Permintaan bersamaan per alamat; ukuran kiriman |
| `upload_check` | `{mode: off\|monitor\|block, …}`: apakah isi berkas sesuai namanya: formulir, body mentah, dan base64 di JSON atau formulir. Bawaannya mati |
| `dlp` | Data pribadi di jawaban: `{mode: monitor\|redact\|block, detectors, max_kb}` |
| `rule_exceptions[]` | `{rule_id, path, path_match, param, method, source_ip, scoped, enabled, expires_at, reason}` |
| `path_rules[]`, `bypass_rules[]`, `custom_rules[]` | Aturan sendiri |
| `security_headers`, `mtls` | Header, sertifikat klien |
| `api_security` | Aturan API: `{require_auth, allowed_methods[], json_only, openapi}` |
| `api_security.openapi` | `{enabled, check: off\|monitor\|block, only_listed, spec, spec_name}`. `spec` adalah isi dokumen OpenAPI 3 (JSON atau YAML). `enabled` menolak alamat yang tidak tercantum. `check` membandingkan parameter dan isi JSON, `only_listed` juga mencari nama yang tidak disebut di dokumen |

Contoh: nyalakan pemeriksaan berkas dalam mode pantau.

```bash
curl -X PATCH -H "Authorization: Bearer $AERISH_TOKEN" -H "Content-Type: application/json" \
  -d '{"upload_check":{"mode":"monitor"}}' https://console.contoh.id/api/sites/<id>
```

Contoh: unggah deskripsi API dan catat dulu permintaan yang tidak sesuai. Bagian dokumen yang tidak diperiksa
disebut di `engine.warnings` pada jawabannya.

```bash
jq -n --rawfile spec openapi.yaml '{api_security:{openapi:{spec:$spec,spec_name:"openapi.yaml",check:"monitor"}}}' |
  curl -X PATCH -H "Authorization: Bearer $AERISH_TOKEN" -H "Content-Type: application/json" \
  -d @- https://console.contoh.id/api/sites/<id>
```

### Berkas log keamanan

Satu kejadian per baris (JSON) di `blocked-<tanggal>.jsonl` dan `detected-<tanggal>.jsonl`; angka lalu lintas per menit di
`stats-<tanggal>.jsonl`. Isinya waktu, situs, metode, jalur, alamat, negara, tindakan, jenis, nomor aturan, nama kolom yang
cocok, dan alasan. **Isi kiriman, kata sandi, cookie, dan isi parameter alamat tidak pernah disimpan.**

Angka untuk Prometheus ada di `http://<waf>:18081/metrics`.
