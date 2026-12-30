# 19 - Pengaturan dan API Console

Untuk yang mengatur Console lewat [variabel lingkungan](#1-variabel-lingkungan) atau dari skrip lewat
[API](#2-api-console). Sebelum mengganti versi, baca [Naik versi](naik-versi.md). Metrik untuk Prometheus ada di
[Pemantauan](pemantauan.md).

## Terkunci dari Console

```bash
./aerish password <nama pengguna> --reset-mfa
```

Di Kubernetes:

```bash
kubectl -n aerish-waf exec deployment/aerish-waf-console -- node server.js --reset-password <nama pengguna> --reset-mfa
```

Perintah ini mencetak kata sandi sekali pakai. Tanpa `--reset-mfa`, langkah kedua tetap diminta.

## 1. Variabel lingkungan

Satu server: tulis di `deployment/server/.env`, lalu `./aerish start`. Kubernetes: di `console.extraEnv`. Yang wajib hanya
`CONSOLE_SECRET`, dan keduanya membuatnya sendiri. Nilai yang salah disebut di log Console saat mulai, dan bawaannya yang dipakai. Yang
disimpan di halaman Console menang atas variabel. Pengaturan mesin WAF ada di [README mesin](../deployment/dev/coraza/README.md).

| Variabel | Bawaan | Guna |
|---|---|---|
| `CONSOLE_SECRET` | wajib | Minimal 32 karakter, misalnya dari `openssl rand -hex 32`. Menandatangani sesi dan mengunci data rahasia. Mengganti nilainya mengeluarkan semua orang |
| `CONSOLE_USER`, `CONSOLE_PASSWORD` | `admin`, sekali pakai | Akun pertama. Tanpa kata sandi, satu yang sekali pakai dicetak di log |
| `CONSOLE_LANG` | `id` | Bahasa Console sampai seseorang memilih yang lain: `id` atau `en`. Satu server: ikut `AERISH_LANG` |
| `TZ` | UTC (satu server: zona server itu; Helm: `Asia/Jakarta`) | Zona waktu untuk laporan dan jam di pesan |
| `CONSOLE_TRUSTED_PROXIES` | kosong | Alamat proxy di depan Console. `X-Forwarded-For` hanya dipercaya dari sana |
| `CONSOLE_IP_ALLOWLIST` | kosong | Alamat yang boleh membuka Console. Bisa diatur juga di halaman Pengguna |
| `COOKIE_SECURE` | otomatis | `true` bila Console hanya dibuka lewat HTTPS |
| `SESSION_TTL_HOURS` | 12 (satu server dan Helm: 8) | Paling lama seseorang tetap masuk |
| `LOGIN_MAX_FAILS`, `LOGIN_LOCKOUT_MINUTES`, `LOGIN_FAIL_WINDOW_MINUTES` | 5, 15, 15 | Sesudah sekian kali salah, alamat itu harus menunggu sekian menit |
| `API_TOKEN_TTL_DAYS`, `API_TOKEN_MAX_TTL_DAYS` | 90, 3650 | Masa berlaku kunci API |
| `AERISH_CLI` | kosong | Perintah pengelola pemasangan, misalnya `./aerish`. Diisi oleh pemasangan satu server, supaya petunjuk di panel hanya menyebut perintah yang memang ada |
| `AUDIT_RETENTION_DAYS` | 365 | Lama jejak audit disimpan, 0 = selamanya |
| `SECURITY_LOG_DIR` | kosong | Folder log keamanan WAF, hanya baca |
| `SECURITY_LOG_RETENTION_DAYS` | 30 (satu server dan Helm: 90) | Sama dengan nilai WAF; hanya untuk ditampilkan |
| `REVISIONS_MAX` | 50 | Versi tiap situs yang disimpan walau lebih tua dari setahun. Di bawah 50 dibaca sebagai 50 |
| `REVISIONS_SITE_MB` | 20 | Ruang untuk riwayat satu situs |
| `WAF_CONTROL_URL` | `http://waf:18081` | Port kontrol WAF. Jangan pernah dibuka ke internet |
| `WAF_DATA_URL` | port 8080 di alamat yang sama | Dipakai uji mandiri |
| `WAF_REPLICAS` | terhitung sendiri | Jumlah WAF yang seharusnya menyala |
| `WAF_CONTROL_KEY` | dibuat sendiri | Kunci antara Console dan WAF (48 angka heksa), bila keduanya mendapatkannya dari luar |
| `GATEWAY_FILES`, `GATEWAY_LOGS` | `false` | `true`: WAF tidak berbagi folder dengan Console. Berkas diambil WAF lewat `/internal/gateway/files`, log diambil Console dari setiap WAF |
| `KUBERNETES_UI` | kosong | `read` atau `write`: halaman Kubernetes. Diisi oleh Helm |
| `KUBERNETES_CLASS`, `KUBERNETES_NAMESPACES`, `WAF_CONTROLLER_PORT` | `aerish`, semua, 18082 | Kelas Ingress, namespace yang boleh dilihat, port controller |
| `HTTP_TRUSTED_PROXIES`, `TRUSTED_PROXIES`, `CLIENT_MAX_BODY_SIZE` | seperti WAF | Harus sama dengan nilai WAF. Situs lewat Cloudflare (awan oranye) perlu `HTTP_TRUSTED_PROXIES=cloudflare`, atau semua pengunjung tampak beralamat sama |
| `THREAT_INTEL_ENFORCE` | `false` | Tolak alamat dari daftar penyerang. Bisa diatur di Console |
| `THREAT_INTEL_FEEDS`, `THREAT_INTEL_REFRESH_HOURS` | FireHOL level 1 dan Spamhaus DROP, 12 | Alamat daftar penyerang, dipisah koma, dan seberapa sering diambil |
| `ABUSEIPDB_KEY`, `ABUSEIPDB_CONFIDENCE` | kosong, 90 | Satu daftar lagi dengan kunci Anda; tingkat keyakinan 25 sampai 100 |
| `TOR_EXIT_LIST_URL`, `VPN_DC_FEED_URLS` | daftar publik | Salinan daftar Tor dan pusat data untuk server tanpa internet |
| `ALLOW_PRIVATE_ORIGINS`, `ALLOWED_PRIVATE_ORIGINS`, `ORIGIN_HOST_ALLOWLIST` | jaringan pribadi boleh | Server tujuan yang boleh dipakai walau biasanya ditolak |
| `WAF_PUBLIC_IP`, `WAF_PUBLIC_HOSTNAME` | kosong | Ditampilkan sebagai tujuan DNS dan dipakai memeriksa DNS |
| `DNS_CHECK_SERVERS` | DNS milik server | DNS untuk pemeriksaan itu, misalnya `1.1.1.1,8.8.8.8`, bila DNS di dalam kantor menjawab lain |
| `ACME_ENABLED`, `ACME_EMAIL`, `ACME_DIRECTORY` | `false` | Sertifikat otomatis |
| `CERT_RENEW_THRESHOLD_DAYS` | 30 | Diperpanjang sekian hari sebelum berakhir |
| `CERT_GID` | 65532 | Grup yang boleh membaca kunci privat, `sites.json`, dan `engine-settings.json` (WAF) |
| `BACKUP_MAX_MB` | 200 | Ruang untuk salinan otomatis |
| `AERISH_VERSION` | dari berkas versi | Versi yang ditampilkan. Diisi oleh pemasangan |
| `ALLOW_DEFAULT_SECRET` | `false` | Hanya untuk demo di komputer sendiri |

**Masuk dengan akun kantor.** Lebih mudah di Console, halaman **Pengguna**, yang juga mengujinya.

| Variabel | Bawaan | Guna |
|---|---|---|
| `OIDC_ENABLED`, `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_REDIRECT_URI` | mati | Google Workspace, Entra ID, Keycloak, dan lain-lain. Alamat baliknya `https://<console>/auth/sso/callback` |
| `OIDC_SCOPES`, `OIDC_ALLOWED_DOMAINS` | `openid email profile`, semua | Yang diminta; domain email yang boleh masuk |
| `OIDC_ROLE_CLAIM`, `OIDC_DEFAULT_ROLE` | `groups`, `viewer` | Isian yang menyebut grup; peran untuk yang grupnya tidak dikenal. `none` = tidak boleh masuk. Kalau baru dinyalakan di Console, bawaannya `none` |
| `LDAP_ENABLED`, `LDAP_URL`, `LDAP_START_TLS`, `LDAP_TLS_REJECT_UNAUTHORIZED` | mati | Direktori kantor, misalnya `ldaps://dc.contoh.id` |
| `LDAP_BIND_DN_TEMPLATE`, `LDAP_BASE_DN` | kosong | Bentuk nama untuk masuk; tempat mencari |
| `LDAP_ROLE_ATTRIBUTE`, `LDAP_DEFAULT_ROLE` | `memberOf`, `viewer` | Isian yang menyebut grup; peran seperti di atas |

Notifikasi (`SMTP_*`, `TELEGRAM_*`, `SLACK_*`, `TEAMS_*`, `DISCORD_*`, `ALERT_*`), pengiriman log (`SYSLOG_*`), dan aturan kata sandi
(`PASSWORD_*`) juga bisa diisi dari variabel, tetapi punya halaman sendiri di Console.

**Hanya untuk pemasangan di luar repo publik:** `WAF_ENGINE` (`coraza`; `nginx` adalah mesin lama), `MODSEC_DIR` (folder bersama WAF dan
Console), `CERT_RENEW_DOMAINS` (folder sertifikat dipakai bersama), `AERISH_LICENSE_PUBKEY` (kunci lisensi), `WA_BRIDGE_URL` dan `WA_BRIDGE_TOKEN`
(program WhatsApp).

## 2. API Console

### Masuk

Buat kunci di Console, halaman **Pengguna**, bagian kunci API. Kirim di setiap permintaan:

```bash
curl -H "Authorization: Bearer $AERISH_TOKEN" https://console.contoh.id/api/status
```

Kunci punya peran `viewer`, `operator`, atau `admin`, dan berlaku 90 hari kalau tidak diminta lain. Alamat `/api/account/*` dan
`/api/mfa/*` hanya untuk orang yang masuk lewat halaman, tidak untuk kunci API.

### Jawaban

Semua jawaban JSON. Yang gagal memuat `error` (kalimat bahasa Inggris) dan, bila ada, `code`, `field`, dan `errors[]`:

| Kode | Arti |
|---|---|
| 400 | Isian salah. `field` menunjuk tempatnya, misalnya `custom_rules[2].value` |
| 401, 403 | Belum masuk; peran tidak cukup (`forbidden`), atau `must_password` / `must_mfa` |
| 404 | Tidak ada |
| 409 | `stale`: orang lain sudah menyimpan. `confirm_needed`: berbahaya, kirim ulang dengan `confirm: true` |
| 202 | Diterima, menunggu persetujuan administrator kedua (`pending.id`) atau dikerjakan di latar belakang. Dengan persetujuan menyala, setiap perubahan situs yang melemahkan perlindungan dijawab begini, juga untuk kunci API: belum ada yang berubah |
| 429 | Terlalu sering: percobaan masuk, atau lebih dari 20 kali `/api/tools/*` dalam semenit |
| 502 | Pihak lain (server email, pengumpul log) tidak menjawab dengan benar |
| 507 | `disk_full`: disk server ini penuh, tidak ada yang tersimpan |

Isian rahasia tidak pernah dikirim balik: nilainya `""` dengan `<nama>_set: true`. Kirim `""` untuk mempertahankan yang tersimpan.

### Alamat

Kolom peran: untuk membaca / untuk mengubah.

| Alamat | Peran | Isi |
|---|---|---|
| `GET /api/me` | viewer | Siapa pemilik kunci ini dan perannya: `{user, role, mfa_enabled, must}`. Cocok untuk mencoba kunci |
| `GET /api/status` | viewer | Keadaan WAF dan jumlah hal yang perlu perhatian. `override`: `ENGINE_OVERRIDE` sedang dipakai, `{mode, word, title, text}`; `mode` = yang sekarang dilakukan semua situs (`block`, `monitor`, `off`), `null` bila katanya tidak dikenal dan tidak berpengaruh. Tanpa itu `null` |
| `GET /api/overview?range=24h\|7d\|30d` | viewer | Angka, grafik, dan daftar perhatian di Ringkasan (`attention[]`; antara lain `setting_warning`, `settings_warnings`, `virtual_patches`, `backup_target`). Halaman error dari aplikasi (`app_error`) tidak ikut dihitung, di laporan juga tidak |
| `GET /api/system` | viewer | Versi, penyimpanan, umur daftar, pemeriksaan (`checks[]`, `state`: `ok`, `warn`, `fail`, `off`). `warnings`: pengaturan yang tidak berfungsi seperti tertulis, dari semua server WAF, yang sama hanya sekali: `{list: [{domain, site_id, ingress, field, message, only_on}], total, patches, asked, answered}`; `only_on`: nama server bila hanya sebagian yang melaporkannya; `patches`: nomor tambalan virtual yang dipakai. Bila `answered` lebih kecil dari `asked`, laporan dari sebagian server tidak ada |
| `GET /api/events` | viewer | Saringan: `range` atau `from`+`to`, `site`, `action` (juga `maintenance`: jawaban halaman pemeliharaan, bukan serangan), `threat` (boleh beberapa, dipisah koma; `app_error`: aplikasi menjawab dengan error 5xx, bukan serangan), `rule`, `ip`, `country`, `method`, `q`, `limit` (maksimal 200), `cursor` |
| `GET /api/events/<id>` | viewer | Penjelasan (`also[]`: alasan lain bila lebih dari satu), kejadian terkait, dan pengecualian yang sudah terisi (`exception`). `companions[]`: aturan lain yang biasanya menolak permintaan yang sama berikutnya, `{rule_id, rule_title, param, likely}`; kirim bersama yang lain bila `likely` |
| `GET /api/events/export` | viewer | CSV, maksimal 50.000 baris |
| `GET /api/events/kinds` | viewer | Jenis pemeriksaan dengan nama yang mudah dibaca dan nomor aturannya; dengan `?range=7d&site=` juga berapa kali terjadi di situs itu |
| `GET /api/reports/summary?from&to&site` | viewer | Laporan; boleh juga `?range=7d\|30d\|90d`. Tanpa keduanya 30 hari |
| `GET\|POST /api/sites` | viewer / operator | Daftar; tambah. `mode_now`: yang sekarang benar-benar dilakukan mesin; berbeda dari `mode` selama `ENGINE_OVERRIDE` dipakai |
| `GET\|PUT\|PATCH\|DELETE /api/sites/<id>` | viewer / operator | `PATCH` hanya mengubah yang dikirim; sertakan `if_updated_at` agar tidak menimpa orang lain |
| `GET /api/sites/<id>/revisions`, `GET …/revisions/<versi>`, `POST …/rollback {version}` | viewer / operator | Riwayat dan kembali. `note`: kata untuk program, `note_text`: kalimatnya `{key, params}`. `kept`: berapa lama versi disimpan, `{entries, days, max_mb}`. `not_restored`: yang tidak bisa kembali, misalnya kata sandi path dari cadangan tanpa kata sandi |
| `POST /api/sites/<id>/exceptions`, `DELETE …/exceptions/<nomor>` | operator | Pengecualian aturan: `{rules: [{rule_id, param}], path, path_match, method, source_ip, reason, expires_at}`. Tanpa `expires_at` berakhir setelah 90 hari, `null` = tanpa akhir |
| `GET\|POST /api/sites/<id>/selftest`, `GET …/selftest/report?format=json\|html` | viewer / operator | Uji mandiri: 104 varian serangan dan 23 permintaan wajar. Aplikasi Anda tidak tersentuh. Laporan untuk diunduh |
| `POST /api/sites/<id>/issue-cert`, `GET\|POST …/verify-dns` | operator (`GET`: viewer) | Minta sertifikat; periksa DNS |
| `POST /api/sites/<id>/cache/purge` | operator | Kosongkan jawaban yang disimpan di semua mesin WAF → `{purged, engines, failed}`. `failed` = mesin yang tidak menjawab; 502 `engine_down` bila tidak ada yang menjawab |
| `POST /api/sites/bulk {ids, change}` | operator | `change`: salah satu dari `mode`, `add_trusted_ips`, `add_block_ips`, `copy_policy_from` |
| `GET /api/sites/presets` | viewer | Pilihan awal untuk situs baru |
| `GET /api/sites/{id}/standards` | viewer | Yang diminta PCI DSS, ISO 27001, dan UU PDP dari situs ini, dan mana yang sudah menyala |
| `POST /api/tools/test-origin`, `POST /api/tools/check-domain` | operator | Uji server tujuan `{scheme, host, port, domain}`; periksa ke mana sebuah nama mengarah `{domain}` |
| `GET /api/changes`, `POST …/<id>/approve\|reject` | viewer / admin | Persetujuan orang kedua. `reasons[]`: `{site_id, domain, kind, field}` dengan `kind` `mode`, `attacks`, `access`, `limits`, `data`, `bypass`, `exception`, `name`, atau `delete`. `403 own_change`: permintaan sendiri; `new_admin`: menjadi administrator setelah permintaan itu; `new_sign_in`: cara masuknya diganti orang lain setelah permintaan itu; `given_password`: kata sandi, akun kantor, atau langkah keduanya berasal dari yang meminta; `given_sign_in`: setelan login kantornya berasal dari yang meminta. Di daftar: `can_decide`, dan `why_not` dengan alasannya bila Anda tidak boleh memutuskan |
| `GET /api/certificates` | viewer | Semua sertifikat. `renewal.via` (`dns` atau `http`) dan `renewal.dns_error` di sertifikat otomatis. `renewal.reason_code: until_end`: diunggah sendiri di situs dengan `tls: automatic`, digantikan sertifikat otomatis pada `renewal.next_attempt` |
| `POST /api/certificates/upload` | operator | Pasang sertifikat sendiri: `{domain, cert_pem, key_pem, chain_pem, key_passphrase}` atau `{pfx_base64, pfx_password}`. Tanpa `domain`: nama dari sertifikatnya |
| `POST /api/certificates/acme {domain, directory}`, `DELETE /api/certificates/<nama>?force=1` | operator | Minta sertifikat, juga sebagai ganti yang diunggah di situs dengan `tls: automatic` (berkas lama disimpan 30 hari); hapus. `force=1`: walau masih dipakai |
| `GET\|PUT\|DELETE /api/certificates/dns` | admin | Sertifikat lewat DNS: `{provider, values: {NAMA: nilai}}`, kode penyedia dan nama nilainya seperti di dokumentasi lego. Nilai tidak pernah dikirim balik, hanya namanya. `""`: tetap, `null`: dihapus; penyedia lain mulai dari kosong. `problem` dan `problem_text`: mengapa belum ada sertifikat yang bisa diminta |
| `GET\|POST /api/blocklist`, `DELETE /api/blocklist/<ip>?scope=` | viewer / operator | Alamat yang diblokir untuk semua situs atau satu situs: `{ip atau ips[], scope: global\|<domain>, note, expires_at}`, paling banyak 1.000 sekali kirim. `409 confirm_needed`: alamat Anda sendiri ada di dalamnya, atau rentangnya sangat luas. Dengan persetujuan menyala, menghapus alamat dari satu situs menunggu (`202`), dan akhir yang lebih cepat ditolak (`409 approval`) |
| `GET\|POST /api/threat/bans`, `DELETE /api/threat/bans/<ip>` | viewer / operator | Blokir sementara: `{ip, reason, ttl_minutes: 1..43200 (60)}`. `400 protected_address`: alamat Anda sendiri, jaringan pribadi, proxy, atau rentang yang terlalu luas. Dipakai juga oleh [jembatan CrowdSec](../deployment/integrations/crowdsec/README.md) |
| `GET /api/threat/settings`, `PUT /api/threat/settings`, `POST /api/threat/refresh` | viewer / admin | Daftar penyerang: nyala atau mati, dan ambil sekarang |
| `GET /api/vpn-feed`, `POST /api/vpn-feed/refresh` | viewer / operator | Daftar VPN, Tor, dan pusat data: umur, jumlah, dan ambil sekarang |
| `GET /api/kubernetes`, `GET /api/kubernetes/choices` | viewer | Ingress, `routes` (HTTPRoute, GRPCRoute) dan `gateways` dengan perlindungan dan masalahnya; `gateway_api`: `ok`, `missing`, `forbidden`, `failed`. Namespace dan Service untuk pilihan |
| `POST /api/kubernetes/ingresses`, `PUT\|DELETE …/<namespace>/<nama>` | operator | Publikasikan, ubah, hapus. Boleh juga `protocol`, `canary`, `auth`, `cors`. `409 conflict`: orang lain sudah mengubahnya; `nginx_annotation`: diatur lewat anotasi ingress-nginx |
| `PUT /api/kubernetes/<jenis>/<namespace>/<nama>/protection` | operator | `{settings, auth, cors}`, disimpan sebagai WafPolicy. Jenis: `ingresses`, `httproutes`, `grpcroutes`, `gateways`. Tanpa sebuah kunci: tidak berubah; `null`: dihapus. `409`: `shared_policy`, `old_gateway`, `old_crd`; `503 no_gateway` |
| `GET /api/audit`, `GET /api/audit/verify` | viewer | Jejak audit; `format=csv\|jsonl` untuk mengunduh |
| `GET\|PUT /api/settings` | viewer / admin | `org_name`, `contact`, `support_url`, `alert_language`, `require_mfa`, `block_page: {language: auto\|id\|en, note}`, `threat: {enforce_feeds, enforce_bans}`, `auto_ban: {enabled, blocks (10), window_minutes (10), ban_minutes (60), exempt[]}`, `session: {idle_minutes (60)}`, `approval: {required}` (prinsip empat mata; `409 needs_second_admin`) |
| `GET\|PUT\|DELETE /api/license` | viewer / admin | Lisensi. Tanpa lisensi tidak ada yang berkurang |
| `GET\|POST /api/users`, `PUT\|DELETE /api/users/<nama>` | admin | Akun: `{username, password, role, must_change}`; ubah `{role, disabled, password, must_change, reset_mfa, unlock}` |
| `GET\|POST /api/tokens`, `DELETE /api/tokens/<id>` | admin | Kunci API: `{name, role, ttl_days}`, `0` = tanpa akhir. Kuncinya hanya diperlihatkan sekali |
| `GET /api/sessions`, `DELETE /api/sessions/<id>`, `POST /api/sessions/revoke-others` | admin | Siapa yang sedang masuk; keluarkan satu, atau semua yang lain |
| `GET\|PUT /api/sso/config` | admin | Akun kantor. `default_role` boleh `none` (tanpa grup yang dikenal tidak bisa masuk), `oidc.allowed_domains[]` membatasi domain email yang sudah diverifikasi. Orang masuk lewat `/auth/sso/login`, penyedia mengirimnya kembali ke `/auth/sso/callback`. Selama persetujuan orang kedua menyala, mengubah siapa yang bisa masuk dari sana mengakhiri sesi akun dari sana dan mengirim peringatan `admin_given`, dan akun itu tidak bisa menyetujui permintaan orang yang mengubahnya |
| `GET\|PUT /api/password-policy`, `GET\|PUT /api/console-access` | admin | Aturan kata sandi; alamat yang boleh membuka Console |
| `GET\|POST /api/tv-links`, `DELETE /api/tv-links/<id>` | admin | Tautan untuk layar dinding, paling banyak 50 |
| `GET\|PUT /api/alerts/config`, `POST /api/alerts/test {channel, config}` | admin | Notifikasi. Kejadian yang bisa dipilih ada di jawaban `GET`, misalnya `admin_given`: seseorang memberi sebuah akun administrator jalan masuk baru selagi persetujuan orang kedua menyala |
| `/api/alerts/whatsapp/*` | admin | Hanya dengan program WhatsApp, yang tidak ada di repo publik |
| `GET\|PUT /api/forwarding`, `POST /api/forwarding/test` | admin | Penerusan log ke SIEM |
| `GET\|POST /api/backup/export`, `POST /api/backup/import {bundle, passphrase, mode, dry_run}` | admin | Cadangan. `GET`: bisa dibaca, tanpa rahasia; `POST {passphrase}`: terenkripsi. `dry_run: true` hanya memperlihatkan apa yang akan berubah. `attention[]` menyebut yang masih harus dikerjakan, misalnya `address_key_missing`: cadangan tidak memuat kunci di dalam sebuah alamat, jadi isi lagi alamat itu secara utuh. Kunci API yang datang dari berkas dihitung sebagai milik pembuatnya dan yang memulihkan, untuk persetujuan orang kedua |
| `GET\|POST /api/backup/snapshots`, `GET\|POST …/<id>/download`, `POST …/<id>/restore {mode, dry_run}` | admin | Salinan di server ini: daftar, buat sekarang, unduh, pulihkan |
| `GET\|PUT\|DELETE /api/backup/target` | admin | Penyimpanan S3 di luar server: `{enabled, endpoint, region, bucket, prefix, access_key, secret_key, passphrase, keep}`. Selalu terenkripsi dengan `passphrase`. `state`: kiriman terakhir ke penyimpanan yang diatur sekarang, ukuran, `sha256`, dan kesalahannya; `stored` hanya menghitung salinan yang sudah dibaca kembali dengan benar. Kiriman yang rusak dihapus lagi dan tidak pernah menggeser salinan yang baik |
| `POST /api/backup/target/send` | admin | Kirim satu salinan sekarang dan baca kembali: `{sent: {key, at, size, sha256}, state}`. `502`: tidak sampai, `error` memuat jawaban penyimpanan |
| `GET /api/support`, `GET /api/support/bundle?mask=1` | admin | Berkas bantuan tanpa rahasia: apa isinya, lalu berkasnya. `mask=1` mengganti nama situs |
| `GET /monitoring/api/stats`, `GET /monitoring/api/events` | viewer | Angka grafik lalu lintas. `502 traffic_off` kalau grafiknya tidak dipasang |
| `/api/account`, `/api/account/password`, `/api/account/sessions`, `/api/account/sessions/revoke-others`, `/api/mfa/{status,setup,enable,disable,recovery-codes}` | orang yang masuk | Akun sendiri: kata sandi, sesi, langkah kedua. Tidak untuk kunci API |

### Pengaturan situs

Semua boleh dikosongkan kecuali `domain` dan `origins`.

Saat membuat situs, `preset` boleh diisi `wordpress`, `laravel`, `nextjs`, `nextcloud`, `spa_api`, `moodle` atau `payment`:
titik awal untuk aplikasi itu, dipakai sekali saja. Isian lain di permintaan yang sama menang atas preset.
`GET /api/sites/presets` menyebut apa yang diatur masing-masing dan apa yang tetap ditolak. Pengecualian di dalamnya selalu
satu aturan, satu path, satu parameter dan satu metode; untuk nama berkas (`REQUEST_BASENAME`) berlaku semua metode.

| Nama | Isi |
|---|---|
| `domain`, `aliases[]` | Nama situs dan nama lain; `*.contoh.id` = tepat satu tingkat |
| `origins[]` | `{scheme, host, port, weight, is_backup}` |
| `origin_options` | `{host_header: site\|origin, response_timeout, connect_timeout, tls_verify, ca_pem, server_name}` |
| `health_check` | `{path, interval, eject_errors}`. `eject_errors: false` = server yang sering menjawab dengan kesalahan tetap dipakai |
| `sticky` | `{mode: off\|cookie}`: pengunjung tetap di server yang sama lewat cookie `__aerish_srv` |
| `maintenance` | `{enabled, until, message, allow_ips[]}`: halaman pemeliharaan untuk semua pengunjung selain `allow_ips` dan `trusted_ips`. Setelah `until` situs terbuka sendiri |
| `compression` | `{enabled, html}`: kompresi jawaban; `html` juga halaman utuh |
| `cache` | `{enabled, paths[], max_mb: 1..65536 (64), stale_if_error: detik (86400)}`: simpan jawaban yang oleh aplikasi ditandai `Cache-Control: public`. `paths` adalah awal alamat dan wajib diisi |
| `routes[]` | Server lain, login atau daftar alamat untuk sebuah path: `{match: prefix\|exact\|regex, path, origins[], origin_options, health_check, sticky, replace_prefix, allow_ips[], block_ips[], auth: {basic, external, any}}`. Isinya dijelaskan di [bawah](#path-dan-login) |
| `mode` | `block` menghentikan serangan, `monitor` mencatat, `off` tidak memeriksa. Aturan buatan sendiri (alamat, negara, batas) berlaku di semua mode |
| `policy` | `basic`, `standard`, `strict` |
| `protection`, `semantic` | Jenis serangan yang diperiksa, `true` atau `false` per jenis (`sqli`, `xss`, `rce`, `fileinclusion`, `protocol`, `scanner`, `injection`, `ssrf`, `session`, `disclosure`); analisis mendalam `{enabled}`. Bawaannya semua menyala |
| `tls`, `tls_min`, `redirect` | HTTPS |
| `access_rules` | `{allow_ips: hanya ini yang boleh masuk, block_ips, trusted_ips: tidak terkena batas tetapi tetap diperiksa}` |
| `geo_block` | `{mode: off\|block\|allow, countries[], unknown: allow\|block}` |
| `vpn_block`, `bot_block`, `challenge`, `dynamic_protection` | VPN dan pusat data; program; pemeriksaan browser; perlindungan di dalam browser. `bot_block.ai_training: true` menolak perayap untuk pelatihan AI, juga tanpa `enabled` |
| `rate_limit` | `{enabled, rate, burst, key: ip\|header\|cookie\|arg\|auth, name}` |
| `rate_rules[]` | Batas per halaman: `{path, path_match, methods[], key, key_name, requests, period, action}` |
| `conn_limit`, `body_limit` | Permintaan bersamaan per alamat; ukuran kiriman |
| `upload_check` | `{mode: off\|monitor\|block, …}`: apakah isi berkas sesuai namanya: formulir, body mentah, dan base64 di JSON atau formulir. Bawaannya mati |
| `websocket` | `{mode: off\|monitor\|block, max_message_kb: 1..4096 (64)}`: periksa pesan di dalam WebSocket. Bawaannya mati |
| `dlp` | Data pribadi di jawaban: `{mode: monitor\|redact\|block, detectors, max_kb}` |
| `rule_exceptions[]` | `{rule_id, path, path_match, param, method, source_ip, scoped, enabled, expires_at, reason}` |
| `path_rules[]`, `bypass_rules[]` | Aturan per halaman; halaman yang tidak diperiksa |
| `custom_rules[]` | `{when: [{field, op, value, name}], action: block\|log\|challenge, enabled, description}`. Paling banyak 8 syarat dan semuanya harus cocok. `field`: `path`, `uri`, `arg`, `header`, `cookie`, `method`, `host`, `country`, `ip`; `op`: `equals`, `prefix`, `contains`, `in` (dengan daftar), `regex`, `regex_i`. Dibaca berurutan; `block` dan `challenge` menghentikan pencarian. Bentuk lama `{field, op, value, name}` tetap diterima dan disimpan apa adanya |
| `security_headers`, `mtls` | Header, sertifikat klien |
| `crs_allowed_methods[]` | Metode HTTP yang dipakai aplikasi. Kosong = GET, HEAD, POST, OPTIONS, PUT, PATCH, DELETE. Method lain di header `X-HTTP-Method-Override` sebuah POST harus ada di daftar ini juga. Dengan `PROPFIND`, situs dianggap WebDAV: header `If` dan `Lock-Token` serta semua jenis berkas lewat PUT diterima, isinya tetap diperiksa |
| `api_security` | Aturan API: `{require_auth, allowed_methods[], json_only, openapi, graphql, jwt}` |
| `api_security.openapi` | `{enabled, check: off\|monitor\|block, only_listed, spec, spec_name}`. `spec` adalah isi dokumen OpenAPI 3 (JSON atau YAML). `enabled` menolak alamat yang tidak tercantum. `check` membandingkan parameter dan isi JSON, `only_listed` juga mencari nama yang tidak disebut di dokumen |
| `api_security.graphql` | `{mode: off\|monitor\|block, paths[] (/graphql), max_depth (15), max_aliases (15), max_root_fields (20), max_batch (10), introspection: allow\|block}`. Batas lain berlaku per query, jadi satu permintaan bisa berisi `max_batch` × `max_aliases` percobaan login |
| `api_security.jwt` | `{mode: off\|monitor\|block, jwks_url atau jwks, issuer, audience[], header, cookie, algorithms[], leeway (60), exempt_paths[]}`. Kunci rahasia bersama (HS256) dan kunci privat ditolak |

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

### Path dan login

`routes[]` mengatur halaman yang dijawab server lain, yang meminta login, atau yang hanya boleh dibuka dari alamat tertentu.
Path yang tidak disebut tetap ke `origins` situs dan terbuka seperti biasa.

| Nama | Isi |
|---|---|
| `match`, `path` | `prefix` (bawaan): path itu dan semua di bawahnya, per segmen: `/admin` mencakup `/admin/users`, tidak `/administrator` dan tidak `/admin.php`. `exact`: hanya path itu. `regex`: pola dari awal path. `/` dengan `prefix` = seluruh situs |
| `origins[]`, `origin_options`, `health_check`, `sticky` | Server khusus untuk path ini, bentuknya sama dengan milik situs. Kosong = server situs |
| `replace_prefix` | Pengganti `path` pada alamat yang diterima server; `/` membuangnya. Hanya untuk `prefix` |
| `allow_ips[]`, `block_ips[]` | Siapa yang boleh dan tidak boleh membuka path ini |
| `auth.basic` | `{realm, users: [{name, password}]}`. Sandi minimal 8 karakter, langsung disimpan sebagai hash (SHA-512 crypt) dan tidak pernah dikirim balik; jawaban hanya berisi `{name, password_set, key}`. Kirim balik `key` itu tanpa `password` untuk mempertahankan sandinya. `{name, hash}` menerima baris htpasswd. Paling banyak 50 sandi baru sekali simpan |
| `auth.external` | `{url, signin, signin_param (rd), method, request_headers[], response_headers[], always_set_cookie, timeout: 1..60 detik (5), tls_verify}`: WAF bertanya ke `url` untuk setiap permintaan; hanya 2xx yang membuka pintu. Untuk oauth2-proxy, Authelia dan Authentik. Variabel seperti `$escaped_request_uri` ditulis setelah tanda tanya; di tempat yang salah ditolak |
| `auth.any` | Kalau `basic` dan `external` dipakai bersama: `true` = salah satu cukup |

- **Urutan tidak perlu diatur.** Console mengurutkan saat menyimpan: `exact` dulu, lalu path terpanjang. Pola (`regex`) yang bisa bertemu path dengan penjagaan berbeda ditolak, begitu juga pola yang tidak akan pernah cocok karena tidak diawali `/`.
- **Setiap path hanya mendapat penjagaan yang ditulis untuknya.** `/admin/health` tanpa `auth` terbuka walaupun `/admin` meminta login. Begitu juga `/admin` sebagai `exact`, `/Admin`, dan `/app` dengan
  `replace_prefix: "/"` ke server yang sama, karena `/app/admin` sampai ke `/admin`. Console memperingatkannya di `warnings`, dan kalau persetujuan orang kedua aktif, perubahan seperti itu perlu disetujui.
- **Daftar `users` yang kosong menutup path itu**, tidak membukanya.
- Cara tulis lain dari path yang dijaga (`/ADMIN`, `//admin`, `/%61dmin`, `/admin/`, `/index.php/admin`) ditolak, bukan dibiarkan lewat.
- Login dan daftar alamat berlaku di semua mode situs, juga `monitor`. Tidak ada mode "hanya catat".

Contoh: `/api` ke server lain tanpa awalan `/api`, dan `/admin` dengan nama dan kata sandi.

```bash
curl -X PATCH -H "Authorization: Bearer $AERISH_TOKEN" -H "Content-Type: application/json" -d '{"routes":[
  {"path":"/api","origins":[{"scheme":"http","host":"10.0.0.9","port":8080}],"replace_prefix":"/"},
  {"path":"/admin","auth":{"basic":{"users":[{"name":"ana","password":"<kata sandi>"}]}}}]}' \
  https://console.contoh.id/api/sites/<id>
```

Contoh: oauth2-proxy di depan seluruh situs. Path `/oauth2` milik layanan itu sendiri dan harus tetap terbuka.

```json
{"routes":[
  {"path":"/","auth":{"external":{"url":"http://oauth2-proxy:4180/oauth2/auth","signin":"/oauth2/start?rd=$escaped_request_uri",
    "response_headers":["X-Auth-Request-User","X-Auth-Request-Email"]}}},
  {"path":"/oauth2","origins":[{"scheme":"http","host":"oauth2-proxy","port":4180}],"origin_options":{"host_header":"site"}}]}
```

### Berkas log keamanan

Satu kejadian per baris (JSON) di `blocked-<tanggal>.jsonl` dan `detected-<tanggal>.jsonl`; angka lalu lintas per menit di
`stats-<tanggal>.jsonl`. Isinya waktu, situs, metode, jalur, alamat, negara, tindakan, jenis, nomor aturan, nama kolom yang
cocok, dan alasan. **Isi kiriman, kata sandi, cookie, dan isi parameter alamat tidak pernah disimpan.**

Angka untuk Prometheus: [Pemantauan](pemantauan.md).
