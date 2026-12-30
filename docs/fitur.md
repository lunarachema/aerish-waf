# Apa yang bisa dinyalakan?

[English](en/features.md)

Situs baru sudah terlindung dari serangan umum tanpa halaman ini. Di sini ada tambahan untuk kebutuhan tertentu. Semuanya **mati sampai Anda menyalakannya**, kecuali tambalan virtual.

**Selalu dengan urutan yang sama:**

1. Di Console buka **Situs**, pilih situsnya, buka topiknya.
2. Pilih **Hanya pantau** kalau ada, lalu simpan. Pengunjung tidak merasakan apa pun.
3. Beberapa hari kemudian buka **Kejadian**. Ada pengunjung biasa di sana? Longgarkan angkanya, atau buat [pengecualian](salah-blokir.md).
4. Baru sesudah itu pilih **Blokir**. Kalau ternyata salah, kembalikan ke **Hanya pantau**: berlaku dalam beberapa detik, tanpa mulai ulang.

| Fitur | Untuk siapa | Topik di halaman situs | Bisa pantau dulu |
| --- | --- | --- | --- |
| [Kompresi](#kompresi) | Situs yang lambat dibuka di ponsel | Kecepatan | tidak perlu |
| [Simpanan jawaban](#simpanan-jawaban) | Server aplikasi yang sibuk melayani gambar dan CSS | Kecepatan | tidak, uji satu folder dulu |
| [Pengunjung tetap di satu server](#beberapa-server) | Dua server aplikasi atau lebih | Alamat dan server | tidak perlu |
| [Halaman pemeliharaan](#halaman-pemeliharaan) | Saat memperbarui aplikasi | Alamat dan server | alamat Anda sendiri dikecualikan |
| [Path dan login](#path-dan-login) | Halaman admin, API di server lain | Path dan login | tidak, coba di alamat baru dulu |
| [GraphQL](#graphql) | Aplikasi dengan `/graphql` | API | ya |
| [Token (JWT)](#token-jwt) | API dengan Auth0, Keycloak, Microsoft, Google, dan lainnya | API | ya |
| [WebSocket](#websocket) | Chat, daftar langsung, permainan | Perlindungan serangan | ya |
| [Aturan sendiri](#aturan-sendiri) | Celah yang belum bisa ditambal, bot yang mengganggu | Aturan Anda sendiri | ya |
| [Perayap AI](#perayap-ai) | Yang tidak mau isinya dipakai melatih AI | Batas dan bot | tidak |
| [Tambalan virtual](#tambalan-virtual) | Semua; sudah menyala | Sistem | mengikuti mode situs |
| [CrowdSec](#crowdsec) | Yang sudah memakai CrowdSec | di luar Console | ya |

Di perintah contoh, ganti `www.contoh.id` dengan situs Anda. Di Kubernetes sebagian besar juga ada di halaman **Kubernetes**: [panduan](../deployment/kubernetes/README.md).

## Panduan per aplikasi

[WordPress](aplikasi/wordpress.md) · [Nextcloud](aplikasi/nextcloud.md) · [Laravel](aplikasi/laravel.md) · [Next.js](aplikasi/nextjs.md)

## Kompresi

CSS, JavaScript, SVG, dan data JSON dikirim dalam bentuk gzip kalau server aplikasi belum melakukannya. 100 KB JavaScript menjadi sekitar 36 KB.

- **Nyalakan:** **Kecepatan**, **Kompresi jawaban**.
- **Periksa:** harus muncul `content-encoding: gzip`.

  ```bash
  curl -s -o /dev/null -D - -H 'Accept-Encoding: gzip' https://www.contoh.id/assets/app.css | grep -i '^content-encoding'
  ```

- **Kompresi juga halaman utuh (HTML)** adalah pilihan terpisah, dan biasanya sebaiknya tetap mati. Dari besarnya halaman terkompresi, penyerang bisa menebak rahasia di halaman yang juga menampilkan teks pilihannya, misalnya
  kata pencarian (BREACH).
- **Batas:** jawaban di bawah 1400 byte dan yang sudah dikompresi server Anda dibiarkan. Hanya gzip, tidak ada Brotli.

## Simpanan jawaban

WAF menyimpan berkas yang sama untuk semua orang di memorinya. Server aplikasi lebih ringan, dan berkas itu tetap tampil sampai satu hari walaupun server aplikasi mati.

**Bahayanya:** apa yang disimpan dilihat semua orang. WAF tidak melihat cookie; ia percaya pada aplikasi. Kalau aplikasi menandai halaman "Akun saya" sebagai `public`, orang lain bisa melihatnya.

| Boleh | Jangan |
| --- | --- |
| `/assets/`, `/build/`, `/_next/static/`, `/images/` | `/`, `/akun/`, `/keranjang/`, `/api/`, halaman di balik login |

- **Nyalakan:** **Kecepatan**, **Simpan jawaban di memori**. Di **Folder yang disimpan** isi satu folder dulu, misalnya `/assets/`.
- **Aplikasi harus setuju:** hanya jawaban dengan `Cache-Control: public, max-age=...` (atau `s-maxage`) yang disimpan. `max-age` tanpa `public` tidak cukup. Di nginx, tambahkan ini di `location` yang sudah melayani folder itu:

  ```nginx
  add_header Cache-Control "public, max-age=86400";
  ```

- **Periksa:** jalankan dua kali. Pertama `miss`, lalu `hit`.

  ```bash
  curl -s -o /dev/null -D - https://www.contoh.id/assets/app.css | grep -i '^x-aerish-cache'
  ```

  Selalu `miss`? Aplikasi tidak menandainya `public`, atau jawabannya membawa `Set-Cookie`. Alamat dengan `?`, misalnya `app.css?ver=2`, baru disimpan pada kunjungan kedua. Tidak muncul sama sekali? Foldernya tidak ada di daftar.
- **Mengganti berkas dengan nama yang sama:** tekan **Kosongkan simpanan**. Browser pengunjung tetap memakai salinannya sendiri sampai `max-age` habis, jadi nama baru di setiap versi lebih aman.
- **Batas:** hanya `GET` dan jawaban 200 sampai 1 MB, di memori, jadi kosong sesudah mulai ulang. Bawaannya 64 MB per situs. Semua situs bersama memakai paling banyak seperdelapan `WAF_MEMORY`, jadi 128 MB dari bawaan 1 GB (`RESPONSE_CACHE_MB` di `.env`).
  Halaman yang butuh token atau sertifikat klien tidak pernah disimpan.

## Beberapa server

Tambahkan server kedua di **Alamat dan server**, **Tambah server**. Beban dibagi, dan server yang mati dilewati dengan sendirinya.

- **Pengunjung tetap di server yang sama:** nyalakan kalau pengunjung tiba-tiba keluar dari login atau keranjangnya kosong. Itu tanda aplikasi menyimpan sesi di servernya sendiri. WAF memasang cookie `__aerish_srv`, yang tidak
  berisi alamat server. Kalau server itu mati, pengunjung pindah ke yang lain dan perlu login lagi.
- **Periksa:** harus muncul `__aerish_srv`.

  ```bash
  curl -s -o /dev/null -D - https://www.contoh.id/ | grep -i '__aerish_srv'
  ```

- **Lewati server yang sering menjawab dengan kesalahan** (di **Rincian koneksi**) sudah menyala. Server terakhir tidak pernah dilewati.
- **Batas:** program yang tidak menyimpan cookie, misalnya sebagian aplikasi ponsel, tetap dibagi rata. Lebih baik simpan sesi di Redis atau database kalau aplikasinya bisa.

## Halaman pemeliharaan

- **Nyalakan:** **Alamat dan server**, **Tampilkan halaman pemeliharaan**. Isi **Alamat ini tetap melihat situs** dengan alamat IP Anda, supaya bisa memeriksa hasil kerja. **Sampai** membuka situs dengan sendirinya.
- **Periksa** dari alamat lain, misalnya ponsel tanpa Wi-Fi. Atau harus muncul `503`:

  ```bash
  curl -s -o /dev/null -w '%{http_code}\n' https://www.contoh.id/
  ```

- Mesin pencari diberi tahu bahwa ini sementara (`Retry-After`), dan sertifikat tetap diperpanjang.
- **Batas:** API dan webhook juga mendapat 503. Penyedia pembayaran biasanya mengirim ulang; periksa kebiasaan penyedia Anda.

## Path dan login

Dua hal di satu tempat: **login di depan sebuah halaman**, dan **server lain untuk sebuah path**. Topik **Path dan login**, **Tambah path**.

**Kata sandi di depan halaman admin**

1. Path `/admin` (juga mencakup `/admin/users`, tidak `/administrator`), **Minta login?** pilih **Nama dan kata sandi**, tambah orangnya.
2. **Periksa:** tanpa kata sandi `401`, dengan kata sandi `200`.

   ```bash
   curl -s -o /dev/null -w '%{http_code}\n' https://www.contoh.id/admin
   curl -s -o /dev/null -w '%{http_code}\n' -u ana https://www.contoh.id/admin
   ```

**API di server lain:** path `/api`, **Siapa yang menjawab?** pilih **Server lain**. Dengan **Tanpa path ini**, server itu menerima `/users` saat pengunjung membuka `/api/users`.

**Satu login untuk banyak aplikasi, dengan verifikasi dua langkah:** pilih **Layanan login**: oauth2-proxy, Authelia, atau Authentik, yang Anda jalankan sendiri. Alamatnya sudah terisi. Hubungkan kontainernya ke `aerish_edge` dan
tulis namanya di `APP_CONTAINERS`. Contoh lengkap: [API Console](19-console-api.md#path-dan-login).

- **Tidak ada pantau dulu.** Login berlaku segera, juga di mode Hanya pantau. Coba dulu di path yang belum dipakai siapa pun.
- **Aplikasi ponsel, webhook, dan pemberitahuan pembayaran tidak bisa login.** Beri alamat mereka entri sendiri tanpa login, misalnya `/admin/webhook`. Console memperingatkan bahwa entri itu terbuka.
- Nyalakan HTTPS dulu; tanpa itu kata sandi terbaca di jaringan.
- Kalau layanan login mati, tidak ada yang bisa masuk.

## GraphQL

Satu permintaan GraphQL bisa berisi seratus percobaan kata sandi, atau meminta data begitu dalam sampai server macet. Batas permintaan biasa tidak melihatnya.

- **Nyalakan:** **API**, **GraphQL**, **Hanya pantau**. Biarkan angkanya kosong untuk mulai: kedalaman 15, field teratas 20, alias 15, 10 query per permintaan.
- **Orang masuk lewat GraphQL?** Isi **Query per permintaan** dengan `1`. Batas lain dihitung per query.
- **Tolak pertanyaan tentang skema** untuk API yang tidak terbuka bagi pengembang lain. GraphiQL lalu tidak jalan di situs ini.
- **Periksa:** 20 alias. Saat memantau, kejadian **Kueri GraphQL ditolak** tercatat; saat memblokir, jawabannya `403`.

  ```bash
  Q=$(printf 'a%s:__typename ' $(seq 20))
  curl -s -o /dev/null -w '%{http_code}\n' -H 'Content-Type: application/json' -d "{\"query\":\"{$Q}\"}" https://www.contoh.id/graphql
  ```

- **Batas:** query yang dikirim lewat WebSocket, dan *persisted query* tanpa teks, tidak dihitung. Saat memblokir, permintaan yang dikompresi atau lebih dari 4 MB ikut ditolak (formulir dengan berkas boleh lebih besar).

## Token (JWT)

Hanya permintaan dengan token sah dari layanan login Anda yang sampai ke API. Aplikasi tetap harus memeriksa **apa** yang boleh dilakukan orang itu.

- **Nyalakan:** **API**, **Token login bertanda tangan (JWT)**, **Hanya pantau**, lalu isi dari tabel ini:

| Layanan | Alamat kunci publik | Penerbit (iss) | Audience (aud) |
| --- | --- | --- | --- |
| [Auth0](https://auth0.com/docs/secure/tokens/json-web-tokens/locate-json-web-key-sets) | `https://NAMA.auth0.com/.well-known/jwks.json` | `https://NAMA.auth0.com/` | *Identifier* API Anda |
| [Keycloak](https://www.keycloak.org/securing-apps/oidc-layers) | `https://HOST/realms/NAMA/protocol/openid-connect/certs` | `https://HOST/realms/NAMA` | lihat di token |
| [Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens) (token v2.0) | `https://login.microsoftonline.com/TENANT/discovery/v2.0/keys` | `https://login.microsoftonline.com/TENANT/v2.0` | ID aplikasi API Anda |
| [Google](https://accounts.google.com/.well-known/openid-configuration) (ID token) | `https://www.googleapis.com/oauth2/v3/certs` | `https://accounts.google.com` | *Client ID* |
| [Amazon Cognito](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html) | `https://cognito-idp.WILAYAH.amazonaws.com/POOL/.well-known/jwks.json` | `https://cognito-idp.WILAYAH.amazonaws.com/POOL` | *Client ID* untuk ID token. Access token tidak punya `aud`: kosongkan |
| [Firebase](https://firebase.google.com/docs/auth/admin/verify-id-tokens) | `https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com` | `https://securetoken.google.com/PROYEK` | ID proyek |
| [Supabase](https://supabase.com/docs/guides/auth/signing-keys) | `https://PROYEK.supabase.co/auth/v1/.well-known/jwks.json` | `https://PROYEK.supabase.co/auth/v1` | `authenticated` |

  Diambil dari dokumentasi masing-masing pada 30 Desember 2026. Belum dicoba dengan token asli mereka, jadi cocokkan dengan token Anda sendiri (perlu `jq`):

  ```bash
  read -rsp 'Token: ' TOKEN
  ```

  ```bash
  echo "$TOKEN" | jq -R 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson | {iss, aud}'
  ```

- **Isi audience.** Google dan Microsoft menandatangani token banyak aplikasi dengan kunci yang sama. Tanpa audience, token aplikasi lain juga diterima.
- **Halaman tanpa token:** halaman login, webhook, dan pemeriksaan kesehatan, misalnya `/login`. Sisanya, juga halaman biasa, membutuhkan token.
- **Token di dalam cookie?** Isi **Nama cookie** di **Selengkapnya tentang token**.
- **Periksa** sesudah memilih Blokir: tanpa token `401`, dengan token `200`. Saat memantau, lihat kejadian **Token masuk tidak sah**; sebabnya tertulis di sana.

  ```bash
  curl -s -o /dev/null -w '%{http_code}\n' https://www.contoh.id/api/pesanan
  curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" https://www.contoh.id/api/pesanan
  ```

- **Batas:** token dengan rahasia bersama (HS256) tidak bisa diperiksa; proyek Supabase lama masih memakainya. Token yang ditarik penyedia tetap berlaku sampai waktunya habis. Kalau server WAF tidak bisa membuka alamat kunci dan belum pernah
  mengambilnya, semua permintaan mendapat 503; tempel kuncinya di **Atau tempel kunci publiknya** kalau itu tidak boleh terjadi.

## WebSocket

Tanpa ini hanya pembukaan koneksi yang diperiksa, pesan di dalamnya lewat begitu saja.

- **Nyalakan:** **Perlindungan serangan**, **Pesan di dalam WebSocket**, **Hanya pantau**.
- **Periksa** di konsol browser, di halaman situs Anda (ganti alamat `/ws`). Saat memblokir muncul `1008`; saat memantau muncul kejadian.

  ```js
  s = new WebSocket('wss://' + location.host + '/ws'); s.onopen = () => s.send('{"text":"\' OR 1=1--"}'); s.onclose = (e) => console.log(e.code)
  ```

- **Tetap di Hanya pantau** untuk terminal, konsol SQL, dan editor kode di browser. Dari 199 pesan wajar dalam uji kami, tingkat Standar menolak 18, hampir semuanya perintah atau kode yang ditempel ke chat.
- **Batas:** satu pesan paling besar 64 KB (bisa diubah), saat memblokir pesan yang lebih besar memutus koneksi. Pesan biner yang bukan teks lewat tanpa diperiksa. Serangan yang dibagi ke beberapa pesan tidak dikenali. Kompresi WebSocket
  dimatikan, jadi pesan memakan lebih banyak bandwidth.

## Aturan sendiri

Untuk hal yang hanya Anda yang tahu: plugin yang bocor, bot tertentu, API lama yang mau ditutup. **Aturan Anda sendiri**, **Tambah aturan**. Semua syarat harus cocok, paling banyak 8.
Mulai dengan **Hanya catat**, lihat **Kejadian**, lalu ganti ke **Tolak**.

| Guna | Kalau | Dan kalau | Lalu |
| --- | --- | --- | --- |
| 1. PHP di folder unggahan WordPress: hampir selalu pintu belakang | Alamat halaman cocok dengan pola (tanpa membedakan huruf) `^/wp-content/uploads/.*\.php` | | Tolak |
| 2. XML-RPC, kalau tidak memakai aplikasi ponsel WordPress atau Jetpack | Alamat halaman sama persis dengan `/xmlrpc.php` | | Tolak |
| 3. Celah di sebuah plugin sampai diperbarui | Alamat halaman: halaman ini atau di bawahnya, `/wp-json/contoh/v1/import` | Metode permintaan: `POST`, `PUT` | Tolak |
| 4. Webhook tanpa tanda tangan. Benar tidaknya tanda tangan tetap diperiksa aplikasi | Alamat halaman: `/webhook/bayar` | Header permintaan `X-Signature` tidak ada atau kosong | Tolak |
| 5. Mode debug dari luar | Parameter di alamat `debug`: salah satu dari `1`, `true`, `on` | | Tolak |
| 6. Bot yang membebani pencarian | Alamat halaman: `/cari` | Header permintaan `User-Agent` berisi `ContohBot` | Tolak |
| 7. Login dari negara tempat Anda tidak punya pengguna | Alamat halaman: `/login` | Negara: salah satu dari pilihan Anda | Periksa browser |
| 8. Pendaftaran palsu oleh program | Alamat halaman: `/daftar` | | Periksa browser |
| 9. Siapa yang masih memakai API lama? | Alamat halaman: `/api/v1` | | Hanya catat |
| 10. Ada yang mencari salinan situs Anda | Alamat halaman cocok dengan pola `^/[^/]+\.(zip\|7z\|rar\|tar\|tgz\|gz)$` | | Hanya catat |

Kesepuluhnya dicoba di mesin WAF dengan permintaan yang harus kena dan yang harus lolos.

<details>
<summary>Kesepuluh aturan sebagai JSON, untuk API</summary>

Simpan sebagai `aturan.json`. **Perintah ini mengganti semua aturan sendiri di situs itu**, jadi hapus yang tidak dipakai dan tambahkan yang sudah ada.
Aturan tanpa `action` langsung menolak. Tulis `"action": "log"` di aturan itu kalau mau mencatat dulu.

```json
{"custom_rules": [
  {"description": "PHP di folder unggahan", "when": [{"field": "path", "op": "regex_i", "value": "^/wp-content/uploads/.*\\.php"}]},
  {"description": "XML-RPC ditutup", "when": [{"field": "path", "op": "equals", "value": "/xmlrpc.php"}]},
  {"description": "Celah plugin contoh, sampai diperbarui", "when": [{"field": "path", "op": "prefix", "value": "/wp-json/contoh/v1/import"}, {"field": "method", "op": "in", "value": ["POST", "PUT"]}]},
  {"description": "Webhook tanpa tanda tangan", "when": [{"field": "path", "op": "prefix", "value": "/webhook/bayar"}, {"field": "header", "name": "X-Signature", "op": "equals", "value": ""}]},
  {"description": "Mode debug dari luar", "when": [{"field": "arg", "name": "debug", "op": "in", "value": ["1", "true", "on"]}]},
  {"description": "Bot contoh di halaman cari", "when": [{"field": "path", "op": "prefix", "value": "/cari"}, {"field": "header", "name": "User-Agent", "op": "contains", "value": "ContohBot"}]},
  {"description": "Login dari negara tanpa pengguna", "action": "challenge", "when": [{"field": "path", "op": "prefix", "value": "/login"}, {"field": "country", "op": "in", "value": ["AQ", ""]}]},
  {"description": "Halaman daftar", "action": "challenge", "when": [{"field": "path", "op": "prefix", "value": "/daftar"}]},
  {"description": "Siapa masih memakai API lama", "action": "log", "when": [{"field": "path", "op": "prefix", "value": "/api/v1"}]},
  {"description": "Salinan situs di folder utama", "action": "log", "when": [{"field": "path", "op": "regex_i", "value": "^/[^/]+\\.(zip|7z|rar|tar|tgz|gz)$"}]}
]}
```

Jalankan di server WAF. [Kunci API](19-console-api.md#masuk) dengan peran `operator` dibuat di halaman **Pengguna**, dan `ID-SITUS` ada di alamat browser saat situsnya dibuka.

```bash
read -rsp 'Kunci API: ' AERISH_TOKEN
```

```bash
curl -X PATCH -H "Authorization: Bearer $AERISH_TOKEN" -H "Content-Type: application/json" -d @aturan.json http://127.0.0.1:4000/api/sites/ID-SITUS
```

Negara ditulis dengan kode dua huruf (`AQ` hanya contoh), dan `""` berarti tidak diketahui. Semua isian: [API Console](19-console-api.md#pengaturan-situs).
</details>

- **Periksa browser** tidak bisa dilewati aplikasi ponsel dan program lain. Jangan pakai di `/api`.
- **Aturan sendiri berlaku di semua mode**, juga saat situs di Hanya pantau.
- Dibaca dari atas ke bawah; taruh yang menolak di atas yang memeriksa browser.
- **Batas:** isian formulir (POST) tidak bisa dijadikan syarat, hanya parameter di alamat, header, dan cookie.

## Perayap AI

Menolak program yang mengaku mengumpulkan halaman untuk melatih AI: GPTBot, ClaudeBot, CCBot, Bytespider, dan lainnya. Mesin pencari dan asisten yang membuka satu halaman untuk seseorang tidak ditolak.

- **Nyalakan:** **Batas dan bot**, **Tolak perayap untuk pelatihan AI**. Berlaku segera, juga saat situs di Hanya pantau.
- **Periksa:** `403`, dan `/robots.txt` tetap `200` atau `404` dari aplikasi Anda.

  ```bash
  curl -s -o /dev/null -w '%{http_code}\n' -A 'GPTBot/1.2' https://www.contoh.id/
  curl -s -o /dev/null -w '%{http_code}\n' -A 'GPTBot/1.2' https://www.contoh.id/robots.txt
  ```

- **Batas:** hanya yang menyebut namanya. Program yang menyamar sebagai browser tidak dikenali; terhadap itu bantu dengan batas permintaan. Tulis juga di `robots.txt`.

## Tambalan virtual

Aturan khusus untuk satu celah yang sudah dikenal di perangkat lunak di belakang WAF, sampai Anda sempat memperbaruinya. **Sudah menyala di semua situs** dan mengikuti modenya: Hanya pantau mencatat, Blokir menolak.
Tambalan membeli waktu, bukan pengganti pembaruan: penyerang mencari bentuk lain.

| Celah | Perangkat lunak | Yang terjadi |
| --- | --- | --- |
| CVE-2026-109618, CVE-2026-109619 (PHP2Shell) | PHP | ditolak |
| CVE-2026-115560, CVE-2026-126714 (phpAfterShell) | PHP | jalan masuk yang biasa ditolak; perbarui PHP |
| CVE-2026-132825 (Ruby2Shell) | Ruby (Rack) | ditolak |
| CVE-2026-114938 (Java4Shell) | Java | hanya dicatat, karena token yang wajar bisa mirip |

- **Periksa:** halaman **Sistem**, baris **Tambalan virtual dipakai**. Permintaan ini mendapat `403` di mode Blokir:

  ```bash
  curl -s -o /dev/null -w '%{http_code}\n' -F 'PHP_SESSION_UPLOAD_PROGRESS=1' -F 'file=isi;filename=a.txt' https://www.contoh.id/
  ```

- **Aplikasi PHP Anda menampilkan kemajuan unggahan** dengan `session.upload_progress`? Ia mengirim isian yang sama dan ikut ditolak (aturan 10063). Perbarui PHP dulu, lalu beri pengecualian hanya untuk halaman unggahnya: **Perlindungan serangan**,
  **Pengecualian**, **Tambah pengecualian**, cari `10063` dan centang hasilnya, alamat halaman misalnya `/unggah.php`, **Hanya alamat ini**, dan di **Lebih rinci** metode `POST`.
- **Tambalan baru masuk bersama versi baru:** `./aerish upgrade`. Di antara dua versi, ganti satu berkas saja:

  ```bash
  cd /opt/aerish-waf/deployment/local/waf
  curl -fLo vpatch.new https://raw.githubusercontent.com/lunarachema/aerish-waf/main/deployment/local/waf/aerish-vpatch.conf && cp vpatch.new aerish-vpatch.conf
  rm -f vpatch.new
  ```

  WAF membacanya dalam beberapa detik, tanpa mulai ulang. Kalau berkas baru itu salah, aturan lama tetap
  dipakai dan halaman **Sistem** menyebut sebabnya. Memasang dari kode sumber dengan git? Sebelum pindah ke versi berikutnya, kembalikan berkas itu: `git checkout -- deployment/local/waf/aerish-vpatch.conf`.
  Di Kubernetes berkasnya ada di dalam image, jadi hanya lewat versi baru.
- **Batas:** situs di mode Mati dan halaman tanpa pemeriksaan tidak mendapat tambalan.

## CrowdSec

Sudah memakai [CrowdSec](https://docs.crowdsec.net) untuk SSH atau email? Sebuah skrip kecil menjadikan keputusannya blokir sementara di WAF, dan sebuah parser membuat CrowdSec belajar dari serangan yang ditolak WAF. Mulai dengan `DRY_RUN=true`: skrip hanya
menyebut apa yang akan ia lakukan. Bawaannya hanya keputusan CrowdSec Anda sendiri, bukan daftar komunitas. Cara memasang dan batasnya: [CrowdSec dan Aerish WAF](../deployment/integrations/crowdsec/README.md) (bahasa Inggris).
