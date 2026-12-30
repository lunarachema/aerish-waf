# Pindah dari ModSecurity, NGINX, atau Apache

[English](en/moving-from-modsecurity.md) · [Panduan server](../deployment/server/README.md) · [Panduan Kubernetes](../deployment/kubernetes/README.md) · [Perbandingan](perbandingan.md)

Untuk satu server dengan NGINX atau Apache di depan aplikasi, dengan atau tanpa ModSecurity. Aerish WAF dipasang dulu di **belakang** yang
lama, hanya memantau. Kalau sudah cocok, ia mengambil alih port 80 dan 443. Sebelum itu, kembali cukup satu baris.

Semua perintah dijalankan sebagai root di server itu (`sudo -i`). `./aerish` dan `.env` ada di `/opt/aerish-waf/deployment/server`. Ganti
`www.contoh.id` dan port aplikasi dengan milik Anda.

## Yang perlu diketahui dulu

- **Baris `SecRule` tidak bisa diimpor.** Pengecualian dibuat ulang di Console, dan itu biasanya lebih sedikit dari yang lama: lihat
  [tabelnya](#pengecualian-dan-secrule).
- **Aturan CRS-nya sama:** OWASP CRS 4.25.3, dengan nomor aturan yang sama. Beberapa dilonggarkan, dan ada aturan tambahan.
- **NGINX atau Apache tetap diperlukan** kalau ia menyajikan berkas, menjalankan PHP, atau memakai `rewrite`, `return`, dan `error_page`. Aerish WAF hanya
  meneruskan permintaan.
- **Tidak ada:** HTTP/3, penerusan TCP atau UDP (`stream`), port pengunjung selain satu port HTTP dan satu port HTTPS, plugin CRS, dan log audit berisi
  seluruh isi permintaan.

## 1. Pasang berdampingan

Simpan dulu pengaturan yang lama. Untuk Apache, foldernya `/etc/apache2` atau `/etc/httpd`:

```bash
cp -a /etc/nginx /root/nginx-lama
```

Ambil dan buka paketnya seperti di [panduan server](../deployment/server/README.md#pasang), tetapi **sebelum** `./aerish install` tentukan port yang masih kosong:

```bash
cd /opt/aerish-waf/deployment/server
cp .env.example .env
sed -i 's/^WAF_HTTP_PORT=.*/WAF_HTTP_PORT=8081/; s/^WAF_HTTPS_PORT=.*/WAF_HTTPS_PORT=8444/' .env
echo 'WAF_BIND=127.0.0.1' >> .env
./aerish install
```

Sekarang WAF hanya bisa dicapai dari server ini sendiri, di `127.0.0.1:8081`. Pengunjung belum merasakan apa pun.

## 2. Daftarkan situsnya

Di Console, **Situs → Tambah situs**:

| Langkah | Isi |
| --- | --- |
| Domain | nama pertama di `server_name` atau `ServerName` |
| Nama lain situs ini | **semua nama lainnya**, juga dengan atau tanpa `www`. Nama yang tidak terdaftar dijawab 404 |
| Server | `host.docker.internal`, dan port aplikasinya. Aplikasi di kontainer: [begini caranya](../deployment/server/README.md#lindungi-situs-pertama) |
| Jenis aplikasi | pilih kalau ada: WordPress, Laravel, Next.js, Nextcloud, Moodle, API |
| Mode | **Pantau dulu** |
| HTTPS | **Tanpa HTTPS**, untuk sementara. Yang lama masih mengurusnya |

Aplikasinya harus mendengarkan di `0.0.0.0`, bukan hanya `127.0.0.1`. **Tanpa firewall, port itu lalu terbuka untuk seluruh internet**, dan orang bisa
melewati WAF. Dengan ufw, izinkan jaringan WAF, dan hanya itu. Ganti 3000 dengan port aplikasi:

```bash
for n in $(docker network inspect aerish_edge aerish_control -f '{{(index .IPAM.Config 0).Subnet}}'); do
  ufw allow from $n to any port 3000 proto tcp
done
```

Periksa dari komputer lain: `curl -m 5 http://ALAMAT-SERVER:3000/` tidak boleh mendapat jawaban.

Buka situsnya, **Alamat dan server**, lalu tekan **Uji**: WAF harus bisa mencapai aplikasinya.

**Samakan dua batas sekarang.** Keduanya berlaku juga selama WAF hanya memantau:

- Unggahan lebih dari 50 MB ditolak (413). `client_max_body_size` atau `LimitRequestBody` Anda lebih besar? Isi **Batas dan bot → Unggahan terbesar (MB)**.
- Jawaban aplikasi ditunggu 60 detik. `proxy_read_timeout` atau `ProxyTimeout` Anda lebih lama? Isi **Alamat dan server → Rincian koneksi → Tunggu jawaban
  (detik)**.

<details>
<summary><b>NGINX atau Apache sendiri yang menyajikan berkas atau PHP</b></summary>

Pindahkan isinya ke blok kedua di port lain, tanpa HTTPS. WAF meneruskan ke `host.docker.internal` port `8082`.

```nginx
server {
    listen 8082;
    server_name www.contoh.id;
    set_real_ip_from 172.18.0.0/16;      # jaringan WAF, dari perintah di atas; satu baris per jaringan
    real_ip_header X-Forwarded-For;
    root /var/www/situs;
    # ... location, fastcgi_pass, rewrite, dan seterusnya, seperti di blok lama
}
```

Di Apache: `Listen 8082`, `<VirtualHost *:8082>` dengan isi yang lama, dan modul `remoteip` (Debian dan Ubuntu: `a2enmod remoteip`):

```apache
RemoteIPHeader X-Forwarded-For
RemoteIPInternalProxy 172.18.0.0/16
```

- Port 8082 tidak boleh terbuka ke internet. Ulangi perintah ufw dan pemeriksaan di atas untuk port ini.
- Aplikasi PHP tahu bahwa pengunjung memakai HTTPS dari header `X-Forwarded-Proto`. Kalau aplikasinya hanya membaca variabel `HTTPS`, tambahkan
  di NGINX `fastcgi_param HTTPS on;`, atau di Apache `SetEnvIf X-Forwarded-Proto https HTTPS=on`.

</details>

## 3. Lewatkan pengunjung ke WAF

**Beri tahu WAF dulu siapa yang di depannya.** Tanpa ini semua pengunjung tampak beralamat sama, dan aplikasi mengira mereka tidak memakai HTTPS:
banyak aplikasi lalu mengalihkan tanpa henti.

```bash
G=$(docker network inspect aerish_edge aerish_control -f '{{(index .IPAM.Config 0).Gateway}}' | paste -sd, -)
sed -i "s/^HTTP_TRUSTED_PROXIES=.*/HTTP_TRUSTED_PROXIES=$G/" .env
grep HTTP_TRUSTED_PROXIES .env
./aerish start
```

Hasilnya dua alamat, misalnya `172.18.0.1,172.19.0.1`: server ini, dilihat dari jaringan Docker.

**Lalu ubah tujuannya.** Di blok yang lama, sertifikat dan ModSecurity tetap seperti semula.

**NGINX.** Baris `map` di luar `server`:

```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
```

Di dalam `server`, ganti `location /`. **Blok `location` lain, misalnya untuk `.php` atau gambar, menang atas `location /` dan tidak lewat WAF.** Pindahkan ke
server belakang, atau hapus. Hanya `/.well-known/acme-challenge/` milik certbot yang tetap:

```nginx
location / {
    proxy_pass http://127.0.0.1:8081;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
}
```

```bash
nginx -t && nginx -s reload
```

**Apache.** Perlu modul `proxy`, `proxy_http`, dan `headers` (Debian dan Ubuntu: `a2enmod proxy proxy_http headers`). Di dalam `<VirtualHost *:443>`,
sebagai ganti `ProxyPass` yang lama:

```apache
ProxyPreserveHost On
RequestHeader set X-Forwarded-Proto "https"
ProxyPass "/" "http://127.0.0.1:8081/"
ProxyPassReverse "/" "http://127.0.0.1:8081/"
```

```bash
apachectl configtest && apachectl graceful
```

Aplikasinya memakai WebSocket? Tambahkan `upgrade=websocket` di akhir baris `ProxyPass` (Apache 2.4.47 atau lebih baru).

**Periksa.** Buka situsnya seperti biasa, masuk, dan unggah sesuatu. Lalu kirim serangan contoh yang tidak berbahaya, dari komputer Anda, bukan dari server:

```bash
curl -o /dev/null -w '%{http_code}\n' "https://www.contoh.id/?id=1%27%20OR%20%271%27=%271"
```

Di Console, halaman **Kejadian**, ia muncul sebagai **Hanya dicatat**, dan **Asal** berisi alamat Anda sendiri. Berisi salah satu alamat dari `.env`? Header
`X-Forwarded-For` di atas belum terpasang. Jawabannya 403? ModSecurity sudah menolaknya dan WAF tidak melihatnya. Ubah ModSecurity ke `DetectionOnly`
selama percobaan ini.

**Tidak jalan?** Kembalikan `proxy_pass` atau `ProxyPass` ke tujuan yang lama dan muat ulang. Selesai.

## 4. Bandingkan beberapa hari

ModSecurity tetap memblokir, WAF mencatat yang diloloskannya. Sekali sehari buka **Kejadian**, **Hanya dicatat**: pengunjung biasa di sana diloloskan dengan
**Ini keliru**, [begini caranya](salah-blokir.md#selama-masih-memantau). Pindahkan juga [pengaturan lainnya](#tabel-pengaturan).

## 5. Ambil alih

Pilih jam yang sepi. Situsnya tidak terjangkau beberapa detik.

Domain Anda punya catatan DNS AAAA (IPv6)? Baca dulu kotak di bawah langkah 3. Kalau dilewatkan, pengunjung lewat IPv6 tidak sampai.

1. **Sertifikat.** Di situsnya, **HTTPS dan sertifikat**, pilih **Sertifikat Anda sendiri** dan unggah yang sekarang, misalnya `fullchain.pem` dan
   `privkey.pem`. Nyalakan **Alihkan pengunjung ke HTTPS**.
2. **`.env`:** kembalikan portnya dan kosongkan dua baris lainnya.

   ```bash
   WAF_BIND=
   WAF_HTTP_PORT=80
   WAF_HTTPS_PORT=443
   HTTP_TRUSTED_PROXIES=
   ```

   `HTTP_TRUSTED_PROXIES` jangan ditinggal terisi, kecuali ada CDN di depan: alamat di sana dipercaya untuk menyebut siapa pengunjungnya.
3. **Lepaskan port 80 dan 443, lalu nyalakan WAF di sana.**

   - NGINX atau Apache tidak diperlukan lagi: `systemctl disable --now nginx`, atau `apache2`, atau `httpd`.
   - Masih diperlukan untuk blok 8082: matikan semua blok dengan `listen 80` dan `listen 443`, di Debian dan Ubuntu dengan menghapus tautannya di
     `/etc/nginx/sites-enabled/`, lalu `nginx -t && nginx -s reload`. Di Apache matikan juga baris `Listen 80` dan `Listen 443`, lalu
     `apachectl configtest && systemctl restart apache2`.

   ```bash
   ss -ltnp | grep -E ':(80|443) '
   ./aerish start
   ```

   Baris pertama tidak boleh menampilkan apa pun. Kalau masih ada, hentikan dulu program yang disebutnya. `./aerish start` gagal karena portnya dipakai?
   Situsnya mati sampai Anda mengosongkan port itu dan mengulanginya.

   > **Dengan catatan AAAA:** jalankan `./aerish enable ipv6` sebagai ganti `./aerish start`, bukan sebelumnya. Perlu Docker 27 atau lebih baru.
   > Jaringan Docker dibuat ulang dan bisa mendapat nomor lain, jadi ulangi perintah ufw dari langkah 2 dan, kalau ada, baris `set_real_ip_from` atau
   > `RemoteIPInternalProxy`. Tidak mau IPv6? Hapus catatan AAAA-nya sehari sebelumnya.
4. **Periksa:**

   ```bash
   curl -I https://www.contoh.id/
   ```

   Jawabannya seperti biasa, tanpa peringatan sertifikat. Buka juga halaman masuk dan unggah satu berkas.
5. **Blokir.** Situsnya, **Perlindungan serangan**, pilih **Blokir**, lalu **Simpan dan terapkan**. Uji dengan **Ringkasan → Uji keamanan mendalam**.

> **Sertifikat yang diunggah tidak diperpanjang sendiri.** certbot dengan `--nginx` atau `--apache` juga berhenti bekerja, karena port 80 sekarang
> milik WAF. Unggah yang baru sebelum yang lama habis, atau pilih
> [Sertifikat otomatis](../deployment/server/README.md#https): yang diunggah tetap dipakai sampai 30 hari sebelum masa berlakunya habis, lalu digantikan
> sertifikat otomatis. **HTTPS dan sertifikat** menampilkan tanggalnya, atau sebabnya kalau itu tidak akan terjadi. Situs yang belum punya sertifikat sama
> sekali menampilkan peringatan kepada pengunjung sampai sertifikat otomatisnya datang, satu atau dua menit.

## Kembali ke yang lama

| Sampai langkah | Caranya |
| --- | --- |
| 3 dan 4 | Kembalikan `proxy_pass` atau `ProxyPass` ke tujuan lama, lalu muat ulang |
| 5 | Isi lagi tiga baris `.env` dari langkah 1, ulangi perintah `HTTP_TRUSTED_PROXIES` dari langkah 3, dan jalankan `./aerish start`. Sesudah itu nyalakan lagi blok NGINX atau Apache yang lama |

**Jangan lewatkan `HTTP_TRUSTED_PROXIES`.** Selama **Alihkan pengunjung ke HTTPS** menyala, tanpa baris itu browser dialihkan tanpa henti. IPv6 sudah
dinyalakan? Jalankan dulu `./aerish disable ipv6`, lalu perintah ufw dari langkah 2.

Pengaturan dan catatan di WAF tidak hilang. Hapus `/root/nginx-lama` dan ModSecurity baru setelah beberapa minggu tanpa masalah.

**WAF di server lain?** Tidak perlu berdampingan. Pasang di sana, [coba dengan `curl --resolve`](../deployment/server/README.md#coba-sebelum-dns-pindah), turunkan
TTL sehari sebelumnya, lalu pindahkan DNS. Kembali: pindahkan DNS-nya lagi.

## Pengecualian dan SecRule

Cari yang Anda punya:

```bash
grep -rnE '^[^#]*(SecRuleRemove|SecRuleUpdateTarget|ctl:rule)' /etc /usr/share/modsecurity-crs --include='*.conf' 2>/dev/null
```

Baris dari `REQUEST-901`, `REQUEST-905`, `REQUEST-941`, dan `REQUEST-999-COMMON` milik CRS sendiri. Abaikan.

**Jangan pindahkan semuanya.** Mulai tanpa pengecualian, pantau, dan buat hanya yang memang muncul di **Kejadian**. Pengecualian untuk aplikasi umum
sudah ada di pilihan jenis aplikasi. Satu nomor sering tidak cukup: aturan lain, juga aturan tambahan Aerish (nomor 10xxx), bisa melihat hal yang sama.
**Ini keliru** di kejadiannya mengumpulkan semuanya sekaligus. Kalau Anda sudah yakin memerlukannya: situsnya, **Perlindungan serangan → Pengecualian → Tambah pengecualian**, lalu
ketik nomor aturannya.

| ModSecurity | Aerish WAF |
| --- | --- |
| `ctl:ruleRemoveTargetById=942100;ARGS:q` dengan `REQUEST_URI "@beginsWith /cari"` | pengecualian aturan 942100, **Alamat halaman** `/cari`, "Alamat ini dan semua di bawahnya", satu isian formulir `q` |
| `SecRuleUpdateTargetById 942100 "!ARGS:q"` | sama, dengan **Alamat halaman** kosong |
| `ctl:ruleRemoveById=942100` untuk satu halaman | pengecualian aturan 942100, seluruh halaman itu |
| `SecRuleRemoveById 942100` | pengecualian **Untuk seluruh situs** |
| `SecRuleRemoveByTag "attack-sqli"` | mematikan satu **Jenis serangan**. Sebaiknya jangan |
| `ctl:ruleEngine=Off` untuk satu alamat halaman | **Aturan Anda sendiri → Halaman yang tidak diperiksa** |
| `ctl:ruleEngine=Off` untuk satu IP | juga di sana: alamat halaman `/`, "Alamat ini dan semua di bawahnya", dan IP-nya di **Hanya untuk alamat pengunjung ini** |
| `SecRule` buatan sendiri: IP, negara, alamat halaman, parameter di alamat, header, cookie, metode | **Aturan Anda sendiri**, sampai 8 syarat. Isi formulir tidak bisa menjadi syarat |

<details>
<summary>Daftarnya panjang? Lewat API</summary>

Buat **Token API** dengan peran Operator di halaman **Pengguna**. `ID-SITUS` ada di alamat browser saat situsnya terbuka, sesudah `/sites/`. Satu perintah per
tempat, paling banyak 50 aturan sekaligus:

```bash
read -rs AERISH_TOKEN   # tempel tokennya, lalu Enter; dengan begitu ia tidak tersimpan di riwayat perintah
curl -X POST http://127.0.0.1:4000/api/sites/ID-SITUS/exceptions \
  -H "Authorization: Bearer $AERISH_TOKEN" -H 'Content-Type: application/json' \
  -d '{"path":"/cari","path_match":"prefix","param":"ARGS:q","rules":[942100,942190],"expires_at":null,"reason":"dari ModSecurity"}'
```

Jawabannya menyebut jumlah yang dibuat, misalnya `"added":2`. Tanpa `expires_at` pengecualiannya berakhir setelah 90 hari; `null` berarti seterusnya.
Lainnya di [acuan API](19-console-api.md#2-api-console).

</details>

## Tingkat dan batas nilai

| Pengaturan CRS yang lama | Pilih di Aerish WAF |
| --- | --- |
| paranoia level 1, batas 5 (bawaan CRS) | **Standar**, sedikit lebih ketat. Karena itu pantau dulu. **Dasar** hanya untuk aplikasi lama yang terlalu sering terganggu |
| paranoia level 1, batas 10 atau lebih | **Dasar** |
| paranoia level 2, batas 5 | **Standar** |
| paranoia level 3 | **Ketat**, dengan batas 3 |
| paranoia level 4 | **Ketat**. Level 4 tidak ada |

Batas dengan angka sendiri tidak ada. Pemeriksaan jawaban dari aplikasi (*outbound*) oleh aturan CRS hanya mencatat, tidak memblokir.
[Arti setiap tingkat](salah-blokir.md#tingkat-ketat).

## Tabel pengaturan

Semua ada di halaman situs, kecuali disebut lain. **Perbedaan yang bisa mengejutkan** ditulis tebal.

| ModSecurity | Aerish WAF |
| --- | --- |
| `SecRuleEngine On`, `DetectionOnly`, `Off` | **Perlindungan serangan**: Blokir, Hanya pantau, Mati |
| `SecRequestBodyLimit` | **Batas dan bot → Unggahan terbesar (MB)**. **Bawaannya 50 MB**; ModSecurity 128 MB, atau 12,5 MB di berkas contohnya |
| `SecAuditLog` | **Kejadian**, dan **Sistem → Penerusan log**. Isi formulir tidak disimpan |

| NGINX | Apache | Aerish WAF |
| --- | --- | --- |
| `server_name` | `ServerName`, `ServerAlias` | Domain, **Nama lain situs ini**. **`*.contoh.id` hanya satu tingkat** dan hanya sebagai nama lain. Nama yang tidak terdaftar dijawab 404 |
| `proxy_pass`, `upstream` | `ProxyPass`, `balancer://` | **Alamat dan server → Server di belakang WAF**, boleh beberapa |
| `backup` | `status=+H` | centang Cadangan di servernya |
| `proxy_set_header Host` | `ProxyPreserveHost` | **Rincian koneksi → Nama host yang dikirim ke server**. Bawaannya nama situs |
| `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto` | `RequestHeader` | selalu dikirim. Yang dipalsukan pengunjung dibuang |
| `proxy_read_timeout` | `ProxyTimeout` | **Rincian koneksi → Tunggu jawaban (detik)**. Bawaannya 60 |
| `proxy_ssl_verify` | `SSLProxyVerify` | **Periksa sertifikat server**. **Bawaannya menyala**, di NGINX mati |
| `location /api { proxy_pass … }` | `ProxyPass "/api" …` | **Path dan login → Tambah path** |
| `auth_basic`, `auth_request` | `AuthType Basic` | **Path dan login**: Nama dan kata sandi, atau Layanan login |
| `allow`, `deny` | `Require ip` | **Akses pengunjung** |
| `client_max_body_size` | `LimitRequestBody` | **Batas dan bot → Unggahan terbesar (MB)**. Bawaannya 50 MB; NGINX 1 MB; Apache 1 GB, tanpa batas sampai versi 2.4.53 |
| `limit_req` | modul lain | **Batas dan bot → Batas permintaan**, atau Batas untuk halaman tertentu. **Kelebihannya ditolak dengan 429**, tidak ditunda |
| `limit_conn` | modul lain | **Batas dan bot → Koneksi terbuka per alamat** |
| `ssl_certificate` | `SSLCertificateFile` | **HTTPS dan sertifikat** |
| `ssl_protocols` | `SSLProtocol` | **Versi TLS paling lama**: 1.2 atau 1.3 |
| `ssl_verify_client` | `SSLVerifyClient` | **Minta sertifikat klien** |
| `return 301 https://…` | `Redirect` ke HTTPS | **Alihkan pengunjung ke HTTPS** |
| `gzip` | `mod_deflate` | **Kecepatan → Kompresi jawaban** |
| `proxy_cache` | `mod_cache` | **Kecepatan → Simpan jawaban di memori**. **Hanya jawaban yang oleh aplikasi ditandai `Cache-Control: public`**. Jangan menandai halaman pribadi begitu |
| `add_header` keamanan | `Header set` | **Data dan browser → Header keamanan browser** |
| `Upgrade` untuk WebSocket | `upgrade=websocket` | otomatis |
| `root`, `fastcgi_pass`, `rewrite`, `error_page` | `DocumentRoot`, `RewriteRule`, `ErrorDocument` | tidak ada. Biarkan di server belakang |
| `stream`, `http3` | | tidak ada |

**Dari ingress-nginx di Kubernetes?** Anotasi yang dikenali ada di [panduan Kubernetes](../deployment/kubernetes/README.md#pindah-dari-ingress-nginx).

## Yang sudah dan belum dicoba

Dicoba dari paketnya di kontainer, dengan nomor port lain: langkah 1 sampai 5 dan jalan kembalinya, juga dengan IPv6, dengan NGINX di depan. Langkah 3
juga dengan Apache. Alamat pengunjung, tanda HTTPS, dan WebSocket sampai ke aplikasi, dan serangan tercatat. Pengecualian dicoba di Console dan lewat API.
Belum dicoba: server sungguhan dengan ModSecurity yang terpasang, ufw, dan perintah `systemctl` dan `a2enmod`.
Nama dan bawaan pengaturan diperiksa 30 Desember 2026 di dokumentasi
[NGINX](https://nginx.org/en/docs/), [Apache](https://httpd.apache.org/docs/2.4/mod/),
[ModSecurity](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v3.x)), dan [CRS](https://coreruleset.org/docs/).
