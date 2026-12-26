# Memasang Aerish WAF di satu server

Untuk satu server Linux dengan Docker. Lalu lintas pengunjung masuk ke mesin WAF, diperiksa,
lalu diteruskan ke aplikasi Anda. Semua diatur lewat Console di browser.

**Yang diperlukan:** Linux 64-bit (x86_64 atau ARM64), Docker, RAM 2 GB (3 GB dengan grafik lalu
lintas), disk kosong 10 GB, port 80 dan 443 kosong.

**Docker** dengan Compose dan Buildx: ikuti [petunjuk Docker](https://docs.docker.com/engine/install/)
untuk distribusi Anda, semuanya ikut terpasang. Atau paket Ubuntu: `docker.io docker-compose-v2
docker-buildx`. Jalankan `./aerish` sebagai root atau akun yang boleh memakai Docker
(`sudo usermod -aG docker $USER`, lalu masuk lagi). Akun itu berkuasa penuh atas server, sama
seperti root.

## Pasang

```bash
./aerish install
```

Perintah ini memeriksa server, membuat kunci rahasia, menjalankan semuanya, lalu menampilkan
alamat Console dan kata sandi sekali pakai. Anda diminta menggantinya saat pertama masuk.

Paket rilis berisi `images.tar.gz` dan tidak perlu internet. Dari kode sumber, program dibuat di
server dan perlu internet sekali.

## Buka Console

Console sengaja hanya bisa dibuka dari server itu sendiri. Dari komputer Anda:

```bash
ssh -L 4000:127.0.0.1:4000 pengguna@ALAMAT-PUBLIK-SERVER
```

Biarkan terbuka, lalu buka <http://127.0.0.1:4000>. Kalau server punya alamat VPN, isi
`CONSOLE_BIND` di `.env` dengan alamat itu dan jalankan `./aerish start`. Kalau sesudah server menyala
ulang Console tidak terjangkau, jalankan `./aerish start` lagi: Docker tidak mencoba ulang kalau alamat VPN
belum ada saat ia mulai.

Jangan isi `0.0.0.0`: ufw tidak menutup port yang dibuka Docker.

**Console lewat HTTPS.** Pasang reverse proxy ber-HTTPS di depannya, lalu isi `COOKIE_SECURE=true`
dan `CONSOLE_TRUSTED_PROXIES` dengan alamat proxy itu.

## Lindungi situs pertama

1. Di Console, tambahkan domain dan alamat aplikasinya. Aplikasi di server yang sama memakai
   alamat `host.docker.internal`, bukan `127.0.0.1`. Aplikasi di kontainer: hubungkan ke jaringan
   `aerish_edge` dan isi namanya di `APP_CONTAINERS`.
   Aplikasi di server yang sama tidak terjangkau kalau hanya mendengarkan di `127.0.0.1`, atau
   kalau ufw aktif. Untuk ufw: `sudo ufw allow from 172.16.0.0/12 to any port 3000 proto tcp`
   (ganti 3000 dengan port aplikasi; 172.16.0.0/12 adalah alamat jaringan Docker).
2. Arahkan DNS domain ke server ini. Situs baru mulai dalam mode Pantau: serangan dicatat, tidak
   ada yang diblokir.
3. Periksa halaman Kejadian beberapa hari. Kalau permintaan biasa tidak ikut tercatat, ganti ke
   mode Blokir.

Sertifikat otomatis: `./aerish enable https email@perusahaan.id`, lalu aktifkan di situsnya.

**Situs lewat Cloudflare (Proxied, awan oranye)?** Tetap dipakai saja, alamat server Anda jadi
tersembunyi. Tiga hal yang harus benar:

1. `HTTP_TRUSTED_PROXIES=cloudflare` di `.env`, lalu `./aerish restart`. Tanpa itu WAF melihat alamat
   Cloudflare, bukan pengunjung: memblokir satu alamat atau membatasi permintaan mengenai semua orang.
2. Mode SSL/TLS di Cloudflare: **Full (strict)**. Pasang sertifikat di WAF: Let's Encrypt, atau
   *origin certificate* dari Cloudflare (SSL/TLS, Origin Server) yang diunggah di halaman situs.
   Mode *Flexible* juga jalan, tetapi data dari Cloudflare ke server ini, termasuk kata sandi,
   dikirim tanpa enkripsi. Mode berlaku untuk seluruh domain: pasang dulu sertifikat di semua server.
3. Supaya Cloudflare tidak bisa dilewati, buka port 80 dan 443 hanya untuk
   [alamat Cloudflare](https://www.cloudflare.com/ips/) di firewall penyedia server.

DNS akan menunjuk ke alamat Cloudflare, dan itu benar. Console membuktikan sendiri bahwa domain itu
sampai ke WAF ini, dengan mengambil teks acak lewat domainnya.

**CDN lain atau load balancer di depan?** Isi alamatnya di `HTTP_TRUSTED_PROXIES` (CDN) atau
`TRUSTED_PROXIES` (load balancer Anda sendiri).

## Sehari-hari

| Perintah | Guna |
| --- | --- |
| `./aerish status` | keadaan semua bagian; keluar dengan kode 1 kalau ada masalah |
| `./aerish backup` | cadangan pengaturan, pengguna, dan sertifikat |
| `./aerish restore backups/<tanggal>` | pulihkan; data sekarang disimpan dulu |
| `./aerish upgrade` | cadangkan, pasang versi baru, kembali sendiri kalau tidak sehat |
| `./aerish password [pengguna] [--reset-mfa]` | kalau tidak bisa masuk |
| `./aerish enable ipv6` | terima juga pengunjung lewat IPv6, lihat di bawah |
| `./aerish enable traffic` | grafik lalu lintas, perlu RAM 1 GB lagi |
| `./aerish logs waf` | catatan program |
| `./aerish uninstall` | hentikan semuanya, data tidak dihapus |

Cadangan berisi kunci sertifikat dan rahasia. Simpan salinannya di luar server ini.

**Memperbarui.** Ambil berkas versi baru, lalu jalankan `./aerish upgrade`. Kalau dipasang dengan
`git clone`: `git pull`. Kalau dari paket: salin isinya ke folder yang sama. `.env`, `data/`, dan
`backups/` tetap. Berkas `VERSION` di folder ini berisi nomor versi yang tampil di Console.

Versi baru lebih dulu memeriksa aturan dan situs Anda, selagi versi lama masih melayani. Kalau
gagal di sana atau sesudahnya, image, aturan, dan `docker-compose.yml` versi lama dipakai lagi
(salinannya di `backups/.program`), dan tetap dipakai sampai `./aerish upgrade` berikutnya berhasil.
Pergantiannya membuat situs tidak terjangkau beberapa detik. Perlu tanpa jeda? Pakai
beberapa WAF di belakang load balancer.

Dari kode sumber, program dibuat di server yang sama dan perlu RAM kosong sekitar 700 MB. Di server
2 GB yang ramai, tambahkan swap dulu supaya situs tidak ikut kehabisan memori.

**Dua folder di satu server.** `./aerish` menolak bekerja dari salinan kedua, karena salinan itu akan
mengambil alih pemasangan yang pertama. Kalau folder kedua memang penggantinya, pindahkan `.env`,
`data/`, `backups/`, dan `docker-compose.override.yml` (kalau ada) ke sana.

Kalau Anda mau dua pemasangan terpisah, siapkan dulu yang kedua: `cp .env.example .env`, lalu isi di
`.env` itu `COMPOSE_PROJECT_NAME` dan `AERISH_REGISTRY` dengan satu nama baru, misalnya `aerish-uji`,
serta port lain di `WAF_HTTP_PORT`, `WAF_HTTPS_PORT`, dan `CONSOLE_PORT`. Jaringannya lalu bernama
`aerish-uji_edge`. Cadangan pemasangan pertama boleh dipulihkan di sini: nama dan port tetap yang ini.

**Pengunjung lewat IPv6** (`./aerish enable ipv6`) perlu Docker 27 atau lebih baru dan server yang
punya alamat IPv6. Jaringan Docker dibuat ulang, jadi situs tidak terjangkau beberapa detik. Aplikasi
di kontainer lain yang terhubung ke `aerish_edge` disambungkan lagi dengan nama yang sama. Sesudah
itu tambahkan catatan DNS AAAA dan buka port 80 dan 443 untuk IPv6 di firewall penyedia server.
Matikan lagi dengan `./aerish disable ipv6`.

**Notifikasi WhatsApp** (`./aerish enable whatsapp`) memakai cara yang tidak resmi. WhatsApp bisa
memblokir nomor yang dipakai. Perintah ini hanya ada kalau paket Anda berisi folder
`deployment/local/wa-bridge` atau image-nya. Pakai email atau Telegram untuk peringatan penting.

## Data yang disimpan

Semua ada di `DATA_DIR` (bawaan `./data`). Catatan keamanan berisi waktu, alamat IP, situs, alamat
halaman, dan aturan yang cocok. Isi formulir, cookie, dan bagian alamat setelah tanda tanya tidak
pernah disimpan. Catatan dihapus setelah 90 hari, atau lebih cepat kalau melewati 2 GB; grafik lalu
lintas setelah 30 hari.
