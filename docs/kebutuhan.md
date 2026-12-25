# Yang perlu disiapkan

Siapkan ini sebelum menjalankan `./aerish install`. Bagian 1 sampai 3 wajib, sisanya sesuai kebutuhan.

## 1. Server

| | Minimum | Dengan grafik lalu lintas |
| --- | --- | --- |
| Sistem | Linux 64-bit | sama |
| RAM | 2 GB | 3 GB |
| Disk kosong | 10 GB | 10 GB, lebih baik lebih |
| Program | Docker dengan Compose v2 | sama |

- Grafik lalu lintas memakai ClickHouse dan dinyalakan belakangan dengan `./aerish enable traffic`.
- Saat diam dengan tiga situs contoh, mesin WAF memakai sekitar 145 MB dan Console 62 MB. Lalu lintas nyata perlu lebih;
  batas bawaannya 1 GB dan 512 MB. Ukur di server Anda sendiri.
- Akun Linux yang dipakai harus boleh menjalankan Docker.
- Pemasangan dari kode sumber perlu internet untuk mengunduh komponen.

Pastikan Docker siap:

```bash
docker compose version
```

## 2. Jaringan

| Port | Arah | Untuk |
| --- | --- | --- |
| 80 dan 443 | masuk, dari internet | pengunjung situs, dan pemeriksaan Let's Encrypt di port 80 |
| 22 | masuk, dari Anda | SSH, sekaligus jalan ke Console |
| 443 | keluar | unduh saat memasang, Let's Encrypt, daftar penyerang, pemberitahuan |

- Port 80 dan 443 harus kosong. Kalau Nginx atau Apache sudah memakainya, pindahkan ke port lain dulu.
- **Jangan buka port 4000 ke internet.** Aturan `ufw` tidak menutup port yang dibuka Docker, jadi biarkan `CONSOLE_BIND`
  di `127.0.0.1` atau alamat VPN.
- Batasi aplikasi Anda supaya hanya menerima kunjungan dari server WAF. Kalau tidak, penyerang bisa melewati WAF.

## 3. Situs yang dilindungi

Untuk setiap situs, catat:

- nama domain, dan akses untuk mengubah DNS-nya;
- alamat aplikasinya: `http` atau `https`, host, dan port. Aplikasi di server yang sama memakai `host.docker.internal`;
- halaman masuk, unggah berkas, dan API-nya, untuk diperiksa selama mode Pantau;
- ukuran unggahan terbesar. Bawaannya 50 MB.

Turunkan TTL DNS sehari sebelumnya, supaya mudah kembali kalau ada masalah.

## 4. HTTPS

Pilih satu:

- **Let's Encrypt:** siapkan alamat email, arahkan domain ke server WAF, dan buka port 80. Nyalakan dengan
  `./aerish enable https email@perusahaan.id`. Sertifikat wildcard tidak bisa lewat cara ini.
- **Sertifikat sendiri:** berkas PEM sertifikat dan kunci privatnya, unggah di Console.
- **Lewat Cloudflare:** baca bagian Cloudflare di [panduan server](../deployment/server/README.md) dulu. Tanpa
  `HTTP_TRUSTED_PROXIES=cloudflare`, satu blokir bisa mengenai semua pengunjung.

## 5. Kalau dipakai bersama tim

- Akun untuk tiap orang, jangan berbagi `admin`. Nyalakan verifikasi 2 langkah.
- Masuk dengan akun kantor: data OIDC (issuer, client ID, client secret) atau alamat server LDAP/AD.
- Pemberitahuan: server SMTP, atau token Telegram, Slack, Discord, atau Teams.
- Pengumpul log pusat, kalau catatan harus disimpan di luar server ini.

## 6. Cadangan

- Tempat di luar server untuk hasil `./aerish backup`. Isinya kunci sertifikat dan rahasia, jadi simpan terenkripsi.
- Coba `./aerish restore` sekali sebelum benar-benar membutuhkannya.

## Rencana hari pertama

1. Pasang, masuk ke Console, ganti kata sandi.
2. Tambahkan situs dan jalankan **Uji perlindungannya** di halaman situs.
3. Arahkan DNS. Situs berada di mode Pantau.
4. Selama beberapa hari, lihat halaman Kejadian. Buat pengecualian untuk permintaan wajar yang tercatat.
5. Ganti ke mode Blokir, satu situs dulu.

Kalau ada masalah, kembalikan DNS ke aplikasi, atau ubah situs ke mode Pantau.
