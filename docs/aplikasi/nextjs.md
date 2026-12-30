# Next.js di belakang Aerish WAF

[English](../en/applications/nextjs.md) · [Aplikasi lain](../fitur.md#panduan-per-aplikasi)

Untuk Next.js yang dijalankan sendiri dengan `next start` atau `output: 'standalone'`. Aerish WAF sudah [terpasang](../../deployment/server/README.md) di server yang sama.

## 1. Jalankan aplikasi di jaringan WAF

`compose.yaml`, dengan `Dockerfile` Anda sendiri ([contoh dari Next.js](https://github.com/vercel/next.js/tree/canary/examples/with-docker)):

```yaml
services:
  web:
    build: .
    restart: unless-stopped
    environment:
      HOSTNAME: 0.0.0.0                # tanpa ini server standalone bisa tidak terjangkau dari WAF
      PORT: "3000"
      AUTH_TRUST_HOST: "true"          # hanya dengan Auth.js (NextAuth 5)
      AUTH_SECRET: ${AUTH_SECRET:?isi AUTH_SECRET di .env}
    networks: [default, aerish_edge]   # tanpa "ports": pengunjung hanya bisa masuk lewat WAF

networks:
  aerish_edge:
    external: true                     # jaringan milik Aerish WAF
```

```bash
echo "AUTH_SECRET=$(openssl rand -base64 33)" >> .env
docker compose up -d --build
docker compose ps
```

Yang terlihat: `web` berstatus `Up`. Tidak memakai Auth.js? Hapus kedua baris `AUTH_`, dan lewati perintah pertama.
Tulis `.env` di berkas `.dockerignore`. Kalau tidak, rahasianya ikut tersimpan di dalam image.
Punya beberapa aplikasi di server ini? Beri setiap layanan nama yang berbeda, bukan semuanya `web`: di jaringan WAF nama itu alamatnya.

## 2. Daftarkan situsnya

1. Di `deployment/server/.env` milik WAF, isi `APP_CONTAINERS=web` (beberapa nama dipisah koma), lalu jalankan `./aerish start` di folder itu.
2. Di Console: **Situs**, **Tambah situs**. Domain `www.contoh.id`, server `http`, `web`, port `3000`, aplikasi **Next.js**, **Pantau dulu**.
3. Arahkan DNS domainnya ke server ini dan pasang sertifikat: `./aerish enable https email@contoh.id`, lalu di **HTTPS dan sertifikat** pilih **Sertifikat otomatis**. Sesudah sertifikatnya datang, nyalakan
   **Alihkan pengunjung ke HTTPS**. [Selengkapnya](../../deployment/server/README.md#https)
4. Pakai beberapa hari, periksa **Kejadian**, lalu ganti ke **Blokir**.

Preset Next.js mengatur satu hal, sekali saja saat situs dibuat: mencatat lebih dari 20 percobaan login per menit dari satu alamat di `/api/auth/callback/credentials`.

## 3. Pengaturan di belakang proxy

| Yang dipakai | Yang perlu diatur |
| --- | --- |
| Server Actions | Tidak ada. WAF mengirim nama situs di `X-Forwarded-Host`, dan itu yang dibandingkan Next.js ([dokumentasi](https://nextjs.org/docs/app/api-reference/config/next-config-js/serverActions)) |
| Auth.js (NextAuth 5) | `AUTH_TRUST_HOST=true` ([dokumentasi](https://authjs.dev/getting-started/deployment)) |
| NextAuth 4 | `NEXTAUTH_URL=https://www.contoh.id` ([dokumentasi](https://next-auth.js.org/configuration/options)) |
| Streaming dan Suspense | Tidak ada, kecuali **Cari data pribadi** dengan pilihan blokir atau samarkan menyala: jawaban lalu ditahan sampai diperiksa |
| Alamat pengunjung di kode Anda | `X-Forwarded-For` atau `X-Real-IP`. Isinya dari WAF, pengunjung tidak bisa memalsukannya |

Beberapa server untuk satu situs: pakai build yang sama di semuanya, atau `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY` yang sama saat membuat build
([dokumentasi](https://nextjs.org/docs/app/guides/self-hosting#multi-server-deployments)).

**Simpanan untuk `/_next/static/`** paling berguna di sini: nama berkasnya berganti di setiap build, dan Next.js sendiri menandainya `public`. Caranya: [fitur](../fitur.md#simpanan-jawaban).
Jangan masukkan `/` atau `/_next/data/`.

## 4. Ukuran unggahan

Yang terkecil menang: Server Actions 1 MB (`experimental.serverActions.bodySizeLimit`), WAF 50 MB (**Batas dan bot**, **Unggahan terbesar (MB)**).
Aplikasi dengan `proxy.ts` (dulu `middleware.ts`) hanya menerima 10 MB pertama; sisanya terpotong tanpa kesalahan ([`experimental.proxyClientMaxBodySize`](https://nextjs.org/docs/app/api-reference/config/next-config-js/proxyClientMaxBodySize)).

## 5. Yang tetap ditolak

Diperiksa 30 Desember 2026 dengan 44 permintaan wajar yang ditiru dari App Router, Pages Router, Server Actions, NextAuth, tRPC, dan gambar: **tidak ada yang ditolak** di tingkat Standar, jadi preset ini
tanpa pengecualian. Belum diuji dengan aplikasi yang berjalan.

Di tingkat **Ketat** 4 dari 44 ditolak: parameter yang muncul dua kali (`?color=blue&color=white`), tautan iklan dengan `%` di dalamnya, dan `/_next/image` untuk gambar dari penyimpanan awan.
Pakai Standar, atau buat pengecualian dari kejadiannya: [salah blokir](../salah-blokir.md).

## 6. Kalau ada yang salah

| Gejala | Sebab |
| --- | --- |
| 502 | `HOSTNAME` bukan `0.0.0.0`, atau portnya lain |
| *Invalid Server Actions request* | Ada proxy lain di antara WAF dan aplikasi yang mengganti `X-Forwarded-Host` |
| *UntrustedHost* dari Auth.js | `AUTH_TRUST_HOST` belum diisi |
| *Failed to find Server Action* sesudah versi baru | Halaman lama masih terbuka di browser, atau server memakai build yang berbeda |
| 403 dengan nomor kejadian | Cari nomor itu di **Kejadian** |

Berikutnya: [apa yang bisa dinyalakan](../fitur.md).
