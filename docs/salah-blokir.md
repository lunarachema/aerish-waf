# Salah blokir

[English](en/false-positives.md) · [Panduan server](../deployment/server/README.md) · [Panduan Kubernetes](../deployment/kubernetes/README.md)

Pengunjung biasa ditolak, atau tercatat sebagai serangan? Cari kejadiannya, lalu loloskan **isian itu saja, di halaman itu saja**.
Perlindungan lainnya tetap menyala. Perlu dua menit dan peran **Operator** atau **Administrator** di Console.

## Loloskan dari kejadiannya

1. **Minta nomor referensinya.** Nomor itu ada di halaman blokir yang dilihat pengunjung, misalnya `6309898c343bda12`. Aplikasi yang memanggil
   API menerimanya sebagai `reference`. Tidak ada nomornya? Jam dan alamat halamannya juga cukup.
2. **Cari di Console, halaman Kejadian.** Tempel nomornya di kotak pencarian. Kejadian kemarin atau lebih lama: ganti dulu
   **24 jam terakhir** menjadi periode yang lebih panjang.
3. **Buka kejadiannya dan pastikan itu memang wajar.** Lihat halaman yang dibuka, waktunya, dan alamat pengirimnya. Cocok dengan cerita
   pengunjung? Kalau Anda tidak mengenal pengirimnya, biarkan terblokir.
4. **Tekan "Ini keliru".** Biarkan semua centang dan pilihan **Hanya isian ini di halaman ini**. Pilih **90 hari**, tulis alasannya, lalu
   tekan **Loloskan**.

   ![Jendela "Keliru diblokir?" dengan data contoh](img/salah-blokir-id.webp)

5. **Minta pengunjung mencoba lagi.** Pengecualian berlaku dalam beberapa detik. Masih ditolak? Pemeriksaan lain yang melihatnya: cari nomor
   referensi yang baru dan ulangi langkah 4.

Tidak ada yang rusak kalau keliru: **Hapus** pengecualiannya di halaman situs, **Perlindungan serangan → Pengecualian**, atau buka **Riwayat** dan
tekan **Kembali ke versi ini**.

**Yang tetap dijaga.** Pada contoh di gambar, soal tentang SQL dari guru lolos. Injeksi SQL yang sungguhan di isian yang sama, skrip di isian
yang sama, dan soal yang sama di halaman lain tetap ditolak. Tetapi isian itu memang lebih longgar dari sebelumnya, jadi jangan beri
pengecualian "untuk jaga-jaga".

## Selama masih memantau

Situs dalam mode **Hanya pantau** tidak menolak serangan, jadi untuk itu tidak ada nomor referensi. Batas, daftar alamat, dan halaman yang Anda tutup
sendiri tetap menolak. Periksa sebelum memblokir:

1. **Kejadian**, pilih situsnya dan **Hanya dicatat**, periode **7 hari terakhir**.
2. Buka yang berasal dari halaman yang biasa dipakai: masuk, cari, unggah, simpan artikel, bayar. Yang wajar: **Ini keliru**, seperti di atas.
3. Pakai sendiri halaman-halaman itu sekali lagi, lalu lihat apakah masih ada yang tercatat.
4. Beberapa hari tanpa kejadian wajar yang baru? Buka situsnya, **Perlindungan serangan**, pilih **Blokir**, lalu **Simpan dan terapkan**.

Kalau sesudah itu ramai keluhan, kembalikan ke **Hanya pantau**. Berlaku dalam beberapa detik juga.

## Tidak ada tombol "Ini keliru"

Berarti yang menolak bukan pemeriksaan serangan, melainkan aturan atau batas Anda sendiri. Ubah di sana:

| Kejadian | Yang diubah |
| --- | --- |
| Terlalu banyak permintaan, Terlalu banyak sambungan, Unggahan terlalu besar, Perayap AI | halaman situs, **Batas dan bot** |
| Berkas berbahaya atau menyamar, Pesan WebSocket ditolak | halaman situs, **Perlindungan serangan**: **Berkas unggahan**, atau **Pesan di dalam WebSocket** |
| Negara diblokir, VPN atau proxy, Jaringan Tor, Bot jahat, Penyerang yang dikenal | halaman situs, **Akses pengunjung**: tambahkan alamatnya di **Alamat tepercaya**. Hanya alamat tetap yang Anda kenal, seperti kantor: batas percobaan masuk juga tidak berlaku lagi untuknya |
| Alamat halaman ditutup | halaman situs, **Akses pengunjung → Halaman yang ditutup** |
| Alamat diblokir | halaman **IP diblokir**, atau daftar alamat di **Akses pengunjung** |
| Penyerang berulang | halaman **IP diblokir → Dicekal sementara**: tekan **Izinkan** di baris alamatnya. Tanpa itu berakhir sendiri, biasanya setelah satu jam |
| Melanggar aturan API, Kueri GraphQL ditolak, Token masuk tidak sah | halaman situs, **API** |
| Sertifikat klien tidak ada | halaman situs, **HTTPS dan sertifikat** |
| Aturan Anda sendiri | halaman situs, **Aturan Anda sendiri** |

- **Pengunjungnya dicekal sesudah beberapa kali ditolak?** Setelah membuat pengecualian, lepaskan juga alamatnya di **IP diblokir**.
- **Peran Anda "Hanya lihat"?** Tombolnya tidak tampil. Minta seorang Operator.
- **Situs dari Kubernetes (Ingress, HTTPRoute)?** Catat nomor aturan dan tempatnya dari kejadian, lalu tambahkan di **Kubernetes**, menu di baris
  situsnya, **Perlindungan → Pengecualian**, atau sebagai `rule_exceptions` di
  [WafPolicy](../deployment/kubernetes/examples/wafpolicy.yaml).

## Mengubah pengecualian

Di halaman situs, **Perlindungan serangan → Pengecualian**, tekan **Ubah**. Setelah **Selesai**, tekan **Simpan dan terapkan**.

| Keperluan | Isian |
| --- | --- |
| Alamatnya berisi nomor, seperti `/bank-soal/7` dan `/bank-soal/8` | **Alamat halaman** `/bank-soal`, **Berlaku untuk** "Alamat ini dan semua di bawahnya" |
| Isian yang sama di banyak halaman | kosongkan **Alamat halaman**, **Bagian halaman** "Satu isian formulir", dan isi namanya |
| Hanya dari kantor atau satu mitra | **Lebih rinci → Alamat pengunjung (IP)** |
| Hanya sampai pekerjaan selesai | **Berapa lama?** "Sampai tanggal pilihan Anda" |

Satu kejadian bisa menjadi dua baris di daftar. Ubah keduanya.

**Setelah tanggal berakhir** aturannya bekerja lagi dengan sendirinya. Console tidak mengingatkan sebelumnya. Kalau permintaan yang sama
ditolak lagi dan masih wajar, buat lagi dari kejadiannya.

**Tempat yang disebut di kejadian:**

| Tertulis | Artinya |
| --- | --- |
| `ARGS:soal` | isian formulir atau bagian alamat bernama `soal` |
| `ARGS:json.judul` | nilai `judul` di kiriman JSON |
| `REQUEST_COOKIES:nama` | cookie |
| `REQUEST_HEADERS:nama` | header |
| tanpa tempat | aturan itu melihat permintaan secara keseluruhan |

## Tingkat ketat

Pilihannya ada di halaman situs, **Perlindungan serangan → Seberapa ketat?** Setiap tanda serangan memberi nilai, dan permintaan ditolak kalau
jumlahnya mencapai batas.

| Tingkat | Untuk | Aturan CRS yang dipakai (*paranoia level*) | Batas nilai |
| --- | --- | --- | --- |
| **Dasar** | aplikasi lama yang mudah terganggu | 1 | 10: biasanya perlu dua tanda |
| **Standar** | hampir semua situs, dan pilihan awal | 1 dan 2 | 5: satu tanda yang jelas sudah cukup |
| **Ketat** | pembayaran dan data sensitif | 1 sampai 3 | 3: kecurigaan kecil sudah cukup, jadi siapkan waktu untuk pengecualian |

Injeksi SQL atau skrip yang dipastikan oleh **Analisis mendalam** ditolak langsung di semua tingkat, tanpa menghitung nilai. Soal SQL di gambar
tadi lolos di tingkat Dasar dan ditolak di Standar dan Ketat.

## Alat yang lebar: pilihan terakhir

Semakin ke bawah, semakin banyak serangan yang ikut lolos. Coba dulu pengecualian dari kejadiannya.

| Alat | Yang ikut hilang |
| --- | --- |
| **Semua hal di halaman ini** | aturan itu, untuk semua isian di halaman itu |
| **Untuk seluruh situs** | aturan itu, di semua halaman |
| **Dasar** sebagai tingkat | aturan paranoia level 2, dan serangan yang hanya memberi satu tanda, di seluruh situs |
| Mematikan satu **Jenis serangan** | semua aturan jenis itu, misalnya seluruh injeksi database |
| **Aturan Anda sendiri → Halaman yang tidak diperiksa** | semua pemeriksaan serangan di halaman itu. Hanya untuk webhook, dan isi **Hanya untuk alamat pengunjung ini** |
| **Hanya pantau** untuk situsnya | tidak ada serangan yang ditolak |

**Alamat tepercaya** tidak menolong di sini. Alamat itu bebas dari batas dan daftar negara, tetapi kirimannya tetap diperiksa.

## Sudah longgar tanpa pengecualian

Isinya memang acak, jadi daftar kata SQL dan HTML tidak memeriksanya. Injeksi SQL atau skrip yang utuh tetap ditolak, juga di sini.

- **Kata sandi:** `password`, `passwd`, `pwd`, `pass`, `new_password`, `current_password`, `password_confirmation`, `kata_sandi`, dan yang serupa.
  Kata sandi yang persis berbentuk kode, seperti `x;id` atau `'or'1`, tetap ditolak. Minta orangnya memilih yang lain, atau buat pengecualian untuk kolom itu.
- **Token formulir:** `_token`, `csrf_token`, `_csrf`, `csrfmiddlewaretoken`, `authenticity_token`, `__RequestVerificationToken`.
- **Cookie sesi:** `PHPSESSID`, `JSESSIONID`, `SESSION`, `session`, `sessionid`, `connect.sid`, `laravel_session`, nama yang berakhir `_session`,
  `remember_web_…`, `ASP.NET_SessionId`, `.AspNetCore.…`, NextAuth dan Auth.js, Keycloak, `access_token`, `refresh_token`, `id_token`, `jwt`.
- **Header** `Authorization`.

Cookie sesi Anda bernama lain dan kadang ditolak? Buat pengecualian dari kejadiannya. Hapus **Alamat halaman**, karena cookie dikirim ke semua halaman.

**Teks yang disalin dari Word, Excel, Google Docs, atau LibreOffice** juga lolos. Yang ditolak hanya serangan di dalamnya, dan sebaris kode program
atau SQL bisa terlihat seperti itu: buat pengecualian dari kejadiannya untuk kolom itu.

**Halaman HTML dan gambar SVG** yang dikirim sebagai isi permintaan harus UTF-8. Mulai tingkat Standar, yang lain ditolak oleh aturan 10000039,
karena skrip di dalamnya tidak bisa terlihat.

## Banyak orang pasti mengalaminya?

Permintaan wajar dari aplikasi umum sebaiknya diperbaiki di aturannya. Laporkan lewat
[Issues](https://github.com/lunarachema/aerish-waf/issues/new?template=salah-blokir.yml): nomor aturan, tempatnya, dan contoh kiriman.
Samarkan dulu nama domain, kata sandi, cookie, dan data pribadi.
