# Melaporkan celah keamanan

**Jangan tulis celah keamanan di Issues.** Laporkan lewat tab **Security**, tombol **Report a vulnerability** di repo ini.
Hanya pengelola yang bisa membacanya.

Sertakan versi atau commit, langkah mengulanginya, dan akibatnya. Samarkan data asli milik orang lain.

Yang kami anggap celah keamanan:

- masuk ke Console atau menaikkan peran tanpa izin;
- melewati seluruh pemeriksaan, misalnya dengan bentuk permintaan yang dibaca berbeda oleh WAF dan aplikasi;
- membuat mesin WAF berhenti dengan sedikit permintaan;
- melewati login yang dipasang WAF di depan satu path;
- rahasia atau data pribadi yang bocor lewat catatan, cadangan, atau pesan.

Satu pola serangan yang lolos, atau permintaan wajar yang terblokir, bukan celah keamanan. Tulis di Issues.

Celah di Coraza atau OWASP CRS sebaiknya dilaporkan juga ke proyeknya.

## Versi yang diperbaiki

| Versi | Perbaikan keamanan |
| --- | --- |
| Rilis terbaru, termasuk versi percobaan (`-rc`) kalau belum ada yang lebih baru | ya |
| Semua yang lebih lama | tidak, perbarui ke yang terbaru |

Versi yang Anda pakai: `./aerish status`, atau halaman Sistem di Console.

Perbaikan diumumkan di bagian **Security** pada [CHANGELOG.md](CHANGELOG.md) versi baru. Kalau pengguna harus bertindak cepat, juga
sebagai *Security advisory* di tab **Security**. Pilih **Watch → Custom → Releases** dan **Security alerts** supaya GitHub memberi
tahu Anda. Pelapor disebut namanya kalau mau.

## Memastikan berkas rilis asli

Rilis dibuat GitHub Actions dari repo ini, dengan bukti asalnya. Ganti `VERSI` dengan versi yang Anda unduh:

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify aerish-waf-VERSI-linux-amd64.tar.gz --repo lunarachema/aerish-waf
```

---

**English:** please do not open a public issue for a vulnerability. Use **Security → Report a vulnerability** in this
repository. Getting into the Console without permission, getting around the whole inspection, getting around a
sign-in that the WAF puts in front of a path, stopping the engine with few requests, and leaked secrets count as vulnerabilities; a single attack that gets through, or an honest request that is refused, belongs in Issues.

Only the latest release gets fixes; a candidate (`-rc`) counts as the latest when nothing newer exists. `./aerish status` tells your version.
Fixes are announced under **Security** in [CHANGELOG.md](CHANGELOG.md), and as a security advisory when you have to act quickly: choose
**Watch → Custom → Releases** and **Security alerts**. Reporters are named if they like. To check that a file comes from this
repository, use the two commands above.
