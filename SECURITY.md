# Melaporkan celah keamanan

**Jangan tulis celah keamanan di Issues.** Laporkan lewat tab **Security**, tombol **Report a vulnerability** di repo ini.
Hanya pengelola yang bisa membacanya.

Sertakan versi atau commit, langkah mengulanginya, dan akibatnya. Samarkan data asli milik orang lain.

Yang kami anggap celah keamanan:

- masuk ke Console atau menaikkan peran tanpa izin;
- melewati seluruh pemeriksaan, misalnya dengan bentuk permintaan yang dibaca berbeda oleh WAF dan aplikasi;
- membuat mesin WAF berhenti dengan sedikit permintaan;
- rahasia atau data pribadi yang bocor lewat catatan, cadangan, atau pesan.

Satu pola serangan yang lolos, atau permintaan wajar yang terblokir, bukan celah keamanan. Tulis di Issues.

Perbaikan hanya dibuat untuk versi terbaru. Celah di Coraza atau OWASP CRS sebaiknya dilaporkan juga ke proyeknya.

---

**English:** please do not open a public issue for a vulnerability. Use **Security → Report a vulnerability** in this
repository. Only the latest version gets fixes.
