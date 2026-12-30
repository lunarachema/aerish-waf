# Pemantauan

[English](en/monitoring.md)

Aerish WAF punya dua cara memberi tahu kalau ada yang salah. Mulai dari yang pertama; yang kedua untuk yang sudah memakai
atau ingin memakai Prometheus.

| | Pesan dari Console | Prometheus dan Grafana |
|---|---|---|
| Cocok untuk | Satu server, sedikit orang | Banyak server, grafik jangka panjang, tim yang sudah punya Prometheus |
| Yang didapat | Email, Telegram, Slack, Teams, Discord, atau webhook | Grafik, 19 peringatan siap pakai, semua angka mesin |
| Yang perlu dipasang | Tidak ada | Prometheus, dan Grafana untuk grafik |

## 1. Pesan dari Console

Buka **Notifikasi** di Console, tambahkan satu tujuan, lalu tekan **Kirim pesan uji**. Console memberi tahu antara lain kalau:

- mesin WAF tidak menjawab, atau menolak pengaturan yang baru;
- server di belakang WAF tidak menjawab;
- sertifikat hampir habis atau gagal diperpanjang;
- ada lonjakan serangan, atau banyak percobaan masuk ke Console yang gagal;
- disk hampir penuh, atau cadangan gagal.

Kalau servernya sendiri mati, Console ikut mati dan tidak bisa mengirim apa pun. Karena itu pasang juga satu pemeriksaan **dari
luar**, dengan layanan pemantau apa saja, ke alamat ini. Jawaban `200` berarti mesin WAF hidup dan sudah memuat situsnya:

```bash
curl -i http://IP-SERVER-ANDA/healthz
```

Ini tidak mengatakan apa pun tentang aplikasi Anda, jadi pantau juga satu halaman dari setiap situs yang penting. Firewall Anda hanya menerima
Cloudflare? Alamat di atas tidak terjangkau dari luar; pantau halamannya saja.

## 2. Prometheus di satu server

### Buka port metrik

```bash
./aerish enable metrics
```

Mesin WAF dimulai ulang sekali; situs tidak terjangkau beberapa detik. Lihat hasilnya:

```bash
curl -s http://127.0.0.1:18081/metrics | head
```

Port ini tidak meminta kata sandi dan memperlihatkan nama semua situs serta server aplikasinya. Karena itu ia hanya terbuka untuk
program di server itu sendiri; jangan membukanya ke jaringan. Dengan Docker yang lebih lama dari versi 28, komputer di jaringan lokal
yang sama tetap bisa mencapainya; `./aerish` memperingatkan soal itu. Port lain: `METRICS_PORT` di `.env`. Menutupnya lagi:
`./aerish disable metrics`.

### Sudah punya Prometheus di server itu

Tambahkan di `prometheus.yml`, lalu mulai ulang Prometheus:

```yaml
rule_files: [/etc/prometheus/aerish-alerts.yaml]
scrape_configs:
  - job_name: aerish-waf
    static_configs: [{ targets: ["127.0.0.1:18081"] }]
```

`aerish-alerts.yaml` adalah salinan [deployment/monitoring/alerts.yaml](../deployment/monitoring/alerts.yaml).
Prometheus yang berjalan di dalam container perlu `network_mode: host` supaya `127.0.0.1` berarti server itu, seperti di bawah.

### Belum punya: Prometheus dan Grafana dengan Docker

Untuk server Linux. Buat folder, dan salin aturan peringatannya ke sana. Jalankan dari folder Aerish WAF (`cd /opt/aerish-waf`):

```bash
mkdir -p ~/pantau && cp deployment/monitoring/alerts.yaml ~/pantau/aerish-alerts.yaml
```

```bash
cd ~/pantau
```

Simpan isi `prometheus.yml` di atas sebagai `~/pantau/prometheus.yml`, dan ini sebagai `~/pantau/docker-compose.yml`:

```yaml
services:
  prometheus:
    image: prom/prometheus:v3
    network_mode: host        # supaya 127.0.0.1:18081 terjangkau
    command:
      - --config.file=/etc/prometheus/prometheus.yml
      - --storage.tsdb.path=/prometheus
      - --storage.tsdb.retention.time=30d
      - --web.listen-address=127.0.0.1:9090
    volumes:
      - ./prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - ./aerish-alerts.yaml:/etc/prometheus/aerish-alerts.yaml:ro
      - prometheus:/prometheus
    restart: unless-stopped
  grafana:
    image: grafana/grafana:12.4
    network_mode: host
    environment:
      GF_SERVER_HTTP_ADDR: 127.0.0.1
      GF_SERVER_HTTP_PORT: "3000"
    volumes:
      - grafana:/var/lib/grafana
    restart: unless-stopped
volumes:
  prometheus:
  grafana:
```

```bash
docker compose up -d
```

Keduanya hanya terbuka di server itu sendiri. Buka dari komputer Anda lewat SSH, dan biarkan jendelanya terbuka:

```bash
ssh -L 9090:127.0.0.1:9090 -L 3000:127.0.0.1:3000 NAMA@IP-SERVER-ANDA
```

Di <http://localhost:9090/targets>, `aerish-waf` harus `UP`. Grafana ada di <http://localhost:3000>: pertama kali masuk dengan `admin` dan
`admin`, lalu pilih kata sandi Anda sendiri. Peringatan yang sedang menyala ada di
<http://localhost:9090/alerts>. Supaya dikirim sebagai pesan, Prometheus perlu Alertmanager; tanpa itu, pesan dari Console (bagian
1) tetap jalan.

## 3. Prometheus di Kubernetes

Perlu Prometheus Operator, misalnya dari kube-prometheus-stack. Tambahkan ini ke `aerish-values.yaml`
([panduan Kubernetes](../deployment/kubernetes/README.md)). Ganti `monitoring` dengan nama rilis dan namespace Prometheus Anda:

```yaml
metrics:
  serviceMonitor:
    enabled: true
    labels: { release: monitoring }      # nama rilis kube-prometheus-stack
  prometheusRule:
    enabled: true
    labels: { release: monitoring }
  dashboard:
    enabled: true                        # ConfigMap untuk sidecar Grafana
networkPolicy:
  metricsFrom:
    - namespaceSelector:
        matchLabels: { kubernetes.io/metadata.name: monitoring }   # namespace Prometheus
```

Lalu jalankan perintah pasang yang sama (`CHART` dijelaskan di bagian 1 panduan Kubernetes):

```bash
helm upgrade --install aerish-waf "$CHART" -n aerish-waf -f aerish-values.yaml
```

Prometheus tanpa Operator, di dalam cluster, menemukan semua pod gateway lewat DNS. `networkPolicy.metricsFrom` di atas tetap perlu:

```yaml
scrape_configs:
  - job_name: aerish-waf
    dns_sd_configs:
      - { names: [aerish-waf-gateway-control.aerish-waf.svc.cluster.local], type: A, port: 18081 }
```

Port 18082 di service yang sama berisi angka bawaan controller (antrean kerja, permintaan ke API server); untuk peringatan dan
dasbor di sini tidak diperlukan.

## 4. Dasbor Grafana

Di Kubernetes dasbornya datang sendiri. Di satu server:

1. **Connections → Data sources → Add data source → Prometheus**, alamat `http://127.0.0.1:9090`, lalu **Save & test**.
2. **Dashboards → New → Import**, unggah
   [deployment/monitoring/grafana-aerish.json](../deployment/monitoring/grafana-aerish.json), pilih Prometheus tadi.

Dasbor **Aerish WAF** menjawab empat pertanyaan, dari atas ke bawah: apakah sehat, apakah lambat, siapa yang menyerang, dan berapa
biayanya (prosesor, memori, lalu lintas). Di atas bisa dipilih satu situs atau satu mesin.

## 5. Peringatan

**critical**: pengunjung atau perlindungan terganggu sekarang. **warning**: periksa hari ini. Setiap peringatan membawa penjelasan dan
langkahnya sendiri (dalam bahasa Inggris). Angkanya titik awal; ubah di salinan Anda kalau terlalu sering atau terlalu jarang.

| Peringatan | Tingkat | Menyala kalau | Langkah pertama |
|---|---|---|---|
| `AerishEngineAway` | critical | Mesin tidak memberi angka 2 menit | `./aerish status`, lalu `./aerish logs waf` |
| `AerishNoNumbers` | critical | Prometheus tidak mengenal satu mesin pun, 10 menit | Halaman Targets di Prometheus |
| `AerishRestarts` | critical | Mesin mulai lebih dari dua kali dalam 30 menit | Log sebelum mulai ulang; memori kurang? |
| `AerishProtectionSwitchedOff` | critical | `ENGINE_OVERRIDE` sudah 2 jam membuat semua situs tidak memblokir | Perbaiki penyebabnya, lalu hapus baris itu dari `.env` dan jalankan `./aerish start` |
| `AerishSiteNotServed` | critical | Ada situs yang tidak bisa dibuka karena pengaturannya salah | Ringkasan di Console menyebut situs dan sebabnya |
| `AerishSettingsNotLoaded` | warning | Pengaturan baru ditolak, yang lama masih dipakai | Ringkasan di Console |
| `AerishVirtualPatchesNotLoaded` | warning | `aerish-vpatch.conf` hilang atau salah | `./aerish logs waf` menyebut barisnya |
| `AerishTokenKeysAway` | critical | Kunci untuk memeriksa token (JWT) tidak bisa diambil | Buka `jwks_url` dari server itu |
| `AerishCertificateEnds` | warning | Sertifikat habis dalam 14 hari | Halaman Sertifikat di Console |
| `AerishCertificateEndsNow` | critical | Sertifikat habis dalam 3 hari | Unggah atau minta yang baru sekarang |
| `AerishApplicationAway` | critical | Semua server sebuah situs tidak menjawab | Apakah aplikasinya jalan? |
| `AerishServerOfApplicationAway` | warning | Satu dari beberapa server tidak menjawab, 10 menit | Perbaiki server yang disebut |
| `AerishApplicationErrors` | warning | Lebih dari 5% jawaban adalah galat 5xx | Log aplikasi |
| `AerishSlow` | warning | WAF sendiri perlu lebih dari 0,1 detik untuk seperseratus permintaan paling lambat | Prosesor penuh? Unggahan besar? Redis lambat? |
| `AerishOverloaded` | critical | Lebih dari 10 permintaan atau koneksi ditolak dalam 10 menit karena penuh | Serangan? Kalau bukan, tambah prosesor atau memori |
| `AerishMemoryNearLimit` | warning | Memori di atas 88% dari batas | Naikkan `WAF_MEMORY` (Kubernetes: `gateway.resources.limits.memory`) |
| `AerishHttp2Flood` | warning | Banyak koneksi HTTP/2 mengantre | Cari dan blokir alamat dengan koneksi terbanyak |
| `AerishSharedLimitsAway` | warning | Redis tidak menjawab, tiap mesin menghitung sendiri | Apakah Redis jalan dan kata sandinya benar? |
| `AerishEventsLost` | warning | Kejadian tidak tertulis | Disk penuh? ClickHouse mati? |

Aturan ini diperiksa oleh tes mesin terhadap angka yang sungguh dikeluarkannya. Dengan Prometheus Operator, Grafana, dan Prometheus
sungguhan belum pernah dicoba, begitu juga berkas-berkas di halaman ini; kalau ada yang tidak cocok, laporkan.

## 6. Semua metrik

Semua mulai dari nol saat mesin dimulai. `site` kosong berarti permintaan itu memakai nama yang bukan milik situs mana pun.
Beberapa pertanyaan yang sering, untuk halaman Query di Prometheus:

| Pertanyaan | Kueri |
|---|---|
| Permintaan per detik, menurut hasilnya | `sum by (action) (rate(aerish_requests_total[5m]))` |
| Serangan yang ditolak hari ini, menurut jenisnya | `sum by (threat) (increase(aerish_attacks_total{action="blocked"}[1d]))` |
| Waktu yang ditambahkan WAF, 99 dari 100 permintaan | `histogram_quantile(0.99, sum by (le) (rate(aerish_waf_duration_seconds_bucket[5m])))` |
| Prosesor yang dipakai | `rate(aerish_cpu_seconds_total[5m])` |

### Keadaan mesin

| Metrik | Jenis | Arti |
|---|---|---|
| `aerish_build_info{version,crs_version}` | gauge | Versi mesin dan aturannya; selalu 1 |
| `aerish_start_time_seconds` | gauge | Kapan mesin dimulai (waktu unix) |
| `aerish_draining` | gauge | 1 selama mesin sedang berhenti |
| `aerish_config_ok` | gauge | 0 kalau pengaturan terakhir tidak bisa dibaca |
| `aerish_config_loaded_time_seconds` | gauge | Kapan pengaturan yang dipakai dimuat (waktu unix) |
| `aerish_engine_override{mode}` | gauge | 1 untuk mode yang dipaksakan `ENGINE_OVERRIDE` ke semua situs: `On` `DetectionOnly` `Off`. Tanpa itu semuanya 0 |
| `aerish_sites` | gauge | Situs yang dilayani |
| `aerish_site_errors` | gauge | Situs atau nama tambahan yang tidak dilayani seperti pengaturannya |
| `aerish_sites_unserved` | gauge | Situs yang tidak bisa dibuka karena pengaturannya salah |
| `aerish_waf_engines` | gauge | Kumpulan aturan di memori. Situs dengan pengaturan sama berbagi satu |
| `aerish_virtual_patches` | gauge | Aturan dari `aerish-vpatch.conf` yang dipakai |
| `aerish_virtual_patches_ok` | gauge | 0 kalau berkas itu hilang atau salah |
| `aerish_certificate_expiry_time_seconds{site}` | gauge | Kapan sertifikat berakhir (waktu unix) |
| `aerish_cpu_seconds_total` | counter | Waktu prosesor yang dipakai |
| `aerish_memory_used_bytes` | gauge | Memori yang dipakai |
| `aerish_memory_limit_bytes` | gauge | Batas memori container. Tidak ada kalau tanpa batas |
| `aerish_goroutines` | gauge | Tugas di dalam mesin; setiap koneksi punya beberapa |

### Permintaan dan serangan

| Metrik | Jenis | Arti |
|---|---|---|
| `aerish_requests_running` | gauge | Permintaan yang sedang terbuka, termasuk WebSocket |
| `aerish_requests_total{site,action}` | counter | Permintaan selesai. `action`: `allowed` `blocked` `detected` (hanya dicatat) `challenged` `redirect` `maintenance` |
| `aerish_responses_total{site,class}` | counter | Jawaban menurut `class`: `1xx` sampai `5xx`, `none` = tanpa jawaban. Halaman pemeliharaan tidak dihitung |
| `aerish_attacks_total{threat,action}` | counter | Permintaan yang ditolak atau dicatat, menurut jenis serangannya |
| `aerish_received_bytes_total{site}` | counter | Isi yang diterima dari pengunjung |
| `aerish_sent_bytes_total{site}` | counter | Isi yang dikirim ke pengunjung |
| `aerish_request_duration_seconds{site}` | histogram | Lama seluruh permintaan, tanpa menunggu pengunjung |
| `aerish_waf_duration_seconds` | histogram | Bagian yang diperlukan mesin WAF sendiri |

### Aplikasi di belakang WAF

| Metrik | Jenis | Arti |
|---|---|---|
| `aerish_origin_up{site,origin}` | gauge | 1 kalau server aplikasi dipakai, 0 kalau dianggap mati |
| `aerish_origin_ejections_total{site,origin,reason}` | counter | Berapa kali server dikeluarkan. `reason`: `unreachable` `silent` `errors` `check` |
| `aerish_origin_first_byte_seconds` | histogram | Waktu sampai jawaban aplikasi mulai |

### Koneksi dan beban

| Metrik | Jenis | Arti |
|---|---|---|
| `aerish_connections{state}` | gauge | Koneksi pengunjung: `new` `active` `idle` `upgraded` (WebSocket) |
| `aerish_connections_limit` | gauge | Paling banyak boleh terbuka, 0 = tanpa batas |
| `aerish_connections_refused_total{reason}` | counter | Koneksi yang langsung ditutup: `limit` = terlalu banyak semuanya, `address` = dari satu alamat |
| `aerish_connections_idle_closed_total` | counter | Koneksi menganggur yang ditutup untuk memberi tempat |
| `aerish_connections_replaced_total` | counter | Koneksi terpakai, WebSocket lebih dulu, yang ditutup karena alamatnya memegang lebih dari sepersepuluh tempat sementara yang lain tidak kebagian |
| `aerish_inspections_running` | gauge | Pemeriksaan yang sedang dihitung |
| `aerish_inspections_waiting` | gauge | Permintaan yang menunggu giliran diperiksa |
| `aerish_http2_waiting` | gauge | Koneksi HTTP/2 yang datanya menunggu dibuka |
| `aerish_body_memory_bytes` | gauge | Memori untuk isi unggahan dan formulir saat ini |
| `aerish_body_memory_limit_bytes` | gauge | Batasnya untuk semua bersama-sama, 0 = tanpa batas |
| `aerish_overload_refused_total{reason}` | counter | Dijawab 503 karena penuh: `inspection` `large_body` `body_memory` `body_memory_address` `header_memory` `slow_body` |

### Batas laju bersama (hanya dengan Redis)

| Metrik | Jenis | Arti |
|---|---|---|
| `aerish_shared_limits_up` | gauge | 1 selama semua mesin menghitung bersama, 0 kalau masing-masing sendiri |
| `aerish_shared_limits_seconds` | histogram | Waktu sampai Redis menjawab |
| `aerish_shared_limits_fallback_total` | counter | Permintaan yang dihitung sendiri walau ada Redis |

### Cache, kompresi, WebSocket, dan token

| Metrik | Jenis | Arti |
|---|---|---|
| `aerish_cache_requests_total{result}` | counter | `hit` = dari memori, `stale` = dari memori karena aplikasi gagal, `miss` = dari aplikasi, `bypass` = tidak boleh dari memori |
| `aerish_cache_bytes` | gauge | Memori untuk jawaban yang disimpan |
| `aerish_cache_evictions_total` | counter | Jawaban yang dibuang karena memorinya penuh |
| `aerish_compressed_bytes_total{kind}` | counter | Jawaban yang dikompres: `in` = sebelum, `out` = sesudah |
| `aerish_websocket_messages_total{result}` | counter | Pesan dari pengunjung: `passed` `observed` `refused` `binary` `too_large` `unchecked` |
| `aerish_jwt_checks_total{result}` | counter | Hasil pemeriksaan token: `valid` `remembered` `missing` `several` `malformed` `algorithm` `unknown_key` `signature` `expired` `not_yet_valid` `issuer` `audience` `no_keys` |
| `aerish_jwks_up{site}` | gauge | 1 kalau situs punya kunci untuk memeriksa token |

### Catatan kejadian

`sink` adalah tujuannya: `security_log` (berkas log keamanan) atau `clickhouse_events` (grafik lalu lintas).

| Metrik | Jenis | Arti |
|---|---|---|
| `aerish_sink_enabled{sink}` | gauge | 1 kalau kejadian ditulis ke sana |
| `aerish_sink_ok{sink}` | gauge | 0 setelah gagal, sampai berhasil lagi |
| `aerish_sink_queued{sink}` | gauge | Kejadian yang menunggu ditulis |
| `aerish_sink_written_total{sink}` | counter | Kejadian yang tertulis |
| `aerish_sink_dropped_total{sink}` | counter | Kejadian yang hilang |

## Kalau ada masalah

- **Target `DOWN` di Prometheus:** coba `curl http://127.0.0.1:18081/metrics` di server itu. Menjawab, tetapi Prometheus tetap `DOWN`?
  Prometheus-nya berjalan di container tanpa `network_mode: host`.
- **Kubernetes, tidak ada target:** label `release` tidak cocok dengan rilis Prometheus Anda. Target ada tetapi `DOWN`:
  `networkPolicy.metricsFrom` belum menyebut namespace Prometheus.
- **Dasbor kosong:** pilih sumber data dan **Job** yang benar di bagian atas dasbor.
- **`./aerish enable metrics` menolak karena port dipakai:** pilih nomor lain di `METRICS_PORT`, lalu pakai nomor itu juga di
  `prometheus.yml`.

Punya CrowdSec? [Jembatannya](../deployment/integrations/crowdsec/README.md) meneruskan putusan CrowdSec ke WAF.
