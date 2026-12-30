# Aerish WAF di Kubernetes

[English](README.en.md)

Ingress controller dengan WAF di dalamnya. Pakai objek `Ingress` atau **Gateway API** biasa; setiap permintaan diperiksa
dengan aturan OWASP CRS sebelum diteruskan ke pod Anda.

| Cara mengatur | Untuk siapa |
|---|---|
| **Console**, halaman Kubernetes | Publikasikan aplikasi dan atur perlindungan lewat browser |
| **Helm** | Memasang, memperbarui, dan mengatur gateway |
| **Manifest YAML** | `kubectl apply` atau GitOps, tanpa Helm |

Ketiganya boleh dicampur, karena semuanya berakhir di objek Kubernetes yang sama.

```
pengunjung ─► load balancer ─► pod gateway ─► pod aplikasi
                               ├ waf          mesin WAF dan proxy
                               └ controller   membaca Ingress, Gateway API, WafPolicy, Service, Secret
              Console ◄──────► gateway        situs, sertifikat, kejadian
```

**Yang diperlukan:** Kubernetes 1.25 ke atas (1.27 kalau memakai `gateway.minNodes`), Helm 3 ke atas atau `kubectl`, penyimpanan (PVC)
10 GB untuk Console, dan load balancer atau node yang bisa dijangkau pengunjung. Dua pod gateway dan Console memesan sekitar
0,5 prosesor dan 1 GB memori.

**Sudah diuji** di k3s (ARM64) dan di cluster kind dengan empat node (x86_64). Cluster milik penyedia cloud belum diuji.

## 1. Siapkan chart dan image

Ambil repo ini sekali, karena contoh-contoh di bawah ada di dalamnya. Semua perintah di panduan ini dijalankan di foldernya:

```bash
git clone https://github.com/lunarachema/aerish-waf.git
```

```bash
cd aerish-waf
```

### Dari rilis (disarankan)

Chart sebuah rilis menyebut image yang sudah jadi, untuk amd64 dan arm64, menurut checksum-nya. Registry sendiri tidak perlu.

```bash
VERSION=0.1.0-rc.2
CHART=aerish-waf-$VERSION.tgz
curl -fLO https://github.com/lunarachema/aerish-waf/releases/download/v$VERSION/$CHART
```

Buat berkas kosong untuk pengaturan Anda sendiri. Simpan berkas ini; semua perubahan nanti ditulis di sana:

```bash
touch aerish-values.yaml
```

Kalau `curl` menjawab 404, atau pod nanti berhenti di `ErrImagePull`, image jadi untuk versi itu tidak ada. Pakai cara berikutnya.

### Bangun sendiri

Ada dua image: `waf-gateway` dan `waf-console`. Kirim ke registry yang bisa dijangkau cluster Anda, untuk amd64 dan arm64 sekaligus.
Masuk dulu dengan `docker login`, lalu:

```bash
VERSION=0.1.0-rc.2 REGISTRY=registry.example.com/team deployment/kubernetes/publish-images.sh
```

Versi yang sudah ada tidak pernah ditimpa. Untuk satu jenis prosesor saja, tambahkan `PLATFORMS=linux/amd64`.

Buat berkas pengaturan milik Anda dari contoh, lalu isi alamat registry dan versinya (registry publik: hapus
`imagePullSecrets`). Simpan berkas ini; semua perubahan nanti ditulis di sana:

```bash
CHART=deployment/kubernetes/chart/aerish-waf
cp deployment/kubernetes/examples/values-registry.yaml aerish-values.yaml
```

Chart di repo ini menamai image-nya `aerish/...`. Nama itu di Docker Hub bukan milik kami, jadi image-nya tidak pernah diambil dari internet:
selama alamat registry belum diisi, pod berhenti di `ErrImageNeverPull`. Untuk mencoba tanpa registry, muat image-nya ke setiap node
(`k3s ctr images import`, `kind load docker-image`).

## 2. Pasang

Buat namespace-nya:

```bash
kubectl create namespace aerish-waf
```

Hanya untuk registry privat milik Anda sendiri: simpan izin mengambil image. Tulis kata sandi atau token yang hanya boleh membaca di
berkas `password.txt`, dan hapus berkas itu sesudahnya:

```bash
kubectl -n aerish-waf create secret docker-registry registry-login --docker-server=registry.example.com --docker-username=NAMA --docker-password="$(cat password.txt)"
```

Pasang. Perintah yang sama dipakai lagi setiap kali `aerish-values.yaml` berubah. Di terminal baru, isi dulu `CHART` lagi (bagian 1):

```bash
helm upgrade --install aerish-waf "$CHART" -n aerish-waf -f aerish-values.yaml
```

Tunggu sampai pod-nya siap. Yang benar: dua pod gateway `2/2 Running` dan satu Console `1/1 Running`.

```bash
kubectl -n aerish-waf get pods
```

Buka Console, biarkan perintah ini berjalan, lalu buka <http://localhost:4000> dengan pengguna `admin`:

```bash
kubectl -n aerish-waf port-forward service/aerish-waf-console 4000:4000
```

Kata sandi pertamanya ada di log:

```bash
kubectl -n aerish-waf logs deployment/aerish-waf-console | grep "one-time password"
```

**Tanpa Helm:** rilis punya isi yang sama sebagai satu berkas, termasuk namespace-nya:

```bash
kubectl apply -f https://github.com/lunarachema/aerish-waf/releases/download/v$VERSION/aerish-waf.yaml
```

Dengan image yang Anda bangun sendiri, buat dulu berkas ini. Helm diperlukan di komputer Anda, bukan di cluster:

```bash
VERSION=0.1.0-rc.2 REGISTRY=registry.example.com/team PULL_SECRET=registry-login deployment/kubernetes/build-manifest.sh
```

```bash
kubectl apply -f deployment/kubernetes/manifests/aerish-waf.yaml
```

Semua pilihan ada di [values.yaml](chart/aerish-waf/values.yaml). Contoh siap pakai, ditambahkan sesudah berkas Anda
(`-f aerish-values.yaml -f deployment/kubernetes/examples/values-metallb.yaml`):

| Contoh | Untuk |
|---|---|
| [values-metallb.yaml](examples/values-metallb.yaml) | Server sendiri dengan MetalLB atau kube-vip |
| [values-bare-metal.yaml](examples/values-bare-metal.yaml) | Port 80 dan 443 langsung di node, tanpa load balancer |
| [values-aws-nlb.yaml](examples/values-aws-nlb.yaml) | Load balancer AWS |
| [values-autoscaling.yaml](examples/values-autoscaling.yaml) | Jumlah pod mengikuti beban |
| [values-shared-storage.yaml](examples/values-shared-storage.yaml) | Console yang bisa pindah node sendiri |
| [values-gitops.yaml](examples/values-gitops.yaml) | Semua dari Git, tanpa Console |

## 3. Publikasikan aplikasi

Lewat Console (**Kubernetes → Publikasikan aplikasi**) atau dengan YAML: [ingress.yaml](examples/ingress.yaml).
Yang penting hanya `ingressClassName: aerish`. Arahkan DNS ke alamat ini:

```bash
kubectl -n aerish-waf get service aerish-waf-gateway
```

> Host baru mulai dalam mode **monitor**: serangan dicatat, belum ditolak. Lihat kejadiannya beberapa hari, buat
> pengecualian bila perlu, lalu pasang `waf.aerish.com/mode: block`.
> Lihat [Permintaan sah yang diblokir](../../docs/salah-blokir.md).

Coba dengan serangan yang tidak berbahaya. Dalam mode block jawabannya `403`; dalam mode monitor jawabannya dari aplikasi Anda,
dan serangannya muncul di Console, halaman **Kejadian**:

```bash
curl -s -o /dev/null -w '%{http_code}\n' 'https://toko.example.com/?id=1%20UNION%20SELECT%20username,password%20FROM%20users--'
```

**Sertifikat:** Secret `kubernetes.io/tls` seperti biasa. cert-manager berfungsi, termasuk HTTP-01. Anotasi
`cert-manager.io/private-key-algorithm: ECDSA` di Ingress membuat setiap koneksi HTTPS baru sekitar tiga kali lebih ringan bagi
prosesor gateway daripada kunci RSA bawaan. `console.acme` hanya untuk situs yang dibuat di halaman Situs, bukan untuk Ingress.

## 4. Ketersediaan tinggi

### Berapa pod

| Cluster | Isi di values |
|---|---|
| Satu node | Bawaan: `gateway.replicas: 2`. Pembaruan tanpa jeda, tetapi node mati berarti semua mati |
| Dua node | `gateway.replicas: 2` dan `gateway.minNodes: 2` |
| Tiga node atau lebih | `gateway.minNodes: 2`, dan `gateway.replicas` 2 atau lebih menurut beban |
| Setiap node menerima pengunjung | `gateway.kind: DaemonSet`: satu pod di setiap node |

`minNodes: 2` berarti pod gateway tidak pernah berkumpul di satu node. Kalau jumlah node sama dengan `minNodes`, `replicas` dan
`autoscaling.maxReplicas` jangan lebih dari itu, atau node tidak bisa dikosongkan.

### Apa yang terjadi kalau

| Kejadian | Akibatnya |
|---|---|
| Pembaruan, node dikosongkan, pod dikurangi | Tidak terasa. Pod yang pergi tetap melayani `gateway.drainSeconds` (30) detik, sampai load balancer berhenti mengirim pengunjung. Perlu Kubernetes 1.26 atau lebih baru |
| Node mati mendadak | Sebagian pengunjung gagal sampai load balancer menyadarinya: jarak x jumlah gagal pemeriksaannya, ditambah batas waktu tiap pemeriksaan. Pod pengganti dibuat setelah sekitar satu setengah menit |
| API server mati | Pengunjung tetap dilayani dengan pengaturan terakhir |
| Console mati | Pengunjung tidak terganggu. Pengaturan tidak bisa diubah, dan sertifikat Console tidak diperpanjang, sampai ia jalan lagi |
| Data Console hilang | Situsnya tetap dilayani dari salinan di sebuah Secret. **Pulihkan cadangan dulu**: situs pertama yang disimpan di Console kosong menggantikan semua situs lama |
| Pod baru dengan banyak situs | Boleh memuat sampai sepuluh menit. Pengunjung baru dikirim ke sana sesudah selesai |

### Load balancer

`drainSeconds` harus lebih lama dari jarak x jumlah gagal pemeriksaan kesehatannya, misalnya 10 detik x 2.
`terminationGracePeriodSeconds` ikut dinaikkan sendiri. Yang perlu diatur di penyedia Anda, dengan anotasi Service milik mereka:

- listener TCP, dan pemeriksaan kesehatan ke `healthCheckNodePort` (biasanya dipilih sendiri oleh penyedia);
- jangan putus koneksi yang sedang berjalan ke node yang tidak sehat;
- `externalTrafficPolicy` tetap `Local` (bawaan), supaya alamat pengunjung terlihat;
- HTTPS berakhir di load balancer (ALB)? Isi subnet-nya di `gateway.httpTrustedProxies`.

### Batas laju bersama lewat Redis

Tanpa Redis setiap pod menghitung sendiri: dengan tiga pod, seorang pengunjung bisa mengirim sampai tiga kali batas yang Anda
tulis. Dengan Redis semua pod menghitung bersama. Simpan alamatnya di sebuah Secret:

```bash
kubectl -n aerish-waf create secret generic aerish-redis --from-literal=redis-url='redis://:SANDI@redis.example:6379/0'
```

Tambahkan ini di bawah `gateway:` di `aerish-values.yaml`, lalu jalankan perintah pasang tadi:

```yaml
gateway:
  sharedLimits:
    existingSecret: aerish-redis
```

Setiap pod menulis `shared Redis enabled` di lognya:

```bash
kubectl -n aerish-waf logs -l app.kubernetes.io/component=gateway -c waf --tail=-1 | grep "shared Redis"
```

Redis mati atau lambat tidak menghentikan situs. Tiap pod menghitung sendiri dan mencoba lagi setiap beberapa detik.
`rediss://` memakai TLS. Kalau beberapa pemasangan berbagi satu Redis, beri masing-masing `RATE_LIMIT_REDIS_PREFIX` di
`gateway.extraEnv`.

### Apa yang sama di semua pod

| | Tanpa Redis | Dengan Redis |
|---|---|---|
| Situs, sertifikat, perlindungan | sama | sama |
| Cookie pemeriksaan browser dan cookie "pod yang sama" | berlaku di semua pod | berlaku di semua pod |
| Batas laju (`rate-limit`) | per pod | bersama |
| Blokir sementara, dan pencabutannya | per pod, hilang saat pod mulai ulang | bersama dalam sekitar 2 detik, tetap ada |
| Koneksi bersamaan (`conn-limit`) | per pod | per pod |
| Jawaban yang disimpan (cache) | per pod. **Kosongkan simpanan** di Console mengosongkan semua pod | sama |
| Keadaan pod aplikasi (sehat atau tidak) | per pod | per pod |
| Log keamanan dan metrik | per pod. Console dan Prometheus mengumpulkannya | sama |

### Pengunjung tetap di pod aplikasi yang sama

Hanya perlu kalau aplikasi menyimpan sesi di memorinya sendiri. Pasang di Ingress:

```yaml
metadata:
  annotations:
    waf.aerish.com/affinity: cookie
```

Berlaku sampai browser ditutup, atau sampai pod itu hilang; lalu pengunjung dipindahkan ke pod lain. Bisa juga dengan
`settings.sticky: { mode: cookie }` di WafPolicy, `sessionPersistence` di Gateway API, atau di Console: **Kubernetes →**
aplikasinya **→ Pod dan pemeliharaan**. Nama dan masa berlaku cookie tidak bisa diatur.

### Halaman pemeliharaan

Pengunjung mendapat halaman pemberitahuan (503), Anda sendiri tetap masuk. Berakhir sendiri pada waktu `until`:

```yaml
apiVersion: waf.aerish.com/v1alpha1
kind: WafPolicy
metadata: { name: toko, namespace: toko }
spec:
  targetRefs: [{ kind: Ingress, name: toko }]
  settings:
    maintenance:
      enabled: true
      until: "2027-01-10T02:00:00+07:00"
      message: Kami sedang memindahkan toko.
      allow_ips: [203.0.113.7]
```

Tombolnya juga ada di Console, di tempat yang sama dengan cookie di atas.

### Penyimpanan Console

Pod gateway tidak menyimpan apa pun; hanya Console yang perlu disk. Disk jaringan biasa (ReadWriteOnce) cukup. Kalau node Console
mati, disk itu baru pindah setelah beberapa menit, dan disk lokal node tidak pernah pindah. Dengan berkas bersama (NFS, lihat
[values-shared-storage.yaml](examples/values-shared-storage.yaml)) Console pindah sendiri. Dengan disk biasa, jalankan ini
**setelah node itu pasti mati**, dan hapus tandanya saat node kembali (perintah yang sama dengan `-` di akhir):

```bash
kubectl taint nodes NAMA-NODE node.kubernetes.io/out-of-service=nodeshutdown:NoExecute
```

`console.replicas` tidak ada: dua Console akan saling menimpa.

### Jumlah pod otomatis

Perlu metrics-server (`kubectl top pods` harus menjawab). Pasang dengan contoh yang sudah jadi, 2 sampai 10 pod:

```bash
helm upgrade --install aerish-waf "$CHART" -n aerish-waf -f aerish-values.yaml -f deployment/kubernetes/examples/values-autoscaling.yaml
```

| Permintaan kecil per detik | Pod, dengan contoh itu (500m) | Pod, dengan bawaan (200m) |
|---|---|---|
| 250 | 2 | 3 |
| 1.000 | 4 | 10 |
| 2.000 | 8 | 10 |
| 2.600 | 10 | 10 |

Angka itu dihitung dari 750 permintaan per detik tiap prosesor (lihat Ukuran), bukan diukur di cloud. Pod baru dibuat kalau mesin
rata-rata memakai 70% dari `gateway.resources.requests.cpu`; karena itu `autoscaling.enabled: true` saja tidak cukup. Naik paling
cepat dua kali lipat tiap 30 detik; turun setelah lima menit tenang, satu pod per menit. Mulai Kubernetes 1.30 hanya mesin
WAF yang dihitung, sebelumnya seluruh pod.

## 5. Ukuran

| Bagian | Dipesan | Batas |
|---|---|---|
| Mesin WAF, tiap pod gateway | 0,2 prosesor, 384 MB | 1 GB memori, prosesor sengaja tanpa batas |
| Controller, tiap pod gateway | 0,02 prosesor, 64 MB | 384 MB |
| Console | 0,05 prosesor, 128 MB | 512 MB |
| Disk Console | 10 GB | log keamanan 90 hari atau 2 GB |

**Prosesor.** Satu prosesor penuh memeriksa sekitar 750 permintaan kecil per detik (Apple M5, satu situs, tingkat `standard`). Di
server sewaan hitung lebih sedikit. Formulir besar dan JSON memerlukan jauh lebih banyak. Ukur sendiri:

```bash
kubectl -n aerish-waf top pods --containers
```

**Memori.** Mesin membaca batas memorinya sendiri (`gateway.resources.limits.memory`) dan mengatur sisanya menurut angka itu. Yang
lewat batas mendapat 503 atau ditolak, supaya mesinnya tidak mati:

| Batas memori | Semua unggahan bersamaan | Koneksi bersamaan | Simpanan jawaban |
|---|---|---|---|
| 512 MB | 256 MB | 2.600 | 64 MB |
| 1 GB (bawaan) | 512 MB | 5.200 | 128 MB |
| 2 GB | 1 GB | 10.400 | 256 MB |
| 4 GB | 2 GB | 20.900 | 512 MB |

Setiap angka bisa diatur sendiri lewat `gateway.extraEnv`; daftarnya ada di [values.yaml](chart/aerish-waf/values.yaml).

## 6. Pantau

- **Metrik, peringatan, dan dasbor** untuk Prometheus dan Grafana: [Pemantauan](../../docs/pemantauan.md).
- **CrowdSec:** [jembatan](../integrations/crowdsec/README.md) yang meneruskan putusannya ke daftar blokir sementara WAF.
- **Log:** `kubectl -n aerish-waf logs -l app.kubernetes.io/component=gateway -c waf` (atau `-c controller`).

## 7. Perbarui

Buat cadangan dulu di Console (**Cadangan**), dan baca [Naik versi](../../docs/naik-versi.md). Lalu ambil chart versi baru (bagian 1,
dengan nomor baru di `VERSION`). Image-nya Anda bangun sendiri? Jalankan `git pull`, kirim image yang baru, dan ganti kedua `tag` di
`aerish-values.yaml`. Lalu jalankan perintah pasang yang sama:

```bash
helm upgrade --install aerish-waf "$CHART" -n aerish-waf -f aerish-values.yaml
```

```bash
kubectl -n aerish-waf rollout status deployment/aerish-waf-gateway
```

Kalau hasilnya tidak baik, `helm rollback aerish-waf -n aerish-waf` kembali ke versi sebelumnya. Data Console tidak ikut
kembali; untuk itu ada cadangan.

## Gateway API

Penerus Ingress dari Kubernetes. Definisinya (CRD) dipasang sekali untuk seluruh cluster:

```bash
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.3/standard-install.yaml
```

Gateway mengenalinya dalam satu menit tanpa mulai ulang. `helm upgrade` berikutnya membuat GatewayClass `aerish`;
tanpa Helm, ambil dari contoh [gateway-api.yaml](examples/gateway-api.yaml).

| Didukung | Catatan |
|---|---|
| Gateway | Semua berbagi alamat dan port WAF (80 dan 443). Listener di port lain ditolak lewat status |
| HTTPRoute, GRPCRoute | Path, header, query, metode; bobot; ubah header, redirect, rewrite, CORS |
| ReferenceGrant, BackendTLSPolicy | Sertifikat dan Service dari namespace lain; HTTPS ke pod |
| WafPolicy | `targetRefs` boleh Ingress, HTTPRoute, GRPCRoute, atau Gateway (untuk semua host di dalamnya) |

- HTTP **tidak** otomatis diarahkan ke HTTPS. Pakai filter `RequestRedirect` seperti di contoh.
- Filter yang tidak didukung (`RequestMirror`, `ExternalAuth`, `ExtensionRef`) membuat aturannya dijawab 500, tidak diam-diam dilewati.
- `retry` tidak berpengaruh. Timeout dibulatkan ke detik dan dihitung sampai jawaban mulai.
- Anotasi `waf.aerish.com/` untuk perlindungan juga berlaku di HTTPRoute dan GRPCRoute.
- Dua Gateway tidak bisa melayani host dan path yang sama dengan aplikasi berbeda, karena alamatnya satu. Pakai host yang
  berbeda.

Uji kesesuaian resmi Gateway API v1.6.3 (24 Desember 2026, k3s 1.33): HTTP inti 35 dari 36, HTTP tambahan 22 dari 22, gRPC
inti 14 dari 14. Yang gagal, `HTTPRouteMultipleGateways`, adalah batas satu alamat di atas.

## Login dan CORS

Contoh: [auth.yaml](examples/auth.yaml). Bisa lewat anotasi, WafPolicy (`spec.auth`, `spec.cors`), atau Console.

- **Kata sandi:** Secret berisi berkas htpasswd dengan kunci `auth`, di namespace yang sama. Sandi baru berlaku dalam satu
  menit. bcrypt dianjurkan (`htpasswd -nB nama`).
- **Layanan login** (misalnya oauth2-proxy): ditanya untuk setiap permintaan. Hanya jawaban 2xx yang membuka pintu.
- Kalau Secret atau layanannya tidak ada, atau anotasinya salah ketik, path itu **tertutup** (503).
- Berbeda dari ingress-nginx: asal `*` tidak pernah mendapat cookie, dan sertifikat `auth-url` https diperiksa.
- Alamat yang bisa dibaca aplikasi sebagai path yang dijaga (`/x;/../admin`) ditolak dengan 403. Huruf besar dan kecil
  tetap dibedakan: kalau aplikasi Anda tidak membedakannya, jaga path itu dengan `use-regex`.

## gRPC

Pakai GRPCRoute, atau `backend-protocol: GRPC` (`GRPCS` untuk TLS ke pod). Setiap pesan ditahan sampai selesai diperiksa,
termasuk di stream dua arah. Penolakan sampai ke program sebagai `grpc-status`.

- Pesan di atas 4 MiB ditolak dalam mode block (aturan 10000035).
- Isi pesan dibaca tanpa berkas `.proto`. Kalau ada salah tolak, buat pengecualian untuk nomor field-nya, misalnya `ARGS:grpc.2.1`.
- Pasang `conn-limit` untuk layanan publik: satu stream dihitung satu koneksi.
- HTTP/2 tanpa TLS diterima di port HTTP; matikan dengan `HTTP2_CLEARTEXT=off` di `gateway.extraEnv`.

## Canary

Contoh: [canary.yaml](examples/canary.yaml). Ingress kedua dengan host, path, dan jenis path yang sama mendapat sebagian
pengunjung: menurut header, lalu cookie, lalu bobot. Login dan perlindungannya selalu milik Ingress utama. Kalau canary
tidak punya pod yang siap, semua pengunjung kembali ke versi utama. Setiap permintaan diundi lagi, jadi pakai cookie kalau
seorang pengunjung harus tetap di versi yang sama.

## Anotasi

| `waf.aerish.com/...` | Nilai |
|---|---|
| `mode`, `level` | `off` `monitor` `block`; `basic` `standard` `strict` |
| `rate-limit`, `rate-limit-burst`, `conn-limit` | Permintaan per detik tiap pengunjung; tambahan sesaat; koneksi bersamaan |
| `allow-ips`, `block-ips` | Alamat atau rentang, dipisah koma. Berlaku untuk path di Ingress itu |
| `allow-countries`, `block-countries` | Kode negara, misalnya `ID,SG` |
| `body-size`, `tls-min` | Misalnya `20m`; `1.2` |
| `ssl-redirect`, `force-ssl-redirect` | `true` `false`. Tanpa anotasi: diarahkan bila host punya sertifikat |
| `backend-protocol`, `backend-tls-verify`, `backend-tls-name` | `HTTP` `HTTPS` `GRPC` `GRPCS`; periksa sertifikat pod |
| `connect-timeout`, `response-timeout` | Detik |
| `affinity` | `cookie` `off`: pengunjung tetap di pod aplikasi yang sama |
| `use-regex`, `rewrite-target`, `replace-prefix` | Seperti ingress-nginx; `replace-prefix: /` membuang awalan path |
| `auth-type`, `auth-secret`, `auth-secret-type`, `auth-realm` | `basic`; nama Secret; `auth-file` `auth-map`; teks di jendela login |
| `auth-url`, `auth-signin`, `auth-signin-redirect-param`, `auth-method`, `auth-response-headers`, `auth-always-set-cookie` | Layanan login. Header jawabannya diteruskan ke aplikasi |
| `satisfy` | `all` `any`: perlu semua cara login, atau cukup salah satu |
| `enable-cors`, `cors-allow-origin`, `-methods`, `-headers`, `-credentials`, `cors-expose-headers`, `cors-max-age` | Bawaannya sama dengan ingress-nginx |
| `canary`, `canary-weight`, `-weight-total`, `-by-header`, `-by-header-value`, `-by-header-pattern`, `-by-cookie` | Lihat Canary |
| `ignore-unsupported` | `true`: tetap layani walau ada anotasi pengaman yang tidak didukung |

Selebihnya (aturan sendiri, pemeriksaan browser, cache, kompresi, WebSocket, JWT, GraphQL, dan lain-lain) ada di **WafPolicy**:
[wafpolicy.yaml](examples/wafpolicy.yaml). Semua field-nya: `kubectl explain wafpolicy.spec.settings --recursive`.
Urutan yang menang: WafPolicy, anotasi, `controller.siteDefaults`.

## Pindah dari ingress-nginx

Anotasi `nginx.ingress.kubernetes.io/` berikut dibaca langsung: `ssl-redirect`, `force-ssl-redirect`,
`backend-protocol`, `use-regex`, `rewrite-target`, `whitelist-/allowlist-/denylist-source-range`, `proxy-body-size`,
`proxy-connect-timeout`, `proxy-read-timeout`, `proxy-ssl-verify`, `proxy-ssl-name`, `server-alias`, `limit-rps`, `limit-rpm`,
`limit-connections`, `affinity`, serta semua anotasi login, CORS, dan canary di tabel atas.

Pasang keduanya berdampingan, ganti `ingressClassName` satu Ingress demi satu, lalu pindahkan DNS.
Anotasi yang tidak didukung muncul sebagai event. Kalau anotasi itu **pengaman** (`auth-tls-*`,
`auth-snippet`, digest, `*-snippet`, `ssl-passthrough`), path-nya dijawab 503: lebih baik tertutup daripada terbuka tanpa kata sandi.

## Kalau ada masalah

```bash
kubectl get events -A --field-selector type=Warning
```

| Event | Artinya |
|---|---|
| `UnsupportedAnnotation`, `InvalidAnnotation`, `UnknownAnnotation` | Anotasi tidak didukung, nilainya salah, atau namanya salah ketik |
| `NotServed` | Anotasi pengaman tidak didukung; lihat di atas |
| `ServiceNotFound`, `ServicePortNotFound` | Nama atau port Service salah |
| `ExternalNameNotAllowed` | Service bertipe ExternalName; izinkan dengan `controller.allowExternalName` |
| `SignInClosed` | Secret atau layanan login tidak bisa dipakai, jadi path-nya tertutup |
| `CanaryWithoutMain`, `CanaryNotReady`, `CanaryNotUsed` | Canary tanpa Ingress utama, tanpa pod siap, atau meminta perlindungan sendiri |
| `RuleNotServed` | Sebuah aturan HTTPRoute memakai sesuatu yang tidak didukung |
| `HostTaken`, `PathTaken` | Ingress yang lebih lama sudah memakai host atau path itu |
| `CertificateNotUsable` | Secret tidak ada, bukan tipe TLS, atau tidak cocok |
| `EngineRefused` | Pengaturan ditolak mesin; keadaan terakhir yang benar tetap dipakai, juga setelah mesin mulai ulang di pod yang sama. Pod baru tidak punya keadaan itu dan menjawab 503 untuk situs ini |

Masih ada yang lain, misalnya kalau dua anotasi tidak bisa dipakai bersama. Teks setiap event menjelaskan apa yang salah.

- **Pod berhenti di `ErrImageNeverPull`:** image-nya belum ada di node, dan nama `aerish/...` sengaja tidak diambil dari internet.
  Pakai chart dari rilis, atau isi alamat registry Anda, lihat bagian 1.
- **Pod berhenti di `ErrImagePull` atau `ImagePullBackOff`:** `kubectl -n aerish-waf describe pod NAMA-POD` menyebut sebabnya: image-nya tidak
  ada, registry meminta login, atau cluster tidak bisa mencapainya.
- **Semua pengunjung tampak dari alamat yang sama:** `gateway.service.externalTrafficPolicy` harus `Local`. Kalau ada
  load balancer atau CDN di depan, isi `gateway.trustedProxies` atau `gateway.httpTrustedProxies`.
- **Pengunjung lewat IPv6:** clusternya harus punya IPv4 dan IPv6. Isi `gateway.service.ipFamilyPolicy: PreferDualStack`,
  lalu arahkan catatan DNS AAAA ke alamat IPv6 load balancer. Aturan negara berlaku untuk keduanya.

## Keamanan

- Controller menyimpan Secret bertipe TLS dari namespace yang diawasi, dan membaca Secret kata sandi hanya bila disebut oleh
  Ingress, rute, atau WafPolicy di namespace yang sama. Persempit dengan `controller.watchNamespaces`.
- `console.kubernetesAccess: read` membuat halaman Kubernetes hanya menampilkan; `none` menghilangkannya.
  Console tidak pernah punya hak membaca Secret.
- Kalau namespace ini melarang semua yang keluar, `networkPolicy.egress.enabled: true` membuka yang diperlukan: DNS, API server, pod
  aplikasi, dan HTTPS, misalnya untuk kunci token dari `jwks_url`. Selebihnya, misalnya Redis, di `networkPolicy.egress.to`.
- Bila banyak tim berbagi cluster, `controller.crossNamespaceHosts: false` mencegah satu tim menambah path di host
  tim lain.
- Prinsip empat mata berlaku untuk situs Console. Bila dinyalakan, halaman Kubernetes hanya bisa dibaca.

## Belum ada

Sertifikat klien lewat anotasi (`auth-tls-*`; pakai `settings.mtls` di WafPolicy), salinan lalu lintas
(mirror), TCP/UDP selain HTTP, dan pemeriksaan jawaban gRPC. `rewrite-target` tidak bisa menambah query (`?`).

## Menghapus

```bash
helm uninstall aerish-waf -n aerish-waf
```

PVC Console dan jenis WafPolicy sengaja ditinggalkan supaya tidak ada data yang hilang.

## Mengembangkan

| Berkas | Isi |
|---|---|
| [controller/](controller) | Kode Go. `go test ./...` |
| [chart/aerish-waf/](chart/aerish-waf) | Sumber untuk Helm dan manifest |
| `build-manifest.sh` | Membuat `manifests/aerish-waf.yaml` dari chart; `--check` dipakai CI |
| `files/site-settings.schema.json` | Field WafPolicy, dibuat dari mesin: `UPDATE_SCHEMA=1 go test -run WafPolicySchema .` di `deployment/dev/coraza` |
| [test/chart.sh](test/chart.sh) | Isi chart untuk beberapa versi Kubernetes, tanpa cluster, beberapa detik |
| [test/e2e.js](test/e2e.js) | Seluruh produk di cluster k3s sementara, sekitar empat menit |
| [test/ha.js](test/ha.js) | Empat node di belakang load balancer: pembaruan, node dikosongkan, node mati, API server mati |
