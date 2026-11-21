# Project Brief — Kestrel: Runtime Threat Detection & Automated Response for Kubernetes

Kamu akan membantu saya membangun **Kestrel**, proyek portofolio DevSecOps. Dokumen ini menjelaskan **apa** yang dibangun dan **kenapa**. Pembagian tugas dan urutan pengerjaan akan saya berikan terpisah. Pahami brief ini sebagai acuan utama untuk setiap keputusan teknis.

> "Kestrel" hanya nama placeholder (tema burung, seperti Falco/Talon).

---

## 1. Latar belakang

Saya mahasiswa tingkat akhir Teknik Informatika yang menargetkan magang di bidang DevSecOps, Cloud Security, atau SOC/Blue Team. Proyek ini harus menunjukkan bahwa saya paham **runtime security di Kubernetes dari ujung ke ujung**: mendeteksi serangan saat terjadi, merespons secara otomatis dan terukur, menyimpan bukti forensik, dan mengukur kecepatan respons. Hasil akhirnya harus terlihat seperti pekerjaan engineer profesional, bukan tutorial yang di-copy.

## 2. Masalah yang diselesaikan

Alat deteksi seperti Falco bisa memberi tahu *bahwa* ada serangan, tapi alert saja tidak menghentikan penyerang. Di banyak tim, respons masih manual: analis membaca alert, mencari pod-nya, lalu memutuskan tindakan. Penyerang punya waktu berjam-jam di dalam container, apalagi di luar jam kerja. Sebaliknya, respons otomatis yang ceroboh (langsung kill pod) menghilangkan bukti forensik dan bisa mematikan workload yang sah.

## 3. Tujuan aplikasi

Kestrel adalah sistem yang:

1. **Mendeteksi** perilaku berbahaya di container secara real-time berbasis syscall (Falco, driver eBPF).
2. **Merespons otomatis dan bertingkat** sesuai tingkat keparahan, lewat **responder yang saya tulis sendiri dengan Python + official Kubernetes Python client**: notify → label → kumpulkan bukti → isolasi jaringan → terminate.
3. **Menyimpan bukti forensik** sebelum aksi destruktif, dengan hash untuk chain of custody.
4. **Aman dari dirinya sendiri**: dibatasi oleh safeguard (dry-run, namespace terlindungi, deduplikasi, rate limit) dan dijalankan dengan least privilege.
5. **Terukur**: menghasilkan metrik waktu deteksi-ke-respons (MTTD/MTTR) yang bisa dipamerkan di README dan CV.
6. **Bisa direproduksi**: siapa pun bisa menjalankan lab, menjalankan serangan, dan melihat respons otomatis dengan beberapa perintah.

**Diferensiasi utama:** Falco sudah punya response engine resmi (Falco Talon) yang berbasis konfigurasi. Kestrel sengaja **membangun responder sendiri** untuk menunjukkan pemahaman API Kubernetes, desain sistem, dan secure coding di Python. Talon hanya dipakai sebagai pembanding di dokumentasi (keputusan desain dan trade-off-nya), bukan komponen utama.

## 4. Arsitektur

```
[vulnerable-app] ← script serangan (dari dalam cluster)
      │ syscall (eBPF)
[Falco DaemonSet, driver modern_ebpf] → [Falcosidekick] ─┬→ Falcosidekick UI
                                                         ├→ Loki → Grafana
                                                         ├→ Discord (alert mentah)
                                                         └→ [Kestrel Responder (Python)]
                                                               │ kubernetes client
                       label / ambil bukti / isolasi NetworkPolicy / terminate pod
                                                               │
                                       Prometheus metrics + audit log + K8s Events
```

## 5. Lingkungan & teknologi

- **Lab:** VM Ubuntu 24.04 (4 vCPU, 8 GB RAM), k3s single-node, Traefik dimatikan. Host: [ISI: OS laptop saya].
- **NetworkPolicy:** di-enforce oleh network policy controller bawaan k3s (kube-router). Tidak perlu CNI tambahan.
- **CI:** GitHub Actions + kind (untuk e2e test).
- **Bahasa:** Python (versi stabil terbaru, minimal 3.12) untuk responder dan aplikasi target, Bash untuk script serangan & setup, YAML/Helm untuk infrastruktur.
- **Stack Python responder (usulan, boleh dikoreksi dengan alasan):**
  - FastAPI + Uvicorn untuk webhook server.
  - Pydantic v2 untuk validasi payload Falco dan skema policy.
  - Library resmi `kubernetes` (atau `kubernetes_asyncio` kalau memilih full async, dengan alasan yang jelas).
  - `prometheus_client` untuk metrik, logging JSON terstruktur, dan `uv` + lockfile untuk dependency management.
- **Pemrosesan event:** webhook langsung membalas cepat (202), lalu event diproses oleh worker di background (antrean internal). Panggilan blocking ke Kubernetes API tidak boleh menahan event loop.
- **Analisis data:** analisis eksploratif (mis. hasil benchmark MTTR) dibuat sebagai Jupyter notebook (.ipynb) di folder `notebooks/`. Kode aplikasi tetap modul Python biasa karena harus bisa di-deploy.
- **Observability:** Prometheus, Grafana, Loki. Harus muat di VM 8 GB bersama Falco.
- **Repo:** `github.com/[ISI: username GitHub]/kestrel`.

## 6. Fakta teknis yang sudah diverifikasi (November 2026)

Jangan dikontradiksi tanpa bukti. Kalau menemukan sesuatu yang berbeda, beri tahu saya beserta sumbernya.

- Falco terbaru seri **0.45.x**, dipasang lewat Helm chart `falcosecurity/falco`.
- Di chart terbaru, socket container runtime dikonfigurasi lewat `collectors.containerEngine.engines.cri.sockets`, dan defaultnya sudah memuat `/run/k3s/containerd/containerd.sock`. Key lama `collectors.containerd.socket` sudah tidak berlaku.
- Falcosidekick dipasang lewat `falcosidekick.enabled=true`, UI lewat `falcosidekick.webui.enabled=true`. Set `tty=true` supaya log tidak tertunda.
- Secara default Falco hanya memuat rule `maturity_stable`. Rule stable yang relevan: *Terminal shell in container*, *Read sensitive file untrusted*, *Redirect STDOUT/STDIN to Network Connection in Container*, *Netcat Remote Code Execution in Container*, *Drop and execute new binary in container*, *Contact K8S API Server From Container*, *Search Private Keys or Passwords*.
- *Detect outbound connections to common miner pool ports* berstatus **sandbox** dan nonaktif secara default. Untuk skenario mining, tulis **custom rule** sendiri.
- Payload webhook Falcosidekick berupa JSON dengan field `output`, `priority`, `rule`, `time`, `source`, `tags`, `hostname`, dan `output_fields` (berisi `k8s.ns.name`, `k8s.pod.name`, `container.id`, `proc.cmdline`, dll. sesuai output rule).
- **NetworkPolicy Kubernetes bersifat additive** (gabungan allow). Policy deny-all untuk karantina tidak bisa menimpa policy lain yang mengizinkan traffic untuk pod yang sama.

## 7. Skenario ancaman yang harus dideteksi & direspons

Semua serangan dijalankan dari dalam cluster lab ke target lab. Tidak ada yang diarahkan ke host atau IP publik. Pintu masuknya aplikasi Python kecil (Flask/FastAPI) yang **sengaja rentan command injection**, supaya kill chain-nya realistis.

| # | Skenario | MITRE ATT&CK | Deteksi | Respons yang diharapkan |
|---|---|---|---|---|
| 1 | Shell interaktif di container | T1609 | Terminal shell in container | Notify + label (bisa jadi admin yang sah) |
| 2 | Baca `/etc/shadow` via command injection | T1003.008 | Read sensitive file untrusted | Label + bukti + isolasi |
| 3 | Reverse shell ke listener di namespace `attacker` | T1059 | Redirect STDOUT/STDIN…, Netcat RCE | Bukti + isolasi + terminate |
| 4 | Unduh binary ke `/tmp` lalu jalankan | T1105 | Drop and execute new binary in container | Bukti + isolasi + terminate |
| 5 | Recon Kubernetes API pakai ServiceAccount token | T1613 / T1552.007 | Contact K8S API Server From Container | Isolasi + bukti; rekomendasi `automountServiceAccountToken: false` |
| 6 | Koneksi ke "mining pool" lokal (port 3333/4444) | T1496 | **Custom rule Kestrel** | Isolasi egress + terminate |

Priority setiap rule harus diambil dari file rule yang terpasang, jangan ditebak.

## 8. Kebutuhan fungsional — Kestrel Responder

**Penerimaan event**
- Endpoint HTTP untuk webhook Falcosidekick, plus `/healthz`, `/readyz`, dan `/metrics`. Graceful shutdown.
- Autentikasi webhook dengan shared secret di header (dikirim lewat custom header Falcosidekick), dibandingkan secara constant-time. Ukuran body dibatasi.
- Parsing dan validasi payload. Event tanpa konteks pod/namespace diabaikan dan dicatat.

**Policy engine**
- Policy dalam YAML (dari ConfigMap): mencocokkan nama rule, tag, dan minimum priority ke daftar aksi yang **berurutan**.
- Default global: `dryRun`, `dedupWindow`, `protectedNamespaces` (minimal `kube-system`, `falco`, `kestrel`, `monitoring`).

Contoh bentuk policy:
```yaml
defaults:
  dryRun: true
  dedupWindow: 60s
  protectedNamespaces: [kube-system, falco, kestrel, monitoring]
rules:
  - name: shell-in-container
    match: { rules: ["Terminal shell in container"] }
    actions: [notify, label]
  - name: container-drift
    match: { rules: ["Drop and execute new binary in container"] }
    actions: [label, collect_evidence, isolate, terminate]
```

**Aksi respons**
- `notify`: ringkasan hasil respons ke Discord (URL dari Secret), terpisah dari alert mentah Falcosidekick.
- `label`: tandai pod (mis. `kestrel.io/quarantine=true`) plus annotation rule dan waktu.
- `isolate`: pastikan ada NetworkPolicy karantina deny-all (Ingress + Egress) per namespace yang memilih label karantina. Keterbatasan sifat additive NetworkPolicy beserta mitigasinya harus ditangani dan didokumentasikan.
- `collect_evidence`: simpan ke PVC berisi event Falco, spec/status pod, log container (termasuk `--previous`), events terkait, dan manifest SHA-256 tiap file. Ada timeout dan batas ukuran.
- `terminate`: hapus pod hanya setelah aksi sebelumnya selesai. Perilaku pod milik Deployment (dibuat ulang dari image bersih) harus dijelaskan.
- Semua aksi **idempotent** dan menghormati `dryRun` (hanya mencatat "would do X").
- Perilaku nyata harus diuji dan didokumentasikan: apakah koneksi yang sudah established (reverse shell) ikut terputus saat isolasi di k3s/kube-router.

**Safeguard**
- Deduplikasi event (rule + namespace + pod) dalam `dedupWindow`, thread-safe.
- Rate limit global supaya banjir event tidak memicu badai aksi.
- Namespace terlindungi tidak pernah disentuh.

**Audit**
- Setiap aksi menghasilkan log audit JSON terstruktur dan Kubernetes Event pada pod terkait (reason seperti `KestrelIsolated`).

## 9. Kebutuhan non-fungsional

**Keamanan responder sendiri (practice what you preach)**
- RBAC least privilege: hanya izin yang dibutuhkan (pods get/list/patch/delete, pods/log get, networkpolicies get/create, events create), di-bind per namespace yang dilindungi, bukan ClusterRoleBinding.
- Image multi-stage dengan base minimal (distroless Python atau slim), user non-root, tanpa build tools di image final, `readOnlyRootFilesystem`, drop ALL capabilities, resource limits, probes.
- NetworkPolicy untuk responder: ingress hanya dari Falcosidekick, egress hanya ke API server, DNS, dan Discord.
- Threat model (STRIDE) untuk responder: webhook dipalsukan, token RBAC bocor, DoS lewat banjir event, policy salah konfigurasi yang mematikan workload sah.

**Kualitas kode**
- Python idiomatik dengan type hints penuh. Lolos `ruff` (lint + format) dan `mypy --strict`.
- Aksi diimplementasikan lewat interface/protocol yang mudah di-test. Kubernetes client di-inject, bukan global.
- Unit test dengan `pytest` (Kubernetes API di-mock), coverage dilaporkan.
- E2E test di kind dengan payload Falco sintetis (Falco sungguhan di runner CI sifatnya opsional).

**Supply chain & CI**
- Lint, type check, test, `bandit` (SAST), `pip-audit` (dependency CVE), Trivy scan (gagal pada CRITICAL), SBOM, image di GHCR, ditandatangani Cosign keyless.
- Semua GitHub Action di-pin ke commit SHA dengan `permissions` minimal.

**Observability**
- Metrik minimal: event diterima (per rule & priority), event terdeduplikasi, aksi (per tipe & hasil), histogram **detection-to-response** (aksi selesai dikurangi `event.time`) dan **pipeline latency** (event diterima dikurangi `event.time`).
- Dashboard Grafana disimpan sebagai JSON di repo dan ter-provision otomatis.

**Aplikasi target**
- Diberi peringatan jelas "INTENTIONALLY VULNERABLE — LAB ONLY", hanya ClusterIP (akses via port-forward), dan kelemahan yang disengaja (misalnya SA token ter-mount) didokumentasikan.

## 10. Hasil akhir yang diharapkan

- **Repo** berisi infra (k3s, Falco values + custom rules, observability), aplikasi target, responder, script serangan, test, dan workflow CI.
- **Satu perintah per skenario serangan** (dan satu untuk semuanya) yang bisa dijalankan siapa pun.
- **README** yang bisa dipahami recruiter dalam 2 menit: problem statement, diagram arsitektur (Mermaid), demo GIF/video, quick start ≤5 perintah, tabel skenario MITRE, tabel hasil benchmark MTTR (p50/p95), desain keamanan responder, limitations, roadmap.
- **Dokumentasi:** `architecture.md`, `threat-model.md`, `runbook.md` (cara analis SOC menindaklanjuti insiden: melepas karantina, membaca bukti, verifikasi hash), dan ADR untuk keputusan penting, minimal: responder custom vs Falco Talon, isolasi vs terminate, k3s untuk lab vs kind untuk CI.
- Bahan pendukung karier: skrip demo 3 menit, 3 bullet CV dengan angka hasil, dan daftar pertanyaan interview yang mungkin muncul.

## 11. Kriteria sukses

- Keenam skenario terdeteksi, dan masing-masing mendapat respons sesuai policy secara otomatis tanpa campur tangan manusia.
- Bukti tersimpan **sebelum** aksi destruktif, lengkap dengan hash yang bisa diverifikasi.
- Tidak ada aksi yang menyentuh namespace terlindungi. Mode dry-run benar-benar tidak mengubah apa pun.
- MTTR terukur dan tercantum di README.
- CI hijau, e2e lulus, image ditandatangani.
- Lab bisa dibangun ulang dari nol di VM baru hanya dengan mengikuti README.

## 12. Di luar cakupan

- Lingkungan produksi, multi-node, atau cloud berbayar.
- Serangan ke sistem di luar cluster lab.
- UI buatan sendiri (cukup Falcosidekick UI dan Grafana).

Stretch goal, setelah inti selesai: tcpdump lewat ephemeral container, mode human-in-the-loop (approve aksi destruktif dari Discord), Kubernetes audit log (plugin k8saudit), deny policy eksplisit dengan Cilium/AdminNetworkPolicy, ekspor insiden ke Wazuh.

## 13. Cara bekerja dengan saya

- Jangan mengarang key Helm, field API, atau flag CLI. Kalau tidak yakin, katakan, lalu verifikasi (`helm show values`, `kubectl explain`, dokumentasi resmi library).
- Pakai versi stabil terbaru dan pin versinya (chart, image tag, dependency Python lewat lockfile).
- Penjelasan ke saya dalam Bahasa Indonesia. Kode, komentar, commit message, README, dan dokumentasi dalam English.
- Untuk keputusan desain penting, jelaskan trade-off-nya singkat dan catat sebagai ADR.
- Ini lab defensif. Semua aktivitas serangan hanya di dalam cluster lab.
