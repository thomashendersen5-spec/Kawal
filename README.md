# Kawal — Security Monitor untuk Windows

**Kawal** (bahasa Indonesia: _menjaga, mengawasi_) adalah mini-EDR lokal untuk Windows: satu biner Go, basis data SQLite, dasbor web gelap, dan mesin aturan deteksi bergaya Sigma. Semua data diproses dan disimpan di komputer Anda sendiri — tanpa cloud, tanpa akun, tanpa telemetri.

Kawal dirancang sebagai proyek belajar dan portofolio blue team: cukup kecil untuk dibaca dalam satu sore, tetapi cukup lengkap untuk menjalankan rantai kerja deteksi dari ujung ke ujung — **kolektor → peristiwa → aturan YAML → alert → korelasi insiden → kronologi → pencarian IOC → laporan cetak/PDF** — dan menyediakannya simulasi serangan jinak untuk menguji setiap tautan rantai tersebut.

![Ikhtisar dasbor Kawal](docs/screenshots/overview.png)

![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4?logo=windows&logoColor=white)
![Lisensi](https://img.shields.io/badge/lisensi-MIT-3DA639)
![Versi](https://img.shields.io/badge/versi-0.1.2-f5a524)

> **Catatan:** Kawal v0.1.2 adalah proyek edukasi/portofolio, **bukan pengganti antivirus atau EDR komersial**. Baca [Keterbatasan](#keterbatasan) sebelum memakainya di luar komputer latihan.

---

## Daftar isi

- [Fitur utama](#fitur-utama)
- [Tangkapan layar](#tangkapan-layar)
- [Arsitektur](#arsitektur)
- [Instalasi & build](#instalasi--build)
- [Mode pemakaian & CLI](#mode-pemakaian--cli)
- [Mulai otomatis saat login](#mulai-otomatis-saat-login)
- [Cara cepat mencoba](#cara-cepat-mencoba)
- [Telemetri yang dikumpulkan](#telemetri-yang-dikumpulkan)
- [Aturan deteksi YAML](#aturan-deteksi-yaml)
- [Korelasi insiden & MITRE ATT&CK](#korelasi-insiden--mitre-attck)
- [Simulasi serangan jinak](#simulasi-serangan-jinak)
- [Pencarian IOC & laporan PDF](#pencarian-ioc--laporan-pdf)
- [REST API](#rest-api)
- [Konfigurasi & lokasi data](#konfigurasi--lokasi-data)
- [Keamanan & privasi](#keamanan--privasi)
- [Pengujian & status verifikasi](#pengujian--status-verifikasi)
- [Struktur proyek](#struktur-proyek)
- [Keterbatasan](#keterbatasan)
- [Roadmap](#roadmap)
- [Lisensi](#lisensi)

---

## Fitur utama

- **Pemantauan proses** — proses baru terdeteksi dalam ±400 ms, lengkap dengan PID/PPID, pohon proses, path berkas, dan _command line_ (Toolhelp32 + `NtQueryInformationProcess`).
- **Koneksi jaringan** — port TCP yang mendengarkan dan koneksi keluar aktif (IPv4 & IPv6) dipetakan ke proses pemiliknya (`GetExtendedTcpTable`).
- **Autorun & persistensi** — kunci `Run`/`RunOnce` milik HKCU/HKLM (termasuk `WOW6432Node`) dan folder Startup pengguna/umum, dengan heuristik penanda untuk interpreter skrip, LOLBin, URL, folder Temp/Public, serta deteksi entri baru/berubah/dihapus.
- **Integritas berkas (FIM)** — folder Startup selalu dipantau, ditambah folder pilihan Anda lewat `config.json`.
- **Mesin aturan YAML bergaya Sigma** — 15 aturan bawaan (PowerShell, LOLBin, persistensi, shadow copy, Office → shell, recon, dll.) plus aturan kustom yang bisa ditimpa berdasarkan `id` dan dimuat ulang tanpa restart.
- **Korelasi alert menjadi insiden** — berdasarkan PID, nama proses, atau kedekatan waktu (60 detik) dalam jendela 10 menit; alert simulasi tidak pernah tercampur dengan temuan nyata.
- **Kronologi insiden** — timeline vertikal per insiden berisi alert, status triage, taktik/MITRE, dan data peristiwa mentah.
- **Pemetaan MITRE ATT&CK** — cakupan taktik dan teknik dari aturan yang dimuat beserta jumlah alert yang terpicu.
- **Pencarian IOC** — satu kotak pencarian untuk IP, domain/URL, hash, path Windows, nama proses, atau kata kunci bebas di seluruh alert dan peristiwa.
- **Triage alert** — status `Terbuka` → `Ditangani` → `Selesai` / `Positif palsu`, dengan catatan analis; status insiden mengikuti alert di dalamnya.
- **Laporan siap cetak** — `/report` berisi ringkasan eksekutif, tabel alert, insiden terkorelasi, cakupan MITRE, dan metodologi; sekali klik menjadi PDF.
- **7 simulasi serangan jinak** — memicu rantai deteksi secara nyata lalu membersihkan artefaknya sendiri; hasilnya ditandai `Simulasi`.
- **Dasbor SPA gelap** — aset tertanam di biner (`//go:embed`), tanpa dependensi CDN atau framework; semua teks antarmuka dalam bahasa Indonesia.
- **Tiga mode dalam satu biner** — all-in-one (`run`), server saja, atau agen yang mengirim ke server lain.
- **Mulai otomatis saat login Windows** — satu perintah (`kawal autostart enable`) mendaftarkan Kawal di `HKCU\...\Run` tanpa hak admin; entri autostart milik Kawal sendiri tidak dianggap ancaman.

## Tangkapan layar

| Alert & detail | Kronologi insiden |
|---|---|
| ![Alert](docs/screenshots/alerts.png) | ![Kronologi insiden](docs/screenshots/incident-timeline.png) |
| **Detail alert (drawer)** | **Aturan & cakupan MITRE** |
| ![Detail alert](docs/screenshots/alert-detail.png) | ![Aturan & MITRE](docs/screenshots/rules-mitre.png) |
| **Pencarian IOC** | **Simulasi serangan jinak** |
| ![Pencarian IOC](docs/screenshots/ioc-search.png) | ![Simulasi](docs/screenshots/simulations.png) |

Tangkapan layar lain ada di [`docs/screenshots/`](docs/screenshots): peristiwa mentah, proses, koneksi, autorun, dan [laporan lengkap](docs/screenshots/report.png). Contoh keluaran PDF: [`docs/contoh-laporan.pdf`](docs/contoh-laporan.pdf).

Jika server dihentikan (mis. jendela terminal ditutup) saat dasbor masih terbuka, halaman menampilkan panduan yang jelas, mencoba menyambung ulang otomatis, dan langsung kembali ke halaman aktif begitu `kawal.exe` dijalankan lagi:

![Server Kawal tidak berjalan](docs/screenshots/server-offline.png)

## Arsitektur

```mermaid
flowchart LR
    subgraph Agen["Agen (kawal run / kawal agent)"]
        P[Kolektor Proses] --> Q[Antrean event]
        N[Kolektor Jaringan] --> Q
        A[Kolektor Autorun] --> Q
        F[Kolektor Integritas Berkas] --> Q
        S[Snapshot 2 dtk] --> I
        Q -->|POST /api/ingest| I
    end

    subgraph Server["Server (kawal run / kawal server)"]
        I --> DB[(SQLite lokal)]
        I --> E[Mesin aturan YAML]
        E --> AL[Alert + korelasi insiden]
        AL --> DB
        DB --> API[REST API + /report]
        API --> UI[Dasbor web gelap]
    end
```

- **Agen** berjalan sebagai goroutine di dalam proses yang sama (`run`) atau sebagai proses terpisah (`agent`). Kolektor memasukkan peristiwa ke antrean berkapasitas 4096; pengirim mengirim batch ke `POST /api/ingest` setiap 350 ms (atau saat 150 peristiwa terkumpul). Snapshot proses/koneksi/autorun/status kolektor dikirim setiap 2 detik.
- **Server** menyimpan peristiwa ke SQLite, menjalankan mesin aturan atas setiap peristiwa, menyimpan alert, lalu mengelompokkan alert menjadi insiden. Dasbor dan `/report` membaca dari API yang sama.
- **Tanpa dependensi eksternal saat runtime**: tidak ada CDN, tidak ada telemetri keluar, tidak ada CGO (SQLite murni Go via `modernc.org/sqlite`).

## Instalasi & build

**Prasyarat:** Windows 10/11 x64 dan [Go 1.26+](https://go.dev/dl/) (diuji dengan Go 1.26.5). Tidak perlu GCC karena SQLite memakai implementasi murni Go.

```powershell
# Dari root repositori
go build -trimpath -ldflags "-s -w" -o kawal.exe .\cmd\kawal

# atau jalankan skrip build (go vet + go test + build ke dist\kawal.exe)
.\scripts\build.ps1
```

Biner hasil build juga diunggah sebagai aset rilis GitHub (`kawal.exe`).

## Mode pemakaian & CLI

```text
kawal [run] [opsi]             Jalankan server + agen + dasbor lokal (default)
kawal server [opsi]            Jalankan server + dasbor saja (tanpa kolektor)
kawal agent [opsi]             Jalankan agen dan kirim telemetri ke server
kawal simulate [id]            Jalankan simulasi serangan jinak lewat server lokal
kawal rules check [folder]     Validasi aturan YAML kustom
kawal rules list [folder]      Validasi + tampilkan daftar aturan
kawal autostart [status|enable|disable]  Mulai otomatis saat login Windows
kawal version                  Tampilkan versi
kawal help                     Tampilkan bantuan
```

| Opsi | Arti |
|---|---|
| `--listen addr` | Alamat dasbor, mis. `127.0.0.1:8787` (default dari `config.json`) |
| `--data dir` | Folder data (default `%LOCALAPPDATA%\Kawal`) |
| `--server url` | URL server untuk mode `agent` / `simulate` (default `http://127.0.0.1:8787`) |
| `--no-open` | Jangan buka peramban otomatis saat server dimulai |

Opsi boleh ditulis sebelum atau sesudah argumen posisional, mis. `kawal simulate recon-discovery --server http://127.0.0.1:8787`.

Contoh:

```powershell
# 1) All-in-one: kolektor + server + dasbor, membuka http://127.0.0.1:8787
.\kawal.exe

# 2) Tanpa membuka peramban, port lain, folder data lain
.\kawal.exe --no-open --listen 127.0.0.1:9000 --data D:\kawal-data

# 3) Server saja + agen dari mesin lain (jaringan tepercaya)
.\kawal.exe server --listen 0.0.0.0:8787 --no-open
.\kawal.exe agent --server http://192.168.1.10:8787

# 4) Simulasi dari terminal
.\kawal.exe simulate list
.\kawal.exe simulate ps-download-cradle

# 5) Memeriksa aturan kustom tanpa menjalankan server
.\kawal.exe rules check .\examples\rules

# 6) Mendaftarkan Kawal agar mulai otomatis saat login Windows
.\kawal.exe autostart enable
```

> **Penting:** mode `server` tidak menyediakan autentikasi maupun TLS. Jalankan hanya di localhost atau jaringan tepercaya; lihat [Keamanan & privasi](#keamanan--privasi).
>
> **Jendela terminal harus tetap terbuka.** `kawal.exe` berhenti saat jendela terminal ditutup atau `Ctrl+C` ditekan. Jika server berhenti ketika dasbor masih terbuka di peramban, Kawal menampilkan layar **"Server Kawal tidak berjalan"** beserta perintah untuk menjalankannya kembali; halaman akan tersambung otomatis begitu server aktif kembali.
>
> Menjalankan `kawal.exe` lagi saat server masih aktif tidak gagal: Kawal mendeteksi server yang sudah berjalan lewat `/api/health` lalu membuka dasbor yang ada (tanpa menjalankan instance kedua).

## Mulai otomatis saat login

Kawal dapat mendaftarkan dirinya agar otomatis berjalan setiap kali Anda login ke Windows — tanpa hak administrator, karena entri disimpan di registry pengguna saat ini (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, nilai `Kawal`).

```powershell
.\kawal.exe autostart enable    # daftarkan (atau perbarui path bila kawal.exe dipindah)
.\kawal.exe autostart status    # cek status & perintah yang terdaftar
.\kawal.exe autostart disable   # hapus dari startup Windows
```

Perilaku setelah `autostart enable`:

- Saat login, Windows menjalankan `"<path>\kawal.exe" --no-open` — server, agen, dan dasbor langsung aktif di `http://127.0.0.1:8787` (sesuai `listen` di `config.json`), **tanpa membuka peramban otomatis**. Jendela terminal Kawal akan muncul; biarkan terbuka atau minimalkan.
- Buka `http://127.0.0.1:8787` di peramban kapan pun setelah login. Kalau ingin peramban ikut terbuka otomatis saat login, hapus argumen `--no-open` dari nilai registry tersebut.
- Jika `kawal.exe` dipindahkan, jalankan `autostart enable` lagi dari lokasi baru; `autostart status` akan menandai entri yang menunjuk program lain.
- Entri autostart milik Kawal sendiri tetap terlihat di halaman **Autorun**, tetapi tidak menghasilkan event baru maupun alert `Entri autorun baru ditambahkan` — agen mengenali nilai `Run\Kawal` yang menjalankan `kawal.exe` yang sama.
- `autostart disable` hanya menghapus pendaftaran; instance yang sedang berjalan tetap berjalan sampai jendela terminalnya ditutup atau `Ctrl+C`.
- Pendaftaran ini berlaku per pengguna dan berjalan setelah login. Kawal bukan Windows Service, jadi tidak berjalan sebelum ada pengguna yang login.

## Cara cepat mencoba

1. Jalankan `.\kawal.exe`. Dasbor terbuka di `http://127.0.0.1:8787`; dalam beberapa detik kolektor mengirim snapshot dan event awal (proses/autorun yang sudah berjalan dicatat sebagai baseline tanpa memicu alert ganda).
2. Buka halaman **Simulasi**, lalu jalankan skenario satu per satu (tunggu ±5 detik di antaranya).
3. Buka **Alert** dan **Insiden**: alert simulasi bertanda `Simulasi` dan membentuk insiden simulasi tersendiri, terpisah dari temuan nyata.
4. Coba ubah status alert, tulis catatan analis, lalu buka **Kronologi insiden** untuk melihat timeline-nya.
5. Buka **Pencarian IOC** dan cari `powershell`, `127.0.0.1`, atau path seperti `C:\Windows\System32`.
6. Klik **Ekspor laporan** di kanan atas, lalu **Cetak / Simpan sebagai PDF**.
7. Jika jendela terminal ditutup, dasbor menampilkan layar **Server Kawal tidak berjalan**. Jalankan `.\kawal.exe` lagi dari terminal — halaman tersambung kembali otomatis tanpa perlu dimuat ulang manual.

## Telemetri yang dikumpulkan

| Jenis peristiwa | Sumber | Isi | Interval |
|---|---|---|---|
| `process_start` | `process` | `process.name`, `path`, `cmdline`, `pid`, `ppid`, `parent`, `initial` | 400 ms |
| `net_listen`, `net_connect` | `network` | `network.proto`, `local_ip/port`, `remote_ip/port`, `state`, `pid` + info proses | 1500 ms |
| `autorun_added`, `autorun_removed` | `autorun` | `autorun.location`, `name`, `command`, `file`, `flagged`, `reason`, `initial` | 2500 ms |
| `file_change` (created/modified/deleted) | `fim` | `file.path`, `dir`, `name`, `ext`, `action`, `size` | 2000 ms |

Catatan:

- **Proses:** command line dibaca via `NtQueryInformationProcess`; bila tidak diizinkan (proses milik SYSTEM), kolom `cmdline` kosong. Pemindaian awal (`initial: true`) tetap menghasilkan event `process_start` agar aturan berbasis path/argumen dapat menilai kondisi awal.
- **Jaringan:** hanya status `LISTEN`, `ESTABLISHED`, dan `SYN_SENT`; koneksi milik proses `kawal.exe` sendiri tidak dicatat sebagai peristiwa. Port yang mendengarkan di `0.0.0.0`/`::` ditandai _Terbuka ke jaringan_ di UI.
- **Autorun:** lokasi yang dipantau adalah `HKCU`/`HKLM\Software\Microsoft\Windows\CurrentVersion\Run` dan `RunOnce` (termasuk `WOW6432Node`) serta folder Startup pengguna dan umum. Entri ditandai bila memuat interpreter/skrip (PowerShell, WScript, mshta, cmd, regsvr32, rundll32, dll.), URL, atau berkas di folder Temp/Public.
- **FIM:** folder Startup selalu dipantau; `fim_paths` di `config.json` menambah folder lain (kedalaman maks. 3, maks. 60 perubahan per pemindaian).
- **Snapshot:** setiap 2 detik agen mengirim daftar proses, koneksi, autorun (maks. 5000 proses/koneksi), dan status kolektor. Semua data ini disimpan lokal di SQLite.

## Aturan deteksi YAML

Aturan memakai subset format Sigma yang sederhana dan dibaca case-insensitive. Field `data` pada peristiwa diratakan dengan notasi titik (`process.name`, `process.cmdline`, `file.ext`, `autorun.command`, `network.remote_port`, …) dan dapat digabung dengan `modifier`:

| Modifier | Arti |
|---|---|
| `contains` | Nilai mengandung pola (tanpa membedakan huruf besar/kecil) |
| `startswith`, `endswith` | Awalan / akhiran |
| `re` | Ekspresi reguler Go (selalu case-insensitive) |
| `all` | Semua pola harus cocok (default: salah satu) |
| `any` | Default; boleh ditulis eksplisit |

`condition` mendukung `and`, `or`, `not`, dan tanda kurung. `logsource.event_type` membatasi aturan ke satu jenis peristiwa. Severity: `low`, `medium`, `high`, `critical` (default `medium`).

Contoh aturan kustom (berkas lengkap di [`examples/rules/contoh-curl-ip-langsung.yaml`](examples/rules/contoh-curl-ip-langsung.yaml)):

```yaml
id: contoh-curl-ke-ip-langsung
title: Curl atau Wget dijalankan ke alamat IP langsung
description: Alat unduh command line yang menyasar alamat IP langsung (bukan nama domain).
severity: medium
mitre: T1105
tactic: Command and Control
tags: [contoh, lolbin, download]
logsource:
  event_type: process_start
detection:
  selection_tool:
    process.name:
      - curl.exe
      - wget.exe
  selection_target:
    process.cmdline|re: 'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
  filter_loopback:
    process.cmdline|contains:
      - 'http://127.0.0.1'
      - 'http://localhost'
  condition: selection_tool and selection_target and not filter_loopback
```

**Memuat aturan kustom**

1. Letakkan berkas `.yaml`/`.yml` di `%LOCALAPPDATA%\Kawal\rules\` (atau folder lain dengan `--data`).
2. Uji dulu: `kawal rules check` atau `kawal rules check .\folder-anda`.
3. Muat ulang tanpa restart: tombol **Muat ulang aturan** di halaman Aturan & MITRE, atau `POST /api/rules/reload`.

Aturan kustom dengan `id` yang sama dengan aturan bawaan akan **menimpa** aturan bawaan tersebut. Jika folder kustom berisi aturan tidak valid, pemuatan gagal dan aturan lama tetap dipakai.

**15 aturan bawaan**

| ID | Judul | Tingkat | MITRE · Taktik |
|---|---|---|---|
| `kawal-ps-download-cradle` | PowerShell mengunduh lalu mengeksekusi konten dari internet | critical | T1059.001 · Execution |
| `kawal-shadow-copy-delete` | Upaya menghapus shadow copy atau mematikan pemulihan sistem | critical | T1490 · Impact |
| `kawal-ps-encoded` | PowerShell dengan argumen terenkode atau tersembunyi | high | T1059.001 · Execution |
| `kawal-certutil-download` | Certutil dipakai untuk mengunduh berkas | high | T1105 · Command and Control |
| `kawal-lolbin-mshta` | MSHTA menjalankan konten dari URL atau lokasi tak biasa | high | T1218.005 · Defense Evasion |
| `kawal-lolbin-regsvr32` | Regsvr32 memuat skriplet dari URL (Squiblydoo) | high | T1218.010 · Defense Evasion |
| `kawal-lolbin-rundll32` | Rundll32 memuat skrip atau berkas dari lokasi tak biasa | high | T1218.011 · Defense Evasion |
| `kawal-office-spawn-shell` | Aplikasi Office menjalankan shell atau LOLBin | high | T1204.002 · Execution |
| `kawal-process-from-temp` | Proses dijalankan dari folder Temp atau Public | high | T1204.002 · Execution |
| `kawal-registry-run-persistence` | Menambah entri autorun lewat command line | high | T1547.001 · Persistence |
| `kawal-autorun-suspicious` | Entri autorun mencurigakan | high | T1547.001 · Persistence |
| `kawal-startup-file-drop` | Berkas skrip atau executable baru di folder Startup | high | T1547.001 · Persistence |
| `kawal-schtasks-persistence` | Pembuatan Scheduled Task lewat command line | medium | T1053.005 · Persistence |
| `kawal-new-autorun` | Entri autorun baru ditambahkan | medium | T1547.001 · Persistence |
| `kawal-recon-discovery` | Perintah pengintaian sistem (Discovery) | low | T1082 · Discovery |

## Korelasi insiden & MITRE ATT&CK

Alert baru digabungkan ke insiden yang sudah ada bila memenuhi salah satu syarat berikut, **pada host yang sama, dengan tanda `simulated` yang sama**, dan berada dalam jendela pencarian 10 menit:

- berasal dari **PID** yang sama, atau
- berasal dari **nama proses** yang sama, atau
- muncul dalam **60 detik** dari alert lain.

Jika beberapa insiden memenuhi syarat, semuanya digabung ke ID insiden terkecil. Alert tanpa kandidat menjadi insiden baru dengan ID alert itu sendiri. Aturan pemisahan `simulated` inilah yang menjaga insiden simulasi tidak menelan temuan nyata (dan sebaliknya).

Status insiden dihitung dari alert di dalamnya: `Terbuka` bila masih ada alert `open`, `Ditangani` bila tidak ada yang `open` tetapi masih ada `ack`, dan `Selesai` bila semua alert `resolved`/`false_positive`. Tingkat keparahan dan judul insiden mengikuti alert paling berat.

Halaman **Aturan & MITRE** merangkum cakupan per taktik: jumlah aturan, teknik, dan alert yang pernah terpicu.

## Simulasi serangan jinak

Semua skenario berjalan **lokal di PC Anda**, hanya meniru perilaku yang cukup untuk memicu aturan, lalu membersihkan artefaknya. Tersedia di dasbor (halaman **Simulasi**), lewat `POST /api/simulate`, atau `kawal simulate <id>`.

| ID | Judul | Teknik | Perilaku & artefak |
|---|---|---|---|
| `encoded-powershell` | PowerShell terenkode | T1059.001 | Menjalankan PowerShell tersembunyi dengan `-EncodedCommand` (skrip hanya `Start-Sleep` 1,5 detik). |
| `ps-download-cradle` | PowerShell download cradle (lokal) | T1059.001 | `Net.WebClient.DownloadString` ke endpoint lambat server Kawal (`/lab/slow/kawal-sim.txt`, ditahan ±2,5 detik). Tidak mengeksekusi konten. Memicu aturan kritis. |
| `schtasks-persistence` | Scheduled Task sementara | T1053.005 | Membuat task sekali-jalan `KawalSim-xxxxxx` (menunjuk `notepad.exe`, jadwal 23:59) lalu menghapusnya setelah ±1,5 detik. |
| `registry-run-persistence` | Entri Run sementara | T1547.001 | Menambah nilai `KawalSim-xxxxxx` di `HKCU\...\Run` (menunjuk `notepad.exe`) selama ±4 detik lalu menghapusnya. |
| `recon-discovery` | Pengintaian via cmd | T1082 | `cmd.exe` menjalankan `whoami` dan `net user` (hanya membaca), lalu selesai. |
| `temp-binary` | Biner di folder Temp | T1204.002 | Menyalin `ping.exe` ke `%TEMP%\kawal-sim-xxxxxx.exe`, menjalankannya ±2 detik, lalu menghapusnya. |
| `startup-drop` | Berkas di folder Startup | T1547.001 | Menulis `KawalSim-xxxxxx.cmd` (hanya komentar) di folder Startup pengguna selama ±4,5 detik lalu menghapusnya. |

Bagaimana alert simulasi dikenali:

- Proses yang berada di bawah pohon proses `kawal.exe` (keturunan proses agen) serta proses/berkas dengan penanda `KawalSim-` / `kawal-sim-` ditandai `simulated` pada peristiwa, alert, dan insiden.
- UI menampilkan lencana `Simulasi`; insiden simulasi terpisah dari insiden nyata.
- Untuk `startup-drop`, thread simulator menulis berkas lalu tidur 4,5 detik sebelum menghapusnya; FIM (interval 2 detik) dan kolektor autorun (2,5 detik) sempat melihat berkas tersebut.

> **Jalankan hanya di komputer milik Anda.** Meski jinak, simulasi benar-benar membuat Scheduled Task, nilai registry, dan berkas sementara. Jika proses Kawal dihentikan paksa di tengah simulasi, artefak `KawalSim-*` / `kawal-sim-*` bisa tertinggal. Pembersihan manual:
>
> ```powershell
> schtasks /query /fo csv | Select-String 'KawalSim-'      # lihat task tersisa
> schtasks /delete /tn "KawalSim-xxxxxx" /f                # hapus bila ada
> reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run   # cari nilai KawalSim-*
> reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v "KawalSim-xxxxxx" /f
> Get-ChildItem "$env:TEMP\kawal-sim-*", "$env:TEMP\KawalLab-*" -ErrorAction SilentlyContinue
> Get-ChildItem ([Environment]::GetFolderPath('Startup')) -Filter 'KawalSim-*' -ErrorAction SilentlyContinue
> ```
>
> Beberapa kebijakan Microsoft Defender/ASR dapat memblokir perilaku simulasi tertentu. Sebagai contoh, pada mesin pengembangan `certutil -urlcache` diblokir Defender, sehingga skenario download memakai PowerShell download cradle ke endpoint lokal.

## Pencarian IOC & laporan PDF

**Pencarian IOC** (`#/search`, `GET /api/search?q=`) mencocokkan kueri di ringkasan dan seluruh data JSON peristiwa (termasuk path Windows yang tersimpan dengan _escape_ `\\`), serta di judul, ringkasan, proses, dan peristiwa sumber alert. Kueri diklasifikasikan otomatis:

| Jenis | Contoh |
|---|---|
| `hash` | 32/40/64 karakter heksadesimal |
| `ip` | `127.0.0.1` |
| `domain` | `example.com`, `https://example.com/a` |
| `path` | `C:\Windows\System32` |
| `kata kunci` | `powershell`, `certutil` |

> Saat ini kolektor belum menghitung hash berkas, jadi pencarian `hash` hanya akan menemukan nilai yang kebetulan muncul di data peristiwa (mis. argumen command line).

**Laporan** tersedia di `/report` (tombol **Ekspor laporan** di dasbor). Isinya: ringkasan eksekutif, distribusi alert per tingkat, tabel alert belum selesai (prioritas penanganan), insiden terkorelasi beserta seluruh alert dan peristiwa sumbernya, cakupan MITRE ATT&CK, serta metodologi & privasi. Tombol **Cetak / Simpan sebagai PDF** memanggil dialog cetak peramban; hasil PDF contoh ada di [`docs/contoh-laporan.pdf`](docs/contoh-laporan.pdf).

## REST API

Semua respons berformat JSON (kecuali `/`, aset, `/report`). Kesalahan memakai bentuk `{"ok":false,"error":"..."}`.

| Metode | Path | Keterangan |
|---|---|---|
| `GET` | `/api/health` | Status server, versi, jumlah aturan, status agen, alert terbuka |
| `POST` | `/api/ingest` | Menerima `{events:[...], snapshot:{...}}` dari agen |
| `GET` | `/api/overview` | Statistik, deret aktivitas 30 menit, aturan teratas, alert terbaru, status kolektor, MITRE |
| `GET` | `/api/events` | Filter `type`, `source`, `q`, `limit`, `offset` |
| `GET` | `/api/alerts` | Filter `status` (`open`, `ack`, `resolved`, `false_positive`, `all`), `severity`, `q`, `limit`, `offset` |
| `GET` | `/api/alerts/{id}` | Detail alert beserta peristiwa sumber |
| `POST` | `/api/alerts/{id}/status` | Ubah status: `{"status":"ack","note":"..."}` |
| `GET` | `/api/incidents` | Daftar insiden (`limit`) tanpa detail alert |
| `GET` | `/api/incidents/{id}` | Detail insiden: alert terurut waktu, proses, taktik, MITRE |
| `GET` | `/api/processes` | Snapshot proses (filter `q` opsional) |
| `GET` | `/api/connections` | Snapshot koneksi TCP |
| `GET` | `/api/autoruns` | Daftar autorun + jumlah yang ditandai |
| `GET` | `/api/rules` | Aturan termuat + jumlah bawaan/kustom |
| `POST` | `/api/rules/reload` | Muat ulang aturan bawaan + folder kustom |
| `GET` | `/api/mitre` | Cakupan taktik/teknik |
| `GET` | `/api/search?q=` | Pencarian IOC di alert dan peristiwa |
| `GET` | `/api/simulations` | Daftar skenario simulasi |
| `POST` | `/api/simulate` | Jalankan skenario: `{"id":"recon-discovery"}` (hanya mode all-in-one) |
| `GET` | `/report` | Halaman laporan siap cetak |
| `GET` | `/lab/slow/{name}` | Endpoint bantu simulasi: menahan body ±2,5 detik |

Contoh:

```powershell
Invoke-RestMethod http://127.0.0.1:8787/api/overview | ConvertTo-Json -Depth 5
Invoke-RestMethod http://127.0.0.1:8787/api/alerts?status=open -Method Get
$b = @{ status = 'ack'; note = 'Sedang diverifikasi' } | ConvertTo-Json
Invoke-RestMethod http://127.0.0.1:8787/api/alerts/3/status -Method Post -ContentType 'application/json' -Body $b
```

## Konfigurasi & lokasi data

Folder data default: `%LOCALAPPDATA%\Kawal\` (ubah dengan `--data`).

| Berkas | Isi |
|---|---|
| `config.json` | Konfigurasi (dibuat otomatis saat pertama kali berjalan) |
| `kawal.db` (+ `-wal`, `-shm`) | Basis data SQLite: peristiwa, alert, autorun |
| `kawal.log` | Log server/agen (hanya ditulis oleh mode `run` dan `server`) |
| `rules\` | Folder aturan YAML kustom |

`config.json`:

```json
{
  "listen": "127.0.0.1:8787",
  "fim_paths": [],
  "retention_days": 14,
  "process_poll_ms": 400,
  "network_poll_ms": 1500,
  "auto_open": true
}
```

| Field | Default | Keterangan |
|---|---|---|
| `listen` | `127.0.0.1:8787` | Alamat dasbor; `--listen` menimpanya untuk sekali jalan |
| `server` | _(kosong)_ | URL server tujuan untuk mode `agent`; `--server` menimpanya |
| `fim_paths` | `[]` | Folder tambahan untuk FIM (folder Startup selalu dipantau) |
| `retention_days` | `14` | Peristiwa & alert lebih tua dari ini dihapus berkala (saat mulai + tiap 6 jam) |
| `process_poll_ms` | `400` | Interval kolektor proses (minimum 150) |
| `network_poll_ms` | `1500` | Interval kolektor jaringan (minimum 500) |
| `auto_open` | `true` | Buka peramban otomatis; matikan dengan `--no-open` atau ubah nilai ini |

## Keamanan & privasi

- **Semua lokal secara default.** Server hanya mendengarkan di `127.0.0.1:8787`; dasbor, CSS, dan JavaScript tertanam di biner. Tidak ada koneksi keluar, iklan, akun, atau telemetri.
- **Data Anda tetap di komputer Anda.** `kawal.db` tidak dienkripsi dan dapat memuat command line sensitif (mis. argumen yang mengandung token). Lindungi folder data dan terapkan retensi yang sesuai.
- **Mode server/agent tanpa autentikasi & TLS.** Siapa pun yang dapat menjangkau port dasbor dapat membaca data, mengubah status alert, memuat ulang aturan, dan (di mode all-in-one) menjalankan simulasi; `POST /api/ingest` juga menerima peristiwa tanpa kunci. Karena itu:
  - tetap gunakan bind `127.0.0.1` bila server dan agen di mesin yang sama;
  - untuk agen jarak jauh, gunakan `--listen 0.0.0.0:8787` hanya di jaringan/VM tepercaya dan batasi dengan firewall;
  - **jangan pernah mengekspos dasbor ke internet**.
- **Simulasi membuat artefak nyata** (task, nilai registry, berkas sementara). Jalankan hanya di PC sendiri dan lihat peringatan pada bagian [Simulasi serangan jinak](#simulasi-serangan-jinak).
- **Antivirus/EDR lain** dapat memblokir sebagian perilaku simulasi atau menganggap `kawal.exe` sebagai alat yang perlu ditinjau — ini wajar untuk alat yang membaca command line dan memantau autorun.

## Pengujian & status verifikasi

```powershell
go vet ./...                              # bersih
go test ./...                             # unit test aturan & store lulus
.\kawal.exe rules check .\examples\rules  # 16 aturan valid (15 bawaan + 1 kustom)
```

- Unit test `cmd/kawal` mencakup pembentukan URL lokal dari alamat listen (`:8787`, `0.0.0.0:9000`, `[::]:9000`), deteksi server Kawal yang sudah berjalan lewat `/api/health` (JSON Kawal vs respons lain vs port tertutup), dan pemakaian ulang instance yang ada saat alamat sudah terpakai.
- Unit test `internal/autostart` mencakup pembentukan perintah Run berkutip (`"<path>" --no-open`), parsing path dari baris perintah (berkutip, tanpa kutip, mengandung spasi), pencocokan path secara case-insensitive, pengenalan entri autostart milik Kawal sendiri (`IsOwnAutorun`), serta siklus enable → status → disable pada subkunci registry uji sementara (tidak menyentuh kunci Run asli).
- **Uji autostart (v0.1.2):** `kawal.exe autostart enable` menulis `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Kawal`; agen tidak memunculkan alert/event `autorun_added` untuk entri tersebut, sementara entri itu tetap muncul di `/api/autoruns`; menjalankan perintah Run dari direktori kerja lain (seperti saat logon) berhasil menyalakan server di port default; `autostart status` melaporkan aktif, dan `autostart disable` menghapus nilainya.
- **Baseline tanpa alert ganda (v0.1.2):** event `process_start`/`autorun_added` dengan `initial:true` dari pemindaian awal tetap disimpan (dapat dicari di halaman Peristiwa/IOC) tetapi tidak dievaluasi aturan; restart server tidak lagi menggandakan alert untuk proses/entri yang sudah ada. Diuji dengan unit test `isBaselineEvent` dan perbandingan jumlah alert sebelum/sesudah restart.
- Unit test `internal/rules` mencakup pemuatan 15 aturan bawaan, pencocokan PowerShell terenkode, `logsource.event_type`, penimpaan aturan berdasarkan `id`, modifier `contains|all`/`re`, logika boolean `and`/`or`/`not`, penolakan aturan tidak valid, dan perataan field bertitik.
- Unit test `internal/store` mencakup aturan korelasi (PID, nama proses, jendela 60 detik, jendela 10 menit, pemisahan `simulated` dan host), transisi status alert beserta hitungannya, serta pencarian path Windows ber-escape.
- **Uji ketahanan koneksi (v0.1.1):** dengan server dimatikan di tengah sesi, dasbor menampilkan layar "Server Kawal tidak berjalan" (bukan error per halaman), memperbarui status sidebar/topbar menjadi "Server terputus"/"Tidak terhubung", dan otomatis kembali ke halaman aktif saat `/api/health` berhasil lagi; navigasi sidebar saat luring tetap memperbarui judul halaman. Diuji di Edge headless memakai proksi uji yang memutus koneksi `/api/*`. Juga diuji: menjalankan `kawal.exe` kedua kali saat server aktif mendeteksi instance yang ada dan keluar dengan kode 0; bila port dipakai program lain, Kawal tetap gagal dengan pesan jelas.
- **Uji integrasi manual v0.1.0 (Windows 11 x64, Go 1.26.5):** ketujuh simulasi dijalankan berurutan; semuanya menghasilkan alert `simulated:true` dan bergabung ke satu insiden simulasi yang terpisah dari insiden nyata; artefak (`KawalLab-*`, `kawal-sim-*`, task/registry/Startup `KawalSim-*`) terverifikasi bersih setelahnya. Juga diverifikasi: status `ack`/`resolved`/`false_positive`/`open` + catatan, pencarian IOC untuk IP/domain/hash/path/kata kunci, muat ulang aturan kustom (termasuk penolakan saat berkas dihapus), `/report` + ekspor PDF, perintah CLI `simulate`/`rules check`/`rules list`, serta 12 halaman dasbor dirender di Edge headless (tangkapan layar di `docs/screenshots/`).
- Skrip `.\scripts\ci.ps1` (memanggil `.\scripts\build.ps1`) menjalankan `go vet`, `go test`, build biner, dan `kawal rules check examples\rules` — pemeriksaan yang sama dapat dipakai di pipeline CI mana pun.

## Struktur proyek

```text
Kawal/
├─ cmd/kawal/main.go            # CLI: run, server, agent, simulate, rules, autostart, version
├─ cmd/kawal/autostart.go       # perintah autostart status/enable/disable
├─ internal/
│  ├─ agent/
│  │  ├─ agent.go               # antrean event, pengiriman batch, snapshot, penanda simulasi
│  │  ├─ collectors.go          # kolektor proses, jaringan, autorun, FIM
│  │  ├─ winapi_windows.go      # Toolhelp32, NtQueryInformationProcess, GetExtendedTcpTable, registry
│  │  └─ simulate.go            # 7 skenario simulasi jinak
│  ├─ autostart/autostart.go    # pendaftaran HKCU Run + pengenalan entri milik Kawal
│  ├─ model/model.go            # tipe data JSON + config.json
│  ├─ rules/
│  │  ├─ engine.go              # parser & evaluator aturan YAML + embed aturan bawaan
│  │  ├─ engine_test.go
│  │  └─ builtin/*.yaml         # 15 aturan bawaan
│  ├─ store/
│  │  ├─ store.go               # SQLite: event, alert, korelasi insiden, MITRE, retensi
│  │  └─ store_test.go
│  └─ server/
│     ├─ server.go              # REST API, ingest, simulasi, aset SPA
│     ├─ report.go              # laporan HTML siap cetak (/report)
│     └─ web/                   # index.html, app.css, app.js, favicon.svg (SPA vanilla)
├─ examples/rules/              # contoh aturan kustom
├─ docs/                        # tangkapan layar + contoh laporan PDF
├─ scripts/build.ps1, scripts/ci.ps1
├─ go.mod / go.sum
├─ LICENSE
└─ README.md
```

## Keterbatasan

- **Berbasis polling, bukan ETW/kernel callback.** Proses yang hidup lebih pendek dari interval polling (400 ms) bisa terlewat; FIM membandingkan ukuran dan waktu modifikasi, belum hash/konten; tidak ada pemindaian memori atau packet capture.
- **Khusus Windows** (build tag `windows`), diuji pada Windows 11 x64.
- **Tanpa autentikasi/TLS** di mode server; korelasi insiden bersifat per host dan belum menggabungkan lintas host.
- **Beberapa sumber persistensi belum dipantau** (Services, WMI, Scheduled Tasks sebagai snapshot, Winlogon, COM hijacking) — saat ini Scheduled Tasks hanya terdeteksi lewat command line `schtasks`.
- **Engine aturan adalah subset Sigma**: belum ada `near`, `count`, `timeframe`, `windash`, atau pipeline field-mapping SigmaHQ.
- **Hash berkas belum dihitung**; pencarian `hash` hanya mencocokkan nilai yang ada di data peristiwa.
- **SQLite tidak dienkripsi** dan belum ada rotasi/arsip; retensi default 14 hari.
- **Simulasi** memerlukan mode all-in-one dan dapat dipengaruhi kebijakan antivirus setempat.
- **Belum ada installer atau mode layanan Windows**; jalankan sebagai proses biasa (atau daftarkan sendiri lewat Task Scheduler).

## Roadmap

- [ ] Kunci API/token + TLS untuk mode server/agent dan `POST /api/ingest`
- [ ] Kolektor tambahan: Scheduled Tasks sebagai snapshot, Services, WMI, Winlogon, `RunOnceEx`
- [ ] ETW/Event Log (Security 4688) sebagai pelengkap polling
- [ ] Hash berkas (SHA-256) untuk FIM dan pencarian IOC
- [ ] Ekspor JSON/CSV dan laporan berkala otomatis
- [ ] Importer aturan SigmaHQ (subset yang didukung) + `near`/`count`/`timeframe`
- [ ] Korelasi multi-host dan pengelompokan per host di dasbor
- [ ] Mode layanan Windows + installer (MSIX/Inno Setup)
- [ ] Lebih banyak unit test (API server, handler ingest) dan uji end-to-end otomatis

## Lisensi

[MIT](LICENSE) © 2026 Thomas Hendersen (CodeX). Kontribusi, koreksi, dan ide perbaikan sangat diterima — silakan buka _issue_ atau _pull request_.
