# ARES SOAR

[English](README.md) · **Bahasa Indonesia**

[![CI](https://github.com/tehardian/Ares-Soar/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tehardian/Ares-Soar/actions/workflows/ci.yml) ![Rust](https://img.shields.io/badge/backend-Rust-b7410e) ![React](https://img.shields.io/badge/frontend-React%20%2B%20TypeScript-3178c6) ![PostgreSQL](https://img.shields.io/badge/database-PostgreSQL-336791) ![License](https://img.shields.io/badge/license-Apache--2.0-blue) ![Status](https://img.shields.io/badge/status-lab%20project-orange)

**Dari alert Wazuh sampai keputusan: manusia tetap memegang kendali dan setiap langkah tercatat.**

ARES (Adaptive Response & Evidence-driven Security) adalah platform SOAR yang dijalankan di mesin sendiri, untuk lab rumahan atau lab uji. SOAR adalah singkatan dari *security orchestration, automation and response*. ARES mengubah alert serius menjadi insiden, memeriksa reputasi alamat IP yang terlibat, menjalankan playbook, dan meminta persetujuan manusia sebelum ada yang diblokir.

- **Mengerjakan bagian rutin.** Alert yang berulang digabung menjadi satu insiden, dan playbook bisa mulai sendiri.
- **Manusia yang memutuskan.** AI dan playbook boleh meminta blokir. Hanya admin yang bisa menyetujuinya.
- **Semuanya tercatat.** Setiap tindakan masuk ke lini masa insiden dan ke log audit yang hanya bisa ditambah.
- **Berjalan di mesin Anda.** Anda memilih model AI-nya, termasuk model lokal, dan semua layanan luar bersifat opsional.

> **Blokir masih simulasi.** ARES memeriksa, meminta persetujuan, mencatat dan memverifikasi blokir, tetapi belum mengubah firewall atau host mana pun. Ini proyek lab, bukan produk keamanan siap produksi.

**Daftar isi:** [Mulai cepat](#mulai-cepat) · [Tangkapan layar](#tangkapan-layar) · [Alur pengguna](#alur-pengguna) · [Fitur](#fitur) · [Integrasi](#integrasi) · [Konfigurasi](#konfigurasi) · [Cara kerja](#cara-kerja) · [Operasional](#operasional) · [Mengatasi masalah](#mengatasi-masalah) · [Pengembangan](#pengembangan) · [Keterbatasan](#keterbatasan) · [Lisensi](#lisensi)

## Mulai cepat

Anda memerlukan **Linux atau WSL2** dengan Docker Engine dan Compose v2. Selebihnya berjalan di dalam container. ARES memakai jaringan host, jadi Docker Desktop mungkin perlu pengaturan tambahan dan belum diuji.

**1. Ambil kodenya dan buat `.env`**

```sh
git clone https://github.com/tehardian/Ares-Soar.git ares
cd ares
[ -f .env ] || cp .env.example .env

# Isi kata sandi acak dan kunci enkripsi
OWNER=$(openssl rand -hex 24); APP=$(openssl rand -hex 24)
sed -i \
  -e "s|^POSTGRES_PASSWORD=$|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" \
  -e "s|^ARES_OWNER_PASSWORD=$|ARES_OWNER_PASSWORD=$OWNER|" \
  -e "s|^ARES_APP_PASSWORD=$|ARES_APP_PASSWORD=$APP|" \
  -e "s|ares_owner:CHANGE_ME|ares_owner:$OWNER|" \
  -e "s|ares_app:CHANGE_ME|ares_app:$APP|" \
  -e "s|^ENCRYPTION_KEY=$|ENCRYPTION_KEY=$(openssl rand -base64 32)|" .env
```

Lakukan ini sebelum start pertama: kata sandi database hanya dipasang sekali, saat volumenya dibuat. Rahasiakan `.env`, dan simpan salinan `ENCRYPTION_KEY`, karena API key yang tersimpan di ARES tidak bisa dibaca tanpanya.

**2. Jalankan**

```sh
docker compose up -d --build
docker compose logs -f backend     # siap jika muncul "ares-backend listening"
```

Start pertama mengompilasi backend dan butuh beberapa menit.

**3. Buat admin pertama**

```sh
docker compose run --rm backend cargo run -- create-admin --username <nama>
```

Lalu buka **http://localhost:5173** dan masuk.

**Hentikan** dengan `docker compose down`. Data Anda tetap ada. Menambahkan `-v` akan menghapus semuanya.

## Langkah pertama di antarmuka

1. **Tambahkan pengguna kedua** di *Pengguna dan Peran*. Permintaan blokir harus disetujui orang lain, jadi satu akun tidak cukup untuk mencoba seluruh alurnya.
2. **Hubungkan Wazuh** di *Integrasi*: buat token, lalu ikuti [panduan Wazuh](docs/runbooks/wazuh.md).
3. **Tambahkan API key** penyedia intelijen ancaman di halaman yang sama, dan model AI di *Analis Keamanan AI*. Semuanya opsional.
4. **Izinkan sebuah target** di *Pusat Respons*. Selama alamat belum ada di daftar izin, setiap permintaan blokir untuknya ditolak.
5. **Susun playbook** di *Playbook*; ada contoh untuk memulai.
6. **Nyalakan insiden otomatis** di *Integrasi* setelah pratinjaunya terlihat wajar, dan pilih playbook untuknya jika mau ([panduan](docs/runbooks/automation.id.md)).
7. **Tambahkan saluran notifikasi** di halaman yang sama supaya tahu ada persetujuan yang menunggu ([panduan](docs/integrations/notifications.id.md)).

## Tangkapan layar

Data di gambar ini adalah data contoh. Tampilannya juga tersedia dalam bahasa Indonesia.

**Sebuah insiden**, dengan event dan lini masanya

![Halaman insiden dengan event terkait, lini masa dan detail](docs/images/incident.png)

**Pusat Respons**, tempat admin memutuskan

![Pusat Respons dengan dua permintaan yang menunggu persetujuan](docs/images/response.png)

**Playbook**

![Daftar playbook beserta langkahnya](docs/images/playbooks.png)

## Alur pengguna

### Seluruh program sekilas

```mermaid
flowchart TD
    A["<b>1. Siapkan</b> (admin, sekali)<br/>Pengguna, Wazuh, daftar izin, playbook,<br/>otomatisasi dan notifikasi"]
    A --> B["<b>2. Deteksi</b> (ARES)<br/>Alert Wazuh disimpan sebagai event.<br/>ARES atau analis membuka insiden"]
    B --> C["<b>3. Investigasi</b> (analis atau playbook)<br/>Cek IP, skor risiko, ringkasan AI, bukti"]
    C --> D{Perlu blokir?}
    D -- Ya --> E["<b>4. Ajukan</b> (analis, AI atau playbook)<br/>ARES memeriksa kebijakan dulu"]
    E --> F{"<b>5. Putuskan</b> (admin)"}
    F -- Setujui --> G["<b>6. Respons</b> (ARES)<br/>Simulasi blokir, lalu verifikasi.<br/>Admin bisa membatalkannya"]
    D -- Tidak --> H["<b>7. Tutup</b> (analis)<br/>Catat putusan dan tutup insiden"]
    F -- Tolak --> H
    G --> H
    H --> I["<b>8. Ukur</b><br/>Metrik dan log audit"]
    B -.-> N(["Telegram, Slack atau Jira"])
    E -. menunggu persetujuan .-> N
```

ARES bisa menjalankan langkah 2 sampai 4 sendiri. Langkah 5 selalu dilakukan orang. Dua diagram berikutnya menampilkan rinciannya.

### Dari alert sampai insiden ditutup

```mermaid
flowchart TD
    A[Wazuh mengirim alert] --> B[ARES menyimpannya sebagai event]
    B --> C{Insiden otomatis aktif<br/>dan alert cukup serius?}
    C -- Tidak --> D[Analis melihatnya di Pemantauan Langsung<br/>dan membuka insiden]
    C -- Ya --> E[ARES membuka insiden<br/>atau menambah alert ke insiden yang cocok]
    E --> F{Admin sudah memilih<br/>playbook otomatis?}
    F -- Ya, insiden baru --> G[ARES menjalankannya setelah satu menit]
    F -- Tidak --> H
    D --> H[Analis menyelidiki:<br/>event, cek IP, risiko, ringkasan AI, bukti]
    G --> H
    H --> I{Perlu blokir?}
    I -- Ya --> J[Permintaan blokir<br/>lihat diagram berikutnya]
    I -- Tidak --> K
    J --> K[Analis mencatat putusan:<br/>true positive, false positive atau benign]
    K --> L[Insiden diselesaikan, lalu ditutup]
```

### Bagaimana blokir diputuskan

```mermaid
flowchart TD
    A[Analis atau admin meminta manual] --> P
    B[AI mengusulkan, jika diminta] --> P
    C[Playbook sampai di langkah blokir] --> P
    P{Pemeriksaan kebijakan:<br/>target ada di daftar izin<br/>dan tidak dilindungi?}
    P -- Tidak --> X[Ditolak, beserta alasannya]
    P -- Ya --> W[Menunggu di Pusat Respons]
    W -.-> N[Notifikasi ke<br/>Telegram, Slack atau Jira]
    W --> Q{Admin memutuskan}
    Q -- Tolak --> Y[Ditolak dan dicatat]
    Q -- Setujui --> R[Kebijakan diperiksa lagi]
    R -- Gagal --> X
    R -- Lolos --> S[Blokir simulasi berjalan]
    S --> V{Verifikasi lolos?}
    V -- Ya --> T[Terverifikasi: admin bisa membatalkannya]
    V -- Tidak --> U[Ditandai gagal, tidak pernah berhasil]
```

Seseorang tidak pernah bisa menyetujui permintaannya sendiri, jadi blokir biasanya melibatkan dua orang. Pengecualiannya adalah playbook yang dimulai sendiri oleh ARES: pemintanya adalah ARES, dan admin mana pun boleh menyetujui, termasuk yang memilih playbook itu. Log audit mencatat jika hal itu terjadi.

### Yang bisa dilakukan tiap peran

| | Hanya baca | Analis | Admin |
|---|:---:|:---:|:---:|
| Melihat event, insiden, playbook dan metrik | ✓ | ✓ | ✓ |
| Membuka halaman AI, intelijen ancaman, bukti, respons dan integrasi | | ✓ | ✓ |
| Mengerjakan insiden, menambah bukti, membaca log audit | | ✓ | ✓ |
| Memeriksa IP, meminta ringkasan atau usulan AI | | ✓ | ✓ |
| Menjalankan playbook, meminta blokir | | ✓ | ✓ |
| Menyetujui, menolak atau membatalkan blokir | | | ✓ |
| Menyusun playbook dan mengatur daftar izin target | | | ✓ |
| Mengatur pengguna, integrasi, model AI dan otomatisasi | | | ✓ |

Menu hanya menampilkan halaman yang bisa dibuka peran itu, dan server menolak sisanya.

## Fitur

**Mendeteksi dan menata**
- **Alert Wazuh** masuk lewat skrip penerus kecil ([panduan](docs/runbooks/wazuh.md)).
- **Insiden otomatis** mengelompokkan alert berulang dari host dan IP sumber yang sama. Mati secara bawaan, dengan batas per jam dan pratinjau hasil dari 24 jam terakhir ([panduan](docs/runbooks/automation.id.md)).
- **Insiden** punya status, tingkat keparahan, penanggung jawab, putusan, komentar dan lini masa.
- **Host, IP dan grafik serangan** disusun dari event yang diterima.

**Menyelidiki**
- **Cek IP** lewat VirusTotal, AlienVault OTX dan AbuseIPDB.
- **Skor risiko** yang merinci asal poinnya, ditambah teknik MITRE ATT&CK dan event terkait.
- **Ringkasan AI** dari model pilihan Anda: Claude, OpenAI, Gemini, DeepSeek, Groq, OpenRouter, Ollama lokal, atau alamat apa pun yang kompatibel dengan OpenAI. Hasilnya diberi label bantuan, tidak pernah dianggap bukti.
- **Registri bukti** yang menghitung hash SHA-256 berkas, memeriksanya lagi saat diminta, dan mencatat riwayat penanganannya.

**Merespons**
- **Playbook** menggabungkan cek IP, syarat, ringkasan AI, panggilan Shuffle dan satu permintaan blokir. Susun di antarmuka, atau jelaskan dengan kata biasa dan biarkan AI membuat rancangannya untuk Anda periksa.
- **Playbook otomatis:** admin bisa memilih satu yang dijalankan ARES pada setiap insiden yang dibukanya, dengan batas harian.
- **Pusat Respons** untuk persetujuan, verifikasi dan pembatalan.
- **Notifikasi keluar** ke Telegram, Slack, dan Jira Cloud. Kejadiannya bisa dipilih per saluran, dan keputusan tetap di ARES.
- **Konektor** mengirim insiden ke TheHive, Cortex atau Shuffle.

**Mengukur**
- Waktu deteksi, waktu penyelesaian, keberhasilan respons dan pembatalan, serta tingkat false positive. Setiap nilai menampilkan jumlah sampelnya, atau alasan nilainya belum ada.

Antarmukanya punya tema gelap dan cerah, dalam bahasa Inggris dan Indonesia.

## Integrasi

Semuanya opsional. Yang belum diatur tampil sebagai *belum dikonfigurasi* dan tidak mengganggu yang lain. Panduan pemasangannya berbahasa Inggris.

| Layanan | Kegunaannya di ARES | Cara mengaturnya |
|---|---|---|
| Wazuh | Sumber alert | [Panduan Wazuh](docs/runbooks/wazuh.md) |
| TheHive | Mengekspor insiden menjadi kasus | [Panduan TheHive](docs/integrations/thehive.md) |
| Cortex | Menjalankan analyzer pada IP sebuah insiden | [Panduan Cortex](docs/integrations/cortex.md) |
| Shuffle | Mengirim insiden ke workflow, manual atau dari playbook | [Panduan Shuffle](docs/integrations/shuffle.md) |
| Telegram, Slack, Jira Cloud | Notifikasi tentang persetujuan yang menunggu, insiden, dan kegagalan | [Panduan notifikasi](docs/integrations/notifications.id.md) |
| VirusTotal, AlienVault OTX, AbuseIPDB | Cek IP | Buat akun di penyedianya, salin API key, lalu tambahkan di *Integrasi* |
| Model AI | Ringkasan, usulan blokir dan rancangan playbook | Tambahkan profil di *Analis Keamanan AI* |

Untuk analis yang memakai TheHive, Cortex dan Shuffle dari sebuah insiden: lihat [panduan analis](docs/integrations/analyst.id.md).

**Yang keluar dari mesin Anda:** alamat IP dikirim ke penyedia cek IP. Data insiden dikirim ke model AI dan ke TheHive, Cortex atau Shuffle, saat seseorang atau sebuah playbook memakainya. Untuk playbook otomatis, kartu pengaturannya menampilkan daftar tujuan sebelum Anda menyimpan. Notifikasi dikirim ke saluran yang ditambahkan admin, tanpa alamat IP dan judul insiden kecuali dinyalakan.

## Konfigurasi

Sebagian besar pengaturan dibuat admin di antarmuka dan langsung berlaku. `.env` berisi yang dibutuhkan ARES untuk start:

| Variabel | Arti |
|---|---|
| `POSTGRES_PASSWORD`, `ARES_OWNER_PASSWORD`, `ARES_APP_PASSWORD` | Kata sandi database, dipakai saat database pertama kali dibuat |
| `DATABASE_URL`, `MIGRATION_DATABASE_URL`, `REDIS_URL` | Koneksi. Yang pertama memakai akun terbatas, yang kedua akun pemilik |
| `ENCRYPTION_KEY` | Mengenkripsi API key yang disimpan lewat antarmuka. Tanpanya, key hanya bisa dari `.env` |
| `FRONTEND_ORIGIN` | Alamat antarmuka web |
| `TRUSTED_PROXIES` | Proxy yang alamat kliennya dipercaya ARES |
| `TEST_*` | Database dan Redis terpisah untuk pengujian |

Key integrasi juga bisa diisi di `.env`. Nilai yang disimpan lewat antarmuka lebih diutamakan. Semua variabel ada di [.env.example](.env.example).

## Cara kerja

```mermaid
flowchart LR
    W[Wazuh] -- alert --> B
    U[Browser<br/>React + TypeScript] <--> B[Backend ARES<br/>Rust, Axum, Tokio]
    B <--> P[(PostgreSQL<br/>data dan antrean playbook)]
    B <--> R[(Redis<br/>sesi dan batas login)]
    B --> T[VirusTotal, OTX,<br/>AbuseIPDB]
    B --> A[Model AI<br/>pilihan Anda]
    B --> C[TheHive, Cortex,<br/>Shuffle]
```

| Folder | Isi |
|---|---|
| `backend/` | API, penjalan playbook dan pengujian |
| `frontend/` | Antarmuka web |
| `migrations/` | Skema database, diterapkan saat backend start |
| `integrations/wazuh/` | Skrip penerus yang berjalan di manager Wazuh |
| `deployment/` | Layanan Docker Compose dan peran database |
| `docs/` | Panduan pengaturan dan dokumen rancangan tiap fitur |

[project.md](project.md) adalah rencana awal. Sebagian isinya belum dibangun.

### Aturan keamanan

- Setiap tindakan respons memerlukan pemeriksaan kebijakan di server, target yang ada di daftar izin, dan persetujuan admin.
- AI boleh mengusulkan blokir tetapi tidak bisa menyetujuinya. Tulisannya tidak pernah dianggap bukti.
- Setelah insiden ditandai false positive atau benign, AI maupun playbook tidak bisa lagi meminta blokir di insiden itu.
- Tindakan baru dianggap berhasil setelah verifikasi.
- Log audit hanya bisa ditambah: akun database aplikasi tidak bisa mengubah atau menghapus catatan.
- API key dienkripsi di database dan tidak pernah ditampilkan lagi setelah disimpan.
- Langkah playbook yang terputus karena restart ditandai dan tidak pernah diulang sendiri.

Gunakan ARES hanya pada sistem milik Anda atau yang Anda berwenang mengujinya.

**Menemukan masalah keamanan?** Laporkan secara privat lewat tab *Security* di repositori ini, bukan lewat issue publik.

## Operasional

**Cadangkan** database, yang juga menyimpan berkas bukti. Simpan `.env` secara terpisah: tanpa `ENCRYPTION_KEY`-nya, API key di cadangan tidak bisa dibaca.

```sh
docker compose exec -T postgres pg_dump -U postgres -Fc ares > ares-backup.dump
```

**Pulihkan** ke instalasi baru, setelah langkah 1 di mulai cepat dan sebelum backend pertama kali dijalankan:

```sh
docker compose up -d --wait postgres
docker compose exec -T postgres pg_restore -U postgres -d ares < ares-backup.dump
```

**Perbarui** setelah membuat cadangan. Perubahan database diterapkan saat backend start.

```sh
git pull
docker compose up -d --build
docker compose restart backend frontend
```

## Mengatasi masalah

| Yang terlihat | Yang perlu dilakukan |
|---|---|
| Halaman terbuka tetapi menampilkan galat tepat setelah start pertama | Backend masih dikompilasi. Pantau dengan `docker compose logs -f backend` |
| `/ready` membalas 503 | Balasannya menyebut bagian yang mati. Periksa `docker compose ps` |
| *password authentication failed* di log backend | Kata sandi di `.env` berubah setelah database dibuat. Kembalikan yang semula |
| **Setujui** tidak ada atau ditolak | Anda perlu akun admin, dan tidak bisa menyetujui permintaan sendiri |
| Permintaan blokir ditolak | Tambahkan alamatnya ke daftar izin target di *Pusat Respons* |
| Tidak ada alert dari Wazuh | Lihat pemeriksaannya di [panduan Wazuh](docs/runbooks/wazuh.md) |
| Playbook otomatis tidak berjalan | Alasannya ada di lini masa insiden |
| *connection failed* saat menguji TheHive, Cortex atau Shuffle | Pakai alamat `http://` dari panduan. ARES tidak menerima sertifikat yang ditandatangani sendiri |

## Pengembangan

Jalankan backend dan frontend langsung agar build ulang lebih cepat. Di Ubuntu:

```sh
sudo apt install -y build-essential pkg-config libatomic1   # ditambah Rust (rustup) dan Node LTS
docker compose up -d postgres redis

cd backend && cargo run                      # http://127.0.0.1:18080
cd frontend && npm install && npm run dev    # http://localhost:5173, di terminal kedua
```

| Layanan | Alamat |
|---|---|
| Antarmuka web | `localhost:5173` |
| Backend | `127.0.0.1:18080` (`/health`, `/ready`) |
| PostgreSQL | `127.0.0.1:15432` |
| Redis | `127.0.0.1:16379` |

Jalankan pemeriksaan ini sebelum mengirim perubahan. Pengujian memerlukan PostgreSQL dan Redis yang berjalan, memakai database `ares_test` sendiri, dan tidak memanggil layanan luar.

```sh
set -a; . ./.env; set +a     # pengujian membaca pengaturan database dari environment
cd backend && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cd ../frontend && npm run build
```

GitHub Actions menjalankan pemeriksaan yang sama pada setiap push ke `main` dan setiap pull request.

<details>
<summary>Tanpa memasang Rust atau Node</summary>

```sh
docker compose build backend     # cukup sekali; membuat image ares-rust-dev
docker run --rm -it --network host -v "$PWD":/w -w /w/backend --env-file .env \
  -v ares_cargo:/usr/local/cargo/registry -v ares_target:/target -e CARGO_TARGET_DIR=/target \
  ares-rust-dev cargo test
docker run --rm -it -v "$PWD/frontend":/app -w /app node:lts sh -c "npm install && npm run build"
```
</details>

### Berkontribusi

Issue dan pull request dipersilakan. Untuk perubahan besar, buka issue dulu agar pendekatannya bisa dibahas.

- Tambahkan pengujian untuk perilaku yang Anda ubah. Apa pun yang menyentuh tindakan respons harus tetap mematuhi [aturan keamanan](#aturan-keamanan).
- Teks di antarmuka perlu terjemahan Indonesia di `frontend/src/i18n.ts`; build gagal tanpanya.
- Jangan pernah meng-commit `.env`, API key atau log asli.

## Keterbatasan

- **Belum ada penahanan nyata.** `block-ip` adalah simulasi.
- **Wazuh adalah satu-satunya sumber alert.**
- **TheHive, Cortex, Shuffle, Slack, dan Jira** baru diuji dengan server tiruan. Panduannya mengikuti dokumentasi resmi tiap produk; laporkan jika ada yang tidak cocok.
- **Hanya untuk pengembangan.** Container menjalankan server pengembangan tanpa TLS di localhost. Jangan membukanya ke internet.
- **Notifikasi hanya keluar**, ke Telegram, Slack, dan Jira Cloud. Persetujuan dilakukan di ARES.

## Lisensi

ARES SOAR adalah perangkat lunak open source dengan [Apache License 2.0](LICENSE). Anda boleh memakai, mengubah dan membagikannya, termasuk untuk tujuan komersial, selama pemberitahuan lisensi dan hak ciptanya dipertahankan. Perangkat lunak ini diberikan tanpa jaminan apa pun.

Hak cipta 2026 para kontributor ARES SOAR.
