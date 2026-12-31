# TheHive, Cortex dan Shuffle untuk analis

[English](analyst.md) · **Bahasa Indonesia**

Halaman ini untuk orang yang memakai ketiga alat itu dari ARES dengan akun **Analis**. Memasang dan mengaturnya adalah tugas admin: [TheHive](thehive.md), [Cortex](cortex.md), [Shuffle](shuffle.md) (berbahasa Inggris).

## Yang bisa dilakukan tiap peran

| | Hanya baca | Analis | Admin |
|---|:---:|:---:|:---:|
| Melihat di lini masa insiden apa yang sudah dikirim | ✓ | ✓ | ✓ |
| Melihat apakah sebuah alat sudah dikonfigurasi (*Integrasi*) | | ✓ | ✓ |
| Mengekspor insiden ke TheHive | | ✓ | ✓ |
| Menjalankan analyzer Cortex pada IP insiden | | ✓ | ✓ |
| Mengirim insiden ke Shuffle | | ✓ | ✓ |
| Menjalankan playbook yang punya langkah Shuffle | | ✓ | ✓ |
| Mengisi atau mengubah alamat, API key, analyzer atau webhook | | | ✓ |
| Menguji koneksi, atau mematikan sebuah alat | | | ✓ |

Analis tidak pernah melihat API key maupun alamat webhook.

## Sebelum mulai

1. Buka sebuah insiden dan cari kartu **Konektor**. Ketiga alat ada di sana.
2. Tombol abu-abu berarti alatnya belum dikonfigurasi atau sedang dimatikan. Arahkan kursor ke tombol untuk melihat alasannya, lalu hubungi admin.
3. Tombol juga abu-abu pada insiden yang sudah **ditutup**.

**Tombol-tombol ini mengirim data keluar dari ARES.** Tidak ada yang diblokir atau diubah. ARES mencatat siapa yang menekannya, di lini masa dan di log audit.

## TheHive: menyerahkan insiden sebagai kasus

**Pakai jika** insiden perlu ditindaklanjuti tim yang bekerja di TheHive.

1. Periksa dulu judul, deskripsi dan tingkat keparahannya. Isinya disalin apa adanya saat itu, dan perubahan setelahnya tidak ikut dikirim.
2. Klik **Ekspor ke TheHive**.
3. Lini masa menampilkan nomor kasusnya. Di TheHive, cari tag `INC-<nomor>`.

**Yang dikirim:** judul, deskripsi, tingkat keparahan dan nomor insiden. Event, komentar dan berkas bukti tidak dikirim.

Setiap insiden hanya bisa diekspor **sekali**. Percobaan kedua ditolak karena insidennya sudah pernah diekspor.

## Cortex: memeriksa alamat IP

**Pakai jika** Anda ingin pendapat tambahan tentang sebuah alamat di insiden.

1. Pilih alamat di daftar. Isinya hanya alamat dari event insiden ini.
2. Klik **Jalankan analyzer Cortex**. Prosesnya paling lama sekitar 10 detik.
3. Baca hasilnya di lini masa.

| Hasil | Arti |
|---|---|
| `Success`, dengan nilai seperti `(safe)`, `(suspicious)` atau `(malicious)` | Pendapat analyzer: aman, mencurigakan atau berbahaya. Anggap sebagai petunjuk, bukan bukti |
| `Success` tanpa nilai | Berjalan tetapi tidak memberi hasil singkat. Buka job-nya di Cortex |
| `Waiting` atau `InProgress` | Masih berjalan. Lihat di Cortex, atau jalankan lagi nanti |
| `Failure` | Analyzer gagal. Beri tahu admin |

**Yang dikirim:** alamat IP saja. Admin yang memilih analyzer mana yang berjalan.

## Shuffle: menjalankan workflow

**Pakai jika** tim Anda punya workflow Shuffle untuk insiden, misalnya mengirim pesan chat. Tanyakan ke admin apa yang dilakukan workflow itu sebelum memakainya pertama kali.

1. Klik **Kirim ke Shuffle**.
2. Lini masa mencatat pengirimannya, biasanya dengan nomor eksekusi.

**Yang dikirim:** ID, nomor, judul, deskripsi, tingkat keparahan dan status insiden, serta nama pengguna Anda.

Setiap klik menjalankan workflow **lagi**, jadi jangan menekannya dua kali. ARES tahu bahwa workflow sudah dimulai, bukan apakah workflow itu selesai.

Playbook juga bisa berisi langkah Shuffle. Baca langkah-langkahnya sebelum menjalankan playbook.

## Melihat isi alatnya langsung

Akun ARES tidak berlaku di TheHive, Cortex atau Shuffle. Jika Anda perlu melihat kasus, job atau eksekusinya sendiri, mintalah akun pribadi ke admin alat tersebut. Jangan memakai akun atau API key milik ARES.

## Jika tidak berhasil

| Pesan | Yang perlu dilakukan |
|---|---|
| Koneksi gagal | Alatnya mati atau tidak terjangkau. Beri tahu admin |
| Periksa API key | Key salah atau kedaluwarsa. Beri tahu admin |
| Bukan alamat dari event insiden ini | Pilih alamat dari daftar |
