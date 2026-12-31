# Notifikasi

[English](notifications.md) · **Bahasa Indonesia**

ARES bisa mengirim pesan singkat saat ada yang perlu perhatian, misalnya blokir yang menunggu persetujuan. Layanannya **Telegram**, **Slack**, dan **Jira Cloud**, bisa satu atau beberapa sekaligus.

Pesannya hanya keluar. Membalas pesan atau menutup tiket Jira tidak mengubah apa pun di ARES, karena keputusan tetap dibuat di ARES.

## Yang keluar dari ARES

Bawaannya: nomor insiden, keparahan, dan apa yang terjadi. Alamat IP dan judul insiden hanya ikut kalau admin mencentang **Sertakan alamat IP dan judul insiden** di saluran itu. Layanannya menyimpan pesan tersebut, dan semua orang di chat, channel, atau project itu bisa membacanya.

## Kejadian yang bisa dipilih

| Kejadian | Kapan dikirim |
|---|---|
| Blokir menunggu persetujuan | Ada permintaan blokir baru, dari orang, AI, atau playbook |
| ARES membuka insiden | Insiden otomatis baru. Insiden yang dibuat orang tidak dikirim |
| Playbook gagal | Sebuah langkah gagal atau terputus |
| Verifikasi blokir gagal | Blokir atau pembatalannya tidak lolos pemeriksaan |

## Memasang Telegram

**1. Buat bot**
1. Di Telegram, buka chat dengan [@BotFather](https://t.me/BotFather). Periksa ejaannya, karena ada tiruannya.
2. Kirim `/newbot`, lalu pilih nama dan username.
3. BotFather membalas dengan **token** seperti `123456789:AAE...`. Perlakukan seperti password: siapa pun yang memilikinya bisa mengendalikan bot itu.

**2. Mulai chat**

Buka bot baru Anda dan tekan **Start**. Bot tidak bisa menghubungi Anda lebih dulu. Untuk grup, tambahkan bot ke grup itu lalu kirim `/start` di sana.

**3. Cari ID chat**

Buka terminal dan jalankan ini. Tokennya diminta tanpa ditampilkan dan tidak tersimpan di riwayat terminal:

```bash
read -rsp "Token: " T; echo; curl -s "https://api.telegram.org/bot$T/getUpdates" | grep -o '"chat":{"id":-\?[0-9]*'; unset T
```

Angka setelah `"id":` adalah ID chat. ID grup diawali tanda minus. Kalau tidak ada yang muncul, kirim pesan lagi ke bot itu lalu ulangi.

**4. Tambahkan di ARES**
1. Sebagai admin, buka **Integrasi** → **Notifikasi keluar** → **Tambah saluran**.
2. Isi nama, token bot, dan ID chat, lalu pilih kejadiannya.
3. Klik **Simpan saluran**, lalu **Tes**. Pesannya seharusnya masuk dalam beberapa detik.

`ENCRYPTION_KEY` harus terisi di `.env`, karena ARES menyimpan token dalam bentuk terenkripsi.

## Memasang Slack

1. Buka [api.slack.com/apps](https://api.slack.com/apps), lalu pilih **Create New App** → **From scratch**. Isi nama dan pilih workspace Anda. Sebagian workspace memerlukan persetujuan administratornya.
2. Buka **Incoming Webhooks**, nyalakan, lalu pilih **Add New Webhook to Workspace**. Pilih channel tujuan pesannya.
3. Salin **URL webhook**, yang diawali `https://hooks.slack.com/services/`. Perlakukan seperti password: siapa pun yang memilikinya bisa menulis ke channel itu.
4. Di ARES: **Integrasi** → **Notifikasi keluar** → **Tambah saluran**, layanan **Slack**. Tempel URL-nya, pilih kejadiannya, klik **Simpan saluran**, lalu **Tes**.

Satu webhook selalu mengirim ke satu channel Slack. Untuk channel lain, buat webhook baru dan tambahkan sebagai saluran baru di ARES.

## Memasang Jira

ARES bekerja dengan Jira **Cloud** (`<nama>.atlassian.net`), bukan Jira yang dipasang di server sendiri. ARES membuat **satu tiket per insiden**. Kejadian berikutnya di insiden yang sama menjadi komentar di tiket itu, dan nomor tiketnya tampil di lini masa insiden.

1. Pilih project-nya dan catat **kodenya**, yaitu kode singkat di depan nomor tiket (`SOC` pada `SOC-12`).
2. Pakai akun yang bisa melihat project itu, membuat tiket, dan menambah komentar. Paling aman memakai akun terpisah yang hanya punya akses ke project itu, karena token bisa melakukan semua yang bisa dilakukan akunnya.
3. Dengan akun itu, buka [API tokens](https://id.atlassian.com/manage-profile/security/api-tokens), pilih **Create API token** (yang tanpa scope), lalu salin tokennya. Catat tanggal kedaluwarsanya: setelah itu ARES tidak bisa lagi membuat tiket.
4. Di ARES: **Integrasi** → **Notifikasi keluar** → **Tambah saluran**, layanan **Jira**. Isi situs, email akun, kode project, jenis tiket, dan token API, lalu klik **Simpan saluran**.
5. Klik **Tes**. ARES memeriksa login, project, dan jenis tiketnya **tanpa membuat tiket**.

Jenis tiket harus ditulis persis seperti yang tampil di Jira, sesuai bahasa situsnya, misalnya `Task`. Kalau jenis itu punya isian wajib selain ringkasan, ARES tidak bisa membuat tiketnya: pilih jenis lain atau jadikan isian itu opsional.

## Cara pengirimannya

- Pesan yang gagal dicoba sampai 5 kali dalam sekitar 30 menit. Kalau pengaturannya yang salah, pesan tidak dicoba lagi.
- Tiap saluran mengirim maksimal 20 pesan per jam, kecuali Anda mengubahnya. Setelah itu, satu pesan memberitahukan berapa yang ditahan.
- Pesan persetujuan dibatalkan kalau permintaannya sudah diputuskan. Pesan yang lebih lama dari 24 jam tidak dikirim.
- Kalau ARES mati di tengah pengiriman, pesan Telegram atau Slack bisa masuk dua kali. Tiket Jira tidak pernah dibuat dua kali: kalau Jira tidak menjawab, pesannya ditandai **Tidak pasti** dan Anda memeriksanya di Jira.
- Saluran yang bermasalah tidak pernah menghentikan insiden atau playbook. **Pesan terakhir** menampilkan nasib tiap pesan.

## Kalau tidak berfungsi

| Pesan | Penyebabnya |
|---|---|
| Telegram `HTTP 401` atau `404` | Token bot salah atau sudah dicabut |
| Telegram `HTTP 400` | ID chat salah, atau belum ada yang menekan **Start** |
| Telegram `HTTP 403` | Bot diblokir atau dikeluarkan dari grup |
| Slack `HTTP 403`, `404`, atau `410` | Webhook dihapus, pengiriman dibatasi, atau channel Slack-nya diarsipkan |
| Jira `HTTP 400` | Project atau jenis tiketnya salah, atau jenis itu punya isian wajib lain |
| Jira `HTTP 401` | Email atau token API salah, atau tokennya kedaluwarsa |
| Jira `HTTP 403` atau `404` | Situs atau project salah, atau akunnya tidak punya akses |
| *koneksi gagal* atau *tidak menjawab tepat waktu* | Backend ARES tidak bisa menjangkau layanannya: `api.telegram.org`, `hooks.slack.com`, atau situs Jira Anda |

**Dokumentasi resmi (berbahasa Inggris):** [Telegram Bot API](https://core.telegram.org/bots/api) · [Slack incoming webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) · [Jira REST API](https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/)
