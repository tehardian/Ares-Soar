# Insiden dan playbook otomatis

[English](automation.md) · **Bahasa Indonesia**

ARES bisa mengubah alert Wazuh yang serius menjadi insiden, menjalankan playbook di insiden itu, lalu memberi tahu Anda saat butuh keputusan. Semuanya berjalan tanpa ada yang memantau layar. **ARES tidak pernah menyetujui blokir sendiri.**

```mermaid
flowchart LR
    A[Alert Wazuh] --> B[ARES membuka<br/>insiden]
    B -- satu menit kemudian --> C[Playbook Anda berjalan]
    C -- langkah blokir --> D[Menunggu persetujuan]
    D --> E[Notifikasi]
    E --> F[Admin memutuskan di ARES]
```

Tiap bagian bersifat opsional. Insiden otomatis bisa dipakai tanpa playbook, dan playbook bisa dipakai tanpa notifikasi.

## Sebelum mulai

1. **Wazuh** sudah mengirim alert ke ARES: [panduan Wazuh](wazuh.md) (berbahasa Inggris).
2. Untuk playbook otomatis: ada playbook yang aktif di halaman **Playbook**. Coba dulu secara manual di sebuah insiden.
3. Kalau playbook-nya punya langkah blokir: alamat yang boleh diblokir sudah ada di **Daftar izin target** di **Pusat Respons**. Kalau belum, playbook berhenti di langkah itu.
4. Kalau playbook-nya memeriksa IP atau bertanya ke AI: provider atau modelnya sudah diatur.

## Menyalakan

Hanya admin yang bisa mengubah pengaturan ini. Analis bisa melihatnya.

1. Buka **Integrasi** → **Insiden otomatis**.
2. Pilih pengaturannya:

   | Pengaturan | Nilai awal | Artinya |
   |---|---|---|
   | Keparahan minimum | tinggi | Alert di bawahnya hanya tampil di Pemantauan Langsung |
   | Gabungkan alert dalam | 60 menit | Alert yang jaraknya lebih dekat dari ini masuk ke insiden yang sama |
   | Maksimal insiden baru per jam | 20 | Mencegah insiden membanjir |

3. Baca baris di bawahnya: berapa insiden yang akan muncul dari alert 24 jam terakhir. Kalau terlalu banyak, naikkan keparahannya.
4. Opsional: pilih **playbook** dan maksimal playbook otomatis per hari (30). Kartunya menampilkan langkah playbook itu dan layanan mana yang akan menerima data tanpa ada yang mengklik.
5. Klik **Simpan dan nyalakan**, atau **Simpan** kalau sudah aktif. Tunggu tulisan **Tersimpan.** Selama masih tertulis *Belum disimpan*, belum ada yang berubah.

Hanya alert yang masuk setelah itu yang dipakai.

## Yang dilakukan ARES pada sebuah alert

- **Host dan IP sumbernya sama** dengan insiden yang masih terbuka: alert masuk ke insiden itu. Kalau tidak ada IP sumber, yang harus sama adalah host dan rule Wazuh-nya.
- **Lebih parah** dari insiden yang dimasukinya: keparahan insiden dinaikkan, tidak pernah diturunkan.
- **Insiden ditandai false positive atau tidak berbahaya, tetapi masih terbuka:** alert berikutnya masuk diam-diam. Alert yang lebih parah membuka insiden baru.
- **Insiden sudah selesai atau ditutup:** alert baru membuka insiden baru yang menyebut insiden sebelumnya.

## Yang dilakukan playbook otomatis

- Mulai **satu menit** setelah insiden terbuka, supaya alert susulan ikut terbaca. Maksimal satu kali per insiden.
- Hanya berjalan di insiden yang dibuka ARES, bukan yang dibuat orang.
- Kalau langkah blokirnya memakai IP pilihan, yang dipakai adalah IP sumber dari alert yang membuka insiden. Kalau AI yang memilih, AI hanya bisa mengusulkan alamat yang ada di insiden itu.
- **Persetujuan:** yang meminta adalah ARES, jadi admin mana pun boleh menyetujui, termasuk yang memilih playbook-nya. Log audit mencatat kejadian seperti itu. Kalau harus selalu melibatkan dua orang, mintalah admin kedua yang menyetujui.
- Blokirnya sendiri masih **simulasi**.

## Mencoba dengan aman

1. Izinkan alamat sumber pengujian Anda di **Pusat Respons**. Pakai mesin milik sendiri.
2. Dari mesin itu, gagalkan login SSH beberapa kali ke host yang dipantau, sampai Wazuh melaporkan brute force.
3. Dalam hitungan detik muncul insiden dengan **ARES** sebagai pembuatnya. Sekitar satu menit kemudian playbook-nya muncul di **Eksekusi Workflow**.
4. Saat statusnya *menunggu persetujuan*, putuskan di **Pusat Respons**.
5. Periksa lini masa insiden dan **Log Audit**.

Alamat privat, lab, dan alamat khusus dokumentasi tidak pernah dikirim ke provider intelijen ancaman. Dengan alamat seperti itu, langkah periksa IP selesai tanpa hasil.

## Kalau tidak berjalan

| Yang terlihat | Penyebabnya |
|---|---|
| Tidak ada insiden | Insiden otomatis mati, alert di bawah keparahan minimum, alert masuk ke insiden yang sudah ada, atau batas per jam tercapai (ditandai di Pemantauan Langsung) |
| Ada insiden, tetapi playbook tidak jalan | Belum ada playbook yang tersimpan, atau insidennya belum satu menit. Selain itu, alasannya ada di lini masa, misalnya batas harian tercapai |
| Playbook *berhenti* | Tidak ada yang bisa diblokir: tidak ada IP sumber, IP tidak ada di daftar izin, sudah diblokir, atau AI tidak mengusulkan apa pun |
| Playbook *gagal* | Salah satu langkahnya tidak berhasil, sering karena layanannya belum diatur. Playbook otomatis tidak diulang sendiri: perbaiki penyebabnya, lalu jalankan secara manual |
| Tidak ada notifikasi | Lihat [panduan notifikasi](../integrations/notifications.id.md) |

## Mematikan

- **Semuanya:** klik **Matikan** di kartunya. Insiden baru langsung berhenti dan playbook yang sudah dijadwalkan dilewati. Playbook yang sedang berjalan tetap lanjut; batalkan dari insidennya kalau perlu.
- **Hanya playbook-nya:** pilih *Tidak ada: playbook dimulai orang*, lalu klik **Simpan**.

Insiden dan permintaan yang sudah ada tidak dihapus.
