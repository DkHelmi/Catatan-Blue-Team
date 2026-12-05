# Forensik Systemd Journal: Menggali Bukti dengan journalctl

## Kenapa Ini Penting

Di mayoritas distribusi Linux modern, systemd adalah init pertama (PID 1) yang mengelola hampir segalanya: service, mount, timer, dan logging. Komponen logging-nya, systemd-journald, menyimpan event dalam format binary terindeks, bukan teks biasa seperti syslog. Ini punya konsekuensi praktis besar bagi investigator: kita tidak bisa sekadar `grep` file journal. Kita perlu `journalctl`, dan perlu tahu cara mengarahkannya ke koleksi journal offline hasil akuisisi, bukan ke journal mesin yang sedang kita pakai.

Banyak responder pemula tersesat di sini, menganalisis journal host analisis mereka sendiri alih-alih journal bukti, atau melewatkan field structured logging yang justru menjadi kekuatan utama journal. Tulisan ini membahas cara membaca journal secara forensik: mengarahkannya ke data eksternal, membatasi jendela waktu, memfilter per proses, dan memanfaatkan field tepercaya yang sulit dipalsukan.

---

## Kenapa Journal Berbeda dari Syslog

Journal menawarkan beberapa hal yang tidak dimiliki syslog teks:

- **Structured logging**: setiap entri membawa banyak field metadata, bukan hanya satu baris teks. Ini memungkinkan filter presisi per UID, per executable, per session.
- **Forward secure sealing**: mekanisme untuk mendeteksi apakah log diutak-atik.
- **Query efisien**: indeks binary membuat pencarian cepat meski data besar.
- **Fleksibilitas waktu**: bisa menampilkan timestamp dalam local time maupun UTC.

Komponen yang perlu diketahui:

| Komponen | Lokasi |
|----------|--------|
| Konfigurasi | `/etc/systemd/journald.conf` |
| Daemon | `systemd-journald` |
| Log lokal | `/var/log/journal/*`, `/run/log/journal/*` |
| Tool query | `journalctl` |

Satu hal yang harus dicek di awal: di `journald.conf`, apakah `Storage=persistent`? Jika tidak, journal mungkin hanya hidup di `/run` dan hilang saat reboot. Ini menentukan seberapa jauh ke belakang bukti bisa ditelusuri.

---

## Mengarahkan journalctl ke Journal Offline

Ini perintah paling penting dalam konteks forensik. Saat menganalisis koleksi dari mesin korban, journal-nya ada di sebuah folder hasil akuisisi, bukan di `/var/log/journal` host kita. Gunakan `-D`:

```
journalctl --utc -D /path/ke/var/log/journal/<machine-id>
```

`-D` menunjuk folder journal eksternal, dan `--utc` memaksa output dalam UTC supaya konsisten dengan sumber bukti lain saat membangun timeline. Salah mengarahkan ini berarti kita menganalisis mesin yang salah.

Untuk melihat boot session yang tercatat:

```
journalctl --list-boots
journalctl -b -1
```

`-b` menampilkan log boot sekarang, `-b -1` boot sebelumnya. Berguna untuk memisahkan aktivitas per sesi boot.

---

## Membatasi Jendela Waktu dan Memfilter

Investigasi biasanya berpusat pada satu rentang waktu yang diketahui dari alert. Batasi dengan `--since` dan `--until`:

```
journalctl --utc --since "2023-10-15 18:00:00" --until "2023-10-15 19:00:00" -D /path/journal/<id>
```

Filter ini bisa digabung dengan filter lain dalam satu perintah:

```
journalctl --utc --since "2023-10-15 18:00:00" --until "2023-10-15 19:00:00" -D /path/journal/<id> -u httpd.service _PID=27804
```

Beberapa filter yang paling sering dipakai:

- `-u <unit>`: per service, misalnya `-u sshd.service`.
- `_PID=<pid>`: per process id tertentu.
- `/usr/bin/bash`: memberi path executable memfilter event dari binari itu.
- `-p <prioritas>`: per severity. Skala numeriknya 0 emerg, 1 alert, 2 crit, 3 err, 4 warning, 5 notice, 6 info, 7 debug. Misalnya `-p err` hanya menampilkan error ke atas.

Untuk output yang bisa diproses tool lain atau memperlihatkan seluruh field internal:

```
journalctl -o json-pretty
```

Format `-o` mendukung banyak mode: `cat`, `short`, `short-iso`, `verbose`, `export`, `json`, `json-pretty`. Untuk analisis terprogram, JSON adalah pilihan utama.

---

## Field Tepercaya: Senjata Utama Structured Logging

Inilah yang membuat journal lebih kuat dari log teks. Sebagian field ditambahkan oleh journald sendiri, bukan oleh proses yang menulis log, sehingga lebih sulit dipalsukan oleh attacker. Daftar field lengkap bisa dilihat dengan `man systemd.journal-fields`.

Field tepercaya yang berharga secara forensik:

| Field | Arti |
|-------|------|
| `_PID`, `_UID`, `_GID` | Identitas proses dan pemiliknya |
| `_COMM`, `_EXE`, `_CMDLINE` | Nama, path, dan command line proses |
| `_CAP_EFFECTIVE` | Capability yang dimiliki proses |
| `_AUDIT_SESSION`, `_AUDIT_LOGINUID` | Korelasi dengan sesi audit dan user login asli |
| `_SYSTEMD_UNIT` | Unit systemd asal |
| `_SELINUX_CONTEXT` | Konteks SELinux |

Saat menampilkan `json-pretty`, muncul juga field internal untuk korelasi: `__REALTIME_TIMESTAMP`, `_BOOT_ID`, `_MACHINE_ID`, dan `_SYSTEMD_INVOCATION_ID`. Field `_AUDIT_LOGINUID` khususnya berguna untuk melacak siapa user asli di balik sebuah proses meski ia sudah berpindah ke akun lain.

---

## Mengekspor Journal untuk Analisis Lain

Journal bisa diekspor agar dianalisis di lingkungan terpisah:

```
journalctl -o export > journal.export
```

File ini bisa diimpor di tempat lain untuk dianalisis tanpa menyentuh sumber. Dalam investigasi nyata, journal sering di-parse ke JSON terlebih dahulu lalu dikorelasikan dengan audit log dan Sysmon pada satu sumbu waktu.

Satu peringatan forensik penting: **jangan pernah menjalankan `journalctl --vacuum-time` pada bukti**. Perintah itu menghapus entri lama dan akan menghancurkan justru data yang sedang kita cari.

---

## Kesalahan Umum

**1. Menganalisis journal yang salah.** Tanpa `-D`, journalctl membaca journal host analisis kita sendiri, bukan bukti. Selalu arahkan ke folder koleksi.

**2. Lupa `--utc`.** Mencampur local time dan UTC saat menyusun timeline membuat urutan kejadian kacau. Standarkan ke UTC.

**3. Menjalankan vacuum di bukti.** `--vacuum-time` atau `--vacuum-size` menghapus entri lama secara permanen. Tidak pernah dilakukan pada data forensik.

**4. Mengabaikan Storage=persistent.** Jika journal tidak persisten, data lama mungkin tidak pernah ada di disk. Cek `journald.conf` sebelum menyimpulkan tidak ada bukti.

**5. Hanya membaca pesan, bukan field.** Kekuatan journal ada di field tepercaya seperti `_AUDIT_LOGINUID` dan `_CMDLINE`. Pakai `-o json-pretty` untuk melihatnya.

---

## Kartu Referensi Cepat

| Tujuan | Perintah |
|--------|----------|
| Baca journal offline | `journalctl --utc -D /path/journal/<id>` |
| Daftar boot | `journalctl --list-boots` |
| Boot sebelumnya | `journalctl -b -1` |
| Batasi waktu | `--since "YYYY-MM-DD HH:MM:SS" --until "..."` |
| Per service | `-u sshd.service` |
| Per PID | `_PID=1234` |
| Per binari | `journalctl /usr/bin/bash` |
| Error ke atas | `-p err` |
| Output JSON | `-o json-pretty` |
| Ekspor | `journalctl -o export > journal.export` |

Pegangan akhir: journal adalah log yang kaya konteks, tapi hanya berguna kalau dibaca dengan benar. Arahkan ke bukti dengan `-D`, kunci waktu ke `--utc`, batasi jendela dengan `--since/--until`, dan gali field tepercaya untuk menjawab siapa melakukan apa.

---

## Referensi

- [journalctl(1) man page](https://man7.org/linux/man-pages/man1/journalctl.1.html)
- [systemd.journal-fields(7): daftar field journal](https://man7.org/linux/man-pages/man7/systemd.journal-fields.7.html)
- [journald.conf(5)](https://man7.org/linux/man-pages/man5/journald.conf.5.html)
- [The systemd Journal (Lennart Poettering)](http://0pointer.de/blog/projects/journalctl.html)
- [SANS: Linux DFIR resources](https://www.sans.org/posters/?focus-area=digital-forensics)
