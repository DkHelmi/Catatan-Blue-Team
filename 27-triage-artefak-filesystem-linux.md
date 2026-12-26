# Triage Cepat dan Artefak Filesystem Linux: MACB, /var/log, dan find

## Kenapa Ini Penting

Tidak setiap insiden memberi waktu untuk imaging disk penuh berjam-jam, dan tidak setiap mesin perlu diperlakukan begitu. Sering kali yang dibutuhkan adalah triage cepat: tahu persis di mana artefak bernilai tinggi berada, menariknya secara terarah, dan langsung membangun gambaran apa yang terjadi. Untuk itu seorang investigator harus hafal peta filesystem Linux dan menguasai cara membaca timestamp file.

Tulisan ini membahas struktur filesystem Linux dari sudut forensik, konsep MACB times yang menjadi tulang punggung timeline, jebakan timestomping, dan teknik `find` berbasis waktu yang menjadi senjata utama triage cepat.

---

## Peta Filesystem dari Sudut Forensik

Ubuntu dan kebanyakan distro mengikuti Filesystem Hierarchy Standard (FHS). Mengenali nilai forensik tiap direktori membuat investigasi efisien:

**`/etc/`** adalah pusat konfigurasi plaintext, padat artefak: akun (`/etc/passwd`, `/etc/shadow`, `/etc/group`), identitas dan jaringan (`/etc/hostname`, `/etc/hosts`, `/etc/resolv.conf`, aturan firewall), layanan dan penjadwalan (`/etc/cron.d/`, `/etc/sudoers`), keamanan (`/etc/ssh/sshd_config`, `/etc/pam.d/`), dan logging (`/etc/rsyslog.conf`, `/etc/logrotate.conf`).

**`/home/` dan `/root/`** adalah harta karun jejak manusia: dokumen dan unduhan, artefak browser (`~/.mozilla/`, `~/.config/google-chrome/`), direktori tersembunyi (`~/.ssh`, `~/.gnupg`), history shell (`~/.bash_history`), dan file terakhir dipakai (`~/.local/share/recently-used.xbel`). Birth time folder home bisa menandakan kapan akun dibuat.

**`/var/`** berisi data yang berubah dan persisten lintas reboot: log sistem (`/var/log/`), log paket (`/var/log/dpkg.log`), sesi login (`/var/run/utmp` untuk sesi aktif, `/var/log/wtmp` untuk riwayat login), cron user (`/var/spool/cron/crontabs/`), dan log web server.

**`/usr/`** memuat data statis read only. File di sini yang tidak berasal dari paket terinstall patut dicurigai karena ditaruh di luar jalur instalasi normal, salah satu cara menemukan binari yang ditanam attacker.

Direktori yang tampak kosong di forensic image karena di-mount sebagai tmpfs atau pseudo filesystem: `/tmp/` (di sebagian distro), `/run/`, `/dev/`, `/sys/`, `/proc/`, `/media/`. Walau kosong, referensi ke `/media/` di log bisa mengungkap perangkat eksternal yang pernah dipasang.

---

## MACB Times: Tulang Punggung Timeline

Setiap file menyimpan timestamp di inode-nya, dikenal sebagai MACB:

| Timestamp | Arti |
|-----------|------|
| **M** (mtime) | Modify, waktu isi file terakhir diubah |
| **A** (atime) | Access, waktu file terakhir diakses |
| **C** (ctime) | Change, waktu metadata (permission, ownership) berubah |
| **B** (btime) | Birth, waktu file dibuat (tersedia di ext4) |

Memahami beda keempatnya penting. Misalnya, ctime yang berubah tanpa mtime berubah menandakan permission atau ownership disentuh, bukan isi, ciri khas attacker yang mengubah hak akses file. btime yang baru pada sebuah binari di lokasi sistem mengindikasikan file itu memang ditanam, bukan bawaan.

---

## Timestomping: Saat Timestamp Berbohong

Attacker yang paham forensik akan mencoba mengaburkan jejak dengan timestomping, yaitu memanipulasi MACB agar file jahat tampak lama dan menyatu dengan file sistem. Ini teknik anti forensik yang harus selalu diwaspadai.

Beberapa cara mendeteksinya: ctime yang tidak konsisten dengan mtime (timestomping dengan `touch` mengubah mtime/atime tapi ctime tetap tercatat saat operasi terjadi), timestamp yang lebih tua dari btime, atau timestamp yang anehnya bulat. Karena itu jangan pernah mempercayai satu timestamp secara mutlak. Korelasikan dengan sumber lain seperti journal, audit log, dan jurnal perubahan filesystem yang lebih sulit dipalsukan.

---

## find Berbasis Waktu: Senjata Triage Cepat

Ketika kita tahu kira-kira kapan serangan terjadi (dari alert atau log), `find` dengan filter waktu langsung mempersempit ke file yang relevan. Ini salah satu perintah paling produktif dalam triage:

```
find /path/koleksi -type f -newermt '2023-10-15 18:00:00'
```

Perintah ini mendaftar semua file biasa yang dimodifikasi setelah waktu tertentu. Dalam kasus nyata, teknik ini langsung memunculkan rangkaian temuan kunci: `/etc/sudoers` yang disisipi baris NOPASSWD, `apt/history.log` yang mencatat instalasi `openssh-server`, dan `authorized_keys` yang disisipi kunci attacker, semuanya dalam jendela serangan.

Untuk membatasi rentang (antara dua waktu), gabungkan dengan `! -newermt`:

```
find /path -type f -newermt '2023-10-15 18:00:00' ! -newermt '2023-10-15 19:00:00'
```

---

## Artefak Login dan Sesi

Riwayat siapa login kapan tersimpan di file biner yang dibaca dengan tool khusus:

- **`/var/run/utmp`**: sesi yang sedang aktif.
- **`/var/log/wtmp`**: riwayat login dan logout, dibaca dengan `last`.
- **`/var/log/btmp`**: percobaan login gagal, dibaca dengan `lastb`.

```
last -f /path/wtmp
```

Dalam investigasi, ini memberi bukti definitif login attacker. Misalnya entri `john pts/0 192.168.152.180 ... 18:34 - 18:37` mengonfirmasi sesi SSH attacker lengkap dengan IP sumber dan durasi.

---

## Urutan Triage yang Efektif

Susun triage cepat dengan urutan yang menghasilkan gambaran tercepat:

1. **Tentukan jendela waktu** dari alert atau log awal.
2. **`find -newermt`** untuk mendaftar semua file yang berubah di jendela itu.
3. **Periksa artefak akun dan persistence** (`/etc/passwd`, sudoers, authorized_keys, cron).
4. **Baca riwayat login** dengan `last` dan `lastb` pada wtmp/btmp.
5. **Ambil bash history** dan log aplikasi yang relevan.
6. **Korelasikan** semua timestamp pada satu sumbu waktu UTC.

Tujuannya bukan kelengkapan absolut seperti imaging penuh, melainkan kecepatan menuju narasi serangan yang cukup untuk mengambil keputusan respons.

---

## Kesalahan Umum

**1. Mempercayai satu timestamp secara mutlak.** Timestomping membuat MACB bisa berbohong. Korelasikan dengan journal, audit, dan jurnal filesystem.

**2. Mengabaikan beda M, A, C, B.** ctime tanpa mtime menandakan perubahan permission. btime baru menandakan file ditanam. Tiap timestamp bercerita beda.

**3. Tidak memakai filter waktu `find`.** Menyisir manual ribuan file boros waktu. `find -newermt` langsung mempersempit ke jendela serangan.

**4. Melupakan wtmp/btmp.** Riwayat login dan percobaan gagal ada di sini, bukti definitif akses attacker.

**5. Mencurigai binari hanya dari nama.** File di `/usr/` yang bukan dari paket terinstall lebih mencurigakan daripada nama yang aneh. Bandingkan dengan database paket.

---

## Kartu Referensi Cepat

| Tujuan | Perintah / Lokasi |
|--------|-------------------|
| File berubah sejak waktu X | `find <dir> -type f -newermt 'YYYY-MM-DD HH:MM:SS'` |
| File dalam rentang waktu | `find <dir> -newermt 'start' ! -newermt 'end'` |
| Riwayat login | `last -f /var/log/wtmp` |
| Login gagal | `lastb -f /var/log/btmp` |
| Sesi aktif | `/var/run/utmp` |
| Akun & privilege | `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` |
| Persistence | `~/.ssh/authorized_keys`, `/var/spool/cron/crontabs/` |
| History shell | `~/.bash_history` |
| Instalasi paket | `/var/log/dpkg.log`, `apt/history.log` |

MACB: **M**odify (isi), **A**ccess, **C**hange (metadata), **B**irth (pembuatan). Pegangan akhir: triage cepat adalah soal tahu di mana harus melihat dan membaca waktu dengan benar. Pakai `find -newermt` untuk mempersempit, baca MACB dengan kritis karena bisa dipalsukan, dan kunci semua temuan ke satu timeline.

---

## Referensi

- [Filesystem Hierarchy Standard (FHS)](https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html)
- [find(1) man page](https://man7.org/linux/man-pages/man1/find.1.html)
- [last(1) / lastb: membaca wtmp dan btmp](https://man7.org/linux/man-pages/man1/last.1.html)
- [Linux file timestamps dan ext4 birth time](https://man7.org/linux/man-pages/man1/stat.1.html)
- [ForensicArtifacts: repo artefak forensik](https://github.com/ForensicArtifacts/artifacts)
