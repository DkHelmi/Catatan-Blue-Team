# Auditd: Audit Syscall Linux untuk Deteksi dan Forensik

## Kenapa Ini Penting

Logging biasa di Linux mencatat apa yang aplikasi pilih untuk dilaporkan. Auditd bekerja satu lapis lebih dalam: ia menangkap event di level kernel, termasuk akses file, pembuatan proses, dan pemakaian system call yang lolos dari semua mekanisme logging lain. Inilah yang membuatnya tak tergantikan dalam forensik. Ketika attacker menyunting `/etc/sudoers`, menambah user UID 0, atau menjalankan `execve` untuk reverse shell, auditd bisa merekam aksi itu lengkap dengan siapa pelakunya dan dari proses induk mana, bahkan ketika tidak ada log aplikasi yang menyebutkannya.

Tapi auditd hanya berguna jika rule-nya benar dan investigator tahu cara menggali log-nya. Tulisan ini membahas cara kerja auditd, rule yang layak dipasang untuk deteksi, serta cara membongkar log dengan `ausearch` dan `aureport`.

---

## Cara Kerja dan Komponen

Auditd berjalan sebagai service yang berbicara dengan subsystem audit di kernel lewat netlink socket. Ia menerapkan rule, lalu menulis record terstruktur ke `/var/log/audit/audit.log`. Bila log penuh, auditd bahkan bisa dikonfigurasi untuk mengambil aksi drastis seperti menghentikan sistem demi memastikan tidak ada event yang hilang.

| Komponen | Lokasi / Tool |
|----------|---------------|
| Rule | `/etc/audit/audit.rules`, `/etc/audit/rules.d/*.rules` |
| Konfigurasi | `/etc/audit/auditd.conf` |
| Daemon | `/usr/sbin/auditd` |
| Log | `/var/log/audit/audit.log` |
| Atur rule | `auditctl`, `augenrules` (compile rules.d jadi audit.rules) |
| Pencarian | `aureport`, `ausearch` |

Setup ringkas: install (`apt install auditd` atau `yum install audit`), aktifkan (`systemctl enable --now auditd`), taruh rule di `/etc/audit/rules.d/`, lalu muat dengan `augenrules --load`. Dalam forensik, periksa `auditd.conf`, terutama `max_log_file`, untuk memahami kebijakan retensi dan sejauh mana ke belakang bukti masih ada.

---

## Tiga Jenis Rule

Auditd punya tiga kategori rule yang perlu dibedakan:

**1. Control rule** mengatur sistem audit secara keseluruhan: `-b` (jumlah buffer), `-f` (aksi saat error kritis), `-e` (enable/disable atau kunci konfigurasi), `-r` (rate), `-D` (hapus semua rule).

**2. File system rule (watch)** mengaudit akses ke file atau direktori. Permission yang dipantau: `r` baca, `w` tulis, `x` eksekusi, `a` perubahan atribut.

**3. Syscall rule** mengaudit pemakaian system call. Parameter kuncinya `-a` (action dan filter, action `always` atau `never`, filter `task`/`exit`/`user`/`exclude`), `-S` (nama syscall), dan `-F exe=path` (filter per executable).

Setiap rule sebaiknya diberi key dengan `-k` agar mudah dicari nanti.

---

## Rule yang Layak Dipasang untuk Deteksi

Beberapa file dan binari adalah target favorit attacker. Memantaunya memberi sinyal dini. Untuk perubahan akun dan privilege:

```
w /etc/passwd -p wa -k etcpasswd
w /etc/group -p wa -k etcgroup
w /etc/sudoers -p wa -k actions
w /usr/sbin/useradd -p x -k user_modification
w /usr/sbin/usermod -p x -k user_modification
```

Lima baris ini akan menangkap penambahan user, perubahan grup, penyuntingan sudoers, dan pemanggilan tool manajemen user, yang semuanya merupakan langkah klasik privilege escalation dan persistence.

Untuk memantau aktivitas jaringan di level syscall:

```
auditctl -a always,exit -F arch=b64 -S socket -k network_mod
```

Rule ini mencatat setiap pembuatan socket, berguna untuk mendeteksi koneksi keluar yang tidak biasa seperti reverse shell atau channel C2.

---

## Membongkar Log: aureport dan ausearch

Dua tool ini adalah pintu utama analisis. **`aureport`** membuat laporan ringkas dari audit log: hitungan event, aktivitas autentikasi, modifikasi akun. Default-nya membaca semua `audit.log` di `/var/log/audit/`, atau file tertentu dengan `-if`. Opsi laporan: `-a` autentikasi, `-f` file, `-u` user, `-m` modifikasi akun, `--login` laporan login. Filter waktu dengan `-ts`/`-te`, dan `-i` untuk menerjemahkan data mentah jadi mudah dibaca.

```
aureport --input /path/audit.log --login
aureport -if audit_full.log -m
```

**`ausearch`** mencari event spesifik. Opsi yang sering dipakai: `-m` per tipe pesan, `--syscall` per syscall, `-f` per file, `-i` interpretasi, `--start`/`-te` jendela waktu. Beberapa filter dalam satu perintah berarti AND antar tipe field dan OR antar instance field yang sama.

```
ausearch -if audit.log -m ADD_USER -m DEL_USER -m USER_CHAUTHTOK -i
ausearch --syscall EXECVE -if audit_full.log -i --start 10/15/2023 '18:00:00' -te 10/15/2023 '18:50:00'
ausearch -f /etc/sudoers -if audit_full.log -i
```

Perintah pertama mencari event manajemen user. Yang kedua melacak semua `execve` dalam jendela waktu serangan, cara ampuh menemukan rantai eksekusi sampai ke `bash -i`. Yang ketiga mencari semua akses ke `/etc/sudoers`.

Struktur record audit berbasis teks tapi terstruktur, dengan field seperti `type=`, `msg=audit(timestamp:event_id):`, lalu pasangan key value (`pid=`, `uid=`, `auid=`, `exe=`, `key=`). Field `auid` (audit login uid) sangat penting karena merekam user login asli meski proses sudah berpindah identitas.

---

## Melindungi Log Audit dari Attacker

Attacker dengan root akan berusaha menghapus jejak. Salah satu pertahanan adalah membuat audit log immutable:

```
chattr +i /var/log/audit/audit.log
```

Setelah itu file tidak bisa diubah atau dihapus tanpa lebih dulu melepas atribut immutable, yang sendirinya merupakan aksi yang tercatat. Cek status sistem audit dengan `auditctl -s`. Dalam analisis, selalu korelasikan auditd dengan journal dan syslog untuk gambaran utuh, karena masing-masing menangkap sudut berbeda dari peristiwa yang sama.

---

## Kesalahan Umum

**1. Mengandalkan auditd tanpa rule yang tepat.** Auditd tanpa rule yang relevan tidak mencatat apa-apa yang berguna. Pasang watch untuk file dan binari sensitif.

**2. Mengabaikan field `auid`.** `uid` bisa berubah saat proses berpindah akun, tapi `auid` mempertahankan identitas login asli. Inilah kunci atribusi.

**3. Lupa menggabungkan audit.log dan arsipnya.** Event serangan bisa terpotong antara `audit.log` dan `audit.log.1`. Gabungkan jadi satu file penuh sebelum analisis.

**4. Tidak melindungi log.** Tanpa immutable flag atau forwarding, attacker root bisa menghapus jejak audit. 

**5. Menganalisis auditd terpisah dari sumber lain.** Auditd unggul di level syscall, Sysmon unggul di proses dan jaringan. Korelasikan keduanya.

---

## Kartu Referensi Cepat

| Tujuan | Perintah / Rule |
|--------|-----------------|
| Watch file kritis | `w /etc/sudoers -p wa -k actions` |
| Watch eksekusi binari | `w /usr/sbin/useradd -p x -k user_modification` |
| Audit syscall socket | `auditctl -a always,exit -F arch=b64 -S socket -k network_mod` |
| Muat rule | `augenrules --load` |
| Laporan login | `aureport -if audit.log --login` |
| Laporan modifikasi akun | `aureport -if audit_full.log -m` |
| Cari event user | `ausearch -m ADD_USER -m USER_CHAUTHTOK -i` |
| Lacak execve dalam waktu | `ausearch --syscall EXECVE --start <date> 'HH:MM:SS' -i` |
| Cari akses file | `ausearch -f /etc/sudoers -i` |
| Status audit | `auditctl -s` |
| Kunci log | `chattr +i /var/log/audit/audit.log` |

Pegangan akhir: auditd adalah mata di level kernel. Pasang rule untuk file dan binari yang menjadi target privesc dan persistence, lacak rantai `execve` saat investigasi, percayai `auid` untuk atribusi, dan lindungi log-nya dari penghapusan.

---

## Referensi

- [Linux Audit (auditd) documentation - Red Hat](https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/8/html/security_hardening/auditing-the-system_security-hardening)
- [auditctl(8) man page](https://man7.org/linux/man-pages/man8/auditctl.8.html)
- [ausearch(8) dan aureport(8) man pages](https://man7.org/linux/man-pages/man8/ausearch.8.html)
- [Neo23x0/auditd: ruleset audit yang banyak dipakai](https://github.com/Neo23x0/auditd)
- [MITRE ATT&CK: Linux detection data sources](https://attack.mitre.org/)
