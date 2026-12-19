# Berburu Persistence di Linux: Tempat Attacker Bersembunyi

## Kenapa Ini Penting

Setelah berhasil masuk, hal pertama yang dilakukan attacker yang serius adalah memastikan ia tidak kehilangan akses. Persistence adalah cara mempertahankan pijakan agar bertahan melewati reboot, logout, atau update. Bagi investigator dan threat hunter, memahami di mana saja attacker bisa menanam mekanisme persistence adalah peta wajib, karena di sinilah backdoor bersembunyi setelah serangan awal selesai.

Teknik ini selaras dengan taktik Persistence di MITRE ATT&CK (TA0003), dengan kategori umum boot/logon script, scheduled task, modifikasi service, manipulasi akun, dan eksekusi yang dipicu event. Tulisan ini memetakan mekanisme persistence Linux yang paling sering ditemui dan cara memburunya.

---

## Manipulasi Akun: Backdoor Paling Langsung

File yang mendefinisikan akun dan privilege adalah target pertama: `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`. Attacker bisa menambah user baru, mengganti password, atau menaikkan privilege dengan menyunting file ini.

Yang paling mencolok dan paling berbahaya: entri baru di `/etc/passwd` dengan **UID 0**. UID 0 berarti hak setara root, jadi user "biasa" dengan UID 0 adalah backdoor administrator yang menyamar. Dalam kasus nyata, perintah seperti `useradd -o -u 0 -g 0 john` menciptakan user `john` yang sebenarnya root. Opsi `-o` mengizinkan UID duplikat, `-u 0` menetapkannya ke 0.

Cara berburu: bandingkan `/etc/passwd` dengan baseline, cari UID 0 selain `root`, dan periksa timestamp file ini terhadap waktu serangan yang dicurigai.

---

## Scheduled Task: Cron

Cron adalah mekanisme persistence yang sangat sering dipakai karena memungkinkan eksekusi berulang otomatis. Tempat yang harus diperiksa:

- `/etc/crontab` dan direktori `/etc/cron.d/`, `/etc/cron.daily/`, `/etc/cron.hourly/`.
- Crontab per user di `/var/spool/cron/crontabs/`, dibaca dengan `crontab -l`.

Cron jahat sering menjalankan loader yang mengunduh payload secara berkala. Pola khasnya adalah baris cron yang memanggil `python3`, `curl`, atau `wget` untuk menghubungi server eksternal setiap menit. Periksa timestamp file crontab: file `/var/spool/cron/crontabs/root` yang baru dimodifikasi di sekitar waktu serangan adalah temuan kuat.

---

## Init dan Service: SysV, Systemd, rc.local

Mekanisme startup sistem adalah tempat klasik menanam persistence yang berjalan tiap boot:

- **Systemd** (init modern): unit file di `/lib/systemd/system/` atau `/etc/systemd/system/`, dikontrol dengan `systemctl`. Unit jahat bisa menyamar sebagai service sistem yang sah.
- **SysV Init / Upstart**: script di `/etc/init.d/` dengan symlink runlevel di `/etc/rc3.d/` dan sejenisnya. Upstart memakai `/etc/init/`.
- **`/etc/rc.local`**: script lawas yang dijalankan di akhir inisialisasi sistem. Sederhana tapi masih efektif dan sering terlupakan.

Untuk hunting sistematis, bayangkan peta yang berpusat pada init (systemd) lalu bercabang ke service, scheduler, daemon, akun, metode autentikasi, login shell, sampai area khusus seperti web server dan rootkit.

---

## Login dan Shell: authorized_keys, Profile, LD_PRELOAD

Mekanisme yang dipicu saat user login atau saat shell dijalankan:

- **SSH authorized_keys**: file `~/.ssh/authorized_keys` menentukan kunci publik yang boleh login tanpa password. Menyisipkan kunci attacker di sini memberi akses SSH permanen. Dalam kasus nyata, sebuah kunci dengan comment seperti `leo@leo-virtual-machine` yang muncul di `authorized_keys` user adalah bukti backdoor.
- **Shell profile**: perintah di `~/.bashrc`, `~/.bash_profile`, atau `~/.profile` dieksekusi setiap user login. Ini titik favorit penanaman loader.
- **LD_PRELOAD**: teknik lebih canggih yang menyuntikkan shared library jahat ke proses. Sebuah baris seperti `LD_PRELOAD=/usr/lib/sshd.so sshd &` di `.bashrc` memuat library backdoor ke proses sshd setiap kali shell dijalankan. Library `.so` itu sendiri bisa berupa payload Meterpreter native. Periksa pembuatan file `.so` di lokasi tak lazim (Sysmon Event 11 menangkap ini) dan baris `LD_PRELOAD` di file profile.

Mekanisme tambahan yang patut dicek: autostart directory desktop, tool manajemen service (`update-rc.d`, `chkconfig`), dan startup script sesi user (`~/.xprofile`).

---

## Alur Hunting yang Sistematis

Daripada mengecek acak, gunakan urutan yang menutup semua kategori MITRE:

1. **Akun**: cari UID 0 baru di `/etc/passwd`, user mencurigakan di `/etc/shadow`, perubahan `/etc/sudoers`.
2. **Scheduler**: periksa semua lokasi cron dan timestamp-nya.
3. **Service/init**: bandingkan unit systemd, init script, dan `rc.local` dengan baseline.
4. **Login/shell**: audit `authorized_keys` semua user, `.bashrc`/`.profile`, dan cari `LD_PRELOAD`.
5. **Korelasi waktu**: timestamp setiap temuan terhadap jendela serangan dari log dan audit.

Kekuatan hunting datang dari membandingkan dengan baseline dan mengaitkan timestamp, bukan dari mengandalkan satu indikator tunggal.

---

## Kesalahan Umum

**1. Hanya mengecek cron.** Cron memang sering, tapi persistence bisa di systemd unit, authorized_keys, profile, atau LD_PRELOAD. Tutup semua kategori.

**2. Mengabaikan UID 0 selain root.** User biasa dengan UID 0 adalah backdoor admin yang menyamar. Selalu scan `/etc/passwd` untuk ini.

**3. Tidak punya baseline.** Tanpa tahu kondisi normal, sulit membedakan service sah dari yang ditanam. Bandingkan dengan baseline sistem bersih.

**4. Melupakan LD_PRELOAD dan shared library.** Persistence canggih menyuntik `.so` ke proses sah seperti sshd. Cek file `.so` tak lazim dan baris `LD_PRELOAD`.

**5. Tidak mengaitkan timestamp.** File persistence yang dimodifikasi tepat di jendela serangan adalah bukti kuat. Selalu korelasikan waktu.

---

## Kartu Referensi Cepat

| Kategori | Lokasi yang diperiksa |
|----------|----------------------|
| Akun | `/etc/passwd` (UID 0!), `/etc/shadow`, `/etc/sudoers` |
| Cron | `/etc/crontab`, `/etc/cron.*`, `/var/spool/cron/crontabs/` |
| Systemd | `/lib/systemd/system/`, `/etc/systemd/system/` |
| SysV/Upstart | `/etc/init.d/`, `/etc/rc*.d/`, `/etc/init/` |
| Legacy | `/etc/rc.local` |
| SSH | `~/.ssh/authorized_keys` (semua user) |
| Shell | `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.xprofile` |
| Library injection | baris `LD_PRELOAD`, file `.so` tak lazim |

Pegangan akhir: persistence bersembunyi di banyak sudut, dari yang paling kasar (user UID 0) sampai yang halus (LD_PRELOAD). Buru secara sistematis lintas semua kategori, selalu bandingkan dengan baseline, dan kaitkan timestamp temuan dengan jendela serangan.

---

## Referensi

- [MITRE ATT&CK: Persistence (TA0003)](https://attack.mitre.org/tactics/TA0003/)
- [MITRE ATT&CK: Account Manipulation (T1098)](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK: Hijack Execution Flow - LD_PRELOAD (T1574.006)](https://attack.mitre.org/techniques/T1574/006/)
- [pe3zx/linux-persistence: kumpulan teknik persistence Linux](https://github.com/Karneades/malware-persistence)
- [SANS: Intrusion Discovery Cheat Sheet for Linux](https://www.sans.org/posters/)
