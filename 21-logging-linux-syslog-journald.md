# Mekanisme Logging Linux untuk Forensik: Syslog, Journald, dan dmesg

## Kenapa Ini Penting

Ketika sebuah server Linux dicurigai diretas, pertanyaan pertama seorang responder selalu sama: apa yang sebenarnya terjadi, dan kapan. Jawabannya hampir selalu tersebar di log. Tapi Linux tidak punya satu tempat tunggal untuk semua log seperti yang kadang diharapkan orang. Ada beberapa mekanisme logging yang berjalan berdampingan, masing-masing dengan format, lokasi, dan keunggulan berbeda.

Investigator yang tidak paham peta ini akan kehilangan bukti tanpa sadar: melewatkan arsip log yang sudah dirotasi, mengabaikan kernel ring buffer yang merekam perangkat USB yang dicolok, atau berasumsi `auth.log` adalah satu-satunya sumber padahal jejak penting ada di journal binary. Tulisan ini memetakan tiga mekanisme logging utama di Linux, di mana buktinya disimpan, dan jebakan yang sering membuat bukti terlewat.

---

## Syslog: Sistem Logging Tradisional

Syslog adalah fondasi logging Unix klasik. Idenya memisahkan software yang menghasilkan pesan (aplikasi, service, kernel) dari sistem yang menyimpan atau meneruskannya. Implementasinya berupa daemon seperti `rsyslogd`, `syslogd`, atau `syslog-ng`.

Aplikasi mengirim pesan ke daemon lewat tiga jalur: socket lokal `/dev/log`, perintah `logger`, atau protokol jaringan (UDP/TCP port 514). Setiap pesan punya struktur yang berguna secara forensik: kode prioritas yang menggabungkan **facility** (sumber pesan, misalnya `kern`, `auth`, `cron`) dengan **severity** (tingkat keparahan, dari `emerg` paling kritis sampai `debug`), lalu header berisi timestamp dan hostname, dan terakhir isi pesan.

Komponen yang perlu diketahui investigator:

| Komponen | Lokasi |
|----------|--------|
| Konfigurasi | `/etc/rsyslog.conf`, `/etc/rsyslog.d/`, `/etc/syslog-ng/` |
| Daemon | `/usr/sbin/rsyslogd` (dijalankan systemd) |
| Log lokal | `/var/log/*` (dipisah per facility dan severity) |
| Forwarding jaringan | UDP port 514, dikonfigurasi dengan sintaks `@host` |

Log yang paling sering dibuka saat investigasi ada di `/var/log/`:

- `auth.log` (Debian/Ubuntu) atau `secure` (RHEL): autentikasi, sudo, SSH.
- `syslog` atau `messages`: event sistem umum (cron, service, daemon).
- `kern.log`: pesan kernel.
- `dpkg.log` atau `yum.log`: instalasi paket, sering mengungkap tool yang ditanam attacker.

Dua perintah paling dasar tapi paling sering dipakai:

```
tail -n 10 /var/log/syslog
grep "Failed password" /var/log/auth.log
```

Yang pertama menampilkan event terbaru, yang kedua langsung menyaring percobaan brute force SSH. Pola `Failed password` yang berulang dari satu IP adalah salah satu indikator serangan paling klasik yang bisa ditemukan dalam hitungan detik.

---

## Kernel Ring Buffer (dmesg)

Kernel punya buffer melingkar sendiri yang mencatat pesan low level: deteksi hardware, isu driver, dan yang paling menarik secara forensik, perangkat yang dicolok. Diakses dengan `dmesg` atau lewat file `/var/log/dmesg`.

```
dmesg | tail -n 5
```

Perintah ini sering menampilkan perangkat USB yang baru dimasukkan, lengkap dengan vendor dan nomor serial. Dalam kasus pencurian data lewat flashdisk atau insider threat, ini bisa menjadi bukti kunci bahwa media eksternal pernah terhubung, bahkan ketika tidak ada artefak lain yang menyebutkannya.

---

## Application Log dan Forwarding Terpusat

Selain log sistem, banyak aplikasi menulis log sendiri yang sering jadi titik masuk serangan:

- Web server: `/var/log/apache2/access.log`, `/var/log/nginx/access.log`.
- Database: `/var/log/mysql/error.log`, log PostgreSQL.

Log web server sangat berharga karena di sinilah pola eksploitasi web terlihat: path traversal, percobaan RCE, atau request dengan User-Agent tool scanning seperti Nmap. Sebuah request dengan pola `.%2e/` atau path yang menunjuk ke `/bin/sh` adalah sinyal serangan yang jelas.

Di lingkungan enterprise, log sering diteruskan ke sistem terpusat seperti ELK Stack atau Splunk. Untuk tahu apakah ada forwarding seperti ini, periksa `/etc/rsyslog.d/`. Konfigurasi forwarding di sana juga memberi tahu di mana lagi salinan log mungkin tersimpan, yang penting bila log lokal sudah dirusak attacker.

---

## Rotasi Log: Jebakan yang Paling Sering Menelan Bukti

Inilah kesalahan yang paling sering membuat event penting terlewat. Log di Linux dirotasi secara berkala oleh `logrotate` (dikonfigurasi di `/etc/logrotate.conf` dan `/etc/logrotate.d/`). File aktif seperti `auth.log` hanya memuat event terbaru. Event yang lebih lama dipindah ke arsip bernomor dan dikompresi: `auth.log.1`, `auth.log.2.gz`, dan seterusnya.

Artinya, jika serangan terjadi beberapa hari lalu, buktinya mungkin sudah tidak ada di file utama, melainkan di arsip `.gz`. Selalu periksa arsip ini:

```
zgrep "Failed password" /var/log/auth.log.*.gz
```

Saat menyusun timeline, gabungkan semua bagian. Praktik umum di investigasi nyata adalah menyatukan `audit.log.1` dan `audit.log` menjadi satu file penuh sebelum dianalisis, supaya tidak ada celah waktu yang terlewat.

---

## Kesalahan Umum

**1. Menganggap ada satu file log untuk semuanya.** Linux punya syslog, journald, dmesg, dan log aplikasi yang berjalan paralel. Bukti bisa ada di salah satu yang tidak dicek.

**2. Mengabaikan arsip log yang dirotasi.** Event lama pindah ke `.1`, `.2.gz`, dst. Lupa membuka arsip `.gz` sama dengan membuang sebagian timeline.

**3. Menganalisis log langsung di mesin korban.** Selalu salin log asli ke forensic image dulu. Menyentuh sumber asli merusak integritas bukti.

**4. Melupakan dmesg.** Kernel ring buffer adalah satu-satunya tempat banyak event hardware dan USB tercatat. Sering jadi bukti kunci di kasus pencurian data fisik.

**5. Percaya log lokal saat host dikuasai attacker.** Attacker dengan root bisa menyunting `/var/log/`. Cek apakah ada forwarding ke ELK/Splunk untuk salinan yang lebih tepercaya.

---

## Kartu Referensi Cepat

| Sumber | Lokasi | Nilai forensik |
|--------|--------|----------------|
| auth.log / secure | `/var/log/` | Autentikasi, SSH, sudo, brute force |
| syslog / messages | `/var/log/` | Event sistem umum, cron, service |
| kern.log | `/var/log/` | Pesan kernel |
| dmesg | `dmesg`, `/var/log/dmesg` | Hardware, USB dicolok |
| dpkg.log / yum.log | `/var/log/` | Instalasi paket / tool attacker |
| Web server | `/var/log/apache2/`, `/var/log/nginx/` | Pola eksploitasi web, RCE |
| Arsip rotasi | `/var/log/*.1`, `*.gz` | Event lama, sering terlewat |
| Config forwarding | `/etc/rsyslog.d/` | Petunjuk log terpusat (ELK/Splunk) |

Perintah cepat yang layak dihafal:

```
grep "Failed password" /var/log/auth.log
zgrep "Failed password" /var/log/auth.log.*.gz
dmesg | tail -n 5
tail -n 20 /var/log/apache2/access.log
```

Pegangan akhir: logging Linux bukan satu kotak, melainkan beberapa sistem yang saling melengkapi. Petakan semuanya, jangan pernah lupa arsip yang dirotasi, dan selalu kerjakan salinan, bukan sumber asli.

---

## Referensi

- [The Syslog Protocol (IETF RFC 5424)](https://www.rfc-editor.org/rfc/rfc5424)
- [rsyslog: dokumentasi resmi](https://www.rsyslog.com/doc/)
- [Ubuntu Server: System Logging](https://ubuntu.com/server/docs)
- [Linux man-pages: logrotate(8)](https://man7.org/linux/man-pages/man8/logrotate.8.html)
- [SANS: Digital Forensics and Incident Response posters](https://www.sans.org/posters/?focus-area=digital-forensics)
