# SysmonForLinux: Visibility Endpoint Linux dengan eBPF

## Kenapa Ini Penting

Analis yang terbiasa dengan Sysmon di Windows tahu betapa berharganya satu sumber yang merekam setiap pembuatan proses lengkap dengan command line, hash, dan relasi parent child. Microsoft membawa kemampuan itu ke Linux lewat SysmonForLinux. Dengan eBPF, ia mengaitkan diri ke event kernel dengan overhead rendah dan mencatat pembuatan proses, koneksi jaringan, serta modifikasi file dalam format yang familiar bagi tim deteksi.

Bagi blue team, ini berarti telemetry endpoint Linux yang setara dengan Windows, cocok untuk berburu APT, malware fileless, dan lateral movement. Tapi ada satu jebakan penting yang harus dipahami soal relasi proses yang dicatatnya, yang kalau tidak disadari bisa menyesatkan seluruh rekonstruksi serangan. Tulisan ini membahas cara kerjanya, cara membaca log-nya, dan jebakan itu.

---

## Cara Kerja: eBPF di Balik Layar

SysmonForLinux memakai eBPF (extended Berkeley Packet Filter), teknologi yang memungkinkan program kecil berjalan aman di dalam kernel, dipicu oleh event. Sysmon mengaitkan program eBPF ke syscall, koneksi jaringan, serta operasi baca tulis file, lalu menghasilkan log kaya konteks: timestamp, user id, integrity level, command line, relasi parent child, dan hash file.

Untuk menemukan offset struktur kernel, Sysmon mengandalkan BTF (BPF Type Format) atau deteksi otomatis. Konsekuensi praktisnya: butuh kernel 4.18 ke atas agar eBPF berfungsi.

| Komponen | Keterangan |
|----------|------------|
| Teknologi | eBPF |
| Log | `/var/log/syslog` (format XML) |
| Konfigurasi | file XML (mis. `sysmonconfig.xml`) untuk filter event |
| Daemon | Sysmon (service) |
| Parser | SysmonLogView (XML ke teks human readable) |
| Instalasi | repo Microsoft atau build dari source |

---

## Event ID yang Didukung

SysmonForLinux membawa subset dari event Sysmon Windows. Yang paling sering relevan dalam investigasi:

| Event ID | Arti |
|----------|------|
| 1 | Process creation |
| 3 | Koneksi TCP/UDP |
| 4 | State service Sysmon (start/stop) |
| 5 | Process termination |
| 9 | Raw read dari drive |
| 11 | File dibuat atau ditimpa |
| 16 | Konfigurasi Sysmon di-update |
| 23 | File dihapus oleh proses |

Event 1 (process creation) dan Event 3 (koneksi jaringan) adalah dua yang paling banyak menghasilkan nilai investigasi: yang satu memetakan apa yang dijalankan, yang lain ke mana ia berbicara. Event 11 berguna untuk menangkap penanaman file seperti shared library backdoor.

---

## Konfigurasi dan Membaca Log

Instalasi via repo Microsoft, lalu jalankan dengan config kustom atau default:

```
sysmon -i sysmonconfig.xml
```

Config XML mengatur event mana yang di-include atau di-exclude, supaya log tidak tenggelam oleh noise. Contoh sederhana mengecualikan eksekusi `/bin/ls`:

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <ProcessCreate onmatch="exclude">
      <Image>/bin/ls</Image>
    </ProcessCreate>
  </EventFiltering>
</Sysmon>
```

Update config saat berjalan dengan `sysmon -c newconfig.xml`. Untuk titik awal yang baik, ada config gaya SwiftOnSecurity yang diadaptasi untuk Linux.

Log mentah berbentuk XML di `/var/log/syslog`, yang sulit dibaca manusia. Di sinilah **SysmonLogView** (`/opt/sysmon/sysmonLogView`) berperan, mengubahnya jadi teks terstruktur. Ia membaca stdin dan menulis stdout, jadi nyaman dipipa:

```
cat /var/log/syslog | sudo /opt/sysmon/sysmonLogView
sudo tail -f /var/log/syslog | sudo /opt/sysmon/sysmonLogView
```

Opsi filter yang sering dipakai:

- `-e` filter per eventID (boleh banyak dipisah koma), misal `-e 1,3`.
- `-r` rentang recordID, `-t` rentang timestamp.
- `-f` filter field bernilai tertentu, misal `-f Image=/bin/touch` atau `-f ProcessId=2840`.
- `-E` hanya tampilkan field tertentu, `-X` baris kosong antar event untuk keterbacaan.

Output process create memuat field investigasi penting: `UtcTime`, `ProcessId`, `Image`, `CommandLine`, `CurrentDirectory`, `User`, `Hashes` (SHA256), serta info induk (`ParentProcessId`, `ParentImage`, `ParentCommandLine`, `ParentUser`). Output bisa diekspor ke CSV dengan `sysmonLogView -csv output.csv < syslog`.

---

## Jebakan Penting: Phantom Parent Process

Ini detail yang bisa menyesatkan seluruh rekonstruksi kalau tidak disadari. ParentProcessId yang dicatat Sysmon kadang merujuk ke proses perantara yang sudah tidak ada lagi di tabel proses, sebuah proses "hantu" yang muncul sekejap lalu hilang.

Dalam kasus nyata, Sysmon mencatat sebuah shell dengan ParentProcessId menunjuk ke PID yang tidak pernah tercatat sebagai process create dan tidak ada di tabel proses. Padahal induk sebenarnya menurut kernel adalah proses lain. Bila investigator percaya begitu saja pada field Sysmon, ia akan salah memetakan siapa menjalankan apa.

Aturannya: untuk relasi parent child yang akurat, silang cek dengan PPID dari kernel lewat Volatility `linux.psaux`. SysmonForLinux unggul di event proses dan jaringan, sementara analisis memori memberi kebenaran soal hierarki proses. Keduanya saling melengkapi, dan inilah alasan korelasi multi-sumber bukan kemewahan melainkan keharusan.

---

## SysmonForLinux vs Auditd

Keduanya sering dibandingkan, tapi sebenarnya saling melengkapi:

- **SysmonForLinux** kuat di event proses (command line, hash, parent child) dan koneksi jaringan, dengan format yang familiar untuk SIEM dan rule SIGMA.
- **Auditd** kuat di level syscall yang sangat granular dan akses file.

Di lingkungan deteksi yang matang, keduanya dipasang bersama. Event proses dari Sysmon menjawab "apa yang dijalankan dan ke mana ia konek", sementara auditd menjawab "syscall persis apa yang dipanggil dan file apa yang disentuh".

---

## Kesalahan Umum

**1. Percaya buta pada ParentProcessId Sysmon.** Bisa berupa proses hantu. Verifikasi hierarki dengan PPID kernel (`linux.psaux`).

**2. Menjalankan tanpa config.** Tanpa filter, log membanjir noise dan event penting tenggelam. Pakai config yang menyaring aktivitas normal.

**3. Mencoba di kernel lama.** eBPF butuh kernel 4.18 ke atas. Di bawah itu Sysmon tidak berfungsi.

**4. Membaca XML mentah.** Selalu lewatkan ke SysmonLogView agar terbaca dan bisa difilter per event atau field.

**5. Menganggap Sysmon menggantikan auditd.** Keduanya menutup sudut berbeda. Gabungkan untuk cakupan penuh.

---

## Kartu Referensi Cepat

| Tujuan | Perintah |
|--------|----------|
| Install dengan config | `sysmon -i sysmonconfig.xml` |
| Update config | `sysmon -c newconfig.xml` |
| Parse seluruh log | `cat /var/log/syslog \| sudo /opt/sysmon/sysmonLogView` |
| Live tail | `tail -f /var/log/syslog \| sudo /opt/sysmon/sysmonLogView` |
| Hanya process create | `... sysmonLogView -e 1` |
| Hanya koneksi jaringan | `... sysmonLogView -e 3` |
| Filter per PID | `... sysmonLogView -f ProcessId=2840` |
| Ekspor CSV | `sysmonLogView -csv output.csv < syslog` |

Event kunci: **1** (process create), **3** (network), **11** (file create). Pegangan akhir: SysmonForLinux memberi telemetry endpoint kelas Windows di Linux, tapi selalu validasi relasi proses dengan memori, dan pasang berdampingan dengan auditd untuk cakupan penuh.

---

## Referensi

- [Sysmon For Linux (GitHub Sysinternals)](https://github.com/Sysinternals/SysmonForLinux)
- [Sysmon (Sysinternals) documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [SwiftOnSecurity/sysmon-config (basis konfigurasi)](https://github.com/SwiftOnSecurity/sysmon-config)
- [eBPF: dokumentasi resmi](https://ebpf.io/what-is-ebpf/)
- [SigmaHQ: aturan deteksi lintas SIEM](https://github.com/SigmaHQ/sigma)
