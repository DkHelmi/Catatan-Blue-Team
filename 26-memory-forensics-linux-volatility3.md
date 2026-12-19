# Memory Forensics Linux: Akuisisi dengan AVML dan Analisis Volatility 3

## Kenapa Ini Penting

Banyak bukti paling berharga dalam serangan modern tidak pernah menyentuh disk. Malware fileless yang hidup hanya di RAM, koneksi C2 yang aktif, bash history yang sudah dihapus dari disk tapi masih ada di memori proses, kode yang disuntikkan ke proses sah, semua ini lenyap begitu mesin dimatikan. Inilah alasan memory forensics menjadi salah satu keterampilan paling menentukan dalam DFIR Linux.

Prosesnya dua tahap: akuisisi (menangkap isi RAM ke file) dan analisis (membedah file itu dengan framework seperti Volatility 3). Tulisan ini membahas keduanya, dengan fokus pada apa yang membuat analisis memori bisa mengungkap hal yang tak terlihat di tempat lain.

---

## Akuisisi: Menangkap RAM Sebelum Hilang

Karena memori adalah bukti paling volatil, dump harus diambil sedini mungkin. Tiga tool yang umum dibahas:

- **Fmem**: kernel module yang membuat device `/dev/fmem` untuk dump physical memory tanpa batasan `/dev/mem`.
- **LiME (Linux Memory Extractor)**: Loadable Kernel Module untuk mengambil image memori dari Linux dan perangkat berbasis Linux seperti Android.
- **AVML**: tool userland untuk x86_64 ditulis dengan Rust sebagai static binary. Keunggulannya besar untuk forensik: bisa mengakuisisi tanpa tahu distribusi atau versi kernel target lebih dulu, tanpa kompilasi atau fingerprinting di mesin korban.

AVML adalah pilihan paling praktis karena footprint-nya minimal dan tanpa kompilasi:

```
sudo ./avml memdump.mem
```

Ia bisa membaca dari `/dev/crash`, `/dev/mem`, atau `/proc/kcore`, dengan opsi `--compress` (snappy) dan kemampuan upload langsung lewat `--url` atau ke Azure Blob lewat `--sas-url`.

LiME dipakai bila kernel module dapat diterima. Modul dikompilasi dengan versi kernel yang cocok, lalu file `.ko` ditransfer ke target. Bisa dump ke file lokal atau lewat TCP agar tidak menulis ke disk korban:

```
sudo insmod lime.ko "path=tcp:4444 format=lime"
# di host pengumpul:
nc -l -p 4444 > memory.lime
```

Metode TCP mengurangi risiko menimpa bukti di disk target. Prinsip akuisisi: isolasi target dari jaringan dulu, catat baseline (`ps aux`, `netstat -tuln`), pilih tool footprint minimal, lalu segera verifikasi hash SHA-256 hasil dump dan jaga chain of custody.

---

## Menyiapkan Symbol Table untuk Volatility 3

Volatility 3 menulis ulang total versi 2. Perbedaan utama yang langsung dirasakan analis: ia memakai **symbol table** untuk struktur kernel, bukan profile pre-built. Symbol table ini harus cocok dengan kernel sumber dump, dan tanpanya analisis tidak jalan.

Alurnya, pertama tentukan versi kernel dari dump:

```
python3 vol.py -q -f memdump.mem banners.Banners
```

Lalu ambil symbol pre-generated dari repo komunitas (Abyss-W4tcher/volatility3-symbols), atau buat sendiri. Untuk membuat sendiri: install `dwarf2json`, aktifkan repo dbgsym Ubuntu, install paket debug symbol kernel yang dipakai (`linux-image-<versi>-dbgsym`), lalu generate ISF:

```
./dwarf2json linux --elf /usr/lib/debug/boot/vmlinux-5.15.0-84-generic > ubuntu64-5.15.0-84-generic.json
cp ubuntu64-5.15.0-84-generic.json /path/volatility3/symbols/
```

Memproses DWARF besar butuh minimal 8GB RAM, jadi tambah swap bila kurang. Lihat plugin tersedia dengan `python3 vol.py --info`.

---

## Plugin yang Paling Sering Dipakai

| Plugin | Fungsi |
|--------|--------|
| `linux.pslist` | Daftar proses lewat task list kernel (PID, PPID, COMM, start time) |
| `linux.psaux` | Proses beserta argumen command line, paling akurat untuk relasi PID/PPID |
| `linux.pstree` | Pohon proses parent child |
| `linux.bash` | Memulihkan bash history dari memori, termasuk yang sudah dihapus dari disk |
| `linux.sockstat` | Semua koneksi jaringan per proses (protokol, alamat, state) |
| `linux.lsof` | File terbuka per proses |
| `linux.elfs` | ELF ter-map di memori per proses (bisa di-dump dengan `--dump`) |
| `linux.proc.Maps` | Memory map semua proses (bisa di-dump per segmen) |
| `linux.malfind` | Region memori mencurigakan (rwx tanpa file ter-map, indikasi injeksi) |
| `linux.envvars` | Variabel environment proses |
| `linux.lsmod` | Kernel module termuat (deteksi rootkit) |
| `linux.check_syscall` | Verifikasi integritas tabel syscall (deteksi hook) |

Plugin tambahan yang berguna: `linux.psscan` (menemukan proses termasuk yang sudah mati lewat scanning), `linux.check_modules`, dan `linux.capabilities`.

---

## Yang Hanya Bisa Dilihat di Memori

Beberapa temuan yang menunjukkan kenapa memori tak tergantikan:

**Bash history yang sudah dihapus.** `linux.bash` memulihkan command history dari memori proses shell, termasuk yang sudah dibersihkan dari `~/.bash_history`. Dalam kasus nyata, history ini mengungkap baris `echo "..." | python3` berisi payload base64 yang setelah didekode menunjuk ke server C2.

**Kode terinjeksi.** `linux.malfind` menandai proses dengan region berproteksi rwx tapi tanpa file ter-map, ciri khas kode terinjeksi atau payload Meterpreter. Region itu bisa di-dump dan discan dengan YARA untuk mengidentifikasi family malware.

**Proses fileless.** Proses yang dijalankan lewat `memfd_create` (syscall 319) muncul dengan `Exe: /memfd: (deleted)`. Pada sistem hidup, ini terlihat dari symlink `/proc/<pid>/exe` yang berawalan `/memfd:`. Ini eksekusi yang tidak pernah menyentuh disk.

Untuk ekstraksi lebih lanjut, `linux.elfs --pid <pid> --dump` dan `linux.proc.Maps --pid <pid> --dump` menarik biner atau segmen memori sebuah proses ke file `.dmp`, yang lalu bisa diproses dengan `strings`, YARA, atau hashing untuk membongkar isinya.

---

## Kesalahan Umum

**1. Mematikan mesin sebelum dump memori.** Ini menghancurkan seluruh bukti volatil, termasuk malware fileless dan koneksi C2. Ambil RAM dulu, selalu.

**2. Salah symbol table.** Volatility 3 butuh symbol yang cocok persis dengan kernel sumber. Tentukan versi dengan `banners.Banners` lebih dulu.

**3. Menulis dump ke disk target.** Memakai metode TCP (LiME) atau media eksternal menghindari menimpa bukti di disk korban.

**4. Lupa verifikasi hash.** Tanpa SHA-256 segera setelah akuisisi, integritas dump tidak bisa dibuktikan.

**5. Berhenti di daftar proses.** Kekuatan sebenarnya ada di `linux.bash`, `linux.malfind`, dan dump segmen memori. Di situlah fileless dan injeksi terungkap.

---

## Kartu Referensi Cepat

```
# Akuisisi
sudo ./avml memdump.mem
sha256sum memdump.mem

# Tentukan kernel
python3 vol.py -q -f memdump.mem banners.Banners

# Proses dan relasi
python3 vol.py -q -f memdump.mem linux.psaux
python3 vol.py -q -f memdump.mem linux.pstree

# Jaringan dan history
python3 vol.py -q -f memdump.mem linux.sockstat
python3 vol.py -q -f memdump.mem linux.bash

# Injeksi dan ekstraksi
python3 vol.py -q -f memdump.mem linux.malfind --pid <pid>
python3 vol.py -q -f memdump.mem linux.proc.Maps --pid <pid> --dump
python3 vol.py -q -f memdump.mem linux.elfs --pid <pid> --dump
python3 vol.py -q -f memdump.mem linux.envvars --pid <pid>
```

Tanda fileless yang harus dikenali: syscall 319 (`memfd_create`), `Exe: /memfd: (deleted)`, region rwx tanpa file ter-map, symlink `/proc/<pid>/exe` berawalan `/memfd:`.

Pegangan akhir: memori adalah tempat kebenaran tersembunyi soal proses, koneksi, dan kode yang sengaja tidak menyentuh disk. Akuisisi sedini mungkin, siapkan symbol yang tepat, lalu gali melampaui daftar proses ke history, injeksi, dan dump segmen.

---

## Referensi

- [Volatility 3: dokumentasi resmi](https://volatility3.readthedocs.io/en/latest/)
- [AVML (Azure/avml) di GitHub](https://github.com/microsoft/avml)
- [LiME (Linux Memory Extractor)](https://github.com/504ensicsLabs/LiME)
- [Abyss-W4tcher/volatility3-symbols (symbol table siap pakai)](https://github.com/Abyss-W4tcher/volatility3-symbols)
- [The Art of Memory Forensics (buku rujukan)](https://www.memoryanalysis.net/amf)
